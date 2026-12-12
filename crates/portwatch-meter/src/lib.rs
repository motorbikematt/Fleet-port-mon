//! Optional llama.cpp token meter for the PortWatch agent.
//!
//! The meter is a transparent HTTP/SSE reverse proxy in front of a llama.cpp server. For each
//! completion request it records token counts, timing, model, llama.cpp build and client
//! device into a local SQLite ledger, and serves paid-API cost equivalents at `/meter/*`.
//!
//! Invariant: no prompt, image, completion text or Authorization header is ever stored or
//! logged. Request bodies are inspected in memory only to count images and read the model.

pub mod api;
pub mod backfill;
pub mod cli;
pub mod db;
pub mod pricing;
pub mod proxy;
pub mod supervisor;
pub mod timefmt;

use db::{Ledger, RequestRow};
use portwatch_core::config::TokenMeterConfig;
use portwatch_core::TokenMeterStatus;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// What the meter needs from the agent that embeds it.
pub trait MeterHost: Send + Sync + 'static {
    /// Machine name for a client IP (Tailscale peer map; loopback = this machine).
    fn device_name(&self, ip: &str) -> Option<String>;
    /// Raise a host event: Windows Event Log + snapshot history + hub delta.
    fn host_event(&self, event_type: &str, severity: &str, message: String);
    /// This machine's Tailscale IPv4, if the interface is up.
    fn tailscale_ip(&self) -> Option<String>;
    /// A guard refused a request (the host rate-limits and logs it).
    fn request_rejected(&self, rec: portwatch_core::reject::RejectionRecord);
}

pub struct Meter {
    pub cfg: TokenMeterConfig,
    pub ledger: Arc<Ledger>,
    host: Arc<dyn MeterHost>,
    pub allowed_hosts: Arc<RwLock<Vec<String>>>,
    pub allow_lan: bool,
    /// Unix seconds of proxied requests in the last 24 h (for the snapshot counter).
    recent: Mutex<VecDeque<i64>>,
    status: RwLock<TokenMeterStatus>,
    write_errors: AtomicU64,
}

const DAY_SECS: i64 = 86_400;

impl Meter {
    pub fn new(
        cfg: TokenMeterConfig,
        host: Arc<dyn MeterHost>,
        allowed_hosts: Arc<RwLock<Vec<String>>>,
        allow_lan: bool,
    ) -> Result<Arc<Self>, String> {
        let ledger = Arc::new(Ledger::open(Path::new(&cfg.db_path))?);
        let recent = ledger.timestamps_since(timefmt::now_secs() - DAY_SECS)?;
        Ok(Arc::new(Self {
            cfg,
            ledger,
            host,
            allowed_hosts,
            allow_lan,
            recent: Mutex::new(recent.into()),
            status: RwLock::new(TokenMeterStatus {
                mode: "waiting".into(),
                ..Default::default()
            }),
            write_errors: AtomicU64::new(0),
        }))
    }

    pub fn status(&self) -> TokenMeterStatus {
        let mut st = self.status.read().unwrap().clone();
        let cutoff = timefmt::now_secs() - DAY_SECS;
        let mut q = self.recent.lock().unwrap();
        while q.front().is_some_and(|&t| t < cutoff) {
            q.pop_front();
        }
        st.requests_24h = q.len() as u64;
        st
    }

    pub(crate) fn set_state(&self, mode: &str, port: Option<u16>, upstream_ok: bool) {
        let mut st = self.status.write().unwrap();
        st.mode = mode.to_string();
        st.listening = port.is_some();
        st.port = port;
        st.upstream_ok = upstream_ok;
    }

    pub(crate) fn host(&self) -> &Arc<dyn MeterHost> {
        &self.host
    }

    /// Raises a host event off the async worker (the agent's collector lock can be held
    /// for a while during a scan).
    pub(crate) fn raise(&self, event_type: &'static str, severity: &'static str, message: String) {
        let host = Arc::clone(&self.host);
        tokio::task::spawn_blocking(move || host.host_event(event_type, severity, message));
    }

    /// Resolves the client device and writes the row, off the async worker.
    pub(crate) fn record(self: &Arc<Self>, mut row: RequestRow) {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            if row.client_device.is_empty() {
                row.client_device = me
                    .host
                    .device_name(&row.client_ip)
                    .unwrap_or_else(|| row.client_ip.clone());
            }
            // One spelling per machine, whatever the source (Tailscale name, COMPUTERNAME, CLI).
            row.client_device = row.client_device.to_ascii_lowercase();
            let ts = row.ts_utc;
            match me.ledger.insert(&row) {
                Ok(_) => me.recent.lock().unwrap().push_back(ts),
                Err(e) => {
                    // The first failure is raised as a host event; later ones are only counted.
                    if me.write_errors.fetch_add(1, Ordering::Relaxed) == 0 {
                        me.host.host_event(
                            "TokenMeter",
                            "warn",
                            format!("Token meter could not write to its ledger: {e}"),
                        );
                    }
                }
            }
        });
    }
}
