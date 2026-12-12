//! Decides where the meter listens, so it never takes the port from llama.cpp.
//!
//! - **inline**: llama.cpp answers on loopback (`upstream_url`). The meter binds
//!   `<listen_host>:<listen_port>`, the address clients already use, and forwards to loopback.
//! - **fallback**: llama.cpp itself answers on `<listen_host>:<listen_port>`, so its traffic
//!   bypasses the meter. The meter serves on `<listen_host>:<fallback_port>`, forwarding there,
//!   and raises a `TokenMeterBypass` warning (Event Log + hub alert).
//! - **waiting**: neither answers (llama.cpp stopped, or Tailscale not up yet). Nothing bound.
//!
//! Inline releases the port after the upstream has been down `release_after_secs`, so a
//! llama.cpp restarted on the Tailscale address can still bind it. Fallback likewise keeps its
//! port through short probe failures.

use crate::proxy::{self, authority_of, probe_health, HttpClient, ProxyState};
use crate::Meter;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const TICK: Duration = Duration::from_secs(5);

struct Listener {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl Listener {
    fn close(self) {
        let _ = self.stop.send(true);
    }
}

enum State {
    Waiting,
    Inline(Listener),
    Fallback(Listener),
}

pub struct Supervisor {
    meter: Arc<Meter>,
    client: HttpClient,
    state: State,
    down_since: Option<Instant>,
    ticks: u64,
}

impl Supervisor {
    pub fn new(meter: Arc<Meter>) -> Self {
        Self { meter, client: proxy::new_client(), state: State::Waiting, down_since: None, ticks: 0 }
    }

    /// "waiting" | "inline" | "fallback" and the bound address, if any.
    pub fn describe(&self) -> (&'static str, Option<SocketAddr>) {
        match &self.state {
            State::Waiting => ("waiting", None),
            State::Inline(l) => ("inline", Some(l.addr)),
            State::Fallback(l) => ("fallback", Some(l.addr)),
        }
    }

    async fn bind(&self, addr: &str, upstream: &str) -> Option<Listener> {
        let listener = TcpListener::bind(addr).await.ok()?;
        let local = listener.local_addr().ok()?;
        {
            // Clients address the meter by the IP it listens on; allow it as a Host header.
            let ip = local.ip().to_string();
            let mut ah = self.meter.allowed_hosts.write().unwrap();
            if !ah.iter().any(|h| h.eq_ignore_ascii_case(&ip)) {
                ah.push(ip);
            }
        }
        let (stop, mut rx) = watch::channel(false);
        let app = proxy::router(ProxyState {
            meter: Arc::clone(&self.meter),
            upstream: Arc::from(upstream),
            client: self.client.clone(),
        });
        tokio::spawn(async move {
            let svc = app.into_make_service_with_connect_info::<SocketAddr>();
            let _ = axum::serve(listener, svc)
                .with_graceful_shutdown(async move {
                    let _ = rx.wait_for(|v| *v).await;
                })
                .await;
        });
        Some(Listener { addr: local, stop })
    }

    pub async fn tick(&mut self) {
        self.ticks += 1;
        let cfg = self.meter.cfg.clone();
        let host = cfg.listen_host.clone().or_else(|| self.meter.host().tailscale_ip());
        let Some(host) = host else {
            if let State::Waiting = self.state {
                self.meter.set_state("waiting", None, false);
            }
            return;
        };
        let upstream = authority_of(&cfg.upstream_url);
        let main_addr = format!("{host}:{}", cfg.listen_port);
        let fb_addr = format!("{host}:{}", cfg.fallback_port);

        match std::mem::replace(&mut self.state, State::Waiting) {
            State::Inline(l) => {
                // Healthy inline state is re-checked every other tick (10 s).
                if self.ticks % 2 == 0 && self.down_since.is_none() {
                    self.state = State::Inline(l);
                    return;
                }
                if probe_health(&self.client, &upstream).await {
                    self.down_since = None;
                    self.meter.set_state("inline", Some(l.addr.port()), true);
                    self.state = State::Inline(l);
                    return;
                }
                let since = *self.down_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_secs(cfg.release_after_secs) {
                    let addr = l.addr;
                    l.close();
                    self.down_since = None;
                    self.meter.set_state("waiting", None, false);
                    self.meter.raise(
                        "TokenMeter",
                        "info",
                        format!(
                            "Token meter released {addr}: llama.cpp at {upstream} has not answered for {} s. It rebinds when llama.cpp is back.",
                            cfg.release_after_secs
                        ),
                    );
                } else {
                    self.meter.set_state("inline", Some(l.addr.port()), false);
                    self.state = State::Inline(l);
                }
            }
            State::Fallback(l) => {
                if probe_health(&self.client, &upstream).await {
                    l.close();
                    self.down_since = None;
                    if self.go_inline(&main_addr, &upstream).await {
                        return;
                    }
                    // Port still held (llama.cpp moved but the old socket lingers): retry later.
                    self.meter.set_state("waiting", None, true);
                } else if probe_health(&self.client, &main_addr).await {
                    self.down_since = None;
                    self.meter.set_state("fallback", Some(l.addr.port()), true);
                    self.state = State::Fallback(l);
                } else {
                    // Same hysteresis as inline: one missed probe does not drop the port.
                    let since = *self.down_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_secs(cfg.release_after_secs) {
                        l.close();
                        self.down_since = None;
                        self.meter.set_state("waiting", None, false);
                    } else {
                        self.meter.set_state("fallback", Some(l.addr.port()), false);
                        self.state = State::Fallback(l);
                    }
                }
            }
            State::Waiting => {
                if probe_health(&self.client, &upstream).await {
                    if self.go_inline(&main_addr, &upstream).await {
                        return;
                    }
                }
                if probe_health(&self.client, &main_addr).await {
                    if let Some(l) = self.bind(&fb_addr, &main_addr).await {
                        self.meter.set_state("fallback", Some(l.addr.port()), true);
                        self.down_since = None;
                        self.meter.raise(
                            "TokenMeterBypass",
                            "warn",
                            format!(
                                "llama.cpp is listening on {main_addr} itself, so requests to it bypass the token meter. \
                                 Set the llama.cpp listen address to 127.0.0.1 (upstream {upstream}); until then the meter serves on {fb_addr}."
                            ),
                        );
                        self.state = State::Fallback(l);
                        return;
                    }
                }
                self.meter.set_state("waiting", None, false);
            }
        }
    }

    async fn go_inline(&mut self, main_addr: &str, upstream: &str) -> bool {
        match self.bind(main_addr, upstream).await {
            Some(l) => {
                self.meter.set_state("inline", Some(l.addr.port()), true);
                self.meter.raise(
                    "TokenMeter",
                    "info",
                    format!("Token meter is inline on {} and forwards to llama.cpp at {upstream}.", l.addr),
                );
                self.down_since = None;
                self.state = State::Inline(l);
                true
            }
            None => false,
        }
    }

    pub fn shutdown(&mut self) {
        match std::mem::replace(&mut self.state, State::Waiting) {
            State::Inline(l) | State::Fallback(l) => l.close(),
            State::Waiting => {}
        }
    }
}

/// Runs the supervisor until `shutdown` turns true.
pub async fn run(meter: Arc<Meter>, mut shutdown: watch::Receiver<bool>) {
    let mut sup = Supervisor::new(meter);
    let mut iv = tokio::time::interval(TICK);
    loop {
        tokio::select! {
            _ = iv.tick() => {}
            _ = shutdown.changed() => break,
        }
        if *shutdown.borrow() {
            break;
        }
        sup.tick().await;
    }
    sup.shutdown();
}
