mod actions;
mod service;

use actions::LocalActionManager;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use portwatch_core::auth::*;
use portwatch_core::classify::{is_loopback_ip, is_tailscale_ip, strip_v6_mapped};
use portwatch_core::config::{AgentConfig, HubConfig};
use portwatch_core::delta::DeltaRingBuffer;
use portwatch_core::reject::{format_overflow, format_rejection, Admit, RejectLimiter, Rejection, RejectionRecord};
use portwatch_core::*;
use portwatch_hub::HubService;
use portwatch_meter::{Meter, MeterHost};
use portwatch_win::control::execute_internal_ctrl_break;
use portwatch_win::eventlog::*;
use portwatch_win::tailscale::detect_tailscale_ipv4_fast;
use portwatch_win::{now_unix_ms, WinCollector, WinCollectorOptions};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

const INDEX_HTML: &str = include_str!("../../../ui/index.html");
const STYLES_CSS: &str = include_str!("../../../ui/styles.css");
const APP_JS: &str = include_str!("../../../ui/app.js");

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("agent");

    match sub {
        "internal-ctrl-break" => {
            let pid: u32 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if pid <= 4 {
                std::process::exit(1);
            }
            std::process::exit(execute_internal_ctrl_break(pid));
        }
        "register-event-source" => {
            let exe = std::env::current_exe().expect("failed locating current_exe");
            match register_event_source_in_registry(&exe) {
                Ok(()) => {
                    println!("Registered Windows Event Log source 'PortWatch' -> {}", exe.display());
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "hub" => {
            let (cfg_path, as_service) = parse_cli_flags(&args[2..], r"C:\ProgramData\PortWatch\hub.toml");
            let cfg = if cfg_path.exists() {
                HubConfig::load_from_file(&cfg_path).unwrap_or_else(|e| {
                    eprintln!("[PortWatch Hub] Config error: {e}");
                    std::process::exit(1);
                })
            } else {
                HubConfig::default()
            };

            if as_service {
                if let Err(e) = service::run_as_windows_service("PortWatchHub", move |shutdown_rx| {
                    run_tokio_runtime(run_hub_server(cfg, shutdown_rx))
                }) {
                    eprintln!("[PortWatch Hub] Service error: {e}");
                    std::process::exit(1);
                }
            } else {
                let (tx, rx) = watch::channel(false);
                if let Err(e) = run_tokio_runtime(async move {
                    spawn_ctrl_c_watcher(tx);
                    run_hub_server(cfg, rx).await
                }) {
                    eprintln!("[PortWatch Hub] Fatal error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "agent" | "standalone" => {
            let start_idx = if sub == "agent" || sub == "standalone" { 2 } else { 1 };
            let (cfg_path, as_service) =
                parse_cli_flags(&args[start_idx..], r"C:\ProgramData\PortWatch\agent.toml");
            let cfg = if cfg_path.exists() {
                AgentConfig::load_from_file(&cfg_path).unwrap_or_else(|e| {
                    eprintln!("[PortWatch Agent] Config error: {e}");
                    std::process::exit(1);
                })
            } else {
                AgentConfig::default()
            };

            if as_service {
                if let Err(e) = service::run_as_windows_service("PortWatchAgent", move |shutdown_rx| {
                    run_tokio_runtime(run_agent_server(cfg, shutdown_rx))
                }) {
                    eprintln!("[PortWatch Agent] Service error: {e}");
                    std::process::exit(1);
                }
            } else {
                let (tx, rx) = watch::channel(false);
                if let Err(e) = run_tokio_runtime(async move {
                    spawn_ctrl_c_watcher(tx);
                    run_agent_server(cfg, rx).await
                }) {
                    eprintln!("[PortWatch Agent] Fatal error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "meter" => {
            let (cfg_path, _) = parse_cli_flags(&args[2..], r"C:\ProgramData\PortWatch\agent.toml");
            let cfg = AgentConfig::load_from_file(&cfg_path).unwrap_or_else(|e| {
                eprintln!("[PortWatch Meter] Config error: {e}");
                std::process::exit(1);
            });
            let Some(tm) = cfg.token_meter else {
                eprintln!("[PortWatch Meter] {} has no [token_meter] section.", cfg_path.display());
                std::process::exit(1);
            };
            // Drop --config/-c and its value; the meter CLI parses the rest.
            let mut rest = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--config" || args[i] == "-c" {
                    i += 2;
                } else {
                    rest.push(args[i].clone());
                    i += 1;
                }
            }
            std::process::exit(portwatch_meter::cli::run(&rest, &tm));
        }
        other => {
            eprintln!("Unknown subcommand '{other}'. Expected: agent | hub | meter | register-event-source");
            std::process::exit(1);
        }
    }
}

fn parse_cli_flags(args: &[String], default_cfg: &str) -> (PathBuf, bool) {
    let mut cfg = PathBuf::from(default_cfg);
    let mut as_service = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" if i + 1 < args.len() => {
                cfg = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--service" => {
                as_service = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (cfg, as_service)
}

fn run_tokio_runtime<F>(fut: F) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("failed creating Tokio runtime: {e}"))?;
    rt.block_on(fut)
}

fn spawn_ctrl_c_watcher(tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = tx.send(true);
        }
    });
}

// ============================================================================
// Shared HTTP Helpers & Security Guards
// ============================================================================

fn json_resp(status: u16, val: Value) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        code,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        val.to_string(),
    )
        .into_response()
}

fn static_resp(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        body,
    )
        .into_response()
}

/// Logs-panel info: the exe's folder (PortWatch's data folder), its config file when present,
/// and `extra` (label, path) entries.
fn log_info_for(config_name: &str, extra: Vec<(&str, String)>) -> portwatch_core::LogInfo {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    let mut files = Vec::new();
    let cfg = dir.join(config_name);
    if cfg.exists() {
        files.push(portwatch_core::LogFile { label: "Configuration".into(), path: cfg.display().to_string() });
    }
    files.extend(extra.into_iter().map(|(l, p)| portwatch_core::LogFile { label: l.into(), path: p }));
    portwatch_core::LogInfo { event_source: "PortWatch".into(), data_dir: dir.display().to_string(), files }
}

/// A guard refusal: the usual JSON error plus a `Rejection` marker, which `log_rejections`
/// turns into a rate-limited Event Log 3005 line and a `RequestRejected` history event.
fn reject(status: u16, reason: &'static str, detail: Option<String>, val: Value) -> Response {
    let mut r = json_resp(status, val);
    r.extensions_mut().insert(Rejection { reason, detail });
    r
}

fn check_client_ip_allowed(peer: SocketAddr, allow_lan: bool) -> Result<String, Response> {
    let ip_raw = peer.ip().to_string();
    let ip = strip_v6_mapped(&ip_raw).to_string();
    if !allow_lan && !is_loopback_ip(&ip) && !is_tailscale_ip(&ip) {
        return Err(reject(
            403,
            "source IP is not Tailscale or localhost",
            None,
            json!({ "error": "Access restricted to Tailscale and localhost clients." }),
        ));
    }
    Ok(ip)
}

/// Logs guard rejections (rate-limited per source IP and reason). Only the method, path,
/// source IP and Host header are used; bodies and other headers are never read.
struct RejectLog {
    limiter: Mutex<RejectLimiter>,
    peer_name: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
    sink: Box<dyn Fn(String) + Send + Sync>,
}

impl RejectLog {
    /// Event Log 3005 on this machine (when enabled) plus a `RequestRejected` history event,
    /// which reaches the hub's History tab with the next push.
    fn for_collector(collector: Arc<Mutex<WinCollector>>, write_event_log: bool) -> Arc<Self> {
        let names = Arc::clone(&collector);
        Arc::new(Self {
            limiter: Mutex::new(RejectLimiter::default()),
            peer_name: Box::new(move |ip| {
                if is_loopback_ip(ip) {
                    Some(serving_machine_name()).filter(|n| !n.is_empty())
                } else {
                    names.lock().unwrap().peer_name_for_ip(ip)
                }
            }),
            sink: Box::new(move |msg| {
                if write_event_log {
                    let _ = write_windows_event("warn", EVENT_ID_REQUEST_REJECTED, &msg);
                }
                collector.lock().unwrap().queue_rejection_event(msg);
            }),
        })
    }

    fn record(self: &Arc<Self>, rec: RejectionRecord) {
        let admitted = self.limiter.lock().unwrap().admit(&rec.ip, &rec.reason, now_unix_ms());
        let me = Arc::clone(self);
        match admitted {
            Admit::Suppress => {}
            Admit::Overflow { dropped } => {
                tokio::task::spawn_blocking(move || (me.sink)(format_overflow(dropped)));
            }
            Admit::Log { suppressed } => {
                tokio::task::spawn_blocking(move || {
                    let name = (me.peer_name)(&rec.ip);
                    (me.sink)(format_rejection(&rec, name.as_deref(), suppressed));
                });
            }
        }
    }
}

async fn log_rejections(
    State(log): State<Arc<RejectLog>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(String::from);
    let resp = next.run(req).await;
    if let Some(r) = resp.extensions().get::<Rejection>() {
        let ip = peer.map(|p| strip_v6_mapped(&p.ip().to_string()).to_string()).unwrap_or_default();
        log.record(RejectionRecord { method, path, ip, host, reason: r.reason.to_string(), detail: r.detail.clone() });
    }
    resp
}

/// The machine serving this UI, as Windows names it (e.g. "MYDESKTOP").
fn serving_machine_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Adds `viewer` to a snapshot response: which machine the browser is on, and which machine
/// served the page, so the UI can show "you are on X, data from Y".
/// `peer_name` is the Tailscale name for `viewer_ip`, if known.
fn attach_viewer(
    mut snap: serde_json::Value,
    viewer_ip: &str,
    peer_name: Option<String>,
    served_role: &str,
    host_colors: &std::collections::BTreeMap<String, String>,
) -> serde_json::Value {
    let served_by = serving_machine_name();
    let name = if is_loopback_ip(viewer_ip) { Some(served_by.clone()) } else { peer_name };
    snap["viewer"] = json!({
        "ip": viewer_ip,
        "name": name,
        "servedBy": served_by,
        "servedRole": served_role,
        "hostColors": host_colors,
    });
    snap
}

fn check_static_host_guard(headers: &HeaderMap, allowed_hosts: &[String]) -> Result<(), Response> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let Some(h) = host else {
        return Err(reject(400, "missing Host header", None, json!({ "error": "Missing Host header." })));
    };
    if !host_matches_allowlist(h, allowed_hosts) {
        return Err(reject(
            403,
            "Host header not allowed (DNS-rebinding protection)",
            None,
            json!({ "error": "Host header rejected (DNS-rebinding protection)." }),
        ));
    }
    Ok(())
}

fn check_browser_api_guard(headers: &HeaderMap, allowed_hosts: &[String]) -> Result<(), Response> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let ui_hdr = headers.get(HEADER_UI_GUARD).and_then(|v| v.to_str().ok());
    verify_browser_api_security(host, origin, ui_hdr, allowed_hosts)
        .map_err(|msg| reject(403, "browser API guard", Some(msg.to_string()), json!({ "error": msg })))
}

fn build_initial_allowed_hosts(cfg_host_id: &str, ts_ip: Option<&str>) -> Vec<String> {
    let mut list = vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        cfg_host_id.to_ascii_lowercase(),
    ];
    if let Ok(cn) = std::env::var("COMPUTERNAME") {
        list.push(cn.to_ascii_lowercase());
    }
    if let Some(ip) = ts_ip {
        list.push(ip.to_string());
    }
    list
}

async fn bind_server_endpoints(
    port: u16,
    explicit_host: Option<&str>,
    tailscale_only: bool,
    allowed_hosts: Arc<RwLock<Vec<String>>>,
    bound_urls: Arc<RwLock<Vec<String>>>,
    app: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let bound_set = Arc::new(Mutex::new(HashSet::<String>::new()));

    let try_bind = move |host: String,
                         app_clone: Router,
                    mut rx: watch::Receiver<bool>,
                    bound_set: Arc<Mutex<HashSet<String>>>,
                    allowed_hosts: Arc<RwLock<Vec<String>>>,
                    bound_urls: Arc<RwLock<Vec<String>>>| async move {
        {
            let guard = bound_set.lock().unwrap();
            if guard.contains(&host) {
                return true;
            }
        }
        let addr_str = format!("{host}:{port}");
        match TcpListener::bind(&addr_str).await {
            Ok(listener) => {
                let local_addr = listener.local_addr().unwrap();
                let url = format!("http://{}:{}", local_addr.ip(), local_addr.port());
                bound_set.lock().unwrap().insert(host.clone());
                bound_urls.write().unwrap().push(url);
                {
                    let mut ah = allowed_hosts.write().unwrap();
                    if !ah.iter().any(|x| x.eq_ignore_ascii_case(&host)) {
                        ah.push(host.clone());
                    }
                }
                tokio::spawn(async move {
                    let svc = app_clone.into_make_service_with_connect_info::<SocketAddr>();
                    let _ = axum::serve(listener, svc)
                        .with_graceful_shutdown(async move {
                            let _ = rx.changed().await;
                        })
                        .await;
                });
                true
            }
            Err(e) => {
                eprintln!("[PortWatch] Could not bind {addr_str}: {e}");
                false
            }
        }
    };

    let mut ts_bound = false;
    if let Some(h) = explicit_host {
        let _ = try_bind(
            h.to_string(),
            app.clone(),
            shutdown_rx.clone(),
            Arc::clone(&bound_set),
            Arc::clone(&allowed_hosts),
            Arc::clone(&bound_urls),
        )
        .await;
        ts_bound = true;
    } else {
        if let Some(ts_ip) = detect_tailscale_ipv4_fast() {
            ts_bound = try_bind(
                ts_ip,
                app.clone(),
                shutdown_rx.clone(),
                Arc::clone(&bound_set),
                Arc::clone(&allowed_hosts),
                Arc::clone(&bound_urls),
            )
            .await;
        }
        if !tailscale_only || !ts_bound {
            let _ = try_bind(
                "127.0.0.1".to_string(),
                app.clone(),
                shutdown_rx.clone(),
                Arc::clone(&bound_set),
                Arc::clone(&allowed_hosts),
                Arc::clone(&bound_urls),
            )
            .await;
        }
    }

    if bound_urls.read().unwrap().is_empty() {
        return Err(format!("Failed binding any listener on port {port}"));
    }

    // Bootup resilience watcher: if Tailscale came up after Windows booted PortWatch, attach listener dynamically
    if explicit_host.is_none() && !ts_bound {
        let app_bg = app.clone();
        let rx_bg = shutdown_rx.clone();
        let bs_bg = Arc::clone(&bound_set);
        let ah_bg = Arc::clone(&allowed_hosts);
        let bu_bg = Arc::clone(&bound_urls);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                if *rx_bg.borrow() {
                    break;
                }
                if let Some(ts_ip) = detect_tailscale_ipv4_fast() {
                    if try_bind(
                        ts_ip.clone(),
                        app_bg.clone(),
                        rx_bg.clone(),
                        Arc::clone(&bs_bg),
                        Arc::clone(&ah_bg),
                        Arc::clone(&bu_bg),
                    )
                    .await
                    {
                        println!("[PortWatch] Tailscale interface came online — bound http://{ts_ip}:{port}");
                        break;
                    }
                }
            }
        });
    }

    let _ = shutdown_rx.changed().await;
    Ok(())
}

// ============================================================================
// AGENT / DROP-IN SERVER (monitored machine, :9422)
// ============================================================================

struct AgentAppState {
    cfg: AgentConfig,
    boot_id: String,
    collector: Arc<Mutex<WinCollector>>,
    latest_snapshot: RwLock<Snapshot>,
    local_deltas: Mutex<VecDeque<DeltaEvent>>,
    push_ring: Mutex<DeltaRingBuffer>,
    actions: LocalActionManager,
    /// Optional llama.cpp token meter ([token_meter] in agent.toml).
    meter: Option<Arc<Meter>>,
    replay_verifier: ReplayVerifier,
    allowed_hosts: Arc<RwLock<Vec<String>>>,
    bound_urls: Arc<RwLock<Vec<String>>>,
    hub_connected: AtomicBool,
    last_ui_poll_ms: AtomicI64,
    /// One pooled HTTP client for hub pushes, so the connection is kept alive between
    /// pushes instead of a new TCP connection (and TIME_WAIT socket) every poll.
    hub_client: ureq::Agent,
}

/// Longest gap between full snapshots pushed to the hub while nothing changed and no hub
/// UI is watching. Events, heartbeats and the change hash still go every poll.
const FULL_SNAPSHOT_MAX_GAP_MS: i64 = 60_000;

/// Gives the token meter the agent's Tailscale peer names, host-event path and rejection log.
struct AgentMeterHost {
    collector: Arc<Mutex<WinCollector>>,
    reject_log: Arc<RejectLog>,
}

impl MeterHost for AgentMeterHost {
    fn device_name(&self, ip: &str) -> Option<String> {
        if is_loopback_ip(ip) {
            return Some(serving_machine_name()).filter(|n| !n.is_empty());
        }
        self.collector.lock().unwrap().peer_name_for_ip(ip)
    }
    fn host_event(&self, event_type: &str, severity: &str, message: String) {
        self.collector.lock().unwrap().queue_host_event(event_type, severity, message);
    }
    fn tailscale_ip(&self) -> Option<String> {
        detect_tailscale_ipv4_fast()
    }
    fn request_rejected(&self, rec: RejectionRecord) {
        self.reject_log.record(rec);
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotQuery {
    refresh: Option<String>,
    host: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsQuery {
    host: Option<String>,
    event_type: Option<String>,
    search: Option<String>,
}

async fn run_agent_server(
    cfg: AgentConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut collector = WinCollector::new(WinCollectorOptions {
        host_id: cfg.host_id.clone(),
        mode: "agent".to_string(),
        poll_interval_ms: cfg.poll_ms,
        watched_processes: cfg.watched_processes.clone(),
        enable_etw: cfg.enable_etw,
        watched_jobs: cfg.watched_jobs.clone(),
        ssh_keys: cfg.ssh_keys.clone(),
    });

    let mut log_files = Vec::new();
    if let Some(tm) = cfg.token_meter.as_ref().filter(|t| t.enabled) {
        log_files.push(("Token meter ledger (SQLite)", tm.db_path.clone()));
    }
    collector.set_log_info(log_info_for("agent.toml", log_files));
    let (initial_snap, _) = collector.collect(false);
    let ts_ip = initial_snap.meta.tailscale_ip.clone();
    let allowed_hosts = Arc::new(RwLock::new(build_initial_allowed_hosts(
        &cfg.host_id,
        ts_ip.as_deref(),
    )));
    if let Some(ref ts_self) = initial_snap.meta.tailscale_self {
        if !ts_self.dns_name.is_empty() {
            allowed_hosts
                .write()
                .unwrap()
                .push(ts_self.dns_name.to_ascii_lowercase());
        }
    }

    let bound_urls = Arc::new(RwLock::new(Vec::new()));
    let boot_id = generate_hex_token(8);

    if cfg.enable_event_log {
        let _ = write_windows_event(
            "info",
            EVENT_ID_SERVICE_LIFECYCLE,
            &format!(
                "PortWatch v2 Agent starting on {} (port {}, collector={}, hub={})",
                cfg.host_id,
                cfg.bind_port,
                collector.collector_label(),
                cfg.hub_url.as_deref().unwrap_or("none/standalone")
            ),
        );
    }

    let collector = Arc::new(Mutex::new(collector));
    let reject_log = RejectLog::for_collector(Arc::clone(&collector), cfg.enable_event_log);
    let meter = match cfg.token_meter.clone().filter(|t| t.enabled) {
        None => None,
        Some(tm) => {
            let host = Arc::new(AgentMeterHost {
                collector: Arc::clone(&collector),
                reject_log: Arc::clone(&reject_log),
            });
            match Meter::new(tm, host, Arc::clone(&allowed_hosts), cfg.allow_lan) {
                Ok(m) => Some(m),
                Err(e) => {
                    // Monitoring keeps running without the meter; say so where it is seen.
                    let msg = format!("Token meter disabled: {e}");
                    eprintln!("[PortWatch Agent] {msg}");
                    collector.lock().unwrap().queue_host_event("TokenMeter", "warn", msg);
                    None
                }
            }
        }
    };
    if let Some(ref m) = meter {
        tokio::spawn(portwatch_meter::supervisor::run(Arc::clone(m), shutdown_rx.clone()));
    }

    let state = Arc::new(AgentAppState {
        actions: LocalActionManager::new(cfg.host_id.clone(), cfg.enable_event_log),
        cfg: cfg.clone(),
        boot_id,
        meter,
        collector,
        latest_snapshot: RwLock::new(initial_snap),
        local_deltas: Mutex::new(VecDeque::with_capacity(256)),
        push_ring: Mutex::new(DeltaRingBuffer::new(2000)),
        replay_verifier: ReplayVerifier::new(60, 2048),
        allowed_hosts: Arc::clone(&allowed_hosts),
        bound_urls: Arc::clone(&bound_urls),
        hub_connected: AtomicBool::new(false),
        last_ui_poll_ms: AtomicI64::new(now_unix_ms()),
        hub_client: ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(4))
            .max_idle_connections(1)
            .build(),
    });

    // Background telemetry + Hub push loop
    let bg_state = Arc::clone(&state);
    let mut bg_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let poll_dur = Duration::from_millis(bg_state.cfg.poll_ms.max(1000));
        let mut ticker = tokio::time::interval(poll_dur);
        let mut force_full_next = true; // full snapshot on the very first push
        let mut hub_watching = false;
        let mut last_full_ms: i64 = 0;
        let mut last_full_hash = String::new();
        let mut link = HubLink::default();

        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = bg_shutdown.changed() => { break; }
            }

            let now_ms = now_unix_ms();
            let has_hub = bg_state
                .cfg
                .hub_url
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let ui_recent = now_ms - bg_state.last_ui_poll_ms.load(Ordering::Relaxed) <= 15_000;

            // Idle-sleep optimization: 0% CPU when standalone and no browser is viewing
            if !has_hub && !ui_recent {
                continue;
            }

            let (mut snap, deltas) = {
                let mut col = bg_state.collector.lock().unwrap();
                col.collect(bg_state.hub_connected.load(Ordering::Relaxed))
            };
            if let Some(ref m) = bg_state.meter {
                snap.meta.token_meter = Some(m.status());
            }

            if !deltas.is_empty() {
                {
                    let mut loc = bg_state.local_deltas.lock().unwrap();
                    for d in deltas.iter().cloned() {
                        if loc.len() >= 250 {
                            loc.pop_back();
                        }
                        loc.push_front(d);
                    }
                }
                if has_hub {
                    bg_state.push_ring.lock().unwrap().push_all(deltas);
                }
            }

            let seq = snap
                .meta
                .ts as u64;
            *bg_state.latest_snapshot.write().unwrap() = snap.clone();

            if let Some(ref hub_url) = bg_state.cfg.hub_url {
                let hub_url = hub_url.trim().to_string();
                if !hub_url.is_empty() && !bg_state.cfg.shared_secret.is_empty() {
                    // Full snapshot only when it carries news: first push / hub asked, the
                    // change hash moved, a hub UI is watching this host, or the 60 s refresh.
                    // Backing off after failures: collect as usual, push later.
                    if !link.should_attempt(now_ms) {
                        continue;
                    }
                    let include_full = link.allow_full(now_ms)
                        && (force_full_next
                            || hub_watching
                            || snap.snapshot_hash != last_full_hash
                            || now_ms - last_full_ms >= FULL_SNAPSHOT_MAX_GAP_MS);
                    if include_full {
                        last_full_ms = now_ms;
                        last_full_hash = snap.snapshot_hash.clone();
                    }

                    let batch = bg_state.push_ring.lock().unwrap().pending(200);
                    let max_batch_seq = batch.last().map(|d| d.seq).unwrap_or(seq);
                    let payload = IngestPayload {
                        host_id: bg_state.cfg.host_id.clone(),
                        hostname: snap.meta.hostname.clone(),
                        boot_id: bg_state.boot_id.clone(),
                        seq: max_batch_seq,
                        tailscale_ip: snap.meta.tailscale_ip.clone(),
                        agent_port: bg_state.cfg.bind_port,
                        os_info: snap.meta.platform.clone(),
                        collector_mode: snap.meta.collector_source.clone(),
                        self_mem_mb: snap.meta.self_mem_mb,
                        snapshot_hash: snap.snapshot_hash.clone(),
                        deltas: batch,
                        full_snapshot: if include_full { Some(snap) } else { None },
                    };

                    let secret = bg_state.cfg.shared_secret.clone();
                    let client = bg_state.hub_client.clone();
                    let url_for_log = hub_url.clone();
                    let push_res = tokio::task::spawn_blocking(move || {
                        push_ingest_to_hub(&client, &hub_url, &secret, &payload)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        Err(PushFailure { reason: format!("push task failed: {e}"), too_large: false, body_bytes: 0 })
                    })
                    .and_then(|ack| {
                        if ack.ok {
                            Ok(ack)
                        } else {
                            Err(PushFailure { reason: "the hub answered but did not accept the push".into(), too_large: false, body_bytes: 0 })
                        }
                    });

                    let now_ms = now_unix_ms();
                    match push_res {
                        Ok(ack) => {
                            bg_state.hub_connected.store(true, Ordering::Relaxed);
                            bg_state.push_ring.lock().unwrap().ack_up_to(ack.ack_seq);
                            force_full_next = ack.need_full_snapshot;
                            hub_watching = ack.ui_watching;
                            if let Some(msg) = link.on_success(now_ms) {
                                eprintln!("[PortWatch Agent] {msg}");
                                let _ = write_windows_event("info", EVENT_ID_HUB_LINK, &msg);
                            }
                        }
                        Err(f) => {
                            bg_state.hub_connected.store(false, Ordering::Relaxed);
                            force_full_next = true;
                            hub_watching = false;
                            let poll = bg_state.cfg.poll_ms as i64;
                            if let Some(msg) = link.on_failure(now_ms, &f, poll, &url_for_log) {
                                eprintln!("[PortWatch Agent] {msg} ({} KB sent)", f.body_bytes / 1024);
                                let _ = write_windows_event("warn", EVENT_ID_HUB_LINK, &msg);
                            }
                        }
                    }
                }
            }
        }
    });

    let app = Router::new()
        .route("/", get(agent_index))
        .route("/index.html", get(agent_index))
        .route("/styles.css", get(agent_css))
        .route("/app.js", get(agent_js))
        .route("/api/health", get(agent_health))
        .route("/api/snapshot", get(agent_snapshot))
        .route("/api/events", get(agent_events))
        .route("/api/alerts", get(agent_alerts))
        .route("/api/audit", get(agent_audit))
        .route("/api/actions/challenge", post(agent_ui_challenge))
        .route("/api/actions/execute", post(agent_ui_execute))
        .route("/api/internal/actions/challenge", post(agent_internal_challenge))
        .route("/api/internal/actions/execute", post(agent_internal_execute))
        .with_state(Arc::clone(&state))
        .layer(axum::middleware::from_fn_with_state(reject_log, log_rejections));

    println!(
        "[PortWatch v2 Agent] PID {} listening on port {} (Tailscale + Localhost, 0 RTX VRAM)",
        std::process::id(),
        cfg.bind_port
    );

    bind_server_endpoints(
        cfg.bind_port,
        cfg.bind_host.as_deref(),
        cfg.tailscale_only,
        allowed_hosts,
        bound_urls,
        app,
        shutdown_rx,
    )
    .await
}

/// Why one push to the hub failed, in words fit for the Event Log.
#[derive(Debug, Clone)]
struct PushFailure {
    reason: String,
    /// The hub refused the body as too large (HTTP 413).
    too_large: bool,
    body_bytes: usize,
}

fn push_ingest_to_hub(
    client: &ureq::Agent,
    hub_base_url: &str,
    secret: &str,
    payload: &IngestPayload,
) -> Result<IngestAck, PushFailure> {
    let path = "/api/internal/ingest";
    let url = format!("{}{}", hub_base_url.trim_end_matches('/'), path);
    let fail = |reason: String, too_large: bool, body_bytes: usize| PushFailure { reason, too_large, body_bytes };
    let body = serde_json::to_vec(payload).map_err(|e| fail(format!("could not encode the snapshot: {e}"), false, 0))?;
    let n = body.len();
    let ts_sec = now_unix_ms() / 1000;
    let nonce = generate_hex_token(12);
    let sig = sign_hmac_request(secret, "POST", path, ts_sec, &nonce, &body);

    let resp = client
        .post(&url)
        .set("Content-Type", "application/json")
        .set(HEADER_PW_TS, &ts_sec.to_string())
        .set(HEADER_PW_NONCE, &nonce)
        .set(HEADER_PW_SIG, &sig)
        .send_bytes(&body);
    match resp {
        Ok(r) => r
            .into_json::<IngestAck>()
            .map_err(|e| fail(format!("the hub's reply could not be read: {e}"), false, n)),
        Err(ureq::Error::Status(code, r)) => {
            let detail: String = r.into_string().unwrap_or_default().chars().take(200).collect();
            let detail = detail.trim();
            let reason = match code {
                413 => format!(
                    "HTTP 413: the hub refused a {} KB snapshot as too large (its limit is 2 MB)",
                    n / 1024
                ),
                401 => format!("HTTP 401: the hub rejected the signature (check that shared_secret matches the hub's): {detail}"),
                _ if detail.is_empty() => format!("HTTP {code} from the hub"),
                _ => format!("HTTP {code} from the hub: {detail}"),
            };
            Err(fail(reason, code == 413, n))
        }
        Err(ureq::Error::Transport(t)) => Err(fail(format!("could not reach the hub: {t}"), false, n)),
    }
}

/// Tracks the agent's link to the hub: which failures are worth an Event Log entry, when to
/// try again, and whether full snapshots should be held back after the hub refused one as too
/// large. Kept free of I/O so it can be unit-tested.
#[derive(Debug, Default)]
struct HubLink {
    failing_since_ms: Option<i64>,
    failures: u32,
    last_reason: String,
    last_logged_ms: i64,
    next_attempt_ms: i64,
    skip_full_until_ms: i64,
}

const HUB_LINK_RELOG_MS: i64 = 30 * 60 * 1000;
const HUB_LINK_MAX_BACKOFF_MS: i64 = 60_000;
const HUB_LINK_SKIP_FULL_MS: i64 = 10 * 60 * 1000;

impl HubLink {
    fn should_attempt(&self, now_ms: i64) -> bool {
        now_ms >= self.next_attempt_ms
    }

    fn allow_full(&self, now_ms: i64) -> bool {
        now_ms >= self.skip_full_until_ms
    }

    /// Returns the message to log when this success ends a failing spell.
    fn on_success(&mut self, now_ms: i64) -> Option<String> {
        let since = self.failing_since_ms.take()?;
        let msg = format!(
            "Agent is reporting to the hub again after {} ({} failed attempt{}). Last error: {}",
            fmt_duration_ms(now_ms - since),
            self.failures,
            if self.failures == 1 { "" } else { "s" },
            self.last_reason
        );
        self.failures = 0;
        self.next_attempt_ms = 0;
        self.last_reason.clear();
        Some(msg)
    }

    /// Records a failure and schedules the next attempt. Returns the message to log, if any:
    /// on the first failure, when the reason changes, and every 30 minutes while it lasts.
    fn on_failure(&mut self, now_ms: i64, f: &PushFailure, poll_ms: i64, hub_url: &str) -> Option<String> {
        self.failures += 1;
        let first = self.failing_since_ms.is_none();
        let since = *self.failing_since_ms.get_or_insert(now_ms);
        let backoff = (poll_ms.max(1000) << (self.failures - 1).min(6)).min(HUB_LINK_MAX_BACKOFF_MS);
        self.next_attempt_ms = now_ms + backoff;
        if f.too_large {
            self.skip_full_until_ms = now_ms + HUB_LINK_SKIP_FULL_MS;
        }
        let changed = f.reason != self.last_reason;
        self.last_reason = f.reason.clone();
        if !(first || changed || now_ms - self.last_logged_ms >= HUB_LINK_RELOG_MS) {
            return None;
        }
        self.last_logged_ms = now_ms;
        let mut msg = if first {
            format!("Agent could not report to the hub at {hub_url}: {}.", f.reason)
        } else {
            format!(
                "Agent still cannot report to the hub at {hub_url} ({} failed attempts over {}): {}.",
                self.failures,
                fmt_duration_ms(now_ms - since),
                f.reason
            )
        };
        if f.too_large {
            msg.push_str(" Full snapshots are held back for 10 minutes so the host stays visible; check which service lists the most connections.");
        }
        msg.push_str(&format!(
            " Retrying in {} s. Logged again if the reason changes, every 30 minutes, and on recovery.",
            backoff / 1000
        ));
        Some(msg)
    }
}

fn fmt_duration_ms(ms: i64) -> String {
    let s = (ms / 1000).max(0);
    if s < 120 {
        format!("{s} s")
    } else if s < 7200 {
        format!("{} min", s / 60)
    } else {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    }
}

async fn agent_index(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_static_host_guard(&headers, &allowed) {
        return r;
    }
    static_resp("text/html; charset=utf-8", INDEX_HTML)
}

async fn agent_css(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_static_host_guard(&headers, &allowed) {
        return r;
    }
    static_resp("text/css; charset=utf-8", STYLES_CSS)
}

async fn agent_js(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_static_host_guard(&headers, &allowed) {
        return r;
    }
    static_resp("application/javascript; charset=utf-8", APP_JS)
}

async fn agent_health(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let snap = st.latest_snapshot.read().unwrap();
    let urls = st.bound_urls.read().unwrap().clone();
    json_resp(
        200,
        json!({
            "ok": true,
            "service": "PortWatch",
            "version": "2.2.0",
            "mode": "agent",
            "hostId": st.cfg.host_id,
            "pid": std::process::id(),
            "memMb": snap.meta.self_mem_mb,
            "collectorSource": snap.meta.collector_source,
            "etwActive": snap.meta.etw_active,
            "hubConnected": st.hub_connected.load(Ordering::Relaxed),
            "tailscaleIp": snap.meta.tailscale_ip,
            "boundEndpoints": urls,
            "gpuImpact": "none (native Rust CPU-only)"
        }),
    )
}

async fn agent_snapshot(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
    Query(q): Query<SnapshotQuery>,
) -> Response {
    let viewer_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    st.last_ui_poll_ms.store(now_unix_ms(), Ordering::Relaxed);
    let peer_name = st.collector.lock().unwrap().peer_name_for_ip(&viewer_ip);
    let respond = |snap: &Snapshot| {
        json_resp(200, attach_viewer(serde_json::to_value(snap).unwrap(), &viewer_ip, peer_name.clone(), "agent", &st.cfg.host_colors))
    };

    if q.refresh.as_deref() == Some("1") {
        let hub_ok = st.hub_connected.load(Ordering::Relaxed);
        let (snap, deltas) = st.collector.lock().unwrap().collect(hub_ok);
        if !deltas.is_empty() {
            let mut loc = st.local_deltas.lock().unwrap();
            for d in deltas.iter().cloned() {
                if loc.len() >= 250 {
                    loc.pop_back();
                }
                loc.push_front(d);
            }
            if st.cfg.hub_url.is_some() {
                st.push_ring.lock().unwrap().push_all(deltas);
            }
        }
        *st.latest_snapshot.write().unwrap() = snap.clone();
        return respond(&snap);
    }

    let snap = st.latest_snapshot.read().unwrap().clone();
    respond(&snap)
}

async fn agent_events(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let search_low = q.search.unwrap_or_default().to_ascii_lowercase();
    let list: Vec<DeltaEvent> = st
        .local_deltas
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            q.event_type
                .as_ref()
                .filter(|t| !t.is_empty())
                .map(|t| &e.event_type == t)
                .unwrap_or(true)
                && (search_low.is_empty()
                    || e.summary.to_ascii_lowercase().contains(&search_low))
        })
        .cloned()
        .collect();
    json_resp(200, json!({ "events": list }))
}

async fn agent_alerts(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    json_resp(200, json!({ "alerts": [], "unackedCount": 0 }))
}

async fn agent_audit(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    json_resp(200, json!({ "entries": st.actions.list_local_audit() }))
}

async fn agent_ui_challenge(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
    Json(req): Json<ChallengeRequest>,
) -> Response {
    let client_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let hub_ok = st.hub_connected.load(Ordering::Relaxed);
    let mut col = st.collector.lock().unwrap();
    match st.actions.issue_challenge(&mut col, hub_ok, &client_ip, &req) {
        Ok((resp, _)) => json_resp(200, serde_json::to_value(resp).unwrap()),
        Err((code, msg, _)) => json_resp(code, json!({ "error": msg })),
    }
}

async fn agent_ui_execute(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    headers: HeaderMap,
    Json(req): Json<ExecuteRequest>,
) -> Response {
    let client_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let hub_ok = st.hub_connected.load(Ordering::Relaxed);
    let res = {
        let mut col = st.collector.lock().unwrap();
        st.actions.execute_challenge(&mut col, hub_ok, &client_ip, &req)
    };
    match res {
        Ok((exec_resp, _, deltas)) => {
            if let Some(ref snap) = exec_resp.snapshot {
                *st.latest_snapshot.write().unwrap() = snap.clone();
            }
            if !deltas.is_empty() && st.cfg.hub_url.is_some() {
                st.push_ring.lock().unwrap().push_all(deltas);
            }
            json_resp(200, serde_json::to_value(exec_resp).unwrap())
        }
        Err((code, msg, _)) => json_resp(code, json!({ "ok": false, "error": msg })),
    }
}

fn verify_agent_internal_hmac(
    st: &AgentAppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<String, Response> {
    let ts = headers
        .get(HEADER_PW_TS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let nonce = headers
        .get(HEADER_PW_NONCE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get(HEADER_PW_SIG)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now_sec = now_unix_ms() / 1000;
    st.replay_verifier
        .verify(&st.cfg.shared_secret, method.as_str(), path, ts, nonce, sig, body, now_sec)
        .map_err(|msg| reject(401, "bad or replayed HMAC signature", Some(msg.to_string()), json!({ "error": msg })))?;

    let viewer_ip = headers
        .get("x-pw-viewer-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("hub")
        .to_string();
    Ok(viewer_ip)
}

async fn agent_internal_challenge(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let viewer_ip = match verify_agent_internal_hmac(
        &st,
        &method,
        "/api/internal/actions/challenge",
        &headers,
        &body,
    ) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<ChallengeRequest>(&body) else {
        return json_resp(400, json!({ "error": "Invalid JSON body" }));
    };
    let hub_ok = st.hub_connected.load(Ordering::Relaxed);
    let mut col = st.collector.lock().unwrap();
    match st.actions.issue_challenge(&mut col, hub_ok, &viewer_ip, &req) {
        Ok((resp, _)) => json_resp(200, serde_json::to_value(resp).unwrap()),
        Err((code, msg, _)) => json_resp(code, json!({ "error": msg })),
    }
}

async fn agent_internal_execute(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<AgentAppState>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let viewer_ip = match verify_agent_internal_hmac(
        &st,
        &method,
        "/api/internal/actions/execute",
        &headers,
        &body,
    ) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let Ok(req) = serde_json::from_slice::<ExecuteRequest>(&body) else {
        return json_resp(400, json!({ "error": "Invalid JSON body" }));
    };
    let hub_ok = st.hub_connected.load(Ordering::Relaxed);
    let res = {
        let mut col = st.collector.lock().unwrap();
        st.actions.execute_challenge(&mut col, hub_ok, &viewer_ip, &req)
    };
    match res {
        Ok((exec_resp, _, deltas)) => {
            if let Some(ref snap) = exec_resp.snapshot {
                *st.latest_snapshot.write().unwrap() = snap.clone();
            }
            if !deltas.is_empty() && st.cfg.hub_url.is_some() {
                st.push_ring.lock().unwrap().push_all(deltas);
            }
            json_resp(200, serde_json::to_value(exec_resp).unwrap())
        }
        Err((code, msg, _)) => json_resp(code, json!({ "ok": false, "error": msg })),
    }
}

// ============================================================================
// HUB SERVER (central machine, :9430)
// ============================================================================

struct HubAppState {
    cfg: HubConfig,
    hub: Arc<HubService>,
    local_collector: Arc<Mutex<WinCollector>>,
    local_actions: LocalActionManager,
    allowed_hosts: Arc<RwLock<Vec<String>>>,
    bound_urls: Arc<RwLock<Vec<String>>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostQuery {
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AckAlertBody {
    id: Option<i64>,
    all: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustPortBody {
    host_id: String,
    port: u16,
    process_name: String,
}

async fn run_hub_server(
    cfg: HubConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let hub = Arc::new(HubService::new(
        cfg.host_id.clone(),
        Path::new(&cfg.db_path),
        cfg.shared_secret.clone(),
        cfg.heartbeat_timeout_sec,
        cfg.auto_trust_initial_ports,
        &cfg.watched_processes,
        cfg.enable_event_log,
    )?);

    let mut local_collector = WinCollector::new(WinCollectorOptions {
        host_id: cfg.host_id.clone(),
        mode: "hub".to_string(),
        poll_interval_ms: cfg.poll_ms,
        watched_processes: cfg.watched_processes.clone(),
        enable_etw: cfg.enable_etw,
        watched_jobs: cfg.watched_jobs.clone(),
        ssh_keys: cfg.ssh_keys.clone(),
    });

    local_collector.set_log_info(log_info_for(
        "hub.toml",
        vec![("History, alerts and audit database (SQLite)", cfg.db_path.clone())],
    ));
    let (initial_snap, initial_deltas) = local_collector.collect(true);
    let ts_ip = initial_snap.meta.tailscale_ip.clone();
    let allowed_hosts = Arc::new(RwLock::new(build_initial_allowed_hosts(
        &cfg.host_id,
        ts_ip.as_deref(),
    )));
    if let Some(ref ts_self) = initial_snap.meta.tailscale_self {
        if !ts_self.dns_name.is_empty() {
            allowed_hosts
                .write()
                .unwrap()
                .push(ts_self.dns_name.to_ascii_lowercase());
        }
    }
    hub.ingest_local(initial_snap, initial_deltas);

    if cfg.enable_event_log {
        let _ = write_windows_event(
            "info",
            EVENT_ID_SERVICE_LIFECYCLE,
            &format!(
                "PortWatch v2 Hub starting on {} (port {}, db={})",
                cfg.host_id, cfg.bind_port, cfg.db_path
            ),
        );
    }

    let bound_urls = Arc::new(RwLock::new(Vec::new()));
    let local_collector = Arc::new(Mutex::new(local_collector));
    let reject_log = RejectLog::for_collector(Arc::clone(&local_collector), cfg.enable_event_log);
    let state = Arc::new(HubAppState {
        local_actions: LocalActionManager::new(cfg.host_id.clone(), cfg.enable_event_log),
        cfg: cfg.clone(),
        hub: Arc::clone(&hub),
        local_collector,
        allowed_hosts: Arc::clone(&allowed_hosts),
        bound_urls: Arc::clone(&bound_urls),
    });

    // Background local collector + heartbeat monitor + daily DB retention
    let bg_state = Arc::clone(&state);
    let mut bg_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(bg_state.cfg.poll_ms.max(1000)));
        let mut ticks: u64 = 0;
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = bg_shutdown.changed() => { break; }
            }
            ticks += 1;
            let (snap, deltas) = bg_state.local_collector.lock().unwrap().collect(true);
            bg_state.hub.ingest_local(snap, deltas);
            bg_state.hub.check_heartbeats();

            if ticks % 1200 == 0 {
                let _ = bg_state
                    .hub
                    .db
                    .prune_older_than_days(bg_state.cfg.retention_days, now_unix_ms());
            }
        }
    });

    let app = Router::new()
        .route("/", get(hub_index))
        .route("/index.html", get(hub_index))
        .route("/styles.css", get(hub_css))
        .route("/app.js", get(hub_js))
        .route("/api/health", get(hub_health))
        .route("/api/hosts", get(hub_hosts))
        .route("/api/snapshot", get(hub_snapshot))
        .route("/api/events", get(hub_events))
        .route("/api/alerts", get(hub_alerts))
        .route("/api/alerts/ack", post(hub_ack_alert))
        .route("/api/baseline/trust", post(hub_trust_port))
        .route("/api/audit", get(hub_audit))
        .route("/api/actions/challenge", post(hub_challenge))
        .route("/api/actions/execute", post(hub_execute))
        .route("/api/internal/ingest", post(hub_internal_ingest))
        .route("/api/token-meter/hosts", get(hub_meter_hosts))
        .route("/api/token-meter/summary", get(hub_meter_summary))
        .route("/api/token-meter/runs", get(hub_meter_runs))
        .with_state(Arc::clone(&state))
        .layer(axum::middleware::from_fn_with_state(reject_log, log_rejections));

    println!(
        "[PortWatch v2 Hub] PID {} listening on port {} (DB: {})",
        std::process::id(),
        cfg.bind_port,
        cfg.db_path
    );

    bind_server_endpoints(
        cfg.bind_port,
        cfg.bind_host.as_deref(),
        cfg.tailscale_only,
        allowed_hosts,
        bound_urls,
        app,
        shutdown_rx,
    )
    .await
}

// ----------------------------------------------------------------------------
// Token meter panel: the hub finds meters from agent snapshots (`meta.tokenMeter`) and fetches
// their `/meter/*` JSON server-side, so the browser only ever talks to the hub. The address is
// the one the hub itself observed for the agent's HMAC-verified pushes (never a self-reported
// one), parsed as IPv4 in 100.64.0.0/10; paths are fixed, redirects are not followed and the
// response body is capped.
// ----------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MeterQuery {
    host: Option<String>,
    mode: Option<String>,
    limit: Option<u32>,
}

const METER_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// The Tailscale IPv4 in a hub-recorded `http://<ip>:<port>` agent URL.
fn observed_tailnet_ipv4(agent_url: &str) -> Option<std::net::Ipv4Addr> {
    let hostport = agent_url.strip_prefix("http://")?;
    let (host, _) = hostport.rsplit_once(':')?;
    let ip: std::net::Ipv4Addr = strip_v6_mapped(host).parse().ok()?;
    let o = ip.octets();
    (o[0] == 100 && (o[1] & 0xC0) == 64).then_some(ip)
}

/// (host_id, meter address, status) for every online remote host reporting a listening meter.
fn meter_targets(st: &HubAppState) -> Vec<(String, std::net::SocketAddrV4, TokenMeterStatus)> {
    let mut out = Vec::new();
    for h in st.hub.list_hosts() {
        if !h.online || h.is_local {
            continue;
        }
        let Some(ip) = h.agent_url.as_deref().and_then(observed_tailnet_ipv4) else { continue };
        let Some(snap) = st.hub.get_host_snapshot(Some(&h.host_id)) else { continue };
        let Some(tm) = snap.meta.token_meter else { continue };
        if let (true, Some(port)) = (tm.listening, tm.port) {
            out.push((h.host_id.clone(), std::net::SocketAddrV4::new(ip, port), tm));
        }
    }
    out
}

fn hub_meter_guard(st: &HubAppState, peer: SocketAddr, headers: &HeaderMap) -> Result<(), Response> {
    check_client_ip_allowed(peer, st.cfg.allow_lan)?;
    let allowed = st.allowed_hosts.read().unwrap().clone();
    check_browser_api_guard(headers, &allowed)
}

async fn hub_meter_hosts(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = hub_meter_guard(&st, peer, &headers) {
        return r;
    }
    let meters: Vec<Value> = meter_targets(&st)
        .into_iter()
        .map(|(host_id, _, status)| json!({ "hostId": host_id, "status": status }))
        .collect();
    json_resp(200, json!({ "meters": meters }))
}

/// GETs `http://<meter>/<path_and_query>` for `host` and relays the JSON.
async fn hub_meter_fetch(st: &HubAppState, host: Option<&str>, path_and_query: String) -> Response {
    let targets = meter_targets(st);
    let target = match host {
        Some(h) => targets.into_iter().find(|(id, _, _)| id.eq_ignore_ascii_case(h)),
        None => targets.into_iter().next(),
    };
    let Some((_, addr, _)) = target else {
        return reject(
            404,
            "unknown token-meter host",
            host.map(String::from),
            json!({ "error": "No token meter is reported for that host." }),
        );
    };
    let url = format!("http://{addr}{path_and_query}");
    let res = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let resp = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .redirects(0)
            .build()
            .get(&url)
            .call()
            .ok()?;
        if resp.status() != 200 {
            return None;
        }
        serde_json::from_reader::<_, Value>(resp.into_reader().take(METER_MAX_RESPONSE_BYTES)).ok()
    })
    .await
    .ok()
    .flatten();
    match res {
        Some(v) => json_resp(200, v),
        None => json_resp(502, json!({ "error": "Token meter did not answer." })),
    }
}

async fn hub_meter_summary(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<MeterQuery>,
) -> Response {
    if let Err(r) = hub_meter_guard(&st, peer, &headers) {
        return r;
    }
    let mode = if q.mode.as_deref() == Some("historical") { "historical" } else { "current" };
    hub_meter_fetch(&st, q.host.as_deref(), format!("/meter/summary?mode={mode}")).await
}

async fn hub_meter_runs(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<MeterQuery>,
) -> Response {
    if let Err(r) = hub_meter_guard(&st, peer, &headers) {
        return r;
    }
    let limit = q.limit.unwrap_or(25).clamp(1, 200);
    hub_meter_fetch(&st, q.host.as_deref(), format!("/meter/runs?limit={limit}")).await
}

async fn hub_index(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_static_host_guard(&headers, &allowed) {
        return r;
    }
    static_resp("text/html; charset=utf-8", INDEX_HTML)
}

async fn hub_css(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_static_host_guard(&headers, &allowed) {
        return r;
    }
    static_resp("text/css; charset=utf-8", STYLES_CSS)
}

async fn hub_js(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_static_host_guard(&headers, &allowed) {
        return r;
    }
    static_resp("application/javascript; charset=utf-8", APP_JS)
}

async fn hub_health(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let hosts = st.hub.list_hosts();
    let urls = st.bound_urls.read().unwrap().clone();
    json_resp(
        200,
        json!({
            "ok": true,
            "service": "PortWatch",
            "version": "2.2.0",
            "mode": "hub",
            "hostId": st.cfg.host_id,
            "pid": std::process::id(),
            "enrolledHosts": hosts.len(),
            "unackedAlerts": st.hub.db.unacked_alert_count(),
            "boundEndpoints": urls,
        }),
    )
}

async fn hub_hosts(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    json_resp(
        200,
        json!({
            "hosts": st.hub.list_hosts(),
            "unackedAlerts": st.hub.db.unacked_alert_count(),
        }),
    )
}

async fn hub_snapshot(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<SnapshotQuery>,
) -> Response {
    let viewer_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }

    if q.refresh.as_deref() == Some("1")
        && (q.host.is_none() || q.host.as_deref() == Some(st.cfg.host_id.as_str()))
    {
        let (snap, deltas) = st.local_collector.lock().unwrap().collect(true);
        st.hub.ingest_local(snap, deltas);
    }
    let peer_name = st.local_collector.lock().unwrap().peer_name_for_ip(&viewer_ip);

    let snap_opt = st.hub.get_host_snapshot(q.host.as_deref());
    if let Some(ref s) = snap_opt {
        st.hub.note_ui_view(&s.meta.host_id);
    }
    match snap_opt {
        Some(snap) => json_resp(
            200,
            attach_viewer(serde_json::to_value(snap).unwrap(), &viewer_ip, peer_name, "hub", &st.cfg.host_colors),
        ),
        None => {
            let body = json!({ "error": "Requested host snapshot not available yet." });
            match q.host.as_deref().filter(|h| !h.is_empty()) {
                // An enrolled host without a snapshot yet is normal; an unknown name is logged.
                Some(h) if !st.hub.list_hosts().iter().any(|x| x.host_id == h) => {
                    reject(404, "unknown host", Some(h.to_string()), body)
                }
                _ => json_resp(404, body),
            }
        }
    }
}

async fn hub_events(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let host_f = q.host.as_deref().filter(|s| !s.is_empty());
    let type_f = q.event_type.as_deref().filter(|s| !s.is_empty());
    let search_f = q.search.as_deref().filter(|s| !s.is_empty());
    let events = st
        .hub
        .db
        .list_deltas(host_f, type_f, search_f, 200)
        .unwrap_or_default();
    json_resp(200, json!({ "events": events }))
}

async fn hub_alerts(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let alerts = st.hub.db.list_alerts(false, 150).unwrap_or_default();
    let unacked = st.hub.db.unacked_alert_count();
    json_resp(200, json!({ "alerts": alerts, "unackedCount": unacked }))
}

async fn hub_ack_alert(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Json(body): Json<AckAlertBody>,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    if body.all == Some(true) {
        let _ = st.hub.db.acknowledge_all_alerts();
    } else if let Some(id) = body.id {
        let _ = st.hub.db.acknowledge_alert(id);
    }
    json_resp(200, json!({ "ok": true, "unackedCount": st.hub.db.unacked_alert_count() }))
}

async fn hub_trust_port(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Json(body): Json<TrustPortBody>,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    match st
        .hub
        .db
        .trust_port(&body.host_id, body.port, &body.process_name, now_unix_ms())
    {
        Ok(()) => json_resp(200, json!({ "ok": true })),
        Err(e) => json_resp(500, json!({ "error": e })),
    }
}

async fn hub_audit(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<HostQuery>,
) -> Response {
    if let Err(r) = check_client_ip_allowed(peer, st.cfg.allow_lan) {
        return r;
    }
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }
    let entries = st
        .hub
        .db
        .list_audit(q.host.as_deref().filter(|s| !s.is_empty()), 200)
        .unwrap_or_default();
    json_resp(200, json!({ "entries": entries }))
}

async fn hub_challenge(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<HostQuery>,
    Json(req): Json<ChallengeRequest>,
) -> Response {
    let viewer_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }

    let target_host = q
        .host
        .unwrap_or_else(|| st.cfg.host_id.clone());

    if target_host.eq_ignore_ascii_case(&st.cfg.host_id) {
        let mut col = st.local_collector.lock().unwrap();
        match st.local_actions.issue_challenge(&mut col, true, &viewer_ip, &req) {
            Ok((resp, aud)) => {
                let _ = st.hub.db.insert_audit(&aud);
                json_resp(200, serde_json::to_value(resp).unwrap())
            }
            Err((code, msg, aud_opt)) => {
                if let Some(aud) = aud_opt {
                    let _ = st.hub.db.insert_audit(&aud);
                }
                json_resp(code, json!({ "error": msg }))
            }
        }
    } else {
        let Some(agent_url) = st.hub.get_remote_agent_url(&target_host) else {
            return reject(
                404,
                "action for unknown or disconnected host",
                Some(target_host.clone()),
                json!({ "error": format!("Remote host '{target_host}' is not connected.") }),
            );
        };
        let hub_clone = Arc::clone(&st.hub);
        let viewer_clone = viewer_ip.clone();
        let req_clone = req.clone();
        let res = tokio::task::spawn_blocking(move || {
            hub_clone.proxy_challenge_to_agent(&agent_url, &viewer_clone, &req_clone)
        })
        .await
        .unwrap();

        match res {
            Ok(resp) => {
                let _ = st.hub.db.insert_audit(&AuditEntry {
                    id: generate_hex_token(6),
                    ts: now_unix_ms(),
                    host_id: target_host,
                    client_ip: viewer_ip,
                    event_type: "challenge-issued".to_string(),
                    action: Some(resp.action.clone()),
                    pid: Some(resp.target.pid),
                    process_name: Some(resp.target.process_name.clone()),
                    ports: resp.target.ports.iter().map(|p| p.port).collect(),
                    ok: None,
                    detail: "Remote challenge issued via Hub".to_string(),
                });
                json_resp(200, serde_json::to_value(resp).unwrap())
            }
            Err((code, msg)) => json_resp(code, json!({ "error": msg })),
        }
    }
}

async fn hub_execute(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    headers: HeaderMap,
    Query(q): Query<HostQuery>,
    Json(req): Json<ExecuteRequest>,
) -> Response {
    let viewer_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };
    let allowed = st.allowed_hosts.read().unwrap().clone();
    if let Err(r) = check_browser_api_guard(&headers, &allowed) {
        return r;
    }

    let target_host = q
        .host
        .unwrap_or_else(|| st.cfg.host_id.clone());

    if target_host.eq_ignore_ascii_case(&st.cfg.host_id) {
        let res = {
            let mut col = st.local_collector.lock().unwrap();
            st.local_actions.execute_challenge(&mut col, true, &viewer_ip, &req)
        };
        match res {
            Ok((exec_resp, aud, deltas)) => {
                let _ = st.hub.db.insert_audit(&aud);
                if let Some(ref snap) = exec_resp.snapshot {
                    st.hub.ingest_local(snap.clone(), deltas);
                }
                json_resp(200, serde_json::to_value(exec_resp).unwrap())
            }
            Err((code, msg, aud_opt)) => {
                if let Some(aud) = aud_opt {
                    let _ = st.hub.db.insert_audit(&aud);
                }
                json_resp(code, json!({ "ok": false, "error": msg }))
            }
        }
    } else {
        let Some(agent_url) = st.hub.get_remote_agent_url(&target_host) else {
            return reject(
                404,
                "action for unknown or disconnected host",
                Some(target_host.clone()),
                json!({ "error": format!("Remote host '{target_host}' is not connected.") }),
            );
        };
        let hub_clone = Arc::clone(&st.hub);
        let target_clone = target_host.clone();
        let viewer_clone = viewer_ip.clone();
        let req_clone = req.clone();
        let res = tokio::task::spawn_blocking(move || {
            hub_clone.proxy_execute_to_agent(&target_clone, &agent_url, &viewer_clone, &req_clone)
        })
        .await
        .unwrap();

        match res {
            Ok(exec_resp) => {
                let _ = st.hub.db.insert_audit(&AuditEntry {
                    id: generate_hex_token(6),
                    ts: now_unix_ms(),
                    host_id: target_host.clone(),
                    client_ip: viewer_ip.clone(),
                    event_type: "action-executed".to_string(),
                    action: Some(exec_resp.action.clone()),
                    pid: Some(exec_resp.pid),
                    process_name: Some(exec_resp.process_name.clone()),
                    ports: vec![],
                    ok: Some(exec_resp.ok),
                    detail: exec_resp.message.clone(),
                });
                let _ = st.hub.alerts.emit_alert(
                    &st.hub.db,
                    now_unix_ms(),
                    &target_host,
                    "process_killed",
                    "info",
                    None,
                    Some(&exec_resp.process_name),
                    &format!(
                        "[{}] Process {} (PID {}) terminated via Hub by {}",
                        target_host, exec_resp.process_name, exec_resp.pid, viewer_ip
                    ),
                    &exec_resp.message,
                );
                json_resp(200, serde_json::to_value(exec_resp).unwrap())
            }
            Err((code, msg)) => json_resp(code, json!({ "ok": false, "error": msg })),
        }
    }
}

async fn hub_internal_ingest(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(st): State<Arc<HubAppState>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let peer_ip = match check_client_ip_allowed(peer, st.cfg.allow_lan) {
        Ok(ip) => ip,
        Err(r) => return r,
    };

    let ts = headers
        .get(HEADER_PW_TS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let nonce = headers
        .get(HEADER_PW_NONCE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get(HEADER_PW_SIG)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now_sec = now_unix_ms() / 1000;

    if let Err(msg) = st.hub.replay_verifier.verify(
        &st.cfg.shared_secret,
        method.as_str(),
        "/api/internal/ingest",
        ts,
        nonce,
        sig,
        &body,
        now_sec,
    ) {
        return reject(401, "bad or replayed HMAC signature", Some(msg.to_string()), json!({ "error": msg }));
    }

    let Ok(payload) = serde_json::from_slice::<IngestPayload>(&body) else {
        return json_resp(400, json!({ "error": "Malformed IngestPayload JSON" }));
    };

    let ack = st.hub.ingest_remote(payload, &peer_ip);
    json_resp(200, serde_json::to_value(ack).unwrap())
}

#[cfg(test)]
mod reject_log_tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guard_rejections_are_logged_once_per_window() {
        let got: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        let log = Arc::new(RejectLog {
            limiter: Mutex::new(RejectLimiter::default()),
            peer_name: Box::new(|_| Some("host-a".into())),
            sink: Box::new(move |m| sink.lock().unwrap().push(m)),
        });
        let allowed = vec!["127.0.0.1".to_string()];
        let app = Router::new()
            .route(
                "/guarded",
                get(move |headers: HeaderMap| {
                    let allowed = allowed.clone();
                    async move {
                        match check_static_host_guard(&headers, &allowed) {
                            Err(r) => r,
                            Ok(()) => json_resp(200, json!({ "ok": true })),
                        }
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(Arc::clone(&log), log_rejections));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
        let codes = tokio::task::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new().build();
            let mut codes = Vec::new();
            for host in ["evil.example", "evil.example", "evil.example", "127.0.0.1"] {
                let r = agent.get(&format!("http://{addr}/guarded?token=SECRET")).set("Host", host).call();
                codes.push(match r {
                    Ok(resp) => resp.status(),
                    Err(ureq::Error::Status(c, _)) => c,
                    Err(_) => 0,
                });
            }
            codes
        })
        .await
        .unwrap();
        assert_eq!(codes, vec![403, 403, 403, 200]);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let lines = got.lock().unwrap().clone();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("Rejected GET /guarded from 127.0.0.1 (host-a) (Host: evil.example): Host header not allowed"), "{}", lines[0]);
        assert!(!lines[0].contains("SECRET"));
    }
}

#[cfg(test)]
mod meter_target_tests {
    use super::observed_tailnet_ipv4;

    #[test]
    fn only_tailnet_ipv4_from_observed_url() {
        assert_eq!(observed_tailnet_ipv4("http://100.64.0.7:9422").map(|i| i.to_string()), Some("100.64.0.7".into()));
        assert_eq!(observed_tailnet_ipv4("http://100.127.255.1:9422").map(|i| i.to_string()), Some("100.127.255.1".into()));
        assert!(observed_tailnet_ipv4("http://100.128.0.1:9422").is_none());
        assert!(observed_tailnet_ipv4("http://127.0.0.1:9422").is_none());
        assert!(observed_tailnet_ipv4("http://169.254.169.254:80").is_none());
        assert!(observed_tailnet_ipv4("http://100.64.0.7@evil.example:9422").is_none());
        assert!(observed_tailnet_ipv4("https://100.64.0.7:9422").is_none());
    }
}

#[cfg(test)]
mod hub_link_tests {
    use super::*;

    fn fail(reason: &str, too_large: bool) -> PushFailure {
        PushFailure { reason: reason.into(), too_large, body_bytes: 4_000_000 }
    }

    #[test]
    fn logs_first_failure_then_only_on_change_or_every_30_min() {
        let mut l = HubLink::default();
        let t0 = 1_000_000;
        let m = l.on_failure(t0, &fail("could not reach the hub", false), 2000, "http://hub:9430");
        assert!(m.unwrap().starts_with("Agent could not report to the hub at http://hub:9430"));
        assert!(l.on_failure(t0 + 5_000, &fail("could not reach the hub", false), 2000, "u").is_none());
        let changed = l.on_failure(t0 + 9_000, &fail("HTTP 500 from the hub", false), 2000, "u").unwrap();
        assert!(changed.contains("still cannot report") && changed.contains("3 failed attempts"));
        assert!(l.on_failure(t0 + 60_000, &fail("HTTP 500 from the hub", false), 2000, "u").is_none());
        assert!(l.on_failure(t0 + 9_000 + HUB_LINK_RELOG_MS, &fail("HTTP 500 from the hub", false), 2000, "u").is_some());
        let rec = l.on_success(t0 + 9_000 + HUB_LINK_RELOG_MS + 1_000).unwrap();
        assert!(rec.contains("again after 30 min (5 failed attempts)") && rec.contains("HTTP 500"));
        assert!(l.on_success(t0 + HUB_LINK_RELOG_MS * 2).is_none(), "a steady link logs nothing");
    }

    #[test]
    fn backs_off_exponentially_to_a_minute_and_resets_on_success() {
        let mut l = HubLink::default();
        let mut gaps = Vec::new();
        for i in 0..9 {
            let now = i * 100_000;
            l.on_failure(now, &fail("x", false), 2000, "u");
            gaps.push(l.next_attempt_ms - now);
        }
        assert_eq!(&gaps[..7], &[2000, 4000, 8000, 16000, 32000, 60000, 60000]);
        assert!(!l.should_attempt(800_000 + 59_999) && l.should_attempt(800_000 + 60_000));
        l.on_success(900_000);
        assert!(l.should_attempt(900_000));
    }

    #[test]
    fn too_large_holds_back_full_snapshots_for_ten_minutes() {
        let mut l = HubLink::default();
        assert!(l.allow_full(0));
        let m = l.on_failure(1_000, &fail("HTTP 413", true), 2000, "u").unwrap();
        assert!(m.contains("held back for 10 minutes"));
        assert!(!l.allow_full(1_000 + HUB_LINK_SKIP_FULL_MS - 1));
        assert!(l.allow_full(1_000 + HUB_LINK_SKIP_FULL_MS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn end_to_end_hub_agent_sync_security_and_proxied_double_verification() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let secret = "e2e-shared-hmac-secret-0123456789abcdef".to_string();
            let temp_db = std::env::temp_dir().join(format!("pw_e2e_{}.db", generate_hex_token(6)));

            // Bind ephemeral ports for Hub and Agent
            let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hub_port = hub_listener.local_addr().unwrap().port();
            let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let agent_port = agent_listener.local_addr().unwrap().port();
            drop(hub_listener);
            drop(agent_listener);

            let hub_cfg = HubConfig {
                host_id: "TestHub".into(),
                bind_port: hub_port,
                bind_host: Some("127.0.0.1".into()),
                tailscale_only: false,
                allow_lan: false,
                poll_ms: 1000,
                db_path: temp_db.to_string_lossy().to_string(),
                retention_days: 7,
                shared_secret: secret.clone(),
                heartbeat_timeout_sec: 30,
                auto_trust_initial_ports: true,
                watched_processes: vec!["llama.exe".into()],
                enable_etw: false,
                enable_event_log: false,
                host_colors: Default::default(),
                watched_jobs: Vec::new(),
                ssh_keys: Default::default(),
            };

            let agent_cfg = AgentConfig {
                host_id: "TestAgent".into(),
                bind_port: agent_port,
                bind_host: Some("127.0.0.1".into()),
                tailscale_only: false,
                allow_lan: false,
                poll_ms: 1000,
                hub_url: Some(format!("http://127.0.0.1:{hub_port}")),
                shared_secret: secret.clone(),
                watched_processes: vec!["llama.exe".into()],
                enable_etw: false,
                enable_event_log: false,
                host_colors: Default::default(),
                token_meter: None,
                watched_jobs: Vec::new(),
                ssh_keys: Default::default(),
            };

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let rx_hub = shutdown_rx.clone();
            let rx_agent = shutdown_rx.clone();

            tokio::spawn(async move {
                let _ = run_hub_server(hub_cfg, rx_hub).await;
            });
            tokio::spawn(async move {
                let _ = run_agent_server(agent_cfg, rx_agent).await;
            });

            // Wait for startup and initial agent->hub push
            tokio::time::sleep(Duration::from_millis(1600)).await;

            // Spawn a harmless dummy child process listening on an ephemeral port via powershell/python/node so it appears as a listening service!
            let mut dummy = Command::new("node.exe")
                .args([
                    "-e",
                    "require('http').createServer(()=>{}).listen(0, '127.0.0.1'); setTimeout(()=>{}, 30000);",
                ])
                .spawn()
                .expect("spawn dummy node listener");
            let dummy_pid = dummy.id();

            tokio::time::sleep(Duration::from_millis(1500)).await;

            let hub_base = format!("http://127.0.0.1:{hub_port}");

            let blocking_checks = tokio::task::spawn_blocking(move || {
                let client = ureq::Agent::new();

                // 1. DNS-rebinding Host header must return 403
                let bad_host = client
                    .get(&format!("{hub_base}/api/health"))
                    .set("Host", "evil.example")
                    .set("X-PortWatch-UI", "1")
                    .call();
                assert!(matches!(bad_host, Err(ureq::Error::Status(403, _))));

                // 2. Missing X-PortWatch-UI header must return 403
                let no_ui_hdr = client.get(&format!("{hub_base}/api/health")).call();
                assert!(matches!(no_ui_hdr, Err(ureq::Error::Status(403, _))));

                // 3. Valid /api/hosts must include TestAgent online
                let hosts_val: Value = client
                    .get(&format!("{hub_base}/api/hosts"))
                    .set("X-PortWatch-UI", "1")
                    .call()
                    .unwrap()
                    .into_json()
                    .unwrap();
                let hosts = hosts_val["hosts"].as_array().unwrap();
                assert!(hosts.iter().any(|h| h["hostId"] == "TestAgent" && h["online"] == true));

                // 4. Protected self PID challenge via Hub proxy must return 403
                let self_ch = client
                    .post(&format!("{hub_base}/api/actions/challenge?host=TestAgent"))
                    .set("X-PortWatch-UI", "1")
                    .send_json(json!({ "action": "stop", "pid": std::process::id() }));
                assert!(matches!(self_ch, Err(ureq::Error::Status(403, _))));

                // 4b. close-conn refusals via Hub -> Agent: unknown tuple 404, IPv6 400.
                let close = |lip: &str, rip: &str| {
                    client
                        .post(&format!("{hub_base}/api/actions/challenge?host=TestAgent"))
                        .set("X-PortWatch-UI", "1")
                        .send_json(json!({ "action": "close-conn", "pid": 0, "conn": {
                            "localIp": lip, "localPort": 1, "remoteIp": rip, "remotePort": 1 } }))
                };
                assert!(matches!(close("127.0.0.1", "127.0.0.1"), Err(ureq::Error::Status(404, _))));
                assert!(matches!(close("::1", "::1"), Err(ureq::Error::Status(400, _))));

                // 5. Challenge dummy child PID via Hub -> Agent signed proxy
                let ch: ChallengeResponse = client
                    .post(&format!("{hub_base}/api/actions/challenge?host=TestAgent"))
                    .set("X-PortWatch-UI", "1")
                    .send_json(json!({
                        "action": "kill-tree",
                        "pid": dummy_pid,
                        "processName": "node.exe"
                    }))
                    .unwrap()
                    .into_json()
                    .unwrap();
                assert_eq!(ch.confirm_code.len(), 4);
                assert_eq!(ch.target.pid, dummy_pid);

                // 6. Wrong code rejected with 400
                let bad_exec = client
                    .post(&format!("{hub_base}/api/actions/execute?host=TestAgent"))
                    .set("X-PortWatch-UI", "1")
                    .send_json(json!({
                        "challengeId": ch.challenge_id,
                        "checkboxConfirmed": true,
                        "typedConfirmation": "ZZZZ"
                    }));
                assert!(matches!(bad_exec, Err(ureq::Error::Status(400, _))));

                // 7. Valid code + checkbox executes termination cleanly!
                let good_exec: ExecuteResponse = client
                    .post(&format!("{hub_base}/api/actions/execute?host=TestAgent"))
                    .set("X-PortWatch-UI", "1")
                    .send_json(json!({
                        "challengeId": ch.challenge_id,
                        "checkboxConfirmed": true,
                        "typedConfirmation": ch.confirm_code
                    }))
                    .unwrap()
                    .into_json()
                    .unwrap();
                assert!(good_exec.ok);

                // 8. Replay of consumed challengeId returns 404
                let replay_exec = client
                    .post(&format!("{hub_base}/api/actions/execute?host=TestAgent"))
                    .set("X-PortWatch-UI", "1")
                    .send_json(json!({
                        "challengeId": ch.challenge_id,
                        "checkboxConfirmed": true,
                        "typedConfirmation": ch.confirm_code
                    }));
                assert!(matches!(replay_exec, Err(ureq::Error::Status(404, _))));
            })
            .await;

            let _ = dummy.kill();
            let _ = dummy.wait();
            let _ = shutdown_tx.send(true);
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = std::fs::remove_file(&temp_db);
            blocking_checks.unwrap();
        });
    }
}
