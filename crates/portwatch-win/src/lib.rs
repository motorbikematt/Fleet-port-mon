pub mod control;
pub mod etw;
pub mod eventlog;
pub mod ffi;
pub mod jobs;
pub mod lan_devices;
pub mod processes;
pub mod services;
pub mod sockets;
pub mod tailscale;

use etw::EtwProcessWatcher;
use eventlog::{label_ssh_login, local_minute_of_day, query_recent_openssh_logins};
use jobs::{JobUpdate, JobWatchers};
use portwatch_core::classify::*;
use portwatch_core::config::{SshKeyLabel, WatchedJob};
use portwatch_core::delta::{compute_snapshot_hash, extend_snapshot_hash_with_jobs, DeltaEngine};
use portwatch_core::*;
use processes::{host_memory_and_uptime, ProcessRecord, ProcessScanner};
use services::ServicePidCache;
use sockets::{collect_all_sockets, RawSocketEntry};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tailscale::{detect_tailscale_ipv4_fast, TailscaleCache};

/// OS-assigned UDP sockets younger than this are hidden: Chrome/Electron QUIC connections and
/// DNS query source ports open and close within seconds to minutes.
const UDP_EPHEMERAL_MIN_AGE_MS: i64 = 120_000;

/// svchost-hosted services whose OS-assigned UDP sockets are always client-side noise
/// (Dnscache keeps some query source ports open for hours).
const CLIENT_ONLY_UDP_SERVICES: &[&str] = &["Dnscache"];

/// Decides whether a raw socket is shown. TCP sockets and UDP ports an app bound on purpose
/// (SpecificPortBind, any port number) always pass. OS-assigned UDP ports pass only once they
/// are older than `UDP_EPHEMERAL_MIN_AGE_MS` and not owned by a client-only svchost service.
fn keep_socket(
    s: &RawSocketEntry,
    now_ms: i64,
    proc_map: &HashMap<u32, ProcessRecord>,
    svc_cache: &mut ServicePidCache,
) -> bool {
    if s.proto != "UDP" || !s.os_assigned_port {
        return true;
    }
    if let Some(created) = s.created_ms {
        if now_ms - created < UDP_EPHEMERAL_MIN_AGE_MS {
            return false;
        }
    }
    let is_svchost = proc_map
        .get(&s.pid)
        .is_some_and(|p| p.name.eq_ignore_ascii_case("svchost.exe"));
    if is_svchost {
        let names = svc_cache.services_for(s.pid, now_ms);
        let client_only = !names.is_empty()
            && names
                .iter()
                .all(|n| CLIENT_ONLY_UDP_SERVICES.iter().any(|c| n.name.eq_ignore_ascii_case(c)));
        if client_only {
            return false;
        }
    }
    true
}

pub struct WinCollectorOptions {
    pub host_id: String,
    pub mode: String,
    pub poll_interval_ms: u64,
    pub watched_processes: Vec<String>,
    pub enable_etw: bool,
    /// `[[watched_jobs]]` from the config (already validated).
    pub watched_jobs: Vec<WatchedJob>,
    /// `[ssh_keys]` from the config (already validated).
    pub ssh_keys: BTreeMap<String, SshKeyLabel>,
}

pub struct WinCollector {
    opts: WinCollectorOptions,
    self_pid: u32,
    proc_scanner: ProcessScanner,
    ts_cache: TailscaleCache,
    log_info: Option<portwatch_core::LogInfo>,
    delta_engine: DeltaEngine,
    etw: Option<EtwProcessWatcher>,
    history: VecDeque<HistoryPoint>,
    last_ssh_query_ms: i64,
    cached_ssh_logins: Vec<SshLoginEvent>,
    latest_procs: HashMap<u32, ProcessRecord>,
    svc_cache: ServicePidCache,
    phase_stats: PhaseAccumulator,
    ts_ip: TailscaleIpWatch,
    lan_ifaces: LanIfaceCache,
    lan_devices: lan_devices::LanDeviceCache,
    /// Host events raised outside the collector (e.g. by the token meter), emitted on the next
    /// collect as (event_type, severity, message, also_write_event_log).
    pending_host_events: Vec<(String, String, String, bool)>,
    /// Rejection history events, kept apart so a burst cannot crowd out real host events.
    pending_rejections: Vec<String>,
    rejections_not_shown: u64,
    job_watchers: JobWatchers,
}

/// Rejection history events kept per collect cycle (more are summarized in one line).
const MAX_PENDING_REJECTIONS: usize = 16;

/// How often this machine's own Tailscale IPv4 is re-read. Tailnet IPs are fixed, so the
/// re-read exists only to raise a warning if one ever changes or disappears.
const TS_IP_RECHECK_MS: i64 = 300_000;

/// Cached own Tailscale IPv4 plus change detection (the lookup costs ~1.6 ms, so it is not
/// done every poll).
#[derive(Default)]
struct TailscaleIpWatch {
    ip: Option<String>,
    checked_ms: i64,
    missing_warned: bool,
}

impl TailscaleIpWatch {
    /// Re-reads the IP when due. Returns a (severity, message) warning when it changed,
    /// vanished or came back. On a missing read the last known IP is kept, so the snapshot
    /// keeps naming this machine's address instead of silently dropping it.
    fn refresh(&mut self, now_ms: i64, read: impl FnOnce() -> Option<String>) -> Option<(&'static str, String)> {
        if self.checked_ms != 0 && now_ms - self.checked_ms < TS_IP_RECHECK_MS {
            return None;
        }
        let first = self.checked_ms == 0;
        self.checked_ms = now_ms;
        let fresh = read();
        match (&self.ip, fresh) {
            (None, None) => {
                if self.missing_warned {
                    None
                } else {
                    self.missing_warned = true;
                    Some(("warn", "No Tailscale IPv4 found on this machine; PortWatch is reachable on localhost only.".into()))
                }
            }
            (None, Some(new)) => {
                let restored = self.missing_warned && !first;
                self.missing_warned = false;
                self.ip = Some(new.clone());
                restored.then(|| ("info", format!("Tailscale IPv4 is now {new}.")))
            }
            (Some(old), None) => {
                if self.missing_warned {
                    None
                } else {
                    self.missing_warned = true;
                    Some(("warn", format!("Tailscale IPv4 {old} is no longer present on this machine; reporting the last known address.")))
                }
            }
            (Some(old), Some(new)) if *old != new => {
                let msg = format!(
                    "Tailscale IPv4 changed from {old} to {new}. Tailnet IPs are expected to be fixed; restart PortWatch so it binds and allowlists the new address."
                );
                self.ip = Some(new);
                self.missing_warned = false;
                Some(("warn", msg))
            }
            (Some(_), Some(_)) => {
                let restored = self.missing_warned;
                self.missing_warned = false;
                restored.then(|| ("info", format!("Tailscale IPv4 {} is present again.", self.ip.as_deref().unwrap_or(""))))
            }
        }
    }
}

/// How often LAN addresses and virtual adapters are re-read. They change only when an
/// adapter comes or goes (WSL/Docker start, VPN, DHCP), and the read costs 1.5 to 3 ms.
const LAN_IFACES_RECHECK_MS: i64 = 30_000;

/// Cached result of `tailscale::detect_lan_and_virtual`, refreshed every 30 s.
#[derive(Default)]
struct LanIfaceCache {
    checked_ms: i64,
    lan_ips: Vec<String>,
    virtual_ifaces: Vec<VirtualIface>,
}

impl LanIfaceCache {
    /// Re-reads when due (or on first use, or if the clock went backwards) and returns the
    /// cached lists.
    fn get(
        &mut self,
        now_ms: i64,
        read: impl FnOnce() -> (Vec<String>, Vec<VirtualIface>),
    ) -> (Vec<String>, Vec<VirtualIface>) {
        let age = now_ms - self.checked_ms;
        if self.checked_ms == 0 || !(0..LAN_IFACES_RECHECK_MS).contains(&age) {
            let (lan, virt) = read();
            self.lan_ips = lan;
            self.virtual_ifaces = virt;
            self.checked_ms = now_ms;
        }
        (self.lan_ips.clone(), self.virtual_ifaces.clone())
    }
}

/// Running per-phase timing totals for `CollectPhaseStats`.
#[derive(Default)]
struct PhaseAccumulator {
    ticks: u64,
    sum_us: BTreeMap<String, u64>,
    max_us: BTreeMap<String, u64>,
}

impl PhaseAccumulator {
    fn record(&mut self, last: &[(&'static str, u64)]) -> CollectPhaseStats {
        self.ticks += 1;
        for &(name, us) in last {
            *self.sum_us.entry(name.to_string()).or_insert(0) += us;
            let m = self.max_us.entry(name.to_string()).or_insert(0);
            *m = (*m).max(us);
        }
        CollectPhaseStats {
            ticks: self.ticks,
            last_us: last.iter().map(|&(n, us)| (n.to_string(), us)).collect(),
            avg_us: self.sum_us.iter().map(|(n, s)| (n.clone(), s / self.ticks)).collect(),
            max_us: self.max_us.clone(),
        }
    }
}

impl WinCollector {
    pub fn new(opts: WinCollectorOptions) -> Self {
        let etw = if opts.enable_etw {
            Some(EtwProcessWatcher::start_if_permitted())
        } else {
            None
        };
        let proc_scanner = ProcessScanner::new(&opts.watched_processes);
        let delta_engine = DeltaEngine::new(opts.host_id.clone(), 10_000);
        let job_watchers = JobWatchers::start(&opts.watched_jobs, now_unix_ms());

        Self {
            job_watchers,
            opts,
            self_pid: std::process::id(),
            proc_scanner,
            // Peer names/OS/owner change rarely; unknown peers trigger an early refresh.
            ts_cache: TailscaleCache::new(300_000),
            log_info: None,
            delta_engine,
            etw,
            history: VecDeque::with_capacity(64),
            last_ssh_query_ms: 0,
            cached_ssh_logins: Vec::new(),
            latest_procs: HashMap::new(),
            svc_cache: ServicePidCache::new(30_000),
            phase_stats: PhaseAccumulator::default(),
            ts_ip: TailscaleIpWatch::default(),
            lan_ifaces: LanIfaceCache::default(),
            lan_devices: lan_devices::LanDeviceCache::new(),
            pending_host_events: Vec::new(),
            pending_rejections: Vec::new(),
            rejections_not_shown: 0,
        }
    }

    pub fn etw_active(&self) -> bool {
        self.etw.as_ref().map(|e| e.is_active()).unwrap_or(false)
    }

    pub fn collector_label(&self) -> String {
        if self.etw_active() {
            "win32+etw".to_string()
        } else {
            "win32".to_string()
        }
    }

    pub fn mark_intentional_stop(&mut self, pids: &[u32]) {
        let now_ms = now_unix_ms();
        for &pid in pids {
            self.proc_scanner.mark_intentional_stop(pid, now_ms);
        }
    }

    pub fn latest_processes(&self) -> &HashMap<u32, ProcessRecord> {
        &self.latest_procs
    }

    /// Short machine name for a Tailscale IP (including this machine's own), from the cached
    /// `tailscale status` peer map. Returns e.g. "HostA"; `None` when the IP is unknown.
    /// Every known Tailscale IP mapped to its short machine name.
    fn peer_names(&self) -> std::collections::BTreeMap<String, String> {
        self.ts_cache
            .peers
            .keys()
            .filter_map(|ip| self.peer_name_for_ip(ip).map(|n| (ip.clone(), n)))
            .collect()
    }

    /// Sets the Logs-panel paths reported in every snapshot.
    pub fn set_log_info(&mut self, info: portwatch_core::LogInfo) {
        self.log_info = Some(info);
    }

    pub fn peer_name_for_ip(&self, ip: &str) -> Option<String> {
        let p = self.ts_cache.peers.get(&strip_v6_mapped(ip).to_ascii_lowercase())?;
        let name = if !p.host_name.is_empty() { &p.host_name } else { &p.dns_name };
        let short = name.split('.').next().unwrap_or("");
        (!short.is_empty()).then(|| short.to_string())
    }

    /// Queues a host-level event for the next `collect`, which writes it to the Windows Event
    /// Log and emits it as a delta (so the hub can alert on it).
    pub fn queue_host_event(&mut self, event_type: &str, severity: &str, message: String) {
        if self.pending_host_events.len() < 64 {
            self.pending_host_events
                .push((event_type.to_string(), severity.to_string(), message, true));
        }
    }

    /// A request rejection the caller has already written to the Event Log: emitted on the next
    /// collect as a `RequestRejected` history delta only. It has its own small queue; beyond it,
    /// rejections are counted and summarized in one line instead of displacing host events.
    pub fn queue_rejection_event(&mut self, message: String) {
        if self.pending_rejections.len() < MAX_PENDING_REJECTIONS {
            self.pending_rejections.push(message);
        } else {
            self.rejections_not_shown += 1;
        }
    }

    /// A history event for one job run (`JobRun`) or a missed run (`JobOverdue`). The hub
    /// alerts on the `warn` and `critical` ones.
    fn job_delta(&mut self, update: JobUpdate) -> DeltaEvent {
        match update {
            JobUpdate::Run { job, run } => {
                let (severity, word) = match run.state {
                    "error" => ("critical", "FAILED"),
                    "warn" => ("warn", "finished with problems"),
                    _ => ("info", "OK"),
                };
                let first = portwatch_core::jobs::cause_line(&run.record.message);
                let summary = if first.is_empty() {
                    format!("{job}: {word} (event {})", run.record.event_id)
                } else {
                    format!("{job}: {word} (event {}): {first}", run.record.event_id)
                };
                let mut ev = self.delta_engine.host_event(run.record.ts_ms, "JobRun", severity, summary);
                ev.process_name = Some(job.clone());
                ev.detail_json = serde_json::json!({
                    "job": job,
                    "state": run.state,
                    "eventId": run.record.event_id,
                    "recordId": run.record.record_id,
                    "message": run.record.message,
                })
                .to_string();
                ev
            }
            JobUpdate::Overdue { job, message, due_ts } => {
                let mut ev = self.delta_engine.host_event(now_unix_ms(), "JobOverdue", "warn", message);
                ev.process_name = Some(job.clone());
                ev.detail_json = serde_json::json!({ "job": job, "state": "overdue", "dueTs": due_ts }).to_string();
                ev
            }
        }
    }

    pub fn collect(&mut self, hub_connected: bool) -> (Snapshot, Vec<DeltaEvent>) {
        let t0 = Instant::now();
        let now_ms = now_unix_ms();
        let mut phases: Vec<(&'static str, u64)> = Vec::with_capacity(10);
        let mut lap = Instant::now();
        let mut mark = |name: &'static str, phases: &mut Vec<(&'static str, u64)>| {
            phases.push((name, lap.elapsed().as_micros() as u64));
            lap = Instant::now();
        };

        let raw_sockets = collect_all_sockets();
        mark("sockets", &mut phases);

        let unknown_peer = raw_sockets
            .iter()
            .any(|s| s.proto == "TCP" && self.ts_cache.is_unknown_peer(strip_v6_mapped(&s.remote_ip)));
        self.ts_cache.refresh_if_due(now_ms, unknown_peer);
        mark("tailscale", &mut phases);

        if self.last_ssh_query_ms == 0 || now_ms - self.last_ssh_query_ms >= 15_000 {
            self.last_ssh_query_ms = now_ms;
            self.cached_ssh_logins = query_recent_openssh_logins(24);
            if !self.opts.ssh_keys.is_empty() {
                let peers = &self.ts_cache.peers;
                // Match `from` against the MagicDNS name, which Tailscale's control plane
                // assigns and keeps unique, never the HostName a machine reports about itself.
                // Only names inside this tailnet count: a machine shared in from another
                // tailnet could carry the same first label, so it can match by IP only.
                let suffix = self
                    .ts_cache
                    .self_info
                    .as_ref()
                    .map(|s| s.tailnet.trim_matches('.').to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let peer_name = |ip: &str| -> Option<String> {
                    let suffix = suffix.as_deref()?;
                    let p = peers.get(&strip_v6_mapped(ip).to_ascii_lowercase())?;
                    let fqdn = p.dns_name.trim_end_matches('.').to_ascii_lowercase();
                    let short = fqdn.strip_suffix(suffix)?.strip_suffix('.')?;
                    (!short.is_empty() && !short.contains('.')).then(|| short.to_string())
                };
                for login in &mut self.cached_ssh_logins {
                    label_ssh_login(login, &self.opts.ssh_keys, &local_minute_of_day, &peer_name);
                }
            }
        }
        mark("sshLog", &mut phases);

        // Watched jobs: a non-blocking check of each job's Event Log subscription.
        let job_updates = self.job_watchers.poll(now_ms);
        let job_statuses = self.job_watchers.statuses(now_ms);
        mark("jobs", &mut phases);

        let (proc_map, exited_info) = self.proc_scanner.scan(now_ms);
        self.latest_procs = proc_map.clone();
        mark("processes", &mut phases);

        let svc_cache = &mut self.svc_cache;
        let raw_sockets: Vec<RawSocketEntry> = raw_sockets
            .into_iter()
            .filter(|s| keep_socket(s, now_ms, &proc_map, svc_cache))
            .collect();
        mark("udpFilter", &mut phases);

        let protected_pids: HashSet<u32> = HashSet::from([self.self_pid]);

        // Parent -> children map
        let mut children_by_ppid: HashMap<u32, Vec<&ProcessRecord>> = HashMap::new();
        for p in proc_map.values() {
            children_by_ppid.entry(p.ppid).or_default().push(p);
        }

        // Latest SSH login user by client IP
        let mut ssh_user_by_ip: HashMap<String, (&str, &str)> = HashMap::new();
        for ev in &self.cached_ssh_logins {
            ssh_user_by_ip
                .entry(ev.ip.clone())
                .or_insert((ev.user.as_str(), ev.method.as_str()));
        }

        let resolve_client = |ip: &str| -> ClientIdentity {
            let clean_ip = strip_v6_mapped(ip);
            let ts_peer = self.ts_cache.peers.get(&clean_ip.to_ascii_lowercase()).cloned();
            let ssh_login = ssh_user_by_ip.get(clean_ip);
            let is_local = is_loopback_ip(clean_ip);
            let is_ts = ts_peer.is_some() || is_tailscale_ip(clean_ip);
            let is_lan = !is_ts && !is_local && is_private_lan_ip(clean_ip);

            let display_name = if is_local {
                "Localhost (this machine)".to_string()
            } else if let Some(ref peer) = ts_peer {
                if !peer.host_name.is_empty() {
                    peer.host_name.clone()
                } else if !peer.dns_name.is_empty() {
                    peer.dns_name.clone()
                } else {
                    clean_ip.to_string()
                }
            } else {
                clean_ip.to_string()
            };

            ClientIdentity {
                ip: clean_ip.to_string(),
                display_name,
                is_local,
                is_tailscale: is_ts,
                is_lan,
                tailscale_peer: ts_peer,
                ssh_user: ssh_login.map(|(u, _)| u.to_string()),
                ssh_method: ssh_login.map(|(_, m)| m.to_string()),
            }
        };

        // 1. Aggregate listening services
        struct PartialService {
            entry: ServiceEntry,
            scope_set: BTreeSet<String>,
            unique_active_clients: HashSet<String>,
        }

        let mut service_map: HashMap<String, PartialService> = HashMap::new();
        let mut port_to_keys: HashMap<(String, u16), Vec<String>> = HashMap::new();

        for s in &raw_sockets {
            if s.state != "LISTENING" {
                continue;
            }
            let key = format!("{}:{}:{}", s.proto, s.local_port, s.pid);
            let scope = classify_bind_scope(&s.local_ip).to_string();
            let bind_label = format!("{}:{}", s.local_ip, s.local_port);

            if !service_map.contains_key(&key) {
                let proc_opt = proc_map.get(&s.pid);
                let pname = proc_opt
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| if s.pid == 4 { "System".to_string() } else { format!("PID {}", s.pid) });
                let cmd = proc_opt.map(|p| p.cmd.clone()).unwrap_or_default();
                let category = classify_service_category(&pname, &cmd, s.local_port).to_string();
                let mut hint = extract_command_hint(&pname, &cmd, Some(s.local_port));
                if hint.is_empty() && pname.eq_ignore_ascii_case("svchost.exe") {
                    // A shared service host says nothing by name; report the service(s) inside.
                    hint = self.svc_cache.label_for(s.pid, now_ms);
                }
                let is_prot = is_protected_process(s.pid, &pname, &protected_pids);
                let caution = if pname.to_ascii_lowercase().starts_with("sshd") {
                    Some("ssh-daemon".to_string())
                } else {
                    None
                };

                let entry = ServiceEntry {
                    id: key.clone(),
                    proto: s.proto.to_string(),
                    port: s.local_port,
                    pid: s.pid,
                    ppid: proc_opt.map(|p| p.ppid).unwrap_or(0),
                    process_name: pname,
                    exe_path: proc_opt.map(|p| p.exe_path.clone()).unwrap_or_default(),
                    cmd,
                    hint,
                    category,
                    user: proc_opt.map(|p| p.user.clone()).unwrap_or_default(),
                    mem_mb: proc_opt.map(|p| p.mem_mb).unwrap_or(0.0),
                    uptime_sec: proc_opt.and_then(|p| p.uptime_sec),
                    creation_time: proc_opt.map(|p| p.creation_time).unwrap_or(0),
                    is_self: s.pid == self.self_pid,
                    protected: is_prot,
                    caution,
                    binds: Vec::new(),
                    scopes: Vec::new(),
                    connections: Vec::new(),
                    active_count: 0,
                    total_conn_count: 0,
                    unique_client_count: 0,
                    clients: Vec::new(),
                    child_processes: Vec::new(),
                    bound_since_ms: None,
                    ephemeral: s.os_assigned_port,
                };

                service_map.insert(
                    key.clone(),
                    PartialService {
                        entry,
                        scope_set: BTreeSet::new(),
                        unique_active_clients: HashSet::new(),
                    },
                );
                port_to_keys
                    .entry((s.proto.to_string(), s.local_port))
                    .or_default()
                    .push(key.clone());
            }

            if let Some(ps) = service_map.get_mut(&key) {
                if !ps.entry.binds.contains(&bind_label) {
                    ps.entry.binds.push(bind_label);
                }
                ps.scope_set.insert(scope);
                ps.entry.ephemeral &= s.os_assigned_port;
                if let Some(c) = s.created_ms {
                    ps.entry.bound_since_ms = Some(ps.entry.bound_since_ms.map_or(c, |b| b.min(c)));
                }
            }
        }

        // 2. Attach non-listening TCP connections to listening services & build "Who" (clients)
        struct PartialClient {
            identity: ClientIdentity,
            active_count: usize,
            total_count: usize,
            ports: BTreeMap<u16, ClientPortRollup>,
            states: BTreeMap<String, usize>,
        }

        let mut client_map: HashMap<String, PartialClient> = HashMap::new();
        let mut ssh_connections: Vec<ServiceConnection> = Vec::new();

        for s in &raw_sockets {
            if s.proto != "TCP" || s.state == "LISTENING" {
                continue;
            }
            let Some(keys) = port_to_keys.get(&("TCP".to_string(), s.local_port)) else {
                continue;
            };
            if keys.is_empty() {
                continue;
            }
            // Owner by pid first. TIME_WAIT sockets have no owner (pid 0), so fall back to the
            // listener bound to this exact local address, then a wildcard listener. Matching on
            // the port alone put llama-server's loopback TIME_WAITs (127.0.0.1:9931) under the
            // token meter that listens on the Tailscale IP with the same port.
            let pid_suffix = format!(":{}", s.pid);
            let exact_bind = format!("{}:{}", s.local_ip, s.local_port);
            let binds_of = |k: &String| service_map.get(k).map(|ps| ps.entry.binds.clone()).unwrap_or_default();
            let target_key = keys
                .iter()
                .find(|k| s.pid != 0 && k.ends_with(&pid_suffix))
                .or_else(|| keys.iter().find(|k| binds_of(k).iter().any(|b| *b == exact_bind)))
                .or_else(|| {
                    keys.iter().find(|k| {
                        binds_of(k).iter().any(|b| b.starts_with("0.0.0.0:") || b.starts_with(":::") || b.starts_with("[::]:"))
                    })
                })
                .unwrap_or(&keys[0])
                .clone();

            let identity = resolve_client(&s.remote_ip);
            let conn = ServiceConnection {
                local_ip: s.local_ip.clone(),
                local_port: s.local_port,
                remote_ip: identity.ip.clone(),
                remote_port: s.remote_port,
                state: s.state.to_string(),
                pid: s.pid,
                client: identity.clone(),
                since_ms: s.created_ms,
            };

            let (svc_port, svc_id, svc_pname, svc_cat, svc_hint) = {
                let ps = service_map.get_mut(&target_key).unwrap();
                ps.entry.total_conn_count += 1;
                if s.state == "ESTABLISHED" {
                    ps.entry.active_count += 1;
                    ps.unique_active_clients.insert(identity.ip.clone());
                }
                if ps.entry.port == 22 && s.state == "ESTABLISHED" {
                    ssh_connections.push(conn.clone());
                }
                ps.entry.connections.push(conn);
                (
                    ps.entry.port,
                    ps.entry.id.clone(),
                    ps.entry.process_name.clone(),
                    ps.entry.category.clone(),
                    ps.entry.hint.clone(),
                )
            };

            if !identity.ip.is_empty()
                && identity.ip != "0.0.0.0"
                && identity.ip != "::"
                && identity.ip != "*"
            {
                let pc = client_map
                    .entry(identity.ip.clone())
                    .or_insert_with(|| PartialClient {
                        identity: identity.clone(),
                        active_count: 0,
                        total_count: 0,
                        ports: BTreeMap::new(),
                        states: BTreeMap::new(),
                    });
                pc.total_count += 1;
                if s.state == "ESTABLISHED" {
                    pc.active_count += 1;
                }
                *pc.states.entry(s.state.to_string()).or_insert(0) += 1;

                let pr = pc.ports.entry(svc_port).or_insert_with(|| ClientPortRollup {
                    port: svc_port,
                    service_id: svc_id,
                    process_name: svc_pname,
                    category: svc_cat,
                    hint: svc_hint,
                    active_count: 0,
                    total_count: 0,
                });
                pr.total_count += 1;
                if s.state == "ESTABLISHED" {
                    pr.active_count += 1;
                }
            }
        }

        // Finalize services
        let mut services: Vec<ServiceEntry> = service_map
            .into_values()
            .map(|mut ps| {
                ps.entry.scopes = ps.scope_set.into_iter().collect();
                ps.entry.unique_client_count = ps.unique_active_clients.len();

                let mut svc_clients: HashMap<String, ServiceClientRollup> = HashMap::new();
                for conn in &ps.entry.connections {
                    let entry = svc_clients
                        .entry(conn.remote_ip.clone())
                        .or_insert_with(|| ServiceClientRollup {
                            ip: conn.remote_ip.clone(),
                            display_name: conn.client.display_name.clone(),
                            is_tailscale: conn.client.is_tailscale,
                            is_local: conn.client.is_local,
                            tailscale_peer: conn.client.tailscale_peer.clone(),
                            ssh_user: conn.client.ssh_user.clone(),
                            active_count: 0,
                            total_count: 0,
                            states: BTreeMap::new(),
                        });
                    entry.total_count += 1;
                    if conn.state == "ESTABLISHED" {
                        entry.active_count += 1;
                    }
                    *entry.states.entry(conn.state.clone()).or_insert(0) += 1;
                }
                let mut rollups: Vec<ServiceClientRollup> = svc_clients.into_values().collect();
                rollups.sort_by(|a, b| {
                    b.active_count
                        .cmp(&a.active_count)
                        .then_with(|| b.total_count.cmp(&a.total_count))
                });
                ps.entry.clients = rollups;
                cap_idle_connections(&mut ps.entry.connections, MAX_IDLE_CONNECTIONS_PER_SERVICE);

                if let Some(kids) = children_by_ppid.get(&ps.entry.pid) {
                    ps.entry.child_processes = kids
                        .iter()
                        .map(|cp| ChildProcessBrief {
                            pid: cp.pid,
                            name: cp.name.clone(),
                            mem_mb: cp.mem_mb,
                        })
                        .collect();
                }

                ps.entry
            })
            .collect();

        services.sort_by(|a, b| {
            let a_sys = u8::from(a.category == "system");
            let b_sys = u8::from(b.category == "system");
            a_sys
                .cmp(&b_sys)
                .then_with(|| b.active_count.cmp(&a.active_count))
                .then_with(|| a.port.cmp(&b.port))
        });

        // Finalize clients
        let mut clients: Vec<ClientEntry> = client_map
            .into_values()
            .map(|pc| {
                let mut ports: Vec<ClientPortRollup> = pc.ports.into_values().collect();
                ports.sort_by(|a, b| {
                    b.active_count
                        .cmp(&a.active_count)
                        .then_with(|| a.port.cmp(&b.port))
                });
                // Private IPv4 plus any non-Tailscale IPv6: IPv6 LAN devices usually hold
                // global addresses, and the lookup itself checks they are on a local link.
                let ipv6 = pc.identity.ip.contains(':');
                let lan_device = if pc.identity.is_lan
                    || (ipv6 && !pc.identity.is_local && !pc.identity.is_tailscale)
                {
                    self.lan_devices.get(&pc.identity.ip, now_ms)
                } else {
                    None
                };
                ClientEntry {
                    ip: pc.identity.ip,
                    display_name: pc.identity.display_name,
                    is_local: pc.identity.is_local,
                    is_tailscale: pc.identity.is_tailscale,
                    is_lan: pc.identity.is_lan,
                    tailscale_peer: pc.identity.tailscale_peer,
                    ssh_user: pc.identity.ssh_user,
                    ssh_method: pc.identity.ssh_method,
                    active_count: pc.active_count,
                    total_count: pc.total_count,
                    lan_device,
                    ports,
                    states: pc.states,
                }
            })
            .collect();
        clients.sort_by(|a, b| {
            b.active_count
                .cmp(&a.active_count)
                .then_with(|| b.total_count.cmp(&a.total_count))
        });

        // 3. SSH Sessions & Process Trees
        let sshd_procs: Vec<&ProcessRecord> = proc_map
            .values()
            .filter(|p| p.name.eq_ignore_ascii_case("sshd.exe") || p.name.eq_ignore_ascii_case("sshd"))
            .collect();
        let sshd_pids: HashSet<u32> = sshd_procs.iter().map(|p| p.pid).collect();
        let session_roots: Vec<&ProcessRecord> = sshd_procs
            .iter()
            .copied()
            .filter(|p| sshd_pids.contains(&p.ppid))
            .collect();
        let roots_to_inspect = if !session_roots.is_empty() {
            session_roots
        } else {
            sshd_procs
                .into_iter()
                .filter(|p| {
                    children_by_ppid
                        .get(&p.pid)
                        .map(|k| !k.is_empty())
                        .unwrap_or(false)
                })
                .collect()
        };

        let mut ssh_sessions = Vec::new();
        for (idx, sp) in roots_to_inspect.iter().enumerate() {
            let tree = build_tree_node(sp, &children_by_ppid, &protected_pids, 0, &mut HashSet::new());
            let mut flat = Vec::new();
            flatten_tree(tree.as_ref(), &mut flat);

            let user = flat
                .iter()
                .find(|n| {
                    !n.user.is_empty()
                        && !n.user.to_ascii_uppercase().contains("SYSTEM")
                        && !n.user.to_ascii_uppercase().contains("SERVICE")
                })
                .map(|n| n.user.clone())
                .or_else(|| {
                    ssh_connections
                        .iter()
                        .find(|c| c.pid == sp.pid)
                        .or_else(|| ssh_connections.get(idx))
                        .and_then(|c| c.client.ssh_user.clone())
                })
                .unwrap_or_else(|| {
                    if sp.user.is_empty() {
                        "ssh user".to_string()
                    } else {
                        sp.user.clone()
                    }
                });

            let matched_conn = ssh_connections
                .iter()
                .find(|c| c.pid == sp.pid)
                .or_else(|| ssh_connections.get(idx));

            let agents_in_session: Vec<SshAgentBrief> = flat
                .iter()
                .filter(|n| n.is_agent)
                .map(|n| SshAgentBrief {
                    pid: n.pid,
                    name: n.name.clone(),
                    badge: n.agent_badge.clone().unwrap_or_else(|| "agent".to_string()),
                    mem_mb: n.mem_mb,
                    cmd: n.cmd.clone(),
                })
                .collect();

            ssh_sessions.push(SshSessionEntry {
                pid: sp.pid,
                user,
                remote_ip: matched_conn.map(|c| c.remote_ip.clone()),
                remote_display: matched_conn.map(|c| c.client.display_name.clone()),
                tailscale_peer: matched_conn.and_then(|c| c.client.tailscale_peer.clone()),
                uptime_sec: sp.uptime_sec,
                agent_count: agents_in_session.len(),
                agents: agents_in_session,
                tree,
            });
        }

        if ssh_sessions.is_empty() && !ssh_connections.is_empty() {
            for conn in &ssh_connections {
                ssh_sessions.push(SshSessionEntry {
                    pid: conn.pid,
                    user: conn
                        .client
                        .ssh_user
                        .clone()
                        .unwrap_or_else(|| "ssh user".to_string()),
                    remote_ip: Some(conn.remote_ip.clone()),
                    remote_display: Some(conn.client.display_name.clone()),
                    tailscale_peer: conn.client.tailscale_peer.clone(),
                    uptime_sec: None,
                    agent_count: 0,
                    agents: Vec::new(),
                    tree: None,
                });
            }
        }

        let mut ssh_tree_pids = HashSet::new();
        for s in &ssh_sessions {
            collect_tree_pids(s.tree.as_ref(), &mut ssh_tree_pids);
        }

        // 4. Collect all AI CLI Agents & LLM Servers
        let mut agents: Vec<AgentEntry> = Vec::new();
        for p in proc_map.values() {
            let cli_ag = is_cli_agent(&p.name, &p.cmd);
            let ai_srv = is_ai_server(&p.name, &p.cmd);
            if !cli_ag && !ai_srv {
                continue;
            }
            let listening_ports: Vec<u16> = services
                .iter()
                .filter(|s| s.pid == p.pid)
                .map(|s| s.port)
                .collect();
            let parent_name = proc_map
                .get(&p.ppid)
                .map(|pp| pp.name.clone())
                .unwrap_or_default();

            agents.push(AgentEntry {
                pid: p.pid,
                ppid: p.ppid,
                parent_name,
                name: p.name.clone(),
                kind: if ai_srv { "llm-server" } else { "cli-agent" }.to_string(),
                badge: if ai_srv {
                    "llm".to_string()
                } else {
                    get_agent_badge(&p.name, &p.cmd).to_string()
                },
                hint: extract_command_hint(&p.name, &p.cmd, listening_ports.first().copied()),
                user: p.user.clone(),
                mem_mb: p.mem_mb,
                cmd: p.cmd.clone(),
                uptime_sec: p.uptime_sec,
                creation_time: p.creation_time,
                via_ssh: ssh_tree_pids.contains(&p.pid),
                ports: listening_ports,
                protected: is_protected_process(p.pid, &p.name, &protected_pids),
            });
        }
        agents.sort_by(|a, b| {
            let a_llm = u8::from(a.kind != "llm-server");
            let b_llm = u8::from(b.kind != "llm-server");
            a_llm
                .cmp(&b_llm)
                .then_with(|| b.mem_mb.partial_cmp(&a.mem_mb).unwrap_or(std::cmp::Ordering::Equal))
        });

        // 5. Summary & History
        let listening_apps = services.iter().filter(|s| s.category != "system").count();
        let listening_system = services.len().saturating_sub(listening_apps);
        let active_connections: usize = services.iter().map(|s| s.active_count).sum();
        let unique_clients = clients.iter().filter(|c| c.active_count > 0).count();
        let unique_remote_clients = clients
            .iter()
            .filter(|c| c.active_count > 0 && !c.is_local)
            .count();

        let summary = SnapshotSummary {
            listening_total: services.len(),
            listening_apps,
            listening_system,
            active_connections,
            unique_clients,
            unique_remote_clients,
            ssh_sessions_count: ssh_sessions.len().max(ssh_connections.len()),
            active_agents_count: agents.len(),
        };

        if self.history.len() >= 60 {
            self.history.pop_front();
        }
        self.history.push_back(HistoryPoint {
            ts: now_ms,
            active_connections: summary.active_connections,
            listening_apps: summary.listening_apps,
            unique_clients: summary.unique_clients,
            active_agents_count: summary.active_agents_count,
        });

        // 6. Topology Graph
        let topology = build_topology(&services, &clients, &agents);

        let (total_mem_gb, used_mem_gb, uptime_sec) = host_memory_and_uptime();
        let self_mem_mb = proc_map
            .get(&self.self_pid)
            .map(|p| p.mem_mb)
            .unwrap_or(0.0);
        mark("build", &mut phases);
        let ts_self_ip = self
            .ts_cache
            .self_info
            .as_ref()
            .and_then(|s| s.ips.iter().find(|ip| is_tailscale_ipv4(ip)).cloned());
        let ts_ip_warning = self
            .ts_ip
            .refresh(now_ms, || detect_tailscale_ipv4_fast().or(ts_self_ip));
        let tailscale_ip = self.ts_ip.ip.clone();

        mark("tsIp", &mut phases);
        let (lan_ips, virtual_ifaces) = self
            .lan_ifaces
            .get(now_ms, tailscale::detect_lan_and_virtual);
        mark("lanIfaces", &mut phases);
        let snapshot_hash =
            extend_snapshot_hash_with_jobs(compute_snapshot_hash(&services, &agents), &job_statuses);
        mark("hash", &mut phases);
        phases.push(("total", t0.elapsed().as_micros() as u64));
        let collect_stats = self.phase_stats.record(&phases);
        let collect_duration_ms = t0.elapsed().as_millis() as u64;

        let snapshot = Snapshot {
            meta: SnapshotMeta {
                host_id: self.opts.host_id.clone(),
                hostname: std::env::var("COMPUTERNAME")
                    .unwrap_or_else(|_| self.opts.host_id.clone()),
                platform: "Windows 11 x86_64".to_string(),
                uptime_sec,
                tailscale_ip,
                tailscale_self: self.ts_cache.self_info.clone(),
                self_pid: self.self_pid,
                self_mem_mb,
                poll_interval_ms: self.opts.poll_interval_ms,
                collect_duration_ms,
                collector_source: self.collector_label(),
                etw_active: self.etw_active(),
                hub_connected,
                mode: self.opts.mode.clone(),
                total_mem_gb,
                used_mem_gb,
                cpu_count: std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
                ts: now_ms,
                collect_stats: Some(collect_stats),
                token_meter: None,
                lan_ips,
                peer_names: self.peer_names(),
                log_info: self.log_info.clone(),
                virtual_ifaces: Some(virtual_ifaces),
            },
            summary,
            services,
            clients,
            ssh_sessions,
            agents,
            recent_ssh_logins: self.cached_ssh_logins.clone(),
            topology,
            history: self.history.iter().cloned().collect(),
            snapshot_hash,
            jobs: job_statuses,
        };

        let mut deltas = self.delta_engine.process_snapshot(&snapshot, &exited_info);
        for update in job_updates {
            deltas.push(self.job_delta(update));
        }
        if let Some((severity, msg)) = ts_ip_warning {
            // Surface it three ways: Windows Event Log, this host's history, and (via the
            // delta push) a hub alert. Never only a log line nobody reads.
            let _ = eventlog::write_windows_event(severity, eventlog::EVENT_ID_ALERT_TRIGGERED, &msg);
            deltas.push(self.delta_engine.host_event(now_ms, "TailscaleIpChanged", severity, msg));
        }
        for msg in std::mem::take(&mut self.pending_rejections) {
            deltas.push(self.delta_engine.host_event(now_ms, "RequestRejected", "warn", msg));
        }
        if self.rejections_not_shown > 0 {
            let n = std::mem::take(&mut self.rejections_not_shown);
            let msg = format!("{n} more request rejection(s) since the last scan are in the Windows Event Log (ID 3005) but not in this history.");
            deltas.push(self.delta_engine.host_event(now_ms, "RequestRejected", "warn", msg));
        }
        for (event_type, severity, msg, write_log) in std::mem::take(&mut self.pending_host_events) {
            if write_log {
                let id = if severity == "warn" {
                    eventlog::EVENT_ID_ALERT_TRIGGERED
                } else {
                    eventlog::EVENT_ID_SERVICE_LIFECYCLE
                };
                let _ = eventlog::write_windows_event(&severity, id, &msg);
            }
            deltas.push(self.delta_engine.host_event(now_ms, &event_type, &severity, msg));
        }
        (snapshot, deltas)
    }
}

/// Most non-ESTABLISHED connections (TIME_WAIT and the like) kept per service in a snapshot.
/// The service's counts and client rollups still cover every connection; only the itemised
/// list is trimmed, so one busy port can't push a snapshot past the hub's request limit.
pub const MAX_IDLE_CONNECTIONS_PER_SERVICE: usize = 100;

/// Keeps every ESTABLISHED connection and the `max_idle` newest others, in a stable order
/// (so the snapshot hash doesn't change just because the OS listed sockets differently).
pub fn cap_idle_connections(conns: &mut Vec<portwatch_core::ServiceConnection>, max_idle: usize) {
    conns.sort_by(|a, b| {
        (b.state == "ESTABLISHED")
            .cmp(&(a.state == "ESTABLISHED"))
            .then_with(|| b.since_ms.cmp(&a.since_ms))
            .then_with(|| a.remote_ip.cmp(&b.remote_ip))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
    });
    let established = conns.iter().take_while(|c| c.state == "ESTABLISHED").count();
    conns.truncate(established + max_idle);
}

#[cfg(test)]
mod ts_ip_tests {
    use super::*;

    #[test]
    fn idle_connections_are_capped_but_established_kept() {
        let mk = |state: &str, port: u16| portwatch_core::ServiceConnection {
            local_ip: "127.0.0.1".into(),
            local_port: 9931,
            remote_ip: "127.0.0.1".into(),
            remote_port: port,
            state: state.into(),
            pid: 0,
            client: portwatch_core::ClientIdentity {
                ip: "127.0.0.1".into(),
                display_name: String::new(),
                is_local: true,
                is_tailscale: false,
                is_lan: false,
                tailscale_peer: None,
                ssh_user: None,
                ssh_method: None,
            },
            since_ms: Some(port as i64),
        };
        let mut v: Vec<_> = (0..500).map(|i| mk("TIME_WAIT", 1000 + i)).collect();
        v.push(mk("ESTABLISHED", 1));
        v.push(mk("ESTABLISHED", 2));
        cap_idle_connections(&mut v, 100);
        assert_eq!(v.len(), 102);
        assert!(v[..2].iter().all(|c| c.state == "ESTABLISHED"));
        assert_eq!(v[2].remote_port, 1499, "newest idle connections are the ones kept");
    }

    #[test]
    fn lan_ifaces_are_read_once_per_window() {
        let mut c = LanIfaceCache::default();
        let read_a = || (vec!["10.0.0.5".to_string()], Vec::new());
        assert_eq!(c.get(1_000, read_a).0, vec!["10.0.0.5"]);
        // Inside the window the reader is never called.
        let cached = c.get(1_000 + LAN_IFACES_RECHECK_MS - 1, || panic!("must not re-read"));
        assert_eq!(cached.0, vec!["10.0.0.5"]);
        // Once due, a new adapter shows up.
        let virt = vec![VirtualIface { name: "vEthernet (WSL)".into(), kind: "WSL".into(), addrs: Vec::new() }];
        let fresh = c.get(1_000 + LAN_IFACES_RECHECK_MS, || (vec!["10.0.0.5".into()], virt.clone()));
        assert_eq!(fresh.1, virt);
        // A clock step backwards forces a re-read instead of freezing the cache.
        let back = c.get(500, || (vec!["10.0.0.9".into()], Vec::new()));
        assert_eq!(back.0, vec!["10.0.0.9"]);
    }

    #[test]
    fn caches_ip_and_warns_on_change_and_loss() {
        let mut w = TailscaleIpWatch::default();
        assert!(w.refresh(1, || Some("100.64.0.2".into())).is_none(), "first read is silent");
        assert_eq!(w.ip.as_deref(), Some("100.64.0.2"));
        // Within the recheck window the reader is not called at all.
        assert!(w.refresh(2, || panic!("must not re-read inside the window")).is_none());

        let t = 1 + TS_IP_RECHECK_MS;
        let (sev, msg) = w.refresh(t, || Some("100.64.0.7".into())).expect("change must warn");
        assert_eq!(sev, "warn");
        assert!(msg.contains("100.64.0.2") && msg.contains("100.64.0.7"));

        let (sev, _) = w.refresh(t * 2, || None).expect("loss must warn");
        assert_eq!(sev, "warn");
        assert_eq!(w.ip.as_deref(), Some("100.64.0.7"), "last known IP is kept");
        assert!(w.refresh(t * 3, || None).is_none(), "loss warns once");
        let (sev, _) = w.refresh(t * 4, || Some("100.64.0.7".into())).expect("recovery is reported");
        assert_eq!(sev, "info");
    }
}

fn build_tree_node(
    proc: &ProcessRecord,
    children_by_ppid: &HashMap<u32, Vec<&ProcessRecord>>,
    protected_pids: &HashSet<u32>,
    depth: usize,
    visited: &mut HashSet<u32>,
) -> Option<ProcessTreeNode> {
    if depth > 7 || !visited.insert(proc.pid) {
        return None;
    }
    let kids = children_by_ppid
        .get(&proc.pid)
        .map(|list| {
            list.iter()
                .filter_map(|c| {
                    build_tree_node(c, children_by_ppid, protected_pids, depth + 1, visited)
                })
                .collect()
        })
        .unwrap_or_default();

    let agent = is_cli_agent(&proc.name, &proc.cmd);
    let caution = if proc.name.to_ascii_lowercase().starts_with("sshd") {
        Some("ssh-daemon".to_string())
    } else {
        None
    };

    Some(ProcessTreeNode {
        pid: proc.pid,
        ppid: proc.ppid,
        name: proc.name.clone(),
        user: proc.user.clone(),
        mem_mb: proc.mem_mb,
        cmd: proc.cmd.clone(),
        hint: extract_command_hint(&proc.name, &proc.cmd, None),
        uptime_sec: proc.uptime_sec,
        creation_time: proc.creation_time,
        is_agent: agent,
        agent_badge: if agent {
            Some(get_agent_badge(&proc.name, &proc.cmd).to_string())
        } else {
            None
        },
        protected: is_protected_process(proc.pid, &proc.name, protected_pids),
        caution,
        children: kids,
    })
}

fn flatten_tree<'a>(node: Option<&'a ProcessTreeNode>, out: &mut Vec<&'a ProcessTreeNode>) {
    if let Some(n) = node {
        out.push(n);
        for ch in &n.children {
            flatten_tree(Some(ch), out);
        }
    }
}

fn collect_tree_pids(node: Option<&ProcessTreeNode>, out: &mut HashSet<u32>) {
    if let Some(n) = node {
        out.insert(n.pid);
        for ch in &n.children {
            collect_tree_pids(Some(ch), out);
        }
    }
}

fn build_topology(
    services: &[ServiceEntry],
    clients: &[ClientEntry],
    agents: &[AgentEntry],
) -> TopologyGraph {
    // Services with live connections take slots first, so every drawn client has its line.
    let mut candidates: Vec<&ServiceEntry> = services
        .iter()
        .filter(|s| s.category != "system" || s.active_count > 0)
        .collect();
    candidates.sort_by_key(|s| s.active_count == 0);
    let topo_services: Vec<TopoServiceNode> = candidates
        .into_iter()
        .take(14)
        .map(|s| TopoServiceNode {
            id: s.id.clone(),
            port: s.port,
            proto: s.proto.clone(),
            label: s
                .process_name
                .strip_suffix(".exe")
                .or_else(|| s.process_name.strip_suffix(".EXE"))
                .unwrap_or(&s.process_name)
                .to_string(),
            hint: s.hint.clone(),
            category: s.category.clone(),
            active_count: s.active_count,
            pid: s.pid,
            scopes: s.scopes.clone(),
        })
        .collect();
    let svc_ids: HashSet<&str> = topo_services.iter().map(|s| s.id.as_str()).collect();

    let topo_clients: Vec<TopoClientNode> = clients
        .iter()
        .filter(|c| {
            c.active_count > 0
                || c.ports.iter().any(|p| svc_ids.contains(p.service_id.as_str()))
        })
        .take(10)
        .map(|c| {
            let sub = if c.is_tailscale {
                if let Some(ref peer) = c.tailscale_peer {
                    if !peer.os.is_empty() {
                        format!("Tailscale · {}", peer.os)
                    } else {
                        "Tailscale".to_string()
                    }
                } else {
                    "Tailscale".to_string()
                }
            } else if c.is_local {
                "Loopback".to_string()
            } else if c.lan_device.as_ref().is_some_and(|d| d.mac.is_some()) {
                // In this machine's neighbor table, so on a local link (any IPv4 or IPv6).
                "LAN".to_string()
            } else {
                "LAN / External".to_string()
            };
            TopoClientNode {
                id: format!("client:{}", c.ip),
                ip: c.ip.clone(),
                label: c.display_name.clone(),
                sub,
                is_tailscale: c.is_tailscale,
                is_local: c.is_local,
                active_count: c.active_count,
                ssh_user: c.ssh_user.clone(),
            }
        })
        .collect();
    let client_ips: HashSet<&str> = topo_clients.iter().map(|c| c.ip.as_str()).collect();

    let mut links = Vec::new();
    for c in clients {
        if !client_ips.contains(c.ip.as_str()) {
            continue;
        }
        for p in &c.ports {
            if !svc_ids.contains(p.service_id.as_str()) {
                continue;
            }
            if p.active_count == 0 && p.total_count == 0 {
                continue;
            }
            links.push(TopoLink {
                from: format!("client:{}", c.ip),
                to: p.service_id.clone(),
                count: if p.active_count > 0 {
                    p.active_count
                } else {
                    p.total_count
                },
                active: p.active_count > 0,
            });
        }
    }

    let topo_agents: Vec<TopoAgentNode> = agents
        .iter()
        .take(10)
        .map(|a| TopoAgentNode {
            id: format!("agent:{}", a.pid),
            pid: a.pid,
            label: a
                .name
                .strip_suffix(".exe")
                .or_else(|| a.name.strip_suffix(".EXE"))
                .unwrap_or(&a.name)
                .to_string(),
            badge: a.badge.clone(),
            kind: a.kind.clone(),
            hint: a.hint.clone(),
            user: a.user.clone(),
            via_ssh: a.via_ssh,
            ports: a.ports.clone(),
            mem_mb: a.mem_mb,
        })
        .collect();

    let mut agent_links = Vec::new();
    let ssh_svc_id = topo_services
        .iter()
        .find(|s| s.port == 22)
        .map(|s| s.id.clone());

    for a in &topo_agents {
        if !a.ports.is_empty() {
            for port in &a.ports {
                if let Some(ms) = topo_services.iter().find(|s| s.port == *port && s.pid == a.pid) {
                    agent_links.push(TopoAgentLink {
                        from: ms.id.clone(),
                        to: a.id.clone(),
                        kind: "port".to_string(),
                    });
                }
            }
        } else if a.via_ssh {
            if let Some(ref ssh_id) = ssh_svc_id {
                agent_links.push(TopoAgentLink {
                    from: ssh_id.clone(),
                    to: a.id.clone(),
                    kind: "ssh".to_string(),
                });
            }
        }
    }

    TopologyGraph {
        clients: topo_clients,
        services: topo_services,
        agents: topo_agents,
        links,
        agent_links,
    }
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
