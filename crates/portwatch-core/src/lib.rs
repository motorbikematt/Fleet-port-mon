use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod auth;
pub mod classify;
pub mod config;
pub mod delta;
pub mod jobs;
pub mod redact;
pub mod reject;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscalePeerInfo {
    pub host_name: String,
    pub dns_name: String,
    pub os: String,
    pub user_login: String,
    pub user_name: String,
    pub online: bool,
    pub active: bool,
    pub is_self: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscaleSelfInfo {
    pub host_name: String,
    pub dns_name: String,
    pub os: String,
    pub tailnet: String,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotMeta {
    pub host_id: String,
    pub hostname: String,
    pub platform: String,
    pub uptime_sec: u64,
    pub tailscale_ip: Option<String>,
    pub tailscale_self: Option<TailscaleSelfInfo>,
    pub self_pid: u32,
    pub self_mem_mb: f64,
    pub poll_interval_ms: u64,
    pub collect_duration_ms: u64,
    pub collector_source: String,
    pub etw_active: bool,
    pub hub_connected: bool,
    pub mode: String,
    pub total_mem_gb: f64,
    pub used_mem_gb: f64,
    pub cpu_count: usize,
    pub ts: i64,
    /// Per-phase collection timing since the collector started (microseconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collect_stats: Option<CollectPhaseStats>,
    /// Token meter state, present only when `[token_meter]` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_meter: Option<TokenMeterStatus>,
    /// This machine's private LAN IPv4 addresses (RFC 1918), for display only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan_ips: Vec<String>,
    /// Tailscale IP -> short machine name for every peer this machine knows, so the UI can
    /// name any tailnet IP it shows (audit rows, SSH logins, history text).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_names: BTreeMap<String, String>,
    /// Where this machine keeps PortWatch's records, for the dashboard's Logs panel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_info: Option<LogInfo>,
    /// Host-only virtual network adapters (Hyper-V switch, WSL, Docker, VirtualBox, VMware).
    /// `None` means the agent predates this field, so the hub must not read it as "no adapters".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ifaces: Option<Vec<VirtualIface>>,
}

/// A host-only virtual network adapter: it links this machine to its own VMs, WSL or
/// containers and is not reachable from other machines on the LAN.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualIface {
    /// Windows interface alias, e.g. `vEthernet (Default Switch)`. Stable across reboots,
    /// unlike the subnet, so the hub keys its baseline on it.
    pub name: String,
    /// `Hyper-V`, `WSL`, `Docker`, `VirtualBox` or `VMware`.
    pub kind: String,
    pub addrs: Vec<IfaceAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IfaceAddr {
    pub ip: String,
    pub prefix_len: u8,
}

/// Where PortWatch's records live on one machine. PortWatch writes no text log files: events
/// go to the Windows Event Log (Application log, `event_source`), history and alerts to SQLite.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogInfo {
    pub event_source: String,
    pub data_dir: String,
    /// (label, absolute path) of files worth knowing about: config, databases.
    pub files: Vec<LogFile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogFile {
    pub label: String,
    pub path: String,
}

/// Small token-meter summary carried in the snapshot (no request content, numbers only).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenMeterStatus {
    /// "inline" (meter owns the client port), "fallback" (llama still on it), "waiting".
    pub mode: String,
    pub listening: bool,
    pub port: Option<u16>,
    pub upstream_ok: bool,
    #[serde(rename = "requests24h")]
    pub requests_24h: u64,
}

/// Where each collection's time goes: last, average and max per phase, in microseconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectPhaseStats {
    pub ticks: u64,
    pub last_us: BTreeMap<String, u64>,
    pub avg_us: BTreeMap<String, u64>,
    pub max_us: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotSummary {
    pub listening_total: usize,
    pub listening_apps: usize,
    pub listening_system: usize,
    pub active_connections: usize,
    pub unique_clients: usize,
    pub unique_remote_clients: usize,
    pub ssh_sessions_count: usize,
    pub active_agents_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientIdentity {
    pub ip: String,
    pub display_name: String,
    pub is_local: bool,
    pub is_tailscale: bool,
    pub is_lan: bool,
    pub tailscale_peer: Option<TailscalePeerInfo>,
    pub ssh_user: Option<String>,
    pub ssh_method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceConnection {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub client: ClientIdentity,
    /// When this connection's socket was created (Unix ms), if Windows reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceClientRollup {
    pub ip: String,
    pub display_name: String,
    pub is_tailscale: bool,
    pub is_local: bool,
    pub tailscale_peer: Option<TailscalePeerInfo>,
    pub ssh_user: Option<String>,
    pub active_count: usize,
    pub total_count: usize,
    pub states: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChildProcessBrief {
    pub pid: u32,
    pub name: String,
    pub mem_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEntry {
    pub id: String,
    pub proto: String,
    pub port: u16,
    pub pid: u32,
    pub ppid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub cmd: String,
    pub hint: String,
    pub category: String,
    pub user: String,
    pub mem_mb: f64,
    pub uptime_sec: Option<u64>,
    pub creation_time: u64,
    pub is_self: bool,
    pub protected: bool,
    pub caution: Option<String>,
    pub binds: Vec<String>,
    pub scopes: Vec<String>,
    pub connections: Vec<ServiceConnection>,
    pub active_count: usize,
    pub total_conn_count: usize,
    pub unique_client_count: usize,
    pub clients: Vec<ServiceClientRollup>,
    pub child_processes: Vec<ChildProcessBrief>,
    /// Earliest creation time (Unix ms) among this service's bound sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_since_ms: Option<i64>,
    /// True when every socket is a UDP port Windows assigned (client-side, e.g. QUIC).
    /// Ephemeral services are shown but excluded from PortOpened/PortClosed deltas and the
    /// snapshot hash, so their churn never raises hub alerts.
    #[serde(default)]
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPortRollup {
    pub port: u16,
    pub service_id: String,
    pub process_name: String,
    pub category: String,
    pub hint: String,
    pub active_count: usize,
    pub total_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientEntry {
    pub ip: String,
    pub display_name: String,
    pub is_local: bool,
    pub is_tailscale: bool,
    pub is_lan: bool,
    pub tailscale_peer: Option<TailscalePeerInfo>,
    pub ssh_user: Option<String>,
    pub ssh_method: Option<String>,
    pub active_count: usize,
    pub total_count: usize,
    pub ports: Vec<ClientPortRollup>,
    pub states: BTreeMap<String, usize>,
    /// Name and MAC the agent found for a LAN client. Self-reported by the device or the local
    /// network, so it is a label only, never proof of which machine this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_device: Option<LanDevice>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDevice {
    /// Reverse-lookup name (DNS or Windows name fallbacks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// MAC from the agent's ARP cache, `aa:bb:cc:dd:ee:ff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTreeNode {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub user: String,
    pub mem_mb: f64,
    pub cmd: String,
    pub hint: String,
    pub uptime_sec: Option<u64>,
    pub creation_time: u64,
    pub is_agent: bool,
    pub agent_badge: Option<String>,
    pub protected: bool,
    pub caution: Option<String>,
    pub children: Vec<ProcessTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentBrief {
    pub pid: u32,
    pub name: String,
    pub badge: String,
    pub mem_mb: f64,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshSessionEntry {
    pub pid: u32,
    pub user: String,
    pub remote_ip: Option<String>,
    pub remote_display: Option<String>,
    pub tailscale_peer: Option<TailscalePeerInfo>,
    pub uptime_sec: Option<u64>,
    pub agent_count: usize,
    pub agents: Vec<SshAgentBrief>,
    pub tree: Option<ProcessTreeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentEntry {
    pub pid: u32,
    pub ppid: u32,
    pub parent_name: String,
    pub name: String,
    pub kind: String,
    pub badge: String,
    pub hint: String,
    pub user: String,
    pub mem_mb: f64,
    pub cmd: String,
    pub uptime_sec: Option<u64>,
    pub creation_time: u64,
    pub via_ssh: bool,
    pub ports: Vec<u16>,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshLoginEvent {
    pub record_id: u64,
    pub time: String,
    /// When the login happened (from the event's own timestamp), Unix ms.
    pub ts_ms: i64,
    pub method: String,
    pub user: String,
    pub ip: String,
    pub port: u16,
    /// Key algorithm and OpenSSH fingerprint for public-key logins, e.g. `ED25519`,
    /// `SHA256:...`. Absent for password logins and from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Name given to this key in `[ssh_keys]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_label: Option<String>,
    /// Why this login was outside the key's expected window or source, if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected: Option<String>,
}

/// Latest known state of one `[[watched_jobs]]` entry, reported by the machine it runs on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobStatus {
    pub name: String,
    pub provider: String,
    /// `ok`, `warn`, `error`, `overdue` or `waiting` (no run seen yet, not due yet).
    pub state: String,
    pub last_event_id: Option<u32>,
    /// When the last run reported (Unix ms).
    pub last_event_ts: Option<i64>,
    pub last_record_id: u64,
    pub last_ok_ts: Option<i64>,
    /// When the next run is due at the latest, including the grace period (Unix ms).
    pub next_due_ts: i64,
    /// The last run's message, secrets masked and length-capped. First line = the cause.
    pub message: String,
    /// Successful runs in a row, newest first.
    pub ok_streak: u32,
    /// `live` (Event Log subscription) or `polling` (fallback after a subscription failure).
    pub watch_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopoClientNode {
    pub id: String,
    pub ip: String,
    pub label: String,
    pub sub: String,
    pub is_tailscale: bool,
    pub is_local: bool,
    pub active_count: usize,
    pub ssh_user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopoServiceNode {
    pub id: String,
    pub port: u16,
    pub proto: String,
    pub label: String,
    pub hint: String,
    pub category: String,
    pub active_count: usize,
    pub pid: u32,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopoAgentNode {
    pub id: String,
    pub pid: u32,
    pub label: String,
    pub badge: String,
    pub kind: String,
    pub hint: String,
    pub user: String,
    pub via_ssh: bool,
    pub ports: Vec<u16>,
    pub mem_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopoLink {
    pub from: String,
    pub to: String,
    pub count: usize,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopoAgentLink {
    pub from: String,
    pub to: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyGraph {
    pub clients: Vec<TopoClientNode>,
    pub services: Vec<TopoServiceNode>,
    pub agents: Vec<TopoAgentNode>,
    pub links: Vec<TopoLink>,
    pub agent_links: Vec<TopoAgentLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryPoint {
    pub ts: i64,
    pub active_connections: usize,
    pub listening_apps: usize,
    pub unique_clients: usize,
    pub active_agents_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub meta: SnapshotMeta,
    pub summary: SnapshotSummary,
    pub services: Vec<ServiceEntry>,
    pub clients: Vec<ClientEntry>,
    pub ssh_sessions: Vec<SshSessionEntry>,
    pub agents: Vec<AgentEntry>,
    pub recent_ssh_logins: Vec<SshLoginEvent>,
    pub topology: TopologyGraph,
    pub history: Vec<HistoryPoint>,
    pub snapshot_hash: String,
    /// `[[watched_jobs]]` state; empty (and omitted) when none are configured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<JobStatus>,
}

// Double-verification management protocol models
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeRequest {
    pub action: String, // "stop" | "kill-tree" | "close-conn"
    pub pid: u32,
    pub process_name: Option<String>,
    /// The one TCP connection to drop, for `close-conn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn: Option<ConnTarget>,
}

/// One TCP connection, identified by its 4-tuple as the snapshot reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnTarget {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetPortImpact {
    pub port: u16,
    pub proto: String,
    pub active_count: usize,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetClientImpact {
    pub ip: String,
    pub display_name: String,
    pub active_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeTarget {
    pub pid: u32,
    pub creation_time: u64,
    pub process_name: String,
    pub cmd: String,
    pub user: String,
    pub mem_mb: f64,
    pub protected: bool,
    pub caution: Option<String>,
    pub ports: Vec<TargetPortImpact>,
    pub active_clients: Vec<TargetClientImpact>,
    pub child_processes: Vec<ChildProcessBrief>,
    /// Set for `close-conn`: the connection that will be dropped (the process keeps running).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn: Option<ConnTarget>,
    /// Client machine name for `conn`'s remote end, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn_peer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub confirm_code: String,
    pub expires_in_sec: u64,
    pub action: String,
    pub target: ChallengeTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteRequest {
    pub challenge_id: String,
    pub checkbox_confirmed: bool,
    pub typed_confirmation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteResponse {
    pub ok: bool,
    pub message: String,
    pub pid: u32,
    pub process_name: String,
    pub action: String,
    pub snapshot: Option<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: String,
    pub ts: i64,
    pub host_id: String,
    pub client_ip: String,
    pub event_type: String,
    pub action: Option<String>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub ports: Vec<u16>,
    pub ok: Option<bool>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeltaEvent {
    pub id: String,
    pub seq: u64,
    pub ts: i64,
    pub host_id: String,
    pub event_type: String,
    pub severity: String, // "info" | "warn" | "critical"
    pub port: Option<u16>,
    pub proto: Option<String>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub remote_ip: Option<String>,
    pub peer_name: Option<String>,
    pub exit_code: Option<u32>,
    pub intentional: bool,
    pub wildcard_bind: bool,
    pub summary: String,
    pub detail_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestPayload {
    pub host_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub seq: u64,
    pub tailscale_ip: Option<String>,
    pub agent_port: u16,
    pub os_info: String,
    pub collector_mode: String,
    pub self_mem_mb: f64,
    pub snapshot_hash: String,
    pub deltas: Vec<DeltaEvent>,
    pub full_snapshot: Option<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestAck {
    pub ok: bool,
    pub ack_seq: u64,
    pub need_full_snapshot: bool,
    /// True while a hub UI is viewing this host: the agent then sends a full snapshot every
    /// push so the hub page stays live; otherwise only on change (plus a periodic refresh).
    #[serde(default)]
    pub ui_watching: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRecord {
    pub id: i64,
    pub ts: i64,
    pub host_id: String,
    pub rule_id: String,
    pub severity: String,
    pub port: Option<u16>,
    pub process_name: Option<String>,
    pub title: String,
    pub detail: String,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatusSummary {
    pub host_id: String,
    pub hostname: String,
    pub tailscale_ip: Option<String>,
    pub agent_url: Option<String>,
    pub last_seen_ts: i64,
    pub online: bool,
    pub is_local: bool,
    pub os_info: String,
    pub collector_mode: String,
    pub agent_mem_mb: f64,
    pub listening_apps: usize,
    pub active_connections: usize,
    pub active_agents: usize,
    /// Private LAN IPv4 addresses the host last reported.
    #[serde(default)]
    pub lan_ips: Vec<String>,
    /// Host-only virtual adapters the host last reported (empty for older agents).
    #[serde(default)]
    pub virtual_ifaces: Vec<VirtualIface>,
    /// Watched scheduled jobs on this host, for the status label on its host button.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<JobStatus>,
}
