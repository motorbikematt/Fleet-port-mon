use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    #[serde(default = "default_host_id")]
    pub host_id: String,
    #[serde(default = "default_agent_port")]
    pub bind_port: u16,
    #[serde(default)]
    pub bind_host: Option<String>,
    #[serde(default)]
    pub tailscale_only: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    #[serde(default)]
    pub hub_url: Option<String>,
    #[serde(default)]
    pub shared_secret: String,
    #[serde(default = "default_watched_processes")]
    pub watched_processes: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_etw: bool,
    #[serde(default = "default_true")]
    pub enable_event_log: bool,
    /// Dashboard colour per machine name, e.g. `MYDESKTOP = "cyan"`. Presets: cyan, green,
    /// yellow, blue, red, magenta. Merged with the `PORTWATCH_HOST_COLORS` environment variable.
    #[serde(default)]
    pub host_colors: BTreeMap<String, String>,
    /// Optional `[token_meter]` table: meters llama.cpp traffic through this agent.
    /// Absent means the feature is off and costs nothing.
    #[serde(default)]
    pub token_meter: Option<TokenMeterConfig>,
}

/// `[token_meter]` in agent.toml. The meter listens on `listen_host:listen_port` (default: this
/// machine's Tailscale IPv4) and forwards to `upstream_url`, where llama.cpp listens on loopback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenMeterConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Address to listen on; default is this machine's Tailscale IPv4.
    #[serde(default)]
    pub listen_host: Option<String>,
    #[serde(default = "default_meter_listen_port")]
    pub listen_port: u16,
    /// Port used while llama.cpp still listens on the Tailscale address itself.
    #[serde(default = "default_meter_fallback_port")]
    pub fallback_port: u16,
    #[serde(default = "default_meter_upstream")]
    pub upstream_url: String,
    /// SQLite ledger path. Must be on a local disk (WAL does not work over a network share).
    #[serde(default = "default_meter_db_path")]
    pub db_path: String,
    #[serde(default = "default_meter_gpu_watts")]
    pub gpu_watts: f64,
    #[serde(default = "default_meter_kwh_price")]
    pub electricity_usd_per_kwh: f64,
    /// Release the listen port after the upstream has been down this long, so a llama.cpp
    /// restarted on the Tailscale address can still bind it.
    #[serde(default = "default_meter_release_secs")]
    pub release_after_secs: u64,
    /// Largest request body buffered for metering (base64 images make these big).
    #[serde(default = "default_meter_max_request_mb")]
    pub max_request_mb: u64,
}

impl Default for TokenMeterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_host: None,
            listen_port: default_meter_listen_port(),
            fallback_port: default_meter_fallback_port(),
            upstream_url: default_meter_upstream(),
            db_path: default_meter_db_path(),
            gpu_watts: default_meter_gpu_watts(),
            electricity_usd_per_kwh: default_meter_kwh_price(),
            release_after_secs: default_meter_release_secs(),
            max_request_mb: default_meter_max_request_mb(),
        }
    }
}

fn default_meter_listen_port() -> u16 {
    9931
}
fn default_meter_fallback_port() -> u16 {
    9932
}
fn default_meter_upstream() -> String {
    "http://127.0.0.1:9931".to_string()
}
fn default_meter_db_path() -> String {
    r"C:\ProgramData\PortWatch\usage_ledger.db".to_string()
}
fn default_meter_gpu_watts() -> f64 {
    500.0
}
fn default_meter_kwh_price() -> f64 {
    0.15
}
fn default_meter_release_secs() -> u64 {
    60
}
fn default_meter_max_request_mb() -> u64 {
    64
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            host_id: default_host_id(),
            bind_port: default_agent_port(),
            bind_host: None,
            tailscale_only: false,
            allow_lan: false,
            poll_ms: default_poll_ms(),
            hub_url: None,
            shared_secret: String::new(),
            watched_processes: default_watched_processes(),
            enable_etw: true,
            enable_event_log: true,
            host_colors: merge_host_colors(BTreeMap::new()),
            token_meter: None,
        }
    }
}

impl AgentConfig {
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let mut cfg: Self =
            toml::from_str(&raw).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?;
        cfg.host_colors = merge_host_colors(std::mem::take(&mut cfg.host_colors));
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubConfig {
    #[serde(default = "default_host_id")]
    pub host_id: String,
    #[serde(default = "default_hub_port")]
    pub bind_port: u16,
    #[serde(default)]
    pub bind_host: Option<String>,
    #[serde(default)]
    pub tailscale_only: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    #[serde(default = "default_db_path")]
    pub db_path: String,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default)]
    pub shared_secret: String,
    #[serde(default = "default_heartbeat_timeout_sec")]
    pub heartbeat_timeout_sec: u64,
    #[serde(default = "default_true")]
    pub auto_trust_initial_ports: bool,
    #[serde(default = "default_watched_processes")]
    pub watched_processes: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_etw: bool,
    #[serde(default = "default_true")]
    pub enable_event_log: bool,
    /// Dashboard colour per machine name, e.g. `MYDESKTOP = "cyan"`. Presets: cyan, green,
    /// yellow, blue, red, magenta. Merged with the `PORTWATCH_HOST_COLORS` environment variable.
    #[serde(default)]
    pub host_colors: BTreeMap<String, String>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            host_id: default_host_id(),
            bind_port: default_hub_port(),
            bind_host: None,
            tailscale_only: false,
            allow_lan: false,
            poll_ms: default_poll_ms(),
            db_path: default_db_path(),
            retention_days: default_retention_days(),
            shared_secret: String::new(),
            heartbeat_timeout_sec: default_heartbeat_timeout_sec(),
            auto_trust_initial_ports: true,
            watched_processes: default_watched_processes(),
            enable_etw: true,
            enable_event_log: true,
            host_colors: merge_host_colors(BTreeMap::new()),
        }
    }
}

impl HubConfig {
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let mut cfg: Self =
            toml::from_str(&raw).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?;
        cfg.host_colors = merge_host_colors(std::mem::take(&mut cfg.host_colors));
        Ok(cfg)
    }
}

/// Upper-cases machine names and lets `PORTWATCH_HOST_COLORS="PC1=cyan,PC2=green"` add to or
/// override the config file, so the names can live outside any file in the repo.
pub fn merge_host_colors(mut colors: BTreeMap<String, String>) -> BTreeMap<String, String> {
    colors = colors
        .into_iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v.trim().to_ascii_lowercase()))
        .collect();
    if let Ok(env) = std::env::var("PORTWATCH_HOST_COLORS") {
        for pair in env.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                let (k, v) = (k.trim(), v.trim());
                if !k.is_empty() && !v.is_empty() {
                    colors.insert(k.to_ascii_uppercase(), v.to_ascii_lowercase());
                }
            }
        }
    }
    colors
}

fn default_host_id() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WindowsHost".to_string())
}
fn default_agent_port() -> u16 {
    9422
}
fn default_hub_port() -> u16 {
    9430
}
fn default_poll_ms() -> u64 {
    3000
}
fn default_db_path() -> String {
    r"C:\ProgramData\PortWatch\portwatch.db".to_string()
}
fn default_retention_days() -> u32 {
    30
}
fn default_heartbeat_timeout_sec() -> u64 {
    35
}
fn default_watched_processes() -> Vec<String> {
    vec!["llama.exe".to_string(), "llama-server.exe".to_string()]
}
fn default_true() -> bool {
    true
}
