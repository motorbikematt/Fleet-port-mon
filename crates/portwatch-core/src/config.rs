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
