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
    /// `[[watched_jobs]]`: scheduled jobs whose results this machine reports from the Event Log.
    #[serde(default)]
    pub watched_jobs: Vec<WatchedJob>,
    /// `[ssh_keys."SHA256:..."]`: names for SSH keys seen in this machine's OpenSSH logins.
    #[serde(default)]
    pub ssh_keys: BTreeMap<String, SshKeyLabel>,
}

/// One `[[watched_jobs]]` entry: a scheduled job that reports each run to the Windows Event Log
/// under its own source. PortWatch watches that source and flags failed and missed runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedJob {
    /// Short name shown on the dashboard, e.g. `agent-state-snapshot`.
    pub name: String,
    /// Event Log source (provider) the job writes, e.g. `AgentStateSnapshot`.
    pub provider: String,
    /// Event Log the source writes to.
    #[serde(default = "default_job_log")]
    pub log: String,
    /// A run is expected at least this often...
    #[serde(default = "default_job_every_hours")]
    pub expect_every_hours: f64,
    /// ...plus this much slack before the run counts as missed.
    #[serde(default = "default_job_grace_hours")]
    pub grace_hours: f64,
    /// Event IDs that mean success / a run with problems / a failed run. An ID in none of the
    /// lists is judged by the event's level (Information = ok, Warning = warn, Error = error).
    #[serde(default)]
    pub ok_ids: Vec<u32>,
    #[serde(default)]
    pub warn_ids: Vec<u32>,
    #[serde(default)]
    pub error_ids: Vec<u32>,
}

impl WatchedJob {
    /// Checks the fields that end up inside an Event Log XPath query or on the dashboard.
    pub fn validate(&self) -> Result<(), String> {
        let ok_chars = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ' | '/'))
        };
        if !ok_chars(&self.name) {
            return Err(format!("watched_jobs: invalid name {:?}", self.name));
        }
        if !ok_chars(&self.provider) || self.provider.contains('/') {
            return Err(format!("watched_jobs {}: invalid provider {:?}", self.name, self.provider));
        }
        if !ok_chars(&self.log) {
            return Err(format!("watched_jobs {}: invalid log {:?}", self.name, self.log));
        }
        if !(self.expect_every_hours > 0.0 && self.grace_hours >= 0.0) {
            return Err(format!("watched_jobs {}: expect_every_hours must be > 0 and grace_hours >= 0", self.name));
        }
        Ok(())
    }
}

/// `[ssh_keys."SHA256:<fingerprint>"]`: a name for one SSH key, and optionally when and from
/// where it is expected to log in. A login outside either raises an alert.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshKeyLabel {
    pub label: String,
    /// Local-time window `"HH:MM-HH:MM"` (may wrap past midnight) in which logins are expected.
    #[serde(default)]
    pub window: Option<String>,
    /// Client IPs, or Tailscale MagicDNS names (first label, assigned by the control plane),
    /// the key is expected from (empty: any).
    #[serde(default)]
    pub from: Vec<String>,
}

/// Parses `"HH:MM-HH:MM"` into minutes after midnight.
pub fn parse_time_window(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.trim().split_once('-')?;
    let mins = |t: &str| -> Option<u32> {
        let (h, m) = t.trim().split_once(':')?;
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    Some((mins(a)?, mins(b)?))
}

/// True when `minute` (after local midnight) falls inside `[start, end]`, wrapping midnight.
pub fn minute_in_window(minute: u32, (start, end): (u32, u32)) -> bool {
    if start <= end {
        (start..=end).contains(&minute)
    } else {
        minute >= start || minute <= end
    }
}

/// Validates every watched job and SSH key window in a config.
pub fn validate_watch_config(
    jobs: &[WatchedJob],
    ssh_keys: &BTreeMap<String, SshKeyLabel>,
) -> Result<(), String> {
    let mut names = std::collections::HashSet::new();
    for j in jobs {
        j.validate()?;
        if !names.insert(j.name.to_ascii_lowercase()) {
            return Err(format!("watched_jobs: duplicate name {:?}", j.name));
        }
    }
    for (fp, k) in ssh_keys {
        if !fp.starts_with("SHA256:") {
            return Err(format!("ssh_keys: key {fp:?} must be an OpenSSH SHA256 fingerprint (\"SHA256:...\")"));
        }
        if k.label.trim().is_empty() {
            return Err(format!("ssh_keys {fp}: label is empty"));
        }
        if let Some(w) = &k.window {
            if parse_time_window(w).is_none() {
                return Err(format!("ssh_keys {fp}: window {w:?} is not \"HH:MM-HH:MM\""));
            }
        }
    }
    Ok(())
}

fn default_job_log() -> String {
    "Application".to_string()
}
fn default_job_every_hours() -> f64 {
    24.0
}
fn default_job_grace_hours() -> f64 {
    6.0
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
            watched_jobs: Vec::new(),
            ssh_keys: BTreeMap::new(),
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
        validate_watch_config(&cfg.watched_jobs, &cfg.ssh_keys)
            .map_err(|e| format!("{}: {e}", path.display()))?;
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
    /// Jobs on the hub machine itself (its built-in collector reports them); see `AgentConfig`.
    #[serde(default)]
    pub watched_jobs: Vec<WatchedJob>,
    /// SSH key names for the hub machine's own OpenSSH logins; see `AgentConfig`.
    #[serde(default)]
    pub ssh_keys: BTreeMap<String, SshKeyLabel>,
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
            watched_jobs: Vec::new(),
            ssh_keys: BTreeMap::new(),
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
        validate_watch_config(&cfg.watched_jobs, &cfg.ssh_keys)
            .map_err(|e| format!("{}: {e}", path.display()))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    const HUB_TOML: &str = r#"
[[watched_jobs]]
name = "agent-state-snapshot"
provider = "AgentStateSnapshot"
ok_ids = [1000]
warn_ids = [1003]
error_ids = [1001, 1002]

[ssh_keys."SHA256:RQ6GcLL/SwuGgaKX5uv77uBlcYevgb7v/wKxUrXckKY"]
label = "agent-state-snapshot"
window = "02:55-03:30"
from = ["ExSoInc"]
"#;

    #[test]
    fn parses_jobs_and_ssh_keys_with_defaults() {
        let cfg: HubConfig = toml::from_str(HUB_TOML).unwrap();
        assert!(validate_watch_config(&cfg.watched_jobs, &cfg.ssh_keys).is_ok());
        let j = &cfg.watched_jobs[0];
        assert_eq!((j.log.as_str(), j.expect_every_hours, j.grace_hours), ("Application", 24.0, 6.0));
        let k = &cfg.ssh_keys["SHA256:RQ6GcLL/SwuGgaKX5uv77uBlcYevgb7v/wKxUrXckKY"];
        assert_eq!((k.label.as_str(), k.from.len()), ("agent-state-snapshot", 1));
    }

    #[test]
    fn old_configs_without_the_new_tables_still_load() {
        let cfg: AgentConfig = toml::from_str("host_id = \"A\"").unwrap();
        assert!(cfg.watched_jobs.is_empty() && cfg.ssh_keys.is_empty());
    }

    #[test]
    fn rejects_provider_names_that_could_alter_the_xpath_query() {
        let mut cfg: HubConfig = toml::from_str(HUB_TOML).unwrap();
        cfg.watched_jobs[0].provider = "X'] or *[System[".into();
        assert!(validate_watch_config(&cfg.watched_jobs, &cfg.ssh_keys).is_err());
    }

    #[test]
    fn rejects_bad_windows_fingerprints_and_duplicates() {
        let mut cfg: HubConfig = toml::from_str(HUB_TOML).unwrap();
        cfg.ssh_keys.values_mut().next().unwrap().window = Some("3am".into());
        assert!(validate_watch_config(&cfg.watched_jobs, &cfg.ssh_keys).unwrap_err().contains("HH:MM"));
        let cfg2: HubConfig = toml::from_str(&HUB_TOML.replace("SHA256:RQ6", "MD5:RQ6")).unwrap();
        assert!(validate_watch_config(&cfg2.watched_jobs, &cfg2.ssh_keys).is_err());
        let mut cfg3: HubConfig = toml::from_str(HUB_TOML).unwrap();
        cfg3.watched_jobs.push(cfg3.watched_jobs[0].clone());
        assert!(validate_watch_config(&cfg3.watched_jobs, &cfg3.ssh_keys).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn time_windows_wrap_midnight() {
        let w = parse_time_window("23:30-00:30").unwrap();
        assert!(minute_in_window(23 * 60 + 45, w) && minute_in_window(10, w) && !minute_in_window(12 * 60, w));
        let d = parse_time_window("02:55-03:30").unwrap();
        assert!(minute_in_window(3 * 60, d) && !minute_in_window(3 * 60 + 31, d));
        assert!(parse_time_window("25:00-01:00").is_none());
    }
}
