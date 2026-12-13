use crate::db::HubDatabase;
use portwatch_core::{AlertRecord, DeltaEvent};
use portwatch_win::eventlog::{write_windows_event, EVENT_ID_ALERT_TRIGGERED};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

pub struct AlertEngine {
    enable_event_log: bool,
    watched_lower: HashSet<String>,
    cooldowns: Mutex<HashMap<String, i64>>,
    cooldown_ms: i64,
}

impl AlertEngine {
    pub fn new(watched_processes: &[String], enable_event_log: bool) -> Self {
        Self {
            enable_event_log,
            watched_lower: watched_processes
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect(),
            cooldowns: Mutex::new(HashMap::new()),
            cooldown_ms: 60_000,
        }
    }

    fn allow_key(&self, key: &str, now_ms: i64) -> bool {
        let mut guard = self.cooldowns.lock().unwrap();
        if let Some(&prev) = guard.get(key) {
            if now_ms - prev < self.cooldown_ms {
                return false;
            }
        }
        guard.insert(key.to_string(), now_ms);
        true
    }

    /// `is_guest(host_id, ip)` says whether `ip` is one of that host's own VMs, WSL instances
    /// or containers; those clients are covered by the virtual-adapter baseline instead.
    pub fn evaluate_deltas(
        &self,
        db: &HubDatabase,
        deltas: &[DeltaEvent],
        is_guest: &dyn Fn(&str, &str) -> bool,
    ) -> Vec<AlertRecord> {
        let mut fired = Vec::new();
        for ev in deltas {
            match ev.event_type.as_str() {
                "PortOpened" if ev.wildcard_bind => {
                    let Some(port) = ev.port else { continue };
                    // Ignore dynamic IANA ephemeral ports (49152..=65535) and non-TCP UDP binds
                    if port >= 49152 || ev.proto.as_deref() == Some("UDP") {
                        continue;
                    }
                    if db.is_port_trusted(&ev.host_id, port) {
                        continue;
                    }
                    let key = format!("{}:wildcard:{port}", ev.host_id);
                    if !self.allow_key(&key, ev.ts) {
                        continue;
                    }
                    let pname = ev.process_name.as_deref().unwrap_or("unknown");
                    let title = format!(
                        "[{}] New wildcard port :{} bound on 0.0.0.0/:: by {}",
                        ev.host_id, port, pname
                    );
                    if let Some(rec) = self.emit_alert(
                        db,
                        ev.ts,
                        &ev.host_id,
                        "unexpected_wildcard_bind",
                        "warn",
                        Some(port),
                        Some(pname),
                        &title,
                        &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                "ClientConnected" if ev.severity == "warn" => {
                    let ip = ev.remote_ip.as_deref().unwrap_or("unknown");
                    if is_guest(&ev.host_id, ip) {
                        continue;
                    }
                    let port = ev.port.unwrap_or(0);
                    let key = format!("{}:nonts:{ip}:{port}", ev.host_id);
                    if !self.allow_key(&key, ev.ts) {
                        continue;
                    }
                    let title = format!(
                        "[{}] Non-Tailscale client {} connected to :{}",
                        ev.host_id, ip, port
                    );
                    if let Some(rec) = self.emit_alert(
                        db,
                        ev.ts,
                        &ev.host_id,
                        "non_tailscale_client",
                        "warn",
                        ev.port,
                        ev.process_name.as_deref(),
                        &title,
                        &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                "TailscaleIpChanged" if ev.severity == "warn" => {
                    let key = format!("{}:tsip", ev.host_id);
                    if !self.allow_key(&key, ev.ts) {
                        continue;
                    }
                    let title = format!("[{}] Tailscale IP problem", ev.host_id);
                    if let Some(rec) = self.emit_alert(
                        db,
                        ev.ts,
                        &ev.host_id,
                        "tailscale_ip_changed",
                        "warn",
                        None,
                        None,
                        &title,
                        &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                "TokenMeterBypass" if ev.severity == "warn" => {
                    let key = format!("{}:tokenmeter", ev.host_id);
                    if !self.allow_key(&key, ev.ts) {
                        continue;
                    }
                    let title = format!("[{}] llama.cpp traffic is bypassing the token meter", ev.host_id);
                    if let Some(rec) = self.emit_alert(
                        db,
                        ev.ts,
                        &ev.host_id,
                        "token_meter_bypass",
                        "warn",
                        None,
                        None,
                        &title,
                        &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                "AgentExited" => {
                    let pname = ev.process_name.as_deref().unwrap_or("");
                    if !self.watched_lower.contains(&pname.to_ascii_lowercase()) {
                        continue;
                    }
                    if ev.intentional {
                        continue;
                    }
                    // Clean exit (0) or standard CTRL+C (0xC000013A) does not trigger crash alert
                    if matches!(ev.exit_code, Some(0) | Some(0xC000_013A)) {
                        continue;
                    }
                    let key = format!("{}:crash:{pname}", ev.host_id);
                    if !self.allow_key(&key, ev.ts) {
                        continue;
                    }
                    let code_str = ev
                        .exit_code
                        .map(|c| format!("exit code {c} (0x{c:X})"))
                        .unwrap_or_else(|| "unexpected termination".to_string());
                    let title = format!(
                        "[{}] Watched service {} exited unexpectedly ({})",
                        ev.host_id, pname, code_str
                    );
                    if let Some(rec) = self.emit_alert(
                        db,
                        ev.ts,
                        &ev.host_id,
                        "watched_process_crash",
                        "critical",
                        ev.port,
                        Some(pname),
                        &title,
                        &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                _ => {}
            }
        }
        fired
    }

    pub fn fire_host_offline_alert(
        &self,
        db: &HubDatabase,
        host_id: &str,
        last_seen_sec_ago: u64,
        now_ms: i64,
    ) -> Option<AlertRecord> {
        let key = format!("{host_id}:offline");
        if !self.allow_key(&key, now_ms) {
            return None;
        }
        let title = format!("[{host_id}] Host heartbeat lost ({last_seen_sec_ago}s without telemetry)");
        let detail = format!(
            "Agent on {host_id} has not reported telemetry for {last_seen_sec_ago} seconds. Check if the machine froze, rebooted, or lost Tailscale connectivity."
        );
        self.emit_alert(
            db,
            now_ms,
            host_id,
            "host_heartbeat_lost",
            "critical",
            None,
            None,
            &title,
            &detail,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_alert(
        &self,
        db: &HubDatabase,
        ts: i64,
        host_id: &str,
        rule_id: &str,
        severity: &str,
        port: Option<u16>,
        process_name: Option<&str>,
        title: &str,
        detail: &str,
    ) -> Option<AlertRecord> {
        if self.enable_event_log {
            let _ = write_windows_event(severity, EVENT_ID_ALERT_TRIGGERED, &format!("{title} — {detail}"));
        }
        db.insert_alert(ts, host_id, rule_id, severity, port, process_name, title, detail)
            .ok()
    }
}
