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
                // Watched jobs. The agent reports each run and each missed window exactly once
                // (and never replays history after a restart), so no cooldown is needed.
                "JobRun" if ev.severity == "warn" || ev.severity == "critical" => {
                    let job = ev.process_name.as_deref().unwrap_or("job");
                    let (rule, what) = if ev.severity == "critical" {
                        ("job_failed", "failed")
                    } else {
                        ("job_problem", "finished with problems")
                    };
                    let cause = ev.summary.split_once("): ").map(|(_, c)| c).unwrap_or("");
                    let title = if cause.is_empty() {
                        format!("[{}] Job {job} {what}", ev.host_id)
                    } else {
                        format!("[{}] Job {job} {what}: {}", ev.host_id, truncate_chars(cause, 160))
                    };
                    if let Some(rec) = self.emit_alert(
                        db, ev.ts, &ev.host_id, rule, &ev.severity, None, Some(job), &title, &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                "JobOverdue" => {
                    let job = ev.process_name.as_deref().unwrap_or("job");
                    // The agent re-reports an overdue job after a restart; the due time it
                    // sends is the same for the whole missed spell, so one alert per spell.
                    let due_ts = serde_json::from_str::<serde_json::Value>(&ev.detail_json)
                        .ok()
                        .and_then(|v| v.get("dueTs").and_then(|d| d.as_i64()));
                    if let Some(due) = due_ts {
                        if db.has_alert_since(&ev.host_id, "job_missed", job, due) {
                            continue;
                        }
                    }
                    let title = format!("[{}] Job {job} missed its scheduled run", ev.host_id);
                    if let Some(rec) = self.emit_alert(
                        db, ev.ts, &ev.host_id, "job_missed", "warn", None, Some(job), &title, &ev.summary,
                    ) {
                        fired.push(rec);
                    }
                }
                "SshLoginAccepted" if ev.severity == "warn" => {
                    let ip = ev.remote_ip.as_deref().unwrap_or("unknown");
                    let key = format!("{}:sshkey:{ip}", ev.host_id);
                    if !self.allow_key(&key, ev.ts) {
                        continue;
                    }
                    let title = format!("[{}] SSH key used unexpectedly from {ip}", ev.host_id);
                    if let Some(rec) = self.emit_alert(
                        db, ev.ts, &ev.host_id, "ssh_key_unexpected_use", "warn", Some(22), Some("sshd.exe"), &title, &ev.summary,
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

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect::<String>() + "..."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(event_type: &str, severity: &str, process: Option<&str>, summary: &str) -> DeltaEvent {
        DeltaEvent {
            id: "x".into(),
            seq: 1,
            ts: 1_000,
            host_id: "EXSOINC".into(),
            event_type: event_type.into(),
            severity: severity.into(),
            port: None,
            proto: None,
            pid: None,
            process_name: process.map(String::from),
            remote_ip: Some("10.10.0.46".into()),
            peer_name: None,
            exit_code: None,
            intentional: false,
            wildcard_bind: false,
            summary: summary.into(),
            detail_json: "{}".into(),
        }
    }

    #[test]
    fn a_missed_run_is_alerted_once_per_spell_even_after_a_restart() {
        let db = HubDatabase::open_in_memory().unwrap();
        let job = Some("agent-state-snapshot");
        let overdue = |ts: i64, due: i64| {
            let mut e = ev("JobOverdue", "warn", job, "agent-state-snapshot No successful run for 31h");
            e.ts = ts;
            e.detail_json = format!(r#"{{"job":"agent-state-snapshot","state":"overdue","dueTs":{due}}}"#);
            e
        };
        // First report of the spell alerts; a fresh engine (restarted hub) seeing the same
        // spell again, as a restarted agent would re-send it, does not.
        let first = AlertEngine::new(&[], false).evaluate_deltas(&db, &[overdue(5_000, 4_000)], &|_, _| false);
        assert_eq!(first.len(), 1);
        let again = AlertEngine::new(&[], false).evaluate_deltas(&db, &[overdue(9_000, 4_000)], &|_, _| false);
        assert!(again.is_empty(), "same spell after a restart raises nothing");
        // A later spell (new due time after a successful run) alerts again.
        let next = AlertEngine::new(&[], false).evaluate_deltas(&db, &[overdue(20_000, 15_000)], &|_, _| false);
        assert_eq!(next.len(), 1);
    }

    #[test]
    fn job_results_and_missed_runs_raise_alerts_with_the_cause() {
        let db = HubDatabase::open_in_memory().unwrap();
        let a = AlertEngine::new(&[], false);
        let job = Some("agent-state-snapshot");
        let fired = a.evaluate_deltas(
            &db,
            &[
                ev("JobRun", "info", job, "agent-state-snapshot: OK (event 1000)"),
                ev("JobRun", "warn", job, "agent-state-snapshot: finished with problems (event 1003): - PUSH FAILED to origin"),
                ev("JobRun", "critical", job, "agent-state-snapshot: FAILED (event 1002): FAILED: git add -A failed"),
                ev("JobOverdue", "warn", job, "agent-state-snapshot No successful run for 31h"),
            ],
            &|_, _| false,
        );
        let rules: Vec<&str> = fired.iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(rules, vec!["job_problem", "job_failed", "job_missed"], "an OK run raises nothing");
        assert!(fired[0].detail.contains("PUSH FAILED to origin"));
        assert_eq!(fired[0].title, "[EXSOINC] Job agent-state-snapshot finished with problems: - PUSH FAILED to origin");
        assert_eq!(fired[1].severity, "critical");
        assert!(fired[2].title.contains("missed its scheduled run"));
    }

    #[test]
    fn unexpected_ssh_key_use_alerts_but_normal_logins_do_not() {
        let db = HubDatabase::open_in_memory().unwrap();
        let a = AlertEngine::new(&[], false);
        let fired = a.evaluate_deltas(
            &db,
            &[
                ev("SshLoginAccepted", "info", Some("sshd.exe"), "SSH login accepted"),
                ev("SshLoginAccepted", "warn", Some("sshd.exe"), "SSH login accepted ... Unexpected: at 14:05, outside its window 02:55-03:30"),
            ],
            &|_, _| false,
        );
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "ssh_key_unexpected_use");
        assert!(fired[0].detail.contains("outside its window"));
    }
}
