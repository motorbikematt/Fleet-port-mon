pub mod alerts;
pub mod db;
pub mod vnet;

use alerts::AlertEngine;
use db::HubDatabase;
use vnet::VnetWatch;
use portwatch_core::auth::*;
use portwatch_core::*;
use portwatch_win::now_unix_ms;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone)]
struct LiveHostRecord {
    host_id: String,
    hostname: String,
    boot_id: String,
    last_seq: u64,
    tailscale_ip: Option<String>,
    agent_url: Option<String>,
    last_seen_ts: i64,
    is_local: bool,
    os_info: String,
    collector_mode: String,
    agent_mem_mb: f64,
    snapshot_hash: String,
    snapshot: Option<Snapshot>,
    offline_alerted: bool,
    /// Last time a hub UI fetched this host's snapshot (Unix ms); drives `IngestAck::ui_watching`.
    last_ui_view_ms: i64,
}

/// A hub UI that fetched a host's snapshot within this window counts as watching it.
const UI_WATCH_WINDOW_MS: i64 = 15_000;

pub struct HubService {
    pub local_host_id: String,
    pub shared_secret: String,
    pub heartbeat_timeout_ms: i64,
    pub auto_trust_initial_ports: bool,
    pub db: Arc<HubDatabase>,
    pub alerts: Arc<AlertEngine>,
    pub vnet: VnetWatch,
    pub replay_verifier: ReplayVerifier,
    hosts: RwLock<HashMap<String, LiveHostRecord>>,
}

impl HubService {
    pub fn new(
        local_host_id: String,
        db_path: &Path,
        shared_secret: String,
        heartbeat_timeout_sec: u64,
        auto_trust_initial_ports: bool,
        watched_processes: &[String],
        enable_event_log: bool,
    ) -> Result<Self, String> {
        let db = Arc::new(HubDatabase::open(db_path)?);
        let alerts = Arc::new(AlertEngine::new(watched_processes, enable_event_log));
        Ok(Self {
            local_host_id,
            shared_secret,
            heartbeat_timeout_ms: (heartbeat_timeout_sec as i64) * 1000,
            auto_trust_initial_ports,
            db,
            alerts,
            vnet: VnetWatch::new(),
            replay_verifier: ReplayVerifier::new(60, 4096),
            hosts: RwLock::new(HashMap::new()),
        })
    }

    pub fn new_in_memory(
        local_host_id: String,
        shared_secret: String,
        watched_processes: &[String],
    ) -> Result<Self, String> {
        let db = Arc::new(HubDatabase::open_in_memory()?);
        let alerts = Arc::new(AlertEngine::new(watched_processes, false));
        Ok(Self {
            local_host_id,
            shared_secret,
            heartbeat_timeout_ms: 35_000,
            auto_trust_initial_ports: true,
            db,
            alerts,
            vnet: VnetWatch::new(),
            replay_verifier: ReplayVerifier::new(60, 4096),
            hosts: RwLock::new(HashMap::new()),
        })
    }

    /// Updates the Hub's own local collector snapshot + deltas (zero network hop).
    pub fn ingest_local(&self, snapshot: Snapshot, deltas: Vec<DeltaEvent>) {
        let now_ms = snapshot.meta.ts;
        let seeded = self
            .db
            .upsert_host(
                &self.local_host_id,
                &snapshot.meta.hostname,
                snapshot.meta.tailscale_ip.as_deref(),
                None,
                now_ms,
                &snapshot.meta.platform,
                &snapshot.meta.collector_source,
                snapshot.meta.self_mem_mb,
            )
            .unwrap_or(false);

        if !seeded && self.auto_trust_initial_ports {
            let initial_ports: Vec<(u16, String)> = snapshot
                .services
                .iter()
                .filter(|s| s.category != "system")
                .map(|s| (s.port, s.process_name.clone()))
                .collect();
            let _ = self
                .db
                .seed_host_port_baseline(&self.local_host_id, &initial_ports, now_ms);
        }

        self.vnet
            .evaluate(&self.db, &self.alerts, &self.local_host_id, &snapshot, now_ms);
        if !deltas.is_empty() {
            let _ = self.db.insert_deltas(&deltas);
            let is_guest = |h: &str, ip: &str| self.vnet.is_guest_ip(h, ip);
            let _ = self.alerts.evaluate_deltas(&self.db, &deltas, &is_guest);
        }

        let mut guard = self.hosts.write().unwrap();
        guard.insert(
            self.local_host_id.clone(),
            LiveHostRecord {
                host_id: self.local_host_id.clone(),
                hostname: snapshot.meta.hostname.clone(),
                boot_id: "local".to_string(),
                last_seq: deltas.last().map(|d| d.seq).unwrap_or(0),
                tailscale_ip: snapshot.meta.tailscale_ip.clone(),
                agent_url: None,
                last_seen_ts: now_ms,
                is_local: true,
                os_info: snapshot.meta.platform.clone(),
                collector_mode: snapshot.meta.collector_source.clone(),
                agent_mem_mb: snapshot.meta.self_mem_mb,
                snapshot_hash: snapshot.snapshot_hash.clone(),
                snapshot: Some(snapshot),
                offline_alerted: false,
                last_ui_view_ms: 0,
            },
        );
    }

    /// Processes an authenticated `IngestPayload` pushed by a remote agent (e.g., `HostB`).
    /// Enforces monotonic `(boot_id, seq)` and requests a full snapshot resync whenever
    /// the Hub restarted, `boot_id` changed, or `snapshot_hash` diverged.
    pub fn ingest_remote(&self, payload: IngestPayload, peer_ip: &str) -> IngestAck {
        let now_ms = now_unix_ms();
        let display_ip = payload
            .tailscale_ip
            .clone()
            .unwrap_or_else(|| peer_ip.to_string());
        let agent_url = format!("http://{}:{}", peer_ip, payload.agent_port);

        let seeded = self
            .db
            .upsert_host(
                &payload.host_id,
                &payload.hostname,
                Some(&display_ip),
                Some(&agent_url),
                now_ms,
                &payload.os_info,
                &payload.collector_mode,
                payload.self_mem_mb,
            )
            .unwrap_or(false);

        if let Some(ref full_snap) = payload.full_snapshot {
            if !seeded && self.auto_trust_initial_ports {
                let initial_ports: Vec<(u16, String)> = full_snap
                    .services
                    .iter()
                    .filter(|s| s.category != "system")
                    .map(|s| (s.port, s.process_name.clone()))
                    .collect();
                let _ = self
                    .db
                    .seed_host_port_baseline(&payload.host_id, &initial_ports, now_ms);
            }
        }

        if let Some(ref full_snap) = payload.full_snapshot {
            self.vnet
                .evaluate(&self.db, &self.alerts, &payload.host_id, full_snap, now_ms);
        }
        if !payload.deltas.is_empty() {
            let _ = self.db.insert_deltas(&payload.deltas);
            let is_guest = |h: &str, ip: &str| self.vnet.is_guest_ip(h, ip);
            let _ = self.alerts.evaluate_deltas(&self.db, &payload.deltas, &is_guest);
        }

        let host_id_for_ack = payload.host_id.clone();
        let payload_seq = payload.seq;
        let mut guard = self.hosts.write().unwrap();
        let mut need_full = false;
        // A host back after an outage, or seen for the first time since this hub started (the
        // hub forgets which hosts it alerted about when it restarts): its heartbeat alerts have
        // cleared by themselves.
        let returning = guard.get(&payload.host_id).map_or(true, |r| r.offline_alerted);

        match guard.get_mut(&payload.host_id) {
            Some(rec) => {
                let boot_changed = rec.boot_id != payload.boot_id;
                rec.hostname = payload.hostname;
                rec.tailscale_ip = Some(display_ip);
                rec.agent_url = Some(agent_url);
                rec.last_seen_ts = now_ms;
                rec.os_info = payload.os_info;
                rec.collector_mode = payload.collector_mode;
                rec.agent_mem_mb = payload.self_mem_mb;
                rec.offline_alerted = false;

                if let Some(snap) = payload.full_snapshot {
                    rec.boot_id = payload.boot_id;
                    rec.last_seq = payload.seq;
                    rec.snapshot_hash = snap.snapshot_hash.clone();
                    rec.snapshot = Some(snap);
                } else if boot_changed
                    || rec.snapshot.is_none()
                    || rec.snapshot_hash != payload.snapshot_hash
                {
                    need_full = true;
                } else {
                    rec.last_seq = payload.seq;
                }
            }
            None => {
                let has_snap = payload.full_snapshot.is_some();
                if !has_snap {
                    need_full = true;
                }
                guard.insert(
                    payload.host_id.clone(),
                    LiveHostRecord {
                        host_id: payload.host_id,
                        hostname: payload.hostname,
                        boot_id: payload.boot_id,
                        last_seq: payload.seq,
                        tailscale_ip: Some(display_ip),
                        agent_url: Some(agent_url),
                        last_seen_ts: now_ms,
                        is_local: false,
                        os_info: payload.os_info,
                        collector_mode: payload.collector_mode,
                        agent_mem_mb: payload.self_mem_mb,
                        snapshot_hash: payload.snapshot_hash,
                        snapshot: payload.full_snapshot,
                        offline_alerted: false,
                        last_ui_view_ms: 0,
                    },
                );
            }
        }

        let ui_watching = guard
            .get(&host_id_for_ack)
            .is_some_and(|r| now_ms - r.last_ui_view_ms <= UI_WATCH_WINDOW_MS);
        drop(guard);
        if returning {
            self.db.resolve_open_alerts(
                &host_id_for_ack,
                "host_heartbeat_lost",
                "Resolved automatically: the host reported again.",
            );
        }

        IngestAck {
            ok: true,
            ack_seq: payload_seq,
            need_full_snapshot: need_full,
            ui_watching,
        }
    }

    /// Records that a hub UI just fetched `host_id`'s snapshot.
    pub fn note_ui_view(&self, host_id: &str) {
        if let Some(rec) = self.hosts.write().unwrap().get_mut(host_id) {
            rec.last_ui_view_ms = now_unix_ms();
        }
    }

    pub fn check_heartbeats(&self) {
        let now_ms = now_unix_ms();
        let mut to_alert = Vec::new();
        {
            let mut guard = self.hosts.write().unwrap();
            for rec in guard.values_mut() {
                if rec.is_local {
                    continue;
                }
                let elapsed = now_ms - rec.last_seen_ts;
                if elapsed > self.heartbeat_timeout_ms && !rec.offline_alerted {
                    rec.offline_alerted = true;
                    to_alert.push((rec.host_id.clone(), (elapsed / 1000) as u64));
                }
            }
        }
        for (host_id, sec_ago) in to_alert {
            let _ = self
                .alerts
                .fire_host_offline_alert(&self.db, &host_id, sec_ago, now_ms);
        }
    }

    pub fn list_hosts(&self) -> Vec<HostStatusSummary> {
        let now_ms = now_unix_ms();
        let guard = self.hosts.read().unwrap();
        let mut list: Vec<HostStatusSummary> = guard
            .values()
            .map(|r| {
                let online = r.is_local || (now_ms - r.last_seen_ts <= self.heartbeat_timeout_ms);
                let lan_ips = r.snapshot.as_ref().map(|s| s.meta.lan_ips.clone()).unwrap_or_default();
                let virtual_ifaces = r
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.meta.virtual_ifaces.clone())
                    .unwrap_or_default();
                let (apps, conns, agents) = r
                    .snapshot
                    .as_ref()
                    .map(|s| {
                        (
                            s.summary.listening_apps,
                            s.summary.active_connections,
                            s.summary.active_agents_count,
                        )
                    })
                    .unwrap_or((0, 0, 0));
                HostStatusSummary {
                    host_id: r.host_id.clone(),
                    hostname: r.hostname.clone(),
                    tailscale_ip: r.tailscale_ip.clone(),
                    agent_url: r.agent_url.clone(),
                    last_seen_ts: r.last_seen_ts,
                    online,
                    is_local: r.is_local,
                    os_info: r.os_info.clone(),
                    collector_mode: r.collector_mode.clone(),
                    agent_mem_mb: r.agent_mem_mb,
                    listening_apps: apps,
                    active_connections: conns,
                    active_agents: agents,
                    lan_ips,
                    virtual_ifaces,
                    jobs: r.snapshot.as_ref().map(|s| s.jobs.clone()).unwrap_or_default(),
                }
            })
            .collect();

        // Put remote monitored hosts (e.g. HostB) first, then local Hub host
        list.sort_by(|a, b| a.is_local.cmp(&b.is_local).then_with(|| a.host_id.cmp(&b.host_id)));
        list
    }

    pub fn get_host_snapshot(&self, host_id: Option<&str>) -> Option<Snapshot> {
        let guard = self.hosts.read().unwrap();
        if let Some(id) = host_id {
            return guard.get(id).and_then(|r| r.snapshot.clone());
        }
        // Default to first remote host if online (HostB), else local host
        let now_ms = now_unix_ms();
        if let Some(remote) = guard
            .values()
            .find(|r| !r.is_local && now_ms - r.last_seen_ts <= self.heartbeat_timeout_ms && r.snapshot.is_some())
        {
            return remote.snapshot.clone();
        }
        guard
            .get(&self.local_host_id)
            .and_then(|r| r.snapshot.clone())
    }

    pub fn get_remote_agent_url(&self, host_id: &str) -> Option<String> {
        let guard = self.hosts.read().unwrap();
        guard.get(host_id).and_then(|r| r.agent_url.clone())
    }

    /// Proxies a signed HMAC Step-1 double-verification challenge request to a remote agent.
    pub fn proxy_challenge_to_agent(
        &self,
        agent_url: &str,
        viewer_ip: &str,
        req: &ChallengeRequest,
    ) -> Result<ChallengeResponse, (u16, String)> {
        let path = "/api/internal/actions/challenge";
        let url = format!("{}{}", agent_url.trim_end_matches('/'), path);
        let body_bytes = serde_json::to_vec(req).map_err(|e| (500, e.to_string()))?;
        let ts_sec = now_unix_ms() / 1000;
        let nonce = generate_hex_token(12);
        let sig = sign_hmac_request(&self.shared_secret, "POST", path, ts_sec, &nonce, &body_bytes);

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(6))
            .build();
        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("X-PW-Viewer-IP", viewer_ip)
            .set(HEADER_PW_TS, &ts_sec.to_string())
            .set(HEADER_PW_NONCE, &nonce)
            .set(HEADER_PW_SIG, &sig)
            .send_bytes(&body_bytes);

        match resp {
            Ok(r) => r
                .into_json::<ChallengeResponse>()
                .map_err(|e| (502, format!("invalid response from remote agent: {e}"))),
            Err(ureq::Error::Status(code, r)) => {
                let err_json: serde_json::Value = r.into_json().unwrap_or_default();
                let msg = err_json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("remote agent rejected challenge")
                    .to_string();
                Err((code, msg))
            }
            Err(e) => Err((502, format!("failed reaching remote agent at {agent_url}: {e}"))),
        }
    }

    /// Proxies a signed HMAC Step-2 double-verification execution request to a remote agent.
    pub fn proxy_execute_to_agent(
        &self,
        host_id: &str,
        agent_url: &str,
        viewer_ip: &str,
        req: &ExecuteRequest,
    ) -> Result<ExecuteResponse, (u16, String)> {
        let path = "/api/internal/actions/execute";
        let url = format!("{}{}", agent_url.trim_end_matches('/'), path);
        let body_bytes = serde_json::to_vec(req).map_err(|e| (500, e.to_string()))?;
        let ts_sec = now_unix_ms() / 1000;
        let nonce = generate_hex_token(12);
        let sig = sign_hmac_request(&self.shared_secret, "POST", path, ts_sec, &nonce, &body_bytes);

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(8))
            .build();
        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("X-PW-Viewer-IP", viewer_ip)
            .set(HEADER_PW_TS, &ts_sec.to_string())
            .set(HEADER_PW_NONCE, &nonce)
            .set(HEADER_PW_SIG, &sig)
            .send_bytes(&body_bytes);

        match resp {
            Ok(r) => {
                let exec_res = r
                    .into_json::<ExecuteResponse>()
                    .map_err(|e| (502, format!("invalid response from remote agent: {e}")))?;
                if let Some(ref snap) = exec_res.snapshot {
                    let mut guard = self.hosts.write().unwrap();
                    if let Some(rec) = guard.get_mut(host_id) {
                        rec.snapshot_hash = snap.snapshot_hash.clone();
                        rec.snapshot = Some(snap.clone());
                        rec.last_seen_ts = now_unix_ms();
                    }
                }
                Ok(exec_res)
            }
            Err(ureq::Error::Status(code, r)) => {
                let err_json: serde_json::Value = r.into_json().unwrap_or_default();
                let msg = err_json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("remote agent failed execution")
                    .to_string();
                Err((code, msg))
            }
            Err(e) => Err((502, format!("failed reaching remote agent at {agent_url}: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_sync_and_wildcard_baseline_alert_engine_works() {
        let hub = HubService::new_in_memory(
            "HostA".into(),
            "secret1234567890".into(),
            &["llama.exe".into()],
        )
        .unwrap();

        // Seed trusted baseline port 22 on HostB
        hub.db
            .upsert_host("HostB", "HostB", Some("100.64.0.2"), Some("http://100.64.0.2:9422"), 1000, "Win11", "win32+etw", 5.2)
            .unwrap();
        hub.db
            .seed_host_port_baseline("HostB", &[(22, "sshd.exe".into())], 1000)
            .unwrap();

        // Delta without full snapshot on new boot_id must ask for full snapshot
        let ack1 = hub.ingest_remote(
            IngestPayload {
                host_id: "HostB".into(),
                hostname: "HostB".into(),
                boot_id: "boot-1".into(),
                seq: 1,
                tailscale_ip: Some("100.64.0.2".into()),
                agent_port: 9422,
                os_info: "Win11".into(),
                collector_mode: "win32+etw".into(),
                self_mem_mb: 5.2,
                snapshot_hash: "abc".into(),
                deltas: vec![DeltaEvent {
                    id: "ev1".into(),
                    seq: 1,
                    ts: 2000,
                    host_id: "HostB".into(),
                    event_type: "PortOpened".into(),
                    severity: "warn".into(),
                    port: Some(18888),
                    proto: Some("TCP".into()),
                    pid: Some(4321),
                    process_name: Some("python.exe".into()),
                    remote_ip: None,
                    peer_name: None,
                    exit_code: None,
                    intentional: false,
                    wildcard_bind: true,
                    summary: "TCP :18888 opened by python.exe on 0.0.0.0/::".into(),
                    detail_json: "{}".into(),
                }],
                full_snapshot: None,
            },
            "100.64.0.2",
        );
        assert!(ack1.need_full_snapshot);
        assert_eq!(hub.db.unacked_alert_count(), 1);

        // Trusting port 18888 auto-acknowledges the alert
        hub.db
            .trust_port("HostB", 18888, "python.exe", 3000)
            .unwrap();
        assert_eq!(hub.db.unacked_alert_count(), 0);
    }

    #[test]
    fn a_host_reporting_again_clears_its_heartbeat_alerts_only() {
        let hub = HubService::new_in_memory("HostA".into(), "secret1234567890".into(), &[]).unwrap();
        // Left open by an earlier hub run: one heartbeat alert, one unrelated alert.
        hub.db.insert_alert(1_000, "HostB", "host_heartbeat_lost", "critical", None, None, "lost", "d").unwrap();
        hub.db.insert_alert(1_000, "HostB", "watched_process_crash", "warn", None, Some("x.exe"), "crash", "d").unwrap();
        let payload = || IngestPayload {
            host_id: "HostB".into(),
            hostname: "HostB".into(),
            boot_id: "boot-1".into(),
            seq: 1,
            tailscale_ip: Some("100.64.0.2".into()),
            agent_port: 9422,
            os_info: "Win11".into(),
            collector_mode: "win32+etw".into(),
            self_mem_mb: 5.2,
            snapshot_hash: "abc".into(),
            deltas: Vec::new(),
            full_snapshot: None,
        };
        hub.ingest_remote(payload(), "100.64.0.2");
        assert_eq!(hub.db.unacked_alert_count(), 1, "only the heartbeat alert is resolved");
        let open = hub.db.list_alerts(true, 10).unwrap();
        assert!(open.iter().all(|a| a.rule_id != "host_heartbeat_lost"));
    }
}
