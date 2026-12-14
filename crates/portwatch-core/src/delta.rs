use crate::auth::{generate_hex_token, sha256_hex};
use crate::{AgentEntry, DeltaEvent, ServiceEntry, Snapshot, SshLoginEvent};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// Canonical hash of current active services, remote client pairs, and agent PIDs
/// so Hub and Agent detect state divergence immediately.
pub fn compute_snapshot_hash(
    services: &[ServiceEntry],
    agents: &[AgentEntry],
) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(services.len() + agents.len());
    for s in services {
        if (s.category == "system" && s.active_count == 0) || s.ephemeral {
            continue;
        }
        let mut client_ips: Vec<&str> = s
            .clients
            .iter()
            .filter(|c| c.active_count > 0)
            .map(|c| c.ip.as_str())
            .collect();
        client_ips.sort_unstable();
        parts.push(format!(
            "S:{}:{}:{}:{}:{}",
            s.proto,
            s.port,
            s.pid,
            s.process_name,
            client_ips.join(",")
        ));
    }
    for a in agents {
        parts.push(format!("A:{}:{}:{}", a.pid, a.creation_time, a.name));
    }
    parts.sort_unstable();
    sha256_hex(parts.join("|").as_bytes())
}

/// Folds watched-job state into a snapshot hash, so an agent's job result reaches the hub
/// even when nothing else changed. With no jobs the hash is returned unchanged.
pub fn extend_snapshot_hash_with_jobs(hash: String, jobs: &[crate::JobStatus]) -> String {
    if jobs.is_empty() {
        return hash;
    }
    let mut s = hash;
    for j in jobs {
        s.push_str(&format!("|J:{}:{}:{}", j.name, j.last_record_id, j.state));
    }
    sha256_hex(s.as_bytes())
}

#[derive(Debug, Clone)]
struct CoalescedClientSlot {
    remote_ip: String,
    peer_name: String,
    port: u16,
    process_name: String,
    first_seen_ms: i64,
    last_active_ms: i64,
    currently_active: bool,
    burst_connects: usize,
}

#[derive(Debug, Clone)]
pub struct ExitedProcessInfo {
    pub pid: u32,
    pub creation_time: u64,
    pub exit_code: Option<u32>,
    pub intentional: bool,
}

/// Stateful diff engine producing coalesced `DeltaEvent` records with monotonic sequence numbers.
pub struct DeltaEngine {
    host_id: String,
    next_seq: u64,
    initialized: bool,
    coalesce_window_ms: i64,
    prev_services: HashMap<String, ServiceEntry>,
    prev_agents: HashMap<(u32, u64), AgentEntry>,
    client_slots: BTreeMap<(String, u16), CoalescedClientSlot>,
    last_ssh_record_id: u64,
}

impl DeltaEngine {
    pub fn new(host_id: String, coalesce_window_ms: i64) -> Self {
        Self {
            host_id,
            next_seq: 1,
            initialized: false,
            coalesce_window_ms,
            prev_services: HashMap::new(),
            prev_agents: HashMap::new(),
            client_slots: BTreeMap::new(),
            last_ssh_record_id: 0,
        }
    }

    pub fn current_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq += 1;
        s
    }

    /// A host-level event that is not derived from a snapshot diff (e.g. the Tailscale IP
    /// changed). It gets the next sequence number so the hub ingests it like any other delta.
    pub fn host_event(&mut self, ts: i64, event_type: &str, severity: &str, summary: String) -> DeltaEvent {
        DeltaEvent {
            id: generate_hex_token(6),
            seq: self.alloc_seq(),
            ts,
            host_id: self.host_id.clone(),
            event_type: event_type.to_string(),
            severity: severity.to_string(),
            port: None,
            proto: None,
            pid: None,
            process_name: None,
            remote_ip: None,
            peer_name: None,
            exit_code: None,
            intentional: false,
            wildcard_bind: false,
            summary,
            detail_json: String::from("{}"),
        }
    }

    pub fn process_snapshot(
        &mut self,
        snap: &Snapshot,
        exited_info: &[ExitedProcessInfo],
    ) -> Vec<DeltaEvent> {
        let now = snap.meta.ts;
        let mut events = Vec::new();

        let curr_services: HashMap<String, ServiceEntry> = snap
            .services
            .iter()
            .filter(|s| s.category != "system" && !s.ephemeral)
            .map(|s| (s.id.clone(), s.clone()))
            .collect();

        let curr_agents: HashMap<(u32, u64), AgentEntry> = snap
            .agents
            .iter()
            .map(|a| ((a.pid, a.creation_time), a.clone()))
            .collect();

        let exit_lookup: HashMap<u32, &ExitedProcessInfo> =
            exited_info.iter().map(|e| (e.pid, e)).collect();

        if !self.initialized {
            self.initialized = true;
            self.prev_services = curr_services;
            self.prev_agents = curr_agents;
            if let Some(max_rec) = snap.recent_ssh_logins.iter().map(|l| l.record_id).max() {
                self.last_ssh_record_id = max_rec;
            }
            for s in &snap.services {
                if s.category == "system" {
                    continue;
                }
                for c in &s.clients {
                    if c.active_count > 0 {
                        self.client_slots.insert(
                            (c.ip.clone(), s.port),
                            CoalescedClientSlot {
                                remote_ip: c.ip.clone(),
                                peer_name: c.display_name.clone(),
                                port: s.port,
                                process_name: s.process_name.clone(),
                                first_seen_ms: now,
                                last_active_ms: now,
                                currently_active: true,
                                burst_connects: 1,
                            },
                        );
                    }
                }
            }
            return events;
        }

        // 1. PortOpened / PortClosed
        for (id, svc) in &curr_services {
            if !self.prev_services.contains_key(id) {
                let wildcard = svc.scopes.iter().any(|sc| sc == "all");
                let seq = self.alloc_seq();
                events.push(DeltaEvent {
                    id: generate_hex_token(6),
                    seq,
                    ts: now,
                    host_id: self.host_id.clone(),
                    event_type: "PortOpened".to_string(),
                    severity: if wildcard { "warn" } else { "info" }.to_string(),
                    port: Some(svc.port),
                    proto: Some(svc.proto.clone()),
                    pid: Some(svc.pid),
                    process_name: Some(svc.process_name.clone()),
                    remote_ip: None,
                    peer_name: None,
                    exit_code: None,
                    intentional: false,
                    wildcard_bind: wildcard,
                    summary: format!(
                        "{} :{} opened by {} (PID {}){}",
                        svc.proto,
                        svc.port,
                        svc.process_name,
                        svc.pid,
                        if wildcard { " on 0.0.0.0/::" } else { "" }
                    ),
                    detail_json: serde_json::json!({
                        "binds": svc.binds,
                        "scopes": svc.scopes,
                        "category": svc.category,
                        "hint": svc.hint,
                        "cmd": svc.cmd,
                        "user": svc.user,
                    })
                    .to_string(),
                });
            }
        }

        for (id, old_svc) in &self.prev_services {
            if !curr_services.contains_key(id) {
                let ex = exit_lookup.get(&old_svc.pid);
                let intentional = ex.map(|e| e.intentional).unwrap_or(false);
                let seq = self.next_seq;
                self.next_seq += 1;
                events.push(DeltaEvent {
                    id: generate_hex_token(6),
                    seq,
                    ts: now,
                    host_id: self.host_id.clone(),
                    event_type: "PortClosed".to_string(),
                    severity: "info".to_string(),
                    port: Some(old_svc.port),
                    proto: Some(old_svc.proto.clone()),
                    pid: Some(old_svc.pid),
                    process_name: Some(old_svc.process_name.clone()),
                    remote_ip: None,
                    peer_name: None,
                    exit_code: ex.and_then(|e| e.exit_code),
                    intentional,
                    wildcard_bind: false,
                    summary: format!(
                        "{} :{} closed ({} PID {})",
                        old_svc.proto, old_svc.port, old_svc.process_name, old_svc.pid
                    ),
                    detail_json: serde_json::json!({
                        "category": old_svc.category,
                        "hint": old_svc.hint,
                        "intentional": intentional,
                    })
                    .to_string(),
                });
            }
        }

        // 2. Client connections with 10s flap coalescing
        let mut active_pairs: HashSet<(String, u16)> = HashSet::new();
        for svc in curr_services.values() {
            for c in &svc.clients {
                if c.active_count == 0 {
                    continue;
                }
                let key = (c.ip.clone(), svc.port);
                active_pairs.insert(key.clone());
                if let Some(slot) = self.client_slots.get_mut(&key) {
                    if !slot.currently_active {
                        slot.currently_active = true;
                        slot.burst_connects += 1;
                    }
                    slot.last_active_ms = now;
                    slot.peer_name = c.display_name.clone();
                } else {
                    self.client_slots.insert(
                        key,
                        CoalescedClientSlot {
                            remote_ip: c.ip.clone(),
                            peer_name: c.display_name.clone(),
                            port: svc.port,
                            process_name: svc.process_name.clone(),
                            first_seen_ms: now,
                            last_active_ms: now,
                            currently_active: true,
                            burst_connects: 1,
                        },
                    );
                    let sev = if !c.is_tailscale && !c.is_local {
                        "warn"
                    } else {
                        "info"
                    };
                    let seq = self.alloc_seq();
                    events.push(DeltaEvent {
                        id: generate_hex_token(6),
                        seq,
                        ts: now,
                        host_id: self.host_id.clone(),
                        event_type: "ClientConnected".to_string(),
                        severity: sev.to_string(),
                        port: Some(svc.port),
                        proto: Some(svc.proto.clone()),
                        pid: Some(svc.pid),
                        process_name: Some(svc.process_name.clone()),
                        remote_ip: Some(c.ip.clone()),
                        peer_name: Some(c.display_name.clone()),
                        exit_code: None,
                        intentional: false,
                        wildcard_bind: false,
                        summary: format!(
                            "{} ({}) connected to :{} ({})",
                            c.display_name, c.ip, svc.port, svc.process_name
                        ),
                        detail_json: serde_json::json!({
                            "isTailscale": c.is_tailscale,
                            "isLocal": c.is_local,
                            "sshUser": c.ssh_user,
                            "activeCount": c.active_count,
                        })
                        .to_string(),
                    });
                }
            }
        }

        let mut expired_keys = Vec::new();
        for (key, slot) in &mut self.client_slots {
            if !active_pairs.contains(key) {
                slot.currently_active = false;
                if now - slot.last_active_ms >= self.coalesce_window_ms {
                    expired_keys.push(key.clone());
                }
            }
        }
        for key in expired_keys {
            if let Some(slot) = self.client_slots.remove(&key) {
                let dur_sec = ((slot.last_active_ms - slot.first_seen_ms).max(0)) / 1000;
                let seq = self.alloc_seq();
                events.push(DeltaEvent {
                    id: generate_hex_token(6),
                    seq,
                    ts: now,
                    host_id: self.host_id.clone(),
                    event_type: "ClientDisconnected".to_string(),
                    severity: "info".to_string(),
                    port: Some(slot.port),
                    proto: Some("TCP".to_string()),
                    pid: None,
                    process_name: Some(slot.process_name.clone()),
                    remote_ip: Some(slot.remote_ip.clone()),
                    peer_name: Some(slot.peer_name.clone()),
                    exit_code: None,
                    intentional: false,
                    wildcard_bind: false,
                    summary: format!(
                        "{} ({}) disconnected from :{} ({}s, {} burst(s))",
                        slot.peer_name, slot.remote_ip, slot.port, dur_sec, slot.burst_connects
                    ),
                    detail_json: serde_json::json!({
                        "durationSec": dur_sec,
                        "burstConnects": slot.burst_connects,
                    })
                    .to_string(),
                });
            }
        }

        // 3. Agent / LLM process start & exit
        for (key, agent) in &curr_agents {
            if !self.prev_agents.contains_key(key) {
                let seq = self.alloc_seq();
                events.push(DeltaEvent {
                    id: generate_hex_token(6),
                    seq,
                    ts: now,
                    host_id: self.host_id.clone(),
                    event_type: "AgentStarted".to_string(),
                    severity: "info".to_string(),
                    port: agent.ports.first().copied(),
                    proto: None,
                    pid: Some(agent.pid),
                    process_name: Some(agent.name.clone()),
                    remote_ip: None,
                    peer_name: None,
                    exit_code: None,
                    intentional: false,
                    wildcard_bind: false,
                    summary: format!(
                        "{} started (PID {}{}{})",
                        agent.name,
                        agent.pid,
                        if agent.via_ssh { ", via SSH" } else { "" },
                        if !agent.hint.is_empty() {
                            format!(", {}", agent.hint)
                        } else {
                            String::new()
                        }
                    ),
                    detail_json: serde_json::json!({
                        "kind": agent.kind,
                        "badge": agent.badge,
                        "user": agent.user,
                        "viaSsh": agent.via_ssh,
                        "cmd": agent.cmd,
                    })
                    .to_string(),
                });
            }
        }

        for (key, old_agent) in &self.prev_agents {
            if !curr_agents.contains_key(key) {
                let ex = exit_lookup.get(&old_agent.pid);
                let exit_code = ex.and_then(|e| e.exit_code);
                let intentional = ex.map(|e| e.intentional).unwrap_or(false);
                // CTRL_C_EXIT on Windows is 0xC000013A (3221225786)
                let clean_exit = intentional
                    || matches!(exit_code, None | Some(0) | Some(0xC000_013A));
                let sev = if old_agent.kind == "llm-server" && !clean_exit {
                    "critical"
                } else {
                    "info"
                };
                let seq = self.next_seq;
                self.next_seq += 1;
                events.push(DeltaEvent {
                    id: generate_hex_token(6),
                    seq,
                    ts: now,
                    host_id: self.host_id.clone(),
                    event_type: "AgentExited".to_string(),
                    severity: sev.to_string(),
                    port: old_agent.ports.first().copied(),
                    proto: None,
                    pid: Some(old_agent.pid),
                    process_name: Some(old_agent.name.clone()),
                    remote_ip: None,
                    peer_name: None,
                    exit_code,
                    intentional,
                    wildcard_bind: false,
                    summary: format!(
                        "{} exited (PID {}{}{})",
                        old_agent.name,
                        old_agent.pid,
                        exit_code
                            .map(|c| format!(", exit={c}"))
                            .unwrap_or_default(),
                        if intentional { ", stopped via PortWatch" } else { "" }
                    ),
                    detail_json: serde_json::json!({
                        "kind": old_agent.kind,
                        "exitCode": exit_code,
                        "intentional": intentional,
                    })
                    .to_string(),
                });
            }
        }

        // 4. New OpenSSH login records
        let mut new_logins: Vec<&SshLoginEvent> = snap
            .recent_ssh_logins
            .iter()
            .filter(|l| l.record_id > self.last_ssh_record_id)
            .collect();
        new_logins.sort_by_key(|l| l.record_id);
        for login in new_logins {
            self.last_ssh_record_id = login.record_id;
            let seq = self.alloc_seq();
            events.push(DeltaEvent {
                id: generate_hex_token(6),
                seq,
                ts: login.ts_ms,
                host_id: self.host_id.clone(),
                event_type: "SshLoginAccepted".to_string(),
                // A labelled key used outside its window or source is a warning (and an alert).
                severity: if login.unexpected.is_some() { "warn" } else { "info" }.to_string(),
                port: Some(22),
                proto: Some("TCP".to_string()),
                pid: None,
                process_name: Some("sshd.exe".to_string()),
                remote_ip: Some(login.ip.clone()),
                peer_name: None,
                exit_code: None,
                intentional: false,
                wildcard_bind: false,
                summary: {
                    let key = match (&login.key_label, &login.fingerprint) {
                        (Some(label), _) => format!(", key '{label}'"),
                        (None, Some(fp)) => format!(", key {fp}"),
                        _ => String::new(),
                    };
                    let mut s = format!(
                        "SSH login accepted for '{}' from {}:{} ({}{key})",
                        login.user, login.ip, login.port, login.method
                    );
                    if let Some(why) = &login.unexpected {
                        s.push_str(&format!(". Unexpected: {why}"));
                    }
                    s
                },
                detail_json: serde_json::json!({
                    "user": login.user,
                    "method": login.method,
                    "remotePort": login.port,
                    "keyType": login.key_type,
                    "fingerprint": login.fingerprint,
                    "keyLabel": login.key_label,
                    "unexpected": login.unexpected,
                })
                .to_string(),
            });
        }

        self.prev_services = curr_services;
        self.prev_agents = curr_agents;
        events
    }
}

/// Bounded RAM ring buffer holding unacknowledged `DeltaEvent`s while Hub is offline/rebooting.
pub struct DeltaRingBuffer {
    capacity: usize,
    buf: VecDeque<DeltaEvent>,
}

impl DeltaRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            buf: VecDeque::with_capacity(capacity.min(256)),
        }
    }

    pub fn push_all(&mut self, events: Vec<DeltaEvent>) {
        for ev in events {
            if self.buf.len() >= self.capacity {
                self.buf.pop_front();
            }
            self.buf.push_back(ev);
        }
    }

    pub fn ack_up_to(&mut self, ack_seq: u64) {
        while let Some(front) = self.buf.front() {
            if front.seq <= ack_seq {
                self.buf.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn pending(&self, max_batch: usize) -> Vec<DeltaEvent> {
        self.buf.iter().take(max_batch).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServiceClientRollup, SnapshotMeta, SnapshotSummary, TopologyGraph};

    fn dummy_snap(ts: i64, services: Vec<ServiceEntry>, agents: Vec<AgentEntry>) -> Snapshot {
        let hash = compute_snapshot_hash(&services, &agents);
        Snapshot {
            meta: SnapshotMeta {
                host_id: "HostB".into(),
                hostname: "HostB".into(),
                platform: "Windows 11".into(),
                uptime_sec: 100,
                tailscale_ip: Some("100.64.0.2".into()),
                tailscale_self: None,
                self_pid: 1,
                self_mem_mb: 5.0,
                poll_interval_ms: 3000,
                collect_duration_ms: 1,
                collector_source: "win32".into(),
                etw_active: false,
                hub_connected: true,
                mode: "agent".into(),
                total_mem_gb: 64.0,
                used_mem_gb: 16.0,
                cpu_count: 16,
                ts,
                collect_stats: None,
                token_meter: None,
                lan_ips: Vec::new(),
                peer_names: Default::default(),
                log_info: None, virtual_ifaces: None,
            },
            summary: SnapshotSummary::default(),
            services,
            clients: vec![],
            ssh_sessions: vec![],
            agents,
            recent_ssh_logins: vec![],
            topology: TopologyGraph::default(),
            history: vec![],
            snapshot_hash: hash,
            jobs: Vec::new(),
        }
    }

    fn make_svc(port: u16, pid: u32, clients: Vec<ServiceClientRollup>) -> ServiceEntry {
        ServiceEntry {
            id: format!("TCP:{port}:{pid}"),
            proto: "TCP".into(),
            port,
            pid,
            ppid: 1,
            process_name: "llama.exe".into(),
            exe_path: String::new(),
            cmd: String::new(),
            hint: String::new(),
            category: "ai".into(),
            user: "matt".into(),
            mem_mb: 100.0,
            uptime_sec: Some(10),
            creation_time: 1000,
            is_self: false,
            protected: false,
            caution: None,
            binds: vec![format!("0.0.0.0:{port}")],
            scopes: vec!["all".into()],
            connections: vec![],
            active_count: clients.iter().map(|c| c.active_count).sum(),
            total_conn_count: clients.len(),
            unique_client_count: clients.len(),
            clients,
            child_processes: vec![],
            bound_since_ms: None,
            ephemeral: false,
        }
    }

    #[test]
    fn ephemeral_udp_services_emit_no_port_deltas() {
        let mut eng = DeltaEngine::new("HostB".into(), 10_000);
        assert!(eng.process_snapshot(&dummy_snap(1_000, vec![], vec![]), &[]).is_empty());

        let mut quic = make_svc(61000, 700, vec![]);
        quic.id = "UDP:61000:700".into();
        quic.proto = "UDP".into();
        quic.category = "app".into();
        quic.ephemeral = true;

        // Appears, then disappears: neither PortOpened nor PortClosed.
        assert!(eng.process_snapshot(&dummy_snap(4_000, vec![quic], vec![]), &[]).is_empty());
        assert!(eng.process_snapshot(&dummy_snap(7_000, vec![], vec![]), &[]).is_empty());

        // Ephemeral services do not perturb the snapshot hash either.
        let mut q2 = make_svc(61001, 701, vec![]);
        q2.ephemeral = true;
        assert_eq!(compute_snapshot_hash(&[], &[]), compute_snapshot_hash(&[q2], &[]));
    }

    #[test]
    fn coalesces_flapping_client_and_tracks_port_lifecycle() {
        let mut eng = DeltaEngine::new("HostB".into(), 10_000);

        // Baseline tick
        let s0 = dummy_snap(1_000, vec![], vec![]);
        assert!(eng.process_snapshot(&s0, &[]).is_empty());

        // Port 9931 opens + client connects
        let client = ServiceClientRollup {
            ip: "100.64.0.1".into(),
            display_name: "HostA".into(),
            is_tailscale: true,
            is_local: false,
            tailscale_peer: None,
            ssh_user: None,
            active_count: 1,
            total_count: 1,
            states: BTreeMap::new(),
        };
        let s1 = dummy_snap(4_000, vec![make_svc(9931, 500, vec![client.clone()])], vec![]);
        let ev1 = eng.process_snapshot(&s1, &[]);
        assert_eq!(ev1.len(), 2); // PortOpened + ClientConnected

        // Client briefly drops at t=6s (< 10s coalesce window) -> NO disconnect spam!
        let s2 = dummy_snap(6_000, vec![make_svc(9931, 500, vec![])], vec![]);
        assert!(eng.process_snapshot(&s2, &[]).is_empty());

        // Client reconnects at t=8s -> coalesced into existing slot, NO duplicate ClientConnected!
        let s3 = dummy_snap(8_000, vec![make_svc(9931, 500, vec![client])], vec![]);
        assert!(eng.process_snapshot(&s3, &[]).is_empty());

        // Client stays gone for > 10s (t=20s) -> single ClientDisconnected summary emitted
        let s4 = dummy_snap(20_000, vec![make_svc(9931, 500, vec![])], vec![]);
        let ev4 = eng.process_snapshot(&s4, &[]);
        assert_eq!(ev4.len(), 1);
        assert_eq!(ev4[0].event_type, "ClientDisconnected");
        assert!(ev4[0].summary.contains("2 burst(s)"));
    }
}
