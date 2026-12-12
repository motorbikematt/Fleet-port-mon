use portwatch_core::auth::{generate_confirm_code, generate_hex_token};
use portwatch_core::*;
use portwatch_win::control::{close_tcp_connection, terminate_verified_target};
use portwatch_win::eventlog::*;
use portwatch_win::{now_unix_ms, WinCollector};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

struct StoredChallenge {
    confirm_code: String,
    action: String,
    pid: u32,
    creation_time: u64,
    process_name: String,
    client_ip: String,
    expires_at_ms: i64,
    target: ChallengeTarget,
    /// Set for `close-conn`.
    conn: Option<ConnTarget>,
}

/// Self-contained local double-verification controller + bounded local audit ring
/// used by both Agent/Drop-In mode and Hub's local host executor.
pub struct LocalActionManager {
    host_id: String,
    enable_event_log: bool,
    challenges: Mutex<HashMap<String, StoredChallenge>>,
    local_audit: Mutex<VecDeque<AuditEntry>>,
}

impl LocalActionManager {
    pub fn new(host_id: String, enable_event_log: bool) -> Self {
        Self {
            host_id,
            enable_event_log,
            challenges: Mutex::new(HashMap::new()),
            local_audit: Mutex::new(VecDeque::with_capacity(200)),
        }
    }

    pub fn record_audit(&self, entry: AuditEntry) {
        let mut guard = self.local_audit.lock().unwrap();
        if guard.len() >= 200 {
            guard.pop_back();
        }
        guard.push_front(entry);
    }

    pub fn list_local_audit(&self) -> Vec<AuditEntry> {
        self.local_audit.lock().unwrap().iter().cloned().collect()
    }

    pub fn issue_challenge(
        &self,
        collector: &mut WinCollector,
        hub_connected: bool,
        client_ip: &str,
        req: &ChallengeRequest,
    ) -> Result<(ChallengeResponse, AuditEntry), (u16, String, Option<AuditEntry>)> {
        if req.action == "close-conn" {
            return self.issue_close_challenge(collector, hub_connected, client_ip, req);
        }
        let pid = req.pid;
        let action = if req.action == "kill-tree" {
            "kill-tree".to_string()
        } else {
            "stop".to_string()
        };

        if pid <= 4 {
            return Err((400, "Invalid target PID.".to_string(), None));
        }

        if pid == std::process::id() {
            let aud = self.make_audit(
                client_ip,
                "challenge-blocked",
                Some(&action),
                Some(pid),
                Some("portwatch.exe"),
                vec![],
                Some(false),
                "protected-self-process",
            );
            self.record_audit(aud.clone());
            if self.enable_event_log {
                let _ = write_windows_event(
                    "warn",
                    EVENT_ID_ACTION_BLOCKED,
                    &format!("Blocked termination challenge against PortWatch self PID {pid} from {client_ip}"),
                );
            }
            return Err((
                403,
                format!("Process PID {pid} belongs to PortWatch itself and is protected."),
                Some(aud),
            ));
        }

        let (snapshot, _) = collector.collect(hub_connected);
        let Some(target) = find_target_in_snapshot(&snapshot, pid) else {
            return Err((
                404,
                format!("Process PID {pid} was not found in active telemetry."),
                None,
            ));
        };

        if target.protected {
            let ports: Vec<u16> = target.ports.iter().map(|p| p.port).collect();
            let aud = self.make_audit(
                client_ip,
                "challenge-blocked",
                Some(&action),
                Some(pid),
                Some(&target.process_name),
                ports,
                Some(false),
                "protected-process",
            );
            self.record_audit(aud.clone());
            if self.enable_event_log {
                let _ = write_windows_event(
                    "warn",
                    EVENT_ID_ACTION_BLOCKED,
                    &format!(
                        "Blocked termination challenge against protected process {} (PID {pid}) from {client_ip}",
                        target.process_name
                    ),
                );
            }
            return Err((
                403,
                format!(
                    "Process \"{}\" (PID {pid}) is protected and cannot be terminated.",
                    target.process_name
                ),
                Some(aud),
            ));
        }

        if let Some(ref expected) = req.process_name {
            if !expected.is_empty() && !target.process_name.eq_ignore_ascii_case(expected) {
                return Err((
                    409,
                    format!(
                        "PID {pid} now belongs to \"{}\" instead of \"{expected}\". Aborted to prevent PID-reuse error.",
                        target.process_name
                    ),
                    None,
                ));
            }
        }

        let now_ms = now_unix_ms();
        let challenge_id = generate_hex_token(16);
        let confirm_code = generate_confirm_code();
        let expires_at_ms = now_ms + 60_000;
        let ports: Vec<u16> = target.ports.iter().map(|p| p.port).collect();

        {
            let mut guard = self.challenges.lock().unwrap();
            guard.retain(|_, ch| ch.expires_at_ms > now_ms);
            guard.insert(
                challenge_id.clone(),
                StoredChallenge {
                    confirm_code: confirm_code.clone(),
                    action: action.clone(),
                    pid: target.pid,
                    creation_time: target.creation_time,
                    process_name: target.process_name.clone(),
                    client_ip: client_ip.to_string(),
                    expires_at_ms,
                    target: target.clone(),
                    conn: None,
                },
            );
        }

        let aud = self.make_audit(
            client_ip,
            "challenge-issued",
            Some(&action),
            Some(target.pid),
            Some(&target.process_name),
            ports.clone(),
            None,
            &format!("Challenge issued for {} (PID {})", target.process_name, target.pid),
        );
        self.record_audit(aud.clone());

        if self.enable_event_log {
            let _ = write_windows_event(
                "info",
                EVENT_ID_CHALLENGE_ISSUED,
                &format!(
                    "Verification challenge issued by {client_ip} for {action} on {} (PID {}, ports {:?})",
                    target.process_name, target.pid, ports
                ),
            );
        }

        Ok((
            ChallengeResponse {
                challenge_id,
                confirm_code,
                expires_in_sec: 60,
                action,
                target,
            },
            aud,
        ))
    }

    pub fn execute_challenge(
        &self,
        collector: &mut WinCollector,
        hub_connected: bool,
        client_ip: &str,
        req: &ExecuteRequest,
    ) -> Result<(ExecuteResponse, AuditEntry, Vec<DeltaEvent>), (u16, String, Option<AuditEntry>)> {
        let now_ms = now_unix_ms();
        let typed = req.typed_confirmation.trim().to_ascii_uppercase();

        let ch = {
            let mut guard = self.challenges.lock().unwrap();
            guard.retain(|_, c| c.expires_at_ms > now_ms);
            let Some(existing) = guard.get(&req.challenge_id) else {
                return Err((
                    404,
                    "Verification challenge not found, expired, or already used. Please initiate again.".to_string(),
                    None,
                ));
            };
            if existing.client_ip != client_ip {
                return Err((
                    403,
                    "Verification challenge must be confirmed from the same viewer IP.".to_string(),
                    None,
                ));
            }
            if !req.checkbox_confirmed {
                return Err((
                    400,
                    "First verification step (impact confirmation checkbox) was not checked.".to_string(),
                    None,
                ));
            }
            if typed != existing.confirm_code {
                return Err((
                    400,
                    "Confirmation code does not match. Check the 4-character code and try again.".to_string(),
                    None,
                ));
            }
            // Single-use consumption
            guard.remove(&req.challenge_id).unwrap()
        };

        if ch.action == "close-conn" {
            return self.execute_close(collector, hub_connected, client_ip, ch);
        }

        // Re-scan live processes right before terminating
        let (live_snap, pre_deltas) = collector.collect(hub_connected);
        let Some(live_target) = find_target_in_snapshot(&live_snap, ch.pid) else {
            let aud = self.make_audit(
                client_ip,
                "action-aborted",
                Some(&ch.action),
                Some(ch.pid),
                Some(&ch.process_name),
                ch.target.ports.iter().map(|p| p.port).collect(),
                Some(false),
                "process-already-exited",
            );
            self.record_audit(aud.clone());
            return Err((
                404,
                format!("Process {} (PID {}) has already exited.", ch.process_name, ch.pid),
                Some(aud),
            ));
        };

        if live_target.protected || !live_target.process_name.eq_ignore_ascii_case(&ch.process_name) {
            let aud = self.make_audit(
                client_ip,
                "action-aborted",
                Some(&ch.action),
                Some(ch.pid),
                Some(&ch.process_name),
                ch.target.ports.iter().map(|p| p.port).collect(),
                Some(false),
                "identity-mismatch",
            );
            self.record_audit(aud.clone());
            return Err((
                409,
                "Process identity changed before execution. Aborted for safety.".to_string(),
                Some(aud),
            ));
        }

        let ports: Vec<u16> = ch.target.ports.iter().map(|p| p.port).collect();
        let live_procs = collector.latest_processes().clone();
        // Pre-mark target as intentionally stopped so watched-process alert suppression sees it
        collector.mark_intentional_stop(&[ch.pid]);

        let term_res =
            terminate_verified_target(ch.pid, ch.creation_time, &ch.action, &live_procs);

        match term_res {
            Ok((msg, killed_pids)) => {
                collector.mark_intentional_stop(&killed_pids);
                std::thread::sleep(std::time::Duration::from_millis(250));
                let (updated_snap, mut post_deltas) = collector.collect(hub_connected);
                let mut all_deltas = pre_deltas;
                all_deltas.append(&mut post_deltas);

                let aud = self.make_audit(
                    client_ip,
                    "action-executed",
                    Some(&ch.action),
                    Some(ch.pid),
                    Some(&ch.process_name),
                    ports.clone(),
                    Some(true),
                    &msg,
                );
                self.record_audit(aud.clone());

                if self.enable_event_log {
                    let _ = write_windows_event(
                        "info",
                        EVENT_ID_PROCESS_TERMINATED,
                        &format!(
                            "Double-verified {} executed by {client_ip} on {} (PID {}, ports {:?}): {msg}",
                            ch.action, ch.process_name, ch.pid, ports
                        ),
                    );
                }

                Ok((
                    ExecuteResponse {
                        ok: true,
                        message: msg,
                        pid: ch.pid,
                        process_name: ch.process_name,
                        action: ch.action,
                        snapshot: Some(updated_snap),
                    },
                    aud,
                    all_deltas,
                ))
            }
            Err(err_msg) => {
                let aud = self.make_audit(
                    client_ip,
                    "action-executed",
                    Some(&ch.action),
                    Some(ch.pid),
                    Some(&ch.process_name),
                    ports,
                    Some(false),
                    &err_msg,
                );
                self.record_audit(aud.clone());
                Err((500, err_msg, Some(aud)))
            }
        }
    }

    /// Challenge for dropping one TCP connection. The owning PID comes from live telemetry,
    /// never from the request, and PortWatch's own sockets (hub link, dashboard) are refused.
    fn issue_close_challenge(
        &self,
        collector: &mut WinCollector,
        hub_connected: bool,
        client_ip: &str,
        req: &ChallengeRequest,
    ) -> Result<(ChallengeResponse, AuditEntry), (u16, String, Option<AuditEntry>)> {
        let action = "close-conn".to_string();
        let Some(want) = req.conn.clone() else {
            return Err((400, "close-conn needs the connection's local/remote IP and port.".into(), None));
        };
        let tuple = conn_label(&want);
        if !close_supported(&want) {
            return Err((
                400,
                format!("{tuple} is an IPv6 or dual-stack connection; Windows can only close individual IPv4 TCP connections. Stop the owning process instead."),
                None,
            ));
        }

        let (snapshot, _) = collector.collect(hub_connected);
        let Some(conn) = find_conn(&snapshot, &want) else {
            return Err((404, format!("Connection {tuple} was not found in active telemetry."), None));
        };
        if conn.state != "ESTABLISHED" {
            return Err((
                409,
                format!("Connection {tuple} is {}, not ESTABLISHED; Windows clears it on its own.", conn.state),
                None,
            ));
        }
        let pid = conn.pid;
        let peer = Some(conn.client.display_name.clone()).filter(|n| !n.is_empty() && *n != conn.remote_ip);

        if pid == std::process::id() {
            let aud = self.make_audit(
                client_ip,
                "challenge-blocked",
                Some(&action),
                Some(pid),
                Some("portwatch.exe"),
                vec![want.local_port],
                Some(false),
                &format!("protected-self-connection {tuple}"),
            );
            self.record_audit(aud.clone());
            if self.enable_event_log {
                let _ = write_windows_event(
                    "warn",
                    EVENT_ID_ACTION_BLOCKED,
                    &format!("Blocked close of PortWatch's own connection {tuple} from {client_ip}"),
                );
            }
            return Err((403, format!("Connection {tuple} belongs to PortWatch itself and is protected."), Some(aud)));
        }

        let Some(mut target) = find_target_in_snapshot(&snapshot, pid) else {
            return Err((404, format!("Owner PID {pid} of {tuple} was not found in active telemetry."), None));
        };
        target.conn = Some(want.clone());
        target.conn_peer = peer;

        let now_ms = now_unix_ms();
        let challenge_id = generate_hex_token(16);
        let confirm_code = generate_confirm_code();
        let expires_at_ms = now_ms + 60_000;
        {
            let mut guard = self.challenges.lock().unwrap();
            guard.retain(|_, ch| ch.expires_at_ms > now_ms);
            guard.insert(
                challenge_id.clone(),
                StoredChallenge {
                    confirm_code: confirm_code.clone(),
                    action: action.clone(),
                    pid,
                    creation_time: target.creation_time,
                    process_name: target.process_name.clone(),
                    client_ip: client_ip.to_string(),
                    expires_at_ms,
                    target: target.clone(),
                    conn: Some(want.clone()),
                },
            );
        }

        let aud = self.make_audit(
            client_ip,
            "challenge-issued",
            Some(&action),
            Some(pid),
            Some(&target.process_name),
            vec![want.local_port],
            None,
            &format!("Challenge issued to close {tuple} owned by {} (PID {pid})", target.process_name),
        );
        self.record_audit(aud.clone());
        if self.enable_event_log {
            let _ = write_windows_event(
                "info",
                EVENT_ID_CHALLENGE_ISSUED,
                &format!("Verification challenge issued by {client_ip} to close {tuple} owned by {} (PID {pid})", target.process_name),
            );
        }

        Ok((
            ChallengeResponse { challenge_id, confirm_code, expires_in_sec: 60, action, target },
            aud,
        ))
    }

    /// Re-checks that the same process still owns the same connection, then drops it.
    fn execute_close(
        &self,
        collector: &mut WinCollector,
        hub_connected: bool,
        client_ip: &str,
        ch: StoredChallenge,
    ) -> Result<(ExecuteResponse, AuditEntry, Vec<DeltaEvent>), (u16, String, Option<AuditEntry>)> {
        let want = ch.conn.clone().expect("close-conn challenge always stores its connection");
        let tuple = conn_label(&want);
        let ports = vec![want.local_port];

        let (live_snap, mut all_deltas) = collector.collect(hub_connected);
        let still_same = find_conn(&live_snap, &want)
            .filter(|c| c.pid == ch.pid && c.state == "ESTABLISHED")
            .and_then(|c| find_target_in_snapshot(&live_snap, c.pid))
            .is_some_and(|t| t.creation_time == ch.creation_time);
        if !still_same {
            let aud = self.make_audit(
                client_ip,
                "action-aborted",
                Some(&ch.action),
                Some(ch.pid),
                Some(&ch.process_name),
                ports,
                Some(false),
                &format!("connection-gone-or-owner-changed {tuple}"),
            );
            self.record_audit(aud.clone());
            return Err((
                409,
                format!("Connection {tuple} has already closed or changed owner. Nothing was done."),
                Some(aud),
            ));
        }

        match close_tcp_connection(&want.local_ip, want.local_port, &want.remote_ip, want.remote_port) {
            Ok(msg) => {
                std::thread::sleep(std::time::Duration::from_millis(150));
                let (updated_snap, mut post) = collector.collect(hub_connected);
                all_deltas.append(&mut post);
                let msg = format!("{msg} {} (PID {}) is still running.", ch.process_name, ch.pid);
                let aud = self.make_audit(
                    client_ip,
                    "action-executed",
                    Some(&ch.action),
                    Some(ch.pid),
                    Some(&ch.process_name),
                    ports,
                    Some(true),
                    &msg,
                );
                self.record_audit(aud.clone());
                if self.enable_event_log {
                    let _ = write_windows_event(
                        "info",
                        EVENT_ID_CONNECTION_CLOSED,
                        &format!("Double-verified close-conn executed by {client_ip}: {msg}"),
                    );
                }
                Ok((
                    ExecuteResponse {
                        ok: true,
                        message: msg,
                        pid: ch.pid,
                        process_name: ch.process_name,
                        action: ch.action,
                        snapshot: Some(updated_snap),
                    },
                    aud,
                    all_deltas,
                ))
            }
            Err(err_msg) => {
                let aud = self.make_audit(
                    client_ip,
                    "action-executed",
                    Some(&ch.action),
                    Some(ch.pid),
                    Some(&ch.process_name),
                    ports,
                    Some(false),
                    &err_msg,
                );
                self.record_audit(aud.clone());
                Err((500, err_msg, Some(aud)))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_audit(
        &self,
        client_ip: &str,
        event_type: &str,
        action: Option<&str>,
        pid: Option<u32>,
        process_name: Option<&str>,
        ports: Vec<u16>,
        ok: Option<bool>,
        detail: &str,
    ) -> AuditEntry {
        AuditEntry {
            id: generate_hex_token(6),
            ts: now_unix_ms(),
            host_id: self.host_id.clone(),
            client_ip: client_ip.to_string(),
            event_type: event_type.to_string(),
            action: action.map(|s| s.to_string()),
            pid,
            process_name: process_name.map(|s| s.to_string()),
            ports,
            ok,
            detail: detail.to_string(),
        }
    }
}

pub fn find_target_in_snapshot(snapshot: &Snapshot, pid: u32) -> Option<ChallengeTarget> {
    let matching_svcs: Vec<&ServiceEntry> =
        snapshot.services.iter().filter(|s| s.pid == pid).collect();
    let matching_agent = snapshot.agents.iter().find(|a| a.pid == pid);

    let mut tree_node: Option<&ProcessTreeNode> = None;
    for s in &snapshot.ssh_sessions {
        if let Some(found) = search_tree_pid(s.tree.as_ref(), pid) {
            tree_node = Some(found);
            break;
        }
    }

    if matching_svcs.is_empty() && matching_agent.is_none() && tree_node.is_none() {
        return None;
    }

    let primary_svc = matching_svcs.first().copied();
    let process_name = primary_svc
        .map(|s| s.process_name.clone())
        .or_else(|| matching_agent.map(|a| a.name.clone()))
        .or_else(|| tree_node.map(|t| t.name.clone()))
        .unwrap_or_else(|| format!("PID {pid}"));

    let creation_time = primary_svc
        .map(|s| s.creation_time)
        .or_else(|| matching_agent.map(|a| a.creation_time))
        .or_else(|| tree_node.map(|t| t.creation_time))
        .unwrap_or(0);

    let cmd = primary_svc
        .map(|s| s.cmd.clone())
        .or_else(|| matching_agent.map(|a| a.cmd.clone()))
        .or_else(|| tree_node.map(|t| t.cmd.clone()))
        .unwrap_or_default();

    let user = primary_svc
        .map(|s| s.user.clone())
        .or_else(|| matching_agent.map(|a| a.user.clone()))
        .or_else(|| tree_node.map(|t| t.user.clone()))
        .unwrap_or_default();

    let mem_mb = primary_svc
        .map(|s| s.mem_mb)
        .or_else(|| matching_agent.map(|a| a.mem_mb))
        .or_else(|| tree_node.map(|t| t.mem_mb))
        .unwrap_or(0.0);

    let protected = primary_svc.map(|s| s.protected).unwrap_or(false)
        || matching_agent.map(|a| a.protected).unwrap_or(false)
        || tree_node.map(|t| t.protected).unwrap_or(false);

    let caution = primary_svc
        .and_then(|s| s.caution.clone())
        .or_else(|| tree_node.and_then(|t| t.caution.clone()))
        .or_else(|| {
            if process_name.to_ascii_lowercase().starts_with("sshd") {
                Some("ssh-daemon".to_string())
            } else {
                None
            }
        });

    let ports: Vec<TargetPortImpact> = matching_svcs
        .iter()
        .map(|s| TargetPortImpact {
            port: s.port,
            proto: s.proto.clone(),
            active_count: s.active_count,
            hint: s.hint.clone(),
        })
        .collect();

    let mut active_clients = Vec::new();
    let mut seen_ips = HashSet::new();
    for s in &matching_svcs {
        for c in &s.clients {
            if c.active_count > 0 && seen_ips.insert(c.ip.clone()) {
                active_clients.push(TargetClientImpact {
                    ip: c.ip.clone(),
                    display_name: c.display_name.clone(),
                    active_count: c.active_count,
                });
            }
        }
    }

    let mut child_processes = Vec::new();
    if let Some(svc) = primary_svc {
        child_processes.extend(svc.child_processes.clone());
    } else if let Some(tn) = tree_node {
        collect_tree_children(tn, &mut child_processes);
    }

    Some(ChallengeTarget {
        pid,
        creation_time,
        process_name,
        cmd,
        user,
        mem_mb,
        protected,
        caution,
        ports,
        active_clients,
        child_processes,
        conn: None,
        conn_peer: None,
    })
}

fn find_conn<'a>(snapshot: &'a Snapshot, want: &ConnTarget) -> Option<&'a ServiceConnection> {
    snapshot.services.iter().flat_map(|s| s.connections.iter()).find(|c| {
        c.local_port == want.local_port
            && c.remote_port == want.remote_port
            && c.local_ip == want.local_ip
            && c.remote_ip == want.remote_ip
    })
}

fn conn_label(c: &ConnTarget) -> String {
    format!("{}:{} <-> {}:{}", c.local_ip, c.local_port, c.remote_ip, c.remote_port)
}

/// Windows can close a single connection only from the IPv4 TCP table.
fn close_supported(c: &ConnTarget) -> bool {
    c.local_ip.parse::<std::net::Ipv4Addr>().is_ok() && c.remote_ip.parse::<std::net::Ipv4Addr>().is_ok()
}

fn search_tree_pid<'a>(node: Option<&'a ProcessTreeNode>, pid: u32) -> Option<&'a ProcessTreeNode> {
    let n = node?;
    if n.pid == pid {
        return Some(n);
    }
    for ch in &n.children {
        if let Some(found) = search_tree_pid(Some(ch), pid) {
            return Some(found);
        }
    }
    None
}

fn collect_tree_children(node: &ProcessTreeNode, out: &mut Vec<ChildProcessBrief>) {
    for ch in &node.children {
        out.push(ChildProcessBrief {
            pid: ch.pid,
            name: ch.name.clone(),
            mem_mb: ch.mem_mb,
        });
        collect_tree_children(ch, out);
    }
}
