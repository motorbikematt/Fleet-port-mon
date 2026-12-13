//! Baseline-and-change watch for host-only virtual adapters (Hyper-V switch, WSL, Docker,
//! VirtualBox, VMware).
//!
//! For each host the hub learns, for 24 hours, which virtual adapters exist, which ports are
//! bound to their addresses, and which services guests reach through them. After that it
//! raises one alert per item it has never seen and adds the item to the baseline at once, so
//! the same item never alerts twice, not even after a hub restart. A known adapter vanishing
//! or coming back (WSL and Docker do this as their VMs start and stop) is recorded in History
//! only.
//!
//! Items are keyed by adapter alias and by (proto, port, process), never by IP address:
//! Hyper-V and WSL pick new subnets on reboot, and guest addresses move with them.

use crate::alerts::AlertEngine;
use crate::db::HubDatabase;
use portwatch_core::auth::generate_hex_token;
use portwatch_core::{AlertRecord, DeltaEvent, Snapshot, VirtualIface};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::sync::Mutex;

/// How long a host's virtual adapters are learned silently before changes raise alerts.
pub const LEARN_MS: i64 = 24 * 60 * 60 * 1000;

/// What one snapshot shows on one virtual adapter.
#[derive(Debug, Clone, Default)]
struct AdapterObs {
    name: String,
    kind: String,
    cidrs: Vec<String>,
    /// key -> label, e.g. `UDP:137:System` -> `UDP 137 (System)`.
    listeners: BTreeMap<String, String>,
    /// key -> (label, one guest address seen), keyed by the service the guest reached.
    guests: BTreeMap<String, (String, String)>,
    /// Remote addresses inside this adapter's subnet seen connected to its own IP.
    guest_ips: HashSet<String>,
}

fn adapter_key(name: &str) -> String {
    format!("adapter|{name}")
}

fn listener_key(adapter: &str, key: &str) -> String {
    format!("listen|{adapter}|{key}")
}

fn guest_key(adapter: &str, key: &str) -> String {
    format!("guest|{adapter}|{key}")
}

/// (network, mask) for an address and prefix length; `None` for anything but IPv4 /8../32.
fn subnet_of(ip: &str, prefix_len: u8) -> Option<(u32, u32)> {
    let ip: Ipv4Addr = ip.parse().ok()?;
    if !(8..=32).contains(&prefix_len) {
        return None;
    }
    let mask = u32::MAX << (32 - u32::from(prefix_len));
    Some((u32::from(ip) & mask, mask))
}

fn in_subnets(ip: &str, subnets: &[(u32, u32)]) -> bool {
    ip.parse::<Ipv4Addr>()
        .is_ok_and(|a| subnets.iter().any(|&(net, mask)| u32::from(a) & mask == net))
}

fn observe(ifaces: &[VirtualIface], snap: &Snapshot) -> Vec<AdapterObs> {
    let mut out = Vec::with_capacity(ifaces.len());
    for iface in ifaces {
        let ips: HashSet<&str> = iface.addrs.iter().map(|a| a.ip.as_str()).collect();
        let subnets: Vec<(u32, u32)> = iface
            .addrs
            .iter()
            .filter_map(|a| subnet_of(&a.ip, a.prefix_len))
            .collect();
        let mut obs = AdapterObs {
            name: iface.name.clone(),
            kind: iface.kind.clone(),
            cidrs: iface
                .addrs
                .iter()
                .map(|a| format!("{}/{}", a.ip, a.prefix_len))
                .collect(),
            ..Default::default()
        };
        for s in &snap.services {
            // OS-assigned and dynamic-range ports change on every restart; they are noise here.
            if s.ephemeral || s.port >= 49152 {
                continue;
            }
            let key = format!("{}:{}:{}", s.proto, s.port, s.process_name);
            // Only binds to the adapter's own address count. Wildcard binds are reachable from
            // every interface and are watched by the wildcard-bind rule instead.
            let bound_here = s.binds.iter().any(|b| {
                b.rsplit_once(':')
                    .is_some_and(|(ip, _)| ips.contains(ip.trim_matches(['[', ']'])))
            });
            if bound_here {
                obs.listeners
                    .insert(key.clone(), format!("{} {} ({})", s.proto, s.port, s.process_name));
            }
            for c in &s.connections {
                if ips.contains(c.local_ip.as_str()) && !ips.contains(c.remote_ip.as_str()) {
                    // A guest sits on the adapter's own subnet and reached the adapter's own
                    // address; anything else (e.g. routed through it) is not exempted.
                    if in_subnets(&c.remote_ip, &subnets) {
                        obs.guest_ips.insert(c.remote_ip.clone());
                    }
                    obs.guests.entry(key.clone()).or_insert_with(|| {
                        (
                            format!("{} {} ({})", s.proto, s.port, s.process_name),
                            c.remote_ip.clone(),
                        )
                    });
                }
            }
        }
        out.push(obs);
    }
    out
}

fn fingerprint(obs: &[AdapterObs]) -> u64 {
    let mut h = DefaultHasher::new();
    for a in obs {
        a.name.hash(&mut h);
        a.kind.hash(&mut h);
        a.cidrs.hash(&mut h);
        for k in a.listeners.keys() {
            k.hash(&mut h);
        }
        for k in a.guests.keys() {
            k.hash(&mut h);
        }
    }
    h.finish()
}

#[derive(Default)]
struct HostState {
    learn_until: i64,
    known: HashSet<String>,
    /// adapter name -> present in the last observation. Absent from the map until the first
    /// observation after a hub start, so a restart records no vanish/return events.
    present: HashMap<String, bool>,
    last_fingerprint: Option<u64>,
    /// Remote addresses the last snapshot showed connected to a virtual adapter's own IP.
    guest_ips: HashSet<String>,
}

#[derive(Default)]
pub struct VnetWatch {
    hosts: Mutex<HashMap<String, HostState>>,
}

/// What one evaluation produced, returned for tests and logging.
#[derive(Debug, Default)]
pub struct VnetOutcome {
    pub alerts: Vec<AlertRecord>,
    pub history: Vec<DeltaEvent>,
    pub learned: usize,
}

fn history_event(host_id: &str, ts: i64, event_type: &str, summary: String) -> DeltaEvent {
    DeltaEvent {
        id: generate_hex_token(6),
        seq: 0,
        ts,
        host_id: host_id.to_string(),
        event_type: event_type.to_string(),
        severity: "info".to_string(),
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

impl VnetWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when the host's last snapshot showed `ip`, an address inside a virtual adapter's
    /// subnet, connected to that adapter's own address: that host's VM, WSL or container.
    /// Being inside a virtual subnet is not enough: a LAN machine whose address overlaps a
    /// virtual subnet must still raise its non-Tailscale alert.
    pub fn is_guest_ip(&self, host_id: &str, ip: &str) -> bool {
        let guard = self.hosts.lock().unwrap();
        guard.get(host_id).is_some_and(|h| h.guest_ips.contains(ip))
    }

    /// Compares `snap`'s virtual adapters with the host's baseline. Does nothing for agents
    /// that do not report adapters (`virtual_ifaces: None`) or when nothing changed since the
    /// last call.
    pub fn evaluate(
        &self,
        db: &HubDatabase,
        alerts: &AlertEngine,
        host_id: &str,
        snap: &Snapshot,
        now_ms: i64,
    ) -> VnetOutcome {
        let mut out = VnetOutcome::default();
        let Some(ifaces) = snap.meta.virtual_ifaces.as_ref() else {
            return out;
        };
        let obs = observe(ifaces, snap);
        let fp = fingerprint(&obs);

        let mut guard = self.hosts.lock().unwrap();
        let state = match guard.get_mut(host_id) {
            Some(s) => s,
            None => {
                let (learn_until, known) = db.vnet_load_host(host_id, now_ms + LEARN_MS);
                guard.entry(host_id.to_string()).or_insert(HostState {
                    learn_until,
                    known,
                    ..Default::default()
                })
            }
        };
        // Refreshed on every snapshot: a new guest address reaching a known service does not
        // change the fingerprint.
        state.guest_ips = obs.iter().flat_map(|a| a.guest_ips.iter().cloned()).collect();
        if state.last_fingerprint == Some(fp) {
            return out;
        }
        state.last_fingerprint = Some(fp);

        let learning = now_ms < state.learn_until;
        let mut new_keys: Vec<String> = Vec::new();

        // Presence: a known adapter vanishing or returning is History, not an alert.
        let seen: HashSet<&str> = obs.iter().map(|a| a.name.as_str()).collect();
        let first_look = state.present.is_empty();
        // Only disappearances here; returns are spotted below when the adapter is re-inserted.
        for (name, was_present) in state.present.iter_mut() {
            if *was_present && !seen.contains(name.as_str()) {
                *was_present = false;
                out.history.push(history_event(
                    host_id,
                    now_ms,
                    "VirtualAdapterGone",
                    format!("Virtual adapter {name} is gone (its VM, WSL or container network stopped)"),
                ));
            }
        }

        for a in &obs {
            let akey = adapter_key(&a.name);
            let cidrs = a.cidrs.join(", ");
            let returning = state.present.insert(a.name.clone(), true) == Some(false);
            if returning && !first_look {
                out.history.push(history_event(
                    host_id,
                    now_ms,
                    "VirtualAdapterBack",
                    format!("Virtual adapter {} ({}) is back at {cidrs}", a.name, a.kind),
                ));
            }

            if !state.known.contains(&akey) {
                state.known.insert(akey.clone());
                new_keys.push(akey);
                // A brand-new adapter's contents join the baseline under its one alert.
                for k in a.listeners.keys() {
                    let key = listener_key(&a.name, k);
                    if state.known.insert(key.clone()) {
                        new_keys.push(key);
                    }
                }
                for k in a.guests.keys() {
                    let key = guest_key(&a.name, k);
                    if state.known.insert(key.clone()) {
                        new_keys.push(key);
                    }
                }
                if !learning {
                    let mut contents: Vec<String> = a.listeners.values().cloned().collect();
                    contents.extend(a.guests.values().map(|(l, ip)| format!("guest {ip} -> {l}")));
                    let detail = format!(
                        "New {} virtual adapter {} at {cidrs}. It links this machine to its own VMs, WSL or containers. Open now: {}.",
                        a.kind,
                        a.name,
                        if contents.is_empty() { "nothing".to_string() } else { contents.join(", ") }
                    );
                    let title = format!("[{host_id}] New virtual adapter: {} ({})", a.name, a.kind);
                    out.alerts.extend(alerts.emit_alert(
                        db, now_ms, host_id, "virtual_adapter_new", "warn", None, None, &title, &detail,
                    ));
                }
                continue;
            }

            for (k, label) in &a.listeners {
                let key = listener_key(&a.name, k);
                if !state.known.insert(key.clone()) {
                    continue;
                }
                new_keys.push(key);
                if learning {
                    continue;
                }
                let (port, process) = port_and_process(k);
                let title = format!("[{host_id}] New port on {}: {label}", a.name);
                let detail = format!(
                    "{label} is now bound to {} ({cidrs}), a {} host-only adapter. Only this machine's VMs, WSL or containers can reach it.",
                    a.name, a.kind
                );
                out.alerts.extend(alerts.emit_alert(
                    db, now_ms, host_id, "virtual_new_listener", "warn", port, process, &title, &detail,
                ));
            }

            for (k, (label, ip)) in &a.guests {
                let key = guest_key(&a.name, k);
                if !state.known.insert(key.clone()) {
                    continue;
                }
                new_keys.push(key);
                if learning {
                    continue;
                }
                let (port, process) = port_and_process(k);
                let title = format!("[{host_id}] Guest on {} reached {label}", a.name);
                let detail = format!(
                    "A guest at {ip} on {} ({}, {cidrs}) connected to {label} for the first time.",
                    a.name, a.kind
                );
                out.alerts.extend(alerts.emit_alert(
                    db, now_ms, host_id, "virtual_new_guest", "warn", port, process, &title, &detail,
                ));
            }
        }
        drop(guard);

        out.learned = if learning { new_keys.len() } else { 0 };
        if !new_keys.is_empty() {
            let _ = db.vnet_add_items(host_id, &new_keys, now_ms);
        }
        if !out.history.is_empty() {
            let _ = db.insert_deltas(&out.history);
        }
        out
    }
}

/// Splits an item key `PROTO:PORT:PROCESS` into its port and process.
fn port_and_process(key: &str) -> (Option<u16>, Option<&str>) {
    let mut it = key.splitn(3, ':');
    let _proto = it.next();
    let port = it.next().and_then(|p| p.parse().ok());
    (port, it.next())
}

#[cfg(test)]
mod tests {
    use super::*;
    use portwatch_core::{IfaceAddr, ServiceConnection, ServiceEntry, TopologyGraph};

    fn iface(name: &str, kind: &str, ip: &str, len: u8) -> VirtualIface {
        VirtualIface {
            name: name.into(),
            kind: kind.into(),
            addrs: vec![IfaceAddr { ip: ip.into(), prefix_len: len }],
        }
    }

    fn svc(proto: &str, port: u16, process: &str, binds: &[&str]) -> ServiceEntry {
        let mut s: ServiceEntry = serde_json::from_value(serde_json::json!({
            "id": format!("{proto}:{port}"), "proto": proto, "port": port, "pid": 4, "ppid": 0,
            "processName": process, "exePath": "", "cmd": "", "hint": "", "category": "system",
            "user": "", "memMb": 0.0, "uptimeSec": null, "creationTime": 0, "isSelf": false,
            "protected": false, "caution": null, "binds": [], "scopes": [], "connections": [],
            "activeCount": 0, "totalConnCount": 0, "uniqueClientCount": 0, "clients": [],
            "childProcesses": []
        }))
        .unwrap();
        s.binds = binds.iter().map(|b| b.to_string()).collect();
        s
    }

    fn snap(ifaces: Option<Vec<VirtualIface>>, services: Vec<ServiceEntry>) -> Snapshot {
        let mut s: Snapshot = serde_json::from_value(serde_json::json!({
            "meta": {"hostId":"H","hostname":"H","platform":"","uptimeSec":0,"selfPid":1,"selfMemMb":0.0,
                     "pollIntervalMs":1000,"collectDurationMs":0,"collectorSource":"","etwActive":false,
                     "hubConnected":true,"mode":"agent","totalMemGb":0.0,"usedMemGb":0.0,"cpuCount":1,"ts":0},
            "summary": {"listeningTotal":0,"listeningApps":0,"listeningSystem":0,"activeConnections":0,
                        "uniqueClients":0,"uniqueRemoteClients":0,"sshSessionsCount":0,"activeAgentsCount":0},
            "services": [], "clients": [], "sshSessions": [], "agents": [], "recentSshLogins": [],
            "topology": serde_json::to_value(TopologyGraph::default()).unwrap(), "history": [], "snapshotHash": ""
        }))
        .unwrap();
        s.meta.virtual_ifaces = ifaces;
        s.services = services;
        s
    }

    fn hub() -> (HubDatabase, AlertEngine, VnetWatch) {
        (HubDatabase::open_in_memory().unwrap(), AlertEngine::new(&[], false), VnetWatch::new())
    }

    #[test]
    fn learns_silently_then_alerts_once_per_new_item() {
        let (db, alerts, w) = hub();
        let sw = || iface("vEthernet (Default Switch)", "Hyper-V", "10.200.0.1", 20);
        let base = vec![svc("UDP", 137, "System", &["10.200.0.1:137"])];

        let r = w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw()]), base.clone()), 1_000);
        assert!(r.alerts.is_empty());
        assert_eq!(r.learned, 2, "adapter + listener learned");

        // After learning: a new port bound to the switch alerts once.
        let t = 1_000 + LEARN_MS + 1;
        let mut more = base.clone();
        more.push(svc("TCP", 8080, "python.exe", &["10.200.0.1:8080"]));
        let r = w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw()]), more.clone()), t);
        assert_eq!(r.alerts.len(), 1);
        assert_eq!(r.alerts[0].rule_id, "virtual_new_listener");
        assert_eq!(r.alerts[0].port, Some(8080));

        // Same state again, and a fresh watcher (hub restart) reading the DB: no repeat.
        assert!(w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw()]), more.clone()), t + 1).alerts.is_empty());
        let w2 = VnetWatch::new();
        assert!(w2.evaluate(&db, &alerts, "H", &snap(Some(vec![sw()]), more), t + 2).alerts.is_empty());
    }

    #[test]
    fn subnet_change_on_reboot_is_not_a_new_item() {
        let (db, alerts, w) = hub();
        let a = iface("vEthernet (WSL)", "WSL", "10.201.16.1", 20);
        let b = iface("vEthernet (WSL)", "WSL", "10.202.32.1", 20);
        w.evaluate(&db, &alerts, "H", &snap(Some(vec![a]), vec![svc("TCP", 53, "svchost.exe", &["10.201.16.1:53"])]), 0);
        let r = w.evaluate(
            &db,
            &alerts,
            "H",
            &snap(Some(vec![b]), vec![svc("TCP", 53, "svchost.exe", &["10.202.32.1:53"])]),
            LEARN_MS + 5,
        );
        assert!(r.alerts.is_empty());
    }

    #[test]
    fn new_adapter_alerts_once_and_known_adapter_coming_and_going_is_history() {
        let (db, alerts, w) = hub();
        let sw = iface("vEthernet (Default Switch)", "Hyper-V", "10.200.0.1", 20);
        let wsl = iface("vEthernet (WSL)", "WSL", "10.201.0.1", 20);
        w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw.clone()]), vec![]), 0);

        let t = LEARN_MS + 10;
        let r = w.evaluate(
            &db,
            &alerts,
            "H",
            &snap(Some(vec![sw.clone(), wsl.clone()]), vec![svc("UDP", 53, "svchost.exe", &["10.201.0.1:53"])]),
            t,
        );
        assert_eq!(r.alerts.len(), 1, "one alert for the adapter, its port included");
        assert_eq!(r.alerts[0].rule_id, "virtual_adapter_new");
        assert!(r.alerts[0].detail.contains("UDP 53 (svchost.exe)"));

        let r = w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw.clone()]), vec![]), t + 1);
        assert!(r.alerts.is_empty());
        assert_eq!(r.history.len(), 1);
        assert_eq!(r.history[0].event_type, "VirtualAdapterGone");

        let r = w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw, wsl]), vec![]), t + 2);
        assert!(r.alerts.is_empty());
        assert_eq!(r.history[0].event_type, "VirtualAdapterBack");
    }

    #[test]
    fn older_agent_without_the_field_is_ignored() {
        let (db, alerts, w) = hub();
        w.evaluate(&db, &alerts, "H", &snap(Some(vec![iface("vEthernet (X)", "Hyper-V", "10.9.0.1", 24)]), vec![]), 0);
        let r = w.evaluate(&db, &alerts, "H", &snap(None, vec![]), LEARN_MS + 1);
        assert!(r.alerts.is_empty() && r.history.is_empty());
    }

    #[test]
    fn guest_connection_alerts_by_service_not_by_guest_ip() {
        let (db, alerts, w) = hub();
        let sw = || iface("vEthernet (Default Switch)", "Hyper-V", "10.200.0.1", 20);
        w.evaluate(&db, &alerts, "H", &snap(Some(vec![sw()]), vec![]), 0);

        let with_guest = |guest: &str| {
            let mut s = svc("TCP", 5432, "postgres.exe", &["0.0.0.0:5432"]);
            let conn: ServiceConnection = serde_json::from_value(serde_json::json!({
                "localIp": "10.200.0.1", "localPort": 5432, "remoteIp": guest, "remotePort": 50000,
                "state": "ESTABLISHED", "pid": 4,
                "client": {"ip": guest, "displayName": guest, "isLocal": false, "isTailscale": false,
                           "isLan": true, "tailscalePeer": null, "sshUser": null, "sshMethod": null}
            }))
            .unwrap();
            s.connections.push(conn);
            snap(Some(vec![sw()]), vec![s])
        };
        let t = LEARN_MS + 1;
        let r = w.evaluate(&db, &alerts, "H", &with_guest("10.200.3.4"), t);
        assert_eq!(r.alerts.len(), 1);
        assert_eq!(r.alerts[0].rule_id, "virtual_new_guest");
        assert!(r.alerts[0].detail.contains("10.200.3.4"));
        // A different guest address reaching the same service is not new.
        assert!(w.evaluate(&db, &alerts, "H", &with_guest("10.200.9.9"), t + 1).alerts.is_empty());
        // Only addresses seen on the adapter count as guests, not the whole subnet.
        assert!(w.is_guest_ip("H", "10.200.9.9"));
        assert!(!w.is_guest_ip("H", "10.200.3.4"), "no longer connected");
        assert!(!w.is_guest_ip("H", "10.200.7.7"), "in the subnet but never seen on the adapter");
        // Off-subnet address reaching the adapter IP is not exempted.
        w.evaluate(&db, &alerts, "H", &with_guest("192.0.2.50"), t + 2);
        assert!(!w.is_guest_ip("H", "192.0.2.50"));
    }
}
