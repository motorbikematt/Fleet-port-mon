use portwatch_core::{AlertRecord, AuditEntry, DeltaEvent};
use rusqlite::{params, Connection};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

pub struct HubDatabase {
    conn: Mutex<Connection>,
}

impl HubDatabase {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(db_path)
            .map_err(|e| format!("failed opening SQLite DB {}: {e}", db_path.display()))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS hosts (
                 host_id TEXT PRIMARY KEY,
                 hostname TEXT NOT NULL,
                 tailscale_ip TEXT,
                 agent_url TEXT,
                 last_seen_ts INTEGER NOT NULL,
                 os_info TEXT NOT NULL,
                 collector_mode TEXT NOT NULL,
                 agent_mem_mb REAL NOT NULL DEFAULT 0,
                 baseline_seeded INTEGER NOT NULL DEFAULT 0
             );

             CREATE TABLE IF NOT EXISTS trusted_port_baseline (
                 host_id TEXT NOT NULL,
                 port INTEGER NOT NULL,
                 process_name TEXT NOT NULL,
                 created_ts INTEGER NOT NULL,
                 PRIMARY KEY (host_id, port)
             );

             CREATE TABLE IF NOT EXISTS delta_events (
                 pk INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_id TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 ts INTEGER NOT NULL,
                 host_id TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 port INTEGER,
                 proto TEXT,
                 pid INTEGER,
                 process_name TEXT,
                 remote_ip TEXT,
                 peer_name TEXT,
                 exit_code INTEGER,
                 intentional INTEGER NOT NULL DEFAULT 0,
                 wildcard_bind INTEGER NOT NULL DEFAULT 0,
                 summary TEXT NOT NULL,
                 detail_json TEXT NOT NULL,
                 UNIQUE(host_id, event_id)
             );
             CREATE INDEX IF NOT EXISTS idx_delta_ts ON delta_events(ts DESC);
             CREATE INDEX IF NOT EXISTS idx_delta_host_ts ON delta_events(host_id, ts DESC);

             CREATE TABLE IF NOT EXISTS audit_log (
                 id TEXT PRIMARY KEY,
                 ts INTEGER NOT NULL,
                 host_id TEXT NOT NULL,
                 client_ip TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 action TEXT,
                 pid INTEGER,
                 process_name TEXT,
                 ports_json TEXT NOT NULL,
                 ok INTEGER,
                 detail TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

             CREATE TABLE IF NOT EXISTS alerts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 host_id TEXT NOT NULL,
                 rule_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 port INTEGER,
                 process_name TEXT,
                 title TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 acknowledged INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_alerts_ack_ts ON alerts(acknowledged, ts DESC);
             CREATE TABLE IF NOT EXISTS vnet_hosts (
                 host_id TEXT PRIMARY KEY,
                 learn_until_ts INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vnet_items (
                 host_id TEXT NOT NULL,
                 item_key TEXT NOT NULL,
                 first_seen_ts INTEGER NOT NULL,
                 PRIMARY KEY (host_id, item_key)
             );",
        )
        .map_err(|e| format!("failed initializing SQLite schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        {
            let guard = db.conn.lock().unwrap();
            guard
                .execute_batch(
                    "CREATE TABLE hosts (
                         host_id TEXT PRIMARY KEY,
                         hostname TEXT NOT NULL,
                         tailscale_ip TEXT,
                         agent_url TEXT,
                         last_seen_ts INTEGER NOT NULL,
                         os_info TEXT NOT NULL,
                         collector_mode TEXT NOT NULL,
                         agent_mem_mb REAL NOT NULL DEFAULT 0,
                         baseline_seeded INTEGER NOT NULL DEFAULT 0
                     );
                     CREATE TABLE trusted_port_baseline (
                         host_id TEXT NOT NULL,
                         port INTEGER NOT NULL,
                         process_name TEXT NOT NULL,
                         created_ts INTEGER NOT NULL,
                         PRIMARY KEY (host_id, port)
                     );
                     CREATE TABLE delta_events (
                         pk INTEGER PRIMARY KEY AUTOINCREMENT,
                         event_id TEXT NOT NULL,
                         seq INTEGER NOT NULL,
                         ts INTEGER NOT NULL,
                         host_id TEXT NOT NULL,
                         event_type TEXT NOT NULL,
                         severity TEXT NOT NULL,
                         port INTEGER,
                         proto TEXT,
                         pid INTEGER,
                         process_name TEXT,
                         remote_ip TEXT,
                         peer_name TEXT,
                         exit_code INTEGER,
                         intentional INTEGER NOT NULL DEFAULT 0,
                         wildcard_bind INTEGER NOT NULL DEFAULT 0,
                         summary TEXT NOT NULL,
                         detail_json TEXT NOT NULL,
                         UNIQUE(host_id, event_id)
                     );
                     CREATE TABLE audit_log (
                         id TEXT PRIMARY KEY,
                         ts INTEGER NOT NULL,
                         host_id TEXT NOT NULL,
                         client_ip TEXT NOT NULL,
                         event_type TEXT NOT NULL,
                         action TEXT,
                         pid INTEGER,
                         process_name TEXT,
                         ports_json TEXT NOT NULL,
                         ok INTEGER,
                         detail TEXT NOT NULL
                     );
                     CREATE TABLE alerts (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         ts INTEGER NOT NULL,
                         host_id TEXT NOT NULL,
                         rule_id TEXT NOT NULL,
                         severity TEXT NOT NULL,
                         port INTEGER,
                         process_name TEXT,
                         title TEXT NOT NULL,
                         detail TEXT NOT NULL,
                         acknowledged INTEGER NOT NULL DEFAULT 0
                     );
             CREATE TABLE IF NOT EXISTS vnet_hosts (
                 host_id TEXT PRIMARY KEY,
                 learn_until_ts INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vnet_items (
                 host_id TEXT NOT NULL,
                 item_key TEXT NOT NULL,
                 first_seen_ts INTEGER NOT NULL,
                 PRIMARY KEY (host_id, item_key)
             );",
                )
                .map_err(|e| e.to_string())?;
        }
        Ok(db)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_host(
        &self,
        host_id: &str,
        hostname: &str,
        tailscale_ip: Option<&str>,
        agent_url: Option<&str>,
        last_seen_ts: i64,
        os_info: &str,
        collector_mode: &str,
        agent_mem_mb: f64,
    ) -> Result<bool, String> {
        let guard = self.conn.lock().unwrap();
        let seeded: Option<i64> = guard
            .query_row(
                "SELECT baseline_seeded FROM hosts WHERE host_id = ?1",
                params![host_id],
                |r| r.get(0),
            )
            .ok();

        guard
            .execute(
                "INSERT INTO hosts (host_id, hostname, tailscale_ip, agent_url, last_seen_ts, os_info, collector_mode, agent_mem_mb, baseline_seeded)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, COALESCE(?9, 0))
                 ON CONFLICT(host_id) DO UPDATE SET
                   hostname = excluded.hostname,
                   tailscale_ip = COALESCE(excluded.tailscale_ip, hosts.tailscale_ip),
                   agent_url = COALESCE(excluded.agent_url, hosts.agent_url),
                   last_seen_ts = excluded.last_seen_ts,
                   os_info = excluded.os_info,
                   collector_mode = excluded.collector_mode,
                   agent_mem_mb = excluded.agent_mem_mb",
                params![
                    host_id,
                    hostname,
                    tailscale_ip,
                    agent_url,
                    last_seen_ts,
                    os_info,
                    collector_mode,
                    agent_mem_mb,
                    seeded
                ],
            )
            .map_err(|e| e.to_string())?;

        Ok(seeded.unwrap_or(0) != 0)
    }

    pub fn seed_host_port_baseline(
        &self,
        host_id: &str,
        ports: &[(u16, String)],
        now_ms: i64,
    ) -> Result<(), String> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction().map_err(|e| e.to_string())?;
        for (port, pname) in ports {
            let _ = tx.execute(
                "INSERT OR IGNORE INTO trusted_port_baseline (host_id, port, process_name, created_ts)
                 VALUES (?1, ?2, ?3, ?4)",
                params![host_id, *port as i64, pname, now_ms],
            );
        }
        tx.execute(
            "UPDATE hosts SET baseline_seeded = 1 WHERE host_id = ?1",
            params![host_id],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn trust_port(
        &self,
        host_id: &str,
        port: u16,
        process_name: &str,
        now_ms: i64,
    ) -> Result<(), String> {
        let guard = self.conn.lock().unwrap();
        guard
            .execute(
                "INSERT INTO trusted_port_baseline (host_id, port, process_name, created_ts)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(host_id, port) DO UPDATE SET process_name = excluded.process_name",
                params![host_id, port as i64, process_name, now_ms],
            )
            .map_err(|e| e.to_string())?;
        // Auto-acknowledge any pending wildcard alerts for this host + port
        let _ = guard.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE host_id = ?1 AND port = ?2 AND rule_id = 'unexpected_wildcard_bind'",
            params![host_id, port as i64],
        );
        Ok(())
    }

    pub fn is_port_trusted(&self, host_id: &str, port: u16) -> bool {
        let guard = self.conn.lock().unwrap();
        guard
            .query_row(
                "SELECT 1 FROM trusted_port_baseline WHERE host_id = ?1 AND port = ?2",
                params![host_id, port as i64],
                |_| Ok(()),
            )
            .is_ok()
    }

    /// Learning deadline and known item keys for a host's virtual-adapter baseline. The first
    /// call for a host starts its learning window at `learn_until_if_new`.
    pub fn vnet_load_host(
        &self,
        host_id: &str,
        learn_until_if_new: i64,
    ) -> (i64, std::collections::HashSet<String>) {
        let guard = self.conn.lock().unwrap();
        let _ = guard.execute(
            "INSERT OR IGNORE INTO vnet_hosts (host_id, learn_until_ts) VALUES (?1, ?2)",
            params![host_id, learn_until_if_new],
        );
        let learn_until = guard
            .query_row(
                "SELECT learn_until_ts FROM vnet_hosts WHERE host_id = ?1",
                params![host_id],
                |r| r.get(0),
            )
            .unwrap_or(learn_until_if_new);
        let mut known = std::collections::HashSet::new();
        if let Ok(mut stmt) = guard.prepare("SELECT item_key FROM vnet_items WHERE host_id = ?1") {
            if let Ok(rows) = stmt.query_map(params![host_id], |r| r.get::<_, String>(0)) {
                known.extend(rows.flatten());
            }
        }
        (learn_until, known)
    }

    pub fn vnet_add_items(&self, host_id: &str, keys: &[String], now_ms: i64) -> Result<(), String> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction().map_err(|e| e.to_string())?;
        for k in keys {
            tx.execute(
                "INSERT OR IGNORE INTO vnet_items (host_id, item_key, first_seen_ts) VALUES (?1, ?2, ?3)",
                params![host_id, k, now_ms],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn insert_deltas(&self, events: &[DeltaEvent]) -> Result<usize, String> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction().map_err(|e| e.to_string())?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO delta_events
                     (event_id, seq, ts, host_id, event_type, severity, port, proto, pid, process_name, remote_ip, peer_name, exit_code, intentional, wildcard_bind, summary, detail_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                )
                .map_err(|e| e.to_string())?;
            for ev in events {
                let n = stmt
                    .execute(params![
                        ev.id,
                        ev.seq as i64,
                        ev.ts,
                        ev.host_id,
                        ev.event_type,
                        ev.severity,
                        ev.port.map(|p| p as i64),
                        ev.proto,
                        ev.pid.map(|p| p as i64),
                        ev.process_name,
                        ev.remote_ip,
                        ev.peer_name,
                        ev.exit_code.map(|c| c as i64),
                        i32::from(ev.intentional),
                        i32::from(ev.wildcard_bind),
                        ev.summary,
                        ev.detail_json,
                    ])
                    .map_err(|e| e.to_string())?;
                inserted += n;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(inserted)
    }

    pub fn list_deltas(
        &self,
        host_id: Option<&str>,
        event_type: Option<&str>,
        search: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeltaEvent>, String> {
        let guard = self.conn.lock().unwrap();
        let cap = limit.clamp(1, 500) as i64;
        let q_search = search
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut stmt = guard
            .prepare(
                "SELECT event_id, seq, ts, host_id, event_type, severity, port, proto, pid, process_name, remote_ip, peer_name, exit_code, intentional, wildcard_bind, summary, detail_json
                 FROM delta_events
                 WHERE (?1 IS NULL OR host_id = ?1)
                   AND (?2 IS NULL OR event_type = ?2)
                   AND (?3 IS NULL OR lower(summary || ' ' || COALESCE(process_name,'') || ' ' || COALESCE(remote_ip,'')) LIKE '%' || ?3 || '%')
                 ORDER BY ts DESC, pk DESC
                 LIMIT ?4",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(
                params![host_id, event_type, q_search.as_deref(), cap],
                |r| {
                    Ok(DeltaEvent {
                        id: r.get(0)?,
                        seq: r.get::<_, i64>(1)? as u64,
                        ts: r.get(2)?,
                        host_id: r.get(3)?,
                        event_type: r.get(4)?,
                        severity: r.get(5)?,
                        port: r.get::<_, Option<i64>>(6)?.map(|v| v as u16),
                        proto: r.get(7)?,
                        pid: r.get::<_, Option<i64>>(8)?.map(|v| v as u32),
                        process_name: r.get(9)?,
                        remote_ip: r.get(10)?,
                        peer_name: r.get(11)?,
                        exit_code: r.get::<_, Option<i64>>(12)?.map(|v| v as u32),
                        intentional: r.get::<_, i32>(13)? != 0,
                        wildcard_bind: r.get::<_, i32>(14)? != 0,
                        summary: r.get(15)?,
                        detail_json: r.get(16)?,
                    })
                },
            )
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for row in rows {
            if let Ok(ev) = row {
                out.push(ev);
            }
        }
        Ok(out)
    }

    pub fn insert_audit(&self, entry: &AuditEntry) -> Result<(), String> {
        let guard = self.conn.lock().unwrap();
        let ports_json = serde_json::to_string(&entry.ports).unwrap_or_else(|_| "[]".to_string());
        guard
            .execute(
                "INSERT OR REPLACE INTO audit_log
                 (id, ts, host_id, client_ip, event_type, action, pid, process_name, ports_json, ok, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    entry.id,
                    entry.ts,
                    entry.host_id,
                    entry.client_ip,
                    entry.event_type,
                    entry.action,
                    entry.pid.map(|p| p as i64),
                    entry.process_name,
                    ports_json,
                    entry.ok.map(i32::from),
                    entry.detail,
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_audit(&self, host_id: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>, String> {
        let guard = self.conn.lock().unwrap();
        let cap = limit.clamp(1, 300) as i64;
        let mut stmt = guard
            .prepare(
                "SELECT id, ts, host_id, client_ip, event_type, action, pid, process_name, ports_json, ok, detail
                 FROM audit_log
                 WHERE (?1 IS NULL OR host_id = ?1)
                 ORDER BY ts DESC
                 LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(params![host_id, cap], |r| {
                let pjson: String = r.get(8)?;
                let ports: Vec<u16> = serde_json::from_str(&pjson).unwrap_or_default();
                Ok(AuditEntry {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    host_id: r.get(2)?,
                    client_ip: r.get(3)?,
                    event_type: r.get(4)?,
                    action: r.get(5)?,
                    pid: r.get::<_, Option<i64>>(6)?.map(|v| v as u32),
                    process_name: r.get(7)?,
                    ports,
                    ok: r.get::<_, Option<i32>>(9)?.map(|v| v != 0),
                    detail: r.get(10)?,
                })
            })
            .map_err(|e| e.to_string())?;

        Ok(rows.flatten().collect())
    }

    #[allow(clippy::too_many_arguments)]
    /// True when an alert of `rule_id` for this host and process was raised at or after `since_ts`.
    pub fn has_alert_since(&self, host_id: &str, rule_id: &str, process_name: &str, since_ts: i64) -> bool {
        let guard = self.conn.lock().unwrap();
        guard
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM alerts WHERE host_id = ?1 AND rule_id = ?2 AND process_name = ?3 AND ts >= ?4)",
                params![host_id, rule_id, process_name, since_ts],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(false)
    }

    pub fn insert_alert(
        &self,
        ts: i64,
        host_id: &str,
        rule_id: &str,
        severity: &str,
        port: Option<u16>,
        process_name: Option<&str>,
        title: &str,
        detail: &str,
    ) -> Result<AlertRecord, String> {
        let guard = self.conn.lock().unwrap();
        guard
            .execute(
                "INSERT INTO alerts (ts, host_id, rule_id, severity, port, process_name, title, detail, acknowledged)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                params![
                    ts,
                    host_id,
                    rule_id,
                    severity,
                    port.map(|p| p as i64),
                    process_name,
                    title,
                    detail
                ],
            )
            .map_err(|e| e.to_string())?;
        let id = guard.last_insert_rowid();
        Ok(AlertRecord {
            id,
            ts,
            host_id: host_id.to_string(),
            rule_id: rule_id.to_string(),
            severity: severity.to_string(),
            port,
            process_name: process_name.map(|s| s.to_string()),
            title: title.to_string(),
            detail: detail.to_string(),
            acknowledged: false,
        })
    }

    pub fn list_alerts(&self, unacked_only: bool, limit: usize) -> Result<Vec<AlertRecord>, String> {
        let guard = self.conn.lock().unwrap();
        let cap = limit.clamp(1, 300) as i64;
        let mut stmt = guard
            .prepare(
                "SELECT id, ts, host_id, rule_id, severity, port, process_name, title, detail, acknowledged
                 FROM alerts
                 WHERE (?1 = 0 OR acknowledged = 0)
                 ORDER BY acknowledged ASC, ts DESC
                 LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(params![i32::from(unacked_only), cap], |r| {
                Ok(AlertRecord {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    host_id: r.get(2)?,
                    rule_id: r.get(3)?,
                    severity: r.get(4)?,
                    port: r.get::<_, Option<i64>>(5)?.map(|v| v as u16),
                    process_name: r.get(6)?,
                    title: r.get(7)?,
                    detail: r.get(8)?,
                    acknowledged: r.get::<_, i32>(9)? != 0,
                })
            })
            .map_err(|e| e.to_string())?;

        Ok(rows.flatten().collect())
    }

    pub fn acknowledge_alert(&self, alert_id: i64) -> Result<(), String> {
        let guard = self.conn.lock().unwrap();
        guard
            .execute(
                "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
                params![alert_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

/// Acknowledges a host's open alerts of one rule, adding `note` to their detail, and
    /// returns how many there were. Used when the condition has cleared by itself.
    pub fn resolve_open_alerts(&self, host_id: &str, rule_id: &str, note: &str) -> usize {
        let guard = self.conn.lock().unwrap();
        guard
            .execute(
                "UPDATE alerts SET acknowledged = 1, detail = detail || ' ' || ?3
                 WHERE host_id = ?1 AND rule_id = ?2 AND acknowledged = 0",
                params![host_id, rule_id, note],
            )
            .unwrap_or(0)
    }

    pub fn acknowledge_all_alerts(&self) -> Result<(), String> {
        let guard = self.conn.lock().unwrap();
        guard
            .execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0", [])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn unacked_alert_count(&self) -> usize {
        let guard = self.conn.lock().unwrap();
        guard
            .query_row(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize
    }

    pub fn prune_older_than_days(&self, days: u32, now_ms: i64) -> Result<usize, String> {
        let cutoff = now_ms - (days as i64) * 86_400_000;
        let guard = self.conn.lock().unwrap();
        let n1 = guard
            .execute("DELETE FROM delta_events WHERE ts < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        let _ = guard.execute(
            "DELETE FROM alerts WHERE acknowledged = 1 AND ts < ?1",
            params![cutoff],
        );
        Ok(n1)
    }
}
