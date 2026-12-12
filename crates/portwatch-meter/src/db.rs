//! SQLite (WAL) usage ledger: one row per metered request, numbers and labels only.

use crate::pricing::{self, PriceMode, Rate};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS llama_builds (
    build_info     TEXT PRIMARY KEY,
    first_seen_ts  INTEGER NOT NULL,
    last_seen_ts   INTEGER NOT NULL,
    notes          TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS requests (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key        TEXT UNIQUE,
    ts_utc            INTEGER NOT NULL,
    llama_build       TEXT NOT NULL,
    model_id          TEXT NOT NULL,
    client_ip         TEXT NOT NULL,
    client_device     TEXT NOT NULL,
    job_name          TEXT,
    item_label        TEXT,
    endpoint_path     TEXT NOT NULL,
    stream            INTEGER NOT NULL DEFAULT 0,
    modality          TEXT NOT NULL,
    image_count       INTEGER NOT NULL DEFAULT 0,
    prompt_tokens     INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    total_tokens      INTEGER NOT NULL,
    elapsed_ms        INTEGER NOT NULL,
    predicted_tps     REAL,
    finish_reason     TEXT,
    http_status       INTEGER NOT NULL,
    source            TEXT NOT NULL DEFAULT 'proxy'
);

CREATE INDEX IF NOT EXISTS idx_req_ts ON requests(ts_utc DESC);
CREATE INDEX IF NOT EXISTS idx_req_build_model ON requests(llama_build, model_id);
CREATE INDEX IF NOT EXISTS idx_req_device ON requests(client_device);
CREATE INDEX IF NOT EXISTS idx_req_job ON requests(job_name);

CREATE TABLE IF NOT EXISTS pricing_rates (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    provider           TEXT NOT NULL,
    model_tier         TEXT NOT NULL,
    display_name       TEXT NOT NULL,
    effective_from_ts  INTEGER NOT NULL,
    input_per_1m_usd   REAL NOT NULL,
    output_per_1m_usd  REAL NOT NULL,
    vision_input_ratio REAL NOT NULL DEFAULT 1.0,
    batch_discount     REAL NOT NULL DEFAULT 0.50,
    UNIQUE(provider, model_tier, effective_from_ts)
);
"#;

/// One metered request. Holds no prompt, image, completion text or credential.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RequestRow {
    pub dedupe_key: Option<String>,
    /// Unix seconds.
    pub ts_utc: i64,
    pub llama_build: String,
    pub model_id: String,
    pub client_ip: String,
    pub client_device: String,
    pub job_name: Option<String>,
    pub item_label: Option<String>,
    pub endpoint_path: String,
    pub stream: bool,
    pub modality: String,
    pub image_count: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub elapsed_ms: i64,
    pub predicted_tps: Option<f64>,
    pub finish_reason: Option<String>,
    pub http_status: i64,
    pub source: String,
}

/// Filters for `/meter/runs` and the CLI report.
#[derive(Debug, Clone, Default)]
pub struct RunFilter {
    pub limit: usize,
    pub job: Option<String>,
    pub device: Option<String>,
    pub model: Option<String>,
}

pub struct Ledger {
    conn: Mutex<Connection>,
}

impl Ledger {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))
            .map_err(|e| e.to_string())?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(format!("SQLite refused WAL mode for {} (got {mode})", path.display()));
        }
        conn.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")
            .map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| format!("schema: {e}"))?;
        let ledger = Self { conn: Mutex::new(conn) };
        for r in pricing::default_rates() {
            ledger.add_rate(&r)?;
        }
        Ok(ledger)
    }

    pub fn journal_mode(&self) -> Result<String, String> {
        let c = self.conn.lock().unwrap();
        c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).map_err(|e| e.to_string())
    }

    /// Inserts a row; returns false when its `dedupe_key` was already present.
    pub fn insert(&self, r: &RequestRow) -> Result<bool, String> {
        let c = self.conn.lock().unwrap();
        let n = c
            .execute(
                "INSERT OR IGNORE INTO requests (dedupe_key, ts_utc, llama_build, model_id, client_ip,
                   client_device, job_name, item_label, endpoint_path, stream, modality, image_count,
                   prompt_tokens, completion_tokens, total_tokens, elapsed_ms, predicted_tps,
                   finish_reason, http_status, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                params![
                    r.dedupe_key,
                    r.ts_utc,
                    r.llama_build,
                    r.model_id,
                    r.client_ip,
                    r.client_device,
                    r.job_name,
                    r.item_label,
                    r.endpoint_path,
                    r.stream as i64,
                    r.modality,
                    r.image_count,
                    r.prompt_tokens,
                    r.completion_tokens,
                    r.prompt_tokens + r.completion_tokens,
                    r.elapsed_ms,
                    r.predicted_tps,
                    r.finish_reason,
                    r.http_status,
                    r.source,
                ],
            )
            .map_err(|e| e.to_string())?;
        if !r.llama_build.is_empty() {
            c.execute(
                "INSERT INTO llama_builds (build_info, first_seen_ts, last_seen_ts) VALUES (?1, ?2, ?2)
                 ON CONFLICT(build_info) DO UPDATE SET
                   first_seen_ts = MIN(first_seen_ts, excluded.first_seen_ts),
                   last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts)",
                params![r.llama_build, r.ts_utc],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(n == 1)
    }

    pub fn add_rate(&self, r: &Rate) -> Result<bool, String> {
        let c = self.conn.lock().unwrap();
        let n = c
            .execute(
                "INSERT OR IGNORE INTO pricing_rates (provider, model_tier, display_name, effective_from_ts,
                   input_per_1m_usd, output_per_1m_usd, vision_input_ratio, batch_discount)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.provider,
                    r.model_tier,
                    r.display_name,
                    r.effective_from_ts,
                    r.input_per_1m_usd,
                    r.output_per_1m_usd,
                    r.vision_input_ratio,
                    r.batch_discount
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(n == 1)
    }

    pub fn rates(&self) -> Result<Vec<Rate>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT provider, model_tier, display_name, effective_from_ts, input_per_1m_usd,
                        output_per_1m_usd, vision_input_ratio, batch_discount
                 FROM pricing_rates ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(Rate {
                    provider: r.get(0)?,
                    model_tier: r.get(1)?,
                    display_name: r.get(2)?,
                    effective_from_ts: r.get(3)?,
                    input_per_1m_usd: r.get(4)?,
                    output_per_1m_usd: r.get(5)?,
                    vision_input_ratio: r.get(6)?,
                    batch_discount: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    /// Timestamps (unix seconds) of requests at or after `since`, for the in-memory 24 h counter.
    pub fn timestamps_since(&self, since: i64) -> Result<Vec<i64>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT ts_utc FROM requests WHERE ts_utc >= ?1 AND source = 'proxy' ORDER BY ts_utc")
            .map_err(|e| e.to_string())?;
        let rows = st.query_map([since], |r| r.get(0)).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<i64>, _>>().map_err(|e| e.to_string())
    }

    pub fn build_first_seen(&self, build: &str) -> Result<Option<i64>, String> {
        let c = self.conn.lock().unwrap();
        c.query_row(
            "SELECT first_seen_ts FROM llama_builds WHERE build_info = ?1",
            [build],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    /// Lifetime and per build / model / device / job rollups, with paid-API equivalents.
    pub fn summary(
        &self,
        mode: PriceMode,
        since: Option<i64>,
        until: Option<i64>,
        gpu_watts: f64,
        usd_per_kwh: f64,
    ) -> Result<Value, String> {
        let rates = self.rates()?;
        let tiers = pricing::tiers(&rates);
        let mut lifetime = Rollup::new(&tiers);
        let mut groups: [BTreeMap<String, Rollup>; 4] = Default::default();

        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT ts_utc, llama_build, model_id, client_device, COALESCE(job_name, ''), modality,
                        prompt_tokens, completion_tokens, elapsed_ms
                 FROM requests WHERE ts_utc >= ?1 AND ts_utc <= ?2",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = st
            .query(params![since.unwrap_or(i64::MIN), until.unwrap_or(i64::MAX)])
            .map_err(|e| e.to_string())?;
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let ts: i64 = r.get(0).map_err(|e| e.to_string())?;
            let keys: [String; 4] = [
                r.get(1).map_err(|e| e.to_string())?,
                r.get(2).map_err(|e| e.to_string())?,
                r.get(3).map_err(|e| e.to_string())?,
                r.get(4).map_err(|e| e.to_string())?,
            ];
            let modality: String = r.get(5).map_err(|e| e.to_string())?;
            let p: i64 = r.get(6).map_err(|e| e.to_string())?;
            let cmp: i64 = r.get(7).map_err(|e| e.to_string())?;
            let ms: i64 = r.get(8).map_err(|e| e.to_string())?;
            let costs: Vec<(f64, f64)> = tiers
                .iter()
                .map(|t| match pricing::select_rate(&rates, t, ts, mode) {
                    Some(rate) => {
                        let s = pricing::standard_usd(rate, p, cmp, modality == "vision");
                        (s, pricing::batch_usd(rate, s))
                    }
                    None => (0.0, 0.0),
                })
                .collect();
            let elec = pricing::electricity_usd(ms, gpu_watts, usd_per_kwh);
            lifetime.add(p, cmp, ms, elec, &costs);
            for (g, k) in groups.iter_mut().zip(keys) {
                g.entry(k).or_insert_with(|| Rollup::new(&tiers)).add(p, cmp, ms, elec, &costs);
            }
        }
        drop(rows);
        drop(st);
        drop(c);

        let display: Map<String, Value> = tiers
            .iter()
            .filter_map(|t| {
                pricing::select_rate(&rates, t, i64::MAX, PriceMode::Current)
                    .map(|r| (t.clone(), json!(r.display_name)))
            })
            .collect();
        let list = |g: &BTreeMap<String, Rollup>| -> Vec<Value> {
            let mut v: Vec<(&String, &Rollup)> = g.iter().collect();
            v.sort_by(|a, b| b.1.total().cmp(&a.1.total()));
            v.into_iter()
                .map(|(k, r)| {
                    let mut o = r.to_json(&tiers);
                    o["key"] = json!(k);
                    o
                })
                .collect()
        };
        Ok(json!({
            "mode": mode.as_str(),
            "tiers": display,
            "electricity": { "gpuWatts": gpu_watts, "usdPerKwh": usd_per_kwh },
            "lifetime": lifetime.to_json(&tiers),
            "byBuild": list(&groups[0]),
            "byModel": list(&groups[1]),
            "byDevice": list(&groups[2]),
            "byJob": list(&groups[3]),
        }))
    }

    /// Most recent requests, newest first, with per-request equivalents at current rates.
    pub fn runs(&self, f: &RunFilter, gpu_watts: f64, usd_per_kwh: f64) -> Result<Value, String> {
        let rates = self.rates()?;
        let tiers = pricing::tiers(&rates);
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT ts_utc, llama_build, model_id, client_device, job_name, item_label, endpoint_path,
                        stream, modality, image_count, prompt_tokens, completion_tokens, elapsed_ms,
                        predicted_tps, finish_reason, source
                 FROM requests
                 WHERE (?1 IS NULL OR job_name = ?1) AND (?2 IS NULL OR client_device = ?2)
                   AND (?3 IS NULL OR model_id = ?3)
                 ORDER BY ts_utc DESC, id DESC LIMIT ?4",
            )
            .map_err(|e| e.to_string())?;
        let limit = f.limit.clamp(1, 500) as i64;
        let rows = st
            .query_map(params![f.job, f.device, f.model, limit], |r| {
                let p: i64 = r.get(10)?;
                let cmp: i64 = r.get(11)?;
                let ms: i64 = r.get(12)?;
                let modality: String = r.get(8)?;
                let mut eq = Map::new();
                for t in &tiers {
                    if let Some(rate) = pricing::select_rate(&rates, t, i64::MAX, PriceMode::Current) {
                        eq.insert(t.clone(), json!(pricing::standard_usd(rate, p, cmp, modality == "vision")));
                    }
                }
                Ok(json!({
                    "ts": r.get::<_, i64>(0)?,
                    "build": r.get::<_, String>(1)?,
                    "model": r.get::<_, String>(2)?,
                    "device": r.get::<_, String>(3)?,
                    "job": r.get::<_, Option<String>>(4)?,
                    "item": r.get::<_, Option<String>>(5)?,
                    "endpoint": r.get::<_, String>(6)?,
                    "stream": r.get::<_, i64>(7)? != 0,
                    "modality": modality,
                    "imageCount": r.get::<_, i64>(9)?,
                    "promptTokens": p,
                    "completionTokens": cmp,
                    "elapsedMs": ms,
                    "predictedTps": r.get::<_, Option<f64>>(13)?,
                    "finishReason": r.get::<_, Option<String>>(14)?,
                    "source": r.get::<_, String>(15)?,
                    "standardUsd": eq,
                    "electricityUsd": pricing::electricity_usd(ms, gpu_watts, usd_per_kwh),
                }))
            })
            .map_err(|e| e.to_string())?;
        let runs = rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
        Ok(json!({ "runs": runs }))
    }
}

struct Rollup {
    requests: i64,
    prompt: i64,
    completion: i64,
    elapsed_ms: i64,
    electricity: f64,
    /// (standard, batch) USD per tier, in `tiers` order.
    eq: Vec<(f64, f64)>,
}

impl Rollup {
    fn new(tiers: &[String]) -> Self {
        Self {
            requests: 0,
            prompt: 0,
            completion: 0,
            elapsed_ms: 0,
            electricity: 0.0,
            eq: vec![(0.0, 0.0); tiers.len()],
        }
    }
    fn add(&mut self, p: i64, c: i64, ms: i64, elec: f64, costs: &[(f64, f64)]) {
        self.requests += 1;
        self.prompt += p;
        self.completion += c;
        self.elapsed_ms += ms;
        self.electricity += elec;
        for (acc, (s, b)) in self.eq.iter_mut().zip(costs) {
            acc.0 += s;
            acc.1 += b;
        }
    }
    fn total(&self) -> i64 {
        self.prompt + self.completion
    }
    fn to_json(&self, tiers: &[String]) -> Value {
        let eq: Map<String, Value> = tiers
            .iter()
            .zip(&self.eq)
            .map(|(t, (s, b))| (t.clone(), json!({ "standardUsd": s, "batchUsd": b })))
            .collect();
        json!({
            "requests": self.requests,
            "promptTokens": self.prompt,
            "completionTokens": self.completion,
            "totalTokens": self.total(),
            "elapsedMs": self.elapsed_ms,
            "electricityUsd": self.electricity,
            "equivalents": eq,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    pub fn temp_db(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pw-meter-test-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.db")
    }

    pub fn row(ts: i64, device: &str, job: Option<&str>, p: i64, c: i64) -> RequestRow {
        RequestRow {
            ts_utc: ts,
            llama_build: "b100-abc".into(),
            model_id: "test/model:Q4".into(),
            client_ip: "100.64.0.9".into(),
            client_device: device.into(),
            job_name: job.map(String::from),
            endpoint_path: "/v1/chat/completions".into(),
            modality: "text".into(),
            prompt_tokens: p,
            completion_tokens: c,
            elapsed_ms: 1000,
            http_status: 200,
            source: "proxy".into(),
            ..Default::default()
        }
    }

    #[test]
    fn wal_seed_and_rollups() {
        let db = Ledger::open(&temp_db("rollup")).unwrap();
        assert_eq!(db.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        assert_eq!(db.rates().unwrap().len(), 4);
        // Re-seeding is idempotent.
        for r in pricing::default_rates() {
            assert!(!db.add_rate(&r).unwrap());
        }
        db.insert(&row(10, "host-a", Some("job1"), 100, 10)).unwrap();
        db.insert(&row(20, "host-b", Some("job1"), 200, 20)).unwrap();
        db.insert(&row(30, "host-a", None, 300, 30)).unwrap();
        let s = db.summary(PriceMode::Current, None, None, 500.0, 0.15).unwrap();
        assert_eq!(s["lifetime"]["requests"], 3);
        assert_eq!(s["lifetime"]["totalTokens"], 660);
        let dev: Vec<_> = s["byDevice"].as_array().unwrap().iter().map(|v| v["key"].as_str().unwrap().to_string()).collect();
        assert_eq!(dev, vec!["host-a", "host-b"]);
        assert_eq!(s["byJob"].as_array().unwrap().len(), 2);
        assert_eq!(s["byBuild"][0]["key"], "b100-abc");
        let windowed = db.summary(PriceMode::Current, Some(15), Some(25), 500.0, 0.15).unwrap();
        assert_eq!(windowed["lifetime"]["requests"], 1);
        let runs = db
            .runs(&RunFilter { limit: 10, device: Some("host-a".into()), ..Default::default() }, 500.0, 0.15)
            .unwrap();
        assert_eq!(runs["runs"].as_array().unwrap().len(), 2);
        assert_eq!(runs["runs"][0]["ts"], 30);
        assert_eq!(db.build_first_seen("b100-abc").unwrap(), Some(10));
    }

    #[test]
    fn concurrent_inserts() {
        let db = Arc::new(Ledger::open(&temp_db("conc")).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let db = Arc::clone(&db);
                std::thread::spawn(move || {
                    for i in 0..25 {
                        db.insert(&row(t * 100 + i, &format!("host-{t}"), None, 1, 1)).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let s = db.summary(PriceMode::Current, None, None, 500.0, 0.15).unwrap();
        assert_eq!(s["lifetime"]["requests"], 200);
    }

    #[test]
    fn dedupe_key_is_idempotent() {
        let db = Ledger::open(&temp_db("dedupe")).unwrap();
        let mut r = row(1, "host-a", None, 1, 1);
        r.dedupe_key = Some("k1".into());
        assert!(db.insert(&r).unwrap());
        assert!(!db.insert(&r).unwrap());
    }
}
