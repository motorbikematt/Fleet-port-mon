//! Imports completed runs from client-side logs written before the meter existed.
//!
//! Two line formats are recognized:
//! - `[001/043] CONV  page1.png -> page1.md | 1.93s | tok=2269/46 | 106.7 tok/s | finish=stop`
//! - `OK page1.png | elapsed=24.39s | finish=stop | prompt_tok=2203 | comp_tok=967 | pred_tps=147.9 | ...`
//!
//! Rows get `source = 'backfill'` and a `dedupe_key`, so importing a log twice adds nothing.

use crate::db::RequestRow;

#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    pub label: String,
    pub elapsed_ms: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub tps: Option<f64>,
    pub finish: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BackfillSpec {
    pub job: String,
    pub model: String,
    pub build: String,
    pub device: String,
    pub modality: String,
    pub image_count: i64,
    /// Unix seconds when the run started; each row is stamped start + cumulative elapsed.
    pub start_ts: i64,
    pub endpoint: String,
}

fn secs_to_ms(s: &str) -> Option<i64> {
    let v: f64 = s.trim().trim_end_matches('s').parse().ok()?;
    Some((v * 1000.0).round() as i64)
}

fn parse_conv(line: &str) -> Option<LogEntry> {
    let rest = line.trim_start();
    if !rest.starts_with('[') || !rest.contains("] CONV") {
        return None;
    }
    let parts: Vec<&str> = rest.split(" | ").map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let label = parts[0].split_once("CONV")?.1.split("->").next()?.trim().to_string();
    let elapsed_ms = secs_to_ms(parts[1])?;
    let (p, c) = parts.iter().find_map(|x| x.strip_prefix("tok="))?.split_once('/')?;
    let tps = parts
        .iter()
        .find_map(|x| x.strip_suffix(" tok/s"))
        .and_then(|v| v.trim().parse().ok());
    let finish = parts.iter().find_map(|x| x.strip_prefix("finish=")).map(String::from);
    Some(LogEntry {
        label,
        elapsed_ms,
        prompt_tokens: p.trim().parse().ok()?,
        completion_tokens: c.trim().parse().ok()?,
        tps,
        finish,
    })
}

fn parse_ok(line: &str) -> Option<LogEntry> {
    let rest = line.trim_start().strip_prefix("OK ")?;
    let parts: Vec<&str> = rest.split(" | ").map(str::trim).collect();
    let get = |k: &str| parts.iter().find_map(|x| x.strip_prefix(k));
    Some(LogEntry {
        label: parts.first()?.to_string(),
        elapsed_ms: secs_to_ms(get("elapsed=")?)?,
        prompt_tokens: get("prompt_tok=")?.parse().ok()?,
        completion_tokens: get("comp_tok=")?.parse().ok()?,
        tps: get("pred_tps=").and_then(|v| v.parse().ok()),
        finish: get("finish=").map(String::from),
    })
}

pub fn parse_log(text: &str) -> Vec<LogEntry> {
    text.lines().filter_map(|l| parse_conv(l).or_else(|| parse_ok(l))).collect()
}

pub fn to_rows(spec: &BackfillSpec, entries: &[LogEntry]) -> Vec<RequestRow> {
    let mut cum_ms = 0i64;
    entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            cum_ms += e.elapsed_ms;
            RequestRow {
                dedupe_key: Some(format!("backfill:{}:{:04}:{}", spec.job, i + 1, e.label)),
                ts_utc: spec.start_ts + cum_ms / 1000,
                llama_build: spec.build.clone(),
                model_id: spec.model.clone(),
                client_ip: String::new(),
                client_device: spec.device.clone(),
                job_name: Some(spec.job.clone()),
                item_label: Some(e.label.clone()),
                endpoint_path: spec.endpoint.clone(),
                stream: false,
                modality: spec.modality.clone(),
                image_count: if spec.modality == "vision" { spec.image_count } else { 0 },
                prompt_tokens: e.prompt_tokens,
                completion_tokens: e.completion_tokens,
                elapsed_ms: e.elapsed_ms,
                predicted_tps: e.tps,
                finish_reason: e.finish.clone(),
                http_status: 200,
                source: "backfill".into(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::temp_db;
    use crate::db::Ledger;
    use crate::pricing::PriceMode;

    /// Synthetic 43-entry log whose totals equal the real baseline job
    /// (99,982 prompt / 40,220 completion tokens, 315.39 s).
    fn synthetic_log() -> String {
        let mut s = String::from("Plan: 43/43 image(s)\n");
        for i in 1..=43 {
            let (p, c, t) = if i < 43 { (2325, 935, "7.33") } else { (2332, 950, "7.53") };
            s.push_str(&format!(
                "  [{i:03}/043] CONV  p{i}.png -> p{i}.md | {t}s | tok={p}/{c} | 120.5 tok/s | finish=stop\n"
            ));
            if i == 20 {
                s.push_str("  [WARN]  p20.png (#20): unrelated line\n");
            }
        }
        s
    }

    fn spec(job: &str) -> BackfillSpec {
        BackfillSpec {
            job: job.into(),
            model: "test/vision-model:Q4".into(),
            build: "b100-abc".into(),
            device: "host-a".into(),
            modality: "vision".into(),
            image_count: 1,
            start_ts: 1_000_000,
            endpoint: "/v1/chat/completions".into(),
        }
    }

    #[test]
    fn parses_both_formats() {
        let e = parse_log("  [001/043] CONV  bg1.png -> bg1.md | 1.93s | tok=2269/46 | 106.7 tok/s | finish=stop");
        assert_eq!(e[0].label, "bg1.png");
        assert_eq!((e[0].elapsed_ms, e[0].prompt_tokens, e[0].completion_tokens), (1930, 2269, 46));
        assert_eq!(e[0].tps, Some(106.7));
        let e = parse_log("OK bg12.png | elapsed=24.39s | finish=stop | prompt_tok=2203 | comp_tok=967 | pred_tps=147.9 | reasoning_len=0 | saved=bg12.md");
        assert_eq!(e[0].label, "bg12.png");
        assert_eq!((e[0].elapsed_ms, e[0].prompt_tokens, e[0].completion_tokens), (24390, 2203, 967));
        assert_eq!(e[0].finish.as_deref(), Some("stop"));
    }

    #[test]
    fn backfill_is_idempotent_and_totals_match() {
        let entries = parse_log(&synthetic_log());
        assert_eq!(entries.len(), 43);
        let rows = to_rows(&spec("baseline"), &entries);
        assert_eq!(rows.last().unwrap().ts_utc, 1_000_000 + 315);
        let db = Ledger::open(&temp_db("backfill")).unwrap();
        for _ in 0..2 {
            for r in &rows {
                db.insert(r).unwrap();
            }
        }
        let s = db.summary(PriceMode::Current, None, None, 500.0, 0.15).unwrap();
        let l = &s["lifetime"];
        assert_eq!(l["requests"], 43);
        assert_eq!(l["promptTokens"], 99_982);
        assert_eq!(l["completionTokens"], 40_220);
        assert_eq!(l["totalTokens"], 140_202);
        assert_eq!(l["elapsedMs"], 315_390);
        let claude = l["equivalents"]["claude-sonnet-5.5"]["standardUsd"].as_f64().unwrap();
        assert!((claude - 0.552).abs() < 0.0005, "{claude}");
    }

    /// Runs against a real log: `PW_METER_REAL_LOG=<path> cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_log_totals() {
        let path = std::env::var("PW_METER_REAL_LOG").expect("set PW_METER_REAL_LOG");
        let entries = parse_log(&std::fs::read_to_string(path).unwrap());
        let p: i64 = entries.iter().map(|e| e.prompt_tokens).sum();
        let c: i64 = entries.iter().map(|e| e.completion_tokens).sum();
        let ms: i64 = entries.iter().map(|e| e.elapsed_ms).sum();
        println!("entries={} prompt={p} completion={c} elapsed_ms={ms}", entries.len());
    }
}
