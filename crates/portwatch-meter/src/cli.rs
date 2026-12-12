//! `portwatch meter <backfill|report|rates> --config agent.toml ...`
//! Opens the same ledger as the running agent (WAL allows this while the service runs).
//! Output is ASCII only (the Windows console is cp1252).

use crate::backfill::{self, BackfillSpec};
use crate::db::Ledger;
use crate::pricing::{PriceMode, Rate};
use crate::timefmt;
use portwatch_core::config::TokenMeterConfig;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const USAGE: &str = "usage:
  portwatch meter backfill --config <agent.toml> --log <file> --job <name> --model <id>
                           --build <build_info> --device <name> --start <YYYY-MM-DDTHH:MM:SSZ>
                           [--modality vision|text] [--images N] [--dry-run]
  portwatch meter report   --config <agent.toml> [--mode current|historical]
  portwatch meter rates    --config <agent.toml>
  portwatch meter rates add --config <agent.toml> --provider <p> --tier <t> --display <name>
                           --from <YYYY-MM-DDTHH:MM:SSZ> --input <usd/1M> --output <usd/1M>
                           [--vision-ratio R] [--batch-discount D]";

fn flags(args: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut pos = Vec::new();
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(k) = args[i].strip_prefix("--") {
            if k == "dry-run" {
                map.insert(k.to_string(), "1".into());
                i += 1;
            } else if i + 1 < args.len() {
                map.insert(k.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                map.insert(k.to_string(), String::new());
                i += 1;
            }
        } else {
            pos.push(args[i].clone());
            i += 1;
        }
    }
    (pos, map)
}

fn need<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, String> {
    f.get(k).map(String::as_str).filter(|v| !v.is_empty()).ok_or_else(|| format!("missing --{k}"))
}

fn num(f: &BTreeMap<String, String>, k: &str) -> Result<f64, String> {
    need(f, k)?.parse().map_err(|_| format!("--{k} must be a number"))
}

/// `args` are the arguments after `meter`. Returns the process exit code.
pub fn run(args: &[String], cfg: &TokenMeterConfig) -> i32 {
    match run_inner(args, cfg) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e}\n\n{USAGE}");
            1
        }
    }
}

fn run_inner(args: &[String], cfg: &TokenMeterConfig) -> Result<(), String> {
    let (pos, f) = flags(args);
    let ledger = || Ledger::open(Path::new(&cfg.db_path));
    match pos.first().map(String::as_str) {
        Some("backfill") => {
            let text = std::fs::read_to_string(need(&f, "log")?).map_err(|e| format!("reading log: {e}"))?;
            let entries = backfill::parse_log(&text);
            if entries.is_empty() {
                return Err("no recognizable entries in the log".into());
            }
            let modality = f.get("modality").cloned().unwrap_or_else(|| "text".into());
            if modality != "vision" && modality != "text" {
                return Err("--modality must be vision or text".into());
            }
            let spec = BackfillSpec {
                job: need(&f, "job")?.into(),
                model: need(&f, "model")?.into(),
                build: need(&f, "build")?.into(),
                device: need(&f, "device")?.to_ascii_lowercase(),
                modality,
                image_count: f.get("images").and_then(|v| v.parse().ok()).unwrap_or(1),
                start_ts: timefmt::parse_utc(need(&f, "start")?)?,
                endpoint: "/v1/chat/completions".into(),
            };
            let rows = backfill::to_rows(&spec, &entries);
            let p: i64 = rows.iter().map(|r| r.prompt_tokens).sum();
            let c: i64 = rows.iter().map(|r| r.completion_tokens).sum();
            let ms: i64 = rows.iter().map(|r| r.elapsed_ms).sum();
            println!(
                "parsed {} entries: prompt={p} completion={c} total={} elapsed_ms={ms} ({} .. {})",
                rows.len(),
                p + c,
                timefmt::format_utc(rows[0].ts_utc),
                timefmt::format_utc(rows[rows.len() - 1].ts_utc)
            );
            if f.contains_key("dry-run") {
                println!("dry run: nothing written");
                return Ok(());
            }
            let db = ledger()?;
            let mut added = 0;
            for r in &rows {
                if db.insert(r)? {
                    added += 1;
                }
            }
            println!("inserted {added} new rows ({} already present) into {}", rows.len() - added, cfg.db_path);
            Ok(())
        }
        Some("report") => {
            let mode = PriceMode::parse(f.get("mode").map(String::as_str).unwrap_or("current"));
            let s = ledger()?.summary(mode, None, None, cfg.gpu_watts, cfg.electricity_usd_per_kwh)?;
            print_report(&s);
            Ok(())
        }
        Some("rates") => {
            let db = ledger()?;
            if pos.get(1).map(String::as_str) == Some("add") {
                let r = Rate {
                    provider: need(&f, "provider")?.into(),
                    model_tier: need(&f, "tier")?.into(),
                    display_name: need(&f, "display")?.into(),
                    effective_from_ts: timefmt::parse_utc(need(&f, "from")?)?,
                    input_per_1m_usd: num(&f, "input")?,
                    output_per_1m_usd: num(&f, "output")?,
                    vision_input_ratio: if f.contains_key("vision-ratio") { num(&f, "vision-ratio")? } else { 1.0 },
                    batch_discount: if f.contains_key("batch-discount") { num(&f, "batch-discount")? } else { 0.5 },
                };
                let added = db.add_rate(&r)?;
                println!("{}", if added { "rate added" } else { "a rate for that provider/tier/date already exists" });
            }
            println!("{:<10} {:<20} {:<20} {:>9} {:>9} {:>7} {:>6}", "provider", "tier", "from", "in/1M", "out/1M", "vision", "batch");
            for r in db.rates()? {
                println!(
                    "{:<10} {:<20} {:<20} {:>9.2} {:>9.2} {:>7.2} {:>6.2}",
                    r.provider,
                    r.model_tier,
                    timefmt::format_utc(r.effective_from_ts),
                    r.input_per_1m_usd,
                    r.output_per_1m_usd,
                    r.vision_input_ratio,
                    r.batch_discount
                );
            }
            Ok(())
        }
        _ => Err("expected backfill | report | rates".into()),
    }
}

fn print_report(s: &Value) {
    let tiers: Vec<(String, String)> = s["tiers"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or(k).to_string())).collect())
        .unwrap_or_default();
    let line = |label: &str, g: &Value| {
        let mut out = format!(
            "  {:<34} req={:<6} prompt={:<9} completion={:<9} total={:<9} gpu={:>8.1}s elec=${:.4}",
            label,
            g["requests"],
            g["promptTokens"],
            g["completionTokens"],
            g["totalTokens"],
            g["elapsedMs"].as_f64().unwrap_or(0.0) / 1000.0,
            g["electricityUsd"].as_f64().unwrap_or(0.0)
        );
        for (k, _) in &tiers {
            let e = &g["equivalents"][k];
            out.push_str(&format!(
                "\n      {:<22} std=${:.3} batch=${:.3}",
                k,
                e["standardUsd"].as_f64().unwrap_or(0.0),
                e["batchUsd"].as_f64().unwrap_or(0.0)
            ));
        }
        println!("{out}");
    };
    println!("Token meter report ({} rates)", s["mode"].as_str().unwrap_or(""));
    println!("LIFETIME");
    line("all requests", &s["lifetime"]);
    for (title, key) in [("BY JOB", "byJob"), ("BY DEVICE", "byDevice"), ("BY MODEL", "byModel"), ("BY BUILD", "byBuild")] {
        println!("{title}");
        for g in s[key].as_array().into_iter().flatten() {
            let k = g["key"].as_str().unwrap_or("");
            line(if k.is_empty() { "(none)" } else { k }, g);
        }
    }
}
