//! Watched scheduled jobs: turns Event Log records written by a job's own source into a status,
//! and decides when a run is overdue. Pure logic; the Windows Event Log reader that feeds it
//! lives in `portwatch-win`.

use crate::config::WatchedJob;
use crate::redact::redact_command_line;
use crate::JobStatus;

/// Longest job message kept (characters). The first line carries the cause.
pub const MAX_JOB_MESSAGE_CHARS: usize = 1000;

/// One Event Log record from a watched job's source.
#[derive(Debug, Clone, PartialEq)]
pub struct JobEventRecord {
    pub record_id: u64,
    pub event_id: u32,
    /// Event Log level: 1 critical, 2 error, 3 warning, 4 information, 0/5 other.
    pub level: u8,
    pub ts_ms: i64,
    pub message: String,
}

/// A run reported since the last check, with its verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct JobRun {
    pub record: JobEventRecord,
    /// `ok`, `warn` or `error`.
    pub state: &'static str,
}

/// `ok`, `warn` or `error` for one record: configured ID lists first, then the event level.
pub fn classify(job: &WatchedJob, ev: &JobEventRecord) -> &'static str {
    if job.error_ids.contains(&ev.event_id) {
        "error"
    } else if job.warn_ids.contains(&ev.event_id) {
        "warn"
    } else if job.ok_ids.contains(&ev.event_id) {
        "ok"
    } else {
        match ev.level {
            1 | 2 => "error",
            3 => "warn",
            _ => "ok",
        }
    }
}

/// Masks secrets line by line, drops trailing blank lines and caps the length.
pub fn sanitize_message(raw: &str) -> String {
    let lines: Vec<String> = raw
        .replace("\r\n", "\n")
        .split('\n')
        .map(|l| redact_command_line(l.trim()))
        .collect();
    let mut joined = lines.join("\n").trim_end().to_string();
    if joined.chars().count() > MAX_JOB_MESSAGE_CHARS {
        joined = joined.chars().take(MAX_JOB_MESSAGE_CHARS).collect::<String>() + "...";
    }
    joined
}

/// The line that says what happened: the first line, unless it is a heading ending in ':'
/// ("Snapshot finished with problems:"), in which case the first item under it, without its
/// list marker.
pub fn cause_line(message: &str) -> &str {
    let mut lines = message.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else { return "" };
    if first.ends_with(':') {
        if let Some(next) = lines.next() {
            return next.trim_start_matches(['-', '*', ' ']);
        }
    }
    first
}

/// Tracks one watched job on the machine it runs on.
pub struct JobTracker {
    pub job: WatchedJob,
    started_ms: i64,
    last: Option<JobEventRecord>,
    last_state: &'static str,
    last_ok_ts: Option<i64>,
    ok_streak: u32,
    overdue_reported: bool,
}

impl JobTracker {
    pub fn new(job: WatchedJob, started_ms: i64) -> Self {
        Self {
            job,
            started_ms,
            last: None,
            last_state: "",
            last_ok_ts: None,
            ok_streak: 0,
            overdue_reported: false,
        }
    }

    pub fn last_record_id(&self) -> u64 {
        self.last.as_ref().map(|r| r.record_id).unwrap_or(0)
    }

    /// Loads the job's existing history at startup (any order). Emits nothing, so a restart
    /// never replays an old failure as a new alert. `older_ok_ts` is the newest success found
    /// by a separate query when none is among `history`.
    pub fn seed(&mut self, history: &[JobEventRecord], older_ok_ts: Option<i64>) {
        let mut newest_first: Vec<&JobEventRecord> = history.iter().collect();
        newest_first.sort_by(|a, b| b.record_id.cmp(&a.record_id));
        if let Some(newest) = newest_first.first() {
            self.last_state = classify(&self.job, newest);
            self.last = Some((*newest).clone());
        }
        self.ok_streak = newest_first
            .iter()
            .take_while(|r| classify(&self.job, r) == "ok")
            .count() as u32;
        self.last_ok_ts = newest_first
            .iter()
            .find(|r| classify(&self.job, r) == "ok")
            .map(|r| r.ts_ms)
            .or(older_ok_ts);
    }

    /// Applies records read since the last call; returns the ones newer than any seen, oldest
    /// first, each with its verdict.
    pub fn apply(&mut self, mut records: Vec<JobEventRecord>) -> Vec<JobRun> {
        records.sort_by_key(|r| r.record_id);
        let mut runs = Vec::new();
        for r in records {
            if r.record_id <= self.last_record_id() {
                continue;
            }
            let state = classify(&self.job, &r);
            if state == "ok" {
                self.ok_streak += 1;
                self.last_ok_ts = Some(r.ts_ms);
                self.overdue_reported = false;
            } else {
                self.ok_streak = 0;
            }
            self.last_state = state;
            self.last = Some(r.clone());
            runs.push(JobRun { record: r, state });
        }
        runs
    }

    /// Latest time the next successful run may arrive before it counts as missed.
    pub fn due_ts(&self) -> i64 {
        let window_ms = ((self.job.expect_every_hours + self.job.grace_hours) * 3_600_000.0) as i64;
        self.last_ok_ts.unwrap_or(self.started_ms) + window_ms
    }

    /// Returns a message once, when the job becomes overdue; again only after a success.
    pub fn check_overdue(&mut self, now_ms: i64) -> Option<String> {
        if now_ms <= self.due_ts() || self.overdue_reported {
            return None;
        }
        self.overdue_reported = true;
        let hours = (now_ms - self.last_ok_ts.unwrap_or(self.started_ms)) as f64 / 3_600_000.0;
        let since = if self.last_ok_ts.is_some() {
            format!("No successful run for {hours:.0}h")
        } else {
            format!("No successful run seen in the {hours:.0}h PortWatch has been watching")
        };
        Some(format!(
            "{} {since} (expected every {}h, +{}h grace). Check that its scheduled task is enabled and the machine was on.",
            self.job.name, self.job.expect_every_hours, self.job.grace_hours
        ))
    }

    pub fn status(&self, now_ms: i64, watch_mode: &str) -> JobStatus {
        let state = if now_ms > self.due_ts() {
            "overdue"
        } else if self.last.is_none() {
            "waiting"
        } else {
            self.last_state
        };
        JobStatus {
            name: self.job.name.clone(),
            provider: self.job.provider.clone(),
            state: state.to_string(),
            last_event_id: self.last.as_ref().map(|r| r.event_id),
            last_event_ts: self.last.as_ref().map(|r| r.ts_ms),
            last_record_id: self.last_record_id(),
            last_ok_ts: self.last_ok_ts,
            next_due_ts: self.due_ts(),
            message: self.last.as_ref().map(|r| r.message.clone()).unwrap_or_default(),
            ok_streak: self.ok_streak,
            watch_mode: watch_mode.to_string(),
        }
    }
}

/// Parses an Event Log `SystemTime` such as `2026-12-14T13:51:13.5162062Z` (UTC) to Unix ms.
pub fn parse_iso_utc_ms(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z');
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let (y, mo, da): (i64, i64, i64) = (d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?);
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':');
    let (h, mi, se): (i64, i64, i64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?, t.next()?.parse().ok()?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let ms: i64 = if frac.is_empty() {
        0
    } else {
        let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).take(3).collect();
        format!("{digits:0<3}").parse().ok()?
    };
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + h) * 60 + mi) * 60_000 + se * 1000 + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> WatchedJob {
        WatchedJob {
            name: "agent-state-snapshot".into(),
            provider: "AgentStateSnapshot".into(),
            log: "Application".into(),
            expect_every_hours: 24.0,
            grace_hours: 6.0,
            ok_ids: vec![1000],
            warn_ids: vec![1003],
            error_ids: vec![1001, 1002],
        }
    }

    fn rec(id: u64, event_id: u32, level: u8, ts: i64) -> JobEventRecord {
        JobEventRecord { record_id: id, event_id, level, ts_ms: ts, message: format!("run {id}") }
    }

    const H: i64 = 3_600_000;

    #[test]
    fn classify_uses_id_lists_then_level() {
        let j = job();
        assert_eq!(classify(&j, &rec(1, 1000, 4, 0)), "ok");
        assert_eq!(classify(&j, &rec(1, 1001, 3, 0)), "error"); // guard: Warning level, error by list
        assert_eq!(classify(&j, &rec(1, 1003, 3, 0)), "warn");
        assert_eq!(classify(&j, &rec(1, 7, 2, 0)), "error"); // unlisted: by level
        assert_eq!(classify(&j, &rec(1, 7, 4, 0)), "ok");
    }

    #[test]
    fn seed_emits_nothing_and_restart_does_not_replay() {
        let mut t = JobTracker::new(job(), 100 * H);
        t.seed(&[rec(5, 1002, 2, 90 * H), rec(4, 1000, 4, 80 * H), rec(3, 1000, 4, 70 * H)], None);
        let s = t.status(91 * H, "live");
        assert_eq!(s.state, "error");
        assert_eq!(s.last_ok_ts, Some(80 * H));
        assert_eq!(s.ok_streak, 0);
        // The same records arriving again (e.g. a poll right after startup) are not new runs.
        assert!(t.apply(vec![rec(5, 1002, 2, 90 * H)]).is_empty());
    }

    #[test]
    fn apply_reports_new_runs_in_order_and_tracks_streak() {
        let mut t = JobTracker::new(job(), 0);
        t.seed(&[rec(1, 1000, 4, H)], None);
        let runs = t.apply(vec![rec(3, 1000, 4, 3 * H), rec(2, 1003, 3, 2 * H)]);
        assert_eq!(runs.iter().map(|r| (r.record.record_id, r.state)).collect::<Vec<_>>(), vec![(2, "warn"), (3, "ok")]);
        let s = t.status(4 * H, "live");
        assert_eq!((s.state.as_str(), s.ok_streak, s.last_record_id), ("ok", 1, 3));
    }

    #[test]
    fn overdue_fires_once_and_rearms_after_success() {
        let mut t = JobTracker::new(job(), 0);
        t.seed(&[rec(1, 1000, 4, 10 * H)], None);
        assert_eq!(t.due_ts(), 40 * H);
        assert!(t.check_overdue(39 * H).is_none());
        let msg = t.check_overdue(41 * H).expect("overdue");
        assert!(msg.contains("No successful run for 31h"), "{msg}");
        assert!(t.check_overdue(42 * H).is_none(), "fires once");
        assert_eq!(t.status(42 * H, "live").state, "overdue");
        // A failed run does not clear it; a success does.
        t.apply(vec![rec(2, 1002, 2, 43 * H)]);
        assert!(t.check_overdue(44 * H).is_none());
        t.apply(vec![rec(3, 1000, 4, 45 * H)]);
        assert_eq!(t.status(46 * H, "live").state, "ok");
        assert!(t.check_overdue(76 * H).is_some(), "re-armed");
    }

    #[test]
    fn never_run_waits_from_watch_start_then_goes_overdue() {
        let mut t = JobTracker::new(job(), 100 * H);
        t.seed(&[], None);
        assert_eq!(t.status(101 * H, "live").state, "waiting");
        let msg = t.check_overdue(131 * H).expect("overdue");
        assert!(msg.contains("PortWatch has been watching"), "{msg}");
    }

    #[test]
    fn older_ok_fallback_used_when_recent_history_has_no_success() {
        let mut t = JobTracker::new(job(), 0);
        t.seed(&[rec(9, 1002, 2, 50 * H)], Some(30 * H));
        assert_eq!(t.status(51 * H, "live").last_ok_ts, Some(30 * H));
        assert_eq!(t.due_ts(), 60 * H);
    }

    #[test]
    fn sanitize_masks_caps_and_keeps_lines() {
        let m = sanitize_message("Snapshot finished with problems:\r\n- PUSH FAILED --token=abc123\r\n\r\n");
        assert_eq!(m, "Snapshot finished with problems:\n- PUSH FAILED --token=[REDACTED]");
        let long = "x".repeat(MAX_JOB_MESSAGE_CHARS + 50);
        assert_eq!(sanitize_message(&long).chars().count(), MAX_JOB_MESSAGE_CHARS + 3);
    }

    #[test]
    fn cause_line_skips_a_heading() {
        assert_eq!(
            cause_line("Snapshot finished with problems:\n- PUSH FAILED to origin (git exit 128): ssh: x\n\nRun summary: y"),
            "PUSH FAILED to origin (git exit 128): ssh: x"
        );
        assert_eq!(cause_line("2026-12-14 FAILED: git add -A failed (128): fatal: lock"), "2026-12-14 FAILED: git add -A failed (128): fatal: lock");
        assert_eq!(cause_line("Heading only:"), "Heading only:");
        assert_eq!(cause_line(""), "");
    }

    #[test]
    fn parses_event_log_times() {
        assert_eq!(parse_iso_utc_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso_utc_ms("2026-12-14T13:51:13.5162062Z"), Some(1_797_256_273_516));
        assert_eq!(parse_iso_utc_ms("2024-02-29T00:00:00.1Z"), Some(1_709_164_800_100));
        assert_eq!(parse_iso_utc_ms("garbage"), None);
        assert_eq!(parse_iso_utc_ms("2026-13-01T00:00:00Z"), None);
    }
}
