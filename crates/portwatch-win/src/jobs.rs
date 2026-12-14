//! Feeds `[[watched_jobs]]` from the Windows Event Log into `JobTracker`s.
//!
//! Cost: one filtered query per job at startup (it scans the whole log, ~50-80 ms on a 20 MB
//! Application log), then a live subscription. Each collect only checks the subscription's
//! signal (a non-blocking wait), so an idle job costs nothing. If subscribing fails, the job
//! falls back to a filtered query every `FALLBACK_POLL_MS`.

use crate::eventlog::{query_job_events, JobSubscription};
use portwatch_core::config::WatchedJob;
use portwatch_core::jobs::{JobRun, JobTracker};
use portwatch_core::JobStatus;

/// History read at startup per job (enough for a run streak; older successes are found by a
/// second, success-only query).
const SEED_RECORDS: usize = 30;
const FALLBACK_POLL_MS: i64 = 600_000;
/// Records taken from one drain; a job writes a few a day.
const MAX_DRAIN: usize = 64;

struct WatchedJobState {
    tracker: JobTracker,
    sub: Option<JobSubscription>,
    last_poll_ms: i64,
}

/// What changed for one job during a collect.
pub enum JobUpdate {
    Run { job: String, run: JobRun },
    /// `due_ts` names the overdue spell (last OK run + every + grace), which survives a
    /// restart, so the hub can tell a repeat of an alert it already raised.
    Overdue { job: String, message: String, due_ts: i64 },
}

pub struct JobWatchers {
    jobs: Vec<WatchedJobState>,
}

impl JobWatchers {
    /// Seeds each job from its existing history and subscribes to new records.
    pub fn start(jobs: &[WatchedJob], now_ms: i64) -> Self {
        let jobs = jobs
            .iter()
            .map(|j| {
                // Subscribe before reading history so nothing written in between is missed;
                // records seen twice are dropped by the tracker's record-ID check.
                let sub = JobSubscription::new(&j.log, &j.provider);
                let mut tracker = JobTracker::new(j.clone(), now_ms);
                let history = query_job_events(&j.log, &j.provider, "", SEED_RECORDS);
                let has_ok = history
                    .iter()
                    .any(|r| portwatch_core::jobs::classify(j, r) == "ok");
                let older_ok = if has_ok { None } else { newest_ok_ts(j) };
                tracker.seed(&history, older_ok);
                WatchedJobState {
                    tracker,
                    sub,
                    last_poll_ms: now_ms,
                }
            })
            .collect();
        Self { jobs }
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// New runs and newly overdue jobs since the last call.
    pub fn poll(&mut self, now_ms: i64) -> Vec<JobUpdate> {
        let mut out = Vec::new();
        for st in &mut self.jobs {
            let records = match &st.sub {
                Some(sub) => sub.drain(MAX_DRAIN),
                None if now_ms - st.last_poll_ms >= FALLBACK_POLL_MS => {
                    st.last_poll_ms = now_ms;
                    let j = &st.tracker.job;
                    let extra = format!(" and EventRecordID > {}", st.tracker.last_record_id());
                    query_job_events(&j.log, &j.provider, &extra, MAX_DRAIN)
                }
                None => Vec::new(),
            };
            let name = st.tracker.job.name.clone();
            for run in st.tracker.apply(records) {
                out.push(JobUpdate::Run { job: name.clone(), run });
            }
            if let Some(message) = st.tracker.check_overdue(now_ms) {
                let due_ts = st.tracker.due_ts();
                out.push(JobUpdate::Overdue { job: name, message, due_ts });
            }
        }
        out
    }

    pub fn statuses(&self, now_ms: i64) -> Vec<JobStatus> {
        self.jobs
            .iter()
            .map(|st| st.tracker.status(now_ms, if st.sub.is_some() { "live" } else { "polling" }))
            .collect()
    }
}

/// Time of the newest success when none is in the recent history: one query filtered to the
/// configured success IDs (or Information level when none are listed).
fn newest_ok_ts(j: &WatchedJob) -> Option<i64> {
    let filter = if j.ok_ids.is_empty() {
        " and (Level=4 or Level=0)".to_string()
    } else {
        let ids: Vec<String> = j.ok_ids.iter().map(|i| format!("EventID={i}")).collect();
        format!(" and ({})", ids.join(" or "))
    };
    query_job_events(&j.log, &j.provider, &filter, 1)
        .first()
        .map(|r| r.ts_ms)
}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// Reads a real job source: `PW_TEST_JOB_PROVIDER=AgentStateSnapshot cargo test --release
    /// -p portwatch-win -- --ignored --nocapture live_job`. Prints the status and timings.
    #[test]
    #[ignore]
    fn live_job_watch() {
        let provider = std::env::var("PW_TEST_JOB_PROVIDER").unwrap_or_else(|_| "AgentStateSnapshot".into());
        let job = WatchedJob {
            name: "live-test".into(),
            provider,
            log: "Application".into(),
            expect_every_hours: 24.0,
            grace_hours: 6.0,
            ok_ids: vec![1000],
            warn_ids: vec![1003],
            error_ids: vec![1001, 1002],
        };
        let now = crate::now_unix_ms();
        let t = std::time::Instant::now();
        let mut w = JobWatchers::start(&[job], now);
        println!("start (subscribe + seed queries): {} ms", t.elapsed().as_millis());
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = w.poll(now);
        }
        println!("idle poll: {:.1} us each (1000 polls)", t.elapsed().as_micros() as f64 / 1000.0);
        let st = &w.statuses(now)[0];
        println!(
            "state={} watch={} lastEventId={:?} lastRecord={} streak={} message={:?}",
            st.state, st.watch_mode, st.last_event_id, st.last_record_id, st.ok_streak,
            st.message.lines().next()
        );
        assert_eq!(st.watch_mode, "live");
    }
}

#[cfg(test)]
mod live_signal_test {
    use super::*;

    /// Writes one labelled Information event under the `PortWatch` source (registered by the
    /// installer) and checks the subscription delivers it:
    /// `cargo test --release -p portwatch-win -- --ignored --nocapture live_subscription`.
    #[test]
    #[ignore]
    fn live_subscription_delivers_new_events() {
        let job = WatchedJob {
            name: "portwatch-self".into(),
            provider: "PortWatch".into(),
            log: "Application".into(),
            expect_every_hours: 24.0,
            grace_hours: 6.0,
            ok_ids: vec![],
            warn_ids: vec![],
            error_ids: vec![],
        };
        let now = crate::now_unix_ms();
        let mut w = JobWatchers::start(&[job], now);
        assert!(w.poll(now).is_empty(), "history is seeded, not replayed");
        assert!(crate::eventlog::write_windows_event(
            "info",
            crate::eventlog::EVENT_ID_SERVICE_LIFECYCLE,
            "PortWatch watched-jobs subscription self-test (safe to ignore)"
        ));
        let mut got = Vec::new();
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            got.extend(w.poll(crate::now_unix_ms()));
            if !got.is_empty() {
                break;
            }
        }
        let runs: Vec<_> = got
            .into_iter()
            .filter_map(|u| match u {
                JobUpdate::Run { run, .. } => Some(run),
                _ => None,
            })
            .collect();
        println!("delivered: {:?}", runs.iter().map(|r| (r.record.event_id, r.state, r.record.message.clone())).collect::<Vec<_>>());
        assert_eq!(runs.len(), 1);
        assert!(runs[0].record.message.contains("subscription self-test"));
    }
}

#[cfg(test)]
mod live_cross_process_test {
    use super::*;

    /// Waits up to 30 s for an event another process writes under `PortWatch`:
    /// run with `-- --ignored --nocapture live_cross`, then write one from pwsh.
    #[test]
    #[ignore]
    fn live_cross_process_delivery() {
        let job = WatchedJob {
            name: "portwatch-self".into(),
            provider: "PortWatch".into(),
            log: "Application".into(),
            expect_every_hours: 24.0,
            grace_hours: 6.0,
            ok_ids: vec![],
            warn_ids: vec![],
            error_ids: vec![],
        };
        let mut w = JobWatchers::start(&[job], crate::now_unix_ms());
        if std::env::var("PW_TEST_OTHER_THREAD").is_ok() {
            // Like the hub: created on one thread, polled from another.
            std::thread::spawn(move || {
                let _ = w.poll(crate::now_unix_ms());
                println!("READY (other thread)");
                for i in 0..300 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    if !w.poll(crate::now_unix_ms()).is_empty() {
                        println!("delivered after {} ms", i * 100);
                        return;
                    }
                }
                panic!("nothing delivered in 30 s");
            })
            .join()
            .unwrap();
            return;
        }
        let _ = w.poll(crate::now_unix_ms());
        println!("READY");
        for i in 0..300 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let got = w.poll(crate::now_unix_ms());
            if !got.is_empty() {
                println!("delivered after {} ms", i * 100);
                return;
            }
        }
        panic!("nothing delivered in 30 s");
    }
}
