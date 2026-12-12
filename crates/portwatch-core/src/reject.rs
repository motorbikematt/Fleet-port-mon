//! Request-rejection logging shared by the agent, the hub and the token meter.
//!
//! Guards attach a [`Rejection`] marker to the response they return; one middleware per router
//! turns marked responses into a [`RejectionRecord`]. [`RejectLimiter`] keeps one log line per
//! (source IP, reason) per window, and [`format_rejection`] builds the message from the method,
//! path (query dropped), source IP and Host header only. Bodies and other headers are never read.

use std::collections::HashMap;

/// Marker a guard stores in `Response::extensions` when it refuses a request.
#[derive(Debug, Clone)]
pub struct Rejection {
    pub reason: &'static str,
    /// Extra context, e.g. the unknown host name that was asked for.
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RejectionRecord {
    pub method: String,
    pub path: String,
    pub ip: String,
    pub host: Option<String>,
    pub reason: String,
    pub detail: Option<String>,
}

pub const REJECT_WINDOW_MS: i64 = 5 * 60 * 1000;
const MAX_KEYS: usize = 1024;
const FIELD_CAP: usize = 120;

#[derive(Debug)]
struct Slot {
    window_start_ms: i64,
    suppressed: u64,
}

/// What to do with one rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Log it; `suppressed` repeats of the same (ip, reason) were not logged since the last line.
    Log { suppressed: u64 },
    /// The key table is full: log one aggregate line for `dropped` rejections from sources that
    /// could not be tracked individually (at most once per window).
    Overflow { dropped: u64 },
    /// Counted, not logged now.
    Suppress,
}

/// One logged line per (ip, reason) per window; repeats are counted and reported on the next
/// line that is logged for the same key. When the table is full, untracked sources are still
/// counted and reported in one aggregate line per window, so nothing is dropped silently.
#[derive(Debug)]
pub struct RejectLimiter {
    window_ms: i64,
    slots: HashMap<(String, String), Slot>,
    /// Rejections not itemized: untracked sources while full, plus repeats of evicted keys.
    overflow_pending: u64,
    overflow_window_start_ms: Option<i64>,
}

impl Default for RejectLimiter {
    fn default() -> Self {
        Self::new(REJECT_WINDOW_MS)
    }
}

impl RejectLimiter {
    pub fn new(window_ms: i64) -> Self {
        Self { window_ms, slots: HashMap::new(), overflow_pending: 0, overflow_window_start_ms: None }
    }

    pub fn admit(&mut self, ip: &str, reason: &str, now_ms: i64) -> Admit {
        let key = (ip.to_string(), reason.to_string());
        if let Some(slot) = self.slots.get_mut(&key) {
            if now_ms - slot.window_start_ms < self.window_ms {
                slot.suppressed += 1;
                return Admit::Suppress;
            }
            let n = slot.suppressed;
            slot.window_start_ms = now_ms;
            slot.suppressed = 0;
            return Admit::Log { suppressed: n };
        }
        if self.slots.len() >= MAX_KEYS {
            // Evict expired keys; their unreported repeats move to the aggregate count.
            let window = self.window_ms;
            let mut carried = 0;
            self.slots.retain(|_, s| {
                let keep = now_ms - s.window_start_ms < window;
                if !keep {
                    carried += s.suppressed;
                }
                keep
            });
            self.overflow_pending += carried;
        }
        if self.slots.len() >= MAX_KEYS {
            self.overflow_pending += 1;
            let due = self
                .overflow_window_start_ms
                .is_none_or(|t| now_ms - t >= self.window_ms);
            if due {
                self.overflow_window_start_ms = Some(now_ms);
                let dropped = std::mem::take(&mut self.overflow_pending);
                return Admit::Overflow { dropped };
            }
            return Admit::Suppress;
        }
        self.slots.insert(key, Slot { window_start_ms: now_ms, suppressed: 0 });
        Admit::Log { suppressed: 0 }
    }
}

/// The aggregate line for `Admit::Overflow`.
pub fn format_overflow(dropped: u64) -> String {
    format!(
        "Rejection log is tracking {MAX_KEYS} sources, its limit: {dropped} rejection(s) from further sources (or repeats of expired ones) were not itemized in the last {} min.",
        REJECT_WINDOW_MS / 60_000
    )
}

fn clean(s: &str) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(FIELD_CAP).collect();
    if s.chars().filter(|c| !c.is_control()).count() > FIELD_CAP {
        out.push_str("...");
    }
    out
}

/// One Event Log line. `peer_name` is the Tailscale machine name for the IP, if known.
pub fn format_rejection(r: &RejectionRecord, peer_name: Option<&str>, suppressed: u64) -> String {
    let path = r.path.split('?').next().unwrap_or("");
    let mut msg = format!("Rejected {} {} from {}", clean(&r.method), clean(path), clean(&r.ip));
    if let Some(n) = peer_name.filter(|n| !n.is_empty()) {
        msg.push_str(&format!(" ({})", clean(n)));
    }
    match r.host.as_deref() {
        Some(h) => msg.push_str(&format!(" (Host: {})", clean(h))),
        None => msg.push_str(" (no Host header)"),
    }
    msg.push_str(&format!(": {}", clean(&r.reason)));
    if let Some(d) = r.detail.as_deref() {
        msg.push_str(&format!(" [{}]", clean(d)));
    }
    if suppressed > 0 {
        msg.push_str(&format!(
            ". {suppressed} more from this IP for this reason were not logged in the previous {} min.",
            REJECT_WINDOW_MS / 60_000
        ));
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_logs_once_per_window_and_reports_suppressed() {
        let mut l = RejectLimiter::new(1000);
        assert_eq!(l.admit("100.64.0.9", "host", 0), Admit::Log { suppressed: 0 });
        assert_eq!(l.admit("100.64.0.9", "host", 10), Admit::Suppress);
        assert_eq!(l.admit("100.64.0.9", "host", 20), Admit::Suppress);
        assert_eq!(l.admit("100.64.0.9", "ip", 30), Admit::Log { suppressed: 0 }, "different reason is its own key");
        assert_eq!(l.admit("100.64.0.8", "host", 40), Admit::Log { suppressed: 0 }, "different IP is its own key");
        assert_eq!(l.admit("100.64.0.9", "host", 1000), Admit::Log { suppressed: 2 }, "next window reports the 2 suppressed");
        assert_eq!(l.admit("100.64.0.9", "host", 1001), Admit::Suppress);
    }

    #[test]
    fn full_table_reports_overflow_once_per_window_and_never_silently() {
        let mut l = RejectLimiter::new(1000);
        for i in 0..MAX_KEYS {
            assert_eq!(l.admit(&format!("ip{i}"), "r", 0), Admit::Log { suppressed: 0 });
        }
        l.admit("ip0", "r", 1); // one suppressed repeat on a tracked key
        assert_eq!(l.admit("new-1", "r", 2), Admit::Overflow { dropped: 1 }, "first overflow is logged at once");
        assert_eq!(l.admit("new-2", "r", 3), Admit::Suppress);
        assert_eq!(l.admit("new-3", "r", 4), Admit::Suppress);
        // Next window: everything expired is evicted, its repeat (ip0) is carried into the
        // aggregate, and the new source gets a slot of its own.
        assert_eq!(l.admit("new-4", "r", 1500), Admit::Log { suppressed: 0 });
        for i in 0..MAX_KEYS - 1 {
            l.admit(&format!("fill{i}"), "r", 1500);
        }
        assert_eq!(l.admit("new-5", "r", 1501), Admit::Overflow { dropped: 4 }, "new-2, new-3, ip0 repeat, new-5");
        assert!(format_overflow(4).contains("4 rejection(s)"));
    }

    #[test]
    fn format_drops_query_and_control_chars_and_caps_length() {
        let r = RejectionRecord {
            method: "GET".into(),
            path: "/v1/models?api_key=SECRET".into(),
            ip: "100.64.0.9".into(),
            host: Some(format!("evil\r\n.example{}", "x".repeat(300))),
            reason: "Host not allowed".into(),
            detail: None,
        };
        let m = format_rejection(&r, Some("host-a"), 3);
        assert!(m.starts_with("Rejected GET /v1/models from 100.64.0.9 (host-a) (Host: evil.example"));
        assert!(!m.contains("SECRET"));
        assert!(!m.contains('\r') && !m.contains('\n'));
        assert!(m.contains("...)"), "{m}");
        assert!(m.contains("3 more from this IP"));
        let no_host = RejectionRecord { host: None, ..r };
        assert!(format_rejection(&no_host, None, 0).contains("(no Host header)"));
    }
}
