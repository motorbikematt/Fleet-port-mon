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

/// One logged line per (ip, reason) per window; repeats are counted and reported on the next
/// line that is logged for the same key.
#[derive(Debug)]
pub struct RejectLimiter {
    window_ms: i64,
    slots: HashMap<(String, String), Slot>,
    /// Rejections dropped because the key table was full.
    pub overflow_dropped: u64,
}

impl Default for RejectLimiter {
    fn default() -> Self {
        Self::new(REJECT_WINDOW_MS)
    }
}

impl RejectLimiter {
    pub fn new(window_ms: i64) -> Self {
        Self { window_ms, slots: HashMap::new(), overflow_dropped: 0 }
    }

    /// `Some(n)` when this rejection should be logged, where `n` is how many repeats of it
    /// were suppressed since the last logged line; `None` when it is suppressed.
    pub fn admit(&mut self, ip: &str, reason: &str, now_ms: i64) -> Option<u64> {
        let key = (ip.to_string(), reason.to_string());
        if let Some(slot) = self.slots.get_mut(&key) {
            if now_ms - slot.window_start_ms < self.window_ms {
                slot.suppressed += 1;
                return None;
            }
            let n = slot.suppressed;
            slot.window_start_ms = now_ms;
            slot.suppressed = 0;
            return Some(n);
        }
        if self.slots.len() >= MAX_KEYS {
            let window = self.window_ms;
            self.slots.retain(|_, s| now_ms - s.window_start_ms < window || s.suppressed > 0);
            if self.slots.len() >= MAX_KEYS {
                self.overflow_dropped += 1;
                return None;
            }
        }
        self.slots.insert(key, Slot { window_start_ms: now_ms, suppressed: 0 });
        Some(0)
    }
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
        assert_eq!(l.admit("100.64.0.9", "host", 0), Some(0));
        assert_eq!(l.admit("100.64.0.9", "host", 10), None);
        assert_eq!(l.admit("100.64.0.9", "host", 20), None);
        assert_eq!(l.admit("100.64.0.9", "ip", 30), Some(0), "different reason is its own key");
        assert_eq!(l.admit("100.64.0.8", "host", 40), Some(0), "different IP is its own key");
        assert_eq!(l.admit("100.64.0.9", "host", 1000), Some(2), "next window reports the 2 suppressed");
        assert_eq!(l.admit("100.64.0.9", "host", 1001), None);
    }

    #[test]
    fn limiter_caps_keys() {
        let mut l = RejectLimiter::new(1_000_000);
        for i in 0..MAX_KEYS {
            assert!(l.admit(&format!("ip{i}"), "r", 0).is_some());
        }
        assert!(l.admit("one-too-many", "r", 1).is_none());
        assert_eq!(l.overflow_dropped, 1);
        // Expired keys are pruned to make room.
        assert!(l.admit("after-expiry", "r", 2_000_000).is_some());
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
