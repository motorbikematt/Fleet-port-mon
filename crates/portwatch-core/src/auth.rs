use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

pub const HEADER_UI_GUARD: &str = "x-portwatch-ui";
pub const HEADER_PW_TS: &str = "x-pw-timestamp";
pub const HEADER_PW_NONCE: &str = "x-pw-nonce";
pub const HEADER_PW_SIG: &str = "x-pw-signature";

pub fn generate_hex_token(byte_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut bytes = vec![0u8; byte_len];
    rng.fill(&mut bytes[..]);
    hex::encode(bytes)
}

pub fn generate_confirm_code() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..4)
        .map(|_| {
            let idx = rng.gen_range(0..CHARS.len());
            CHARS[idx] as char
        })
        .collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sign_hmac_request(
    secret: &str,
    method: &str,
    path: &str,
    timestamp_sec: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = sha256_hex(body);
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        timestamp_sec,
        nonce,
        body_hash
    );
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(canonical.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Bounded replay-protection nonce cache + ±60s clock-skew verifier.
pub struct ReplayVerifier {
    max_skew_sec: i64,
    capacity: usize,
    seen: Mutex<(VecDeque<(String, i64)>, HashSet<String>)>,
}

impl ReplayVerifier {
    pub fn new(max_skew_sec: i64, capacity: usize) -> Self {
        Self {
            max_skew_sec,
            capacity,
            seen: Mutex::new((VecDeque::with_capacity(capacity), HashSet::with_capacity(capacity))),
        }
    }

    pub fn verify(
        &self,
        secret: &str,
        method: &str,
        path: &str,
        ts_header: &str,
        nonce: &str,
        sig_hex: &str,
        body: &[u8],
        now_sec: i64,
    ) -> Result<(), &'static str> {
        if secret.is_empty() {
            return Err("shared secret is not configured");
        }
        if nonce.len() < 8 || nonce.len() > 128 {
            return Err("invalid nonce length");
        }
        let ts: i64 = ts_header.parse().map_err(|_| "invalid timestamp header")?;
        if (now_sec - ts).abs() > self.max_skew_sec {
            return Err("timestamp outside allowed 60s skew window");
        }

        let body_hash = sha256_hex(body);
        let canonical = format!(
            "{}\n{}\n{}\n{}\n{}",
            method.to_ascii_uppercase(),
            path,
            ts,
            nonce,
            body_hash
        );
        let sig_bytes = hex::decode(sig_hex).map_err(|_| "malformed signature hex")?;
        let mut mac =
            HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| "invalid HMAC key")?;
        mac.update(canonical.as_bytes());
        mac.verify_slice(&sig_bytes)
            .map_err(|_| "HMAC signature mismatch")?;

        let mut guard = self.seen.lock().unwrap();
        let cutoff = now_sec - self.max_skew_sec - 10;
        while let Some(( front_nonce, front_ts)) = guard.0.front() {
            if *front_ts < cutoff {
                let expired = front_nonce.clone();
                guard.0.pop_front();
                guard.1.remove(&expired);
            } else {
                break;
            }
        }
        if guard.1.contains(nonce) {
            return Err("replayed nonce rejected");
        }
        if guard.0.len() >= self.capacity {
            if let Some((old, _)) = guard.0.pop_front() {
                guard.1.remove(&old);
            }
        }
        guard.1.insert(nonce.to_string());
        guard.0.push_back((nonce.to_string(), ts));
        Ok(())
    }
}

/// Validates browser requests to defeat DNS-rebinding (`evil.com -> 127.0.0.1` / `100.64.0.2`)
/// and Cross-Site Request Forgery (CSRF) against the double-verification API.
pub fn verify_browser_api_security(
    host_header: Option<&str>,
    origin_header: Option<&str>,
    ui_guard_header: Option<&str>,
    allowed_hosts: &[String],
) -> Result<(), &'static str> {
    let Some(raw_host) = host_header else {
        return Err("missing Host header");
    };
    if !host_matches_allowlist(raw_host, allowed_hosts) {
        return Err("Host header rejected (DNS-rebinding protection)");
    }

    match ui_guard_header {
        Some(v) if v.trim() == "1" => {}
        _ => return Err("missing X-PortWatch-UI header (CSRF protection)"),
    }

    if let Some(origin) = origin_header {
        let trimmed = origin.trim();
        if !trimmed.is_empty() && trimmed != "null" {
            let host_part = trimmed
                .strip_prefix("http://")
                .or_else(|| trimmed.strip_prefix("https://"))
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("");
            if !host_matches_allowlist(host_part, allowed_hosts) {
                return Err("Origin header rejected (CSRF protection)");
            }
        } else if trimmed == "null" {
            return Err("null Origin header rejected");
        }
    }

    Ok(())
}

pub fn host_matches_allowlist(raw_host: &str, allowed_hosts: &[String]) -> bool {
    let h = raw_host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    // Strip optional :port for comparison (supporting [::1]:9422 and host:9422)
    let host_only = if h.starts_with('[') {
        h.split(']').next().unwrap_or(&h).trim_start_matches('[')
    } else {
        h.split(':').next().unwrap_or(&h)
    };

    if host_only == "127.0.0.1" || host_only == "localhost" || host_only == "::1" {
        return true;
    }
    // Also permit explicit Tailscale IPv4 100.64.0.0/10 on this host or allowlisted hostnames
    allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host_only) || allowed.eq_ignore_ascii_case(&h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_roundtrip_and_replay_rejection() {
        let verifier = ReplayVerifier::new(60, 128);
        let secret = "test-shared-secret-32bytes-012345";
        let ts = 1_700_000_000;
        let nonce = "nonce-abcdef-123456";
        let body = br#"{"hello":"world"}"#;
        let sig = sign_hmac_request(secret, "POST", "/api/internal/ingest", ts, nonce, body);

        assert!(verifier
            .verify(secret, "POST", "/api/internal/ingest", &ts.to_string(), nonce, &sig, body, ts + 5)
            .is_ok());

        // Exact replay must fail
        assert_eq!(
            verifier.verify(secret, "POST", "/api/internal/ingest", &ts.to_string(), nonce, &sig, body, ts + 6),
            Err("replayed nonce rejected")
        );

        // Stale timestamp must fail
        let sig2 = sign_hmac_request(secret, "POST", "/api/internal/ingest", ts, "nonce-fresh-99999", body);
        assert_eq!(
            verifier.verify(secret, "POST", "/api/internal/ingest", &ts.to_string(), "nonce-fresh-99999", &sig2, body, ts + 120),
            Err("timestamp outside allowed 60s skew window")
        );
    }

    #[test]
    fn browser_dns_rebinding_and_csrf_blocked() {
        let allowed = vec!["100.64.0.2".to_string(), "hostb".to_string()];

        // Valid Tailscale request with UI header
        assert!(verify_browser_api_security(
            Some("100.64.0.2:9422"),
            Some("http://100.64.0.2:9422"),
            Some("1"),
            &allowed
        )
        .is_ok());

        // DNS rebinding domain blocked
        assert!(verify_browser_api_security(
            Some("attacker-rebind.com:9422"),
            None,
            Some("1"),
            &allowed
        )
        .is_err());

        // Missing X-PortWatch-UI header blocked
        assert!(verify_browser_api_security(
            Some("127.0.0.1:9422"),
            Some("http://127.0.0.1:9422"),
            None,
            &allowed
        )
        .is_err());

        // Cross-origin POST blocked
        assert!(verify_browser_api_security(
            Some("127.0.0.1:9422"),
            Some("https://evil.example"),
            Some("1"),
            &allowed
        )
        .is_err());
    }
}
