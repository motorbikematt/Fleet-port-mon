/// Redacts sensitive CLI tokens, API keys, passwords, and JWTs from process command lines
/// before they leave the collector, enter SQLite, or render in the Web UI.
pub fn redact_command_line(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let sensitive_flags = [
        "--api-key",
        "--apikey",
        "-api-key",
        "--token",
        "--auth-token",
        "--access-token",
        "--refresh-token",
        "--secret",
        "--client-secret",
        "--password",
        "--passwd",
        "--pass",
        "--bearer",
        "--authorization",
        "--webhook-secret",
        "--shared-secret",
    ];

    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut redact_next = false;

    for tok in tokens {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }

        // Handle --flag=value or --flag:value
        if let Some(eq_idx) = tok.find('=').or_else(|| {
            if tok.starts_with('-') {
                tok.find(':')
            } else {
                None
            }
        }) {
            let (flag_part, val_part) = tok.split_at(eq_idx);
            let sep = &val_part[..1];
            let lower_flag = flag_part.to_ascii_lowercase();
            if sensitive_flags.iter().any(|f| lower_flag == *f)
                || lower_flag.ends_with("-key")
                || lower_flag.ends_with("-token")
                || lower_flag.ends_with("-secret")
                || lower_flag.ends_with("-password")
            {
                out.push(format!("{flag_part}{sep}[REDACTED]"));
                continue;
            }
        }

        let lower = tok.to_ascii_lowercase();
        if sensitive_flags.iter().any(|f| lower == *f) {
            out.push(tok.to_string());
            redact_next = true;
            continue;
        }

        // Redact well-known secret token shapes: OpenAI/Anthropic sk-*, GitHub ghp_*/github_pat_*, Slack xox*, JWT eyJ*.*.*
        let trimmed = tok.trim_matches(|c| c == '"' || c == '\'');
        if looks_like_secret_literal(trimmed) {
            out.push("[REDACTED]".to_string());
            continue;
        }

        out.push(tok.to_string());
    }

    out.join(" ")
}

fn looks_like_secret_literal(s: &str) -> bool {
    if s.len() < 16 {
        return false;
    }
    if s.starts_with("sk-")
        || s.starts_with("ghp_")
        || s.starts_with("gho_")
        || s.starts_with("github_pat_")
        || s.starts_with("xoxb-")
        || s.starts_with("xoxp-")
        || s.starts_with("AKIA")
    {
        return true;
    }
    // Three-segment base64url JWT starting with eyJ
    if s.starts_with("eyJ") && s.matches('.').count() == 2 && !s.contains('\\') && !s.contains('/') {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_cli_secrets_while_preserving_model_paths() {
        let cmd = r#"llama-server.exe -m "D:\models\Qwen3-32B.gguf" --port 9931 --api-key supersecret123 --token=abc987654321"#;
        let clean = redact_command_line(cmd);
        assert!(clean.contains("Qwen3-32B.gguf"));
        assert!(clean.contains("--api-key [REDACTED]"));
        assert!(clean.contains("--token=[REDACTED]"));
        assert!(!clean.contains("supersecret123"));
        assert!(!clean.contains("abc987654321"));
    }

    #[test]
    fn redacts_jwt_and_sk_tokens() {
        let cmd = "cloudflared.exe tunnel run eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c sk-ant-api03-1234567890abcdef123456";
        let clean = redact_command_line(cmd);
        assert_eq!(clean, "cloudflared.exe tunnel run [REDACTED] [REDACTED]");
    }
}
