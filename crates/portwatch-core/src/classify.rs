use std::collections::HashSet;
use std::path::Path;

const PROTECTED_NAMES: &[&str] = &[
    "system",
    "idle",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "explorer.exe",
    "tailscaled.exe",
    "tailscale-ipn.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "portwatch.exe",
];

const SYSTEM_EXTRA_NAMES: &[&str] = &[
    "spoolsv.exe",
    "searchindexer.exe",
    "dashost.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "msdtc.exe",
    "iphlpsvc",
    "dns.exe",
    "mdnsresponder.exe",
];

pub fn is_protected_process(pid: u32, name: &str, extra_protected_pids: &HashSet<u32>) -> bool {
    if pid == 0 || pid == 4 || extra_protected_pids.contains(&pid) {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    PROTECTED_NAMES.iter().any(|p| *p == lower)
}

pub fn is_system_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    PROTECTED_NAMES.iter().any(|p| *p == lower && *p != "portwatch.exe")
        || SYSTEM_EXTRA_NAMES.iter().any(|p| *p == lower)
}

pub fn is_ai_server(name: &str, cmd: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();
    let stem = n.strip_suffix(".exe").unwrap_or(&n);

    stem == "llama"
        || stem == "llama-server"
        || stem == "llama_server"
        || stem == "llama-cli"
        || stem.starts_with("ollama")
        || stem.contains("koboldcpp")
        || stem.contains("vllm")
        || stem.contains("lmstudio")
        || stem.contains("whisper-server")
        || stem.contains("comfyui")
        || stem.contains("tabbyapi")
        || stem.contains("exllama")
        || c.contains("llama.cpp")
        || c.contains("llama-server")
        || c.contains("text-generation")
}

pub fn is_cli_agent(name: &str, cmd: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let stem = n.strip_suffix(".exe").unwrap_or(&n);
    if matches!(
        stem,
        "agy" | "claude" | "codex" | "opencode" | "aider" | "gemini"
    ) || stem.starts_with("cursor-agent")
    {
        return true;
    }
    if (stem == "node" || stem == "bun")
        && (cmd.contains("claude-code") || cmd.contains("@anthropic-ai") || cmd.contains("opencode") || cmd.contains("codex"))
    {
        return true;
    }
    false
}

pub fn get_agent_badge(name: &str, cmd: &str) -> &'static str {
    let n = name.trim().to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();
    if n.starts_with("agy") {
        "agy"
    } else if n.starts_with("claude") || c.contains("claude-code") {
        "claude"
    } else if n.starts_with("codex") || c.contains("codex") {
        "codex"
    } else if n.starts_with("opencode") {
        "opencode"
    } else if n.starts_with("aider") {
        "aider"
    } else if n.starts_with("gemini") {
        "gemini"
    } else {
        "agent"
    }
}

pub fn classify_service_category(name: &str, cmd: &str, port: u16) -> &'static str {
    let n = name.trim().to_ascii_lowercase();
    let stem = n.strip_suffix(".exe").unwrap_or(&n);
    let c = cmd.to_ascii_lowercase();

    if is_ai_server(name, cmd) || port == 11434 {
        return "ai";
    }
    if stem == "sshd" || port == 22 || port == 3389 || stem.contains("tailscale") {
        return "ssh";
    }
    if matches!(
        stem,
        "postgres" | "redis-server" | "mongod" | "mysqld" | "mariadbd" | "sqlservr" | "qdrant" | "meilisearch"
    ) || stem.starts_with("docker")
        || stem.starts_with("com.docker")
        || stem.starts_with("wsl")
        || matches!(port, 5432 | 6379 | 27017 | 3306 | 1433)
    {
        return "db";
    }
    if is_system_process_name(name) || matches!(port, 135 | 139 | 445 | 5040 | 7680 | 5357) {
        return "system";
    }
    if matches!(
        stem,
        "node" | "bun" | "deno" | "uvicorn" | "caddy" | "nginx" | "httpd" | "dotnet" | "ruby" | "php" | "go" | "esbuild" | "hugo" | "cloudflared" | "ngrok" | "portwatch"
    ) || stem.starts_with("python")
        || stem.starts_with("vite")
        || c.contains("vite")
        || c.contains("webpack")
        || c.contains("next ")
        || c.contains("flask")
        || c.contains("fastapi")
        || c.contains("uvicorn")
        || c.contains("http.server")
        || matches!(port, 80 | 443 | 3000 | 3001 | 4173 | 5000 | 5173 | 8000 | 8080 | 8443 | 8888 | 9420 | 9422 | 9430)
    {
        return "web";
    }
    "app"
}

pub fn extract_command_hint(name: &str, cmd: &str, port: Option<u16>) -> String {
    let n = name.trim().to_ascii_lowercase();
    let stem = n.strip_suffix(".exe").unwrap_or(&n);

    if stem == "portwatch" {
        // Default token-meter ports ([token_meter] listen_port / fallback_port).
        if matches!(port, Some(9931) | Some(9932)) {
            return "PortWatch token meter (llama.cpp proxy)".to_string();
        }
        return "PortWatch v2 (Rust)".to_string();
    }
    if is_ai_server(name, cmd) {
        if let Some(model_file) = extract_flag_value(cmd, &["-m", "--model"]) {
            let base = Path::new(&model_file)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&model_file);
            return format!("Model: {base}");
        }
        if stem.starts_with("ollama") {
            return "Ollama LLM API".to_string();
        }
        return "llama.cpp server".to_string();
    }
    if stem == "sshd" {
        return "OpenSSH Server".to_string();
    }
    if stem == "agy" {
        return "Antigravity CLI Agent".to_string();
    }
    if stem == "claude" {
        return "Claude Code CLI Agent".to_string();
    }

    let c_low = cmd.to_ascii_lowercase();
    if !cmd.is_empty() {
        if c_low.contains("port-watch") {
            return "PortWatch v1 (Node)".to_string();
        }
        if c_low.contains("vite") {
            return "Vite Dev Server".to_string();
        }
        if c_low.contains("next dev") || c_low.contains("next start") {
            return "Next.js Server".to_string();
        }
        if c_low.contains("uvicorn") {
            return "Uvicorn API".to_string();
        }
        if c_low.contains("http.server") {
            return "Python HTTP Server".to_string();
        }
        for tok in cmd.split_whitespace().skip(1) {
            let clean = tok.trim_matches(|ch| ch == '"' || ch == '\'');
            let low = clean.to_ascii_lowercase();
            if low.ends_with(".js")
                || low.ends_with(".mjs")
                || low.ends_with(".ts")
                || low.ends_with(".py")
                || low.ends_with(".ps1")
            {
                let norm = clean.replace('\\', "/");
                let segs: Vec<&str> = norm.split('/').collect();
                let start = segs.len().saturating_sub(2);
                return segs[start..].join("/");
            }
        }
    }

    match port {
        Some(22) => "SSH".to_string(),
        Some(3389) => "Remote Desktop (RDP)".to_string(),
        Some(445) => "SMB File Sharing".to_string(),
        Some(135) => "Windows RPC".to_string(),
        Some(5985 | 5986) => "WinRM".to_string(),
        _ => String::new(),
    }
}

fn extract_flag_value(cmd: &str, flags: &[&str]) -> Option<String> {
    let bytes = cmd.as_bytes();
    let mut i = 0;
    let mut args = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            args.push(cmd[start..i].to_string());
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            args.push(cmd[start..i].to_string());
        }
    }

    for idx in 0..args.len() {
        let a = args[idx].to_ascii_lowercase();
        for f in flags {
            if a == *f && idx + 1 < args.len() {
                return Some(args[idx + 1].clone());
            }
            let prefix = format!("{f}=");
            if a.starts_with(&prefix) {
                return Some(args[idx][prefix.len()..].trim_matches('"').to_string());
            }
        }
    }
    None
}

pub fn is_tailscale_ipv4(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let Ok(o0) = parts[0].parse::<u8>() else { return false };
    let Ok(o1) = parts[1].parse::<u8>() else { return false };
    parts[2].parse::<u8>().is_ok()
        && parts[3].parse::<u8>().is_ok()
        && o0 == 100
        && (64..=127).contains(&o1)
}

pub fn is_tailscale_ipv6(ip: &str) -> bool {
    ip.to_ascii_lowercase().starts_with("fd7a:115c:a1e0:")
}

pub fn is_tailscale_ip(ip: &str) -> bool {
    let clean = strip_v6_mapped(ip);
    is_tailscale_ipv4(clean) || is_tailscale_ipv6(clean)
}

pub fn is_loopback_ip(ip: &str) -> bool {
    let clean = strip_v6_mapped(ip);
    clean == "127.0.0.1" || clean == "::1" || clean.starts_with("127.")
}

pub fn is_private_lan_ip(ip: &str) -> bool {
    let clean = strip_v6_mapped(ip);
    if clean.starts_with("192.168.") || clean.starts_with("10.") {
        return true;
    }
    if clean.starts_with("172.") {
        if let Some(sec) = clean.split('.').nth(1).and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&sec) {
                return true;
            }
        }
    }
    clean.to_ascii_lowercase().starts_with("fe80:")
}

pub fn strip_v6_mapped(ip: &str) -> &str {
    ip.strip_prefix("::ffff:")
        .or_else(|| ip.strip_prefix("::FFFF:"))
        .unwrap_or(ip)
}

pub fn classify_bind_scope(ip: &str) -> &'static str {
    let clean = strip_v6_mapped(ip);
    if clean == "0.0.0.0" || clean == "::" || clean == "*" {
        "all"
    } else if is_loopback_ip(clean) {
        "localhost"
    } else if is_tailscale_ip(clean) {
        "tailscale"
    } else if is_private_lan_ip(clean) {
        "lan"
    } else {
        "external"
    }
}
