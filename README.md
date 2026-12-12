# Fleet Port Monitor (PortWatch v2)

A native Windows monitor for listening ports, connected clients, Tailscale peers and SSH
sessions across a small fleet of machines. One Rust binary, `portwatch.exe`, runs either as an
**agent** on each monitored machine or as a **hub** that collects every agent's data. Every
agent also serves its own dashboard, so it keeps working when the hub is down.

It's built to stay out of the way of the machines it watches. On a Windows 11 workstation the
agent uses about 12–15 MB of RAM and about 0.2% of one CPU core while nobody has a dashboard
open.

## What it shows
- Every listening TCP/UDP port, with owning process, command line, user, memory and uptime.
  Short-lived UDP sockets (browser QUIC, DNS client) are hidden.
- Who is connected to each port, named by Tailscale peer where possible, with connection age.
- SSH sessions and the process tree started inside each one; AI/LLM servers and CLI agents.
- On the hub: event history in SQLite, alerts for new wildcard binds, non-Tailscale clients,
  crashed watched processes and Tailscale IP changes.

## Controls
All actions use a two-step confirmation (checkbox plus a typed one-time code), are written to
an audit log and the Windows Event Log, and work from the hub against any agent:
- **Stop** or **Kill Tree** a process. The target is re-verified by PID and creation time right
  before it's terminated, so a reused PID is never hit. PortWatch protects itself and critical
  system processes.
- **Close one TCP connection** without stopping either program (`SetTcpEntry`). Both ends see a
  connection reset. IPv4 only: Windows has no supported way to close a single IPv6 connection.

## Security
- Dashboards accept only allowlisted `Host` headers, check `Origin`, and require an
  `X-PortWatch-UI: 1` header, which blocks DNS-rebinding and cross-site requests.
- Agent ↔ hub traffic is signed with HMAC-SHA256 over method, path, timestamp, nonce and body
  hash, with replay protection.
- Secrets in command lines (API keys, tokens, passwords, JWTs) are masked before display or
  storage.
- By default only localhost and Tailscale (`100.64.0.0/10`) clients are allowed.

## Build
Requires Rust (stable) and the Visual Studio Build Tools (MSVC + Windows SDK).

```powershell
cargo test --release --workspace
cargo build --release          # target\release\portwatch.exe
```

The dashboard (`ui/`) is embedded in the binary, so UI changes need a rebuild and redeploy.

## Deploy
1. Copy `deploy\fleet.example.psd1` to `deploy\fleet.local.psd1` (gitignored) and fill in your
   hub and agent addresses and per-machine dashboard colours. Any value can come from an
   environment variable instead (`PORTWATCH_HUB_IP`, `PORTWATCH_AGENT_IP`,
   `PORTWATCH_HOST_COLORS="PC1=cyan,PC2=green"`, ...).
2. On the agent machine, elevated: `deploy\install-agent.ps1`. It installs the
   `PortWatchAgent` service and stages a paired hub bundle in `deploy\hub-stage\`.
3. Copy `deploy\hub-stage\` to the hub machine and run `install-hub.ps1` there, elevated.
4. Check the pair: `deploy\verify-cross-host.ps1`.

Each service reads its settings from `C:\ProgramData\PortWatch\agent.toml` or `hub.toml`,
which only SYSTEM and Administrators can read because they hold the shared secret.

### Dashboard colours
Each machine gets a colour so it's obvious which machine's data you're looking at and which
machine you're on. Set them per config file:

```toml
[host_colors]
"DESKTOP-A" = "cyan"
"LAPTOP-B"  = "green"
```

or with `PORTWATCH_HOST_COLORS`. Presets: cyan, green, yellow, blue, red, magenta; unlisted
machines are magenta.

## Layout
| Path | Contents |
|---|---|
| `crates/portwatch-core` | Shared types, config, delta engine, HMAC auth, classification |
| `crates/portwatch-win` | Win32 collectors (sockets, processes, ETW, Event Log, Tailscale), process and connection control |
| `crates/portwatch-hub` | Hub state, SQLite history, alert engine |
| `crates/portwatch-cli` | `portwatch.exe`: agent and hub servers, actions, Windows service wrapper |
| `ui/` | Embedded dashboard (vanilla JS/CSS) |
| `deploy/` | Install and verification scripts |

## Windows Event Log IDs
1001 service lifecycle · 2001 port change · 3001 challenge issued · 3002 process terminated ·
3003 action blocked · 3004 connection closed · 4001 alert triggered

## License
MIT. See [LICENSE](LICENSE).
