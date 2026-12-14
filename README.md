# Fleet Port Monitor (PortWatch v2)

A native Windows monitor for listening ports, connected clients, Tailscale peers and SSH
sessions across a small fleet of machines. One Rust binary, `portwatch.exe`, runs either as an
**agent** on each monitored machine or as a **hub** that collects every agent's data. Every
agent also serves its own dashboard, so it keeps working when the hub is down.

It's built to stay out of the way of the machines it watches. On a Windows 11 workstation the
agent uses about 15 MB of RAM and about 0.2% of one CPU core while nobody has a dashboard
open; a hub with its own local agent uses about 18–21 MB. It never touches the GPU. Slow
lookups (Windows services, network adapters, LAN device names) are cached and refreshed on a
timer or in the background, so a normal poll doesn't wait on them.

## What it shows
- Every listening TCP/UDP port, with owning process, command line, user, memory and uptime.
  Short-lived UDP sockets (browser QUIC, DNS client) are hidden.
- Who is connected to each port, named by Tailscale peer where possible, with connection age.
  LAN clients (IPv4, and IPv6 ones on a local link) also show the name they give on the
  network (reverse lookup) and their MAC from the agent's neighbor table (ARP / IPv6
  neighbor cache). An IPv6 address counts as LAN only if it is in that table or is link-local
  or unique-local; other IPv6 addresses get no lookup. A name found for one of a device's
  addresses is shown for all addresses with the same MAC. Lookups run on a background thread,
  are cached for minutes, send nothing to the device, and are labels only: they never make a
  device count as a known machine.
- Shared `svchost.exe` listeners are named by the Windows service inside them
  (e.g. `:7680` Delivery Optimization).
- SSH sessions and the process tree started inside each one; AI/LLM servers and CLI agents.
- On the hub: event history in SQLite, alerts for new wildcard binds, non-Tailscale clients,
  crashed watched processes and Tailscale IP changes. Alerts are also written to the Windows
  Event Log (4001).
- Host-only virtual adapters (Hyper-V switch, WSL, Docker, VirtualBox, VMware) are listed apart
  from LAN addresses. The hub learns each host's adapters, the ports bound to them and the
  services guests reach for 24 hours, then alerts once per new adapter, port or guest service.
  Items are keyed by adapter name and port, not IP, because these subnets change on reboot.
  A known adapter stopping or returning is recorded in History only.

## Dashboard
- Machines you run PortWatch on are shown as coloured `[NAME]` tags wherever their IP appears.
  Hover a machine to see its Tailnet, LAN and virtual-adapter addresses. Addresses on a
  machine's virtual adapter are marked as that adapter or one of its guests.
- The topology map draws clients, listening ports and AI processes. Ports with live
  connections get places first (it shows up to 14), so each client drawn has a line to what
  it's using.
- Times are shown in your local time zone in a readable form; hover for the exact timestamp.
- The detail panel for a client has copy buttons for its IP, device name, MAC and Tailscale
  name. The page pauses its 3-second refresh while you have text highlighted, so a normal
  select-and-copy works too.
- **Logs** opens a panel listing where this machine keeps its records (Event Log source and
  IDs, history and audit files) with copy buttons and a ready-made `Get-WinEvent` command.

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
- Every refusal by these guards (source IP, `Host`, UI header, HMAC, unknown host) is logged as
  Event Log 3005 on the machine that refused it and as a `RequestRejected` history event:
  method, path without query, source IP and machine name, `Host` and reason. Logging is limited to one
  line per source IP and reason every 5 minutes, and repeats are counted on the next line.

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

### Token meter (optional)
The agent can meter a local llama.cpp server: a transparent HTTP/SSE proxy that records, for
every completion request, token counts, timing, model, llama.cpp build (`system_fingerprint`),
client machine (Tailscale name) and optional `X-Job-Name` / `X-Job-Item` tags into a local
SQLite ledger, with paid-API cost equivalents and GPU electricity cost. Prompts, images,
completions and `Authorization` headers are never stored or logged. No extra process: it runs
inside the agent and is off unless `[token_meter]` is present.

```toml
[token_meter]
db_path = 'C:\path\on\local\disk\usage_ledger.db'   # local disk, not a network share
# listen_port = 9931          # the port clients already use
# fallback_port = 9932
# upstream_url = "http://127.0.0.1:9931"
# gpu_watts = 500
# electricity_usd_per_kwh = 0.15
```

Set llama.cpp to listen on `127.0.0.1:9931`. The meter then binds `<tailscale-ip>:9931`, so
clients need no change and cannot bypass it. It binds only while llama.cpp answers on loopback.
If llama.cpp is still on the Tailscale address, the meter serves on `fallback_port` and raises
a `token_meter_bypass` alert. Allow the listen port in the agent's Tailscale firewall rule.

- The hub dashboard gains a **Token Savings** tab when any agent reports a meter. The hub
  fetches the meter's JSON itself from the agent's own address (no redirects, size-capped), so
  browsers only talk to the hub.
- The meter records real traffic only. `llama-bench` and servers on other ports don't pass
  through it, which keeps synthetic benchmark tokens out of the savings totals.
- `http://<host>:9931/meter/ui` scoreboard; `/meter/summary`, `/meter/runs`, `/meter/status`
  JSON (Tailscale/localhost clients and allowlisted Host headers only).
- `portwatch meter report --config agent.toml`, `portwatch meter rates [add ...]`,
  `portwatch meter backfill --config agent.toml --log <file> --job <name> --model <id>
  --build <build> --device <name> --start <UTC time>` to import runs logged before the meter.

## Layout
| Path | Contents |
|---|---|
| `crates/portwatch-core` | Shared types, config, delta engine, HMAC auth, classification |
| `crates/portwatch-win` | Win32 collectors (sockets, processes, services, ETW, Event Log, Tailscale, network adapters, LAN device lookup), process and connection control |
| `crates/portwatch-hub` | Hub state, SQLite history, alert engine, virtual-adapter baseline |
| `crates/portwatch-meter` | Optional llama.cpp token meter: proxy, ledger, pricing, `/meter` UI |
| `crates/portwatch-cli` | `portwatch.exe`: agent and hub servers, actions, Windows service wrapper |
| `ui/` | Embedded dashboard (vanilla JS/CSS) |
| `deploy/` | Install and verification scripts |

## Windows Event Log IDs
1001 service lifecycle · 2001 port change · 3001 challenge issued · 3002 process terminated ·
3003 action blocked · 3004 connection closed · 3005 request rejected · 4001 alert triggered

## License
MIT. See [LICENSE](LICENSE).
