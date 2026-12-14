use portwatch_core::classify::is_tailscale_ipv4;
use portwatch_core::{IfaceAddr, TailscalePeerInfo, TailscaleSelfInfo, VirtualIface};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[repr(C)]
#[allow(non_snake_case, non_camel_case_types)]
#[derive(Clone, Copy)]
struct MIB_IPADDRROW {
    dwAddr: u32,
    dwIndex: u32,
    dwMask: u32,
    dwBCastAddr: u32,
    dwReasmSize: u32,
    unused1: u16,
    wType: u16,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpAddrTable(
        pIpAddrTable: *mut u8,
        pdwSize: *mut u32,
        bOrder: i32,
    ) -> u32;
    fn GetBestInterface(dwDestAddr: u32, pdwBestIfIndex: *mut u32) -> u32;
    fn ConvertInterfaceIndexToLuid(InterfaceIndex: u32, InterfaceLuid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToAlias(
        InterfaceLuid: *const u64,
        InterfaceAlias: *mut u16,
        Length: usize,
    ) -> u32;
}

/// One IPv4 address row: address, interface index, prefix length.
#[derive(Clone, Copy)]
struct AddrRow {
    ip: Ipv4Addr,
    if_index: u32,
    prefix_len: u8,
}

/// Native Win32 list of the host's IPv4 addresses (no subprocess). Measured at 1.5 to 3 ms
/// per call, nearly all inside `GetIpAddrTable`, so callers cache the result.
fn local_ipv4_rows() -> Vec<AddrRow> {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetIpAddrTable(std::ptr::null_mut(), &mut size, 0);
    }
    if size < 4 {
        return Vec::new();
    }
    let alloc = (size as usize) + 256;
    let mut buf = vec![0u8; alloc];
    size = alloc as u32;
    let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut size, 0) };
    if rc != 0 || buf.len() < 4 {
        return Vec::new();
    }

    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_sz = std::mem::size_of::<MIB_IPADDRROW>();
    let max_rows = (buf.len() - 4) / row_sz;
    (0..count.min(max_rows))
        .map(|i| {
            let row: MIB_IPADDRROW =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(4 + i * row_sz) as *const _) };
            AddrRow {
                ip: Ipv4Addr::from(row.dwAddr.to_ne_bytes()),
                if_index: row.dwIndex,
                // dwMask is in network byte order like dwAddr.
                prefix_len: u32::from_be_bytes(row.dwMask.to_ne_bytes()).count_ones() as u8,
            }
        })
        .collect()
}

/// Windows interface alias for an interface index, e.g. `vEthernet (Default Switch)`.
fn interface_alias(if_index: u32) -> Option<String> {
    let mut luid: u64 = 0;
    if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } != 0 {
        return None;
    }
    // NDIS_IF_MAX_STRING_SIZE + 1 characters.
    let mut buf = [0u16; 257];
    if unsafe { ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) } != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Interface index that carries the default route, if any. No packet is sent.
fn default_route_if_index() -> Option<u32> {
    let mut idx: u32 = 0;
    let dest = u32::from_ne_bytes([8, 8, 8, 8]);
    (unsafe { GetBestInterface(dest, &mut idx) } == 0).then_some(idx)
}

/// Kind of host-only virtual adapter, judged from the interface alias Windows gives it.
/// `None` for anything else, including a Hyper-V *external* switch, which the caller
/// screens out by the default route.
pub fn classify_virtual_alias(alias: &str) -> Option<&'static str> {
    let a = alias.to_ascii_lowercase();
    if a.contains("wsl") {
        Some("WSL")
    } else if a.contains("docker") {
        Some("Docker")
    } else if a.contains("virtualbox") {
        Some("VirtualBox")
    } else if a.contains("vmware") || a.contains("vmnet") {
        Some("VMware")
    } else if a.starts_with("vethernet") {
        Some("Hyper-V")
    } else {
        None
    }
}

/// The active Tailscale IPv4 (`100.64.0.0/10`), if the interface is up.
pub fn detect_tailscale_ipv4_fast() -> Option<String> {
    local_ipv4_rows()
        .into_iter()
        .map(|r| r.ip.to_string())
        .find(|ip| is_tailscale_ipv4(ip))
}

/// Private IPv4 addresses split into physical LAN addresses (sorted) and host-only virtual
/// adapters (Hyper-V switch, WSL, Docker, VirtualBox, VMware). The adapter holding the
/// default route always counts as LAN, so a Hyper-V external switch stays in the LAN list.
pub fn detect_lan_and_virtual() -> (Vec<String>, Vec<VirtualIface>) {
    let rows = local_ipv4_rows();
    let default_if = default_route_if_index();
    let mut lan: Vec<String> = Vec::new();
    let mut virt: BTreeMap<String, VirtualIface> = BTreeMap::new();
    let mut alias_cache: HashMap<u32, Option<String>> = HashMap::new();

    for r in rows.iter().filter(|r| r.ip.is_private()) {
        let alias = alias_cache
            .entry(r.if_index)
            .or_insert_with(|| interface_alias(r.if_index))
            .clone();
        let kind = match (&alias, default_if == Some(r.if_index)) {
            (Some(a), false) => classify_virtual_alias(a),
            _ => None,
        };
        match (kind, alias) {
            (Some(kind), Some(name)) => {
                let entry = virt.entry(name.clone()).or_insert_with(|| VirtualIface {
                    name,
                    kind: kind.to_string(),
                    addrs: Vec::new(),
                });
                entry.addrs.push(IfaceAddr {
                    ip: r.ip.to_string(),
                    prefix_len: r.prefix_len,
                });
            }
            _ => lan.push(r.ip.to_string()),
        }
    }
    lan.sort();
    lan.dedup();
    (lan, virt.into_values().collect())
}

/// Shortest gap between refreshes triggered by an unknown Tailscale peer appearing.
const UNKNOWN_PEER_MIN_REFRESH_MS: i64 = 30_000;

pub struct TailscaleCache {
    last_refresh_ms: i64,
    refresh_interval_ms: i64,
    pub peers: HashMap<String, TailscalePeerInfo>,
    pub self_info: Option<TailscaleSelfInfo>,
}

impl TailscaleCache {
    pub fn new(refresh_interval_ms: i64) -> Self {
        Self {
            last_refresh_ms: 0,
            refresh_interval_ms,
            peers: HashMap::new(),
            self_info: None,
        }
    }

    /// True when `ip` is a Tailscale address this cache has no peer record for.
    pub fn is_unknown_peer(&self, ip: &str) -> bool {
        is_tailscale_ipv4(ip) && !self.peers.contains_key(&ip.to_ascii_lowercase())
    }

    /// Runs `tailscale status --json` when the regular interval has elapsed, or sooner
    /// (at most every 30 s) when an unknown Tailscale peer has been seen in the socket table.
    pub fn refresh_if_due(&mut self, now_ms: i64, unknown_peer_seen: bool) {
        let since = now_ms - self.last_refresh_ms;
        let due = self.last_refresh_ms == 0
            || since >= self.refresh_interval_ms
            || (unknown_peer_seen && since >= UNKNOWN_PEER_MIN_REFRESH_MS);
        if !due {
            return;
        }
        self.last_refresh_ms = now_ms;

        let candidates = [
            r"C:\Program Files\Tailscale\tailscale.exe",
            "tailscale.exe",
        ];

        for bin in candidates {
            let output = Command::new(bin)
                .args(["status", "--json"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let Ok(out) = output else { continue };
            if !out.status.success() || out.stdout.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) {
                self.apply_status_json(&val);
                return;
            }
        }
    }

    fn apply_status_json(&mut self, root: &Value) {
        let users = root.get("User").and_then(|u| u.as_object());
        let mut map = HashMap::new();

        let parse_node = |node: &Value, is_self: bool| -> Option<(Vec<String>, TailscalePeerInfo)> {
            let ips_arr = node.get("TailscaleIPs")?.as_array()?;
            let ips: Vec<String> = ips_arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
            if ips.is_empty() {
                return None;
            }
            let uid = node
                .get("UserID")
                .and_then(|v| v.as_i64())
                .map(|n| n.to_string())
                .unwrap_or_default();
            let (user_login, user_name) = users
                .and_then(|u| u.get(&uid))
                .map(|u| {
                    (
                        u.get("LoginName")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                        u.get("DisplayName")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .unwrap_or_default();

            let info = TailscalePeerInfo {
                host_name: node
                    .get("HostName")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string(),
                dns_name: node
                    .get("DNSName")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_string(),
                os: node
                    .get("OS")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string(),
                user_login,
                user_name,
                online: node.get("Online").and_then(|b| b.as_bool()).unwrap_or(false),
                active: node.get("Active").and_then(|b| b.as_bool()).unwrap_or(false),
                is_self,
            };
            Some((ips, info))
        };

        if let Some(self_node) = root.get("Self") {
            if let Some((ips, info)) = parse_node(self_node, true) {
                let tailnet = root
                    .get("MagicDNSSuffix")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                self.self_info = Some(TailscaleSelfInfo {
                    host_name: info.host_name.clone(),
                    dns_name: info.dns_name.clone(),
                    os: info.os.clone(),
                    tailnet,
                    ips: ips.clone(),
                });
                for ip in ips {
                    map.insert(ip.to_ascii_lowercase(), info.clone());
                }
            }
        }

        if let Some(peers_obj) = root.get("Peer").and_then(|p| p.as_object()) {
            for peer_node in peers_obj.values() {
                if let Some((ips, info)) = parse_node(peer_node, false) {
                    for ip in ips {
                        map.insert(ip.to_ascii_lowercase(), info.clone());
                    }
                }
            }
        }

        if !map.is_empty() {
            self.peers = map;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::classify_virtual_alias;

    #[test]
    fn classifies_host_only_adapters_by_alias() {
        assert_eq!(classify_virtual_alias("vEthernet (Default Switch)"), Some("Hyper-V"));
        assert_eq!(classify_virtual_alias("vEthernet (WSL (Hyper-V firewall))"), Some("WSL"));
        assert_eq!(classify_virtual_alias("vEthernet (DockerNAT)"), Some("Docker"));
        assert_eq!(classify_virtual_alias("VirtualBox Host-Only Network"), Some("VirtualBox"));
        assert_eq!(classify_virtual_alias("VMware Network Adapter VMnet8"), Some("VMware"));
        assert_eq!(classify_virtual_alias("Ethernet"), None);
        assert_eq!(classify_virtual_alias("Wi-Fi"), None);
    }
}
