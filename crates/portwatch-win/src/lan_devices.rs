//! Name and MAC address of LAN devices that connect to this machine, over IPv4 or IPv6.
//!
//! The MAC comes from this machine's own neighbor table (`GetIpNetTable2`: the IPv4 ARP cache
//! and the IPv6 neighbor cache), and the name from a reverse lookup (`GetNameInfoW`, which uses
//! DNS and the Windows name fallbacks). Nothing is sent to the device itself. A reverse lookup
//! for an address with no record can block for seconds, so lookups run on one background thread
//! and the collector only reads the cache.
//!
//! IPv6 LAN devices usually hold globally routable addresses, so "private" cannot be judged
//! from the address. An IPv6 address is treated as a LAN device only when it is in the neighbor
//! table (it is on a link this machine is attached to) or is link-local / unique-local. Other
//! IPv6 addresses are internet hosts and get no lookup at all, so no reverse query about them
//! leaves the machine. A device's IPv4 and IPv6 addresses share one MAC, so a name found for
//! either is shown for both.
//!
//! Both values are whatever the device or the local network says about itself: they are shown
//! as labels, never used to decide that an address is a known machine.

use portwatch_core::LanDevice;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};

/// How long a lookup that found something is kept before it is repeated.
const FOUND_TTL_MS: i64 = 10 * 60_000;
/// How long a lookup that found nothing is kept before it is retried.
const EMPTY_TTL_MS: i64 = 5 * 60_000;
/// Most addresses kept; the oldest results are dropped beyond this.
const MAX_ENTRIES: usize = 256;
/// Lookups waiting for the worker; further requests are dropped until it catches up.
const QUEUE_DEPTH: usize = 32;
const MAX_NAME_CHARS: usize = 63;

#[link(name = "ws2_32")]
extern "system" {
    fn WSAStartup(wVersionRequested: u16, lpWSAData: *mut u8) -> i32;
    fn GetNameInfoW(
        pSockaddr: *const u8,
        SockaddrLength: i32,
        pNodeBuffer: *mut u16,
        NodeBufferSize: u32,
        pServiceBuffer: *mut u16,
        ServiceBufferSize: u32,
        Flags: i32,
    ) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpNetTable2(Family: u16, Table: *mut *mut u8) -> u32;
    fn FreeMibTable(Memory: *mut u8);
}

const NI_NAMEREQD: i32 = 0x04;
const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

/// `MIB_IPNET_ROW2`: a neighbor-table row (x64 layout, 88 bytes).
#[repr(C)]
#[allow(non_snake_case)]
#[derive(Clone, Copy)]
struct MIB_IPNET_ROW2 {
    /// SOCKADDR_INET: family u16, then SOCKADDR_IN or SOCKADDR_IN6 fields.
    Address: [u8; 28],
    InterfaceIndex: u32,
    InterfaceLuid: u64,
    PhysicalAddress: [u8; 32],
    PhysicalAddressLength: u32,
    /// NL_NEIGHBOR_STATE: 0 unreachable, 1 incomplete, 2 probe, 3 delay, 4 stale,
    /// 5 reachable, 6 permanent.
    State: u32,
    Flags: u8,
    ReachabilityTime: u32,
}

/// One neighbor-table entry: interface it was seen on and its MAC.
#[derive(Clone, Debug, PartialEq)]
struct Neighbor {
    if_index: u32,
    mac: String,
}

struct Entry {
    device: Option<LanDevice>,
    looked_up_ms: i64,
}

#[derive(Default)]
struct Shared {
    entries: HashMap<String, Entry>,
    queued: HashSet<String>,
    /// Name last found for each MAC, so a device's other addresses can show it too.
    name_by_mac: HashMap<String, String>,
}

type LookupFn = fn(IpAddr) -> Option<LanDevice>;

pub struct LanDeviceCache {
    shared: Arc<Mutex<Shared>>,
    tx: Option<SyncSender<String>>,
}

impl LanDeviceCache {
    pub fn new() -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE_DEPTH);
        let worker_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("portwatch-lan-devices".into())
            .spawn(move || worker(rx, worker_shared, lookup))
            .is_ok();
        Self { shared, tx: spawned.then_some(tx) }
    }

    /// Last known name/MAC for `ip`. Queues a lookup when there is none yet or it is stale;
    /// never waits for one. A name found for another address with the same MAC fills in a
    /// missing name.
    pub fn get(&self, ip: &str, now_ms: i64) -> Option<LanDevice> {
        let Ok(mut sh) = self.shared.lock() else {
            return None;
        };
        let (mut current, due) = match sh.entries.get(ip) {
            Some(e) => {
                let ttl = if e.device.is_some() { FOUND_TTL_MS } else { EMPTY_TTL_MS };
                (e.device.clone(), !(0..ttl).contains(&(now_ms - e.looked_up_ms)))
            }
            None => (None, true),
        };
        if due && !sh.queued.contains(ip) {
            if let Some(tx) = &self.tx {
                if tx.try_send(ip.to_string()).is_ok() {
                    sh.queued.insert(ip.to_string());
                }
            }
        }
        if let Some(d) = current.as_mut() {
            if d.name.is_none() {
                d.name = d.mac.as_ref().and_then(|m| sh.name_by_mac.get(m)).cloned();
            }
        }
        current
    }
}

impl Default for LanDeviceCache {
    fn default() -> Self {
        Self::new()
    }
}

fn worker(rx: Receiver<String>, shared: Arc<Mutex<Shared>>, look: LookupFn) {
    while let Ok(ip) = rx.recv() {
        let device = parse_ip(&ip).and_then(look);
        let now_ms = now_ms();
        let Ok(mut sh) = shared.lock() else {
            return;
        };
        sh.queued.remove(&ip);
        if let Some(LanDevice { name: Some(n), mac: Some(m) }) = &device {
            sh.name_by_mac.insert(m.clone(), n.clone());
        }
        sh.entries.insert(ip, Entry { device, looked_up_ms: now_ms });
        if sh.entries.len() > MAX_ENTRIES {
            if let Some(oldest) = sh
                .entries
                .iter()
                .min_by_key(|(_, e)| e.looked_up_ms)
                .map(|(k, _)| k.clone())
            {
                sh.entries.remove(&oldest);
            }
        }
        if sh.name_by_mac.len() > MAX_ENTRIES {
            sh.name_by_mac.clear();
        }
    }
}

/// Parses a client address as the collector reports it, dropping any `%zone` suffix.
fn parse_ip(s: &str) -> Option<IpAddr> {
    s.split('%').next()?.parse().ok()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// True for IPv6 addresses that can only be on a local network: link-local `fe80::/10` and
/// unique-local `fc00::/7`.
fn is_local_only_v6(ip: &Ipv6Addr) -> bool {
    let s = ip.segments()[0];
    (s & 0xffc0) == 0xfe80 || (s & 0xfe00) == 0xfc00
}

fn lookup(ip: IpAddr) -> Option<LanDevice> {
    let neighbor = neighbor_for(ip);
    let on_lan = match ip {
        // The caller only asks about private IPv4 addresses.
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => neighbor.is_some() || is_local_only_v6(&v6),
    };
    if !on_lan {
        return None;
    }
    let scope = neighbor.as_ref().map_or(0, |n| n.if_index);
    let name = reverse_name(ip, scope);
    let mac = neighbor.map(|n| n.mac);
    (name.is_some() || mac.is_some()).then_some(LanDevice { name, mac })
}

/// Name for `ip` from the system resolver, or `None` when there is no record.
fn reverse_name(ip: IpAddr, scope_id: u32) -> Option<String> {
    static WSA: std::sync::Once = std::sync::Once::new();
    WSA.call_once(|| {
        let mut data = [0u8; 512];
        unsafe {
            WSAStartup(0x0202, data.as_mut_ptr());
        }
    });
    let sa = sockaddr_bytes(ip, scope_id);
    let mut host = [0u16; 1025];
    let rc = unsafe {
        GetNameInfoW(
            sa.as_ptr(),
            sa.len() as i32,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = host.iter().position(|&c| c == 0).unwrap_or(host.len());
    clean_name(&String::from_utf16_lossy(&host[..len]), ip)
}

/// SOCKADDR_IN (16 bytes) or SOCKADDR_IN6 (28 bytes) for `ip`, port 0.
fn sockaddr_bytes(ip: IpAddr, scope_id: u32) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => {
            let mut sa = vec![0u8; 16];
            sa[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
            sa[4..8].copy_from_slice(&v4.octets());
            sa
        }
        IpAddr::V6(v6) => {
            let mut sa = vec![0u8; 28];
            sa[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            sa[8..24].copy_from_slice(&v6.octets());
            sa[24..28].copy_from_slice(&scope_id.to_ne_bytes());
            sa
        }
    }
}

/// Keeps a looked-up name safe to display: printable characters only, bounded length, and
/// not just the address echoed back.
fn clean_name(raw: &str, ip: IpAddr) -> Option<String> {
    let name: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim().trim_end_matches('.').to_string();
    let echoed = parse_ip(&name) == Some(ip);
    (!name.is_empty() && !echoed).then_some(name)
}

/// Address in a neighbor row, if it is IPv4 or IPv6.
fn row_ip(row: &MIB_IPNET_ROW2) -> Option<IpAddr> {
    let a = &row.Address;
    match u16::from_ne_bytes([a[0], a[1]]) {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(a[4], a[5], a[6], a[7]))),
        AF_INET6 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&a[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        _ => None,
    }
}

/// This machine's neighbor-table entry for `ip` (IPv4 ARP or IPv6 neighbor cache). Entries
/// that never resolved are skipped. No packet is sent.
fn neighbor_for(ip: IpAddr) -> Option<Neighbor> {
    let mut table: *mut u8 = std::ptr::null_mut();
    if unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let found = unsafe {
        let count = std::ptr::read_unaligned(table as *const u32) as usize;
        // Rows start after NumEntries, padded to the row's 8-byte alignment.
        let rows = table.add(8) as *const MIB_IPNET_ROW2;
        (0..count)
            .map(|i| std::ptr::read_unaligned(rows.add(i)))
            .filter(|r| r.State >= 2 && row_ip(r) == Some(ip))
            .find_map(|r| {
                let len = (r.PhysicalAddressLength as usize).min(r.PhysicalAddress.len());
                format_mac(&r.PhysicalAddress[..len]).map(|mac| Neighbor { if_index: r.InterfaceIndex, mac })
            })
    };
    unsafe { FreeMibTable(table) };
    found
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn names_are_cleaned_and_bounded() {
        let ip = v4("192.0.2.50");
        assert_eq!(clean_name("desk-pc.lan.", ip).as_deref(), Some("desk-pc.lan"));
        assert_eq!(clean_name("bad\u{1b}[31mname\r\n", ip).as_deref(), Some("bad[31mname"));
        assert_eq!(clean_name("192.0.2.50", ip), None);
        assert_eq!(clean_name("   ", ip), None);
        assert_eq!(clean_name(&"x".repeat(500), ip).unwrap().len(), MAX_NAME_CHARS);
        let ip6: IpAddr = "2001:db8::5".parse().unwrap();
        assert_eq!(clean_name("2001:db8::5", ip6), None, "echoed IPv6 is not a name");
    }

    #[test]
    fn macs_are_six_nonzero_bytes() {
        assert_eq!(format_mac(&[0x02, 0, 0, 0xab, 0xcd, 0xef]).as_deref(), Some("02:00:00:ab:cd:ef"));
        assert_eq!(format_mac(&[0; 6]), None);
        assert_eq!(format_mac(&[1, 2, 3]), None);
    }

    #[test]
    fn neighbor_row_layout_matches_windows() {
        assert_eq!(std::mem::size_of::<MIB_IPNET_ROW2>(), 88);
        assert_eq!(std::mem::offset_of!(MIB_IPNET_ROW2, InterfaceLuid), 32);
        assert_eq!(std::mem::offset_of!(MIB_IPNET_ROW2, PhysicalAddress), 40);
        assert_eq!(std::mem::offset_of!(MIB_IPNET_ROW2, State), 76);
    }

    #[test]
    fn row_addresses_decode_for_both_families() {
        let mut r = MIB_IPNET_ROW2 {
            Address: [0; 28],
            InterfaceIndex: 0,
            InterfaceLuid: 0,
            PhysicalAddress: [0; 32],
            PhysicalAddressLength: 0,
            State: 5,
            Flags: 0,
            ReachabilityTime: 0,
        };
        let s4 = sockaddr_bytes(v4("192.0.2.7"), 0);
        r.Address[..16].copy_from_slice(&s4);
        assert_eq!(row_ip(&r), Some(v4("192.0.2.7")));
        let ip6: IpAddr = "2001:db8::7".parse().unwrap();
        r.Address.copy_from_slice(&sockaddr_bytes(ip6, 3));
        assert_eq!(row_ip(&r), Some(ip6));
    }

    #[test]
    fn local_only_ipv6_ranges() {
        let l = |s: &str| is_local_only_v6(&s.parse().unwrap());
        assert!(l("fe80::1"));
        assert!(l("fd12:3456::1"));
        assert!(l("fc00::1"));
        assert!(!l("2001:db8::1"));
        assert!(!l("fec0::1"));
        assert_eq!(parse_ip("fe80::1%12"), Some("fe80::1".parse().unwrap()));
    }

    #[test]
    fn lookups_run_off_thread_and_names_are_shared_by_mac() {
        fn fake(ip: IpAddr) -> Option<LanDevice> {
            let mac = Some("02:00:00:00:00:50".to_string());
            match ip.to_string().as_str() {
                "192.0.2.50" => Some(LanDevice { name: Some("desk-pc".into()), mac }),
                // The same device's IPv6 address: MAC known, no reverse record.
                "2001:db8::50" => Some(LanDevice { name: None, mac }),
                _ => None,
            }
        }
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE_DEPTH);
        let ws = Arc::clone(&shared);
        let handle = std::thread::spawn(move || worker(rx, ws, fake));
        let cache = LanDeviceCache { shared: Arc::clone(&shared), tx: Some(tx) };

        let now = now_ms();
        for ip in ["192.0.2.50", "2001:db8::50", "2001:db8::99"] {
            assert!(cache.get(ip, now).is_none(), "first call only queues");
        }
        for _ in 0..200 {
            if shared.lock().unwrap().queued.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(cache.get("192.0.2.50", now).unwrap().name.as_deref(), Some("desk-pc"));
        let v6 = cache.get("2001:db8::50", now).unwrap();
        assert_eq!(v6.name.as_deref(), Some("desk-pc"), "name shared through the MAC");
        assert!(cache.get("2001:db8::99", now).is_none(), "a miss is cached too");
        assert!(shared.lock().unwrap().queued.is_empty(), "fresh entries are not re-queued");

        drop(cache);
        handle.join().unwrap();
    }

    /// Looks up a real address: `PW_TEST_LAN_IP=<ip> cargo test -- --ignored live_lookup`.
    #[test]
    #[ignore]
    fn live_lookup() {
        let ip = parse_ip(&std::env::var("PW_TEST_LAN_IP").expect("set PW_TEST_LAN_IP")).unwrap();
        let t = std::time::Instant::now();
        println!("{:?} in {:?}", lookup(ip), t.elapsed());
    }
}
