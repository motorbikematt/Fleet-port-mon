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
//! table of an Ethernet or Wi-Fi interface (tunnel adapters such as Teredo list internet hosts
//! there too) or is link-local / unique-local. Other IPv6 addresses are internet hosts and get
//! no reverse query.
//!
//! An IPv6 address with no reverse record borrows the name of the IPv4 address with the same
//! MAC, but only when exactly one IPv4 address has that MAC. Range extenders, proxy-ARP routers
//! and bridged VMs make several devices share one MAC, and then no name is borrowed.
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
/// Most addresses kept; misses are dropped first, then the oldest results.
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
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
/// IANA ifType values of interfaces whose neighbors are real link-layer devices.
const IF_TYPE_ETHERNET_CSMACD: u16 = 6;
const IF_TYPE_IEEE80211: u16 = 71;
/// NL_NEIGHBOR_STATE below this (unreachable, incomplete) never resolved a link address.
const NEIGHBOR_STATE_PROBE: u32 = 2;

/// `MIB_IPNET_ROW2`: a neighbor-table row (x64 layout, 88 bytes).
#[repr(C)]
#[allow(non_snake_case)]
#[derive(Clone, Copy)]
struct MIB_IPNET_ROW2 {
    /// SOCKADDR_INET: family u16, then SOCKADDR_IN or SOCKADDR_IN6 fields.
    Address: [u8; 28],
    InterfaceIndex: u32,
    /// NET_LUID: the interface type (IANA ifType) is in the top 16 bits.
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
}

impl Shared {
    /// Name of the one IPv4 address that has `mac`, from a lookup still within its TTL.
    /// `None` when no IPv4 address or several have it (extender, proxy ARP, bridged VMs).
    fn ipv4_name_for_mac(&self, mac: &str, now_ms: i64) -> Option<String> {
        let mut found: Option<&LanDevice> = None;
        for (ip, e) in &self.entries {
            let Some(d) = &e.device else { continue };
            if d.mac.as_deref() != Some(mac) || !matches!(parse_ip(ip), Some(IpAddr::V4(_))) {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let age = now_ms - e.looked_up_ms;
            if age >= FOUND_TTL_MS || age < -CLOCK_STEP_BACK_MS {
                return None;
            }
            found = Some(d);
        }
        found.and_then(|d| d.name.clone())
    }

    /// Drops one entry once over the limit: the oldest miss if there is one, else the oldest.
    fn evict_if_full(&mut self) {
        if self.entries.len() <= MAX_ENTRIES {
            return;
        }
        let victim = self
            .entries
            .iter()
            .min_by_key(|(_, e)| (e.device.is_some(), e.looked_up_ms))
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.entries.remove(&k);
        }
    }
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
    /// never waits for one.
    pub fn get(&self, ip: &str, now_ms: i64) -> Option<LanDevice> {
        let Ok(mut sh) = self.shared.lock() else {
            return None;
        };
        let (mut current, due) = match sh.entries.get(ip) {
            Some(e) => {
                let ttl = if e.device.is_some() { FOUND_TTL_MS } else { EMPTY_TTL_MS };
                // An entry stamped slightly after the caller's `now` (the worker read the
                // clock later) is fresh, not stale; only a real backwards clock step re-queues.
                let age = now_ms - e.looked_up_ms;
                (e.device.clone(), age >= ttl || age < -CLOCK_STEP_BACK_MS)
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
            if d.name.is_none() && matches!(parse_ip(ip), Some(IpAddr::V6(_))) {
                d.name = d.mac.as_deref().and_then(|m| sh.ipv4_name_for_mac(m, now_ms));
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

/// How far an entry may be stamped ahead of the caller's clock before it counts as a
/// backwards clock step (and is looked up again).
const CLOCK_STEP_BACK_MS: i64 = 60_000;

fn worker(rx: Receiver<String>, shared: Arc<Mutex<Shared>>, look: LookupFn) {
    while let Ok(ip) = rx.recv() {
        let device = parse_ip(&ip).and_then(look);
        let now_ms = now_ms();
        let Ok(mut sh) = shared.lock() else {
            return;
        };
        sh.queued.remove(&ip);
        sh.entries.insert(ip, Entry { device, looked_up_ms: now_ms });
        sh.evict_if_full();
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

/// Teredo `2001:0::/32` and 6to4 `2002::/16`: tunnelled internet addresses, never LAN.
fn is_tunnel_v6(ip: &Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] == 0x2001 && s[1] == 0) || s[0] == 0x2002
}

fn lookup(ip: IpAddr) -> Option<LanDevice> {
    let (neighbor, on_lan) = match ip {
        // The caller only asks about private IPv4 addresses.
        IpAddr::V4(_) => (neighbor_for(ip), true),
        IpAddr::V6(v6) if is_tunnel_v6(&v6) => (None, false),
        IpAddr::V6(v6) => {
            let n = neighbor_for(ip);
            let on_lan = n.is_some() || is_local_only_v6(&v6);
            (n, on_lan)
        }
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

/// This machine's neighbor-table entry for `ip`, read from the table of `ip`'s own family
/// only. No packet is sent.
fn neighbor_for(ip: IpAddr) -> Option<Neighbor> {
    let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut table: *mut u8 = std::ptr::null_mut();
    if unsafe { GetIpNetTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let rows: Vec<MIB_IPNET_ROW2> = unsafe {
        let count = std::ptr::read_unaligned(table as *const u32) as usize;
        // Rows start after NumEntries, padded to the row's 8-byte alignment.
        let first = table.add(8) as *const MIB_IPNET_ROW2;
        (0..count).map(|i| std::ptr::read_unaligned(first.add(i))).collect()
    };
    unsafe { FreeMibTable(table) };
    pick_neighbor(&rows, ip)
}

/// The resolved Ethernet/Wi-Fi row for `ip`. Rows on tunnel and other interfaces are ignored
/// (Teredo lists internet hosts with a 6-byte "link address"). When `ip` resolves on more
/// than one interface (the same link-local address on two links) the answer is ambiguous, so
/// none is given.
fn pick_neighbor(rows: &[MIB_IPNET_ROW2], ip: IpAddr) -> Option<Neighbor> {
    let mut found: Option<Neighbor> = None;
    for r in rows {
        let if_type = (r.InterfaceLuid >> 48) as u16;
        if r.State < NEIGHBOR_STATE_PROBE
            || !matches!(if_type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            || row_ip(r) != Some(ip)
        {
            continue;
        }
        let len = (r.PhysicalAddressLength as usize).min(r.PhysicalAddress.len());
        let Some(mac) = format_mac(&r.PhysicalAddress[..len]) else { continue };
        let n = Neighbor { if_index: r.InterfaceIndex, mac };
        match &found {
            None => found = Some(n),
            Some(prev) if *prev == n => {}
            Some(_) => return None,
        }
    }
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn row(addr: &str, if_index: u32, if_type: u16, mac: [u8; 6], state: u32) -> MIB_IPNET_ROW2 {
        let mut r = MIB_IPNET_ROW2 {
            Address: [0; 28],
            InterfaceIndex: if_index,
            InterfaceLuid: (if_type as u64) << 48 | 7,
            PhysicalAddress: [0; 32],
            PhysicalAddressLength: 6,
            State: state,
            Flags: 0,
            ReachabilityTime: 0,
        };
        let sa = sockaddr_bytes(ip(addr), 0);
        r.Address[..sa.len()].copy_from_slice(&sa);
        r.PhysicalAddress[..6].copy_from_slice(&mac);
        r
    }

    const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
    const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];

    #[test]
    fn names_are_cleaned_and_bounded() {
        let a = ip("192.0.2.50");
        assert_eq!(clean_name("desk-pc.lan.", a).as_deref(), Some("desk-pc.lan"));
        assert_eq!(clean_name("bad\u{1b}[31mname\r\n", a).as_deref(), Some("bad[31mname"));
        assert_eq!(clean_name("192.0.2.50", a), None);
        assert_eq!(clean_name("   ", a), None);
        assert_eq!(clean_name(&"x".repeat(500), a).unwrap().len(), MAX_NAME_CHARS);
        assert_eq!(clean_name("2001:db8::5", ip("2001:db8::5")), None, "echoed IPv6 is not a name");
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
        assert_eq!(row_ip(&row("192.0.2.7", 1, 6, MAC_A, 5)), Some(ip("192.0.2.7")));
        assert_eq!(row_ip(&row("2001:db8::7", 1, 6, MAC_A, 5)), Some(ip("2001:db8::7")));
    }

    #[test]
    fn only_ethernet_and_wifi_neighbors_count() {
        let target = ip("2001:db8::7");
        assert_eq!(pick_neighbor(&[row("2001:db8::7", 3, 6, MAC_A, 5)], target).unwrap().if_index, 3);
        assert!(pick_neighbor(&[row("2001:db8::7", 3, 71, MAC_A, 4)], target).is_some(), "Wi-Fi");
        // Tunnel (131) rows, e.g. Teredo, list internet hosts with a 6-byte endpoint.
        assert!(pick_neighbor(&[row("2001:db8::7", 3, 131, MAC_A, 5)], target).is_none());
        // Never resolved.
        assert!(pick_neighbor(&[row("2001:db8::7", 3, 6, MAC_A, 1)], target).is_none());
    }

    #[test]
    fn same_link_local_on_two_interfaces_is_ambiguous() {
        let target = ip("fe80::1");
        let one = row("fe80::1", 4, 6, MAC_A, 5);
        let other = row("fe80::1", 9, 6, MAC_B, 5);
        assert!(pick_neighbor(&[one, other], target).is_none());
        // The same row listed twice is not ambiguous.
        assert_eq!(pick_neighbor(&[one, one], target).unwrap().if_index, 4);
    }

    #[test]
    fn address_ranges() {
        let l = |s: &str| is_local_only_v6(&s.parse().unwrap());
        assert!(l("fe80::1") && l("fd12:3456::1") && l("fc00::1"));
        assert!(!l("2001:db8::1") && !l("fec0::1"));
        let t = |s: &str| is_tunnel_v6(&s.parse().unwrap());
        assert!(t("2001:0:9d38::1") && t("2002:c000:204::1"));
        assert!(!t("2001:db8::1") && !t("2003::1"));
        assert_eq!(lookup(ip("2001:0:9d38::1")), None, "Teredo gets no lookup at all");
        assert_eq!(parse_ip("fe80::1%12"), Some(ip("fe80::1")));
    }

    fn dev(name: Option<&str>, mac: &str) -> Option<LanDevice> {
        Some(LanDevice { name: name.map(Into::into), mac: Some(mac.into()) })
    }

    fn cache_with(entries: &[(&str, Option<LanDevice>, i64)]) -> LanDeviceCache {
        let mut sh = Shared::default();
        for (k, d, t) in entries {
            sh.entries.insert(k.to_string(), Entry { device: d.clone(), looked_up_ms: *t });
        }
        LanDeviceCache { shared: Arc::new(Mutex::new(sh)), tx: None }
    }

    #[test]
    fn ipv6_borrows_the_name_of_its_one_ipv4_address() {
        let now = 1_000_000;
        let c = cache_with(&[
            ("192.0.2.50", dev(Some("desk-pc"), "02:00:00:00:00:50"), now),
            ("2001:db8::50", dev(None, "02:00:00:00:00:50"), now),
        ]);
        assert_eq!(c.get("2001:db8::50", now).unwrap().name.as_deref(), Some("desk-pc"));
    }

    #[test]
    fn shared_mac_lends_no_name() {
        // A range extender: two IPv4 devices behind one MAC.
        let now = 1_000_000;
        let c = cache_with(&[
            ("192.0.2.50", dev(Some("desk-pc"), "02:00:00:00:00:ee"), now),
            ("192.0.2.51", dev(None, "02:00:00:00:00:ee"), now),
            ("2001:db8::51", dev(None, "02:00:00:00:00:ee"), now),
        ]);
        assert_eq!(c.get("2001:db8::51", now).unwrap().name, None);
        assert_eq!(c.get("192.0.2.51", now).unwrap().name, None, "IPv4 never borrows");
    }

    #[test]
    fn stale_ipv4_name_is_not_lent() {
        let now = 10 * FOUND_TTL_MS;
        let c = cache_with(&[
            ("192.0.2.50", dev(Some("desk-pc"), "02:00:00:00:00:50"), now - FOUND_TTL_MS),
            ("2001:db8::50", dev(None, "02:00:00:00:00:50"), now),
        ]);
        assert_eq!(c.get("2001:db8::50", now).unwrap().name, None);
    }

    #[test]
    fn misses_are_evicted_before_found_devices() {
        let mut sh = Shared::default();
        // The oldest entry is a real device; every later one is a miss.
        sh.entries.insert("192.0.2.1".into(), Entry { device: dev(Some("old-pc"), "02:00:00:00:00:01"), looked_up_ms: 0 });
        for i in 0..MAX_ENTRIES {
            sh.entries.insert(format!("2001:db8::{i:x}"), Entry { device: None, looked_up_ms: 1 + i as i64 });
            sh.evict_if_full();
        }
        assert_eq!(sh.entries.len(), MAX_ENTRIES);
        assert!(sh.entries.contains_key("192.0.2.1"), "the found device survives");
        assert!(!sh.entries.contains_key("2001:db8::0"), "the oldest miss went");
    }

    #[test]
    fn lookups_run_off_thread_and_are_cached() {
        fn fake(a: IpAddr) -> Option<LanDevice> {
            (a.to_string() == "192.0.2.50").then(|| LanDevice { name: Some("desk-pc".into()), mac: None })
        }
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE_DEPTH);
        let ws = Arc::clone(&shared);
        let handle = std::thread::spawn(move || worker(rx, ws, fake));
        let cache = LanDeviceCache { shared: Arc::clone(&shared), tx: Some(tx) };

        let now = now_ms();
        assert!(cache.get("192.0.2.50", now).is_none(), "first call only queues");
        assert!(cache.get("192.0.2.51", now).is_none());
        for _ in 0..200 {
            if shared.lock().unwrap().queued.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(cache.get("192.0.2.50", now).unwrap().name.as_deref(), Some("desk-pc"));
        assert!(cache.get("192.0.2.51", now).is_none(), "a miss is cached too");
        assert!(shared.lock().unwrap().queued.is_empty(), "fresh entries are not re-queued");

        // An entry stamped after the caller's clock reading is still fresh.
        assert!(cache.get("192.0.2.50", now - 5).is_some());
        assert!(shared.lock().unwrap().queued.is_empty(), "small skew does not re-queue");

        drop(cache);
        handle.join().unwrap();
    }

    /// Looks up a real address: `PW_TEST_LAN_IP=<ip> cargo test -- --ignored live_lookup`.
    #[test]
    #[ignore]
    fn live_lookup() {
        let a = parse_ip(&std::env::var("PW_TEST_LAN_IP").expect("set PW_TEST_LAN_IP")).unwrap();
        let t = std::time::Instant::now();
        println!("{:?} in {:?}", lookup(a), t.elapsed());
    }
}
