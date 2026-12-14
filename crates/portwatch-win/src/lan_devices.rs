//! Name and MAC address of LAN devices that connect to this machine.
//!
//! The name comes from a reverse lookup (`GetNameInfoW`, which uses DNS and the Windows
//! name fallbacks) and the MAC from this machine's own ARP cache (`GetIpNetTable`). Nothing is
//! sent to the device itself. A reverse lookup for an address with no record can block for
//! seconds, so lookups run on one background thread and the collector only reads the cache.
//!
//! Both values are whatever the device or the local network says about itself: they are shown
//! as labels, never used to decide that an address is a known machine.

use portwatch_core::LanDevice;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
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
    fn GetIpNetTable(pIpNetTable: *mut u8, pdwSize: *mut u32, bOrder: i32) -> u32;
}

const NI_NAMEREQD: i32 = 0x04;
const AF_INET: u16 = 2;
/// MIB_IPNET_TYPE_INVALID: an ARP row Windows has marked unusable.
const ARP_TYPE_INVALID: u32 = 2;

#[repr(C)]
#[allow(non_snake_case)]
#[derive(Clone, Copy)]
struct MIB_IPNETROW {
    dwIndex: u32,
    dwPhysAddrLen: u32,
    bPhysAddr: [u8; 8],
    dwAddr: u32,
    dwType: u32,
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
        let (current, due) = match sh.entries.get(ip) {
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
        current
    }
}

impl Default for LanDeviceCache {
    fn default() -> Self {
        Self::new()
    }
}

fn worker(rx: Receiver<String>, shared: Arc<Mutex<Shared>>, look: fn(Ipv4Addr) -> Option<LanDevice>) {
    while let Ok(ip) = rx.recv() {
        let device = ip.parse::<Ipv4Addr>().ok().and_then(look);
        let now_ms = now_ms();
        let Ok(mut sh) = shared.lock() else {
            return;
        };
        sh.queued.remove(&ip);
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
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn lookup(ip: Ipv4Addr) -> Option<LanDevice> {
    let name = reverse_name(ip);
    let mac = arp_mac(ip);
    (name.is_some() || mac.is_some()).then_some(LanDevice { name, mac })
}

/// Name for `ip` from the system resolver, or `None` when there is no record.
fn reverse_name(ip: Ipv4Addr) -> Option<String> {
    static WSA: std::sync::Once = std::sync::Once::new();
    WSA.call_once(|| {
        let mut data = [0u8; 512];
        unsafe {
            WSAStartup(0x0202, data.as_mut_ptr());
        }
    });
    // SOCKADDR_IN: family, port (unused), address, 8 bytes of zero padding.
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
    sa[4..8].copy_from_slice(&ip.octets());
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

/// Keeps a looked-up name safe to display: printable characters only, bounded length, and
/// not just the address echoed back.
fn clean_name(raw: &str, ip: Ipv4Addr) -> Option<String> {
    let name: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim().trim_end_matches('.').to_string();
    (!name.is_empty() && name != ip.to_string()).then_some(name)
}

/// MAC for `ip` from this machine's ARP cache, as `aa:bb:cc:dd:ee:ff`. No ARP request is sent.
fn arp_mac(ip: Ipv4Addr) -> Option<String> {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetIpNetTable(std::ptr::null_mut(), &mut size, 0);
    }
    if size < 4 {
        return None;
    }
    let alloc = size as usize + 1024;
    let mut buf = vec![0u8; alloc];
    size = alloc as u32;
    if unsafe { GetIpNetTable(buf.as_mut_ptr(), &mut size, 0) } != 0 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_sz = std::mem::size_of::<MIB_IPNETROW>();
    let max_rows = (buf.len() - 4) / row_sz;
    let want = u32::from_ne_bytes(ip.octets());
    (0..count.min(max_rows))
        .map(|i| unsafe { std::ptr::read_unaligned(buf.as_ptr().add(4 + i * row_sz) as *const MIB_IPNETROW) })
        .find(|r| r.dwAddr == want && r.dwType != ARP_TYPE_INVALID)
        .and_then(|r| format_mac(&r.bPhysAddr[..(r.dwPhysAddrLen as usize).min(8)]))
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

    #[test]
    fn names_are_cleaned_and_bounded() {
        let ip = Ipv4Addr::new(192, 0, 2, 50);
        assert_eq!(clean_name("desk-pc.lan.", ip).as_deref(), Some("desk-pc.lan"));
        assert_eq!(clean_name("bad\u{1b}[31mname\r\n", ip).as_deref(), Some("bad[31mname"));
        assert_eq!(clean_name("192.0.2.50", ip), None);
        assert_eq!(clean_name("   ", ip), None);
        assert_eq!(clean_name(&"x".repeat(500), ip).unwrap().len(), MAX_NAME_CHARS);
    }

    #[test]
    fn macs_are_six_nonzero_bytes() {
        assert_eq!(format_mac(&[0x02, 0, 0, 0xab, 0xcd, 0xef]).as_deref(), Some("02:00:00:ab:cd:ef"));
        assert_eq!(format_mac(&[0; 6]), None);
        assert_eq!(format_mac(&[1, 2, 3]), None);
    }

    #[test]
    fn arp_row_layout_matches_windows() {
        assert_eq!(std::mem::size_of::<MIB_IPNETROW>(), 24);
    }

    #[test]
    fn lookups_run_off_thread_and_are_cached() {
        fn fake(ip: Ipv4Addr) -> Option<LanDevice> {
            (ip.octets()[3] == 50).then(|| LanDevice { name: Some("desk-pc".into()), mac: None })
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

        drop(cache);
        handle.join().unwrap();
    }

    /// Looks up a real address: `PW_TEST_LAN_IP=<ip> cargo test -- --ignored lan_devices`.
    #[test]
    #[ignore]
    fn live_lookup() {
        let ip: Ipv4Addr = std::env::var("PW_TEST_LAN_IP").expect("set PW_TEST_LAN_IP").parse().unwrap();
        let t = std::time::Instant::now();
        println!("{:?} in {:?}", lookup(ip), t.elapsed());
    }
}
