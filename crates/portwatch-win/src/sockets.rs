use crate::ffi::*;
use portwatch_core::classify::strip_v6_mapped;
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct RawSocketEntry {
    pub proto: &'static str, // "TCP" | "UDP"
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub pid: u32,
    /// When the socket was bound/created (Unix ms), from the row's liCreateTimestamp.
    /// `None` when Windows reports 0 for the row.
    pub created_ms: Option<i64>,
    /// UDP only: true when Windows picked the port (SpecificPortBind flag clear), i.e.
    /// a client-side socket such as a QUIC connection or a DNS query source port.
    /// Always false for TCP.
    pub os_assigned_port: bool,
}

fn tcp_state_str(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTENING",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[inline]
fn port_from_net_dword(val: u32) -> u16 {
    u16::from_be((val & 0xFFFF) as u16)
}

#[inline]
fn ipv4_to_string(addr_ne: u32) -> String {
    Ipv4Addr::from(addr_ne.to_ne_bytes()).to_string()
}

#[inline]
fn ipv6_to_string(bytes: &[u8; 16]) -> String {
    let v6 = Ipv6Addr::from(*bytes);
    let s = v6.to_string();
    strip_v6_mapped(&s).to_string()
}

/// FILETIME ticks (100 ns since 1601-01-01) between 1601 and the Unix epoch.
const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

#[inline]
pub(crate) fn filetime_to_unix_ms(ft: i64) -> Option<i64> {
    if ft <= FILETIME_UNIX_EPOCH {
        None
    } else {
        Some((ft - FILETIME_UNIX_EPOCH) / 10_000)
    }
}

pub fn collect_all_sockets() -> Vec<RawSocketEntry> {
    let mut out = Vec::with_capacity(256);
    collect_tcp_v4(&mut out);
    collect_tcp_v6(&mut out);
    collect_udp_v4(&mut out);
    collect_udp_v6(&mut out);
    out
}

fn fetch_iphlp_table<F>(mut call_fn: F) -> Option<Vec<u8>>
where
    F: FnMut(*mut c_void, *mut DWORD) -> DWORD,
{
    let mut size: DWORD = 0;
    let rc = call_fn(std::ptr::null_mut(), &mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_SUCCESS {
        return None;
    }
    if size == 0 {
        return None;
    }

    for _ in 0..5 {
        let alloc_len = (size as usize).saturating_add((size as usize) / 4).max(256);
        let mut buf = vec![0u8; alloc_len];
        size = alloc_len as DWORD;
        let rc = call_fn(buf.as_mut_ptr() as *mut c_void, &mut size);
        if rc == ERROR_SUCCESS {
            buf.truncate((size as usize).min(alloc_len));
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    None
}

/// Iterates the rows of an iphlpapi `MIB_*TABLE_*` buffer: a DWORD entry count followed by
/// the row array, which starts at the row type's alignment (offset 8 for the module rows,
/// whose timestamp is 8-byte aligned; offset 4 for the plain PID rows).
fn table_rows<T: Copy>(buf: &[u8]) -> impl Iterator<Item = T> + '_ {
    let num_entries = if buf.len() >= 4 {
        u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize
    } else {
        0
    };
    let first = size_of::<DWORD>().next_multiple_of(align_of::<T>());
    let row_size = size_of::<T>();
    let max_rows = buf.len().saturating_sub(first) / row_size;
    (0..num_entries.min(max_rows)).map(move |i| {
        // SAFETY: bounds checked above; read_unaligned tolerates the Vec<u8> alignment.
        unsafe { std::ptr::read_unaligned(buf.as_ptr().add(first + i * row_size) as *const T) }
    })
}

fn collect_tcp_v4(out: &mut Vec<RawSocketEntry>) {
    let Some(buf) = fetch_iphlp_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0)
    }) else {
        return;
    };
    for row in table_rows::<MIB_TCPROW_OWNER_MODULE>(&buf) {
        out.push(RawSocketEntry {
            proto: "TCP",
            local_ip: ipv4_to_string(row.dwLocalAddr),
            local_port: port_from_net_dword(row.dwLocalPort),
            remote_ip: ipv4_to_string(row.dwRemoteAddr),
            remote_port: if row.dwState == 2 { 0 } else { port_from_net_dword(row.dwRemotePort) },
            state: tcp_state_str(row.dwState),
            pid: row.dwOwningPid,
            created_ms: filetime_to_unix_ms(row.liCreateTimestamp),
            os_assigned_port: false,
        });
    }
}

fn collect_tcp_v6(out: &mut Vec<RawSocketEntry>) {
    let Some(buf) = fetch_iphlp_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, FALSE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0)
    }) else {
        return;
    };
    for row in table_rows::<MIB_TCP6ROW_OWNER_MODULE>(&buf) {
        out.push(RawSocketEntry {
            proto: "TCP",
            local_ip: ipv6_to_string(&row.ucLocalAddr),
            local_port: port_from_net_dword(row.dwLocalPort),
            remote_ip: ipv6_to_string(&row.ucRemoteAddr),
            remote_port: if row.dwState == 2 { 0 } else { port_from_net_dword(row.dwRemotePort) },
            state: tcp_state_str(row.dwState),
            pid: row.dwOwningPid,
            created_ms: filetime_to_unix_ms(row.liCreateTimestamp),
            os_assigned_port: false,
        });
    }
}

fn collect_udp_v4(out: &mut Vec<RawSocketEntry>) {
    let Some(buf) = fetch_iphlp_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, FALSE, AF_INET, UDP_TABLE_OWNER_MODULE, 0)
    }) else {
        return;
    };
    for row in table_rows::<MIB_UDPROW_OWNER_MODULE>(&buf) {
        out.push(RawSocketEntry {
            proto: "UDP",
            local_ip: ipv4_to_string(row.dwLocalAddr),
            local_port: port_from_net_dword(row.dwLocalPort),
            remote_ip: "*".to_string(),
            remote_port: 0,
            state: "LISTENING",
            pid: row.dwOwningPid,
            created_ms: filetime_to_unix_ms(row.liCreateTimestamp),
            os_assigned_port: row.dwFlags & 1 == 0,
        });
    }
}

fn collect_udp_v6(out: &mut Vec<RawSocketEntry>) {
    let Some(buf) = fetch_iphlp_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, FALSE, AF_INET6, UDP_TABLE_OWNER_MODULE, 0)
    }) else {
        return;
    };
    for row in table_rows::<MIB_UDP6ROW_OWNER_MODULE>(&buf) {
        out.push(RawSocketEntry {
            proto: "UDP",
            local_ip: ipv6_to_string(&row.ucLocalAddr),
            local_port: port_from_net_dword(row.dwLocalPort),
            remote_ip: "*".to_string(),
            remote_port: 0,
            state: "LISTENING",
            pid: row.dwOwningPid,
            created_ms: filetime_to_unix_ms(row.liCreateTimestamp),
            os_assigned_port: row.dwFlags & 1 == 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    #[test]
    fn finds_own_bound_tcp_socket_under_25ms() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        let my_pid = std::process::id();

        let t0 = std::time::Instant::now();
        let sockets = collect_all_sockets();
        let elapsed = t0.elapsed();

        let own = sockets
            .iter()
            .find(|s| s.proto == "TCP" && s.local_port == port && s.pid == my_pid && s.state == "LISTENING")
            .unwrap_or_else(|| panic!("expected to find own listening port {port} owned by PID {my_pid}"));
        assert!(!own.os_assigned_port);
        let created = own.created_ms.expect("TCP listener should carry a creation timestamp");
        assert!((now_ms() - created).abs() < 60_000, "created_ms {created} not near now");
        assert!(elapsed.as_millis() < 25, "socket scan took {:?}", elapsed);
    }

    #[test]
    fn udp_specific_vs_os_assigned_port() {
        // Port 0 lets Windows choose; then find a free port and bind it explicitly.
        let os_pick = UdpSocket::bind("127.0.0.1:0").expect("bind os-assigned");
        let os_port = os_pick.local_addr().unwrap().port();
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let chosen = probe.local_addr().unwrap().port();
        drop(probe);
        let specific = UdpSocket::bind(("127.0.0.1", chosen)).expect("bind specific");
        let my_pid = std::process::id();

        let sockets = collect_all_sockets();
        let find = |port: u16| {
            sockets
                .iter()
                .find(|s| s.proto == "UDP" && s.local_port == port && s.pid == my_pid)
                .unwrap_or_else(|| panic!("UDP port {port} not found"))
        };
        assert!(find(os_port).os_assigned_port, "port-0 bind should be OS-assigned");
        assert!(!find(chosen).os_assigned_port, "explicit bind should be SpecificPortBind");
        assert!(find(chosen).created_ms.is_some());
        drop(specific);
        drop(os_pick);
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH + 10_000), Some(1));
    }
}
