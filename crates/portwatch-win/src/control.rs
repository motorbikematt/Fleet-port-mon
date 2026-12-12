use crate::ffi::*;
use crate::processes::ProcessRecord;
use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Isolated helper invoked via `portwatch.exe internal-ctrl-break <pid>`
/// so a Session-0 Windows Service or headless daemon can safely attach to a console
/// target and send `CTRL_BREAK_EVENT` without affecting its own process console!
pub fn execute_internal_ctrl_break(pid: u32) -> i32 {
    unsafe {
        let _ = FreeConsole();
        if AttachConsole(pid) == FALSE {
            return 2;
        }
        let _ = SetConsoleCtrlHandler(std::ptr::null(), TRUE);
        let ok = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
        let _ = FreeConsole();
        if ok != FALSE {
            0
        } else {
            3
        }
    }
}

/// Verifies `CreationTime` directly on an open Win32 `HANDLE` before calling `TerminateProcess`
/// so PID reuse between challenge and execution can NEVER kill an innocent new process.
fn open_verified_terminate_handle(pid: u32, expected_creation_time: u64) -> Result<OwnedHandle, String> {
    let raw = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE,
            pid,
        )
    };
    let Some(handle) = OwnedHandle::new(raw) else {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "OpenProcess(PID {pid}) failed (Win32 error {err}). Run PortWatch as Administrator if owned by another user/service."
        ));
    };

    if expected_creation_time > 0 {
        let mut create_ft = FILETIME::default();
        let mut exit_ft = FILETIME::default();
        let mut kernel_ft = FILETIME::default();
        let mut user_ft = FILETIME::default();
        let ok = unsafe {
            GetProcessTimes(
                handle.raw(),
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            )
        };
        if ok != FALSE {
            let actual = create_ft.to_u64();
            // Allow tiny tolerance (0 ticks difference on exact handle)
            if actual != expected_creation_time {
                return Err(format!(
                    "PID {pid} creation time changed ({actual} != {expected_creation_time}); aborted to prevent PID-reuse error."
                ));
            }
        }
    }

    Ok(handle)
}

fn is_handle_still_running(handle: &OwnedHandle) -> bool {
    let mut code: DWORD = 0;
    let ok = unsafe { GetExitCodeProcess(handle.raw(), &mut code) } != FALSE;
    ok && code == STILL_ACTIVE
}

pub fn terminate_verified_target(
    pid: u32,
    expected_creation_time: u64,
    mode: &str,
    live_procs: &HashMap<u32, ProcessRecord>,
) -> Result<(String, Vec<u32>), String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("Refusing to terminate protected kernel or self PID.".to_string());
    }

    if mode == "kill-tree" {
        // Collect target + all descendants with their exact creation times
        let mut targets: Vec<(u32, u64)> = Vec::new();
        collect_descendants(pid, live_procs, &mut targets, &mut HashSet::new());

        // Open and verify handles FIRST before terminating so parent death doesn't orphan/race PIDs
        let mut verified_handles: Vec<(u32, OwnedHandle)> = Vec::with_capacity(targets.len());
        for (t_pid, t_ctime) in targets {
            if t_pid == std::process::id() || t_pid <= 4 {
                continue;
            }
            let ctime = if t_pid == pid && expected_creation_time > 0 {
                expected_creation_time
            } else {
                t_ctime
            };
            if let Ok(h) = open_verified_terminate_handle(t_pid, ctime) {
                verified_handles.push((t_pid, h));
            } else if t_pid == pid {
                // Root target MUST succeed
                let err = open_verified_terminate_handle(t_pid, ctime).err().unwrap();
                return Err(err);
            }
        }

        let mut killed_pids = Vec::new();
        // Terminate root and children
        for (t_pid, h) in &verified_handles {
            let ok = unsafe { TerminateProcess(h.raw(), 1) } != FALSE;
            if ok || !is_handle_still_running(h) {
                killed_pids.push(*t_pid);
            }
        }

        if killed_pids.is_empty() {
            return Err(format!("TerminateProcess failed for PID {pid}."));
        }
        Ok((
            format!(
                "Terminated process tree for PID {pid} ({} process(es) stopped).",
                killed_pids.len()
            ),
            killed_pids,
        ))
    } else {
        // Graceful stop: verify handle first, try console CTRL+BREAK helper, then TerminateProcess if still running after 700ms
        let handle = open_verified_terminate_handle(pid, expected_creation_time)?;

        if let Ok(exe) = std::env::current_exe() {
            let _ = Command::new(exe)
                .args(["internal-ctrl-break", &pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .status();

            for _ in 0..7 {
                if !is_handle_still_running(&handle) {
                    return Ok((
                        format!("Gracefully stopped PID {pid} via console CTRL+BREAK."),
                        vec![pid],
                    ));
                }
                thread::sleep(Duration::from_millis(100));
            }
        }

        let ok = unsafe { TerminateProcess(handle.raw(), 1) } != FALSE;
        if ok || !is_handle_still_running(&handle) {
            Ok((format!("Stopped PID {pid}."), vec![pid]))
        } else {
            let err = unsafe { GetLastError() };
            Err(format!("TerminateProcess(PID {pid}) failed (Win32 error {err})."))
        }
    }
}

fn collect_descendants(
    root_pid: u32,
    procs: &HashMap<u32, ProcessRecord>,
    out: &mut Vec<(u32, u64)>,
    visited: &mut HashSet<u32>,
) {
    if !visited.insert(root_pid) {
        return;
    }
    let ctime = procs.get(&root_pid).map(|p| p.creation_time).unwrap_or(0);
    out.push((root_pid, ctime));

    for p in procs.values() {
        if p.ppid == root_pid && p.pid != root_pid {
            collect_descendants(p.pid, procs, out, visited);
        }
    }
}

/// Drops one IPv4 TCP connection with `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`. Windows sends a
/// reset to the remote end and errors the local socket; neither process is touched.
/// IPv6 has no public equivalent, so IPv6 tuples are refused rather than silently ignored.
/// Needs Administrator (the PortWatch services run as LocalSystem).
pub fn close_tcp_connection(
    local_ip: &str,
    local_port: u16,
    remote_ip: &str,
    remote_port: u16,
) -> Result<String, String> {
    let parse = |ip: &str| -> Option<std::net::Ipv4Addr> {
        let ip = ip.strip_prefix("::ffff:").unwrap_or(ip);
        ip.parse().ok()
    };
    let (Some(l), Some(r)) = (parse(local_ip), parse(remote_ip)) else {
        return Err(format!(
            "{local_ip}:{local_port} <-> {remote_ip}:{remote_port} is an IPv6 connection. Windows has no supported way to close a single IPv6 TCP connection; stop the owning process instead."
        ));
    };
    if local_ip.starts_with("::ffff:") {
        return Err(format!(
            "{l}:{local_port} <-> {r}:{remote_port} is carried on a dual-stack IPv6 socket, which Windows cannot close individually."
        ));
    }
    let row = MIB_TCPROW {
        dwState: MIB_TCP_STATE_DELETE_TCB,
        dwLocalAddr: u32::from_ne_bytes(l.octets()),
        dwLocalPort: local_port.to_be() as u32,
        dwRemoteAddr: u32::from_ne_bytes(r.octets()),
        dwRemotePort: remote_port.to_be() as u32,
    };
    let rc = unsafe { SetTcpEntry(&row) };
    match rc {
        0 => Ok(format!("Closed TCP connection {l}:{local_port} <-> {r}:{remote_port}.")),
        5 | 317 => Err(format!(
            "Windows refused to close {l}:{local_port} <-> {r}:{remote_port} (error {rc}): PortWatch must run as Administrator or LocalSystem."
        )),
        1168 => Err(format!(
            "Connection {l}:{local_port} <-> {r}:{remote_port} no longer exists."
        )),
        _ => Err(format!(
            "SetTcpEntry failed for {l}:{local_port} <-> {r}:{remote_port} (Win32 error {rc})."
        )),
    }
}

#[cfg(test)]
mod close_conn_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn refuses_ipv6() {
        let err = close_tcp_connection("::1", 5000, "::1", 6000).unwrap_err();
        assert!(err.contains("IPv6"));
    }

    #[test]
    fn closes_one_loopback_connection_and_process_survives() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server_side, _) = listener.accept().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        server_side.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let l = client.local_addr().unwrap();
        let r = client.peer_addr().unwrap();
        match close_tcp_connection(&l.ip().to_string(), l.port(), &r.ip().to_string(), r.port()) {
            Ok(_) => {}
            Err(e) if e.contains("Administrator") => {
                println!("skipped: not elevated ({e})");
                return;
            }
            Err(e) => panic!("{e}"),
        }
        // Both ends of the dropped connection now fail; this test process is still running.
        let mut buf = [0u8; 8];
        let _ = server_side.write_all(b"ping");
        assert!(!matches!(client.read(&mut buf), Ok(n) if n > 0), "client socket must be dead");
        assert!(!matches!(server_side.read(&mut buf), Ok(n) if n > 0), "server socket must be dead");
    }
}
