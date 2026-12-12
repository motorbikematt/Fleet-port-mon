//! PID -> hosted Windows service names, via one Service Control Manager enumeration.
//!
//! Used to tell apart svchost processes hosting client-only services (whose OS-assigned UDP
//! sockets are noise) from ones hosting real responders. The SCM call is cheap (~1-3 ms), and
//! it runs only when an unknown svchost PID shows up, at most once per `min_refresh_ms`.

use crate::ffi::*;
use std::collections::HashMap;

pub struct ServicePidCache {
    by_pid: HashMap<u32, Vec<String>>,
    last_refresh_ms: i64,
    min_refresh_ms: i64,
}

impl ServicePidCache {
    pub fn new(min_refresh_ms: i64) -> Self {
        Self { by_pid: HashMap::new(), last_refresh_ms: 0, min_refresh_ms }
    }

    /// Service names hosted by `pid`; refreshes the map when `pid` is unknown and the last
    /// refresh is older than `min_refresh_ms`. Returns an empty slice when none are known.
    pub fn services_for(&mut self, pid: u32, now_ms: i64) -> &[String] {
        if !self.by_pid.contains_key(&pid)
            && (self.last_refresh_ms == 0 || now_ms - self.last_refresh_ms >= self.min_refresh_ms)
        {
            self.last_refresh_ms = now_ms;
            if let Some(map) = enumerate_service_pids() {
                self.by_pid = map;
            }
        }
        self.by_pid.get(&pid).map(Vec::as_slice).unwrap_or(&[])
    }
}

unsafe fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

fn enumerate_service_pids() -> Option<HashMap<u32, Vec<String>>> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return None;
        }
        let mut map: HashMap<u32, Vec<String>> = HashMap::new();
        let mut resume: DWORD = 0;
        // u64 backing store keeps the returned pointer-bearing structs 8-byte aligned.
        let mut buf: Vec<u64> = vec![0; 64 * 1024 / 8];
        let mut ok_any = false;
        for _ in 0..16 {
            let mut needed: DWORD = 0;
            let mut returned: DWORD = 0;
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr() as *mut u8,
                (buf.len() * 8) as DWORD,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            );
            let err = if ok != 0 { ERROR_SUCCESS } else { GetLastError() };
            if ok == 0 && err != ERROR_MORE_DATA {
                break;
            }
            let rows = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                returned as usize,
            );
            for r in rows {
                let pid = r.ServiceStatusProcess.dwProcessId;
                if pid != 0 {
                    map.entry(pid).or_default().push(wide_ptr_to_string(r.lpServiceName));
                }
            }
            ok_any = true;
            if ok != 0 {
                break;
            }
            // ERROR_MORE_DATA: grow if the next batch needs more room, then continue.
            if (needed as usize) > buf.len() * 8 {
                buf = vec![0; (needed as usize).div_ceil(8)];
            }
        }
        CloseServiceHandle(scm);
        ok_any.then_some(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_some_running_service_pids() {
        let map = enumerate_service_pids().expect("SCM enumeration should succeed");
        assert!(!map.is_empty());
        // Every Windows install runs the RPC endpoint mapper.
        assert!(map.values().flatten().any(|n| n.eq_ignore_ascii_case("RpcSs")));
    }
}
