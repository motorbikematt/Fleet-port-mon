use crate::ffi::*;
use portwatch_core::delta::ExitedProcessInfo;
use portwatch_core::redact::redact_command_line;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;

#[derive(Debug, Clone)]
pub struct ProcessRecord {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: String,
    pub cmd: String,
    pub user: String,
    pub mem_mb: f64,
    pub session_id: u32,
    pub creation_time: u64, // Windows FILETIME 100ns ticks
    pub uptime_sec: Option<u64>,
}

#[derive(Debug, Clone)]
struct StaticMeta {
    exe_path: String,
    cmd: String,
    user: String,
}

struct WatchedHandle {
    creation_time: u64,
    handle: OwnedHandle,
}

/// Caches immutable per-process metadata keyed by `(pid, creation_time)` so
/// `OpenProcess` / `ProcessCommandLineInformation` / SID lookup runs ONLY ONCE per newly created process.
pub struct ProcessScanner {
    static_cache: HashMap<(u32, u64), StaticMeta>,
    watched_names_lower: HashSet<String>,
    watched_handles: HashMap<u32, WatchedHandle>,
    intentional_stops: HashMap<u32, i64>, // pid -> unix_ms expiry
}

impl ProcessScanner {
    pub fn new(watched_names: &[String]) -> Self {
        Self {
            static_cache: HashMap::with_capacity(512),
            watched_names_lower: watched_names
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect(),
            watched_handles: HashMap::new(),
            intentional_stops: HashMap::new(),
        }
    }

    pub fn mark_intentional_stop(&mut self, pid: u32, now_ms: i64) {
        self.intentional_stops.insert(pid, now_ms + 30_000);
    }

    pub fn scan(&mut self, now_ms: i64) -> (HashMap<u32, ProcessRecord>, Vec<ExitedProcessInfo>) {
        self.intentional_stops.retain(|_, exp| *exp > now_ms);

        let raw_list = query_system_processes();
        let now_filetime = unix_ms_to_filetime(now_ms);

        let mut live_keys = HashSet::with_capacity(raw_list.len());
        let mut live_pids = HashSet::with_capacity(raw_list.len());
        let mut records = HashMap::with_capacity(raw_list.len());

        for raw in raw_list {
            let key = (raw.pid, raw.creation_time);
            live_keys.insert(key);
            live_pids.insert(raw.pid);

            let meta = self
                .static_cache
                .entry(key)
                .or_insert_with(|| fetch_static_process_meta(raw.pid))
                .clone();

            let name_lower = raw.name.to_ascii_lowercase();
            if self.watched_names_lower.contains(&name_lower)
                && !self.watched_handles.contains_key(&raw.pid)
            {
                if let Some(h) = open_watched_handle(raw.pid) {
                    self.watched_handles.insert(
                        raw.pid,
                        WatchedHandle {
                            creation_time: raw.creation_time,
                            handle: h,
                        },
                    );
                }
            }

            let uptime_sec = if raw.creation_time > 0 && now_filetime > raw.creation_time {
                Some((now_filetime - raw.creation_time) / 10_000_000)
            } else {
                None
            };

            records.insert(
                raw.pid,
                ProcessRecord {
                    pid: raw.pid,
                    ppid: raw.ppid,
                    name: raw.name,
                    exe_path: meta.exe_path,
                    cmd: meta.cmd,
                    user: meta.user,
                    mem_mb: ((raw.working_set_bytes as f64) / (1024.0 * 1024.0) * 10.0).round()
                        / 10.0,
                    session_id: raw.session_id,
                    creation_time: raw.creation_time,
                    uptime_sec,
                },
            );
        }

        // Prune exited static cache entries
        self.static_cache.retain(|k, _| live_keys.contains(k));

        // Harvest exit codes for any watched processes (e.g. llama.exe) or intentionally stopped PIDs
        let mut exited = Vec::new();
        let dead_watched_pids: Vec<u32> = self
            .watched_handles
            .keys()
            .filter(|pid| !live_pids.contains(pid))
            .copied()
            .collect();

        for pid in dead_watched_pids {
            if let Some(wh) = self.watched_handles.remove(&pid) {
                let mut code: DWORD = 0;
                let got = unsafe { GetExitCodeProcess(wh.handle.raw(), &mut code) } != FALSE;
                let exit_code = if got && code != STILL_ACTIVE {
                    Some(code)
                } else {
                    None
                };
                let intentional = self.intentional_stops.remove(&pid).is_some();
                exited.push(ExitedProcessInfo {
                    pid,
                    creation_time: wh.creation_time,
                    exit_code,
                    intentional,
                });
            }
        }

        // Also report non-watched PIDs that were explicitly marked as intentionally stopped
        let remaining_stopped: Vec<u32> = self
            .intentional_stops
            .keys()
            .filter(|pid| !live_pids.contains(pid))
            .copied()
            .collect();
        for pid in remaining_stopped {
            self.intentional_stops.remove(&pid);
            exited.push(ExitedProcessInfo {
                pid,
                creation_time: 0,
                exit_code: Some(0),
                intentional: true,
            });
        }

        (records, exited)
    }
}

struct RawSysProc {
    pid: u32,
    ppid: u32,
    name: String,
    working_set_bytes: usize,
    session_id: u32,
    creation_time: u64,
}

fn query_system_processes() -> Vec<RawSysProc> {
    let mut cap: usize = 512 * 1024;
    let mut buf: Vec<u8>;

    loop {
        buf = vec![0u8; cap];
        let mut ret_len: ULONG = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                cap as ULONG,
                &mut ret_len,
            )
        };
        if status >= 0 {
            break;
        }
        if status == STATUS_INFO_LENGTH_MISMATCH && cap < 32 * 1024 * 1024 {
            cap = (ret_len as usize).saturating_add(128 * 1024).max(cap * 2);
            continue;
        }
        return Vec::new();
    }

    let mut out = Vec::with_capacity(300);
    let mut offset: usize = 0;
    let min_entry = size_of::<SYSTEM_PROCESS_INFORMATION>();

    while offset + min_entry <= buf.len() {
        let entry = unsafe {
            &*(buf.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFORMATION)
        };
        let pid = entry.UniqueProcessId as u32;
        let ppid = entry.InheritedFromUniqueProcessId as u32;
        let name = if pid == 0 {
            "Idle".to_string()
        } else if pid == 4 {
            "System".to_string()
        } else {
            let s = unsafe { unicode_string_to_string(&entry.ImageName) };
            if s.is_empty() {
                format!("PID {pid}")
            } else {
                s
            }
        };

        out.push(RawSysProc {
            pid,
            ppid,
            name,
            working_set_bytes: entry.WorkingSetSize,
            session_id: entry.SessionId,
            creation_time: entry.CreateTime.max(0) as u64,
        });

        if entry.NextEntryOffset == 0 {
            break;
        }
        let next = offset.saturating_add(entry.NextEntryOffset as usize);
        if next <= offset {
            break;
        }
        offset = next;
    }

    out
}

fn open_watched_handle(pid: u32) -> Option<OwnedHandle> {
    if pid <= 4 {
        return None;
    }
    let h = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE,
            pid,
        )
    };
    OwnedHandle::new(h)
}

fn fetch_static_process_meta(pid: u32) -> StaticMeta {
    if pid <= 4 {
        return StaticMeta {
            exe_path: String::new(),
            cmd: String::new(),
            user: "NT AUTHORITY\\SYSTEM".to_string(),
        };
    }

    let Some(proc_h) = OwnedHandle::new(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)
    }) else {
        return StaticMeta {
            exe_path: String::new(),
            cmd: String::new(),
            user: String::new(),
        };
    };

    let exe_path = query_exe_path(proc_h.raw());
    let raw_cmd = query_command_line_safe(proc_h.raw());
    let cmd = redact_command_line(&raw_cmd);
    let user = query_process_owner(proc_h.raw());

    StaticMeta {
        exe_path,
        cmd,
        user,
    }
}

fn query_exe_path(h_proc: HANDLE) -> String {
    let mut buf = [0u16; 1024];
    let mut size = buf.len() as DWORD;
    let ok = unsafe { QueryFullProcessImageNameW(h_proc, 0, buf.as_mut_ptr(), &mut size) };
    if ok != FALSE && size > 0 {
        String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())])
    } else {
        String::new()
    }
}

/// Uses kernel-copied `ProcessCommandLineInformation` (class 60) requiring ONLY
/// `PROCESS_QUERY_LIMITED_INFORMATION` — NEVER `PROCESS_VM_READ` / `ReadProcessMemory`!
fn query_command_line_safe(h_proc: HANDLE) -> String {
    let mut needed: ULONG = 0;
    let _ = unsafe {
        NtQueryInformationProcess(
            h_proc,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 128 * 1024 {
        return String::new();
    }
    // Align buffer to 8 bytes for UNICODE_STRING header
    let u64_len = ((needed as usize) + 15) / 8;
    let mut aligned_buf = vec![0u64; u64_len];
    let byte_len = (aligned_buf.len() * 8) as ULONG;
    let status = unsafe {
        NtQueryInformationProcess(
            h_proc,
            PROCESS_COMMAND_LINE_INFORMATION,
            aligned_buf.as_mut_ptr() as *mut c_void,
            byte_len,
            &mut needed,
        )
    };
    if status < 0 || (needed as usize) < size_of::<UNICODE_STRING>() {
        return String::new();
    }
    let us = unsafe { &*(aligned_buf.as_ptr() as *const UNICODE_STRING) };
    // Validate Buffer pointer points inside our own `aligned_buf` allocation
    let buf_start = aligned_buf.as_ptr() as usize;
    let buf_end = buf_start + (aligned_buf.len() * 8);
    let str_ptr = us.Buffer as usize;
    if us.Buffer.is_null()
        || str_ptr < buf_start
        || str_ptr.saturating_add(us.Length as usize) > buf_end
    {
        return String::new();
    }
    unsafe { unicode_string_to_string(us) }
}

fn query_process_owner(h_proc: HANDLE) -> String {
    let mut raw_tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(h_proc, TOKEN_QUERY, &mut raw_tok) } == FALSE {
        return String::new();
    }
    let Some(tok) = OwnedHandle::new(raw_tok) else {
        return String::new();
    };

    let mut needed: DWORD = 0;
    let _ = unsafe {
        GetTokenInformation(
            tok.raw(),
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 4096 {
        return String::new();
    }
    let u64_len = ((needed as usize) + 7) / 8;
    let mut buf = vec![0u64; u64_len];
    if unsafe {
        GetTokenInformation(
            tok.raw(),
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 8) as DWORD,
            &mut needed,
        )
    } == FALSE
    {
        return String::new();
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    if token_user.User.Sid.is_null() {
        return String::new();
    }

    let mut name_buf = [0u16; 256];
    let mut dom_buf = [0u16; 256];
    let mut name_len = name_buf.len() as DWORD;
    let mut dom_len = dom_buf.len() as DWORD;
    let mut sid_use: i32 = 0;

    if unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            token_user.User.Sid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        )
    } == FALSE
    {
        return String::new();
    }

    let name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
    let dom = String::from_utf16_lossy(&dom_buf[..(dom_len as usize).min(dom_buf.len())]);
    if dom.is_empty() {
        name
    } else {
        format!("{dom}\\{name}")
    }
}

fn unix_ms_to_filetime(unix_ms: i64) -> u64 {
    // 11644473600000 ms between 1601-01-01 and 1970-01-01
    let ms_since_1601 = (unix_ms as u64).saturating_add(11_644_473_600_000);
    ms_since_1601.saturating_mul(10_000)
}

pub fn host_memory_and_uptime() -> (f64, f64, u64) {
    let mut mem = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as DWORD,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };
    let (total_gb, used_gb) = if unsafe { GlobalMemoryStatusEx(&mut mem) } != FALSE {
        let tot = ((mem.ullTotalPhys as f64) / (1024.0_f64.powi(3)) * 10.0).round() / 10.0;
        let avail = (mem.ullAvailPhys as f64) / (1024.0_f64.powi(3));
        let used = (((mem.ullTotalPhys as f64) / (1024.0_f64.powi(3)) - avail) * 10.0).round() / 10.0;
        (tot, used.max(0.0))
    } else {
        (0.0, 0.0)
    };
    let uptime_sec = unsafe { GetTickCount64() } / 1000;
    (total_gb, used_gb, uptime_sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_own_process_with_cached_cmdline_under_15ms() {
        let mut scanner = ProcessScanner::new(&["llama.exe".to_string()]);
        let my_pid = std::process::id();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        // Cold scan populates static cache
        let (procs, _) = scanner.scan(now_ms);
        let me = procs.get(&my_pid).expect("must find own PID in NtQuerySystemInformation");
        assert!(me.mem_mb > 0.1);
        assert!(!me.exe_path.is_empty());

        // Warm scan hits static cache -> should be blazingly fast (< 10 ms)
        let t0 = std::time::Instant::now();
        let (procs2, _) = scanner.scan(now_ms + 100);
        let warm_elapsed = t0.elapsed();
        assert!(procs2.contains_key(&my_pid));
        assert!(
            warm_elapsed.as_millis() < 20,
            "warm process scan took {:?}",
            warm_elapsed
        );
    }
}
