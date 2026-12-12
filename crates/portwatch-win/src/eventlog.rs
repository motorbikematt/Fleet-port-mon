use crate::ffi::*;
use portwatch_core::SshLoginEvent;
use std::ffi::c_void;
use std::path::Path;

pub const EVENT_SOURCE_NAME: &str = "PortWatch";

pub const EVENT_ID_SERVICE_LIFECYCLE: u32 = 1001;
pub const EVENT_ID_PORT_CHANGE: u32 = 2001;
pub const EVENT_ID_CHALLENGE_ISSUED: u32 = 3001;
pub const EVENT_ID_PROCESS_TERMINATED: u32 = 3002;
pub const EVENT_ID_ACTION_BLOCKED: u32 = 3003;
pub const EVENT_ID_CONNECTION_CLOSED: u32 = 3004;
/// A guard refused an HTTP request (rate-limited per source IP and reason).
pub const EVENT_ID_REQUEST_REJECTED: u32 = 3005;
pub const EVENT_ID_ALERT_TRIGGERED: u32 = 4001;

/// Registers `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\PortWatch`
/// pointing `EventMessageFile` to `exe_path` (which embeds our compiled Win32 MESSAGETABLE).
/// Idempotent; requires Administrator privileges.
pub fn register_event_source_in_registry(exe_path: &Path) -> Result<(), String> {
    let subkey = to_wide_null(&format!(
        r"SYSTEM\CurrentControlSet\Services\EventLog\Application\{EVENT_SOURCE_NAME}"
    ));
    let mut hkey: HANDLE = std::ptr::null_mut();
    let mut disp: DWORD = 0;

    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 || hkey.is_null() {
        return Err(format!("RegCreateKeyExW failed with Win32 code {rc} (requires Administrator)"));
    }

    let path_wide = to_wide_null(&exe_path.to_string_lossy());
    let val_msg_file = to_wide_null("EventMessageFile");
    let rc1 = unsafe {
        RegSetValueExW(
            hkey,
            val_msg_file.as_ptr(),
            0,
            REG_EXPAND_SZ,
            path_wide.as_ptr() as *const u8,
            (path_wide.len() * 2) as DWORD,
        )
    };

    let types_supported: DWORD = 7; // Error | Warning | Information
    let val_types = to_wide_null("TypesSupported");
    let rc2 = unsafe {
        RegSetValueExW(
            hkey,
            val_types.as_ptr(),
            0,
            REG_DWORD,
            (&types_supported as *const DWORD) as *const u8,
            4,
        )
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if rc1 != 0 || rc2 != 0 {
        return Err(format!("RegSetValueExW failed (rc1={rc1}, rc2={rc2})"));
    }
    Ok(())
}

/// Emits a native Windows Event Log record under `Application` / `PortWatch`.
pub fn write_windows_event(severity: &str, event_id: u32, message: &str) -> bool {
    let src = to_wide_null(EVENT_SOURCE_NAME);
    let h = unsafe { RegisterEventSourceW(std::ptr::null(), src.as_ptr()) };
    if h.is_null() {
        return false;
    }

    let wtype = match severity {
        "critical" | "error" => EVENTLOG_ERROR_TYPE,
        "warn" | "warning" => EVENTLOG_WARNING_TYPE,
        _ => EVENTLOG_INFORMATION_TYPE,
    };

    let msg_wide = to_wide_null(message);
    let strings = [msg_wide.as_ptr()];
    let ok = unsafe {
        ReportEventW(
            h,
            wtype,
            0,
            event_id,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        )
    } != FALSE;

    unsafe {
        let _ = DeregisterEventSource(h);
    }
    ok
}

/// Queries `OpenSSH/Operational` using native `wevtapi.dll` for recent `Accepted` logins,
/// stopping early once `EventRecordID <= min_record_id` on incremental refreshes.
pub fn query_recent_openssh_logins(max_events: usize) -> Vec<SshLoginEvent> {
    let channels = ["OpenSSH/Operational", "Microsoft-Windows-OpenSSH/Operational"];
    let query = to_wide_null("*");

    for ch_name in channels {
        let ch_wide = to_wide_null(ch_name);
        let qh = unsafe {
            EvtQuery(
                std::ptr::null_mut(),
                ch_wide.as_ptr(),
                query.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            )
        };
        if qh.is_null() {
            continue;
        }
        let _query_guard = OwnedEvtHandle(qh);

        let mut results = Vec::new();
        let mut batch = [std::ptr::null_mut(); 16];
        let mut scanned = 0usize;

        while scanned < 160 && results.len() < max_events {
            let mut returned: DWORD = 0;
            let ok = unsafe {
                EvtNext(
                    qh,
                    batch.len() as DWORD,
                    batch.as_mut_ptr(),
                    500,
                    0,
                    &mut returned,
                )
            };
            if ok == FALSE || returned == 0 {
                break;
            }

            for &ev_h in &batch[..(returned as usize)] {
                scanned += 1;
                let _ev_guard = OwnedEvtHandle(ev_h);
                if let Some(xml) = render_evt_xml(ev_h) {
                    if let Some(parsed) = parse_openssh_accepted_xml(&xml) {
                        results.push(parsed);
                    }
                }
            }
        }

        if !results.is_empty() {
            return results;
        }
    }

    Vec::new()
}

fn render_evt_xml(ev_h: HANDLE) -> Option<String> {
    let mut used: DWORD = 0;
    let mut props: DWORD = 0;
    let _ = unsafe {
        EvtRender(
            std::ptr::null_mut(),
            ev_h,
            EVT_RENDER_EVENT_XML,
            0,
            std::ptr::null_mut(),
            &mut used,
            &mut props,
        )
    };
    if used == 0 || used > 65536 {
        return None;
    }
    let u16_len = ((used as usize) + 3) / 2;
    let mut buf = vec![0u16; u16_len];
    let ok = unsafe {
        EvtRender(
            std::ptr::null_mut(),
            ev_h,
            EVT_RENDER_EVENT_XML,
            (buf.len() * 2) as DWORD,
            buf.as_mut_ptr() as *mut c_void,
            &mut used,
            &mut props,
        )
    };
    if ok == FALSE {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

fn parse_openssh_accepted_xml(xml: &str) -> Option<SshLoginEvent> {
    // Look for "Accepted <method> for <user> from <ip> port <port>" inside XML payload
    let idx = xml.find("Accepted ")?;
    let tail = &xml[idx + "Accepted ".len()..];
    let end_tail = tail.find('<').unwrap_or(tail.len());
    let msg = &tail[..end_tail];

    // Format: "<method> for <user> from <ip> port <port>..."
    let mut parts = msg.split_whitespace();
    let method = parts.next()?.to_string();
    if parts.next()? != "for" {
        return None;
    }
    let user = parts.next()?.to_string();
    if parts.next()? != "from" {
        return None;
    }
    let ip = parts.next()?.to_string();
    if parts.next()? != "port" {
        return None;
    }
    let port: u16 = parts.next()?.parse().ok()?;

    let record_id = extract_xml_tag_val(xml, "<EventRecordID>", "</EventRecordID>")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let sys_time = extract_xml_attr(xml, "SystemTime='")
        .or_else(|| extract_xml_attr(xml, "SystemTime=\""))
        .unwrap_or_default();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    Some(SshLoginEvent {
        record_id,
        time: sys_time,
        ts_ms: now_ms,
        method,
        user,
        ip,
        port,
    })
}

fn extract_xml_tag_val<'a>(xml: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = xml.find(open)? + open.len();
    let end = xml[start..].find(close)? + start;
    Some(&xml[start..end])
}

fn extract_xml_attr(xml: &str, prefix: &str) -> Option<String> {
    let quote = prefix.chars().last()?;
    let start = xml.find(prefix)? + prefix.len();
    let end = xml[start..].find(quote)? + start;
    Some(xml[start..end].to_string())
}
