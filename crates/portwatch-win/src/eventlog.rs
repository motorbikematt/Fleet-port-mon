use crate::ffi::*;
use portwatch_core::config::{minute_in_window, parse_time_window, SshKeyLabel};
use portwatch_core::jobs::{parse_iso_utc_ms, sanitize_message, JobEventRecord};
use portwatch_core::SshLoginEvent;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::Path;

pub const EVENT_SOURCE_NAME: &str = "PortWatch";

pub const EVENT_ID_SERVICE_LIFECYCLE: u32 = 1001;
/// Agent-to-hub link: pushes started failing (warning) or recovered (information).
pub const EVENT_ID_HUB_LINK: u32 = 1002;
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
    // Public-key logins end with "ssh2: <TYPE> SHA256:<fingerprint>".
    let (key_type, fingerprint) = match (parts.next(), parts.next(), parts.next()) {
        (Some("ssh2:"), Some(kt), Some(fp)) if fp.starts_with("SHA256:") => {
            (Some(kt.to_string()), Some(fp.to_string()))
        }
        _ => (None, None),
    };

    let record_id = extract_xml_tag_val(xml, "<EventRecordID>", "</EventRecordID>")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let sys_time = extract_xml_attr(xml, "SystemTime='")
        .or_else(|| extract_xml_attr(xml, "SystemTime=\""))
        .unwrap_or_default();

    // The login's own time. (Earlier versions stamped the moment the log was read, so every
    // row showed the same, constantly refreshing time.)
    let ts_ms = parse_iso_utc_ms(&sys_time).unwrap_or(0);

    Some(SshLoginEvent {
        record_id,
        time: sys_time,
        ts_ms,
        method,
        user,
        ip,
        port,
        key_type,
        fingerprint,
        key_label: None,
        unexpected: None,
    })
}

/// Checks one login against the `[ssh_keys]` table: sets its label and, when the key has a
/// window or source list the login falls outside, the reason. `local_minute` converts the
/// login's UTC ms to minutes after local midnight; `peer_name` names a Tailscale IP.
pub fn label_ssh_login(
    login: &mut SshLoginEvent,
    keys: &BTreeMap<String, SshKeyLabel>,
    local_minute: &dyn Fn(i64) -> Option<u32>,
    peer_name: &dyn Fn(&str) -> Option<String>,
) {
    let Some(fp) = login.fingerprint.as_deref() else { return };
    let Some(k) = keys.get(fp) else { return };
    login.key_label = Some(k.label.clone());
    let mut why = Vec::new();
    if let Some(w) = k.window.as_deref().and_then(parse_time_window) {
        match local_minute(login.ts_ms) {
            Some(m) if minute_in_window(m, w) => {}
            Some(m) => why.push(format!(
                "at {:02}:{:02}, outside its window {}",
                m / 60,
                m % 60,
                k.window.as_deref().unwrap_or("")
            )),
            None => {}
        }
    }
    if !k.from.is_empty() {
        let name = peer_name(&login.ip);
        let matches = k.from.iter().any(|f| {
            f.eq_ignore_ascii_case(&login.ip)
                || name.as_deref().is_some_and(|n| f.eq_ignore_ascii_case(n))
        });
        if !matches {
            let shown = name.map(|n| format!("{n} ({})", login.ip)).unwrap_or_else(|| login.ip.clone());
            why.push(format!("from {shown}, not {}", k.from.join("/")));
        }
    }
    if !why.is_empty() {
        login.unexpected = Some(why.join("; "));
    }
}

/// Minutes after local midnight for a UTC Unix-ms time, using Windows' own time-zone rules
/// (so daylight-saving changes are handled).
pub fn local_minute_of_day(utc_ms: i64) -> Option<u32> {
    if utc_ms <= 0 {
        return None;
    }
    let days = utc_ms.div_euclid(86_400_000);
    let ms_of_day = utc_ms.rem_euclid(86_400_000);
    let (y, m, d) = civil_from_days(days);
    let utc = SYSTEMTIME {
        wYear: y as u16,
        wMonth: m as u16,
        wDayOfWeek: 0,
        wDay: d as u16,
        wHour: (ms_of_day / 3_600_000) as u16,
        wMinute: (ms_of_day / 60_000 % 60) as u16,
        wSecond: (ms_of_day / 1000 % 60) as u16,
        wMilliseconds: (ms_of_day % 1000) as u16,
    };
    let mut local = utc;
    let ok = unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) };
    (ok != FALSE).then(|| local.wHour as u32 * 60 + local.wMinute as u32)
}

/// (year, month, day) for days since 1970-01-01 (Howard Hinnant's civil_from_days).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// XPath selecting one provider's records, optionally only those after `after_record_id`.
/// `provider` must already be validated (`WatchedJob::validate`): it is inserted verbatim.
fn job_xpath(provider: &str, extra: &str) -> String {
    format!("*[System[Provider[@Name='{provider}']{extra}]]")
}

/// Reads up to `max` of a provider's records, newest first. One call scans the whole log, so
/// it is used only at startup and by the fallback poll, never every collect.
pub fn query_job_events(log: &str, provider: &str, extra: &str, max: usize) -> Vec<JobEventRecord> {
    let ch = to_wide_null(log);
    let q = to_wide_null(&job_xpath(provider, extra));
    let qh = unsafe {
        EvtQuery(
            std::ptr::null_mut(),
            ch.as_ptr(),
            q.as_ptr(),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
        )
    };
    if qh.is_null() {
        return Vec::new();
    }
    let guard = OwnedEvtHandle(qh);
    read_records(guard.0, max, 500).0
}

/// Pulls records from a query or subscription handle until none are left, keeping the
/// newest `max` by record ID. The flag says whether the handle reported "no more items":
/// a subscription only signals again once it has been drained that far.
fn read_records(h: HANDLE, max: usize, timeout_ms: DWORD) -> (Vec<JobEventRecord>, bool) {
    let mut out = Vec::new();
    let mut drained = false;
    let mut batch = [std::ptr::null_mut(); 16];
    for _ in 0..64 {
        let mut returned: DWORD = 0;
        let ok = unsafe { EvtNext(h, batch.len() as DWORD, batch.as_mut_ptr(), timeout_ms, 0, &mut returned) };
        if ok == FALSE || returned == 0 {
            // Read the error before anything else can overwrite it.
            let err = unsafe { GetLastError() };
            drained = err == ERROR_NO_MORE_ITEMS;
            break;
        }
        for &ev in &batch[..returned as usize] {
            let _g = OwnedEvtHandle(ev);
            if let Some(r) = render_evt_xml(ev).and_then(|x| parse_job_event_xml(&x)) {
                out.push(r);
            }
        }
        if out.len() >= max && timeout_ms > 0 {
            break; // a newest-first query: the rest are older
        }
    }
    out.sort_by(|a, b| b.record_id.cmp(&a.record_id));
    out.truncate(max);
    (out, drained)
}

/// How long a signalled drain waits for a record that is not ready yet.
const SIGNALLED_READ_TIMEOUT_MS: DWORD = 200;

/// Live subscription to one provider's new records. Windows sets `signal` when one arrives;
/// checking it is a single non-blocking wait, so an idle job costs nothing per poll.
pub struct JobSubscription {
    // Field order matters: the subscription is closed before its signal event.
    sub: OwnedEvtHandle,
    signal: OwnedHandle,
}

impl JobSubscription {
    pub fn new(log: &str, provider: &str) -> Option<Self> {
        // Created already signalled, as in Microsoft's pull-subscription sample: the service
        // signals again only after the consumer has drained what is pending, so the first
        // `drain` must read once to arm it.
        let signal = OwnedHandle::new(unsafe {
            CreateEventW(std::ptr::null(), TRUE, TRUE, std::ptr::null())
        })?;
        let ch = to_wide_null(log);
        let q = to_wide_null(&job_xpath(provider, ""));
        let sub = unsafe {
            EvtSubscribe(
                std::ptr::null_mut(),
                signal.raw(),
                ch.as_ptr(),
                q.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                EVT_SUBSCRIBE_TO_FUTURE_EVENTS,
            )
        };
        if sub.is_null() {
            return None;
        }
        Some(Self { sub: OwnedEvtHandle(sub), signal })
    }

    /// New records since the last call (empty unless Windows signalled some).
    pub fn drain(&self, max: usize) -> Vec<JobEventRecord> {
        if unsafe { WaitForSingleObject(self.signal.raw(), 0) } != WAIT_OBJECT_0 {
            return Vec::new();
        }
        // Reset before reading, so a record arriving mid-read signals again.
        unsafe {
            let _ = ResetEvent(self.signal.raw());
        }
        // The signal can fire before the record is ready to read, so wait briefly for it.
        // This only runs when a matching event arrived, never on an idle poll.
        let (records, drained) = read_records(self.sub.0, max, SIGNALLED_READ_TIMEOUT_MS);
        if !drained {
            // Not read to the end (timed out or hit the cap): try again next poll instead of
            // waiting for a signal that would never come.
            unsafe {
                let _ = SetEvent(self.signal.raw());
            }
        }
        records
    }
}

/// Parses a rendered event's XML into a job record. The message is the event's insertion
/// strings (`<Data>` elements), which is what `EventLog.WriteEntry` and most scripts write.
pub fn parse_job_event_xml(xml: &str) -> Option<JobEventRecord> {
    let event_id = {
        let start = xml.find("<EventID")?;
        let open_end = xml[start..].find('>')? + start + 1;
        let close = xml[open_end..].find("</EventID>")? + open_end;
        xml[open_end..close].trim().parse::<u32>().ok()?
    };
    let level = extract_xml_tag_val(xml, "<Level>", "</Level>")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(4);
    let record_id = extract_xml_tag_val(xml, "<EventRecordID>", "</EventRecordID>")?
        .trim()
        .parse::<u64>()
        .ok()?;
    let ts_ms = extract_xml_attr(xml, "SystemTime='")
        .or_else(|| extract_xml_attr(xml, "SystemTime=\""))
        .and_then(|t| parse_iso_utc_ms(&t))
        .unwrap_or(0);

    let mut data = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Data") {
        let after = &rest[i + 5..];
        let Some(gt) = after.find('>') else { break };
        if after[..gt].ends_with('/') {
            rest = &after[gt + 1..];
            continue; // <Data/>
        }
        let body = &after[gt + 1..];
        let Some(end) = body.find("</Data>") else { break };
        data.push(xml_unescape(&body[..end]));
        rest = &body[end + 7..];
    }
    Some(JobEventRecord {
        record_id,
        event_id,
        level,
        ts_ms,
        message: sanitize_message(&data.join("\n")),
    })
}

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(semi) = tail.find(';').filter(|&p| p <= 10) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let ch = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    const SSH_XML: &str = "<Event><System><Provider Name='OpenSSH'/><EventID>4</EventID><Level>4</Level>\
<TimeCreated SystemTime='2026-12-14T13:51:13.5162062Z'/><EventRecordID>9071</EventRecordID></System>\
<EventData><Data Name='process'>sshd-session</Data><Data Name='payload'>Accepted publickey for alice from 100.99.98.95 port 49677 ssh2: ED25519 SHA256:RQ6GcLL/SwuGgaKX5uv77uBlcYevgb7v/wKxUrXckKY</Data></EventData></Event>";

    #[test]
    fn ssh_login_has_real_time_and_key() {
        let l = parse_openssh_accepted_xml(SSH_XML).expect("parsed");
        assert_eq!((l.user.as_str(), l.ip.as_str(), l.port, l.record_id), ("alice", "100.99.98.95", 49677, 9071));
        assert_eq!(l.ts_ms, 1_797_256_273_516, "event time, not read time");
        assert_eq!(l.key_type.as_deref(), Some("ED25519"));
        assert_eq!(l.fingerprint.as_deref(), Some("SHA256:RQ6GcLL/SwuGgaKX5uv77uBlcYevgb7v/wKxUrXckKY"));
    }

    #[test]
    fn password_login_has_no_key() {
        let xml = SSH_XML.replace(
            "publickey for alice from 100.99.98.95 port 49677 ssh2: ED25519 SHA256:RQ6GcLL/SwuGgaKX5uv77uBlcYevgb7v/wKxUrXckKY",
            "password for alice from 10.0.0.5 port 50000 ssh2",
        );
        let l = parse_openssh_accepted_xml(&xml).expect("parsed");
        assert_eq!((l.method.as_str(), l.key_type, l.fingerprint), ("password", None, None));
    }

    fn keys() -> BTreeMap<String, SshKeyLabel> {
        BTreeMap::from([(
            "SHA256:job".to_string(),
            SshKeyLabel { label: "agent-state-snapshot".into(), window: Some("02:55-03:30".into()), from: vec!["ExSoInc".into()] },
        )])
    }

    fn login(fp: &str, ip: &str) -> SshLoginEvent {
        let mut l = parse_openssh_accepted_xml(SSH_XML).unwrap();
        l.fingerprint = Some(fp.into());
        l.ip = ip.into();
        l
    }

    #[test]
    fn labels_expected_use_quietly() {
        let mut l = login("SHA256:job", "100.99.98.95");
        label_ssh_login(&mut l, &keys(), &|_| Some(3 * 60 + 1), &|_| Some("ExSoInc".into()));
        assert_eq!((l.key_label.as_deref(), l.unexpected), (Some("agent-state-snapshot"), None));
    }

    #[test]
    fn flags_use_outside_window_and_source() {
        let mut l = login("SHA256:job", "10.10.0.46");
        label_ssh_login(&mut l, &keys(), &|_| Some(14 * 60 + 5), &|_| None);
        let why = l.unexpected.expect("unexpected");
        assert!(why.contains("at 14:05, outside its window 02:55-03:30"), "{why}");
        assert!(why.contains("from 10.10.0.46, not ExSoInc"), "{why}");
    }

    #[test]
    fn unknown_keys_stay_unlabelled() {
        let mut l = login("SHA256:other", "100.99.98.95");
        label_ssh_login(&mut l, &keys(), &|_| Some(0), &|_| None);
        assert_eq!((l.key_label, l.unexpected), (None, None));
    }

    #[test]
    fn job_event_xml_parses_id_level_time_and_message() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
<Provider Name='AgentStateSnapshot'/><EventID Qualifiers='0'>1003</EventID><Level>3</Level>\
<TimeCreated SystemTime='2026-12-14T12:47:38.0000000Z'/><EventRecordID>34001</EventRecordID></System>\
<EventData><Data>Snapshot finished with problems:&#13;\n- PUSH FAILED to origin (git exit 128): ssh: Could not resolve hostname x &amp; y</Data></EventData></Event>";
        let r = parse_job_event_xml(xml).expect("parsed");
        assert_eq!((r.event_id, r.level, r.record_id), (1003, 3, 34001));
        assert_eq!(r.ts_ms, parse_iso_utc_ms("2026-12-14T12:47:38Z").unwrap());
        assert_eq!(
            r.message,
            "Snapshot finished with problems:\n- PUSH FAILED to origin (git exit 128): ssh: Could not resolve hostname x & y"
        );
    }

    #[test]
    fn civil_dates_round_trip() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(20_801), (2026, 12, 14));
    }

    #[test]
    fn xml_entities() {
        assert_eq!(xml_unescape("a &lt;b&gt; &amp;&#65;&#x42; & z &bogus;"), "a <b> &AB & z &bogus;");
    }
}
