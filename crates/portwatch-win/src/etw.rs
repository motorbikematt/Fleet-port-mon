use crate::ffi::*;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

const SESSION_NAME: &str = "PortWatchKernelProc";

static ETW_EVENT_COUNTER: AtomicU64 = AtomicU64::new(0);

unsafe extern "system" fn etw_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let id = (*record).EventHeader.EventDescriptor.Id;
    // Event ID 1 = ProcessStart, Event ID 2 = ProcessStop in Microsoft-Windows-Kernel-Process
    if id == 1 || id == 2 {
        ETW_EVENT_COUNTER.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct EtwProcessWatcher {
    active: Arc<AtomicBool>,
    trace_handle: u64,
    consumer_handle: u64,
    worker: Option<JoinHandle<()>>,
}

impl EtwProcessWatcher {
    /// Starts a lightweight real-time ETW consumer subscribed ONLY to
    /// `Microsoft-Windows-Kernel-Process` (`WINEVENT_KEYWORD_PROCESS`).
    /// Automatically reaps any stale orphaned trace session from a prior crash first.
    /// Gracefully returns an inactive watcher if running without Administrator privileges.
    pub fn start_if_permitted() -> Self {
        stop_stale_session();

        let mut props_buf = make_trace_properties_buffer();
        let name_wide = to_wide_null(SESSION_NAME);
        let mut session_handle: u64 = 0;

        let rc = unsafe {
            StartTraceW(
                &mut session_handle,
                name_wide.as_ptr(),
                props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            )
        };
        if rc != ERROR_SUCCESS {
            return Self {
                active: Arc::new(AtomicBool::new(false)),
                trace_handle: 0,
                consumer_handle: 0,
                worker: None,
            };
        }

        let en_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &GUID_KERNEL_PROCESS,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                WINEVENT_KEYWORD_PROCESS,
                0,
                0,
                std::ptr::null(),
            )
        };
        if en_rc != ERROR_SUCCESS {
            stop_stale_session();
            return Self {
                active: Arc::new(AtomicBool::new(false)),
                trace_handle: 0,
                consumer_handle: 0,
                worker: None,
            };
        }

        let mut logger_name = to_wide_null(SESSION_NAME);
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
        logfile.LoggerName = logger_name.as_mut_ptr();
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.EventRecordCallback = Some(etw_record_callback);

        let open_handle = unsafe { OpenTraceW(&mut logfile) };
        if open_handle == u64::MAX || open_handle == 0xFFFF_FFFF {
            stop_stale_session();
            return Self {
                active: Arc::new(AtomicBool::new(false)),
                trace_handle: 0,
                consumer_handle: 0,
                worker: None,
            };
        }

        let active = Arc::new(AtomicBool::new(true));
        let active_clone = Arc::clone(&active);

        let worker = thread::Builder::new()
            .name("pw-etw-proc".to_string())
            .spawn(move || {
                let handles = [open_handle];
                let _ = unsafe { ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null()) };
                active_clone.store(false, Ordering::Relaxed);
                let _ = unsafe { CloseTrace(open_handle) };
            })
            .ok();

        Self {
            active,
            trace_handle: session_handle,
            consumer_handle: open_handle,
            worker,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn event_counter(&self) -> u64 {
        ETW_EVENT_COUNTER.load(Ordering::Relaxed)
    }

    pub fn stop(&mut self) {
        if self.consumer_handle != 0 && self.consumer_handle != u64::MAX {
            unsafe {
                let _ = CloseTrace(self.consumer_handle);
            }
            self.consumer_handle = 0;
        }
        if self.trace_handle != 0 {
            stop_stale_session();
            self.trace_handle = 0;
        }
        self.active.store(false, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for EtwProcessWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn make_trace_properties_buffer() -> Vec<u8> {
    let name_bytes = (SESSION_NAME.encode_utf16().count() + 1) * 2;
    let base_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = base_size + name_bytes + 64;
    let mut buf = vec![0u8; total_size];

    let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total_size as ULONG;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC clock
    props.BufferSize = 16; // 16 KB small buffers (low memory footprint)
    props.MinimumBuffers = 2;
    props.MaximumBuffers = 8;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.FlushTimer = 1;
    props.LoggerNameOffset = base_size as ULONG;
    buf
}

pub fn stop_stale_session() {
    let mut props_buf = make_trace_properties_buffer();
    let name_wide = to_wide_null(SESSION_NAME);
    unsafe {
        let _ = ControlTraceW(
            0,
            name_wide.as_ptr(),
            props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}
