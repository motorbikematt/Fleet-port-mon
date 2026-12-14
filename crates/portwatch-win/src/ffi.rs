#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use std::ffi::c_void;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type WORD = u16;
pub type ULONG = u32;
pub type NTSTATUS = i32;

pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;

pub const AF_INET: ULONG = 2;
pub const AF_INET6: ULONG = 23;

pub const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
pub const UDP_TABLE_OWNER_PID: i32 = 1;
// *_OWNER_MODULE classes add liCreateTimestamp (FILETIME of the bind) to each row,
// and for UDP a SpecificPortBind flag (app chose the port vs OS-assigned ephemeral).
pub const TCP_TABLE_OWNER_MODULE_ALL: i32 = 8;
pub const UDP_TABLE_OWNER_MODULE: i32 = 2;
pub const TCPIP_OWNING_MODULE_SIZE: usize = 16;

pub const ERROR_MORE_DATA: DWORD = 234;
pub const SC_MANAGER_ENUMERATE_SERVICE: DWORD = 0x0004;
pub const SC_ENUM_PROCESS_INFO: i32 = 0;
pub const SERVICE_WIN32: DWORD = 0x0000_0030;
pub const SERVICE_ACTIVE: DWORD = 0x0000_0001;

pub const ERROR_SUCCESS: DWORD = 0;
pub const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
pub const ERROR_ALREADY_EXISTS: DWORD = 183;
pub const ERROR_NO_MORE_ITEMS: DWORD = 259;

pub const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = -1073741820; // 0xC0000004
pub const SYSTEM_PROCESS_INFORMATION_CLASS: ULONG = 5;
pub const PROCESS_COMMAND_LINE_INFORMATION: ULONG = 60;

pub const PROCESS_TERMINATE: DWORD = 0x0001;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
pub const SYNCHRONIZE: DWORD = 0x0010_0000;
pub const STILL_ACTIVE: DWORD = 259;

pub const TOKEN_QUERY: DWORD = 0x0008;
pub const TOKEN_USER_CLASS: i32 = 1;

pub const CTRL_BREAK_EVENT: DWORD = 1;

pub const EVENTLOG_SUCCESS: WORD = 0x0000;
pub const EVENTLOG_ERROR_TYPE: WORD = 0x0001;
pub const EVENTLOG_WARNING_TYPE: WORD = 0x0002;
pub const EVENTLOG_INFORMATION_TYPE: WORD = 0x0004;

pub const HKEY_LOCAL_MACHINE: HANDLE = (-2147483646i64) as usize as HANDLE; // 0x80000002
pub const KEY_WRITE: DWORD = 0x20006;
pub const REG_EXPAND_SZ: DWORD = 2;
pub const REG_DWORD: DWORD = 4;

pub const EVT_QUERY_CHANNEL_PATH: DWORD = 0x1;
pub const EVT_QUERY_REVERSE_DIRECTION: DWORD = 0x200;
pub const EVT_RENDER_EVENT_XML: DWORD = 1;

// ETW constants
pub const PROCESS_TRACE_MODE_REAL_TIME: DWORD = 0x0000_0100;
pub const PROCESS_TRACE_MODE_EVENT_RECORD: DWORD = 0x1000_0000;
pub const WNODE_FLAG_TRACED_GUID: DWORD = 0x0002_0000;
pub const EVENT_TRACE_REAL_TIME_MODE: DWORD = 0x0000_0100;
pub const EVENT_TRACE_CONTROL_STOP: DWORD = 1;
pub const EVENT_CONTROL_CODE_ENABLE_PROVIDER: ULONG = 1;
pub const TRACE_LEVEL_INFORMATION: u8 = 4;
pub const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;

pub struct OwnedHandle(pub HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn new(h: HANDLE) -> Option<Self> {
        if h.is_null() || h == (-1isize) as HANDLE {
            None
        } else {
            Some(Self(h))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != (-1isize) as HANDLE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub struct OwnedEvtHandle(pub HANDLE);

// Event Log handles are not tied to the thread that opened them.
unsafe impl Send for OwnedEvtHandle {}

impl Drop for OwnedEvtHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GUID {
    pub Data1: u32,
    pub Data2: u16,
    pub Data3: u16,
    pub Data4: [u8; 8],
}

// Microsoft-Windows-Kernel-Process: {22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}
pub const GUID_KERNEL_PROCESS: GUID = GUID {
    Data1: 0x22fb2cd6,
    Data2: 0x0e7b,
    Data3: 0x422b,
    Data4: [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16],
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}

impl FILETIME {
    pub fn to_u64(self) -> u64 {
        ((self.dwHighDateTime as u64) << 32) | (self.dwLowDateTime as u64)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNICODE_STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW_OWNER_PID {
    pub dwState: DWORD,
    pub dwLocalAddr: DWORD,
    pub dwLocalPort: DWORD,
    pub dwRemoteAddr: DWORD,
    pub dwRemotePort: DWORD,
    pub dwOwningPid: DWORD,
}

/// Plain IPv4 TCP row, as `SetTcpEntry` takes it. Addresses and ports in network byte order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW {
    pub dwState: DWORD,
    pub dwLocalAddr: DWORD,
    pub dwLocalPort: DWORD,
    pub dwRemoteAddr: DWORD,
    pub dwRemotePort: DWORD,
}

/// `dwState` value that tells `SetTcpEntry` to drop the connection (sends RST to the peer).
pub const MIB_TCP_STATE_DELETE_TCB: DWORD = 12;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCP6ROW_OWNER_PID {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: DWORD,
    pub dwLocalPort: DWORD,
    pub ucRemoteAddr: [u8; 16],
    pub dwRemoteScopeId: DWORD,
    pub dwRemotePort: DWORD,
    pub dwState: DWORD,
    pub dwOwningPid: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDPROW_OWNER_PID {
    pub dwLocalAddr: DWORD,
    pub dwLocalPort: DWORD,
    pub dwOwningPid: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDP6ROW_OWNER_PID {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: DWORD,
    pub dwLocalPort: DWORD,
    pub dwOwningPid: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW_OWNER_MODULE {
    pub dwState: DWORD,
    pub dwLocalAddr: DWORD,
    pub dwLocalPort: DWORD,
    pub dwRemoteAddr: DWORD,
    pub dwRemotePort: DWORD,
    pub dwOwningPid: DWORD,
    pub liCreateTimestamp: i64,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCP6ROW_OWNER_MODULE {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: DWORD,
    pub dwLocalPort: DWORD,
    pub ucRemoteAddr: [u8; 16],
    pub dwRemoteScopeId: DWORD,
    pub dwRemotePort: DWORD,
    pub dwState: DWORD,
    pub dwOwningPid: DWORD,
    pub liCreateTimestamp: i64,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDPROW_OWNER_MODULE {
    pub dwLocalAddr: DWORD,
    pub dwLocalPort: DWORD,
    pub dwOwningPid: DWORD,
    pub liCreateTimestamp: i64,
    /// Bit 0 = SpecificPortBind.
    pub dwFlags: i32,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDP6ROW_OWNER_MODULE {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: DWORD,
    pub dwLocalPort: DWORD,
    pub dwOwningPid: DWORD,
    pub liCreateTimestamp: i64,
    /// Bit 0 = SpecificPortBind.
    pub dwFlags: i32,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SERVICE_STATUS_PROCESS {
    pub dwServiceType: DWORD,
    pub dwCurrentState: DWORD,
    pub dwControlsAccepted: DWORD,
    pub dwWin32ExitCode: DWORD,
    pub dwServiceSpecificExitCode: DWORD,
    pub dwCheckPoint: DWORD,
    pub dwWaitHint: DWORD,
    pub dwProcessId: DWORD,
    pub dwServiceFlags: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ENUM_SERVICE_STATUS_PROCESSW {
    pub lpServiceName: *mut u16,
    pub lpDisplayName: *mut u16,
    pub ServiceStatusProcess: SERVICE_STATUS_PROCESS,
}

#[repr(C)]
pub struct SYSTEM_PROCESS_INFORMATION {
    pub NextEntryOffset: ULONG,
    pub NumberOfThreads: ULONG,
    pub WorkingSetPrivateSize: i64,
    pub HardFaultCount: ULONG,
    pub NumberOfThreadsHighWatermark: ULONG,
    pub CycleTime: u64,
    pub CreateTime: i64,
    pub UserTime: i64,
    pub KernelTime: i64,
    pub ImageName: UNICODE_STRING,
    pub BasePriority: i32,
    pub UniqueProcessId: usize,
    pub InheritedFromUniqueProcessId: usize,
    pub HandleCount: ULONG,
    pub SessionId: ULONG,
    pub UniqueProcessKey: usize,
    pub PeakVirtualSize: usize,
    pub VirtualSize: usize,
    pub PageFaultCount: ULONG,
    pub PeakWorkingSetSize: usize,
    pub WorkingSetSize: usize,
}

#[repr(C)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: *mut c_void,
    pub Attributes: DWORD,
}

#[repr(C)]
pub struct TOKEN_USER {
    pub User: SID_AND_ATTRIBUTES,
}

#[repr(C)]
pub struct MEMORYSTATUSEX {
    pub dwLength: DWORD,
    pub dwMemoryLoad: DWORD,
    pub ullTotalPhys: u64,
    pub ullAvailPhys: u64,
    pub ullTotalPageFile: u64,
    pub ullAvailPageFile: u64,
    pub ullTotalVirtual: u64,
    pub ullAvailVirtual: u64,
    pub ullAvailExtendedVirtual: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNODE_HEADER {
    pub BufferSize: ULONG,
    pub ProviderId: ULONG,
    pub HistoricalContext: u64,
    pub TimeStamp: i64,
    pub Guid: GUID,
    pub ClientContext: ULONG,
    pub Flags: ULONG,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_TRACE_PROPERTIES {
    pub Wnode: WNODE_HEADER,
    pub BufferSize: ULONG,
    pub MinimumBuffers: ULONG,
    pub MaximumBuffers: ULONG,
    pub MaximumFileSize: ULONG,
    pub LogFileMode: ULONG,
    pub FlushTimer: ULONG,
    pub EnableFlags: ULONG,
    pub AgeLimit: i32,
    pub NumberOfBuffers: ULONG,
    pub FreeBuffers: ULONG,
    pub EventsLost: ULONG,
    pub BuffersWritten: ULONG,
    pub LogBuffersLost: ULONG,
    pub RealTimeBuffersLost: ULONG,
    pub LoggerThreadId: HANDLE,
    pub LogFileNameOffset: ULONG,
    pub LoggerNameOffset: ULONG,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_DESCRIPTOR {
    pub Id: u16,
    pub Version: u8,
    pub Channel: u8,
    pub Level: u8,
    pub Opcode: u8,
    pub Task: u16,
    pub Keyword: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_HEADER {
    pub Size: u16,
    pub HeaderType: u16,
    pub Flags: u16,
    pub EventProperty: u16,
    pub ThreadId: u32,
    pub ProcessId: u32,
    pub TimeStamp: i64,
    pub ProviderId: GUID,
    pub EventDescriptor: EVENT_DESCRIPTOR,
    pub KernelTime: u32,
    pub UserTime: u32,
    pub ActivityId: GUID,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_BUFFER_CONTEXT {
    pub ProcessorIndex: u16,
    pub LoggerId: u16,
}

#[repr(C)]
pub struct EVENT_RECORD {
    pub EventHeader: EVENT_HEADER,
    pub BufferContext: ETW_BUFFER_CONTEXT,
    pub ExtendedDataCount: u16,
    pub UserDataLength: u16,
    pub ExtendedData: *mut c_void,
    pub UserData: *mut c_void,
    pub UserContext: *mut c_void,
}

pub type PEVENT_RECORD_CALLBACK = Option<unsafe extern "system" fn(*mut EVENT_RECORD)>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEMTIME {
    pub wYear: WORD,
    pub wMonth: WORD,
    pub wDayOfWeek: WORD,
    pub wDay: WORD,
    pub wHour: WORD,
    pub wMinute: WORD,
    pub wSecond: WORD,
    pub wMilliseconds: WORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TIME_ZONE_INFORMATION {
    pub Bias: i32,
    pub StandardName: [u16; 32],
    pub StandardDate: SYSTEMTIME,
    pub StandardBias: i32,
    pub DaylightName: [u16; 32],
    pub DaylightDate: SYSTEMTIME,
    pub DaylightBias: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TRACE_LOGFILE_HEADER {
    pub BufferSize: ULONG,
    pub Version: ULONG,
    pub ProviderVersion: ULONG,
    pub NumberOfProcessors: ULONG,
    pub EndTime: i64,
    pub TimerResolution: ULONG,
    pub MaximumFileSize: ULONG,
    pub LogFileMode: ULONG,
    pub BuffersWritten: ULONG,
    pub StartBuffers: ULONG,
    pub PointerSize: ULONG,
    pub EventsLost: ULONG,
    pub CpuSpeedInMHz: ULONG,
    pub LoggerName: *mut u16,
    pub LogFileName: *mut u16,
    pub TimeZone: TIME_ZONE_INFORMATION,
    pub BootTime: i64,
    pub PerfFreq: i64,
    pub StartTime: i64,
    pub ReservedFlags: ULONG,
    pub BuffersLost: ULONG,
}

#[repr(C)]
pub struct EVENT_TRACE_LOGFILEW {
    pub LogFileName: *mut u16,
    pub LoggerName: *mut u16,
    pub CurrentTime: i64,
    pub BuffersRead: ULONG,
    pub ProcessTraceMode: DWORD,
    pub CurrentEvent: [u8; 104], // EVENT_TRACE union placeholder (unused when EVENT_RECORD mode is set)
    pub LogfileHeader: TRACE_LOGFILE_HEADER,
    pub BufferCallback: *const c_void,
    pub BufferSize: ULONG,
    pub Filled: ULONG,
    pub EventsLost: ULONG,
    pub EventRecordCallback: PEVENT_RECORD_CALLBACK,
    pub IsKernelTrace: ULONG,
    pub Context: *mut c_void,
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut DWORD,
        bOrder: BOOL,
        ulAf: ULONG,
        TableClass: i32,
        Reserved: ULONG,
    ) -> DWORD;

    pub fn GetExtendedUdpTable(
        pUdpTable: *mut c_void,
        pdwSize: *mut DWORD,
        bOrder: BOOL,
        ulAf: ULONG,
        TableClass: i32,
        Reserved: ULONG,
    ) -> DWORD;

    pub fn SetTcpEntry(pTcpRow: *const MIB_TCPROW) -> DWORD;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQuerySystemInformation(
        SystemInformationClass: ULONG,
        SystemInformation: *mut c_void,
        SystemInformationLength: ULONG,
        ReturnLength: *mut ULONG,
    ) -> NTSTATUS;

    pub fn NtQueryInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: ULONG,
        ProcessInformation: *mut c_void,
        ProcessInformationLength: ULONG,
        ReturnLength: *mut ULONG,
    ) -> NTSTATUS;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: DWORD,
        lpExeName: *mut u16,
        lpdwSize: *mut DWORD,
    ) -> BOOL;
    pub fn GetProcessTimes(
        hProcess: HANDLE,
        lpCreationTime: *mut FILETIME,
        lpExitTime: *mut FILETIME,
        lpKernelTime: *mut FILETIME,
        lpUserTime: *mut FILETIME,
    ) -> BOOL;
    pub fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut DWORD) -> BOOL;
    pub fn TerminateProcess(hProcess: HANDLE, uExitCode: u32) -> BOOL;
    pub fn GlobalMemoryStatusEx(lpBuffer: *mut MEMORYSTATUSEX) -> BOOL;
    pub fn GetTickCount64() -> u64;
    pub fn FreeConsole() -> BOOL;
    pub fn AttachConsole(dwProcessId: DWORD) -> BOOL;
    pub fn SetConsoleCtrlHandler(HandlerRoutine: *const c_void, Add: BOOL) -> BOOL;
    pub fn GenerateConsoleCtrlEvent(dwCtrlEvent: DWORD, dwProcessGroupId: DWORD) -> BOOL;
    pub fn GetLastError() -> DWORD;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(
        ProcessHandle: HANDLE,
        DesiredAccess: DWORD,
        TokenHandle: *mut HANDLE,
    ) -> BOOL;
    pub fn GetTokenInformation(
        TokenHandle: HANDLE,
        TokenInformationClass: i32,
        TokenInformation: *mut c_void,
        TokenInformationLength: DWORD,
        ReturnLength: *mut DWORD,
    ) -> BOOL;
    pub fn LookupAccountSidW(
        lpSystemName: *const u16,
        Sid: *mut c_void,
        Name: *mut u16,
        cchName: *mut DWORD,
        ReferencedDomainName: *mut u16,
        cchReferencedDomainName: *mut DWORD,
        peUse: *mut i32,
    ) -> BOOL;

    pub fn RegisterEventSourceW(lpUNCServerName: *const u16, lpSourceName: *const u16) -> HANDLE;
    pub fn DeregisterEventSource(hEventLog: HANDLE) -> BOOL;
    pub fn ReportEventW(
        hEventLog: HANDLE,
        wType: WORD,
        wCategory: WORD,
        dwEventID: DWORD,
        lpUserSid: *mut c_void,
        wNumStrings: WORD,
        dwDataSize: DWORD,
        lpStrings: *const *const u16,
        lpRawData: *const c_void,
    ) -> BOOL;

    pub fn RegCreateKeyExW(
        hKey: HANDLE,
        lpSubKey: *const u16,
        Reserved: DWORD,
        lpClass: *const u16,
        dwOptions: DWORD,
        samDesired: DWORD,
        lpSecurityAttributes: *const c_void,
        phkResult: *mut HANDLE,
        lpdwDisposition: *mut DWORD,
    ) -> i32;
    pub fn RegSetValueExW(
        hKey: HANDLE,
        lpValueName: *const u16,
        Reserved: DWORD,
        dwType: DWORD,
        lpData: *const u8,
        cbData: DWORD,
    ) -> i32;
    pub fn RegCloseKey(hKey: HANDLE) -> i32;

    pub fn OpenSCManagerW(lpMachineName: *const u16, lpDatabaseName: *const u16, dwDesiredAccess: DWORD) -> HANDLE;
    pub fn CloseServiceHandle(hSCObject: HANDLE) -> BOOL;
    pub fn EnumServicesStatusExW(
        hSCManager: HANDLE,
        InfoLevel: i32,
        dwServiceType: DWORD,
        dwServiceState: DWORD,
        lpServices: *mut u8,
        cbBufSize: DWORD,
        pcbBytesNeeded: *mut DWORD,
        lpServicesReturned: *mut DWORD,
        lpResumeHandle: *mut DWORD,
        pszGroupName: *const u16,
    ) -> BOOL;

    pub fn StartTraceW(
        TraceHandle: *mut u64,
        InstanceName: *const u16,
        Properties: *mut EVENT_TRACE_PROPERTIES,
    ) -> ULONG;
    pub fn ControlTraceW(
        TraceHandle: u64,
        InstanceName: *const u16,
        Properties: *mut EVENT_TRACE_PROPERTIES,
        ControlCode: ULONG,
    ) -> ULONG;
    pub fn EnableTraceEx2(
        TraceHandle: u64,
        ProviderId: *const GUID,
        ControlCode: ULONG,
        Level: u8,
        MatchAnyKeyword: u64,
        MatchAllKeyword: u64,
        Timeout: ULONG,
        EnableParameters: *const c_void,
    ) -> ULONG;
    pub fn OpenTraceW(Logfile: *mut EVENT_TRACE_LOGFILEW) -> u64;
    pub fn ProcessTrace(
        HandleArray: *const u64,
        HandleCount: ULONG,
        StartTime: *const FILETIME,
        EndTime: *const FILETIME,
    ) -> ULONG;
    pub fn CloseTrace(TraceHandle: u64) -> ULONG;
}

#[link(name = "wevtapi")]
extern "system" {
    pub fn EvtQuery(
        Session: HANDLE,
        Path: *const u16,
        Query: *const u16,
        Flags: DWORD,
    ) -> HANDLE;
    pub fn EvtNext(
        ResultSet: HANDLE,
        EventsSize: DWORD,
        Events: *mut HANDLE,
        Timeout: DWORD,
        Flags: DWORD,
        Returned: *mut DWORD,
    ) -> BOOL;
    pub fn EvtRender(
        Context: HANDLE,
        Fragment: HANDLE,
        Flags: DWORD,
        BufferSize: DWORD,
        Buffer: *mut c_void,
        BufferUsed: *mut DWORD,
        PropertyCount: *mut DWORD,
    ) -> BOOL;
    pub fn EvtClose(Object: HANDLE) -> BOOL;
    /// With a `SignalEvent` and no callback: Windows sets the event whenever a new record
    /// matches `Query`; the caller drains them with `EvtNext` on the returned handle.
    pub fn EvtSubscribe(
        Session: HANDLE,
        SignalEvent: HANDLE,
        ChannelPath: *const u16,
        Query: *const u16,
        Bookmark: HANDLE,
        Context: *mut c_void,
        Callback: *const c_void,
        Flags: DWORD,
    ) -> HANDLE;
}

pub const EVT_SUBSCRIBE_TO_FUTURE_EVENTS: DWORD = 1;
pub const WAIT_OBJECT_0: DWORD = 0;

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateEventW(
        lpEventAttributes: *const c_void,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: *const u16,
    ) -> HANDLE;
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) -> DWORD;
    pub fn ResetEvent(hEvent: HANDLE) -> BOOL;
    pub fn SetEvent(hEvent: HANDLE) -> BOOL;
    pub fn SystemTimeToTzSpecificLocalTime(
        lpTimeZoneInformation: *const TIME_ZONE_INFORMATION,
        lpUniversalTime: *const SYSTEMTIME,
        lpLocalTime: *mut SYSTEMTIME,
    ) -> BOOL;
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub unsafe fn unicode_string_to_string(us: &UNICODE_STRING) -> String {
    if us.Buffer.is_null() || us.Length == 0 {
        return String::new();
    }
    let char_len = (us.Length / 2) as usize;
    let slice = std::slice::from_raw_parts(us.Buffer, char_len);
    String::from_utf16_lossy(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn verify_win32_struct_sizes() {
        assert_eq!(size_of::<MIB_TCPROW_OWNER_PID>(), 24);
        assert_eq!(size_of::<MIB_TCP6ROW_OWNER_PID>(), 56);
        assert_eq!(size_of::<MIB_UDPROW_OWNER_PID>(), 12);
        assert_eq!(size_of::<MIB_UDP6ROW_OWNER_PID>(), 28);
        // Sizes per iphlpapi headers (x64): module rows carry an 8-byte-aligned timestamp.
        assert_eq!(size_of::<MIB_TCPROW_OWNER_MODULE>(), 160);
        assert_eq!(size_of::<MIB_TCP6ROW_OWNER_MODULE>(), 192);
        assert_eq!(size_of::<MIB_UDPROW_OWNER_MODULE>(), 160);
        assert_eq!(size_of::<MIB_UDP6ROW_OWNER_MODULE>(), 176);
        assert_eq!(size_of::<ENUM_SERVICE_STATUS_PROCESSW>(), 56);
    }
}
