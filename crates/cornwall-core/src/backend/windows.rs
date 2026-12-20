//! Windows backend: ETW Microsoft-Windows-Kernel-Network.
//!
//! The kernel reports one event per send or receive, with the payload
//! `PID` and `size`. The callback adds the size to [`Counters`]
//! (increment mode). The `UserTrace` lives on its own thread and stops
//! when the source is dropped, so the source stays `Send + Sync`.

use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, UserTrace};
use ferrisetw::EventRecord;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

use super::{Counters, NullSource, TrafficSource};
use crate::model::Capabilities;

const SESSION_NAME: &str = "Cornwall-KernelNetwork";
const PROVIDER_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
/// KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6
/// (`logman query providers Microsoft-Windows-Kernel-Network`).
const KEYWORDS: u64 = 0x10 | 0x20;
const SEND_IDS: [u16; 4] = [10, 26, 42, 58];
const RECV_IDS: [u16; 4] = [11, 27, 43, 59];
const START_TIMEOUT: Duration = Duration::from_secs(10);

const NOTE_SHAPING: &str = "Cornwall can limit the upload speed of an app. Windows cannot \
     limit the download speed of an app without a driver, so Cornwall does not do that.";
const NOTE_FIREWALL_NEEDS_ADMIN: &str =
    "Blocking apps and upload limits are off, because they need administrator rights.";
const NOTE_ETW_NEEDS_ADMIN: &str = "Traffic per app is off, because Cornwall is not running as \
     administrator. Windows lets only administrators (and members of the \"Performance Log Users\" \
     group) read network events. Total speeds still work. Restart Cornwall as administrator to \
     see traffic per app.";

const NOTE_OTHER_INSTANCE: &str = "Traffic per app is off, because another copy of Cornwall \
     is already running and reading network events. Close the other copy, then restart this \
     one. Total speeds still work.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Send,
    Recv,
}

fn direction(event_id: u16) -> Option<Direction> {
    if SEND_IDS.contains(&event_id) {
        Some(Direction::Send)
    } else if RECV_IDS.contains(&event_id) {
        Some(Direction::Recv)
    } else {
        None
    }
}

/// 100 ns intervals from 1601-01-01 (FILETIME epoch) to 1970-01-01.
const FILETIME_UNIX_OFFSET: i64 = 116_444_736_000_000_000;

/// Converts an ETW event time to Unix milliseconds. The session does not
/// use PROCESS_TRACE_MODE_RAW_TIMESTAMP, so the event time is system time
/// as a FILETIME (100 ns units since 1601).
fn filetime_to_unix_ms(filetime: i64) -> i64 {
    (filetime - FILETIME_UNIX_OFFSET).div_euclid(10_000)
}

fn on_event(counters: &Counters, rec: &EventRecord, loc: &SchemaLocator) {
    // Check the ID first: the schema lookup is the expensive part.
    let Some(dir) = direction(rec.event_id()) else {
        return;
    };
    let Ok(schema) = loc.event_schema(rec) else {
        return;
    };
    let parser = Parser::create(rec, &schema);
    // Use the payload PID. The header PID is often System.
    let (Ok(pid), Ok(size)) = (
        parser.try_parse::<u32>("PID"),
        parser.try_parse::<u32>("size"),
    ) else {
        return;
    };
    // Record the bytes at the time the event happened, not when ETW
    // delivered it (see `Counters::add_at`).
    let at = filetime_to_unix_ms(rec.raw_timestamp());
    match dir {
        Direction::Send => counters.add_at(pid, 0, u64::from(size), at),
        Direction::Recv => counters.add_at(pid, u64::from(size), 0, at),
    }
}

/// Machine-wide name that marks "a Cornwall process owns the ETW session".
const INSTANCE_MUTEX: &str = "Global\\Cornwall-KernelNetwork";

/// A named mutex handle, held while this process owns the ETW session.
/// The OS closes it when the process ends, also after a crash.
struct InstanceGuard(usize);

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateMutexW and is closed only here.
        unsafe { CloseHandle(self.0 as HANDLE) };
    }
}

enum Claim {
    /// This process is the only owner.
    Owned(InstanceGuard),
    /// Another Cornwall process owns the session.
    TakenByOther,
    /// The mutex could not be made; go on as if there were no guard.
    Unknown,
}

/// `elevated`: an administrator may create `Global\` objects, so for one an
/// "access denied" means that another user's Cornwall made the mutex. A
/// standard user gets "access denied" for the `Global\` name itself.
fn claim_session(mutex_name: &str, elevated: bool) -> Claim {
    let name: Vec<u16> = mutex_name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the
    // call; null security attributes are allowed.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    // SAFETY: no preconditions; read right after the call it describes.
    let err = unsafe { GetLastError() };
    if handle.is_null() {
        return if elevated && err == ERROR_ACCESS_DENIED {
            Claim::TakenByOther
        } else {
            Claim::Unknown
        };
    }
    let guard = InstanceGuard(handle as usize);
    if err == ERROR_ALREADY_EXISTS {
        return Claim::TakenByOther;
    }
    Claim::Owned(guard)
}

#[derive(Debug)]
enum StartError {
    OtherInstance,
    Failed(String),
}

/// Owns the thread that owns the `UserTrace`.
struct EtwSession {
    stop_tx: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    // Dropped after `Drop::drop` has stopped the trace.
    _guard: Option<InstanceGuard>,
}

impl EtwSession {
    fn start(counters: Arc<Counters>, elevated: bool) -> Result<Self, StartError> {
        // Stopping the session by name below would end the session of a
        // Cornwall that is already running, so claim it first.
        let guard = match claim_session(INSTANCE_MUTEX, elevated) {
            Claim::Owned(g) => Some(g),
            Claim::TakenByOther => return Err(StartError::OtherInstance),
            Claim::Unknown => None,
        };
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let thread = thread::Builder::new()
            .name("cornwall-etw".into())
            .spawn(move || {
                // A crash can leave our old session running. Its name would
                // then be taken, and the new start would fail.
                let _ = stop_trace_by_name(SESSION_NAME);

                let provider = Provider::by_guid(PROVIDER_GUID)
                    .any(KEYWORDS)
                    .add_callback(move |rec: &EventRecord, loc: &SchemaLocator| {
                        on_event(&counters, rec, loc)
                    })
                    .build();
                let trace = match UserTrace::new()
                    .named(SESSION_NAME.to_string())
                    .enable(provider)
                    .start_and_process()
                {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("{e:?}")));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                // Wait for a stop message, or for the sender to be dropped.
                let _ = stop_rx.recv();
                let _ = trace.stop();
            })
            .map_err(|e| StartError::Failed(format!("could not start a thread: {e}")))?;

        let session = Self {
            stop_tx: Some(stop_tx),
            thread: Some(thread),
            _guard: guard,
        };
        match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(())) => Ok(session),
            Ok(Err(e)) => Err(StartError::Failed(e)),
            // Dropping `session` here stops the thread if it starts late.
            Err(_) => Err(StartError::Failed(
                "the session did not start within 10 seconds".into(),
            )),
        }
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        drop(self.stop_tx.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct WindowsSource {
    caps: Capabilities,
    counters: Arc<Counters>,
    _session: EtwSession,
}

impl TrafficSource for WindowsSource {
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }
    fn counters(&self) -> Arc<Counters> {
        Arc::clone(&self.counters)
    }
}

pub fn start() -> Box<dyn TrafficSource> {
    let elevated = is_elevated::is_elevated();
    let mut caps = Capabilities {
        platform: "windows".into(),
        elevated,
        per_app_traffic: false,
        firewall: elevated,
        shaping: elevated,
        notes: Vec::new(),
        info: Vec::new(),
        rules_user: None,
    };

    let counters = Counters::new();
    counters.mark_timed();
    let result = EtwSession::start(Arc::clone(&counters), elevated);

    match &result {
        Ok(_) => caps.per_app_traffic = true,
        Err(StartError::OtherInstance) => caps.notes.push(NOTE_OTHER_INSTANCE.into()),
        Err(_) if !elevated => caps.notes.push(NOTE_ETW_NEEDS_ADMIN.into()),
        Err(StartError::Failed(e)) => caps.notes.push(format!(
            "Traffic per app is off, because Windows could not start the network event \
             session ({e}). Total speeds still work."
        )),
    }
    if !elevated {
        caps.notes.push(NOTE_FIREWALL_NEEDS_ADMIN.into());
    }
    caps.info.push(NOTE_SHAPING.into());

    match result {
        Ok(session) => Box::new(WindowsSource {
            caps,
            counters,
            _session: session,
        }),
        Err(_) => Box::new(NullSource::new(caps)),
    }
}

/// Reverse DNS with a PTR query to the DNS server only (no NetBIOS, no
/// multicast DNS).
pub fn reverse_dns(ip: std::net::IpAddr) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT,
        DNS_RECORDW, DNS_TYPE_PTR,
    };
    let name: Vec<u16> = crate::lookup::ptr_name(ip)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut first: *mut DNS_RECORDW = std::ptr::null_mut();
    // SAFETY: `name` is a NUL-terminated UTF-16 string that lives across
    // the call. DnsQuery_W writes a record list (of DNS_RECORDW, because it
    // is the wide version) to `first`, or leaves it null.
    let status = unsafe {
        DnsQuery_W(
            name.as_ptr(),
            DNS_TYPE_PTR,
            DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST,
            std::ptr::null_mut(),
            (&mut first as *mut *mut DNS_RECORDW).cast(),
            std::ptr::null_mut(),
        )
    };
    if status != 0 || first.is_null() {
        return None;
    }
    let mut found = None;
    let mut rec = first;
    while !rec.is_null() {
        // SAFETY: `rec` is a node of the list from DnsQuery_W, which stays
        // valid until DnsFree below.
        let r = unsafe { &*rec };
        if r.wType == DNS_TYPE_PTR {
            // SAFETY: for a PTR record the PTR member of the union is set.
            let host = unsafe { r.Data.PTR.pNameHost };
            if !host.is_null() {
                // SAFETY: pNameHost is a NUL-terminated UTF-16 string that
                // stays valid until DnsFree.
                let text = unsafe {
                    let len = (0..).take_while(|&i| *host.add(i) != 0).count();
                    String::from_utf16_lossy(std::slice::from_raw_parts(host, len))
                };
                found = crate::lookup::clean_name(&text);
                break;
            }
        }
        rec = r.pNext;
    }
    // SAFETY: frees the list from DnsQuery_W once; no reference to it remains.
    unsafe { DnsFree(first.cast(), DnsFreeRecordList) };
    found
}

/// Starts this executable again with the "runas" verb, so Windows shows
/// the UAC prompt. Returns an error if the user says no or the start fails.
pub fn relaunch_as_admin() -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()
        .map_err(|e| format!("Cornwall could not find its own program file: {e}"))?;
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    // SAFETY: all strings are NUL-terminated UTF-16 and outlive the call;
    // null window, parameters and directory are allowed.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    // ShellExecuteW returns a value above 32 on success.
    if r > 32 {
        return Ok(());
    }
    // SAFETY: GetLastError has no preconditions.
    let err = unsafe { GetLastError() };
    const ERROR_CANCELLED: u32 = 1223;
    if err == ERROR_CANCELLED {
        Err("Cornwall did not restart, because the administrator prompt was cancelled.".into())
    } else {
        Err(format!(
            "Cornwall could not restart as administrator (Windows error {err})."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_map_to_direction() {
        for id in SEND_IDS {
            assert_eq!(direction(id), Some(Direction::Send));
        }
        for id in RECV_IDS {
            assert_eq!(direction(id), Some(Direction::Recv));
        }
        for id in [0, 12, 13, 15, 16, 18, 28] {
            assert_eq!(direction(id), None, "id {id}");
        }
    }

    #[test]
    fn filetime_converts_to_unix_ms() {
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_OFFSET), 0);
        // 2026-12-19 00:00:00.123 UTC.
        let unix_ms = 1_766_102_400_123_i64;
        assert_eq!(
            filetime_to_unix_ms(FILETIME_UNIX_OFFSET + unix_ms * 10_000 + 9_999),
            unix_ms
        );
        // The real clock: an event "now" converts to about now.
        let now_ms = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let ft = FILETIME_UNIX_OFFSET + now_ms * 10_000;
        assert_eq!(filetime_to_unix_ms(ft), now_ms);
    }

    #[test]
    fn second_claim_sees_the_first_owner_until_it_is_released() {
        // A session-local name: tests need no admin rights.
        let name = format!("Local\\Cornwall-test-{}", std::process::id());
        let first = claim_session(&name, false);
        assert!(matches!(first, Claim::Owned(_)));
        assert!(matches!(claim_session(&name, false), Claim::TakenByOther));
        drop(first);
        assert!(matches!(claim_session(&name, false), Claim::Owned(_)));
    }

    #[test]
    fn start_explains_every_disabled_feature() {
        let src = start();
        let c = src.capabilities();
        assert_eq!(c.platform, "windows");
        assert!(c.info.iter().any(|n| n.contains("upload speed")));
        assert_eq!(c.shaping, c.elevated);
        if !c.elevated {
            assert!(!c.firewall);
            assert!(c.notes.iter().any(|n| n.contains("upload limits are off")));
        }
        if !c.per_app_traffic {
            assert!(c.notes.iter().any(|n| n.contains("Traffic per app is off")));
        }
    }
}
