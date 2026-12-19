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

const NOTE_SHAPING: &str = "Speed limits per app are not available in this version.";
const NOTE_FIREWALL_NEEDS_ADMIN: &str =
    "Blocking apps is off, because Windows Firewall rules need administrator rights.";
const NOTE_ETW_NEEDS_ADMIN: &str = "Traffic per app is off, because Cornwall is not running as \
     administrator. Windows lets only administrators (and members of the \"Performance Log Users\" \
     group) read network events. Total speeds still work. Restart Cornwall as administrator to \
     see traffic per app.";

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
    match dir {
        Direction::Send => counters.add(pid, 0, u64::from(size)),
        Direction::Recv => counters.add(pid, u64::from(size), 0),
    }
}

/// Owns the thread that owns the `UserTrace`.
struct EtwSession {
    stop_tx: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl EtwSession {
    fn start(counters: Arc<Counters>) -> Result<Self, String> {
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
            .map_err(|e| format!("could not start a thread: {e}"))?;

        let session = Self {
            stop_tx: Some(stop_tx),
            thread: Some(thread),
        };
        match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(())) => Ok(session),
            Ok(Err(e)) => Err(e),
            // Dropping `session` here stops the thread if it starts late.
            Err(_) => Err("the session did not start within 10 seconds".into()),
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
        shaping: false,
        notes: Vec::new(),
    };

    let counters = Counters::new();
    let result = EtwSession::start(Arc::clone(&counters));

    match &result {
        Ok(_) => caps.per_app_traffic = true,
        Err(_) if !elevated => caps.notes.push(NOTE_ETW_NEEDS_ADMIN.into()),
        Err(e) => caps.notes.push(format!(
            "Traffic per app is off, because Windows could not start the network event \
             session ({e}). Total speeds still work."
        )),
    }
    if !elevated {
        caps.notes.push(NOTE_FIREWALL_NEEDS_ADMIN.into());
    }
    caps.notes.push(NOTE_SHAPING.into());

    match result {
        Ok(session) => Box::new(WindowsSource {
            caps,
            counters,
            _session: session,
        }),
        Err(_) => Box::new(NullSource::new(caps)),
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
    fn start_explains_every_disabled_feature() {
        let src = start();
        let c = src.capabilities();
        assert_eq!(c.platform, "windows");
        assert!(c.notes.iter().any(|n| n.contains("Speed limits")));
        if !c.elevated {
            assert!(!c.firewall);
            assert!(c.notes.iter().any(|n| n.contains("Blocking apps")));
        }
        if !c.per_app_traffic {
            assert!(c.notes.iter().any(|n| n.contains("Traffic per app is off")));
        }
    }
}
