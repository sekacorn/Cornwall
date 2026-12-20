//! macOS backend: nettop subprocess.
//!
//! `nettop -P -L 0 -x -s 1 -J bytes_in,bytes_out` prints one CSV line per
//! process every second, with cumulative byte totals. A reader thread
//! parses the lines and calls [`Counters::set`] (absolute mode). No root
//! rights are needed.

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use super::{Counters, NullSource, TrafficSource};
use crate::model::Capabilities;
use crate::parsers::parse_nettop_line;

const NETTOP: &str = "/usr/bin/nettop";
const NETTOP_ARGS: [&str; 8] = ["-P", "-L", "0", "-x", "-s", "1", "-J", "bytes_in,bytes_out"];

const NOTE_MONITOR_ONLY: &str = "Blocking apps and speed limits are not available on macOS. \
     They need a signed network extension that must be installed in /Applications, so the \
     portable app only monitors traffic.";
const NOTE_NETTOP_ENDED: &str = "Traffic per app stopped, because the nettop process ended. \
     Total speeds still work. Restart Cornwall to try again.";

struct MacSource {
    caps: Capabilities,
    counters: Arc<Counters>,
    child: Mutex<Option<Child>>,
    alive: Arc<AtomicBool>,
}

impl TrafficSource for MacSource {
    fn capabilities(&self) -> Capabilities {
        let mut c = self.caps.clone();
        if !self.alive.load(Ordering::Relaxed) {
            c.per_app_traffic = false;
            c.notes.insert(0, NOTE_NETTOP_ENDED.into());
        }
        c
    }
    fn counters(&self) -> Arc<Counters> {
        Arc::clone(&self.counters)
    }
}

impl Drop for MacSource {
    fn drop(&mut self) {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_lines(stdout: impl Read, counters: &Counters) {
    // nettop can print process names that are not valid UTF-8, so read
    // bytes and convert lossily instead of using `lines()`.
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::with_capacity(256);
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if let Some(row) = parse_nettop_line(&String::from_utf8_lossy(&buf)) {
                    counters.set(row.pid, &row.name, row.bytes_in, row.bytes_out);
                }
            }
        }
    }
}

pub fn start() -> Box<dyn TrafficSource> {
    let mut caps = Capabilities {
        platform: "macos".into(),
        elevated: super::is_root(),
        per_app_traffic: false,
        firewall: false,
        shaping: false,
        notes: Vec::new(),
        info: vec![NOTE_MONITOR_ONLY.into()],
        rules_user: None,
    };

    let counters = Counters::new();
    counters.mark_absolute();

    let spawned = Command::new(NETTOP)
        .args(NETTOP_ARGS)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();

    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let why = if e.kind() == std::io::ErrorKind::NotFound {
                format!("{NETTOP} was not found")
            } else {
                format!("{NETTOP} could not start ({e})")
            };
            caps.notes.insert(
                0,
                format!("Traffic per app is off, because {why}. Total speeds still work."),
            );
            return Box::new(NullSource::new(caps));
        }
    };

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        caps.notes.insert(
            0,
            "Traffic per app is off, because Cornwall could not read the output of nettop. \
             Total speeds still work."
                .into(),
        );
        return Box::new(NullSource::new(caps));
    };

    let alive = Arc::new(AtomicBool::new(true));
    let reader_counters = Arc::clone(&counters);
    let reader_alive = Arc::clone(&alive);
    let spawned_thread = thread::Builder::new()
        .name("cornwall-nettop".into())
        .spawn(move || {
            read_lines(stdout, &reader_counters);
            reader_alive.store(false, Ordering::Relaxed);
        });
    if let Err(e) = spawned_thread {
        let _ = child.kill();
        let _ = child.wait();
        caps.notes.insert(
            0,
            format!("Traffic per app is off, because Cornwall could not start a thread ({e})."),
        );
        return Box::new(NullSource::new(caps));
    }

    caps.per_app_traffic = true;
    Box::new(MacSource {
        caps,
        counters,
        child: Mutex::new(Some(child)),
        alive,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_lines_sets_absolute_totals_and_skips_header() {
        let out = b"time,,bytes_in,bytes_out,\n\
14:02:11.482317,mDNSResponder.412,1834521,402113,\n\
14:02:12.482317,mDNSResponder.412,1834600,402113,\n\
14:02:12.482317,bad\xffname.9,5,6,\n";
        let c = Counters::new();
        c.mark_absolute();
        read_lines(&out[..], &c);
        let m = c.bytes();
        assert_eq!(m.len(), 2);
        assert_eq!(m[&412].rx, 1_834_600);
        assert_eq!(c.name(412).as_deref(), Some("mDNSResponder"));
        assert!(
            c.name(9).is_some(),
            "invalid UTF-8 in a name must not stop the reader"
        );
    }

    #[test]
    fn start_is_monitor_only() {
        let src = start();
        let c = src.capabilities();
        assert_eq!(c.platform, "macos");
        assert!(!c.firewall && !c.shaping);
        assert!(c.info.iter().any(|n| n.contains("not available on macOS")));
        if c.per_app_traffic {
            assert!(src.counters().is_absolute());
        }
    }
}
