//! Per-OS traffic backends behind one trait.
//!
//! A backend fills a shared [`Counters`] table with per-PID byte counts.
//! The engine reads the table every second and computes rates with
//! [`delta`]. This module contains no OS calls itself: it only picks the
//! backend with `cfg`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::model::Capabilities;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Cumulative bytes of one PID, as the backend reports them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PidBytes {
    pub rx: u64,
    pub tx: u64,
}

#[derive(Debug, Default)]
struct Inner {
    bytes: HashMap<u32, PidBytes>,
    names: HashMap<u32, String>,
    absolute: bool,
}

/// Shared table: PID -> cumulative rx/tx, PID -> name, and the mode.
///
/// Two modes:
/// - Increment mode (ETW): the backend calls [`Counters::add`] per event.
///   The table starts at zero, so the first reading of a new PID is real
///   traffic.
/// - Absolute mode (nettop): the backend calls [`Counters::set`] with
///   totals that include traffic from before Cornwall started. The first
///   reading of a new PID must not count as traffic.
#[derive(Debug, Default)]
pub struct Counters {
    inner: Mutex<Inner>,
}

impl Counters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    // A panic in a backend thread must not stop the engine, so a poisoned
    // lock is used as it is.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Switches the table to absolute mode. Call before the first `set`.
    pub fn mark_absolute(&self) {
        self.lock().absolute = true;
    }

    pub fn is_absolute(&self) -> bool {
        self.lock().absolute
    }

    /// Increment mode: adds bytes to a PID.
    pub fn add(&self, pid: u32, rx: u64, tx: u64) {
        let mut g = self.lock();
        let e = g.bytes.entry(pid).or_default();
        e.rx = e.rx.saturating_add(rx);
        e.tx = e.tx.saturating_add(tx);
    }

    /// Absolute mode: replaces the totals of a PID and records its name.
    pub fn set(&self, pid: u32, name: &str, rx: u64, tx: u64) {
        let mut g = self.lock();
        g.bytes.insert(pid, PidBytes { rx, tx });
        if g.names.get(&pid).map(String::as_str) != Some(name) {
            g.names.insert(pid, name.to_string());
        }
    }

    /// A copy of all byte counts.
    pub fn bytes(&self) -> HashMap<u32, PidBytes> {
        self.lock().bytes.clone()
    }

    /// The name the backend reported for a PID, if any. ETW reports no
    /// names; the engine then asks the OS.
    pub fn name(&self, pid: u32) -> Option<String> {
        self.lock().names.get(&pid).cloned()
    }

    /// Forgets PIDs for which `keep` returns `false` (exited processes).
    pub fn retain(&self, mut keep: impl FnMut(u32) -> bool) {
        let mut g = self.lock();
        g.bytes.retain(|pid, _| keep(*pid));
        let Inner { bytes, names, .. } = &mut *g;
        names.retain(|pid, _| bytes.contains_key(pid));
    }
}

/// Bytes since the previous reading of one PID.
///
/// - Known PID: `now - prev`, saturating (a PID can be reused, and a
///   counter can restart).
/// - New PID in increment mode: all of `now` is new traffic.
/// - New PID in absolute mode: `0`, so old totals do not show as a spike.
pub fn delta(prev: Option<PidBytes>, now: PidBytes, absolute: bool) -> PidBytes {
    match prev {
        Some(p) => PidBytes {
            rx: now.rx.saturating_sub(p.rx),
            tx: now.tx.saturating_sub(p.tx),
        },
        None if absolute => PidBytes::default(),
        None => now,
    }
}

/// A running per-app traffic source.
///
/// Dropping the source stops it (the ETW session or the nettop process).
pub trait TrafficSource: Send + Sync {
    /// What works now, with plain-language notes about what does not.
    fn capabilities(&self) -> Capabilities;
    /// The table that this source fills.
    fn counters(&self) -> Arc<Counters>;
}

/// The source for an OS without a backend, or a backend that could not
/// start. The counters stay empty.
pub struct NullSource {
    caps: Capabilities,
    counters: Arc<Counters>,
}

impl NullSource {
    pub fn new(caps: Capabilities) -> Self {
        Self {
            caps,
            counters: Counters::new(),
        }
    }
}

impl TrafficSource for NullSource {
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }
    fn counters(&self) -> Arc<Counters> {
        Arc::clone(&self.counters)
    }
}

/// Starts the backend for this OS. Never fails: when per-app traffic is
/// not available, the source explains why in its capability notes.
pub fn start() -> Box<dyn TrafficSource> {
    #[cfg(windows)]
    {
        windows::start()
    }
    #[cfg(target_os = "macos")]
    {
        macos::start()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let mut caps = Capabilities::none(
            "Per-app traffic is not available on this operating system. \
             Cornwall shows only total speeds here.",
        );
        caps.elevated = is_root();
        Box::new(NullSource::new(caps))
    }
}

/// `true` when the process runs as root.
#[cfg(unix)]
pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(rx: u64, tx: u64) -> PidBytes {
        PidBytes { rx, tx }
    }

    #[test]
    fn delta_known_pid_is_difference() {
        assert_eq!(delta(Some(b(100, 10)), b(150, 12), false), b(50, 2));
        assert_eq!(delta(Some(b(100, 10)), b(150, 12), true), b(50, 2));
    }

    #[test]
    fn delta_counter_going_down_is_zero_not_wrap() {
        assert_eq!(delta(Some(b(500, 500)), b(100, 600), true), b(0, 100));
    }

    #[test]
    fn delta_new_pid_depends_on_mode() {
        // ETW: the table started at zero, so this is real traffic.
        assert_eq!(delta(None, b(4096, 512), false), b(4096, 512));
        // nettop: 700 MB since the process started is not one second of traffic.
        assert_eq!(delta(None, b(734_002_391, 21_004_877), true), b(0, 0));
    }

    #[test]
    fn counters_add_accumulates_and_saturates() {
        let c = Counters::new();
        c.add(10, 100, 0);
        c.add(10, 50, 7);
        c.add(11, 1, 1);
        c.add(11, u64::MAX, 0);
        let m = c.bytes();
        assert_eq!(m[&10], b(150, 7));
        assert_eq!(m[&11], b(u64::MAX, 1));
        assert!(!c.is_absolute());
    }

    #[test]
    fn counters_set_replaces_and_records_name() {
        let c = Counters::new();
        c.mark_absolute();
        c.set(88, "com.apple.WebKit.Networking", 1000, 10);
        c.set(88, "com.apple.WebKit.Networking", 1500, 20);
        assert!(c.is_absolute());
        assert_eq!(c.bytes()[&88], b(1500, 20));
        assert_eq!(c.name(88).as_deref(), Some("com.apple.WebKit.Networking"));
        assert_eq!(c.name(89), None);
    }

    #[test]
    fn counters_retain_drops_bytes_and_names() {
        let c = Counters::new();
        c.set(1, "a", 1, 1);
        c.set(2, "b", 2, 2);
        c.retain(|pid| pid == 2);
        assert_eq!(c.bytes().len(), 1);
        assert_eq!(c.name(1), None);
        assert_eq!(c.name(2).as_deref(), Some("b"));
    }

    #[test]
    fn start_never_fails_and_reports_platform() {
        let src = start();
        let caps = src.capabilities();
        assert_eq!(caps.platform, std::env::consts::OS);
        if !caps.per_app_traffic {
            assert!(!caps.notes.is_empty(), "a disabled feature needs a note");
        }
    }

    #[test]
    fn engine_style_loop_without_spike() {
        // What the engine does each second, in absolute mode.
        let c = Counters::new();
        c.mark_absolute();
        c.set(7, "app", 1_000_000, 0);
        let mut prev: HashMap<u32, PidBytes> = HashMap::new();
        let mut seen = Vec::new();
        for step in [0u64, 2000, 5000] {
            c.set(7, "app", 1_000_000 + step, 0);
            let now = c.bytes();
            for (pid, v) in &now {
                seen.push(delta(prev.get(pid).copied(), *v, c.is_absolute()).rx);
            }
            prev = now;
        }
        assert_eq!(seen, vec![0, 2000, 3000]);
    }
}
