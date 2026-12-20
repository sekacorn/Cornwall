//! Per-OS traffic backends behind one trait.
//!
//! A backend fills a shared [`Counters`] table with per-PID byte counts.
//! The engine reads the table every second and computes rates with
//! [`delta`]. This module contains no OS calls itself: it only picks the
//! backend with `cfg`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::model::Capabilities;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::hand_to_sudo_user;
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

/// Width of one time slot for timed increments, in milliseconds. 1 ms keeps
/// a burst from spilling into the next interval: at 15 Mbit/s, even 10 ms
/// is about 19 KB.
const SLOT_MS: i64 = 1;

#[derive(Debug, Default)]
struct Inner {
    bytes: HashMap<u32, PidBytes>,
    names: HashMap<u32, String>,
    absolute: bool,
    timed: bool,
    /// Timed increments that are not in `bytes` yet: slot -> PID -> bytes.
    /// A slot is `unix_ms / SLOT_MS`.
    slots: BTreeMap<i64, HashMap<u32, PidBytes>>,
}

fn add_to(map: &mut HashMap<u32, PidBytes>, pid: u32, rx: u64, tx: u64) {
    let e = map.entry(pid).or_default();
    e.rx = e.rx.saturating_add(rx);
    e.tx = e.tx.saturating_add(tx);
}

/// Shared table: PID -> cumulative rx/tx, PID -> name, and the mode.
///
/// Two modes:
/// - Increment mode (ETW): the backend calls [`Counters::add`] or
///   [`Counters::add_at`] per event. The table starts at zero, so the first
///   reading of a new PID is real traffic.
/// - Absolute mode (nettop): the backend calls [`Counters::set`] with
///   totals that include traffic from before Cornwall started. The first
///   reading of a new PID must not count as traffic.
///
/// Timed increments: ETW hands events over late, by a delay that depends
/// on the traffic (a buffer is delivered when it is full, or after about one
/// second). So the backend records each event at the time it happened, with
/// [`Counters::add_at`], and the engine reads "everything up to time T"
/// with [`Counters::bytes_until`]. The result does not depend on when the
/// events arrived.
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

    /// Marks the table as timed: the backend uses [`Counters::add_at`].
    pub fn mark_timed(&self) {
        self.lock().timed = true;
    }

    pub fn is_timed(&self) -> bool {
        self.lock().timed
    }

    /// Increment mode: adds bytes to a PID now.
    pub fn add(&self, pid: u32, rx: u64, tx: u64) {
        add_to(&mut self.lock().bytes, pid, rx, tx);
    }

    /// Increment mode: adds bytes that moved at `unix_ms` (Unix time in
    /// milliseconds). They become visible in [`Counters::bytes_until`] once
    /// the cut time is past their time slot.
    pub fn add_at(&self, pid: u32, rx: u64, tx: u64, unix_ms: i64) {
        let slot = unix_ms.div_euclid(SLOT_MS);
        let mut g = self.lock();
        add_to(g.slots.entry(slot).or_default(), pid, rx, tx);
    }

    /// Moves every timed increment from before `cut_ms` into the totals,
    /// then returns a copy of the totals. Increments that arrive after their
    /// time was already cut are added at the next call, so nothing is lost.
    pub fn bytes_until(&self, cut_ms: i64) -> HashMap<u32, PidBytes> {
        let mut g = self.lock();
        let Inner { bytes, slots, .. } = &mut *g;
        // Slots whose whole time range is before the cut.
        let keep = slots.split_off(&cut_ms.div_euclid(SLOT_MS));
        for (_, per_pid) in std::mem::replace(slots, keep) {
            for (pid, b) in per_pid {
                add_to(bytes, pid, b.rx, b.tx);
            }
        }
        bytes.clone()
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
        // Timed slots are left alone: they can hold new PIDs, and they move
        // into `bytes` within about a second anyway.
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
    #[cfg(target_os = "linux")]
    {
        linux::start()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let mut caps = Capabilities::none(
            "Per-app traffic is not available on this operating system. \
             Cornwall shows only total speeds here.",
        );
        caps.elevated = is_root();
        Box::new(NullSource::new(caps))
    }
}

/// Starts this program again with admin rights. On Windows the user sees
/// the UAC prompt. On success the caller must exit. Other OSes: an error,
/// because Cornwall needs no admin rights there.
pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::relaunch_as_admin()
    }
    #[cfg(not(windows))]
    {
        Err("Cornwall does not need administrator rights on this platform.".into())
    }
}

/// The host name of `ip` from reverse DNS, or `None`. Blocks until the DNS
/// server answers. Only DNS is used: on Windows, the system call that most
/// programs use (`getnameinfo`) also tries NetBIOS, which sends a packet to
/// the remote host and waits seconds for addresses without a name.
pub fn reverse_dns(ip: std::net::IpAddr) -> Option<String> {
    #[cfg(windows)]
    {
        windows::reverse_dns(ip)
    }
    #[cfg(not(windows))]
    {
        dns_lookup::lookup_addr(&ip)
            .ok()
            .and_then(|n| crate::lookup::clean_name(&n))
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
    fn bytes_until_shows_only_slots_before_the_cut() {
        let c = Counters::new();
        c.mark_timed();
        assert!(c.is_timed());
        c.add_at(1, 100, 0, 10_050);
        c.add_at(1, 7, 0, 10_999);
        c.add_at(1, 50, 0, 11_000);
        assert!(c.bytes_until(10_000).is_empty());
        // An event at time t counts once the cut is after t (1 ms slots).
        assert!(c.bytes_until(10_050).is_empty());
        assert_eq!(c.bytes_until(10_051)[&1], b(100, 0));
        // Events 1 ms apart fall on the right sides of a cut at 11.000 s.
        assert_eq!(c.bytes_until(11_000)[&1], b(107, 0));
        assert_eq!(c.bytes_until(11_001)[&1], b(157, 0));
    }

    #[test]
    fn late_event_is_counted_at_the_next_cut_not_lost() {
        let c = Counters::new();
        c.add_at(3, 10, 0, 1_000);
        assert_eq!(c.bytes_until(2_000)[&3], b(10, 0));
        // Arrives after its time was cut: counted at the next read.
        c.add_at(3, 5, 0, 1_500);
        assert_eq!(c.bytes_until(3_000)[&3], b(15, 0));
    }

    #[test]
    fn delivery_delay_does_not_change_interval_sums() {
        // The same traffic, as (pid, rx, event time in ms): one second of
        // light traffic and one second of a heavy burst.
        let events = [
            (1, 500, 1_200),
            (1, 300, 1_700),
            (2, 9_000, 2_100),
            (2, 9_000, 2_400),
            (2, 9_000, 2_900),
        ];
        // Ticks at 1.0 s, 2.0 s, 3.0 s, 4.0 s. Each tick reads up to the
        // previous tick, like the engine does.
        let ticks = [1_000, 2_000, 3_000, 4_000];

        // Run once with every event delivered at once (heavy traffic, full
        // buffers), and once with every event delivered 0.9 s late (light
        // traffic, flush timer).
        let run = |delay_ms: i64| -> Vec<u64> {
            let c = Counters::new();
            c.mark_timed();
            let mut prev = 0u64;
            let mut out = Vec::new();
            for w in ticks.windows(2) {
                let (cut, now) = (w[0], w[1]);
                for &(pid, rx, at) in &events {
                    if at + delay_ms <= now && at + delay_ms > now - 1_000 {
                        c.add_at(pid, rx, 0, at);
                    }
                }
                let total: u64 = c.bytes_until(cut).values().map(|v| v.rx).sum();
                out.push(total - prev);
                prev = total;
            }
            out
        };
        let fast = run(0);
        let late = run(900);
        assert_eq!(
            fast, late,
            "the delivery delay must not move bytes between ticks"
        );
        // Tick at 2 s shows 0..1 s (nothing), at 3 s shows 1..2 s (light
        // second), at 4 s shows 2..3 s (the burst).
        assert_eq!(fast, vec![0, 800, 27_000]);
    }

    #[test]
    fn bytes_until_without_timed_data_equals_bytes() {
        let c = Counters::new();
        c.add(4, 1, 2);
        assert_eq!(c.bytes_until(0), c.bytes());
        assert!(!c.is_timed());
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
            assert!(
                !caps.notes.is_empty() || !caps.info.is_empty(),
                "a disabled feature needs a note"
            );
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
