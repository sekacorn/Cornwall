//! Sampler thread and snapshots.
//!
//! [`Engine::start`] opens the store, starts the traffic backend and spawns
//! one sampler thread. Every second the thread:
//! - reads the backend [`Counters`](crate::backend::Counters) and turns them
//!   into per-PID rates with [`delta`],
//! - reads interface totals from sysinfo (loopback excluded),
//! - resolves PID -> name/exe (cached, only for PIDs it needs),
//! - keeps the last 300 [`RatePoint`]s for the live graph,
//! - adds bytes per app name to the current minute and writes the minute to
//!   SQLite when the next minute starts.
//!
//! Once a minute it removes expired temporary firewall blocks. Once a day it
//! deletes history older than 90 days.
//!
//! Everything shared lives behind `Arc` + locks, so `Engine` is
//! `Send + Sync` and can be Tauri state.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{Datelike, Local, Months, NaiveDate, TimeZone};
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use sysinfo::{Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::alerts::{is_placeholder_name, plan_level, Alert, AlertSettings, Alerter};
use crate::backend::{self, delta, PidBytes, TrafficSource};
use crate::lookup::{GeoDb, GeoIpStatus, LookupSettings, NameCache};
use crate::model::{
    AppTraffic, AppUsage, BlockRule, Capabilities, Connection, DataPlan, DataPlanStatus, Device,
    LimitList, RatePoint, Snapshot, SpeedLimit, UsageBucket,
};
use crate::store::{minute_start, Store};
use crate::vendors::{VendorStatus, VendorTable};

/// Name of the SQLite file inside the data folder.
pub const DB_FILE: &str = "cornwall.db";

const TICK: Duration = Duration::from_secs(1);
const HISTORY_LEN: usize = 300;
const MAX_APPS: usize = 200;
const RETENTION_SECS: i64 = 90 * 86_400;
const PRUNE_EVERY_SECS: i64 = 86_400;
/// How often (in ticks) to forget PIDs of processes that have exited.
const REAP_EVERY_TICKS: u64 = 30;
/// How often the sampler reads the ARP table for new-device alerts. The
/// read sends nothing on the network.
const DEVICE_CHECK_EVERY_TICKS: u64 = 5 * 60;
/// On a fresh database, apps are learned without alerts for this long, so
/// the first start does not alert for every app.
const LEARN_APPS_SECS: i64 = 10 * 60;
/// The GeoIP file in the data folder.
const GEOIP_FILE: &str = "geoip.mmdb";
/// The MAC vendor list in the data folder (prefix and name only).
const VENDORS_FILE: &str = "vendors.tsv";
/// Threads for reverse DNS. A lookup can wait seconds for the DNS server.
const RESOLVERS: usize = 4;
/// Longest history query, in hours (the retention time).
const MAX_HISTORY_HOURS: u32 = 90 * 24;

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The full path of the running Cornwall executable, if the OS reports it.
pub fn own_exe() -> Option<String> {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// `path` is the running Cornwall executable. Letter case is ignored, as
/// in Windows paths.
fn is_own_exe(path: &str) -> bool {
    own_exe().is_some_and(|me| me.eq_ignore_ascii_case(path))
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// Locks: a panic in one thread must not make every later call fail, so a
// poisoned lock is used as it is.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}
fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested)
// ---------------------------------------------------------------------------

/// Bytes over `elapsed_ms` milliseconds, as bytes per second.
fn per_second(bytes: u64, elapsed_ms: u64) -> u64 {
    let ms = u128::from(elapsed_ms.max(1));
    u64::try_from(u128::from(bytes) * 1000 / ms).unwrap_or(u64::MAX)
}

/// `true` for loopback interfaces on Windows, macOS and Linux.
fn is_loopback_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "lo" || n.starts_with("lo0") || n.contains("loopback")
}

/// `true` for an interface whose bytes also pass through another interface
/// that is counted, so counting it too would count the same traffic twice:
/// - VPN and other tunnels (WireGuard, OpenVPN tun, utun, ipsec, PPP). They
///   have no MAC address; the encrypted copy goes over the real adapter.
/// - Virtual switches and bridges for VMs and containers (Hyper-V and WSL
///   vEthernet, Docker, VirtualBox, VMware). Their internet traffic leaves
///   through the real adapter as well.
pub(crate) fn is_virtual_interface(name: &str, mac_is_zero: bool) -> bool {
    if mac_is_zero {
        return true;
    }
    let n = name.to_ascii_lowercase();
    const PREFIXES: [&str; 9] = [
        "vethernet",
        "docker",
        "veth",
        "br-",
        "virbr",
        "vmnet",
        "vboxnet",
        "bridge",
        "vmenet",
    ];
    const CONTAINS: [&str; 3] = [
        "virtualbox host-only",
        "vmware network adapter",
        "hyper-v virtual",
    ];
    PREFIXES.iter().any(|p| n.starts_with(p)) || CONTAINS.iter().any(|c| n.contains(c))
}

/// History bucket size for a time range: about 150 points or fewer.
fn bucket_secs_for(hours: u32) -> i64 {
    match hours {
        0..=3 => 60,
        4..=24 => 600,
        25..=168 => 3600,
        _ => 86_400,
    }
}

/// Start and end dates of the data plan cycle that contains `today`.
/// `cycle_day` must be 1..=28, so the date always exists.
fn cycle_bounds(today: NaiveDate, cycle_day: u8) -> (NaiveDate, NaiveDate) {
    let day = u32::from(cycle_day.clamp(1, 28));
    let this_month = today.with_day(day).unwrap_or(today);
    let start = if today.day() >= day {
        this_month
    } else {
        this_month
            .checked_sub_months(Months::new(1))
            .unwrap_or(this_month)
    };
    let end = start.checked_add_months(Months::new(1)).unwrap_or(start);
    (start, end)
}

/// Local midnight of `date` as Unix seconds (UTC midnight if the local time
/// does not exist).
fn local_midnight(date: NaiveDate) -> i64 {
    let naive = date.and_hms_opt(0, 0, 0).unwrap_or_default();
    Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|| naive.and_utc().timestamp())
}

fn plan_status_from(plan: DataPlan, used: u64, start: i64, end: i64) -> DataPlanStatus {
    let percent = if plan.cap_bytes == 0 {
        0.0
    } else {
        used as f64 / plan.cap_bytes as f64 * 100.0
    };
    let has_cap = plan.cap_bytes > 0;
    DataPlanStatus {
        plan,
        cycle_start: start,
        cycle_end: end,
        used_bytes: used,
        percent,
        warn: has_cap && percent >= f64::from(plan.warn_percent),
        over: has_cap && used >= plan.cap_bytes,
    }
}

/// Adds the unsaved minute to bucketed history from the store.
fn merge_pending_into_history(
    mut buckets: Vec<UsageBucket>,
    pending: &MinuteBucket,
    since: i64,
    bucket_secs: i64,
) -> Vec<UsageBucket> {
    if pending.is_empty() || pending.minute < minute_start(since) {
        return buckets;
    }
    let ts = pending.minute - pending.minute.rem_euclid(bucket_secs);
    match buckets.iter_mut().find(|b| b.ts == ts) {
        Some(b) => {
            b.rx_bytes = b.rx_bytes.saturating_add(pending.rx);
            b.tx_bytes = b.tx_bytes.saturating_add(pending.tx);
        }
        None => {
            buckets.push(UsageBucket {
                ts,
                rx_bytes: pending.rx,
                tx_bytes: pending.tx,
            });
            buckets.sort_by_key(|b| b.ts);
        }
    }
    buckets
}

/// Adds the unsaved minute to per-app usage from the store and sorts again.
fn merge_pending_into_apps(mut apps: Vec<AppUsage>, pending: &MinuteBucket) -> Vec<AppUsage> {
    for (name, &(rx, tx)) in &pending.apps {
        match apps.iter_mut().find(|a| &a.name == name) {
            Some(a) => {
                a.rx_bytes = a.rx_bytes.saturating_add(rx);
                a.tx_bytes = a.tx_bytes.saturating_add(tx);
            }
            None => apps.push(AppUsage {
                name: name.clone(),
                rx_bytes: rx,
                tx_bytes: tx,
            }),
        }
    }
    apps.sort_by(|a, b| {
        (b.rx_bytes + b.tx_bytes)
            .cmp(&(a.rx_bytes + a.tx_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    apps
}

/// Holds interface readings back by `delay` ticks.
///
/// For a timed source (ETW), each tick reads the per-app bytes up to the
/// previous tick's time, because events of the last second may not have
/// arrived yet. The interface reading is held back by one tick, so both
/// describe the same interval. For other sources the delay is 0.
#[derive(Debug)]
struct Aligner {
    delay: usize,
    /// `(rx, tx, elapsed_ms)` per held tick, oldest first.
    queue: VecDeque<(u64, u64, u64)>,
}

impl Aligner {
    fn new(delay: usize) -> Self {
        Self {
            delay,
            queue: VecDeque::with_capacity(delay + 1),
        }
    }

    /// Adds this tick's reading and returns the one to publish now. While
    /// the queue fills up, it returns zero bytes.
    fn push(&mut self, rx: u64, tx: u64, elapsed_ms: u64) -> (u64, u64, u64) {
        self.queue.push_back((rx, tx, elapsed_ms));
        if self.queue.len() > self.delay {
            self.queue.pop_front().unwrap_or((0, 0, elapsed_ms))
        } else {
            (0, 0, elapsed_ms)
        }
    }

    /// Bytes still held, for the final write at shutdown.
    fn drain(&mut self) -> (u64, u64) {
        self.queue
            .drain(..)
            .fold((0, 0), |(r, t), (rx, tx, _)| (r + rx, t + tx))
    }
}

// ---------------------------------------------------------------------------
// Minute bucket
// ---------------------------------------------------------------------------

/// Bytes of the current minute that are not in SQLite yet.
#[derive(Debug, Default, Clone)]
struct MinuteBucket {
    minute: i64,
    rx: u64,
    tx: u64,
    apps: HashMap<String, (u64, u64)>,
}

impl MinuteBucket {
    fn new(minute: i64) -> Self {
        Self {
            minute,
            ..Self::default()
        }
    }

    fn is_empty(&self) -> bool {
        self.rx == 0 && self.tx == 0 && self.apps.is_empty()
    }

    fn add_app(&mut self, name: &str, rx: u64, tx: u64) {
        if rx == 0 && tx == 0 {
            return;
        }
        let e = self.apps.entry(name.to_string()).or_default();
        e.0 = e.0.saturating_add(rx);
        e.1 = e.1.saturating_add(tx);
    }

    fn app_usage(&self) -> Vec<AppUsage> {
        self.apps
            .iter()
            .map(|(name, &(rx, tx))| AppUsage {
                name: name.clone(),
                rx_bytes: rx,
                tx_bytes: tx,
            })
            .collect()
    }
}

/// Finished minutes kept for another try when a write fails: one day.
const MAX_UNSAVED: usize = 24 * 60;

/// Adds a finished minute to the write queue. When the queue is full, the
/// oldest minute is dropped.
fn queue_unsaved(queue: &mut VecDeque<MinuteBucket>, b: MinuteBucket) {
    if b.is_empty() {
        return;
    }
    if queue.len() >= MAX_UNSAVED {
        queue.pop_front();
    }
    queue.push_back(b);
}

/// Writes queued minutes, oldest first, and stops at the first failure.
/// Minutes that fail stay queued for the next tick. Returns the error text
/// for the UI, or `None` when the queue is empty.
fn save_unsaved(queue: &mut VecDeque<MinuteBucket>, store: &mut Store) -> Option<String> {
    while let Some(b) = queue.front() {
        if let Err(e) = store.add_minute(b.minute, b.rx, b.tx, &b.app_usage()) {
            return Some(store_error_text(&e));
        }
        queue.pop_front();
    }
    None
}

fn store_error_text(e: &crate::store::StoreError) -> String {
    format!(
        "Cornwall cannot save its traffic history ({e}). Live speeds still work. Usage and the \
         data plan are not updated until saving works again. Check that the disk has free \
         space and that the cornwall-data folder is writable."
    )
}

// ---------------------------------------------------------------------------
// Process names
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ProcInfo {
    name: String,
    exe: Option<String>,
    /// Process start time. A different start time for the same PID means
    /// the OS gave the PID to a new process.
    start_time: u64,
}

/// A fresh sysinfo process list with only `pids` read.
///
/// The list is new each time on purpose: on Windows, sysinfo keeps an old
/// entry when a PID is reused, so a long-lived `System` would report the
/// name of the process that exited.
fn read_processes(pids: &[u32], kind: ProcessRefreshKind) -> Option<System> {
    let mut sys = System::new().ok()?;
    let list: Vec<Pid> = pids.iter().map(|&p| Pid::from_u32(p)).collect();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&list), true, kind);
    Some(sys)
}

/// `true` when a cached entry no longer describes the process that has
/// this PID now.
fn is_reused(cached: Option<u64>, now_start_time: u64) -> bool {
    cached.is_some_and(|t| t != now_start_time)
}

/// PID -> name/exe cache. Only the PIDs that are needed are read.
struct ProcCache {
    cache: HashMap<u32, ProcInfo>,
}

impl ProcCache {
    fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    /// Makes sure that every PID in `pids` that still runs is in the cache,
    /// and checks again the PIDs in `check` (those with traffic now).
    /// Returns the PIDs in `check` that now belong to a different process.
    fn resolve(&mut self, pids: &[u32], check: &[u32]) -> Vec<u32> {
        let mut want: Vec<u32> = pids
            .iter()
            .filter(|p| !self.cache.contains_key(p))
            .chain(check)
            .copied()
            .collect();
        want.sort_unstable();
        want.dedup();
        if want.is_empty() {
            return Vec::new();
        }
        let Some(sys) = read_processes(&want, ProcessRefreshKind::nothing()) else {
            return Vec::new();
        };
        let mut reused = Vec::new();
        let mut need_exe = Vec::new();
        for pid in want {
            let Some(p) = sys.process(Pid::from_u32(pid)) else {
                continue;
            };
            let start_time = p.start_time();
            let cached = self.cache.get(&pid).map(|i| i.start_time);
            if cached == Some(start_time) {
                continue;
            }
            if is_reused(cached, start_time) {
                reused.push(pid);
            }
            self.cache.insert(
                pid,
                ProcInfo {
                    name: p.name().to_string_lossy().into_owned(),
                    exe: None,
                    start_time,
                },
            );
            need_exe.push(pid);
        }
        // The exe path costs one OpenProcess per PID: read it only for new
        // entries.
        if let Some(sys) = read_processes(
            &need_exe,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        ) {
            for pid in need_exe {
                let exe = sys
                    .process(Pid::from_u32(pid))
                    .and_then(|p| p.exe())
                    .map(|e| e.to_string_lossy().into_owned());
                if let Some(info) = self.cache.get_mut(&pid) {
                    info.exe = exe;
                }
            }
        }
        reused
    }

    fn get(&self, pid: u32) -> Option<&ProcInfo> {
        self.cache.get(&pid)
    }

    /// Returns the PIDs in `pids` that still run. `None` when the OS process
    /// list is not available (then nothing should be forgotten).
    fn alive(&mut self, pids: &[u32]) -> Option<HashSet<u32>> {
        let sys = read_processes(pids, ProcessRefreshKind::nothing())?;
        // PID 0 (System Idle / kernel_task) is not always in the process
        // list, but it is real. Keep it.
        let alive: HashSet<u32> = pids
            .iter()
            .copied()
            .filter(|&p| p == 0 || sys.process(Pid::from_u32(p)).is_some())
            .collect();
        self.cache.retain(|p, _| alive.contains(p));
        Some(alive)
    }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

struct Live {
    seq: u64,
    ts: i64,
    rx_bps: u64,
    tx_bps: u64,
    apps: Vec<AppTraffic>,
    history: VecDeque<RatePoint>,
    pending: MinuteBucket,
    store_error: Option<String>,
}

struct Shared {
    data_dir: PathBuf,
    store: Mutex<Store>,
    source: Box<dyn TrafficSource>,
    live: RwLock<Live>,
    procs: Mutex<ProcCache>,
    /// Held for every firewall change (block, unblock, expiry), so they
    /// never run at the same time for the same program.
    firewall: Mutex<()>,
    alerter: Mutex<Alerter>,
    alert_settings: RwLock<AlertSettings>,
    /// Held for every upload limit change (set, remove, turn on at start).
    /// Linux uses `firewall` for both.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    shaping: Mutex<()>,
    /// Why the saved limits could not be turned on at start, if they could
    /// not. On Linux it covers the saved blocks too.
    shaping_error: RwLock<Option<String>>,
    /// The root helper that enforces blocks and limits on Linux, while it
    /// runs. Held while rules are sent, so the helper always gets the
    /// latest list.
    #[cfg(target_os = "linux")]
    control: Mutex<Option<crate::linuxctl::client::Client>>,
    lookup_settings: RwLock<LookupSettings>,
    names: Mutex<NameCache>,
    geoip: RwLock<Option<GeoDb>>,
    /// Why the GeoIP file in the data folder could not be read.
    geoip_error: RwLock<Option<String>>,
    vendors: RwLock<VendorTable>,
    /// Why the vendor list in the data folder could not be read.
    vendors_error: RwLock<Option<String>>,
    /// Set at shutdown. The resolver threads end when they see it.
    stopping: AtomicBool,
}

/// Starts the reverse DNS threads. They do nothing while the setting is
/// off, and end at shutdown. A thread in a slow lookup ends after it.
fn start_resolvers(shared: &Arc<Shared>) {
    for i in 0..RESOLVERS {
        let worker = Arc::clone(shared);
        let spawned = thread::Builder::new()
            .name(format!("cornwall-dns-{i}"))
            .spawn(move || {
                let shared = worker;
                while !shared.stopping.load(Ordering::Relaxed) {
                    let next = if read(&shared.lookup_settings).reverse_dns {
                        lock(&shared.names).next_lookup()
                    } else {
                        None
                    };
                    let Some(ip) = next else {
                        thread::sleep(Duration::from_millis(300));
                        continue;
                    };
                    let name = crate::lookup::reverse_dns(ip);
                    lock(&shared.names).put(ip, name, unix_now());
                }
            });
        if spawned.is_err() {
            // Names are optional. Without threads, connections show none.
            break;
        }
    }
}

/// Opens the GeoIP file in the data folder, if there is one.
fn load_geoip(data_dir: &Path) -> (Option<GeoDb>, Option<String>) {
    let path = data_dir.join(GEOIP_FILE);
    if !path.exists() {
        return (None, None);
    }
    match GeoDb::open(&path) {
        Ok(db) => (Some(db), None),
        Err(e) => (None, Some(e)),
    }
}

/// Reads the vendor list in the data folder, if there is one.
fn load_vendors(data_dir: &Path) -> (VendorTable, Option<String>) {
    let path = data_dir.join(VENDORS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => (VendorTable::from_tsv(&text), None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (VendorTable::default(), None),
        Err(e) => (
            VendorTable::default(),
            Some(format!("Cornwall could not read {}: {e}", path.display())),
        ),
    }
}

/// Turns the saved upload limits on again, on a background thread.
/// Windows clears QoS policies when it restarts, so this runs at every
/// start. Without the rights, or without saved limits, it does nothing.
/// On Linux it starts the helper for the saved blocks and limits.
fn reapply_limits(shared: &Arc<Shared>) {
    if !shared.source.capabilities().shaping {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let worker = Arc::clone(shared);
        let spawned = thread::Builder::new()
            .name("cornwall-limits".into())
            .spawn(move || {
                let shared = worker;
                let _fw = lock(&shared.firewall);
                if let Err(e) = sync_linux(&shared, true) {
                    *write(&shared.shaping_error) = Some(format!(
                        "Your saved blocks and upload limits are off. {e} Block or limit an \
                         app to try again."
                    ));
                }
            });
        if let Err(e) = spawned {
            *write(&shared.shaping_error) = Some(format!(
                "Cornwall could not turn on the saved blocks and upload limits: {e}"
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    reapply_windows_limits(shared);
}

#[cfg(not(target_os = "linux"))]
fn reapply_windows_limits(shared: &Arc<Shared>) {
    let worker = Arc::clone(shared);
    let spawned = thread::Builder::new()
        .name("cornwall-limits".into())
        .spawn(move || {
            let shared = worker;
            let _sh = lock(&shared.shaping);
            let limits = match lock(&shared.store).limits() {
                Ok(l) if l.is_empty() => return,
                Ok(l) => l,
                Err(e) => {
                    *write(&shared.shaping_error) = Some(e.to_string());
                    return;
                }
            };
            *write(&shared.shaping_error) = crate::shaping::reapply(&limits).err();
        });
    if let Err(e) = spawned {
        *write(&shared.shaping_error) = Some(format!(
            "Cornwall could not turn on the saved upload limits: {e}"
        ));
    }
}

/// Linux, as root through sudo: gives the new files in the data folder to
/// the sudo user. Elsewhere it does nothing.
fn hand_back(dir: &Path) {
    #[cfg(target_os = "linux")]
    backend::hand_to_sudo_user(dir);
    #[cfg(not(target_os = "linux"))]
    let _ = dir;
}

/// Sends the saved blocks and limits to the Linux root helper.
///
/// `start`: start the helper (pkexec asks for the password) when it does
/// not run. Without `start`, or with no rule to send, a helper that does
/// not run stays off. Locks the helper, then the store.
#[cfg(target_os = "linux")]
fn sync_linux(shared: &Shared, start: bool) -> Result<(), String> {
    use crate::linuxctl::client::{ApplyError, Client};
    let mut ctl = lock(&shared.control);
    let rules = {
        let store = lock(&shared.store);
        let blocks = store.blocks().map_err(|e| e.to_string())?;
        let limits = store.limits().map_err(|e| e.to_string())?;
        crate::linuxctl::rules_from(&blocks, &limits)
    };
    if !ctl.as_mut().is_some_and(|c| c.alive()) {
        *ctl = None;
        if !start || rules.is_empty() {
            return Ok(());
        }
        *ctl = Some(Client::start()?);
    }
    let Some(client) = ctl.as_mut() else {
        return Ok(());
    };
    match client.apply(&rules) {
        Ok(()) => {
            *write(&shared.shaping_error) = None;
            Ok(())
        }
        Err(ApplyError::Rejected(e)) => Err(e),
        Err(ApplyError::Stopped(e)) => {
            *ctl = None;
            Err(e)
        }
    }
}

/// Usage in the current data plan cycle. Locks the store, then the live data.
fn plan_status_of(shared: &Shared) -> Result<DataPlanStatus, String> {
    let store = lock(&shared.store);
    let plan = store.data_plan().map_err(|e| e.to_string())?;
    let (start_d, end_d) = cycle_bounds(Local::now().date_naive(), plan.cycle_day);
    let (start, end) = (local_midnight(start_d), local_midnight(end_d));
    let (rx, tx) = store.total_since(start).map_err(|e| e.to_string())?;
    let pending = read(&shared.live).pending.clone();
    drop(store);
    let mut used = rx.saturating_add(tx);
    if pending.minute >= minute_start(start) {
        used = used.saturating_add(pending.rx).saturating_add(pending.tx);
    }
    Ok(plan_status_from(plan, used, start, end))
}

/// The running engine. Create one with [`Engine::start`]. Dropping it stops
/// the sampler thread and writes the current minute to SQLite.
pub struct Engine {
    shared: Arc<Shared>,
    /// The stop channel and the sampler thread, until [`Engine::shutdown`].
    sampler: Mutex<Option<(mpsc::Sender<()>, JoinHandle<()>)>>,
}

impl Engine {
    /// Opens `<data_dir>/cornwall.db`, starts the backend and the sampler.
    ///
    /// Fails only if the data folder or the database cannot be opened. A
    /// missing backend is not an error: see [`Engine::capabilities`].
    pub fn start(data_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Cornwall could not create its data folder {}: {e}",
                data_dir.display()
            )
        })?;
        let db = data_dir.join(DB_FILE);
        let store = Store::open(&db)
            .map_err(|e| format!("Cornwall could not open its database {}: {e}", db.display()))?;
        hand_back(data_dir);

        let now = unix_now();
        // A damaged or unreadable setting falls back to all alerts on.
        let alert_settings = store.alert_settings().unwrap_or_default();
        let lookup_settings = store.lookup_settings().unwrap_or_default();
        let (geoip, geoip_error) = load_geoip(data_dir);
        let (vendors, vendors_error) = load_vendors(data_dir);
        let shared = Arc::new(Shared {
            data_dir: data_dir.to_path_buf(),
            store: Mutex::new(store),
            source: backend::start(),
            live: RwLock::new(Live {
                seq: 0,
                ts: now,
                rx_bps: 0,
                tx_bps: 0,
                apps: Vec::new(),
                history: VecDeque::with_capacity(HISTORY_LEN),
                pending: MinuteBucket::new(minute_start(now)),
                store_error: None,
            }),
            procs: Mutex::new(ProcCache::new()),
            firewall: Mutex::new(()),
            alerter: Mutex::new(Alerter::new()),
            alert_settings: RwLock::new(alert_settings),
            shaping: Mutex::new(()),
            shaping_error: RwLock::new(None),
            #[cfg(target_os = "linux")]
            control: Mutex::new(None),
            lookup_settings: RwLock::new(lookup_settings),
            names: Mutex::new(NameCache::new()),
            geoip: RwLock::new(geoip),
            geoip_error: RwLock::new(geoip_error),
            vendors: RwLock::new(vendors),
            vendors_error: RwLock::new(vendors_error),
            stopping: AtomicBool::new(false),
        });
        reapply_limits(&shared);
        start_resolvers(&shared);

        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let thread_shared = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("cornwall-sampler".into())
            .spawn(move || Sampler::new(thread_shared).run(&stop_rx))
            .map_err(|e| format!("Cornwall could not start its sampler thread: {e}"))?;

        Ok(Self {
            shared,
            sampler: Mutex::new(Some((stop_tx, thread))),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.shared.data_dir
    }

    pub fn capabilities(&self) -> Capabilities {
        self.shared.source.capabilities()
    }

    /// Live speeds, per-app rates and the last 5 minutes of the graph.
    pub fn snapshot(&self) -> Snapshot {
        let live = read(&self.shared.live);
        Snapshot {
            seq: live.seq,
            ts: live.ts,
            rx_bps: live.rx_bps,
            tx_bps: live.tx_bps,
            apps: live.apps.clone(),
            history: live.history.iter().copied().collect(),
            capabilities: self.shared.source.capabilities(),
            store_error: live.store_error.clone(),
        }
    }

    /// Open TCP and UDP sockets with process names.
    pub fn connections(&self) -> Result<Vec<Connection>, String> {
        let sockets = get_sockets_info(
            AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
            ProtocolFlags::TCP | ProtocolFlags::UDP,
        )
        .map_err(|e| format!("Cornwall could not read the list of connections: {e:?}"))?;

        let pids: Vec<u32> = sockets
            .iter()
            .filter_map(|s| s.associated_pids.first().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut procs = lock(&self.shared.procs);
        procs.resolve(&pids, &[]);

        let mut out: Vec<Connection> = sockets
            .into_iter()
            .map(|s| {
                let pid = s.associated_pids.first().copied();
                let process = pid.and_then(|p| procs.get(p)).map(|i| i.name.clone());
                match s.protocol_socket_info {
                    ProtocolSocketInfo::Tcp(t) => {
                        let has_remote = !t.remote_addr.is_unspecified();
                        Connection {
                            protocol: "tcp".into(),
                            local_addr: t.local_addr.to_string(),
                            local_port: t.local_port,
                            remote_addr: has_remote.then(|| t.remote_addr.to_string()),
                            remote_port: has_remote.then_some(t.remote_port),
                            state: Some(format!("{:?}", t.state)),
                            pid,
                            process,
                            remote_name: None,
                            remote_place: None,
                        }
                    }
                    ProtocolSocketInfo::Udp(u) => Connection {
                        protocol: "udp".into(),
                        local_addr: u.local_addr.to_string(),
                        local_port: u.local_port,
                        remote_addr: None,
                        remote_port: None,
                        state: None,
                        pid,
                        process,
                        remote_name: None,
                        remote_place: None,
                    },
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.process
                .cmp(&b.process)
                .then(a.protocol.cmp(&b.protocol))
                .then(a.local_port.cmp(&b.local_port))
        });
        drop(procs);
        self.add_names_and_places(&mut out);
        Ok(out)
    }

    /// Adds the host name and the place of each remote address, as far as
    /// the user turned them on. Names that are not known yet are queued and
    /// come with a later call.
    fn add_names_and_places(&self, conns: &mut [Connection]) {
        let dns = read(&self.shared.lookup_settings).reverse_dns;
        let geoip = read(&self.shared.geoip);
        if !dns && geoip.is_none() {
            return;
        }
        let now = unix_now();
        let mut names = dns.then(|| lock(&self.shared.names));
        let mut places: HashMap<std::net::IpAddr, Option<String>> = HashMap::new();
        for c in conns.iter_mut() {
            let Some(ip) = c
                .remote_addr
                .as_deref()
                .and_then(|a| a.parse::<std::net::IpAddr>().ok())
                .map(crate::lookup::canonical)
            else {
                continue;
            };
            if let Some(n) = names.as_mut() {
                c.remote_name = n.name(ip, now);
            }
            if let Some(db) = geoip.as_ref() {
                c.remote_place = places.entry(ip).or_insert_with(|| db.place(ip)).clone();
            }
        }
    }

    // ---- Names and places ----

    pub fn lookup_settings(&self) -> LookupSettings {
        *read(&self.shared.lookup_settings)
    }

    /// Saves the lookup choices. Turning reverse DNS off stops the lookups
    /// that wait.
    pub fn set_lookup_settings(&self, settings: LookupSettings) -> Result<(), String> {
        lock(&self.shared.store)
            .set_lookup_settings(&settings)
            .map_err(|e| e.to_string())?;
        *write(&self.shared.lookup_settings) = settings;
        if !settings.reverse_dns {
            lock(&self.shared.names).clear_queue();
        }
        Ok(())
    }

    pub fn geoip_status(&self) -> GeoIpStatus {
        match read(&self.shared.geoip).as_ref() {
            Some(db) => db.status(),
            None => GeoIpStatus {
                error: read(&self.shared.geoip_error).clone(),
                ..GeoIpStatus::default()
            },
        }
    }

    /// Checks the `.mmdb` file at `src`, copies it into the data folder and
    /// uses it. The copy moves with the data folder, for example on a USB
    /// stick. An old file is replaced only when the new one is good.
    pub fn import_geoip(&self, src: &Path) -> Result<GeoIpStatus, String> {
        let db = GeoDb::open(src)?;
        let dest = self.shared.data_dir.join(GEOIP_FILE);
        let tmp = self.shared.data_dir.join(format!("{GEOIP_FILE}.tmp"));
        let copied = std::fs::copy(src, &tmp).and_then(|_| std::fs::rename(&tmp, &dest));
        if let Err(e) = copied {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "Cornwall could not copy the GeoIP file into {}: {e}",
                self.shared.data_dir.display()
            ));
        }
        hand_back(&self.shared.data_dir);
        let status = db.status();
        *write(&self.shared.geoip) = Some(db);
        *write(&self.shared.geoip_error) = None;
        Ok(status)
    }

    /// Stops using the GeoIP file and deletes the copy in the data folder.
    pub fn remove_geoip(&self) -> Result<(), String> {
        *write(&self.shared.geoip) = None;
        *write(&self.shared.geoip_error) = None;
        let path = self.shared.data_dir.join(GEOIP_FILE);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Cornwall could not delete {}: {e}", path.display())),
        }
    }

    /// Total bytes over the last `hours` hours, in buckets sized for a chart.
    pub fn history(&self, hours: u32) -> Result<Vec<UsageBucket>, String> {
        let hours = hours.clamp(1, MAX_HISTORY_HOURS);
        let since = unix_now() - i64::from(hours) * 3600;
        let bucket = bucket_secs_for(hours);
        // Hold the store lock while reading the unsaved minute: the sampler
        // saves a finished minute under the same lock, so no minute is
        // missing from both (lock order: store, then live).
        let store = lock(&self.shared.store);
        let stored = store
            .totals_bucketed(since, bucket)
            .map_err(|e| e.to_string())?;
        let pending = read(&self.shared.live).pending.clone();
        drop(store);
        Ok(merge_pending_into_history(stored, &pending, since, bucket))
    }

    /// Bytes per app name over the last `hours` hours, largest first.
    pub fn top_apps(&self, hours: u32) -> Result<Vec<AppUsage>, String> {
        let hours = hours.clamp(1, MAX_HISTORY_HOURS);
        let since = unix_now() - i64::from(hours) * 3600;
        let store = lock(&self.shared.store);
        let stored = store.apps_since(since).map_err(|e| e.to_string())?;
        let pending = read(&self.shared.live).pending.clone();
        drop(store);
        Ok(merge_pending_into_apps(stored, &pending))
    }

    /// Usage in the current data plan cycle.
    pub fn plan_status(&self) -> Result<DataPlanStatus, String> {
        plan_status_of(&self.shared)
    }

    /// Validates and saves the plan, then returns the new status.
    /// The levels of the new plan alert again, also in the current cycle.
    pub fn set_plan(&self, plan: DataPlan) -> Result<DataPlanStatus, String> {
        {
            let store = lock(&self.shared.store);
            store.set_data_plan(&plan).map_err(|e| e.to_string())?;
            store.clear_plan_alerted().map_err(|e| e.to_string())?;
        }
        self.plan_status()
    }

    /// Runs `f` with the store locked (devices, blocks).
    pub fn with_store<R>(&self, f: impl FnOnce(&mut Store) -> R) -> R {
        f(&mut lock(&self.shared.store))
    }

    // ---- LAN devices ----

    /// Scans the local network and returns the devices found, sorted by IP.
    /// A deep scan sends one datagram to each host of the local /24 first
    /// and takes about two seconds. Call it on a background thread.
    pub fn scan_devices(&self, deep: bool) -> Result<Vec<Device>, String> {
        // The slow part runs without the store lock, so the sampler does
        // not wait for it.
        let entries = crate::devices::discover(deep)?;
        let mut devices = crate::devices::record(&lock(&self.shared.store), &entries, unix_now())?;
        self.add_vendors(&mut devices);
        Ok(devices)
    }

    /// Adds the maker of each device from the vendor list, if there is one.
    fn add_vendors(&self, devices: &mut [Device]) {
        let vendors = read(&self.shared.vendors);
        for d in devices.iter_mut() {
            d.vendor = vendors.vendor(&d.mac).map(str::to_string);
        }
    }

    pub fn vendor_status(&self) -> VendorStatus {
        VendorStatus {
            error: read(&self.shared.vendors_error).clone(),
            ..read(&self.shared.vendors).status()
        }
    }

    /// Reads the IEEE listing files at `paths` and adds their entries to
    /// the vendor list. A file that fails stops the import, and the old
    /// list stays. The list is saved in the data folder, so the original
    /// files are not needed later.
    pub fn import_vendors(&self, paths: &[PathBuf]) -> Result<VendorStatus, String> {
        let mut added = VendorTable::default();
        for p in paths {
            added.merge(crate::vendors::read_listing(p)?);
        }
        let mut table = read(&self.shared.vendors).clone();
        table.merge(added);
        let dest = self.shared.data_dir.join(VENDORS_FILE);
        let tmp = self.shared.data_dir.join(format!("{VENDORS_FILE}.tmp"));
        let saved = std::fs::write(&tmp, table.to_tsv()).and_then(|_| std::fs::rename(&tmp, &dest));
        if let Err(e) = saved {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "Cornwall could not save the vendor list in {}: {e}",
                self.shared.data_dir.display()
            ));
        }
        hand_back(&self.shared.data_dir);
        let status = table.status();
        *write(&self.shared.vendors) = table;
        *write(&self.shared.vendors_error) = None;
        Ok(status)
    }

    /// Stops showing vendors and deletes the list in the data folder.
    pub fn remove_vendors(&self) -> Result<(), String> {
        *write(&self.shared.vendors) = VendorTable::default();
        *write(&self.shared.vendors_error) = None;
        let path = self.shared.data_dir.join(VENDORS_FILE);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Cornwall could not delete {}: {e}", path.display())),
        }
    }

    /// Sets the custom name of a device. An empty name removes it.
    pub fn rename_device(&self, mac: &str, name: &str) -> Result<(), String> {
        lock(&self.shared.store)
            .rename_device(mac, name)
            .map_err(|e| e.to_string())
    }

    /// Every device that Cornwall has seen on the current home network.
    /// Devices of other networks (another Wi-Fi, a virtual machine) stay
    /// saved but are not listed.
    pub fn known_devices(&self) -> Result<Vec<Device>, String> {
        let lan = crate::devices::current_lan();
        let all = lock(&self.shared.store)
            .devices()
            .map_err(|e| e.to_string())?;
        let mut list: Vec<Device> = match lan {
            Some(net) => all
                .into_iter()
                .filter(|d| {
                    d.ip.parse()
                        .is_ok_and(|ip| crate::devices::in_network(ip, net))
                })
                .collect(),
            None => all,
        };
        self.add_vendors(&mut list);
        Ok(list)
    }

    // ---- Alerts ----

    pub fn alert_settings(&self) -> AlertSettings {
        *read(&self.shared.alert_settings)
    }

    /// Saves which alerts are on. Waiting alerts of kinds turned off are dropped.
    pub fn set_alert_settings(&self, settings: AlertSettings) -> Result<(), String> {
        lock(&self.shared.store)
            .set_alert_settings(&settings)
            .map_err(|e| e.to_string())?;
        *write(&self.shared.alert_settings) = settings;
        lock(&self.shared.alerter).apply_settings(settings);
        Ok(())
    }

    /// The alerts to show now. The rate limits are applied here, so call
    /// it every few seconds; events held back come out in a later call.
    pub fn take_alerts(&self) -> Vec<Alert> {
        let settings = self.alert_settings();
        let mut alerter = lock(&self.shared.alerter);
        alerter.apply_settings(settings);
        alerter.take(unix_now())
    }

    // ---- Firewall blocks ----

    /// Blocks all network traffic of the program at `path`. `minutes`:
    /// `None` is permanent; otherwise the block ends by itself after that
    /// time. Runs netsh: call it on a background thread.
    pub fn block_app(&self, path: &str, minutes: Option<u32>) -> Result<BlockRule, String> {
        // Bad input gets its own message, before the rights check.
        crate::firewall::validate_path(path)?;
        crate::firewall::validate_minutes(minutes)?;
        if is_own_exe(path) {
            return Err(
                "Cornwall cannot block itself. It would stop its own network scans.".into(),
            );
        }
        self.require_firewall()?;
        let _fw = lock(&self.shared.firewall);
        #[cfg(target_os = "linux")]
        {
            self.block_linux(path, minutes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let rule = crate::firewall::block(path, minutes, unix_now())?;
            let saved = lock(&self.shared.store).add_block(&rule.path, rule.created, rule.expires);
            if let Err(e) = saved {
                // Without a saved entry, Cornwall would not remove the rule
                // later, so take it away now.
                let _ = crate::firewall::unblock(path);
                return Err(e.to_string());
            }
            Ok(rule)
        }
    }

    /// Removes the block of the program at `path`.
    pub fn unblock_app(&self, path: &str) -> Result<(), String> {
        crate::firewall::validate_path(path)?;
        self.require_firewall()?;
        let _fw = lock(&self.shared.firewall);
        #[cfg(target_os = "linux")]
        {
            self.unblock_linux(path)
        }
        #[cfg(not(target_os = "linux"))]
        {
            crate::firewall::unblock(path)?;
            lock(&self.shared.store)
                .remove_block(path)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    /// All blocks that Cornwall made, oldest first.
    pub fn list_blocks(&self) -> Result<Vec<BlockRule>, String> {
        crate::firewall::list(&lock(&self.shared.store))
    }

    // ---- Upload limits ----

    /// Limits the upload speed of the program at `path` to `up_bps` bits
    /// per second. Runs PowerShell: call it on a background thread.
    pub fn limit_app(&self, path: &str, up_bps: u64) -> Result<SpeedLimit, String> {
        crate::shaping::validate_path(path)?;
        crate::shaping::validate_rate(up_bps)?;
        self.require_shaping()?;
        #[cfg(target_os = "linux")]
        {
            // Blocks and limits go to the helper together: one lock.
            let _fw = lock(&self.shared.firewall);
            self.limit_linux(path, up_bps)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _sh = lock(&self.shared.shaping);
            let limit = crate::shaping::limit(path, up_bps, unix_now())?;
            if let Err(e) = lock(&self.shared.store).set_limit(&limit) {
                // Without a saved entry, Cornwall would not remove the policy
                // later, so take it away now.
                let _ = crate::shaping::unlimit(path);
                return Err(e.to_string());
            }
            Ok(limit)
        }
    }

    /// Removes the upload limit of the program at `path`.
    pub fn unlimit_app(&self, path: &str) -> Result<(), String> {
        crate::shaping::validate_path(path)?;
        self.require_shaping()?;
        #[cfg(target_os = "linux")]
        {
            let _fw = lock(&self.shared.firewall);
            self.unlimit_linux(path)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _sh = lock(&self.shared.shaping);
            crate::shaping::unlimit(path)?;
            lock(&self.shared.store)
                .remove_limit(path)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    /// Removes every block and upload limit that Cornwall made, also rules
    /// that its list does not know, and empties the list. Returns what was
    /// removed, one item per line. Runs system tools (and on Linux asks for
    /// the password): call it on a background thread.
    pub fn remove_all_rules(&self) -> Result<Vec<String>, String> {
        let _fw = lock(&self.shared.firewall);
        #[cfg(not(target_os = "linux"))]
        let _sh = lock(&self.shared.shaping);
        let mut report = Vec::new();
        // Linux: stop the helper first. It removes its own rules when its
        // stdin closes; the clean-up then finds what an older helper left.
        #[cfg(target_os = "linux")]
        {
            let client = lock(&self.shared.control).take();
            if let Some(c) = client {
                if c.stop(Duration::from_secs(15)) {
                    report.push("The running helper: it removed its rules and stopped".to_string());
                }
            }
        }
        match crate::cleanup::remove_system_rules() {
            Ok(removed) => report.extend(removed),
            // Windows: the rules that are left still work, so the list
            // stays as it is.
            #[cfg(not(target_os = "linux"))]
            Err(e) => return Err(e),
            // Linux: the helper is stopped, so no rule works any more. The
            // list must not say otherwise. Only leftovers of an older
            // helper can remain.
            #[cfg(target_os = "linux")]
            Err(e) => {
                let _ = lock(&self.shared.store).clear_blocks_and_limits();
                *write(&self.shared.shaping_error) = None;
                return Err(format!(
                    "{e} Your blocks and upload limits are off, and Cornwall emptied its \
                     list. Rules that an older helper left can remain. Click Remove all \
                     Cornwall rules again to remove them."
                ));
            }
        }
        let (blocks, limits) = lock(&self.shared.store)
            .clear_blocks_and_limits()
            .map_err(|e| e.to_string())?;
        if blocks + limits > 0 {
            report.push(format!(
                "Cornwall's list: {blocks} blocks and {limits} upload limits"
            ));
        }
        *write(&self.shared.shaping_error) = None;
        Ok(report)
    }

    /// The saved upload limits, and the start error, if any.
    pub fn list_limits(&self) -> Result<LimitList, String> {
        let limits = lock(&self.shared.store)
            .limits()
            .map_err(|e| e.to_string())?;
        let error = read(&self.shared.shaping_error).clone();
        Ok(LimitList { limits, error })
    }

    fn require_shaping(&self) -> Result<(), String> {
        let caps = self.capabilities();
        if caps.shaping {
            return Ok(());
        }
        Err(if caps.platform == "windows" {
            "Upload limits need administrator rights. Restart Cornwall as administrator."
                .to_string()
        } else if caps.platform == "linux" {
            linux_control_off()
        } else {
            "Speed limits are not supported on this platform. Cornwall can limit the upload \
             speed of apps only on Windows."
                .to_string()
        })
    }

    fn require_firewall(&self) -> Result<(), String> {
        let caps = self.capabilities();
        if caps.firewall {
            return Ok(());
        }
        Err(if caps.platform == "windows" {
            "Blocking apps needs administrator rights. Restart Cornwall as administrator."
                .to_string()
        } else if caps.platform == "linux" {
            linux_control_off()
        } else {
            "Blocking apps is not supported on this platform. Cornwall can block apps only \
             with Windows Firewall, on Windows."
                .to_string()
        })
    }
}

/// Why blocks and limits are off on Linux, for the user.
fn linux_control_off() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Err(e) = crate::linuxctl::client::available() {
            return e;
        }
    }
    "Blocking apps and upload limits are off on this computer.".to_string()
}

/// Linux: the store holds the rules; the helper gets the full list after
/// each change. If the helper does not take a change, the store goes back
/// to how it was. The caller holds the firewall lock.
#[cfg(target_os = "linux")]
impl Engine {
    fn block_linux(&self, path: &str, minutes: Option<u32>) -> Result<BlockRule, String> {
        let now = unix_now();
        let rule = BlockRule {
            path: path.to_string(),
            created: now,
            expires: crate::firewall::expires_at(now, minutes),
        };
        let before = self.find_block(path)?;
        lock(&self.shared.store)
            .add_block(&rule.path, rule.created, rule.expires)
            .map_err(|e| e.to_string())?;
        if let Err(e) = sync_linux(&self.shared, true) {
            let mut store = lock(&self.shared.store);
            let _ = match before {
                Some(b) => store.add_block(&b.path, b.created, b.expires),
                None => store.remove_block(path).map(|_| ()),
            };
            return Err(e);
        }
        Ok(rule)
    }

    fn unblock_linux(&self, path: &str) -> Result<(), String> {
        let before = self.find_block(path)?;
        lock(&self.shared.store)
            .remove_block(path)
            .map_err(|e| e.to_string())?;
        // No helper means no rule is in effect: no password for this.
        if let Err(e) = sync_linux(&self.shared, false) {
            if let Some(b) = before {
                let _ = lock(&self.shared.store).add_block(&b.path, b.created, b.expires);
            }
            return Err(e);
        }
        Ok(())
    }

    fn limit_linux(&self, path: &str, up_bps: u64) -> Result<SpeedLimit, String> {
        let limit = SpeedLimit {
            path: path.to_string(),
            up_bps,
            created: unix_now(),
        };
        let before = self.find_limit(path)?;
        lock(&self.shared.store)
            .set_limit(&limit)
            .map_err(|e| e.to_string())?;
        if let Err(e) = sync_linux(&self.shared, true) {
            let mut store = lock(&self.shared.store);
            let _ = match before {
                Some(l) => store.set_limit(&l),
                None => store.remove_limit(path).map(|_| ()),
            };
            return Err(e);
        }
        Ok(limit)
    }

    fn unlimit_linux(&self, path: &str) -> Result<(), String> {
        let before = self.find_limit(path)?;
        lock(&self.shared.store)
            .remove_limit(path)
            .map_err(|e| e.to_string())?;
        if let Err(e) = sync_linux(&self.shared, false) {
            if let Some(l) = before {
                let _ = lock(&self.shared.store).set_limit(&l);
            }
            return Err(e);
        }
        Ok(())
    }

    /// The saved block of `path`. The store compares paths like this.
    fn find_block(&self, path: &str) -> Result<Option<BlockRule>, String> {
        Ok(lock(&self.shared.store)
            .blocks()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|b| b.path.eq_ignore_ascii_case(path)))
    }

    fn find_limit(&self, path: &str) -> Result<Option<SpeedLimit>, String> {
        Ok(lock(&self.shared.store)
            .limits()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|l| l.path.eq_ignore_ascii_case(path)))
    }
}

impl Engine {
    /// Stops the sampler and writes the current minute to SQLite. Call it
    /// before the app exits; later calls do nothing. Dropping the engine
    /// calls it too.
    pub fn shutdown(&self) {
        self.shared.stopping.store(true, Ordering::Relaxed);
        let taken = lock(&self.sampler).take();
        if let Some((tx, thread)) = taken {
            let _ = tx.send(());
            let _ = thread.join();
        }
        // The last minute was just written; WAL files may be new.
        hand_back(&self.shared.data_dir);
        // Closing the pipe makes the helper remove its rules and end. While
        // a password dialog is open, the lock is busy; the pipe then closes
        // when the process ends, which has the same effect.
        #[cfg(target_os = "linux")]
        {
            if let Ok(mut ctl) = self.shared.control.try_lock() {
                *ctl = None;
            }
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Sampler thread
// ---------------------------------------------------------------------------

struct Sampler {
    shared: Arc<Shared>,
    networks: Option<Networks>,
    /// Last counter reading per PID.
    prev: HashMap<u32, PidBytes>,
    /// Bytes per PID since Cornwall started watching it.
    totals: HashMap<u32, PidBytes>,
    last_tick: Instant,
    ticks: u64,
    last_maintenance_minute: Option<i64>,
    last_prune: Option<i64>,
    aligner: Aligner,
    /// The source records bytes by event time (ETW).
    timed: bool,
    /// Unix ms of the previous tick: the cut time for a timed source.
    prev_tick_ms: i64,
    /// Finished minutes whose write failed, oldest first.
    unsaved: VecDeque<MinuteBucket>,
    /// App names that have used the network, to find new ones.
    known_apps: HashSet<String>,
    /// New apps are learned silently until this time (fresh database).
    learn_apps_until: i64,
    /// New-device alerts were on at the last device check. When they come
    /// back on, the next check only learns: devices that joined while the
    /// alert was off are not news.
    device_alerts_on: bool,
    /// The last tick published a store error.
    had_store_error: bool,
}

impl Sampler {
    fn new(shared: Arc<Shared>) -> Self {
        let known_apps = lock(&shared.store).known_apps().unwrap_or_default();
        let learn_apps_until = if known_apps.is_empty() {
            unix_now() + LEARN_APPS_SECS
        } else {
            0
        };
        let device_alerts_on = read(&shared.alert_settings).new_device;
        let timed = shared.source.counters().is_timed();
        let delay = usize::from(timed);
        Self {
            shared,
            networks: Networks::new_with_refreshed_list().ok(),
            prev: HashMap::new(),
            totals: HashMap::new(),
            last_tick: Instant::now(),
            ticks: 0,
            last_maintenance_minute: None,
            last_prune: None,
            aligner: Aligner::new(delay),
            timed,
            prev_tick_ms: unix_now_ms(),
            unsaved: VecDeque::new(),
            had_store_error: false,
            known_apps,
            learn_apps_until,
            device_alerts_on,
        }
    }

    fn run(mut self, stop_rx: &mpsc::Receiver<()>) {
        let mut next = Instant::now() + TICK;
        loop {
            let wait = next.saturating_duration_since(Instant::now());
            match stop_rx.recv_timeout(wait) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                // A stop message, or the engine is gone.
                _ => break,
            }
            self.tick();
            next += TICK;
            // After a sleep or a long pause, do not run many ticks in a row.
            let now = Instant::now();
            if next < now {
                next = now + TICK;
            }
        }
        self.flush_pending();
    }

    fn tick(&mut self) {
        let now_ts = unix_now();
        self.ticks += 1;

        // 1. Interface counters first, and the tick time right at that
        //    reading (the middle of the call), so the per-app cut below
        //    and the interface reading describe the same instant.
        let before_ms = unix_now_ms();
        let (raw_rx, raw_tx) = self.interface_bytes();
        let now_ms = before_ms + (unix_now_ms() - before_ms) / 2;
        let elapsed_ms = u64::try_from(self.last_tick.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_tick = Instant::now();

        // 2. Per-PID deltas. A timed source is read up to the previous
        //    tick's time: that interval is complete.
        let counters = self.shared.source.counters();
        let absolute = counters.is_absolute();
        let cut_ms = if self.timed {
            self.prev_tick_ms
        } else {
            now_ms
        };
        self.prev_tick_ms = now_ms;
        let now_bytes = counters.bytes_until(cut_ms);
        let mut deltas: HashMap<u32, PidBytes> = HashMap::with_capacity(now_bytes.len());
        for (&pid, &v) in &now_bytes {
            let d = delta(self.prev.get(&pid).copied(), v, absolute);
            let t = self.totals.entry(pid).or_default();
            t.rx = t.rx.saturating_add(d.rx);
            t.tx = t.tx.saturating_add(d.tx);
            deltas.insert(pid, d);
        }
        self.prev = now_bytes;

        // 3. Interface totals, aligned with the per-app data.
        let (if_rx, if_tx, if_ms) = self.aligner.push(raw_rx, raw_tx, elapsed_ms);

        // 4. Names, then the app list.
        let active: Vec<u32> = self
            .totals
            .iter()
            .filter(|(_, t)| t.rx > 0 || t.tx > 0)
            .map(|(&p, _)| p)
            .collect();
        let mut apps = Vec::with_capacity(active.len());
        let mut minute_apps: Vec<(String, u64, u64)> = Vec::new();
        {
            let mut procs = lock(&self.shared.procs);
            // PIDs with traffic now are checked for reuse every tick, so a
            // new process never shows under the name of an old one.
            let with_traffic: Vec<u32> = deltas
                .iter()
                .filter(|(_, d)| d.rx > 0 || d.tx > 0)
                .map(|(&p, _)| p)
                .collect();
            for pid in procs.resolve(&active, &with_traffic) {
                // Start the new process's total from this tick.
                let d = deltas.get(&pid).copied().unwrap_or_default();
                self.totals.insert(pid, d);
            }
            for pid in active {
                let info = procs.get(pid);
                let name = counters
                    .name(pid)
                    .or_else(|| info.map(|i| i.name.clone()))
                    .unwrap_or_else(|| format!("PID {pid}"));
                let d = deltas.get(&pid).copied().unwrap_or_default();
                let t = self.totals.get(&pid).copied().unwrap_or_default();
                if d.rx > 0 || d.tx > 0 {
                    minute_apps.push((name.clone(), d.rx, d.tx));
                }
                apps.push(AppTraffic {
                    pid,
                    name,
                    exe: info.and_then(|i| i.exe.clone()),
                    // Same interval as the interface reading.
                    rx_bps: per_second(d.rx, if_ms),
                    tx_bps: per_second(d.tx, if_ms),
                    rx_total: t.rx,
                    tx_total: t.tx,
                });
            }
        }
        apps.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps)
                .cmp(&(a.rx_bps + a.tx_bps))
                .then((b.rx_total + b.tx_total).cmp(&(a.rx_total + a.tx_total)))
                .then(a.pid.cmp(&b.pid))
        });
        apps.truncate(MAX_APPS);

        // New app names. Saved below, with the store lock.
        let new_apps: Vec<String> = minute_apps
            .iter()
            .map(|(name, _, _)| name)
            .filter(|n| !is_placeholder_name(n) && !self.known_apps.contains(*n))
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !new_apps.is_empty() {
            self.known_apps.extend(new_apps.iter().cloned());
            if now_ts >= self.learn_apps_until && read(&self.shared.alert_settings).new_app {
                let mut alerter = lock(&self.shared.alerter);
                for n in &new_apps {
                    alerter.new_app(n.clone());
                }
            }
        }

        // 5. Publish, and close the minute if a new one started.
        let minute = minute_start(now_ts);
        // Lock order: store, then live. The store lock is held across the
        // swap of the minute and its save, so a reader never sees a
        // finished minute in neither place.
        let shared = Arc::clone(&self.shared);
        let mut store = lock(&shared.store);
        let finished = {
            let mut live = write(&shared.live);
            let finished = (live.pending.minute != minute)
                .then(|| std::mem::replace(&mut live.pending, MinuteBucket::new(minute)));
            live.pending.rx = live.pending.rx.saturating_add(if_rx);
            live.pending.tx = live.pending.tx.saturating_add(if_tx);
            for (name, rx, tx) in &minute_apps {
                live.pending.add_app(name, *rx, *tx);
            }
            live.seq = self.ticks;
            live.ts = now_ts;
            live.rx_bps = per_second(if_rx, if_ms);
            live.tx_bps = per_second(if_tx, if_ms);
            live.apps = apps;
            if live.history.len() == HISTORY_LEN {
                live.history.pop_front();
            }
            let point = RatePoint {
                ts: now_ts,
                rx_bps: live.rx_bps,
                tx_bps: live.tx_bps,
            };
            live.history.push_back(point);
            finished
        };
        if let Some(b) = finished {
            queue_unsaved(&mut self.unsaved, b);
        }
        let mut error = save_unsaved(&mut self.unsaved, &mut store);
        if !new_apps.is_empty() {
            if let Err(e) = store.add_known_apps(&new_apps, now_ts) {
                error.get_or_insert_with(|| store_error_text(&e));
            }
        }

        // 6. Maintenance, once a minute.
        let maintenance = self.last_maintenance_minute != Some(minute);
        if maintenance {
            self.last_maintenance_minute = Some(minute);
            if self
                .last_prune
                .is_none_or(|t| now_ts.saturating_sub(t) >= PRUNE_EVERY_SECS)
            {
                self.last_prune = Some(now_ts);
                if let Err(e) = store.prune(now_ts - RETENTION_SECS) {
                    error.get_or_insert_with(|| store_error_text(&e));
                }
            }
        }
        // Publish the error, or clear it once a write works again.
        if error.is_some() || self.had_store_error {
            self.had_store_error = error.is_some();
            write(&shared.live).store_error = error;
        }
        drop(store);
        if maintenance {
            self.expire_blocks(now_ts);
            self.check_plan();
        }
        if self.ticks.is_multiple_of(DEVICE_CHECK_EVERY_TICKS) {
            self.check_devices(now_ts);
        }
        if self.ticks.is_multiple_of(REAP_EVERY_TICKS) {
            self.forget_exited(&counters);
        }
    }

    /// Reports a data plan level once per cycle. Runs once a minute.
    fn check_plan(&self) {
        if !read(&self.shared.alert_settings).data_plan {
            return;
        }
        let Ok(status) = plan_status_of(&self.shared) else {
            return;
        };
        let Some(level) = plan_level(status.plan.cap_bytes, status.warn, status.over) else {
            return;
        };
        let store = lock(&self.shared.store);
        let done = store
            .plan_alerted()
            .ok()
            .flatten()
            .is_some_and(|(cycle, l)| cycle == status.cycle_start && l >= level);
        // Save first: if the save fails, no alert, so no repeat every minute.
        if done || store.set_plan_alerted(status.cycle_start, level).is_err() {
            return;
        }
        drop(store);
        lock(&self.shared.alerter).plan_level(level, status.percent);
    }

    /// Reads the ARP table (nothing is sent) and reports devices that
    /// Cornwall had never seen. The first check on a fresh database, and
    /// the first check after the alert is turned back on, only learn, so
    /// they do not alert for every device in the house.
    fn check_devices(&mut self, now: i64) {
        let on = read(&self.shared.alert_settings).new_device;
        let turned_on = on && !self.device_alerts_on;
        self.device_alerts_on = on;
        if !on {
            return;
        }
        let Ok(entries) = crate::devices::discover(false) else {
            return;
        };
        let store = lock(&self.shared.store);
        let learning = turned_on || store.device_count().map_or(true, |n| n == 0);
        let Ok(devices) = crate::devices::record(&store, &entries, now) else {
            return;
        };
        drop(store);
        if learning {
            return;
        }
        let vendors = read(&self.shared.vendors);
        let mut alerter = lock(&self.shared.alerter);
        for d in devices.into_iter().filter(|d| d.is_new) {
            let label = match (&d.custom_name, vendors.vendor(&d.mac)) {
                (Some(n), _) => format!("{n} ({})", d.ip),
                (None, Some(v)) => format!("{} ({v})", d.ip),
                (None, None) => format!("{} ({})", d.ip, d.mac),
            };
            alerter.new_device(label);
        }
    }

    fn interface_bytes(&mut self) -> (u64, u64) {
        let Some(nets) = self.networks.as_mut() else {
            return (0, 0);
        };
        nets.refresh(true);
        let mut real = (0u64, 0u64, false);
        let mut virt = (0u64, 0u64);
        for (name, data) in nets.iter() {
            let name = name.to_string_lossy();
            let loopback = is_loopback_name(&name)
                || (!data.ip_networks().is_empty()
                    && data.ip_networks().iter().all(|n| n.addr.is_loopback()));
            if loopback {
                continue;
            }
            let (rx, tx) = (data.received(), data.transmitted());
            if is_virtual_interface(&name, data.mac_address().is_unspecified()) {
                virt = (virt.0.saturating_add(rx), virt.1.saturating_add(tx));
            } else {
                real = (real.0.saturating_add(rx), real.1.saturating_add(tx), true);
            }
        }
        // With no real adapter at all (for example, the OS reports no MAC
        // addresses), count the others rather than show zero.
        if real.2 {
            (real.0, real.1)
        } else {
            virt
        }
    }

    fn flush_pending(&mut self) {
        let (held_rx, held_tx) = self.aligner.drain();
        let shared = Arc::clone(&self.shared);
        let mut store = lock(&shared.store);
        let b = {
            let mut live = write(&shared.live);
            let minute = live.pending.minute;
            let mut b = std::mem::replace(&mut live.pending, MinuteBucket::new(minute));
            b.rx = b.rx.saturating_add(held_rx);
            b.tx = b.tx.saturating_add(held_tx);
            b
        };
        queue_unsaved(&mut self.unsaved, b);
        // At shutdown there is nobody left to tell; what fails is lost.
        let _ = save_unsaved(&mut self.unsaved, &mut store);
    }

    /// Removes temporary firewall blocks whose time is over. A block whose
    /// rule cannot be removed stays in the list and is tried again next
    /// minute.
    fn expire_blocks(&self, now: i64) {
        // A block or unblock from the UI is running: try again next minute
        // rather than stall the sampler. Under this lock the list cannot
        // change between the read below and the removal.
        let Ok(_fw) = self.shared.firewall.try_lock() else {
            return;
        };
        let blocks = match lock(&self.shared.store).blocks() {
            Ok(b) => b,
            Err(_) => return,
        };
        #[cfg(target_os = "linux")]
        {
            let expired: Vec<BlockRule> = blocks
                .into_iter()
                .filter(|b| b.expires.is_some_and(|t| t <= now))
                .collect();
            if !expired.is_empty() {
                for b in &expired {
                    let _ = lock(&self.shared.store).remove_block(&b.path);
                }
                if sync_linux(&self.shared, false).is_err() {
                    // Try again next minute.
                    let mut store = lock(&self.shared.store);
                    for b in &expired {
                        let _ = store.add_block(&b.path, b.created, b.expires);
                    }
                }
            }
            self.check_linux_helper();
        }
        #[cfg(not(target_os = "linux"))]
        {
            for b in blocks {
                if b.expires.is_some_and(|t| t <= now) && crate::firewall::unblock(&b.path).is_ok()
                {
                    let _ = lock(&self.shared.store).remove_block(&b.path);
                }
            }
        }
    }

    /// Says so in the Block & Limit tab when the Linux helper ended by
    /// itself (for example, it was stopped), because then no rule is in
    /// effect.
    #[cfg(target_os = "linux")]
    fn check_linux_helper(&self) {
        let Ok(mut ctl) = self.shared.control.try_lock() else {
            return;
        };
        if ctl.as_mut().is_some_and(|c| !c.alive()) {
            *ctl = None;
            *write(&self.shared.shaping_error) = Some(
                "The Cornwall helper stopped, so your blocks and upload limits are off. Block \
                 or limit an app to turn them on again."
                    .into(),
            );
        }
    }

    /// Forgets PIDs of processes that have exited, so the tables do not grow
    /// without limit.
    fn forget_exited(&mut self, counters: &backend::Counters) {
        let pids: Vec<u32> = self.prev.keys().copied().collect();
        let Some(alive) = lock(&self.shared.procs).alive(&pids) else {
            return;
        };
        counters.retain(|p| alive.contains(&p));
        self.prev.retain(|p, _| alive.contains(p));
        self.totals.retain(|p, _| alive.contains(p));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
    }

    #[test]
    fn reuse_is_a_different_start_time_for_a_cached_pid() {
        assert!(!is_reused(None, 100), "a new PID is not a reuse");
        assert!(!is_reused(Some(100), 100));
        assert!(is_reused(Some(100), 250));
    }

    #[test]
    fn resolve_reads_this_process_and_does_not_report_it_as_reused() {
        let me = std::process::id();
        let mut procs = ProcCache::new();
        assert!(procs.resolve(&[me], &[]).is_empty());
        let info = procs.get(me).cloned().expect("own process must resolve");
        assert!(!info.name.is_empty());
        // Checked again with traffic: same process, same start time.
        assert!(procs.resolve(&[me], &[me]).is_empty());
        // A cached entry with another start time is a reused PID.
        procs.cache.get_mut(&me).unwrap().start_time = info.start_time + 1;
        assert_eq!(procs.resolve(&[me], &[me]), vec![me]);
        assert_eq!(procs.get(me).unwrap().start_time, info.start_time);
    }

    #[test]
    fn tunnels_and_virtual_switches_are_left_out_of_the_total() {
        // Real adapters.
        for name in [
            "Wi-Fi",
            "Ethernet",
            "WLAN",
            "en0",
            "eth0",
            "wlp2s0",
            "Ethernet 2",
        ] {
            assert!(!is_virtual_interface(name, false), "{name}");
        }
        // Tunnels: no MAC address, whatever the name.
        for name in ["wg0", "utun3", "MyVPN", "tun0", "ppp0", "ipsec0"] {
            assert!(is_virtual_interface(name, true), "{name}");
        }
        // Virtual switches and bridges, which have a MAC address.
        for name in [
            "vEthernet (WSL (Hyper-V firewall))",
            "vEthernet (Default Switch)",
            "docker0",
            "veth12ab",
            "br-3f2a",
            "virbr0",
            "vmnet8",
            "vboxnet0",
            "bridge100",
            "VirtualBox Host-Only Network",
            "VMware Network Adapter VMnet1",
        ] {
            assert!(is_virtual_interface(name, false), "{name}");
        }
    }

    #[test]
    fn failed_minute_writes_are_kept_reported_and_retried() {
        let mut store = Store::open_in_memory().unwrap();
        let mut queue = VecDeque::new();
        let mut b = MinuteBucket::new(600);
        b.rx = 1_000;
        b.add_app("app", 900, 0);
        queue_unsaved(&mut queue, b);
        queue_unsaved(&mut queue, MinuteBucket::new(660)); // empty: not queued
        assert_eq!(queue.len(), 1);

        store.exec_for_test("DROP TABLE total_minute;");
        let err = save_unsaved(&mut queue, &mut store).expect("the write must fail");
        assert!(err.contains("cannot save"), "{err}");
        assert_eq!(queue.len(), 1, "a failed minute stays queued");

        store.exec_for_test(
            "CREATE TABLE total_minute (minute INTEGER PRIMARY KEY, \
             rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0);",
        );
        assert_eq!(save_unsaved(&mut queue, &mut store), None);
        assert!(queue.is_empty());
        assert_eq!(store.total_since(600).unwrap(), (1_000, 0));
    }

    #[test]
    fn unsaved_queue_keeps_at_most_one_day() {
        let mut queue = VecDeque::new();
        for i in 0..(MAX_UNSAVED as i64 + 5) {
            let mut b = MinuteBucket::new(i * 60);
            b.rx = 1;
            queue_unsaved(&mut queue, b);
        }
        assert_eq!(queue.len(), MAX_UNSAVED);
        assert_eq!(queue.front().unwrap().minute, 5 * 60, "oldest are dropped");
    }

    #[test]
    fn per_second_scales_by_elapsed_time() {
        assert_eq!(per_second(1000, 1000), 1000);
        assert_eq!(per_second(1000, 500), 2000);
        assert_eq!(per_second(1500, 1500), 1000);
        assert_eq!(per_second(10, 0), 10_000); // 0 ms is treated as 1 ms
        assert_eq!(per_second(u64::MAX, 1), u64::MAX);
    }

    #[test]
    fn aligner_pairs_interface_burst_with_late_etw_burst() {
        // Ticks from the admin diag run: the interface sees each burst one
        // tick before ETW does.
        let iface = [(66, 55), (541, 427), (7750, 3479), (144, 191), (331, 143)];
        let etw = [(0, 0), (0, 0), (173, 155), (7020, 3074), (0, 0)];

        let mut a = Aligner::new(1);
        let published: Vec<(u64, u64)> = iface
            .iter()
            .map(|&(rx, tx)| {
                let (r, t, _) = a.push(rx, tx, 1000);
                (r, t)
            })
            .collect();
        // Tick 4 now shows the interface burst together with the ETW burst.
        assert_eq!(published[3], (7750, 3479));
        assert!(published[3].0 >= etw[3].0 && published[3].1 >= etw[3].1);
        // Without alignment, tick 3 shows the burst with almost no app bytes.
        assert_eq!(published[2], (541, 427));
        // First tick: nothing held yet.
        assert_eq!(published[0], (0, 0));
        // The held tick is not lost at shutdown.
        assert_eq!(a.drain(), (331, 143));
        assert_eq!(a.drain(), (0, 0));
    }

    #[test]
    fn aligner_without_delay_passes_through() {
        let mut a = Aligner::new(0);
        assert_eq!(a.push(5, 6, 900), (5, 6, 900));
        assert_eq!(a.push(7, 8, 1100), (7, 8, 1100));
        assert_eq!(a.drain(), (0, 0));
    }

    #[test]
    fn aligner_uses_elapsed_time_of_the_held_tick() {
        let mut a = Aligner::new(1);
        assert_eq!(a.push(100, 0, 1500), (0, 0, 1500));
        assert_eq!(a.push(200, 0, 800), (100, 0, 1500));
    }

    #[test]
    fn loopback_names() {
        for n in ["lo", "lo0", "Loopback Pseudo-Interface 1", "LO0"] {
            assert!(is_loopback_name(n), "{n}");
        }
        for n in ["en0", "eth0", "Wi-Fi", "Ethernet 2", "wlp2s0", "local"] {
            assert!(!is_loopback_name(n), "{n}");
        }
    }

    #[test]
    fn cycle_bounds_before_on_and_after_cycle_day() {
        // On the cycle day: the cycle starts today.
        assert_eq!(
            cycle_bounds(d(2026, 12, 15), 15),
            (d(2026, 12, 15), d(2027, 1, 15))
        );
        // After it.
        assert_eq!(
            cycle_bounds(d(2026, 12, 31), 15),
            (d(2026, 12, 15), d(2027, 1, 15))
        );
        // Before it: the cycle started last month, across a year boundary.
        assert_eq!(
            cycle_bounds(d(2027, 1, 3), 15),
            (d(2026, 12, 15), d(2027, 1, 15))
        );
        // Day 28 in a short February, and day 1.
        assert_eq!(
            cycle_bounds(d(2027, 2, 27), 28),
            (d(2027, 1, 28), d(2027, 2, 28))
        );
        assert_eq!(
            cycle_bounds(d(2027, 3, 1), 1),
            (d(2027, 3, 1), d(2027, 4, 1))
        );
    }

    #[test]
    fn plan_status_thresholds() {
        let plan = DataPlan {
            cap_bytes: 1000,
            cycle_day: 1,
            warn_percent: 80,
        };
        let s = plan_status_from(plan, 799, 0, 1);
        assert!(!s.warn && !s.over);
        let s = plan_status_from(plan, 800, 0, 1);
        assert!(s.warn && !s.over);
        assert!((s.percent - 80.0).abs() < 1e-9);
        let s = plan_status_from(plan, 1000, 0, 1);
        assert!(s.warn && s.over);

        let no_cap = DataPlan {
            cap_bytes: 0,
            ..plan
        };
        let s = plan_status_from(no_cap, 5_000_000, 0, 1);
        assert_eq!(s.percent, 0.0);
        assert!(!s.warn && !s.over);
    }

    #[test]
    fn bucket_sizes() {
        assert_eq!(bucket_secs_for(1), 60);
        assert_eq!(bucket_secs_for(24), 600);
        assert_eq!(bucket_secs_for(24 * 7), 3600);
        assert_eq!(bucket_secs_for(24 * 30), 86_400);
    }

    #[test]
    fn pending_minute_is_merged_into_history() {
        let stored = vec![
            UsageBucket {
                ts: 0,
                rx_bytes: 10,
                tx_bytes: 1,
            },
            UsageBucket {
                ts: 600,
                rx_bytes: 20,
                tx_bytes: 2,
            },
        ];
        let mut p = MinuteBucket::new(660);
        p.rx = 5;
        p.tx = 5;
        // Same 10-minute bucket as ts 600: added.
        let h = merge_pending_into_history(stored.clone(), &p, 0, 600);
        assert_eq!((h[1].rx_bytes, h[1].tx_bytes), (25, 7));
        // A new bucket: appended.
        let p2 = MinuteBucket {
            minute: 1200,
            rx: 3,
            ..MinuteBucket::default()
        };
        let h = merge_pending_into_history(stored.clone(), &p2, 0, 600);
        assert_eq!(h.len(), 3);
        assert_eq!(h[2].ts, 1200);
        // Empty pending: unchanged.
        assert_eq!(
            merge_pending_into_history(stored.clone(), &MinuteBucket::new(660), 0, 600),
            stored
        );
    }

    #[test]
    fn pending_apps_are_merged_and_resorted() {
        let stored = vec![
            AppUsage {
                name: "a".into(),
                rx_bytes: 100,
                tx_bytes: 0,
            },
            AppUsage {
                name: "b".into(),
                rx_bytes: 50,
                tx_bytes: 0,
            },
        ];
        let mut p = MinuteBucket::new(0);
        p.add_app("b", 80, 0);
        p.add_app("c", 1, 0);
        p.add_app("zero", 0, 0);
        let m = merge_pending_into_apps(stored, &p);
        let names: Vec<&str> = m.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["b", "a", "c"]);
        assert_eq!(m[0].rx_bytes, 130);
    }

    #[test]
    fn engine_starts_samples_and_flushes_on_drop() {
        let dir = std::env::temp_dir().join(format!("cornwall-engine-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let engine = Engine::start(&dir).unwrap();
            thread::sleep(Duration::from_millis(3500));
            let s = engine.snapshot();
            // At least 2 points: the sampler must survive its first tick,
            // which also runs the daily maintenance.
            assert!(
                s.history.len() >= 2,
                "sampler stopped after {} tick(s)",
                s.history.len()
            );
            assert!(s.history.len() <= HISTORY_LEN);
            assert_eq!(s.capabilities.platform, std::env::consts::OS);
            assert!(engine.history(1).is_ok());
            assert!(engine.top_apps(1).is_ok());
            let conns = engine.connections().unwrap();
            assert!(conns
                .iter()
                .all(|c| c.protocol == "tcp" || c.protocol == "udp"));
            let st = engine.plan_status().unwrap();
            assert!(st.cycle_start < st.cycle_end);
            assert!(engine
                .set_plan(DataPlan {
                    cap_bytes: 1,
                    cycle_day: 40,
                    warn_percent: 80
                })
                .is_err());
        }
        assert!(dir.join(DB_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
