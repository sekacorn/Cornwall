//! Linux backend: netlink sock_diag.
//!
//! Every second a thread asks the kernel for all TCP sockets with their
//! `tcp_info` (bytes received, bytes sent and acknowledged). It finds the
//! process of each socket by its inode in `/proc/<pid>/fd`, and adds the
//! growth since the last reading to that process (increment mode). No root
//! rights are needed for the user's own processes.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::{Counters, NullSource, TrafficSource};
use crate::model::Capabilities;
use crate::parsers::{parse_sock_diag, parse_socket_link, sock_diag_request, SockBytes};

const POLL: Duration = Duration::from_secs(1);
/// Largest netlink buffer that one read takes.
const RECV_BUF: usize = 64 * 1024;

const NOTE_CONTROL: &str = "On Linux, blocks and upload limits work only while Cornwall \
     runs. Cornwall asks for your password the first time it needs them after it starts.";
const NOTE_TCP_ONLY: &str = "On Linux, Cornwall counts the TCP traffic of each app. UDP \
     traffic (for example QUIC in browsers, calls and games) shows only in the total speed. A \
     connection that opens and closes within one second can be missed.";
const NOTE_OWN_APPS: &str = "Cornwall sees the traffic of your own programs only. The \
     traffic of system services and of other users shows only in the total speed.";

struct LinuxSource {
    caps: Capabilities,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
}

impl TrafficSource for LinuxSource {
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }
    fn counters(&self) -> Arc<Counters> {
        Arc::clone(&self.counters)
    }
}

impl Drop for LinuxSource {
    fn drop(&mut self) {
        // The thread sees this within one second and ends.
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// One full dump of the TCP sockets of `family` (`AF_INET` or `AF_INET6`).
fn dump(family: u8, seq: u32) -> Result<Vec<SockBytes>, String> {
    // SAFETY: socket() has no memory preconditions. The result is checked
    // before it is wrapped in an OwnedFd, which closes it.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        return Err(format!(
            "netlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `raw` is a new, valid descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // A dump that stops must not block the thread forever.
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: the pointer and size describe `timeout`, which lives across
    // the call.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let req = sock_diag_request(family, seq);
    // SAFETY: sockaddr_nl is plain data; all zero is valid (kernel, no groups).
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: the pointers and sizes describe `req` and `kernel`, which live
    // across the call.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(format!("netlink send: {}", std::io::Error::last_os_error()));
    }

    let mut sockets = Vec::new();
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        // SAFETY: the pointer and size describe `buf`, which lives across
        // the call; recv writes at most `buf.len()` bytes.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(format!(
                "netlink receive: {}",
                std::io::Error::last_os_error()
            ));
        }
        if n == 0 {
            return Ok(sockets);
        }
        let part = parse_sock_diag(&buf[..n as usize])
            .map_err(|errno| format!("netlink error {errno}"))?;
        sockets.extend(part.sockets);
        if part.done {
            return Ok(sockets);
        }
    }
}

/// All TCP sockets, IPv4 and IPv6.
fn all_sockets(seq: u32) -> Result<Vec<SockBytes>, String> {
    let mut v4 = dump(libc::AF_INET as u8, seq)?;
    // A system without IPv6 still has IPv4 traffic.
    if let Ok(v6) = dump(libc::AF_INET6 as u8, seq.wrapping_add(1)) {
        v4.extend(v6);
    }
    Ok(v4)
}

/// Socket inode to PID, for every process whose `/proc/<pid>/fd` this
/// process can read.
fn socket_owners() -> HashMap<u32, u32> {
    let mut owners = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return owners;
    };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Some(inode) = std::fs::read_link(fd.path())
                .ok()
                .and_then(|l| l.to_str().and_then(parse_socket_link))
            {
                owners.entry(inode).or_insert(pid);
            }
        }
    }
    owners
}

/// Turns socket readings into growth per process.
#[derive(Default)]
struct Tracker {
    /// Last reading per socket inode.
    last: HashMap<u32, (u64, u64)>,
    /// Owner per socket inode.
    owners: HashMap<u32, u32>,
    /// Inodes whose owner this process cannot see (other users).
    hidden: HashSet<u32>,
    /// The first reading only sets the start point: sockets that were open
    /// before Cornwall started must not show as one big spike.
    started: bool,
}

impl Tracker {
    /// The growth per PID since the last reading. `find_owners` is called
    /// only when a socket with an unknown owner appears.
    fn step(
        &mut self,
        sockets: &[SockBytes],
        find_owners: impl FnOnce() -> HashMap<u32, u32>,
    ) -> HashMap<u32, (u64, u64)> {
        let unknown = sockets
            .iter()
            .any(|s| !self.owners.contains_key(&s.inode) && !self.hidden.contains(&s.inode));
        if unknown {
            let found = find_owners();
            for s in sockets {
                match found.get(&s.inode) {
                    Some(&pid) => {
                        self.owners.insert(s.inode, pid);
                    }
                    None if !self.owners.contains_key(&s.inode) => {
                        self.hidden.insert(s.inode);
                    }
                    None => {}
                }
            }
        }

        let mut growth: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut last = HashMap::with_capacity(sockets.len());
        for s in sockets {
            let (rx, tx) = match self.last.get(&s.inode) {
                Some(&(prx, ptx)) => (s.rx.saturating_sub(prx), s.tx.saturating_sub(ptx)),
                None if !self.started => (0, 0),
                None => (s.rx, s.tx),
            };
            last.insert(s.inode, (s.rx, s.tx));
            if rx == 0 && tx == 0 {
                continue;
            }
            if let Some(&pid) = self.owners.get(&s.inode) {
                let e = growth.entry(pid).or_default();
                e.0 = e.0.saturating_add(rx);
                e.1 = e.1.saturating_add(tx);
            }
        }
        self.last = last;
        self.owners.retain(|inode, _| self.last.contains_key(inode));
        self.hidden.retain(|inode| self.last.contains_key(inode));
        self.started = true;
        growth
    }
}

pub fn start() -> Box<dyn TrafficSource> {
    let root = super::is_root();
    let control = crate::linuxctl::client::available();
    let mut caps = Capabilities {
        platform: "linux".into(),
        elevated: root,
        per_app_traffic: false,
        firewall: control.is_ok(),
        shaping: control.is_ok(),
        notes: Vec::new(),
        info: vec![NOTE_TCP_ONLY.into()],
    };
    match control {
        Ok(()) => caps.info.insert(0, NOTE_CONTROL.into()),
        Err(e) => caps.notes.push(e),
    }

    // Check once that the kernel answers, so the UI can say why per-app
    // traffic is off.
    let first = match all_sockets(1) {
        Ok(s) => s,
        Err(e) => {
            caps.notes.insert(
                0,
                format!(
                    "Traffic per app is off, because the kernel did not give the socket \
                     list ({e}). Total speeds still work."
                ),
            );
            return Box::new(NullSource::new(caps));
        }
    };

    let counters = Counters::new();
    let stop = Arc::new(AtomicBool::new(false));
    let worker_counters = Arc::clone(&counters);
    let worker_stop = Arc::clone(&stop);
    let spawned = thread::Builder::new()
        .name("cornwall-sockdiag".into())
        .spawn(move || {
            let mut tracker = Tracker::default();
            tracker.step(&first, socket_owners);
            let mut seq: u32 = 3;
            while !worker_stop.load(Ordering::Relaxed) {
                thread::sleep(POLL);
                seq = seq.wrapping_add(2);
                // A failed reading is skipped; the next one counts the growth.
                let Ok(sockets) = all_sockets(seq) else {
                    continue;
                };
                for (pid, (rx, tx)) in tracker.step(&sockets, socket_owners) {
                    worker_counters.add(pid, rx, tx);
                }
            }
        });
    if let Err(e) = spawned {
        caps.notes.insert(
            0,
            format!("Traffic per app is off, because Cornwall could not start a thread ({e})."),
        );
        return Box::new(NullSource::new(caps));
    }

    caps.per_app_traffic = true;
    if !root {
        caps.info.push(NOTE_OWN_APPS.into());
    }
    Box::new(LinuxSource {
        caps,
        counters,
        stop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(inode: u32, rx: u64, tx: u64) -> SockBytes {
        SockBytes {
            inode,
            uid: 1000,
            rx,
            tx,
        }
    }

    fn owners(pairs: &[(u32, u32)]) -> HashMap<u32, u32> {
        pairs.iter().copied().collect()
    }

    #[test]
    fn first_reading_is_only_the_start_point() {
        let mut t = Tracker::default();
        let g = t.step(&[sock(1, 1_000_000, 5_000)], || owners(&[(1, 42)]));
        assert!(g.is_empty());
        let g = t.step(&[sock(1, 1_000_400, 5_100)], || owners(&[]));
        assert_eq!(g[&42], (400, 100));
    }

    #[test]
    fn new_sockets_count_in_full_and_add_up_per_process() {
        let mut t = Tracker::default();
        t.step(&[sock(1, 10, 10)], || owners(&[(1, 42)]));
        let g = t.step(&[sock(1, 15, 10), sock(2, 300, 20)], || {
            owners(&[(1, 42), (2, 42)])
        });
        assert_eq!(g[&42], (305, 20));
    }

    #[test]
    fn closed_sockets_do_not_lower_totals() {
        let mut t = Tracker::default();
        t.step(&[sock(1, 10, 10), sock(2, 50, 50)], || {
            owners(&[(1, 7), (2, 7)])
        });
        let g = t.step(&[sock(1, 20, 10)], || owners(&[]));
        assert_eq!(g[&7], (10, 0));
        assert!(!t.owners.contains_key(&2));
    }

    #[test]
    fn owners_are_searched_only_for_new_sockets() {
        let mut t = Tracker::default();
        t.step(&[sock(1, 0, 0), sock(9, 0, 0)], || owners(&[(1, 7)]));
        // Inode 9 belongs to another user: it is not searched again.
        let g = t.step(&[sock(1, 5, 0), sock(9, 5, 0)], || {
            panic!("no new socket, so no search")
        });
        assert_eq!(g.len(), 1);
        assert_eq!(g[&7], (5, 0));
    }

    #[test]
    fn a_reused_inode_with_lower_counters_gives_no_spike() {
        let mut t = Tracker::default();
        t.step(&[sock(1, 1_000, 1_000)], || owners(&[(1, 7)]));
        let g = t.step(&[sock(1, 10, 10)], || owners(&[]));
        assert!(g.is_empty());
    }

    #[test]
    fn start_reports_blocks_and_limits_as_the_system_allows() {
        let src = start();
        let c = src.capabilities();
        assert_eq!(c.platform, "linux");
        assert!(!src.counters().is_absolute());
        match crate::linuxctl::client::available() {
            Ok(()) => {
                assert!(c.firewall && c.shaping);
                assert!(c
                    .info
                    .iter()
                    .any(|n| n.contains("only while Cornwall runs")));
            }
            Err(why) => {
                assert!(!c.firewall && !c.shaping);
                assert!(c.notes.contains(&why), "{:?}", c.notes);
            }
        }
    }
}
