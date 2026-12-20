//! Netlink sockets for the root helper: socket dumps, `SOCK_DESTROY`, and
//! the process events connector. The message layouts are in the parent
//! module, as pure functions with tests.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::{
    destroy_request, diag_dump_request, parse_ack, parse_diag_ids, parse_exec_events,
    proc_listen_request, SockId,
};

/// Largest netlink buffer that one read takes.
const RECV_BUF: usize = 64 * 1024;
/// `NETLINK_CONNECTOR`.
const NETLINK_CONNECTOR: libc::c_int = 11;
/// `CN_IDX_PROC`, as a multicast group bit.
const CN_IDX_PROC_GROUP: u32 = 1;
/// `EOPNOTSUPP`: the kernel was built without `CONFIG_INET_DIAG_DESTROY`.
pub const EOPNOTSUPP: i32 = libc::EOPNOTSUPP;

pub struct Netlink(OwnedFd);

impl Netlink {
    /// A netlink socket of `protocol`, bound to `groups`. Reads time out
    /// after `timeout_secs` (0: never).
    fn open(protocol: libc::c_int, groups: u32, timeout_secs: i64) -> io::Result<Self> {
        // SAFETY: socket() has no memory preconditions. The result is
        // checked before it is wrapped in an OwnedFd, which closes it.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a new, valid descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if timeout_secs > 0 {
            let timeout = libc::timeval {
                tv_sec: timeout_secs as libc::time_t,
                tv_usec: 0,
            };
            // SAFETY: the pointer and size describe `timeout`, which lives
            // across the call.
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&timeout as *const libc::timeval).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
        }
        if groups != 0 {
            // SAFETY: sockaddr_nl is plain data; all zero is valid.
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = groups;
            // SAFETY: the pointer and size describe `addr`, which lives
            // across the call.
            let r = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self(fd))
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        // SAFETY: sockaddr_nl is plain data; all zero is the kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: the pointers and sizes describe `msg` and `kernel`, which
        // live across the call.
        let sent = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
        // SAFETY: the pointer and size describe `buf`, which lives across
        // the call; recv writes at most `buf.len()` bytes.
        let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(&buf[..n as usize])
        }
    }
}

/// A sock_diag socket for dumps and `SOCK_DESTROY`.
pub fn sock_diag() -> io::Result<Netlink> {
    Netlink::open(libc::NETLINK_SOCK_DIAG, 0, 2)
}

/// All sockets of one family and protocol in `states`.
pub fn dump(nl: &Netlink, family: u8, protocol: u8, states: u32) -> Result<Vec<SockId>, String> {
    nl.send(&diag_dump_request(family, protocol, states, 1))
        .map_err(|e| format!("netlink send: {e}"))?;
    let mut ids = Vec::new();
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        let part = nl
            .recv(&mut buf)
            .map_err(|e| format!("netlink receive: {e}"))?;
        if part.is_empty() {
            return Ok(ids);
        }
        let (more, done) = parse_diag_ids(part).map_err(|e| format!("netlink error {e}"))?;
        ids.extend(more);
        if done {
            return Ok(ids);
        }
    }
}

/// Closes one socket. `Err` holds the errno.
pub fn destroy(nl: &Netlink, family: u8, protocol: u8, id: &SockId) -> Result<(), i32> {
    nl.send(&destroy_request(family, protocol, &id.id, 2))
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    let mut buf = vec![0u8; 4096];
    let reply = nl
        .recv(&mut buf)
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    match parse_ack(reply) {
        Some(0) => Ok(()),
        Some(errno) => Err(errno),
        None => Err(libc::EIO),
    }
}

/// A socket that gets a message each time a process starts a program.
pub struct ExecEvents(Netlink);

impl ExecEvents {
    /// Reads time out after `timeout_secs` (0: never).
    pub fn open(timeout_secs: i64) -> io::Result<Self> {
        let nl = Netlink::open(NETLINK_CONNECTOR, CN_IDX_PROC_GROUP, timeout_secs)?;
        nl.send(&proc_listen_request(std::process::id()))?;
        Ok(Self(nl))
    }

    /// Waits for the next events. Returns the process IDs that started a
    /// program.
    pub fn next(&self, buf: &mut [u8]) -> io::Result<Vec<u32>> {
        let part = self.0.recv(buf)?;
        Ok(parse_exec_events(part))
    }
}
