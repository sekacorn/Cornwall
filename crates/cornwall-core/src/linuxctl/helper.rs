//! The root helper: `Cornwall --helper`, started by the GUI with pkexec.
//!
//! It reads `apply` commands on stdin and answers each with one line on
//! stdout (see the parent module). Between commands it keeps the processes
//! of the controlled programs in their cgroups. When stdin closes, or on
//! SIGTERM, SIGINT or SIGHUP, it removes its nftables table, its tc qdiscs
//! and its cgroups, and ends.
//!
//! The helper never runs a shell. `nft` and `tc` start from absolute paths
//! with `Command::args`; the nftables script goes in on stdin and holds
//! only cgroup hashes and numbers, never a path.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use super::netlink::{self, ExecEvents};
use super::{
    cgroup_ancestors, cgroup_name, exe_path, is_own_qdisc, may_replace_qdisc, nft_script,
    parse_apply_header, parse_default_ifaces, parse_ppid, parse_proc_cgroup, parse_root_qdisc,
    parse_rule_line, parse_socket_inodes, reply_error, reply_ok, tc_delete, tc_setup, tc_show_root,
    valid_iface, Rule, CGROUP_DIR, IPPROTO_TCP, IPPROTO_UDP, NFT_TABLE, TCP_STATES_TO_CLOSE,
    UDP_STATES_TO_CLOSE,
};

/// The cgroup2 root.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// How often the helper looks for processes it missed.
const SWEEP: Duration = Duration::from_secs(1);
/// Every this many sweeps, it checks the default-route interfaces.
const IFACE_CHECK_EVERY: u64 = 5;
/// Longest wait for the rule lines after an `apply` line.
const RULE_LINE_WAIT: Duration = Duration::from_secs(10);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    // An atomic store is safe in a signal handler.
    STOP.store(true, Ordering::Relaxed);
}

/// The absolute path of a system tool, or `None`.
pub(crate) fn find_tool(name: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

enum Event {
    Line(String),
    /// stdin closed: Cornwall quit.
    Closed,
    /// A process started a program.
    Exec(u32),
}

/// Runs the helper. Returns the process exit code.
pub fn run_helper() -> i32 {
    let mut out = std::io::stdout();
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        let _ = out.write_all(reply_error("The Cornwall helper must run as root.").as_bytes());
        return 2;
    }
    let mut h = match Helper::new() {
        Ok(h) => h,
        Err(e) => {
            let _ = out.write_all(reply_error(&e).as_bytes());
            return 1;
        }
    };
    // SAFETY: on_signal only stores to an atomic, which is signal safe.
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(
                sig,
                on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
            );
        }
    }
    h.clear_leftovers();

    let (tx, rx) = mpsc::channel::<Event>();
    let lines = tx.clone();
    let reader = std::thread::Builder::new()
        .name("cornwall-helper-stdin".into())
        .spawn(move || {
            for line in std::io::stdin().lock().lines() {
                match line {
                    Ok(l) => {
                        if lines.send(Event::Line(l)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = lines.send(Event::Closed);
        });
    if reader.is_err() {
        let _ = out.write_all(reply_error("The helper could not start a thread.").as_bytes());
        return 1;
    }
    // Without process events, the sweep still finds every process, a
    // little later.
    if let Ok(events) = ExecEvents::open(0) {
        let _ = std::thread::Builder::new()
            .name("cornwall-helper-exec".into())
            .spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(pids) = events.next(&mut buf) {
                    for pid in pids {
                        if tx.send(Event::Exec(pid)).is_err() {
                            return;
                        }
                    }
                }
            });
    }

    loop {
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(SWEEP) {
            Ok(Event::Line(line)) => {
                let reply = match parse_apply_header(&line) {
                    Some(n) => match read_rules(&rx, n) {
                        Some(Ok(rules)) => match h.apply(rules) {
                            Ok(()) => reply_ok(),
                            Err(e) => reply_error(&e),
                        },
                        Some(Err(e)) => reply_error(&e),
                        None => break,
                    },
                    None => reply_error("The helper got an unknown command."),
                };
                if out
                    .write_all(reply.as_bytes())
                    .and_then(|()| out.flush())
                    .is_err()
                {
                    break;
                }
            }
            Ok(Event::Exec(pid)) => h.check_pid(pid),
            Ok(Event::Closed) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => h.tick(),
        }
    }
    h.clear();
    0
}

/// The `n` rule lines after an `apply` line. `None`: stdin closed.
fn read_rules(rx: &mpsc::Receiver<Event>, n: usize) -> Option<Result<Vec<Rule>, String>> {
    let mut rules = Vec::with_capacity(n);
    let mut error = None;
    let mut read = 0;
    while read < n {
        match rx.recv_timeout(RULE_LINE_WAIT) {
            Ok(Event::Line(l)) => {
                read += 1;
                match parse_rule_line(&l) {
                    Ok(r) => rules.push(r),
                    Err(e) => {
                        error.get_or_insert(e);
                    }
                }
            }
            // Process events can come between the lines; the sweep finds
            // those processes later.
            Ok(Event::Exec(_)) => {}
            Ok(Event::Closed) | Err(_) => return None,
        }
    }
    Some(match error {
        Some(e) => Err(e),
        None => Ok(rules),
    })
}

struct Helper {
    nft: PathBuf,
    tc: PathBuf,
    /// `/sys/fs/cgroup/cornwall`.
    dir: PathBuf,
    rules: Vec<Rule>,
    /// The cgroup each moved process came from, to move it back.
    origin: HashMap<u32, String>,
    /// The first origin per Cornwall cgroup, for child processes that
    /// started inside it and so have no origin of their own.
    group_origin: HashMap<String, String>,
    /// Interfaces that have Cornwall's qdisc now.
    shaped: BTreeSet<String>,
    ticks: u64,
    own_pid: u32,
}

impl Helper {
    fn new() -> Result<Self, String> {
        if !Path::new(CGROUP_ROOT).join("cgroup.controllers").is_file() {
            return Err("Blocking apps on Linux needs cgroup v2 at /sys/fs/cgroup.".into());
        }
        let nft = find_tool("nft").ok_or(
            "Blocking apps on Linux needs the nft program (package nftables). Install it.",
        )?;
        let tc = find_tool("tc")
            .ok_or("Upload limits on Linux need the tc program (package iproute2). Install it.")?;
        Ok(Self {
            nft,
            tc,
            dir: Path::new(CGROUP_ROOT).join(CGROUP_DIR),
            rules: Vec::new(),
            origin: HashMap::new(),
            group_origin: HashMap::new(),
            shaped: BTreeSet::new(),
            ticks: 0,
            own_pid: std::process::id(),
        })
    }

    /// Sets the rules. On an error, the old rules stay in effect.
    fn apply(&mut self, rules: Vec<Rule>) -> Result<(), String> {
        // Programs that were not blocked before. Their processes can be in
        // their cgroup already (they had a limit), with connections that
        // still belong to the cgroup they came from.
        let newly_blocked: Vec<String> = rules
            .iter()
            .filter(|r| r.block)
            .filter(|r| !self.rules.iter().any(|o| o.block && o.path == r.path))
            .map(|r| cgroup_name(&r.path))
            .collect();
        let old = std::mem::replace(&mut self.rules, rules);
        if let Err(e) = self.enforce() {
            self.rules = old;
            let _ = self.enforce();
            self.release_unused();
            return Err(e);
        }
        self.release_unused();
        self.sweep();
        let members: Vec<u32> = newly_blocked
            .iter()
            .flat_map(|name| {
                std::fs::read_to_string(self.dir.join(name).join("cgroup.procs"))
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|l| l.trim().parse::<u32>().ok())
                    .collect::<Vec<u32>>()
            })
            .collect();
        if !members.is_empty() {
            close_sockets(&members);
        }
        Ok(())
    }

    /// Makes the cgroups, the tc qdiscs and the nftables table match
    /// `self.rules`.
    fn enforce(&mut self) -> Result<(), String> {
        for r in &self.rules {
            let dir = self.dir.join(cgroup_name(&r.path));
            std::fs::create_dir_all(&dir).map_err(|e| {
                format!("Cornwall could not make the cgroup {}: {e}", dir.display())
            })?;
        }
        self.shape(&self.default_ifaces())?;
        let script = nft_script(&self.rules);
        run_input(&self.nft, &["-f".into(), "-".into()], &script).map_err(|e| {
            format!("nftables did not accept the rules: {e} Linux 5.13 or later is needed.")
        })
    }

    /// The interfaces that need the qdisc: those with a default route, if
    /// any rule has a limit.
    fn default_ifaces(&self) -> BTreeSet<String> {
        if !self.rules.iter().any(|r| r.up_bps.is_some()) {
            return BTreeSet::new();
        }
        let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        parse_default_ifaces(&v4, &v6).into_iter().collect()
    }

    /// Puts Cornwall's qdisc with the current limits on `ifaces`, and takes
    /// it off every other interface.
    fn shape(&mut self, ifaces: &BTreeSet<String>) -> Result<(), String> {
        for old in self.shaped.clone() {
            if !ifaces.contains(&old) {
                self.unshape(&old);
            }
        }
        for iface in ifaces {
            let root = run(&self.tc, &tc_show_root(iface))
                .ok()
                .and_then(|t| parse_root_qdisc(&t));
            if let Some((kind, handle)) = &root {
                if !may_replace_qdisc(kind, handle) {
                    return Err(format!(
                        "Cornwall does not change the traffic control on {iface} ({kind}), \
                         because another program set it up. Upload limits are off."
                    ));
                }
                if is_own_qdisc(kind, handle) {
                    // Start again, so no class of an old limit stays.
                    let _ = run(&self.tc, &tc_delete(iface));
                }
            }
            self.shaped.insert(iface.clone());
            for args in tc_setup(iface, &self.rules) {
                run(&self.tc, &args)
                    .map_err(|e| format!("tc did not accept the limit on {iface}: {e}"))?;
            }
        }
        Ok(())
    }

    /// Takes Cornwall's qdisc off `iface`. Returns true if one was there.
    fn unshape(&mut self, iface: &str) -> bool {
        let ours = run(&self.tc, &tc_show_root(iface))
            .ok()
            .and_then(|t| parse_root_qdisc(&t))
            .is_some_and(|(k, h)| is_own_qdisc(&k, &h));
        if ours {
            let _ = run(&self.tc, &tc_delete(iface));
        }
        self.shaped.remove(iface);
        ours
    }

    /// Removes the cgroups that no rule uses. Their processes go back
    /// where they came from.
    fn release_unused(&mut self) {
        let keep: HashSet<String> = self.rules.iter().map(|r| cgroup_name(&r.path)).collect();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() && !keep.contains(&name) {
                let fallback = self.group_origin.remove(&name);
                self.release(&e.path(), fallback.as_deref().unwrap_or("/"));
            }
        }
    }

    /// Moves every process out of the cgroup `dir` and removes it. A new
    /// child can appear in the cgroup meanwhile, so it tries a few times.
    /// Returns how many processes it moved.
    fn release(&mut self, dir: &Path, fallback: &str) -> usize {
        let mut moved = 0;
        for _ in 0..5 {
            let procs = std::fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
            for pid in procs.lines().filter_map(|l| l.trim().parse::<u32>().ok()) {
                let back = self
                    .origin
                    .remove(&pid)
                    .unwrap_or_else(|| fallback.to_string());
                move_back(pid, &back);
                moved += 1;
            }
            if std::fs::remove_dir(dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        moved
    }

    /// Runs once a second between commands.
    fn tick(&mut self) {
        self.ticks += 1;
        self.sweep();
        if self.ticks.is_multiple_of(IFACE_CHECK_EVERY) {
            self.origin
                .retain(|pid, _| Path::new(&format!("/proc/{pid}")).exists());
            let ifaces = self.default_ifaces();
            if ifaces != self.shaped {
                // A new network (for example Wi-Fi to cable). A failure
                // here has no one to report to; the next check tries again.
                let _ = self.shape(&ifaces);
            }
        }
    }

    /// The cgroup name and block flag of the rule for `pid`'s program.
    fn target(&self, pid: u32) -> Option<(String, bool)> {
        if pid <= 1 || pid == self.own_pid {
            return None;
        }
        let link = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let exe = exe_path(link.to_str()?);
        self.rules
            .iter()
            .find(|r| r.path == exe)
            .map(|r| (cgroup_name(&r.path), r.block))
    }

    /// Moves `pid` into the cgroup of its rule. Returns true when the
    /// process was moved now and its program is blocked.
    fn place(&mut self, pid: u32) -> bool {
        let Some((name, block)) = self.target(pid) else {
            return false;
        };
        let want = format!("/{CGROUP_DIR}/{name}");
        let Some(now) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|t| parse_proc_cgroup(&t))
        else {
            return false;
        };
        if now == want {
            return false;
        }
        if std::fs::write(self.dir.join(&name).join("cgroup.procs"), pid.to_string()).is_err() {
            return false;
        }
        if !now.starts_with(&format!("/{CGROUP_DIR}/")) {
            self.group_origin.entry(name).or_insert_with(|| now.clone());
            self.origin.entry(pid).or_insert(now);
        }
        block
    }

    /// A process just started a program.
    fn check_pid(&mut self, pid: u32) {
        if !self.rules.is_empty() && self.place(pid) {
            close_sockets(&[pid]);
        }
    }

    /// Moves every process of a controlled program into its cgroup.
    fn sweep(&mut self) {
        if self.rules.is_empty() {
            return;
        }
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return;
        };
        let pids: Vec<u32> = procs
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect();
        let blocked: Vec<u32> = pids.into_iter().filter(|&p| self.place(p)).collect();
        if !blocked.is_empty() {
            close_sockets(&blocked);
        }
    }

    /// Removes everything and forgets the rules.
    fn clear(&mut self) {
        self.rules.clear();
        let _ = run_input(&self.nft, &["-f".into(), "-".into()], &nft_script(&[]));
        for iface in self.shaped.clone() {
            self.unshape(&iface);
        }
        self.release_unused();
        let _ = std::fs::remove_dir(&self.dir);
    }

    /// Removes what an earlier helper left after a crash. The original
    /// cgroups of its processes are not known, so they go to the root.
    /// Returns what it removed, in words.
    fn clear_leftovers(&mut self) -> Vec<String> {
        let mut removed = Vec::new();
        let table = [
            "list".into(),
            "table".into(),
            "inet".into(),
            NFT_TABLE.into(),
        ];
        if run(&self.nft, &table).is_ok() {
            removed.push(format!("nftables table inet {NFT_TABLE}"));
        }
        let _ = run_input(&self.nft, &["-f".into(), "-".into()], &nft_script(&[]));
        if let Ok(ifaces) = std::fs::read_dir("/sys/class/net") {
            for e in ifaces.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if valid_iface(&name) {
                    self.shaped.insert(name.clone());
                    if self.unshape(&name) {
                        removed.push(format!("tc qdisc c0de: on {name}"));
                    }
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !e.path().is_dir() {
                    continue;
                }
                let fallback = self.group_origin.remove(&name);
                let moved = self.release(&e.path(), fallback.as_deref().unwrap_or("/"));
                removed.push(format!(
                    "cgroup {CGROUP_DIR}/{name} ({moved} processes moved back)"
                ));
            }
        }
        if std::fs::remove_dir(&self.dir).is_ok() {
            removed.push(format!("cgroup {CGROUP_DIR}"));
        }
        removed
    }
}

/// `Cornwall --cleanup-system`, as root: removes every Cornwall rule that
/// a helper left and prints one line per removed item. Run it while no
/// helper runs. Returns the exit code.
pub fn cleanup_system() -> i32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("The Cornwall clean-up must run as root.");
        return 2;
    }
    let mut h = match Helper::new() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    for line in h.clear_leftovers() {
        println!("{line}");
    }
    0
}

/// Moves `pid` to the cgroup `path`. systemd removes a scope when it is
/// empty, so the old cgroup can be gone. Then the process goes to the
/// cgroup of its nearest parent process outside Cornwall's cgroups (for
/// example the desktop session), and only after that to a parent cgroup.
/// A parent cgroup with controllers turned on refuses processes, so that
/// way often ends at the root.
fn move_back(pid: u32, path: &str) {
    let mut tries = vec![path.to_string()];
    tries.extend(parent_process_cgroup(pid));
    tries.extend(cgroup_ancestors(path).into_iter().skip(1));
    for p in tries {
        let procs = Path::new(CGROUP_ROOT)
            .join(p.trim_start_matches('/'))
            .join("cgroup.procs");
        if std::fs::write(procs, pid.to_string()).is_ok() {
            return;
        }
    }
}

/// The cgroup of the nearest parent process of `pid` that is not in one of
/// Cornwall's cgroups.
fn parent_process_cgroup(pid: u32) -> Option<String> {
    let mut p = pid;
    // A chain of parents is short; the limit stops a loop on odd data.
    for _ in 0..32 {
        let stat = std::fs::read_to_string(format!("/proc/{p}/stat")).ok()?;
        p = parse_ppid(&stat)?;
        if p <= 1 {
            return None;
        }
        let cg = std::fs::read_to_string(format!("/proc/{p}/cgroup"))
            .ok()
            .and_then(|t| parse_proc_cgroup(&t))?;
        if !cg.starts_with(&format!("/{CGROUP_DIR}/")) && cg != "/" {
            return Some(cg);
        }
    }
    None
}

/// Closes the open connections of `pids`, because a socket keeps the
/// cgroup it was made in. Kernels without `CONFIG_INET_DIAG_DESTROY` do not
/// allow this; then the connections stay until the app closes them.
fn close_sockets(pids: &[u32]) {
    let mut inodes = HashSet::new();
    for pid in pids {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let links: Vec<String> = fds
            .flatten()
            .filter_map(|fd| std::fs::read_link(fd.path()).ok())
            .filter_map(|l| l.to_str().map(str::to_string))
            .collect();
        inodes.extend(parse_socket_inodes(&links));
    }
    if inodes.is_empty() {
        return;
    }
    let Ok(nl) = netlink::sock_diag() else {
        return;
    };
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for (protocol, states) in [
            (IPPROTO_TCP, TCP_STATES_TO_CLOSE),
            (IPPROTO_UDP, UDP_STATES_TO_CLOSE),
        ] {
            let Ok(ids) = netlink::dump(&nl, family, protocol, states) else {
                continue;
            };
            for id in ids.iter().filter(|s| inodes.contains(&s.inode)) {
                if netlink::destroy(&nl, family, protocol, id) == Err(netlink::EOPNOTSUPP) {
                    return;
                }
            }
        }
    }
}

/// Runs a tool and returns its stdout. The error holds the first line of
/// stderr.
fn run(program: &Path, args: &[String]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("could not run {}: {e}", program.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(first_line(&out.stderr))
    }
}

/// [`run`] with `input` on stdin.
fn run_input(program: &Path, args: &[String], input: &str) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run {}: {e}", program.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("could not write to {}: {e}", program.display()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{} did not finish: {e}", program.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(first_line(&out.stderr))
    }
}

fn first_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut s = line.trim().to_string();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Child;
    use std::time::Instant;

    const URL: &str = "https://github.com";
    /// A large file of this project, for a download that runs for a while.
    const BIG: &str =
        "https://github.com/sekacorn/Cornwall/releases/download/v0.2.0/Cornwall-linux-x64.AppImage";

    fn curl() -> PathBuf {
        find_tool("curl").expect("curl is needed for this test")
    }

    fn fetch(args: &[&str]) -> Command {
        let mut c = Command::new(curl());
        c.args(["-sS", "-o", "/dev/null"])
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    fn fetch_ok() -> bool {
        fetch(&["-m", "15", URL])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Starts curl and moves it as soon as the kernel says that it started,
    /// as the helper does. Returns whether curl succeeded.
    fn fetch_while_watched(h: &mut Helper, events: &ExecEvents) -> bool {
        let mut child: Child = fetch(&["-m", "15", URL]).spawn().expect("curl starts");
        let mut buf = vec![0u8; 64 * 1024];
        let deadline = Instant::now() + Duration::from_secs(5);
        'watch: while Instant::now() < deadline {
            let Ok(pids) = events.next(&mut buf) else {
                break;
            };
            for pid in pids {
                h.check_pid(pid);
                if pid == child.id() {
                    break 'watch;
                }
            }
        }
        child.wait().map(|s| s.success()).unwrap_or(false)
    }

    fn nft_table(h: &Helper) -> Option<String> {
        run(
            &h.nft,
            &[
                "list".into(),
                "table".into(),
                "inet".into(),
                "cornwall".into(),
            ],
        )
        .ok()
    }

    /// Needs root, nftables, tc and the internet. The CI job runs it with
    /// sudo: cargo test ... -- --ignored
    #[test]
    #[ignore = "needs root, nftables, tc and the internet"]
    fn blocks_and_limits_a_real_program() {
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
        assert!(fetch_ok(), "curl must work before the test");
        let path = curl().to_string_lossy().into_owned();
        let mut h = Helper::new().expect("cgroup v2, nft and tc are present");
        h.clear_leftovers();
        let events = ExecEvents::open(1).expect("process events need root");

        // A download that runs before the block starts.
        let mut running = fetch(&["-L", "--limit-rate", "100k", "-m", "60", BIG])
            .spawn()
            .expect("curl starts");
        std::thread::sleep(Duration::from_secs(3));

        // First a limit: the download moves into the cgroup and goes on.
        h.apply(vec![Rule {
            path: path.clone(),
            block: false,
            up_bps: Some(10_000_000),
        }])
        .expect("the limit is accepted");
        std::thread::sleep(Duration::from_secs(2));
        let cg = Path::new(CGROUP_ROOT)
            .join(CGROUP_DIR)
            .join(cgroup_name(&path));
        let members = std::fs::read_to_string(cg.join("cgroup.procs")).unwrap_or_default();
        assert!(
            members
                .lines()
                .any(|l| l.trim() == running.id().to_string()),
            "the limited curl is in the cgroup: {members:?}"
        );
        assert!(
            running.try_wait().expect("curl state").is_none(),
            "a limit must not stop the download"
        );

        // Then a block of the same program.
        h.apply(vec![Rule {
            path: path.clone(),
            block: true,
            up_bps: None,
        }])
        .expect("the block is accepted");
        let table = nft_table(&h).expect("the table exists");
        assert!(table.contains("socket cgroupv2"), "{table}");

        // The open download stops, because its connection was closed.
        let ended = Instant::now();
        let status = running.wait().expect("curl ends");
        assert!(!status.success(), "the running download must fail");
        assert!(
            ended.elapsed() < Duration::from_secs(30),
            "the running download must stop soon (SOCK_DESTROY)"
        );

        // A new curl cannot connect.
        assert!(
            !fetch_while_watched(&mut h, &events),
            "a new curl must fail"
        );

        // Limit instead of block: the qdisc and the priority rule appear.
        h.apply(vec![Rule {
            path: path.clone(),
            block: false,
            up_bps: Some(1_000_000),
        }])
        .expect("the limit is accepted");
        let table = nft_table(&h).expect("the table exists");
        assert!(table.contains("meta priority set"), "{table}");
        assert!(!table.contains("drop"), "{table}");
        assert!(!h.shaped.is_empty(), "a default-route interface is shaped");
        for iface in &h.shaped {
            let root = run(&h.tc, &tc_show_root(iface)).unwrap_or_default();
            assert!(root.contains("htb c0de:"), "{iface}: {root}");
        }
        assert!(fetch_while_watched(&mut h, &events), "a limited curl works");

        // Remove everything.
        let shaped: Vec<String> = h.shaped.iter().cloned().collect();
        h.clear();
        assert!(nft_table(&h).is_none(), "the table is gone");
        assert!(!Path::new(CGROUP_ROOT).join(CGROUP_DIR).exists());
        for iface in shaped {
            let root = run(&h.tc, &tc_show_root(&iface)).unwrap_or_default();
            assert!(!root.contains("c0de:"), "{iface}: {root}");
        }
        assert!(fetch_ok(), "curl works again after the clear");
    }
}
