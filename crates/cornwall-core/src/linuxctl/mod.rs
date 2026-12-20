//! Blocks and upload limits on Linux.
//!
//! The Linux firewall (nftables) and traffic control (`tc`) cannot match a
//! program path. They can match a cgroup. So a small root helper
//! (`Cornwall --helper`, started with pkexec) does this:
//! - It gives each controlled program its own cgroup,
//!   `/sys/fs/cgroup/cornwall/<name>`, and moves every process of that
//!   program into it. The kernel tells the helper at once when a program
//!   starts (proc connector); a scan every second is the fallback.
//! - The nftables table `inet cornwall` drops the traffic of blocked
//!   cgroups, and gives the packets of limited cgroups the priority of an
//!   HTB class.
//! - A `tc` HTB qdisc on each interface with a default route limits each
//!   class to its rate.
//! - The open connections of a newly blocked process are closed with
//!   `SOCK_DESTROY`, because a socket keeps the cgroup it was made in.
//!
//! The GUI sends the full list of rules to the helper on its stdin; see
//! [`encode_apply`]. When stdin closes (Cornwall quits or crashes), the
//! helper removes everything and ends. The rules therefore work only while
//! Cornwall runs.
//!
//! This file has the pure parts. Their tests run on every OS. The helper
//! (root side) and the client (GUI side) are Linux only.

#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
mod helper;
#[cfg(target_os = "linux")]
mod netlink;

#[cfg(target_os = "linux")]
pub use helper::{cleanup_system, run_helper};

use std::collections::BTreeMap;

use crate::model::{BlockRule, SpeedLimit};

/// The command-line argument that starts the root helper.
pub const HELPER_ARG: &str = "--helper";
/// The folder of Cornwall's cgroups, below the cgroup2 root.
pub const CGROUP_DIR: &str = "cornwall";
/// The nftables table (family `inet`).
pub const NFT_TABLE: &str = "cornwall";
/// The major number of Cornwall's HTB qdisc, `c0de:`.
pub const QDISC_MAJOR: u32 = 0xc0de;
/// The HTB class for all traffic that has no limit.
const DEFAULT_CLASS: u32 = 1;
/// Most rules in one `apply`. More would not fit the HTB class numbers.
pub const MAX_RULES: usize = 4096;
/// The argument for the root part of `Cornwall --cleanup`.
pub const CLEANUP_SYSTEM_ARG: &str = "--cleanup-system";
/// The folder for the helper's state: root only (0700), in `/run`, so a
/// restart clears it, as it clears the rules.
pub const STATE_DIR: &str = "/run/cornwall";
/// The original cgroup of each process that the helper moved (0600).
pub const STATE_FILE: &str = "/run/cornwall/state";
/// The rate of the default class: high enough to never limit.
const DEFAULT_RATE: &str = "100gbit";

/// What the helper does with one program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Absolute path of the program, as `/proc/<pid>/exe` shows it.
    pub path: String,
    pub block: bool,
    /// Upload limit in bits per second.
    pub up_bps: Option<u64>,
}

/// One rule per program, sorted by path, from the saved blocks and limits.
pub fn rules_from(blocks: &[BlockRule], limits: &[SpeedLimit]) -> Vec<Rule> {
    let mut map: BTreeMap<&str, Rule> = BTreeMap::new();
    for b in blocks {
        map.entry(&b.path)
            .or_insert_with(|| empty_rule(&b.path))
            .block = true;
    }
    for l in limits {
        map.entry(&l.path)
            .or_insert_with(|| empty_rule(&l.path))
            .up_bps = Some(l.up_bps);
    }
    map.into_values().collect()
}

fn empty_rule(path: &str) -> Rule {
    Rule {
        path: path.to_string(),
        block: false,
        up_bps: None,
    }
}

// ---- Protocol between the GUI and the helper ----
//
// GUI to helper: a line `apply<TAB>n`, then n lines
// `path<TAB>block (0 or 1)<TAB>upload bps (0: no limit)`.
// Helper to GUI: one line, `ok` or `error<TAB>text`.
// Paths cannot hold a tab or a line break: the path check rejects all
// control characters.

/// The `apply` command for `rules`.
pub fn encode_apply(rules: &[Rule]) -> String {
    let mut s = format!("apply\t{}\n", rules.len());
    for r in rules {
        s.push_str(&format!(
            "{}\t{}\t{}\n",
            r.path,
            u8::from(r.block),
            r.up_bps.unwrap_or(0)
        ));
    }
    s
}

/// The number of rule lines that follow an `apply` line.
pub fn parse_apply_header(line: &str) -> Option<usize> {
    let n: usize = line.strip_prefix("apply\t")?.parse().ok()?;
    (n <= MAX_RULES).then_some(n)
}

/// One rule line. The helper runs as root, so it checks everything again.
pub fn parse_rule_line(line: &str) -> Result<Rule, String> {
    let mut f = line.split('\t');
    let (Some(path), Some(block), Some(bps), None) = (f.next(), f.next(), f.next(), f.next())
    else {
        return Err("The helper got a damaged rule.".into());
    };
    crate::firewall::validate_unix_program(path, "control")?;
    let block = match block {
        "0" => false,
        "1" => true,
        _ => return Err("The helper got a damaged rule.".into()),
    };
    let bps: u64 = bps
        .parse()
        .map_err(|_| "The helper got a damaged rule.".to_string())?;
    let up_bps = if bps == 0 {
        None
    } else {
        crate::shaping::validate_rate(bps)?;
        Some(bps)
    };
    Ok(Rule {
        path: path.to_string(),
        block,
        up_bps,
    })
}

pub fn reply_ok() -> String {
    "ok\n".into()
}

/// An error reply. Line breaks and tabs in `text` become spaces.
pub fn reply_error(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("error\t{}\n", clean.trim())
}

/// `Some(Ok)` for `ok`, `Some(Err(text))` for an error, `None` for
/// anything else.
pub fn parse_reply(line: &str) -> Option<Result<(), String>> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line == "ok" {
        return Some(Ok(()));
    }
    line.strip_prefix("error\t").map(|t| Err(t.to_string()))
}

// ---- Names, nftables and tc ----

/// The cgroup name of a program: `p` and a 64-bit FNV-1a hash of the path,
/// in hex. Linux paths are case-sensitive, so the hash is too. No user
/// text ever goes into a cgroup path or the nftables script.
pub fn cgroup_name(path: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("p{h:016x}")
}

/// The HTB class minor number of each limited rule, in rule order, from 2.
pub fn limit_classes(rules: &[Rule]) -> Vec<(String, u64, u32)> {
    rules
        .iter()
        .filter_map(|r| r.up_bps.map(|bps| (cgroup_name(&r.path), bps)))
        .zip(DEFAULT_CLASS + 1..)
        .map(|((name, bps), minor)| (name, bps, minor))
        .collect()
}

/// The nftables script that replaces Cornwall's table with the rules. With
/// no rule, it only removes the table. Loopback traffic is never touched,
/// so a blocked app can still talk to programs on the same computer.
/// The error when the kernel cannot match a socket by its cgroup.
pub const NO_SOCKET_MATCH: &str = "This kernel has no nftables socket match \
     (CONFIG_NFT_SOCKET), so blocks and limits are off. WSL kernels do not have it. \
     Monitoring still works.";

/// A table with one rule that uses the socket cgroupv2 match. The helper
/// loads it in check mode (`nft -c`): the kernel tests the rule, and
/// nothing is applied. Needs the folder `cornwall` in the cgroup root.
pub fn probe_script() -> String {
    format!(
        "table inet {NFT_TABLE}_probe {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\tsocket cgroupv2 level 1 \"{CGROUP_DIR}\" accept\n\
         \t}}\n\
         }}\n"
    )
}

pub fn nft_script(rules: &[Rule]) -> String {
    // Make the table if it is missing, so the delete never fails.
    let mut s = format!("table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n");
    if rules.is_empty() {
        return s;
    }
    let matcher = |name: &str| format!("socket cgroupv2 level 2 \"{CGROUP_DIR}/{name}\"");
    let mut out = String::new();
    let mut inp = String::new();
    for r in rules.iter().filter(|r| r.block) {
        let m = matcher(&cgroup_name(&r.path));
        out.push_str(&format!("\t\t{m} drop\n"));
        inp.push_str(&format!("\t\t{m} drop\n"));
    }
    for (name, _, minor) in limit_classes(rules) {
        out.push_str(&format!(
            "\t\t{} meta priority set {QDISC_MAJOR:x}:{minor:x}\n",
            matcher(&name)
        ));
    }
    s.push_str(&format!(
        "table inet {NFT_TABLE} {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\toifname \"lo\" accept\n{out}\t}}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tiifname \"lo\" accept\n{inp}\t}}\n\
         }}\n"
    ));
    s
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The `tc` commands that set up the limits on `iface`, after any old
/// Cornwall qdisc there is deleted. Packets without a Cornwall priority go
/// to the default class, which has no real limit. Each class gets
/// fq_codel, the usual Linux default, so queues stay short.
pub fn tc_setup(iface: &str, rules: &[Rule]) -> Vec<Vec<String>> {
    let root = format!("{QDISC_MAJOR:x}:");
    let class = |minor: u32| format!("{QDISC_MAJOR:x}:{minor:x}");
    let def = DEFAULT_CLASS.to_string();
    let mut cmds = vec![
        args(&[
            "qdisc", "replace", "dev", iface, "root", "handle", &root, "htb", "default", &def,
        ]),
        args(&[
            "class",
            "add",
            "dev",
            iface,
            "parent",
            &root,
            "classid",
            &class(DEFAULT_CLASS),
            "htb",
            "rate",
            DEFAULT_RATE,
            "quantum",
            "60000",
        ]),
        args(&[
            "qdisc",
            "add",
            "dev",
            iface,
            "parent",
            &class(DEFAULT_CLASS),
            "fq_codel",
        ]),
    ];
    for (_, bps, minor) in limit_classes(rules) {
        let rate = format!("{bps}bit");
        cmds.push(args(&[
            "class",
            "add",
            "dev",
            iface,
            "parent",
            &root,
            "classid",
            &class(minor),
            "htb",
            "rate",
            &rate,
            "ceil",
            &rate,
            "quantum",
            "1514",
        ]));
        cmds.push(args(&[
            "qdisc",
            "add",
            "dev",
            iface,
            "parent",
            &class(minor),
            "fq_codel",
        ]));
    }
    cmds
}

/// `tc` arguments that delete the root qdisc of `iface`. The kernel then
/// puts its default qdisc back.
pub fn tc_delete(iface: &str) -> Vec<String> {
    args(&["qdisc", "del", "dev", iface, "root"])
}

/// `tc` arguments that show the root qdisc of `iface`.
pub fn tc_show_root(iface: &str) -> Vec<String> {
    args(&["qdisc", "show", "dev", iface, "root"])
}

/// The kind and handle of the first line of `tc qdisc show dev X root`,
/// for example `("fq_codel", "0:")`.
pub fn parse_root_qdisc(text: &str) -> Option<(String, String)> {
    let mut t = text.lines().next()?.split_whitespace();
    if t.next()? != "qdisc" {
        return None;
    }
    Some((t.next()?.to_string(), t.next()?.to_string()))
}

/// The root qdisc is Cornwall's own.
pub fn is_own_qdisc(kind: &str, handle: &str) -> bool {
    kind == "htb" && handle == format!("{QDISC_MAJOR:x}:")
}

/// Cornwall may replace this root qdisc: a kernel default, or its own.
/// Anything else was set up by the user (for example cake or a VPN tool),
/// and Cornwall leaves it alone.
pub fn may_replace_qdisc(kind: &str, handle: &str) -> bool {
    matches!(kind, "noqueue" | "pfifo_fast" | "fq_codel" | "fq" | "mq")
        || is_own_qdisc(kind, handle)
}

/// A kernel interface name that is safe to pass to `tc`.
pub fn valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "lo"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// The interfaces with a default route, from `/proc/net/route` (IPv4) and
/// `/proc/net/ipv6_route` (IPv6). Sorted, no duplicates, no loopback.
pub fn parse_default_ifaces(route_v4: &str, route_v6: &str) -> Vec<String> {
    let mut out = Vec::new();
    // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
    for line in route_v4.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
            out.push(f[0].to_string());
        }
    }
    // dest plen src splen nexthop metric refcnt use flags iface
    for line in route_v6.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 10 && f[0].bytes().all(|b| b == b'0') && f[1] == "00" {
            out.push(f[9].to_string());
        }
    }
    out.retain(|i| valid_iface(i));
    out.sort();
    out.dedup();
    out
}

/// The cgroup2 path in `/proc/<pid>/cgroup` (the `0::` line), for example
/// `/user.slice/user-1000.slice/session-2.scope`.
pub fn parse_proc_cgroup(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim_end().to_string())
}

/// The program path of a `/proc/<pid>/exe` link. A program file that was
/// replaced (for example by an update) shows ` (deleted)` at the end.
pub fn exe_path(link: &str) -> &str {
    link.strip_suffix(" (deleted)").unwrap_or(link)
}

/// The socket inodes among `/proc/<pid>/fd/*` link texts.
pub fn parse_socket_inodes(links: &[String]) -> Vec<u32> {
    links
        .iter()
        .filter_map(|l| crate::parsers::parse_socket_link(l))
        .collect()
}

/// The parent process ID in a `/proc/<pid>/stat` text. The program name
/// is in parentheses and can hold spaces and `)`, so the fields are read
/// after the last `)`: state, then the parent ID.
pub fn parse_ppid(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

// ---- Who the helper acts for ----

/// The user ID in `PKEXEC_UID`. pkexec sets it to the user who started
/// Cornwall, and a user cannot change it. A missing or odd value is an
/// error, so the helper does not start ("fail closed").
pub fn parse_owner_uid(value: Option<&str>) -> Result<u32, String> {
    let bad = || {
        "The Cornwall helper did not get the user who started Cornwall (PKEXEC_UID), \
         so it does not start."
            .to_string()
    };
    let v = value.ok_or_else(bad)?;
    if v.is_empty() || v.len() > 10 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match v.parse::<u32>() {
        // (uid_t)-1 is "no user", not a user.
        Ok(uid) if uid != u32::MAX => Ok(uid),
        _ => Err(bad()),
    }
}

/// The user whose programs the rules change when the Cornwall window runs
/// as root: the user in `SUDO_UID` (Cornwall started with sudo), else in
/// `PKEXEC_UID` (started with pkexec), else root (0). A missing or invalid
/// value is skipped.
pub fn owner_when_root(sudo_uid: Option<&str>, pkexec_uid: Option<&str>) -> u32 {
    parse_owner_uid(sudo_uid)
        .or_else(|_| parse_owner_uid(pkexec_uid))
        .unwrap_or(0)
}

/// The real and the effective user ID in a `/proc/<pid>/status` text.
pub fn parse_status_uids(status: &str) -> Option<(u32, u32)> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut f = line.split_whitespace();
    let real = f.next()?.parse().ok()?;
    let effective = f.next()?.parse().ok()?;
    Some((real, effective))
}

/// `true` if the helper may act on a process with these user IDs: both
/// must be the user who started Cornwall. A set-user-ID program that the
/// user starts (effective ID root) and processes of other users stay out.
pub fn owned_by(uids: (u32, u32), owner: u32) -> bool {
    uids.0 == owner && uids.1 == owner
}

/// The start time of a process (clock ticks after boot), field 22 of a
/// `/proc/<pid>/stat` text. Linux reuses process IDs; the ID and the start
/// time together name one process.
pub fn parse_starttime(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // After the name, field 3 (the state) is the first, so field 22 is the 20th.
    rest.split_whitespace().nth(19)?.parse().ok()
}

// ---- The helper's state file ----

/// What the helper must know to move processes back after it stopped
/// without a clean-up (for example `kill -9`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SavedState {
    /// Process ID, start time and the cgroup the process came from.
    pub procs: Vec<(u32, u64, String)>,
    /// Cornwall cgroup name and the cgroup of its first process. Child
    /// processes that started inside a Cornwall cgroup go there.
    pub groups: Vec<(String, String)>,
}

/// One line per entry: `p<TAB>pid<TAB>start<TAB>cgroup` and
/// `g<TAB>name<TAB>cgroup`. Entries that [`parse_state`] would refuse are
/// left out.
pub fn encode_state(state: &SavedState) -> String {
    let mut out = String::new();
    for (pid, start, cg) in &state.procs {
        if valid_origin(cg) {
            out.push_str(&format!("p\t{pid}\t{start}\t{cg}\n"));
        }
    }
    for (name, cg) in &state.groups {
        if valid_cgroup_name(name) && valid_origin(cg) {
            out.push_str(&format!("g\t{name}\t{cg}\n"));
        }
    }
    out
}

/// Reads a state file. Damaged lines are skipped: a process without an
/// entry gets the old way back (see the helper).
pub fn parse_state(text: &str) -> SavedState {
    let mut state = SavedState::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["p", pid, start, cg] if valid_origin(cg) => {
                if let (Ok(pid), Ok(start)) = (pid.parse::<u32>(), start.parse::<u64>()) {
                    if pid > 1 {
                        state.procs.push((pid, start, cg.to_string()));
                    }
                }
            }
            ["g", name, cg] if valid_cgroup_name(name) && valid_origin(cg) => {
                state.groups.push((name.to_string(), cg.to_string()));
            }
            _ => {}
        }
    }
    state
}

/// `true` for a cgroup that a process may go back to: an absolute path
/// below `/sys/fs/cgroup` with no `.` or `..` part and no control
/// character, and not one of Cornwall's cgroups.
pub fn valid_origin(path: &str) -> bool {
    let cornwall = format!("/{CGROUP_DIR}");
    path.starts_with('/')
        && path.len() <= 4096
        && !path.chars().any(char::is_control)
        && !path[1..].split('/').any(|p| p == "." || p == "..")
        && !path.contains("//")
        && path != cornwall
        && !path.starts_with(&format!("{cornwall}/"))
}

/// `true` for a name that [`cgroup_name`] makes: `p` and 16 hex digits.
pub fn valid_cgroup_name(name: &str) -> bool {
    name.len() == 17
        && name.starts_with('p')
        && name[1..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `path` and then each parent cgroup up to the root, `/`.
pub fn cgroup_ancestors(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut p = path.trim_end_matches('/');
    while !p.is_empty() {
        out.push(p.to_string());
        p = match p.rfind('/') {
            Some(i) => &p[..i],
            None => "",
        };
    }
    out.push("/".into());
    out
}

// ---- Netlink messages ----

/// `NLMSG_ERROR`.
const NLMSG_ERROR: u16 = 2;
/// `NLMSG_DONE`.
const NLMSG_DONE: u16 = 3;
/// `SOCK_DESTROY`.
const SOCK_DESTROY: u16 = 21;
const NLMSG_HDR: usize = 16;
/// `inet_diag_req_v2`.
const DIAG_REQ: usize = 56;
/// Size of `struct inet_diag_sockid`.
pub const SOCKID_LEN: usize = 48;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
/// TCP states that Cornwall closes for a blocked app: every state but
/// LISTEN, so a server app can still accept connections after an unblock.
pub const TCP_STATES_TO_CLOSE: u32 = !(1 << 10);
/// UDP sockets that Cornwall closes: connected ones only (for example
/// QUIC). A closed unconnected socket would break a server for good.
pub const UDP_STATES_TO_CLOSE: u32 = 1 << 1;

fn nlmsg(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = (NLMSG_HDR + body.len()) as u32;
    let mut b = Vec::with_capacity(len as usize);
    b.extend_from_slice(&len.to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(body);
    b
}

fn diag_req(family: u8, protocol: u8, states: u32, id: &[u8; SOCKID_LEN]) -> Vec<u8> {
    let mut b = Vec::with_capacity(DIAG_REQ);
    b.extend_from_slice(&[family, protocol, 0, 0]);
    b.extend_from_slice(&states.to_ne_bytes());
    b.extend_from_slice(id);
    b
}

/// A dump of the sockets of one family and protocol in `states`.
pub fn diag_dump_request(family: u8, protocol: u8, states: u32, seq: u32) -> Vec<u8> {
    // NLM_F_REQUEST | NLM_F_DUMP.
    nlmsg(
        crate::parsers::SOCK_DIAG_BY_FAMILY,
        0x0001 | 0x0300,
        seq,
        &diag_req(family, protocol, states, &[0; SOCKID_LEN]),
    )
}

/// Closes one socket. The kernel answers with an NLMSG_ERROR (0: done).
pub fn destroy_request(family: u8, protocol: u8, id: &[u8; SOCKID_LEN], seq: u32) -> Vec<u8> {
    // NLM_F_REQUEST | NLM_F_ACK.
    nlmsg(
        SOCK_DESTROY,
        0x0001 | 0x0004,
        seq,
        &diag_req(family, protocol, u32::MAX, id),
    )
}

/// One socket of a dump: its inode and its id, which `SOCK_DESTROY` needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockId {
    pub inode: u32,
    pub id: [u8; SOCKID_LEN],
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The netlink messages in one buffer: `(type, body)`.
fn messages(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while let (Some(len), Some(kind)) = (u32_at(buf, at), u16_at(buf, at + 4)) {
        let len = len as usize;
        if len < NLMSG_HDR || at + len > buf.len() {
            break;
        }
        out.push((kind, &buf[at + NLMSG_HDR..at + len]));
        at += (len + 3) & !3;
    }
    out
}

/// One buffer of a socket dump: the sockets, and whether the dump ended.
/// `Err` holds the errno of an NLMSG_ERROR.
pub fn parse_diag_ids(buf: &[u8]) -> Result<(Vec<SockId>, bool), i32> {
    let mut ids = Vec::new();
    for (kind, body) in messages(buf) {
        match kind {
            NLMSG_DONE => return Ok((ids, true)),
            NLMSG_ERROR => {
                let errno = u32_at(body, 0).map_or(0, |e| e as i32);
                if errno != 0 {
                    return Err(-errno);
                }
            }
            crate::parsers::SOCK_DIAG_BY_FAMILY => {
                // inet_diag_msg: family, state, timer, retrans, then the id.
                let inode = u32_at(body, 68);
                let id = body.get(4..4 + SOCKID_LEN).and_then(|s| s.try_into().ok());
                if let (Some(inode), Some(id)) = (inode, id) {
                    if inode != 0 {
                        ids.push(SockId { inode, id });
                    }
                }
            }
            _ => {}
        }
    }
    Ok((ids, false))
}

/// The errno of the first NLMSG_ERROR in `buf` (0: success).
pub fn parse_ack(buf: &[u8]) -> Option<i32> {
    messages(buf)
        .into_iter()
        .find(|(k, _)| *k == NLMSG_ERROR)
        .and_then(|(_, body)| u32_at(body, 0))
        .map(|e| -(e as i32))
}

/// `CN_IDX_PROC` and `CN_VAL_PROC`: the process events connector.
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
/// `PROC_CN_MCAST_LISTEN`.
const PROC_CN_MCAST_LISTEN: u32 = 1;
/// `PROC_EVENT_EXEC`.
const PROC_EVENT_EXEC: u32 = 2;
/// Size of `struct cn_msg`.
const CN_MSG: usize = 20;

/// The message that turns on process events for this netlink socket.
pub fn proc_listen_request(own_pid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(CN_MSG + 4);
    body.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    body.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes()); // seq
    body.extend_from_slice(&0u32.to_ne_bytes()); // ack
    body.extend_from_slice(&4u16.to_ne_bytes()); // len
    body.extend_from_slice(&0u16.to_ne_bytes()); // flags
    body.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    let mut m = nlmsg(NLMSG_DONE, 0, 0, &body);
    // nlmsg_pid: the sender.
    m[12..16].copy_from_slice(&own_pid.to_ne_bytes());
    m
}

/// The process (thread group) IDs of the exec events in one buffer.
pub fn parse_exec_events(buf: &[u8]) -> Vec<u32> {
    messages(buf)
        .into_iter()
        .filter_map(|(_, body)| {
            // cn_msg, then proc_event: what, cpu, timestamp (8), then
            // exec_proc_event { process_pid, process_tgid }.
            let ev = body.get(CN_MSG..)?;
            (u32_at(ev, 0)? == PROC_EVENT_EXEC).then(|| u32_at(ev, 20))?
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_uid_fails_closed() {
        assert_eq!(parse_owner_uid(Some("1000")), Ok(1000));
        assert_eq!(parse_owner_uid(Some("0")), Ok(0));
        for bad in [
            None,
            Some(""),
            Some("-1"),
            Some("+5"),
            Some(" 1000"),
            Some("1000 "),
        ] {
            assert!(parse_owner_uid(bad).is_err(), "{bad:?}");
        }
        assert!(parse_owner_uid(Some("4294967295")).is_err());
        assert!(parse_owner_uid(Some("4294967296")).is_err());
        assert!(parse_owner_uid(Some("12345678901")).is_err());
        assert!(parse_owner_uid(Some("abc")).is_err());
    }

    #[test]
    fn root_window_picks_the_sudo_user_first() {
        assert_eq!(owner_when_root(Some("1000"), Some("1001")), 1000);
        assert_eq!(owner_when_root(None, Some("1001")), 1001);
        assert_eq!(owner_when_root(Some("x"), Some("1001")), 1001);
        assert_eq!(owner_when_root(Some(""), None), 0);
        assert_eq!(owner_when_root(None, None), 0);
    }

    #[test]
    fn status_uids_and_ownership() {
        let status = "Name:\tcurl\nUmask:\t0022\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
        assert_eq!(parse_status_uids(status), Some((1000, 1000)));
        assert!(owned_by((1000, 1000), 1000));
        // Another user, and a set-user-ID program the user started.
        assert!(!owned_by((1001, 1001), 1000));
        assert!(!owned_by((1000, 0), 1000));
        assert!(!owned_by((0, 1000), 1000));
        assert_eq!(parse_status_uids("Name:\tx\n"), None);
        assert_eq!(parse_status_uids("Uid:\t1000\n"), None);
    }

    #[test]
    fn starttime_is_field_22() {
        let mut fields: Vec<String> = (3..=30).map(|n| n.to_string()).collect();
        fields[0] = "S".into();
        let stat = format!("4242 (a ) b) {}", fields.join(" "));
        assert_eq!(parse_starttime(&stat), Some(22));
        assert_eq!(parse_starttime("1 (x) S 0 1"), None);
        assert_eq!(parse_starttime("junk"), None);
    }

    #[test]
    fn state_round_trips_and_skips_damage() {
        let state = SavedState {
            procs: vec![
                (
                    1234,
                    99,
                    "/user.slice/user-1000.slice/session-2.scope".into(),
                ),
                (55, 7, "/".into()),
            ],
            groups: vec![("p0123456789abcdef".into(), "/app.slice".into())],
        };
        assert_eq!(parse_state(&encode_state(&state)), state);

        let text = "p\t1234\t99\t/a.scope\n\
                    p\tx\t1\t/a\n\
                    p\t1\t1\t/init\n\
                    p\t9\t1\t/cornwall/p0123456789abcdef\n\
                    p\t9\t1\t/a/../b\n\
                    p\t9\t1\trelative\n\
                    g\tP0123456789ABCDEF\t/a\n\
                    g\tp0123456789abcdef\t/b\n\
                    q\twhat\n\
                    p\t9\t1\t/a\textra\n";
        let got = parse_state(text);
        assert_eq!(got.procs, vec![(1234, 99, "/a.scope".to_string())]);
        assert_eq!(
            got.groups,
            vec![("p0123456789abcdef".to_string(), "/b".to_string())]
        );
        assert_eq!(parse_state(""), SavedState::default());
    }

    #[test]
    fn origins_stay_outside_cornwall() {
        assert!(valid_origin("/"));
        assert!(valid_origin(
            "/user.slice/user-1000.slice/app.slice/a b.scope"
        ));
        assert!(valid_origin("/cornwallx"));
        for bad in [
            "",
            "user.slice",
            "/cornwall",
            "/cornwall/p0",
            "/a/./b",
            "/a/..",
            "/a//b",
            "/a\nb",
        ] {
            assert!(!valid_origin(bad), "{bad:?}");
        }
        assert!(valid_cgroup_name(&cgroup_name("/usr/bin/curl")));
        assert!(!valid_cgroup_name("p0123"));
        assert!(!valid_cgroup_name("../../etc"));
    }

    fn rule(path: &str, block: bool, up: Option<u64>) -> Rule {
        Rule {
            path: path.into(),
            block,
            up_bps: up,
        }
    }

    #[test]
    fn rules_merge_blocks_and_limits_per_path() {
        let blocks = [BlockRule {
            path: "/usr/bin/b".into(),
            created: 0,
            expires: None,
        }];
        let limits = [
            SpeedLimit {
                path: "/usr/bin/b".into(),
                up_bps: 64_000,
                created: 0,
            },
            SpeedLimit {
                path: "/usr/bin/a".into(),
                up_bps: 1_000_000,
                created: 0,
            },
        ];
        assert_eq!(
            rules_from(&blocks, &limits),
            vec![
                rule("/usr/bin/a", false, Some(1_000_000)),
                rule("/usr/bin/b", true, Some(64_000)),
            ]
        );
        assert!(rules_from(&[], &[]).is_empty());
    }

    #[test]
    fn apply_round_trips() {
        let rules = vec![
            rule("/usr/bin/curl", true, None),
            rule("/opt/My App/app", false, Some(64_000)),
        ];
        let text = encode_apply(&rules);
        let mut lines = text.lines();
        let n = parse_apply_header(lines.next().unwrap()).unwrap();
        let back: Vec<Rule> = lines.take(n).map(|l| parse_rule_line(l).unwrap()).collect();
        assert_eq!(back, rules);
        assert_eq!(encode_apply(&[]), "apply\t0\n");
    }

    #[test]
    fn bad_commands_and_rules_are_rejected() {
        assert_eq!(parse_apply_header("apply\t4097"), None);
        assert_eq!(parse_apply_header("apply\t-1"), None);
        assert_eq!(parse_apply_header("block\t1"), None);
        for bad in [
            "relative/path\t1\t0",
            "/usr/bin/a\t2\t0",
            "/usr/bin/a\t1\tx",
            "/usr/bin/a\t1\t5",
            "/usr/bin/a\t1",
            "/usr/bin/a\t1\t0\textra",
            "",
        ] {
            assert!(parse_rule_line(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn replies_round_trip_and_stay_on_one_line() {
        assert_eq!(parse_reply(&reply_ok()), Some(Ok(())));
        let e = reply_error("nft failed\nline two\tx");
        assert_eq!(e.matches('\n').count(), 1);
        assert_eq!(
            parse_reply(&e),
            Some(Err("nft failed line two x".to_string()))
        );
        assert_eq!(parse_reply("hello"), None);
    }

    #[test]
    fn cgroup_names_are_hex_and_case_sensitive() {
        let n = cgroup_name("/usr/bin/curl");
        assert_eq!(n.len(), 17);
        assert!(n.starts_with('p'));
        assert!(n[1..].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(n, cgroup_name("/usr/bin/Curl"));
        // Pinned: a change would orphan the cgroups of a running helper.
        assert_eq!(cgroup_name(""), "pcbf29ce484222325");
    }

    #[test]
    fn probe_uses_the_socket_match_in_its_own_table() {
        let s = probe_script();
        assert!(s.starts_with("table inet cornwall_probe {\n"));
        assert!(s.contains("socket cgroupv2 level 1 \"cornwall\" accept"));
        assert!(!s.contains("delete"));
        assert!(NO_SOCKET_MATCH.contains("CONFIG_NFT_SOCKET"));
    }

    #[test]
    fn nft_script_blocks_and_marks_by_cgroup() {
        let rules = vec![
            rule("/usr/bin/a", true, None),
            rule("/usr/bin/b", false, Some(1_000_000)),
            rule("/usr/bin/c", true, Some(64_000)),
        ];
        let s = nft_script(&rules);
        let (a, b, c) = (
            cgroup_name("/usr/bin/a"),
            cgroup_name("/usr/bin/b"),
            cgroup_name("/usr/bin/c"),
        );
        assert!(s.starts_with("table inet cornwall\ndelete table inet cornwall\n"));
        assert_eq!(
            s.matches(&format!("\"cornwall/{a}\" drop")).count(),
            2,
            "{s}"
        );
        assert!(s.contains(&format!("\"cornwall/{b}\" meta priority set c0de:2")));
        assert!(s.contains(&format!("\"cornwall/{c}\" meta priority set c0de:3")));
        assert!(!s.contains("/usr/bin"), "no path in the script: {s}");
        assert!(s.contains("oifname \"lo\" accept"));
        assert_eq!(
            nft_script(&[]),
            "table inet cornwall\ndelete table inet cornwall\n"
        );
    }

    #[test]
    fn tc_setup_has_one_class_per_limit() {
        let rules = vec![
            rule("/usr/bin/a", true, None),
            rule("/usr/bin/b", false, Some(1_000_000)),
        ];
        let cmds = tc_setup("eth0", &rules);
        assert_eq!(cmds.len(), 5);
        assert_eq!(
            cmds[0].join(" "),
            "qdisc replace dev eth0 root handle c0de: htb default 1"
        );
        assert_eq!(
            cmds[3].join(" "),
            "class add dev eth0 parent c0de: classid c0de:2 htb rate 1000000bit \
             ceil 1000000bit quantum 1514"
        );
        assert_eq!(
            cmds[4].join(" "),
            "qdisc add dev eth0 parent c0de:2 fq_codel"
        );
        assert_eq!(tc_delete("eth0").join(" "), "qdisc del dev eth0 root");
    }

    #[test]
    fn root_qdisc_parse_and_replace_rules() {
        let (k, h) = parse_root_qdisc(
            "qdisc fq_codel 0: root refcnt 2 limit 10240p flows 1024 quantum 1514\n",
        )
        .unwrap();
        assert_eq!((k.as_str(), h.as_str()), ("fq_codel", "0:"));
        assert!(may_replace_qdisc(&k, &h));
        assert!(may_replace_qdisc("noqueue", "0:"));
        assert!(may_replace_qdisc("htb", "c0de:"));
        assert!(is_own_qdisc("htb", "c0de:"));
        assert!(!may_replace_qdisc("htb", "1:"));
        assert!(!may_replace_qdisc("cake", "8001:"));
        assert_eq!(parse_root_qdisc(""), None);
        assert_eq!(parse_root_qdisc("junk"), None);
    }

    #[test]
    fn default_ifaces_come_from_both_route_tables() {
        let v4 =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                  wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                  wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
                  docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                  fe800000000000000000000000000001 00000258 00000001 00000000 00000003 wg0\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                  00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
                  fe800000000000000000000000000000 40 00000000000000000000000000000000 00 \
                  00000000000000000000000000000000 00000100 00000001 00000000 00000001 wlp2s0\n";
        assert_eq!(parse_default_ifaces(v4, v6), vec!["wg0", "wlp2s0"]);
        assert!(parse_default_ifaces("", "").is_empty());
    }

    #[test]
    fn iface_names_are_checked() {
        assert!(valid_iface("eth0"));
        assert!(valid_iface("enp0s31f6"));
        assert!(valid_iface("br-1.10"));
        assert!(!valid_iface("lo"));
        assert!(!valid_iface(""));
        assert!(!valid_iface("a b"));
        assert!(!valid_iface("abcdefghijklmnop"));
    }

    #[test]
    fn proc_files_parse() {
        assert_eq!(
            parse_proc_cgroup("0::/user.slice/user-1000.slice/app.scope\n").as_deref(),
            Some("/user.slice/user-1000.slice/app.scope")
        );
        assert_eq!(
            parse_proc_cgroup("12:pids:/x\n0::/\n").as_deref(),
            Some("/")
        );
        assert_eq!(parse_proc_cgroup("1:name=systemd:/x\n"), None);
        assert_eq!(exe_path("/usr/bin/a (deleted)"), "/usr/bin/a");
        assert_eq!(exe_path("/usr/bin/a"), "/usr/bin/a");
        let links = [
            "socket:[12]".to_string(),
            "/dev/null".into(),
            "pipe:[3]".into(),
        ];
        assert_eq!(parse_socket_inodes(&links), vec![12]);
        assert_eq!(
            cgroup_ancestors("/a/b/c"),
            vec!["/a/b/c", "/a/b", "/a", "/"]
        );
        assert_eq!(cgroup_ancestors("/"), vec!["/"]);
        assert_eq!(parse_ppid("1234 (firefox) S 987 1234 1234 0 -1"), Some(987));
        assert_eq!(parse_ppid("55 (a b) c)) R 2 55 55"), Some(2));
        assert_eq!(parse_ppid("junk"), None);
        assert_eq!(parse_ppid("1 (x) S"), None);
    }

    fn msg(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut m = nlmsg(kind, 0, 0, body);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
        m
    }

    #[test]
    fn diag_requests_have_the_kernel_layout() {
        let d = diag_dump_request(2, IPPROTO_UDP, UDP_STATES_TO_CLOSE, 9);
        assert_eq!(d.len(), 72);
        assert_eq!(u32_at(&d, 0), Some(72));
        assert_eq!(u16_at(&d, 4), Some(20));
        assert_eq!(u16_at(&d, 6), Some(0x0301));
        assert_eq!(u32_at(&d, 8), Some(9));
        assert_eq!(&d[16..20], &[2, 17, 0, 0]);
        assert_eq!(u32_at(&d, 20), Some(2));

        let id = [7u8; SOCKID_LEN];
        let k = destroy_request(10, IPPROTO_TCP, &id, 3);
        assert_eq!(k.len(), 72);
        assert_eq!(u16_at(&k, 4), Some(21));
        assert_eq!(u16_at(&k, 6), Some(0x0005));
        assert_eq!(&k[16..18], &[10, 6]);
        assert_eq!(&k[24..72], &id);
    }

    #[test]
    fn diag_ids_and_acks_parse() {
        let mut body = vec![0u8; 72];
        body[0] = 2;
        body[4..52].copy_from_slice(&[5u8; SOCKID_LEN]);
        body[68..72].copy_from_slice(&4242u32.to_ne_bytes());
        let mut zero = body.clone();
        zero[68..72].copy_from_slice(&0u32.to_ne_bytes());
        let mut buf = msg(20, &body);
        buf.extend(msg(20, &zero));
        let (ids, done) = parse_diag_ids(&buf).unwrap();
        assert!(!done);
        assert_eq!(
            ids,
            vec![SockId {
                inode: 4242,
                id: [5; SOCKID_LEN]
            }]
        );
        assert!(parse_diag_ids(&msg(3, &[0; 4])).unwrap().1);
        let err = msg(2, &(-95i32).to_ne_bytes());
        assert_eq!(parse_diag_ids(&err), Err(95));
        assert_eq!(parse_ack(&err), Some(95));
        assert_eq!(parse_ack(&msg(2, &0i32.to_ne_bytes())), Some(0));
        assert_eq!(parse_ack(&[1, 2, 3]), None);
    }

    #[test]
    fn proc_connector_messages() {
        let r = proc_listen_request(1234);
        assert_eq!(r.len(), 16 + 20 + 4);
        assert_eq!(u16_at(&r, 4), Some(3));
        assert_eq!(u32_at(&r, 12), Some(1234));
        assert_eq!(u32_at(&r, 16), Some(1));
        assert_eq!(u32_at(&r, 36), Some(1));

        let event = |what: u32, tgid: u32| {
            let mut b = vec![0u8; CN_MSG];
            b.extend_from_slice(&what.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes());
            b.extend_from_slice(&0u64.to_ne_bytes());
            b.extend_from_slice(&(tgid + 1).to_ne_bytes());
            b.extend_from_slice(&tgid.to_ne_bytes());
            msg(3, &b)
        };
        let mut buf = event(2, 500);
        buf.extend(event(1, 600)); // fork: ignored
        buf.extend(event(2, 700));
        assert_eq!(parse_exec_events(&buf), vec![500, 700]);
        assert!(parse_exec_events(&[0; 8]).is_empty());
    }
}
