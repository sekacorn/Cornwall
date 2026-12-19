//! nettop, arp and Linux sock_diag parsers. Pure functions with unit tests.
//!
//! Nothing here touches the OS, so the tests run on every CI platform.

use std::net::Ipv4Addr;

/// One process row of `nettop -P -L 0 -x -s 1 -J bytes_in,bytes_out`.
///
/// The byte values are cumulative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NettopRow {
    pub pid: u32,
    pub name: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Parses one nettop CSV line: `time,<name>.<pid>,bytes_in,bytes_out,`.
///
/// Returns `None` for the header, blank lines and anything malformed.
/// The PID is split at the LAST dot, because names can contain dots.
/// The two byte columns are read from the end, so a comma in a name is safe.
pub fn parse_nettop_line(line: &str) -> Option<NettopRow> {
    let line = line.trim();
    let line = line.strip_suffix(',').unwrap_or(line);
    // time, then everything else.
    let (_time, rest) = line.split_once(',')?;
    let mut tail = rest.rsplitn(3, ',');
    let bytes_out = tail.next()?.trim().parse::<u64>().ok()?;
    let bytes_in = tail.next()?.trim().parse::<u64>().ok()?;
    let proc_field = tail.next()?;
    let (name, pid) = proc_field.rsplit_once('.')?;
    let pid = pid.trim().parse::<u32>().ok()?;
    if name.is_empty() {
        return None;
    }
    Some(NettopRow {
        pid,
        name: name.to_string(),
        bytes_in,
        bytes_out,
    })
}

/// One useful entry of `arp -a`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    /// Normalized lowercase `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
}

/// Parses `arp -a` output from Windows (any language), macOS or Linux.
///
/// Each line is searched for one IPv4 token and one MAC token. The layout
/// is not matched, because Windows output is localized.
/// Skips broadcast, multicast, all-zero and `.255` entries, and lines
/// without a MAC (headers, `(incomplete)`). Removes duplicates, which
/// Windows prints once per interface. Keeps the input order.
pub fn parse_arp(text: &str) -> Vec<ArpEntry> {
    let mut out: Vec<ArpEntry> = Vec::new();
    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for raw in line.split_whitespace() {
            let tok = raw.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | '<' | '>'));
            if ip.is_none() {
                if let Ok(addr) = tok.parse::<Ipv4Addr>() {
                    ip = Some(addr);
                    continue;
                }
            }
            if mac.is_none() {
                mac = normalize_mac(tok);
            }
        }
        let (Some(ip), Some(mac)) = (ip, mac) else {
            continue;
        };
        if skip_entry(ip, &mac) {
            continue;
        }
        if !out.iter().any(|e| e.ip == ip && e.mac == mac) {
            out.push(ArpEntry { ip, mac });
        }
    }
    out
}

fn skip_entry(ip: Ipv4Addr, mac: &str) -> bool {
    let first = mac_first_octet(mac).unwrap_or(0);
    ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.octets()[3] == 255
        || first & 0x01 != 0 // multicast and broadcast MACs
        || mac == "00:00:00:00:00:00"
}

/// Normalizes a MAC to lowercase `aa:bb:cc:dd:ee:ff`.
///
/// Accepts `-` or `:` separators (not mixed) and the macOS form with leading
/// zeros removed (`4:f:a1:0:b:c`). Returns `None` for anything else.
pub fn normalize_mac(s: &str) -> Option<String> {
    let sep = if s.contains('-') { '-' } else { ':' };
    if sep == '-' && s.contains(':') {
        return None;
    }
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 2 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let byte = u8::from_str_radix(p, 16).ok()?;
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    Some(out)
}

/// `true` when the MAC is locally administered (bit 1 of the first octet).
///
/// Phones and laptops use such addresses for their "private address" or
/// "random hardware address" feature. Invalid input returns `false`.
pub fn is_randomized_mac(mac: &str) -> bool {
    normalize_mac(mac)
        .and_then(|m| mac_first_octet(&m))
        .is_some_and(|b| b & 0x02 != 0)
}

fn mac_first_octet(normalized: &str) -> Option<u8> {
    u8::from_str_radix(normalized.get(0..2)?, 16).ok()
}

// ---- Linux sock_diag (netlink) ----
//
// The kernel answers a SOCK_DIAG_BY_FAMILY dump with netlink messages in
// the byte order of the machine. Each message holds one `inet_diag_msg`
// and attributes; the INET_DIAG_INFO attribute holds `struct tcp_info`.

/// `NLMSG_ERROR`.
const NLMSG_ERROR: u16 = 2;
/// `NLMSG_DONE`.
const NLMSG_DONE: u16 = 3;
/// `SOCK_DIAG_BY_FAMILY`.
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `INET_DIAG_INFO`: the attribute with `struct tcp_info`.
const INET_DIAG_INFO: u16 = 2;
/// `IPPROTO_TCP`.
const IPPROTO_TCP: u8 = 6;
/// Size of `struct nlmsghdr`.
const NLMSG_HDR: usize = 16;
/// Size of `struct inet_diag_msg`.
const INET_DIAG_MSG: usize = 72;
/// Offset of `idiag_uid` and `idiag_inode` in `struct inet_diag_msg`.
const DIAG_UID_AT: usize = 64;
const DIAG_INODE_AT: usize = 68;
/// Offsets of `tcpi_bytes_acked` and `tcpi_bytes_received` in
/// `struct tcp_info` (Linux 4.2 and later).
const TCPI_BYTES_ACKED_AT: usize = 120;
const TCPI_BYTES_RECEIVED_AT: usize = 128;

/// Byte totals of one TCP socket, from the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockBytes {
    pub inode: u32,
    pub uid: u32,
    /// Bytes received (`tcpi_bytes_received`), cumulative.
    pub rx: u64,
    /// Bytes sent and acknowledged (`tcpi_bytes_acked`), cumulative.
    pub tx: u64,
}

/// One part of a sock_diag dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagPart {
    pub sockets: Vec<SockBytes>,
    /// The dump ended (NLMSG_DONE).
    pub done: bool,
}

/// The dump request for all TCP sockets of one address family
/// (`AF_INET` = 2, `AF_INET6` = 10), with `tcp_info`.
pub fn sock_diag_request(family: u8, seq: u32) -> Vec<u8> {
    // nlmsghdr (16) + inet_diag_req_v2 (56).
    let len: u32 = (NLMSG_HDR + 56) as u32;
    // NLM_F_REQUEST | NLM_F_DUMP.
    let flags: u16 = 0x0001 | 0x0300;
    let mut b = Vec::with_capacity(len as usize);
    b.extend_from_slice(&len.to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    // sdiag_family, sdiag_protocol, idiag_ext (bit of INET_DIAG_INFO), pad.
    b.extend_from_slice(&[family, IPPROTO_TCP, 1 << (INET_DIAG_INFO - 1), 0]);
    // idiag_states: every state.
    b.extend_from_slice(&u32::MAX.to_ne_bytes());
    // inet_diag_sockid: all zero (no filter).
    b.extend_from_slice(&[0u8; 48]);
    b
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Netlink aligns messages and attributes to 4 bytes.
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Parses one buffer of a sock_diag dump. Sockets without byte counters
/// (no `tcp_info`, or a kernel older than 4.2) and sockets with inode 0
/// (time-wait) are skipped. `Err` holds the errno of an NLMSG_ERROR.
pub fn parse_sock_diag(buf: &[u8]) -> Result<DiagPart, i32> {
    let mut part = DiagPart {
        sockets: Vec::new(),
        done: false,
    };
    let mut at = 0;
    while let (Some(len), Some(kind)) = (u32_at(buf, at), u16_at(buf, at + 4)) {
        let len = len as usize;
        if len < NLMSG_HDR || at + len > buf.len() {
            break;
        }
        let msg = &buf[at + NLMSG_HDR..at + len];
        match kind {
            NLMSG_DONE => {
                part.done = true;
                return Ok(part);
            }
            NLMSG_ERROR => {
                let errno = u32_at(msg, 0).map_or(0, |e| e as i32);
                if errno != 0 {
                    return Err(-errno);
                }
            }
            SOCK_DIAG_BY_FAMILY => {
                if let Some(s) = parse_diag_msg(msg) {
                    part.sockets.push(s);
                }
            }
            _ => {}
        }
        at += align4(len);
    }
    Ok(part)
}

fn parse_diag_msg(msg: &[u8]) -> Option<SockBytes> {
    let uid = u32_at(msg, DIAG_UID_AT)?;
    let inode = u32_at(msg, DIAG_INODE_AT)?;
    if inode == 0 || msg.len() < INET_DIAG_MSG {
        return None;
    }
    let mut at = INET_DIAG_MSG;
    while let (Some(len), Some(kind)) = (u16_at(msg, at), u16_at(msg, at + 2)) {
        let len = len as usize;
        if len < 4 || at + len > msg.len() {
            return None;
        }
        if kind == INET_DIAG_INFO {
            let info = &msg[at + 4..at + len];
            return Some(SockBytes {
                inode,
                uid,
                rx: u64_at(info, TCPI_BYTES_RECEIVED_AT)?,
                tx: u64_at(info, TCPI_BYTES_ACKED_AT)?,
            });
        }
        at += align4(len);
    }
    None
}

/// The inode of a `/proc/<pid>/fd/*` link text such as `socket:[12345]`.
pub fn parse_socket_link(link: &str) -> Option<u32> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(entries: &[ArpEntry]) -> Vec<String> {
        entries.iter().map(|e| e.ip.to_string()).collect()
    }

    // ---- nettop ----

    const NETTOP_SAMPLE: &str = "\
time,,bytes_in,bytes_out,
14:02:11.482317,launchd.1,0,0,
14:02:11.482317,mDNSResponder.412,1834521,402113,
14:02:11.482317,com.apple.WebKit.Networking.88213,734002391,21004877,
14:02:11.482317,Google Chrome H.1650,99812,15021,
14:02:11.482317,kernel_task.0,5120,2048,
";

    #[test]
    fn nettop_skips_header_and_parses_rows() {
        let rows: Vec<NettopRow> = NETTOP_SAMPLE
            .lines()
            .filter_map(parse_nettop_line)
            .collect();
        assert_eq!(rows.len(), 5);
        assert_eq!(
            rows[1],
            NettopRow {
                pid: 412,
                name: "mDNSResponder".into(),
                bytes_in: 1_834_521,
                bytes_out: 402_113,
            }
        );
        assert_eq!(rows[4].pid, 0);
        assert_eq!(rows[4].name, "kernel_task");
    }

    #[test]
    fn nettop_name_with_dots_splits_at_last_dot() {
        let r = parse_nettop_line(
            "14:02:11.482317,com.apple.WebKit.Networking.88213,734002391,21004877,",
        )
        .unwrap();
        assert_eq!(r.name, "com.apple.WebKit.Networking");
        assert_eq!(r.pid, 88213);
        assert_eq!(r.bytes_in, 734_002_391);
        assert_eq!(r.bytes_out, 21_004_877);
    }

    #[test]
    fn nettop_name_with_spaces_and_comma() {
        let r = parse_nettop_line("14:02:11.482317,Google Chrome H.1650,99812,15021,").unwrap();
        assert_eq!((r.name.as_str(), r.pid), ("Google Chrome H", 1650));
        let r = parse_nettop_line("14:02:11.482317,Foo, Inc. Helper.77,1,2,").unwrap();
        assert_eq!(
            (r.name.as_str(), r.pid, r.bytes_in, r.bytes_out),
            ("Foo, Inc. Helper", 77, 1, 2)
        );
    }

    #[test]
    fn nettop_tolerates_crlf_and_missing_trailing_comma() {
        let r = parse_nettop_line("14:02:11.482317,sshd.901,10,20\r\n").unwrap();
        assert_eq!((r.pid, r.bytes_in, r.bytes_out), (901, 10, 20));
    }

    #[test]
    fn nettop_rejects_bad_lines() {
        for line in [
            "",
            "time,,bytes_in,bytes_out,",
            "14:02:11.482317,noPid,1,2,",
            "14:02:11.482317,name.notanumber,1,2,",
            "14:02:11.482317,name.12,x,2,",
            "14:02:11.482317,name.12,-1,2,",
            "14:02:11.482317,.12,1,2,",
            "garbage",
        ] {
            assert_eq!(parse_nettop_line(line), None, "line: {line:?}");
        }
    }

    // ---- arp: Windows ----

    const WINDOWS_ARP: &str = "\r
Interface: 192.168.1.23 --- 0x7\r
  Internet Address      Physical Address      Type\r
  192.168.1.1           a0-b5-49-12-34-56     dynamic   \r
  192.168.1.42          3a-1f-8c-00-ab-cd     dynamic   \r
  192.168.1.255         ff-ff-ff-ff-ff-ff     static    \r
  224.0.0.22            01-00-5e-00-00-16     static    \r
  224.0.0.251           01-00-5e-00-00-fb     static    \r
  239.255.255.250       01-00-5e-7f-ff-fa     static    \r
  255.255.255.255       ff-ff-ff-ff-ff-ff     static    \r
\r
Interface: 172.22.160.1 --- 0x1c\r
  Internet Address      Physical Address      Type\r
  172.22.175.255        ff-ff-ff-ff-ff-ff     static    \r
  224.0.0.22            01-00-5e-00-00-16     static    \r
";

    #[test]
    fn arp_windows_keeps_only_real_hosts() {
        let e = parse_arp(WINDOWS_ARP);
        assert_eq!(ips(&e), ["192.168.1.1", "192.168.1.42"]);
        assert_eq!(e[0].mac, "a0:b5:49:12:34:56");
        assert_eq!(e[1].mac, "3a:1f:8c:00:ab:cd");
    }

    #[test]
    fn arp_windows_interface_header_is_not_a_host() {
        // The header has an IPv4 address but no MAC token.
        assert!(parse_arp("Interface: 192.168.1.23 --- 0x7").is_empty());
    }

    #[test]
    fn arp_windows_localized_german() {
        let text = "\
Schnittstelle: 192.168.178.20 --- 0x5
  Internetadresse       Physische Adresse     Typ
  192.168.178.1         44-4e-6d-aa-bb-cc     dynamisch
  192.168.178.255       ff-ff-ff-ff-ff-ff     statisch
  224.0.0.22            01-00-5e-00-00-16     statisch
";
        let e = parse_arp(text);
        assert_eq!(ips(&e), ["192.168.178.1"]);
        assert_eq!(e[0].mac, "44:4e:6d:aa:bb:cc");
    }

    #[test]
    fn arp_windows_same_host_on_two_interfaces_is_listed_once() {
        let text = "\
Interface: 10.0.0.5 --- 0x4
  10.0.0.1              00-11-22-33-44-55     dynamic
Interface: 10.0.0.6 --- 0x9
  10.0.0.1              00-11-22-33-44-55     dynamic
";
        assert_eq!(parse_arp(text).len(), 1);
    }

    // ---- arp: macOS ----

    const MACOS_ARP: &str = "\
? (192.168.1.1) at a0:b5:49:12:34:56 on en0 ifscope [ethernet]
? (192.168.1.7) at 4:f:a1:0:b:c on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
iphone.lan (192.168.1.30) at 9e:3:22:41:7:e0 on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
mdns.mcast.net (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (169.254.12.1) at 0:0:0:0:0:0 on en0 ifscope [ethernet]
";

    #[test]
    fn arp_macos_parses_zero_stripped_and_skips_incomplete() {
        let e = parse_arp(MACOS_ARP);
        assert_eq!(ips(&e), ["192.168.1.1", "192.168.1.7", "192.168.1.30"]);
        assert_eq!(e[1].mac, "04:0f:a1:00:0b:0c");
        assert_eq!(e[2].mac, "9e:03:22:41:07:e0");
    }

    // ---- arp: Linux (net-tools) ----

    const LINUX_ARP: &str = "\
_gateway (192.168.1.1) at a0:b5:49:12:34:56 [ether] on wlp2s0
? (192.168.1.42) at 3a:1f:8c:00:ab:cd [ether] on wlp2s0
? (192.168.1.50) at <incomplete> on wlp2s0
? (10.0.0.9) at 00:00:00:00:00:00 [ether] on eth0
";

    #[test]
    fn arp_linux() {
        let e = parse_arp(LINUX_ARP);
        assert_eq!(ips(&e), ["192.168.1.1", "192.168.1.42"]);
        assert_eq!(e[1].mac, "3a:1f:8c:00:ab:cd");
    }

    #[test]
    fn arp_empty_and_junk() {
        assert!(parse_arp("").is_empty());
        assert!(parse_arp("No ARP Entries Found.\n").is_empty());
    }

    // ---- MAC helpers ----

    #[test]
    fn normalize_mac_forms() {
        assert_eq!(
            normalize_mac("AA-BB-CC-DD-EE-FF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            normalize_mac("aa:bb:cc:dd:ee:ff").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            normalize_mac("4:f:a1:0:b:c").as_deref(),
            Some("04:0f:a1:00:0b:0c")
        );
    }

    #[test]
    fn normalize_mac_rejects_invalid() {
        for s in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "aa-bb:cc-dd:ee-ff",
            "aaa:bb:cc:dd:ee:ff",
            "gg:bb:cc:dd:ee:ff",
            "aa::cc:dd:ee:ff",
            "192.168.1.1",
            "0x7",
            "incomplete",
        ] {
            assert_eq!(normalize_mac(s), None, "input: {s:?}");
        }
    }

    #[test]
    fn randomized_mac_uses_locally_administered_bit() {
        // 0x3a = 0011_1010: bit 1 set.
        assert!(is_randomized_mac("3a:1f:8c:00:ab:cd"));
        // 0x9e = 1001_1110 and macOS zero-stripped input.
        assert!(is_randomized_mac("9e:3:22:41:7:e0"));
        assert!(is_randomized_mac("02-00-00-00-00-01"));
        // 0xa0 = 1010_0000: bit 1 clear (vendor address).
        assert!(!is_randomized_mac("a0:b5:49:12:34:56"));
        assert!(!is_randomized_mac("00:11:22:33:44:55"));
        assert!(!is_randomized_mac("not a mac"));
    }

    // ---- sock_diag ----

    fn nlmsg(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = (16 + payload.len()) as u32;
        let mut b = Vec::new();
        b.extend_from_slice(&len.to_ne_bytes());
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(&2u16.to_ne_bytes());
        b.extend_from_slice(&1u32.to_ne_bytes());
        b.extend_from_slice(&0u32.to_ne_bytes());
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    /// An inet_diag_msg with a tcp_info attribute of `info_len` bytes.
    fn diag(inode: u32, uid: u32, rx: u64, tx: u64, info_len: usize) -> Vec<u8> {
        let mut m = vec![0u8; 72];
        m[0] = 2;
        m[64..68].copy_from_slice(&uid.to_ne_bytes());
        m[68..72].copy_from_slice(&inode.to_ne_bytes());
        // An attribute before the one we need, with a length that is not
        // a multiple of 4.
        m.extend_from_slice(&5u16.to_ne_bytes());
        m.extend_from_slice(&1u16.to_ne_bytes());
        m.extend_from_slice(&[7, 0, 0, 0]);
        let mut info = vec![0u8; info_len];
        if info_len >= 136 {
            info[120..128].copy_from_slice(&tx.to_ne_bytes());
            info[128..136].copy_from_slice(&rx.to_ne_bytes());
        }
        m.extend_from_slice(&((4 + info_len) as u16).to_ne_bytes());
        m.extend_from_slice(&2u16.to_ne_bytes());
        m.extend_from_slice(&info);
        m
    }

    #[test]
    fn sock_diag_request_has_the_kernel_layout() {
        let r = sock_diag_request(10, 7);
        assert_eq!(r.len(), 72);
        assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 72);
        assert_eq!(u16::from_ne_bytes(r[4..6].try_into().unwrap()), 20);
        assert_eq!(u16::from_ne_bytes(r[6..8].try_into().unwrap()), 0x0301);
        assert_eq!(u32::from_ne_bytes(r[8..12].try_into().unwrap()), 7);
        assert_eq!(&r[16..20], &[10, 6, 2, 0]);
        assert_eq!(&r[20..24], &[0xff; 4]);
    }

    #[test]
    fn sock_diag_dump_gives_bytes_per_socket() {
        let mut buf = nlmsg(20, &diag(111, 1000, 5_000, 700, 232));
        buf.extend(nlmsg(20, &diag(222, 0, 9, 8, 232)));
        let part = parse_sock_diag(&buf).unwrap();
        assert!(!part.done);
        assert_eq!(
            part.sockets,
            vec![
                SockBytes {
                    inode: 111,
                    uid: 1000,
                    rx: 5_000,
                    tx: 700
                },
                SockBytes {
                    inode: 222,
                    uid: 0,
                    rx: 9,
                    tx: 8
                },
            ]
        );
        let done = parse_sock_diag(&nlmsg(3, &[0; 4])).unwrap();
        assert!(done.done && done.sockets.is_empty());
    }

    #[test]
    fn sock_diag_skips_sockets_without_counters() {
        // Time-wait sockets have inode 0; old kernels have a short tcp_info.
        let mut buf = nlmsg(20, &diag(0, 1000, 5, 5, 232));
        buf.extend(nlmsg(20, &diag(333, 1000, 5, 5, 104)));
        buf.extend(nlmsg(20, &diag(444, 1000, 1, 2, 136)));
        let part = parse_sock_diag(&buf).unwrap();
        assert_eq!(part.sockets.len(), 1);
        assert_eq!(part.sockets[0].inode, 444);
    }

    #[test]
    fn sock_diag_reports_errors_and_survives_bad_lengths() {
        let err = nlmsg(2, &(-13i32).to_ne_bytes());
        assert_eq!(parse_sock_diag(&err), Err(13));
        let ack = nlmsg(2, &0i32.to_ne_bytes());
        assert_eq!(parse_sock_diag(&ack).unwrap().sockets.len(), 0);
        let mut cut = nlmsg(20, &diag(111, 1000, 5, 5, 232));
        cut.truncate(50);
        assert!(parse_sock_diag(&cut).unwrap().sockets.is_empty());
        let mut huge = nlmsg(20, &diag(111, 1000, 5, 5, 232));
        huge[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_sock_diag(&huge).unwrap().sockets.is_empty());
        assert!(parse_sock_diag(&[]).unwrap().sockets.is_empty());
    }

    #[test]
    fn socket_links_give_inodes() {
        assert_eq!(parse_socket_link("socket:[12345]"), Some(12345));
        assert_eq!(parse_socket_link("pipe:[12345]"), None);
        assert_eq!(parse_socket_link("/dev/null"), None);
        assert_eq!(parse_socket_link("socket:[]"), None);
    }

    #[test]
    fn proc_net_arp_is_parsed_like_arp_output() {
        let text =
            "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.1.1      0x1         0x2         b8:f8:53:01:02:03     *        wlan0\n\
192.168.1.40     0x1         0x0         00:00:00:00:00:00     *        wlan0\n\
192.168.1.52     0x1         0x2         9c:c8:e9:aa:bb:cc     *        wlan0\n";
        assert_eq!(ips(&parse_arp(text)), vec!["192.168.1.1", "192.168.1.52"]);
    }
}
