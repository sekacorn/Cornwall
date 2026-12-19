//! LAN device scan.
//!
//! A quick scan reads the ARP table of the OS (`arp -a`, or `/proc/net/arp`
//! on Linux): the devices that
//! this computer talked to recently. A deep scan first sends one small UDP
//! datagram to port 9 ("discard") on every host of the local /24. To send
//! it, the OS must find the MAC address of each host, so the ARP table
//! fills up with every device that answers. This needs no admin rights.
//!
//! The deep scan is the only time Cornwall sends data on its own, and it
//! runs only when the user starts it. It runs only on private networks.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
#[cfg(not(target_os = "linux"))]
use std::path::PathBuf;
use std::time::Duration;

use crate::model::Device;
#[cfg(not(target_os = "linux"))]
use crate::oscmd;
use crate::parsers::{parse_arp, ArpEntry};
use crate::store::Store;

/// How long to wait after the sweep for the answers to fill the ARP table.
const SWEEP_WAIT: Duration = Duration::from_millis(1500);
/// TEST-NET-1 (RFC 5737). Connecting a UDP socket to it sends nothing; it
/// only makes the OS pick the local address of the default route.
const ROUTE_PROBE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);
const DISCARD_PORT: u16 = 9;

#[cfg(not(target_os = "linux"))]
fn arp_path() -> PathBuf {
    #[cfg(windows)]
    {
        oscmd::system32("ARP.EXE")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/sbin/arp")
    }
}

/// `arp` arguments. On macOS and Linux, `-n` stops `arp` from asking the
/// DNS server for a host name of each device: that is slow, and it sends
/// data the user did not ask for. Windows `arp -a` does no name lookups.
#[cfg(not(target_os = "linux"))]
fn arp_args() -> Vec<String> {
    if cfg!(windows) {
        vec!["-a".into()]
    } else {
        vec!["-an".into()]
    }
}

/// The IPv4 address of this computer on the network of the default route.
pub fn local_ipv4() -> Result<Ipv4Addr, String> {
    let fail =
        |e: std::io::Error| format!("Cornwall could not find the local network address: {e}");
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(fail)?;
    sock.connect(ROUTE_PROBE).map_err(fail)?;
    match sock.local_addr().map_err(fail)?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_unspecified() => Ok(ip),
        _ => Err("This computer has no IPv4 network connection.".into()),
    }
}

/// One network adapter, as [`pick_lan`] needs it.
pub struct Adapter {
    pub name: String,
    /// The adapter has no MAC address (a VPN tunnel).
    pub mac_is_zero: bool,
    /// IPv4 addresses with their prefix length (24 for 255.255.255.0).
    pub ipv4: Vec<(Ipv4Addr, u8)>,
}

/// Chooses the address whose /24 a deep scan sweeps. This is the address
/// of the default route when it belongs to a real adapter. When a VPN or a
/// virtual adapter carries the default route, a sweep of its /24 would go
/// into the VPN's network, so the private address of a real adapter is
/// used instead.
/// Returns the address and its prefix length.
pub fn pick_lan(route: Ipv4Addr, adapters: &[Adapter]) -> Result<(Ipv4Addr, u8), String> {
    let is_real = |a: &Adapter| !crate::engine::is_virtual_interface(&a.name, a.mac_is_zero);
    let owner = adapters
        .iter()
        .find_map(|a| a.ipv4.iter().find(|(ip, _)| *ip == route).map(|n| (a, *n)));
    match owner {
        Some((a, net)) if is_real(a) => return Ok(net),
        // No adapter list: assume the usual home /24.
        None if adapters.is_empty() => return Ok((route, 24)),
        _ => {}
    }
    adapters
        .iter()
        .filter(|a| is_real(a))
        .flat_map(|a| a.ipv4.iter().copied())
        .find(|(ip, _)| ip.is_private())
        .ok_or_else(|| {
            "Deep scan is off while a VPN or a virtual adapter carries the network \
             traffic, because the scan would go into that network. Disconnect the VPN, \
             or use a quick scan."
                .to_string()
        })
}

/// The adapters of this computer, from sysinfo. Empty if they cannot be read.
fn adapters() -> Vec<Adapter> {
    let Ok(nets) = sysinfo::Networks::new_with_refreshed_list() else {
        return Vec::new();
    };
    nets.iter()
        .map(|(name, data)| Adapter {
            name: name.to_string_lossy().into_owned(),
            mac_is_zero: data.mac_address().is_unspecified(),
            ipv4: data
                .ip_networks()
                .iter()
                .filter_map(|n| match n.addr {
                    std::net::IpAddr::V4(ip) => Some((ip, n.prefix)),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect(),
        })
        .collect()
}

/// The hosts to sweep: every address of the /24 of `local` except the
/// network address (.0), the broadcast address (.255) and `local` itself.
/// Only private networks (10.x, 172.16-31.x, 192.168.x) are swept.
pub fn sweep_targets(local: Ipv4Addr) -> Result<Vec<Ipv4Addr>, String> {
    if !local.is_private() {
        return Err(format!(
            "Deep scan works only on a private home or office network (addresses that \
             start with 10., 172.16. to 172.31., or 192.168.). This computer's address is \
             {local}. Use a quick scan instead."
        ));
    }
    let [a, b, c, own] = local.octets();
    Ok((1..=254u8)
        .filter(|&d| d != own)
        .map(|d| Ipv4Addr::new(a, b, c, d))
        .collect())
}

/// Sends one 1-byte datagram to port 9 on each target. Errors
/// for single hosts are ignored: the goal is only to make the OS resolve
/// their MAC addresses.
fn sweep(targets: &[Ipv4Addr]) -> Result<(), String> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("Cornwall could not open a network socket for the scan: {e}"))?;
    for &ip in targets {
        let _ = sock.send_to(&[0u8], SocketAddrV4::new(ip, DISCARD_PORT));
    }
    Ok(())
}

/// Reads and parses the ARP table of the OS. Linux has it in
/// `/proc/net/arp`, because many distributions do not install `arp` any
/// more. The file has one IPv4 and one MAC token per line, like `arp -an`.
#[cfg(target_os = "linux")]
fn read_arp() -> Result<Vec<ArpEntry>, String> {
    let text = std::fs::read_to_string("/proc/net/arp").map_err(|e| {
        format!("Cornwall could not read the list of network devices (/proc/net/arp): {e}")
    })?;
    Ok(parse_arp(&text))
}

/// Reads and parses the ARP table of the OS.
#[cfg(not(target_os = "linux"))]
fn read_arp() -> Result<Vec<ArpEntry>, String> {
    let out = oscmd::run(&arp_path(), &arp_args())?;
    // `arp -a` with an empty table exits with an error on some systems, so
    // parse whatever it printed and report an error only if it printed
    // nothing at all.
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() && text.trim().is_empty() {
        return Err(format!(
            "Cornwall could not read the list of network devices (arp exited with {}).",
            out.status
        ));
    }
    Ok(parse_arp(&text))
}

/// The slow part of a scan, without the store: the sweep (deep only), the
/// wait, and the ARP table. Call it without holding the store lock.
pub fn discover(deep: bool) -> Result<Vec<ArpEntry>, String> {
    if deep {
        let (lan, _) = pick_lan(local_ipv4()?, &adapters())?;
        sweep(&sweep_targets(lan)?)?;
        std::thread::sleep(SWEEP_WAIT);
    }
    let entries = read_arp()?;
    // Keep only the home network. The ARP table also lists neighbors on
    // virtual adapters (WSL, Hyper-V, VPNs), which are not LAN devices. If
    // the LAN is unknown, keep everything.
    Ok(match current_lan() {
        Some(net) => on_network(entries, net),
        None => entries,
    })
}

/// The home network (address, prefix) of this computer, if it can be found.
pub fn current_lan() -> Option<(Ipv4Addr, u8)> {
    let route = local_ipv4().ok()?;
    pick_lan(route, &adapters()).ok()
}

/// `ip` is in the network `net` (address, prefix). Prefixes shorter than
/// /16 count as /16, so a mistaken /8 does not let in the virtual networks
/// of 10.x or 172.16.x.
pub fn in_network(ip: Ipv4Addr, net: (Ipv4Addr, u8)) -> bool {
    let prefix = u32::from(net.1.clamp(16, 32));
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        !(u32::MAX >> prefix)
    };
    u32::from(ip) & mask == u32::from(net.0) & mask
}

/// The entries whose address is in the network `net` (see [`in_network`]).
pub fn on_network(entries: Vec<ArpEntry>, net: (Ipv4Addr, u8)) -> Vec<ArpEntry> {
    entries
        .into_iter()
        .filter(|e| in_network(e.ip, net))
        .collect()
}

/// Saves the found entries and returns them as devices, sorted by IP.
/// `is_new` is `true` for devices that Cornwall had never seen before.
pub fn record(store: &Store, entries: &[ArpEntry], now: i64) -> Result<Vec<Device>, String> {
    let mut new_macs = HashSet::new();
    for e in entries {
        if store
            .touch_device(&e.ip.to_string(), &e.mac, now)
            .map_err(|err| err.to_string())?
        {
            new_macs.insert(e.mac.as_str());
        }
    }
    let seen: HashSet<&str> = entries.iter().map(|e| e.mac.as_str()).collect();
    let mut devices: Vec<Device> = store
        .devices()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|d| seen.contains(d.mac.as_str()))
        .map(|mut d| {
            d.is_new = new_macs.contains(d.mac.as_str());
            d
        })
        .collect();
    devices.sort_by_key(|d| (d.ip.parse::<Ipv4Addr>().ok(), d.mac.clone()));
    Ok(devices)
}

/// Scans the network and records the devices. A deep scan takes about two
/// seconds and holds `store` for that time: in the app, call [`discover`]
/// and [`record`] separately (see `Engine::scan_devices`).
pub fn scan(store: &Store, deep: bool) -> Result<Vec<Device>, String> {
    let entries = discover(deep)?;
    record(store, &entries, crate::engine::unix_now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, mac_is_zero: bool, ips: &[[u8; 4]]) -> Adapter {
        Adapter {
            name: name.into(),
            mac_is_zero,
            ipv4: ips.iter().map(|&o| (Ipv4Addr::from(o), 24)).collect(),
        }
    }

    #[test]
    fn lan_address_is_the_route_address_on_a_real_adapter() {
        let list = [
            adapter("Wi-Fi", false, &[[192, 168, 1, 152]]),
            adapter("vEthernet (WSL)", false, &[[172, 29, 208, 1]]),
        ];
        let route = Ipv4Addr::new(192, 168, 1, 152);
        assert_eq!(pick_lan(route, &list), Ok((route, 24)));
        // Without an adapter list, the route address is all there is.
        assert_eq!(pick_lan(route, &[]), Ok((route, 24)));
    }

    #[test]
    fn a_vpn_route_falls_back_to_the_real_lan_address() {
        let list = [
            adapter("Corp VPN", true, &[[10, 20, 30, 45]]),
            adapter("Ethernet", false, &[[192, 168, 0, 7]]),
        ];
        assert_eq!(
            pick_lan(Ipv4Addr::new(10, 20, 30, 45), &list),
            Ok((Ipv4Addr::new(192, 168, 0, 7), 24))
        );
    }

    #[test]
    fn a_vpn_route_without_a_real_lan_is_refused() {
        let list = [
            adapter("utun3", true, &[[10, 20, 30, 45]]),
            adapter("Ethernet", false, &[[203, 0, 113, 9]]),
        ];
        let err = pick_lan(Ipv4Addr::new(10, 20, 30, 45), &list).unwrap_err();
        assert!(err.contains("VPN"), "{err}");
    }

    #[test]
    fn only_devices_on_the_home_network_are_kept() {
        let entries = vec![
            entry([192, 168, 1, 1], "b8:f8:53:b8:cb:6d"),
            entry([172, 29, 217, 233], "00:15:5d:5a:84:72"), // WSL
            entry([192, 168, 1, 158], "12:7d:1f:01:ba:64"),
            entry([192, 168, 2, 9], "aa:bb:cc:00:11:22"),
        ];
        let kept = on_network(entries.clone(), (Ipv4Addr::new(192, 168, 1, 152), 24));
        let ips: Vec<_> = kept.iter().map(|e| e.ip.to_string()).collect();
        assert_eq!(ips, ["192.168.1.1", "192.168.1.158"]);
        // A /16 home network keeps both 192.168 subnets.
        assert_eq!(
            on_network(entries.clone(), (Ipv4Addr::new(192, 168, 1, 152), 16)).len(),
            3
        );
        // A /8 counts as /16, so 172.29.x stays out of a 172.16.x LAN.
        assert!(on_network(entries, (Ipv4Addr::new(172, 16, 0, 5), 8)).is_empty());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn arp_never_does_name_lookups_off_windows() {
        let args = arp_args();
        if cfg!(windows) {
            assert_eq!(args, ["-a"]);
        } else {
            assert_eq!(args, ["-an"]);
        }
    }

    fn entry(ip: [u8; 4], mac: &str) -> ArpEntry {
        ArpEntry {
            ip: Ipv4Addr::from(ip),
            mac: mac.into(),
        }
    }

    #[test]
    fn sweep_covers_the_slash_24_without_self_network_or_broadcast() {
        let t = sweep_targets(Ipv4Addr::new(192, 168, 1, 37)).unwrap();
        assert_eq!(t.len(), 253);
        assert_eq!(t.first(), Some(&Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(t.last(), Some(&Ipv4Addr::new(192, 168, 1, 254)));
        assert!(!t.contains(&Ipv4Addr::new(192, 168, 1, 37)));
        assert!(!t.contains(&Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!t.contains(&Ipv4Addr::new(192, 168, 1, 255)));
    }

    #[test]
    fn sweep_runs_only_on_private_networks() {
        for ok in [
            [10, 0, 0, 5],
            [172, 16, 4, 2],
            [172, 31, 9, 9],
            [192, 168, 0, 10],
        ] {
            assert!(sweep_targets(Ipv4Addr::from(ok)).is_ok(), "{ok:?}");
        }
        for bad in [
            [8, 8, 8, 8],
            [172, 32, 0, 1],
            [100, 64, 1, 2],
            [169, 254, 3, 4],
        ] {
            let err = sweep_targets(Ipv4Addr::from(bad)).unwrap_err();
            assert!(err.contains("private"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn record_marks_new_devices_and_sorts_by_ip_numerically() {
        let store = Store::open_in_memory().unwrap();
        store
            .touch_device("192.168.1.2", "a0:b5:49:00:00:02", 1)
            .unwrap();
        let entries = [
            entry([192, 168, 1, 10], "a0:b5:49:00:00:10"),
            entry([192, 168, 1, 2], "a0:b5:49:00:00:02"),
            entry([192, 168, 1, 9], "de:ad:be:ef:00:09"),
        ];
        let d = record(&store, &entries, 100).unwrap();
        let ips: Vec<&str> = d.iter().map(|d| d.ip.as_str()).collect();
        assert_eq!(ips, ["192.168.1.2", "192.168.1.9", "192.168.1.10"]);
        assert!(!d[0].is_new, "seen before this scan");
        assert!(d[1].is_new && d[2].is_new);
        assert!(d[1].randomized_mac, "0xde has the local bit set");
        assert_eq!(d[0].first_seen, 1);
        assert_eq!(d[0].last_seen, 100);
    }

    #[test]
    fn record_returns_only_devices_seen_in_this_scan() {
        let store = Store::open_in_memory().unwrap();
        store
            .touch_device("192.168.1.50", "a0:b5:49:00:00:50", 1)
            .unwrap();
        let d = record(&store, &[entry([192, 168, 1, 3], "a0:b5:49:00:00:03")], 5).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].ip, "192.168.1.3");
        // The older device is still known.
        assert_eq!(store.devices().unwrap().len(), 2);
    }

    #[test]
    fn local_ipv4_sends_nothing_and_finds_an_address_or_says_why() {
        // Works offline too: then it returns a clear error, not a panic.
        match local_ipv4() {
            Ok(ip) => assert!(!ip.is_unspecified()),
            Err(e) => assert!(!e.is_empty()),
        }
    }
}
