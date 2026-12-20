//! Optional names and places for remote addresses.
//!
//! - Host names come from reverse DNS (`getnameinfo`). A lookup sends the
//!   address to the DNS server of the computer, so it is off until the user
//!   turns it on in Settings.
//! - Places come from a GeoIP database in MaxMind DB format (`.mmdb`), for
//!   example GeoLite2 or DB-IP Lite. The user supplies the file; Cornwall
//!   never downloads it. A lookup reads the file on this computer only.
//!
//! Only public addresses are looked up. Private, loopback, link-local and
//! other special addresses have no useful public name or place.
//!
//! The address filter, the name cache and the labels are pure, so their
//! tests run on every OS.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// How long a found name stays valid.
pub const NAME_TTL_SECS: i64 = 60 * 60;
/// How long "no name" stays valid, before Cornwall asks again.
pub const NO_NAME_TTL_SECS: i64 = 10 * 60;
/// Most names in the cache. The oldest go first.
pub const MAX_NAMES: usize = 4096;
/// Most addresses that wait for a lookup.
pub const MAX_QUEUE: usize = 256;
/// Largest GeoIP file. Real country and city files are far smaller; the
/// file is read into memory, so a wrong huge file must not get that far.
pub const MAX_GEOIP_BYTES: u64 = 512 * 1024 * 1024;

/// `::ffff:a.b.c.d` as the IPv4 address `a.b.c.d`; other addresses as they
/// are. Dual-stack sockets report IPv4 peers in the mapped form, but their
/// names and places are stored under IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The lookup choices of the user. Saved in the settings table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupSettings {
    /// Reverse DNS for remote addresses. Off by default.
    pub reverse_dns: bool,
}

/// The state of the GeoIP database, for the Settings tab.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoIpStatus {
    pub loaded: bool,
    /// The database type from the file, for example `GeoLite2-Country`.
    pub database_type: Option<String>,
    /// When the file was made, in Unix seconds.
    pub built: Option<i64>,
    /// The credit that the license of the database requires, if any.
    pub attribution: Option<String>,
    /// Why the file in the data folder could not be read, if it could not.
    pub error: Option<String>,
}

/// `true` for addresses that can have a public name and place.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || o[0] == 0
                // Shared address space (carrier-grade NAT), 100.64.0.0/10.
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                // Reserved, 240.0.0.0/4.
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local, fc00::/7.
                || (s[0] & 0xfe00) == 0xfc00
                // Link-local, fe80::/10.
                || (s[0] & 0xffc0) == 0xfe80
                // Documentation, 2001:db8::/32.
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// The name from `getnameinfo`, or `None` if there is no real name. Without
/// a PTR record, `getnameinfo` gives the address back as text.
pub fn clean_name(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.');
    if n.is_empty() || n.parse::<IpAddr>().is_ok() || n.chars().any(char::is_control) {
        None
    } else {
        Some(n.to_string())
    }
}

/// "Stockholm, Sweden", "Sweden" or "SE".
pub fn place_label(city: Option<&str>, country: Option<&str>, iso: Option<&str>) -> Option<String> {
    fn nonempty(s: Option<&str>) -> Option<&str> {
        s.map(str::trim).filter(|s| !s.is_empty())
    }
    let country = nonempty(country).or(nonempty(iso));
    match (nonempty(city), country) {
        (Some(c), Some(k)) => Some(format!("{c}, {k}")),
        (None, Some(k)) => Some(k.to_string()),
        (Some(c), None) => Some(c.to_string()),
        (None, None) => None,
    }
}

/// The credit that the license of a free GeoIP database requires, from
/// the database type in the file's metadata. DB-IP Lite files (type
/// `DBIP-...`) use CC BY 4.0, and MaxMind GeoLite2 files (type
/// `GeoLite2-...`) use the GeoLite2 license; both ask for a credit. Other
/// databases, for example the paid GeoIP2, get none.
pub fn attribution(database_type: &str) -> Option<&'static str> {
    let t = database_type.trim().to_ascii_lowercase();
    if t.starts_with("dbip") || t.starts_with("db-ip") {
        Some("IP Geolocation by DB-IP (https://db-ip.com), license CC BY 4.0.")
    } else if t.starts_with("geolite2") {
        Some(
            "This product includes GeoLite2 data created by MaxMind, \
             available from https://www.maxmind.com.",
        )
    } else {
        None
    }
}

/// `true` if the database type is one that has countries or cities.
pub fn is_place_database(database_type: &str) -> bool {
    let t = database_type.to_ascii_lowercase();
    t.contains("country") || t.contains("city")
}

#[derive(Debug, Clone)]
struct Entry {
    name: Option<String>,
    at: i64,
}

/// Names of addresses, with the addresses that wait for a lookup.
#[derive(Debug, Default)]
pub struct NameCache {
    entries: HashMap<IpAddr, Entry>,
    queue: VecDeque<IpAddr>,
    queued: HashSet<IpAddr>,
}

impl NameCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn fresh(e: &Entry, now: i64) -> bool {
        let ttl = if e.name.is_some() {
            NAME_TTL_SECS
        } else {
            NO_NAME_TTL_SECS
        };
        now - e.at < ttl
    }

    /// The name of `ip`. If it is unknown or old, `ip` is queued for a
    /// lookup; an old name is still returned until the new one comes.
    pub fn name(&mut self, ip: IpAddr, now: i64) -> Option<String> {
        if !is_public(ip) {
            return None;
        }
        let (name, fresh) = match self.entries.get(&ip) {
            Some(e) => (e.name.clone(), Self::fresh(e, now)),
            None => (None, false),
        };
        if !fresh && self.queue.len() < MAX_QUEUE && self.queued.insert(ip) {
            self.queue.push_back(ip);
        }
        name
    }

    /// The next address to look up.
    pub fn next_lookup(&mut self) -> Option<IpAddr> {
        let ip = self.queue.pop_front()?;
        self.queued.remove(&ip);
        Some(ip)
    }

    /// Saves the result of a lookup.
    pub fn put(&mut self, ip: IpAddr, name: Option<String>, now: i64) {
        if self.entries.len() >= MAX_NAMES && !self.entries.contains_key(&ip) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.at)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(ip, Entry { name, at: now });
    }

    /// Forgets the queue (for example, when the user turns lookups off).
    pub fn clear_queue(&mut self) {
        self.queue.clear();
        self.queued.clear();
    }

    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }
}

/// Reverse DNS for one address. Blocks until the DNS server answers.
pub fn reverse_dns(ip: IpAddr) -> Option<String> {
    crate::backend::reverse_dns(canonical(ip))
}

/// The DNS name to ask for the PTR record of `ip`:
/// `4.3.2.1.in-addr.arpa` or the nibble form under `ip6.arpa`.
pub fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(72);
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0x0f, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// A GeoIP database in memory.
pub struct GeoDb {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl GeoDb {
    /// Reads and checks a `.mmdb` file. The error text is shown to the user.
    pub fn open(path: &Path) -> Result<Self, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("Cornwall could not read {}: {e}", path.display()))?
            .len();
        if size > MAX_GEOIP_BYTES {
            return Err(format!(
                "The file {} is too large for a GeoIP database ({} MB). Choose a country \
                 or city .mmdb file.",
                path.display(),
                size / (1024 * 1024)
            ));
        }
        let reader = maxminddb::Reader::open_readfile(path).map_err(|e| {
            format!(
                "Cornwall could not read {} as a MaxMind DB (.mmdb) file: {e}",
                path.display()
            )
        })?;
        let kind = &reader.metadata().database_type;
        if !is_place_database(kind) {
            return Err(format!(
                "The file {} is a \"{kind}\" database. Cornwall needs a country or city \
                 database, for example GeoLite2-Country or DB-IP IP to Country Lite.",
                path.display()
            ));
        }
        Ok(Self { reader })
    }

    pub fn status(&self) -> GeoIpStatus {
        let m = self.reader.metadata();
        GeoIpStatus {
            loaded: true,
            database_type: Some(m.database_type.clone()),
            built: i64::try_from(m.build_epoch).ok(),
            attribution: attribution(&m.database_type).map(str::to_string),
            error: None,
        }
    }

    /// The place of `ip`, for example "Stockholm, Sweden".
    pub fn place(&self, ip: IpAddr) -> Option<String> {
        let ip = canonical(ip);
        if !is_public(ip) {
            return None;
        }
        let found = self.reader.lookup(ip).ok()?;
        let get = |p: &[maxminddb::PathElement<'_>]| -> Option<String> {
            found.decode_path::<String>(p).ok().flatten()
        };
        use maxminddb::PathElement::Key;
        place_label(
            get(&[Key("city"), Key("names"), Key("en")]).as_deref(),
            get(&[Key("country"), Key("names"), Key("en")]).as_deref(),
            get(&[Key("country"), Key("iso_code")]).as_deref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_are_looked_up() {
        for p in [
            "8.8.8.8",
            "172.64.155.209",
            "2606:4700::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public(ip(p)), "{p}");
        }
        for p in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.152",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "0.0.0.0",
            "100.64.1.1",
            "192.0.2.1",
            "240.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::fb",
            "2001:db8::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!is_public(ip(p)), "{p}");
        }
    }

    #[test]
    fn mapped_addresses_become_ipv4() {
        assert_eq!(canonical(ip("::ffff:140.82.113.25")), ip("140.82.113.25"));
        assert_eq!(canonical(ip("2606:4700::1")), ip("2606:4700::1"));
        assert_eq!(canonical(ip("8.8.8.8")), ip("8.8.8.8"));
        assert_eq!(
            ptr_name(canonical(ip("::ffff:8.8.4.4"))),
            "4.4.8.8.in-addr.arpa"
        );
    }

    #[test]
    fn clean_name_drops_numeric_answers() {
        assert_eq!(clean_name("dns.google."), Some("dns.google".into()));
        assert_eq!(clean_name("8.8.8.8"), None);
        assert_eq!(clean_name("2606:4700::1"), None);
        assert_eq!(clean_name(" "), None);
        assert_eq!(clean_name("bad\nname"), None);
    }

    #[test]
    fn ptr_names_follow_rfc_1035_and_3596() {
        assert_eq!(ptr_name(ip("8.8.4.4")), "4.4.8.8.in-addr.arpa");
        assert_eq!(
            ptr_name(ip("2001:db8::567:89ab")),
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn place_label_uses_what_the_database_has() {
        assert_eq!(
            place_label(Some("Stockholm"), Some("Sweden"), Some("SE")),
            Some("Stockholm, Sweden".into())
        );
        assert_eq!(
            place_label(None, Some("Sweden"), Some("SE")),
            Some("Sweden".into())
        );
        assert_eq!(place_label(None, None, Some("SE")), Some("SE".into()));
        assert_eq!(place_label(Some(""), Some(" "), None), None);
    }

    #[test]
    fn place_databases_are_country_or_city() {
        for t in [
            "GeoLite2-Country",
            "GeoLite2-City",
            "GeoIP2-City",
            "DBIP-Country-Lite",
        ] {
            assert!(is_place_database(t), "{t}");
        }
        assert!(!is_place_database("GeoLite2-ASN"));
    }

    #[test]
    fn attribution_follows_the_database_type() {
        let dbip = attribution("DBIP-Country-Lite").expect("DB-IP credit");
        assert!(
            dbip.contains("DB-IP") && dbip.contains("CC BY 4.0"),
            "{dbip}"
        );
        assert_eq!(attribution("DBIP-City-Lite"), Some(dbip));
        let maxmind = attribution("GeoLite2-City").expect("MaxMind credit");
        assert!(
            maxmind.contains("GeoLite2") && maxmind.contains("MaxMind"),
            "{maxmind}"
        );
        assert_eq!(attribution(" geolite2-country "), Some(maxmind));
        assert_eq!(attribution("GeoIP2-City"), None);
        assert_eq!(attribution(""), None);
    }

    #[test]
    fn cache_queues_each_address_once_and_expires_names() {
        let mut c = NameCache::new();
        let a = ip("8.8.8.8");
        assert_eq!(c.name(a, 0), None);
        assert_eq!(c.name(a, 1), None);
        assert_eq!(c.name(ip("192.168.1.1"), 1), None);
        assert_eq!(c.queue_len(), 1, "private addresses are not queued");
        assert_eq!(c.next_lookup(), Some(a));
        assert_eq!(c.next_lookup(), None);

        c.put(a, Some("dns.google".into()), 10);
        assert_eq!(c.name(a, 11), Some("dns.google".into()));
        assert_eq!(c.queue_len(), 0);
        // Old: still shown, and queued again.
        assert_eq!(c.name(a, 10 + NAME_TTL_SECS), Some("dns.google".into()));
        assert_eq!(c.queue_len(), 1);

        let b = ip("1.1.1.1");
        c.put(b, None, 0);
        assert_eq!(c.name(b, NO_NAME_TTL_SECS - 1), None);
        assert_eq!(c.queue_len(), 1, "no name is fresh for a while");
        c.name(b, NO_NAME_TTL_SECS);
        assert_eq!(c.queue_len(), 2);
        c.clear_queue();
        assert_eq!(c.next_lookup(), None);
    }

    #[test]
    fn cache_and_queue_are_bounded() {
        let mut c = NameCache::new();
        for i in 0..(MAX_NAMES as u32 + 10) {
            let a = IpAddr::from(std::net::Ipv4Addr::from(0x0101_0000 + i));
            c.name(a, 0);
            c.put(a, None, i64::from(i));
        }
        assert!(c.entries.len() <= MAX_NAMES);
        assert_eq!(c.queue_len(), MAX_QUEUE);
        // The oldest went first.
        assert!(!c
            .entries
            .contains_key(&IpAddr::from(std::net::Ipv4Addr::from(0x0101_0000))));
    }

    #[test]
    fn a_file_that_is_not_mmdb_is_rejected_with_a_reason() {
        let dir = std::env::temp_dir().join(format!("cornwall-geo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x.mmdb");
        std::fs::write(&f, b"not a database").unwrap();
        let e = GeoDb::open(&f).err().unwrap();
        assert!(e.contains("MaxMind DB"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
