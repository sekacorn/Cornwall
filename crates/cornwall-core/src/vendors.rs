//! MAC address vendors from the IEEE public listing.
//!
//! Cornwall does not ship the listing and does not download it. The user
//! downloads `oui.csv` (and, if they like, `mam.csv` and `oui36.csv`) from
//! the IEEE Registration Authority and chooses the files in Settings.
//! Cornwall keeps only the prefix and the company name, in a small file in
//! its data folder, and reads it on this computer only.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Largest listing file that Cornwall reads. The IEEE MA-L file is about
/// 4 MB. The limit stops a wrong file before it is read into memory.
pub const MAX_LISTING_BYTES: u64 = 64 * 1024 * 1024;
/// Longest company name that Cornwall keeps.
const MAX_NAME_CHARS: usize = 80;

/// What the Settings tab shows about the vendor list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorStatus {
    pub loaded: bool,
    /// Prefixes in the list: MA-L (24 bit), MA-M (28 bit), MA-S (36 bit).
    pub large: usize,
    pub medium: usize,
    pub small: usize,
    /// Why the saved list could not be read, if it could not.
    pub error: Option<String>,
}

/// Prefix length of an IEEE block, in hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Block {
    /// MA-L: 6 hex digits.
    Large,
    /// MA-M: 7 hex digits.
    Medium,
    /// MA-S: 9 hex digits.
    Small,
}

impl Block {
    fn of_digits(n: usize) -> Option<Self> {
        match n {
            6 => Some(Block::Large),
            7 => Some(Block::Medium),
            9 => Some(Block::Small),
            _ => None,
        }
    }

    /// Bits of the 48-bit MAC that are not part of the prefix.
    fn shift(self) -> u32 {
        match self {
            Block::Large => 24,
            Block::Medium => 20,
            Block::Small => 12,
        }
    }
}

/// Prefix to company name, for the three IEEE block sizes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VendorTable {
    names: HashMap<(Block, u64), String>,
}

impl VendorTable {
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn status(&self) -> VendorStatus {
        let count = |b: Block| self.names.keys().filter(|(k, _)| *k == b).count();
        VendorStatus {
            loaded: !self.is_empty(),
            large: count(Block::Large),
            medium: count(Block::Medium),
            small: count(Block::Small),
            error: None,
        }
    }

    /// Adds every entry of `other`. An entry of `other` replaces the same
    /// prefix here, so a newer file wins.
    pub fn merge(&mut self, other: VendorTable) {
        self.names.extend(other.names);
    }

    /// The company of `mac` (`aa:bb:cc:dd:ee:ff`), or `None`. The longest
    /// matching prefix wins. A random (locally administered) MAC has no
    /// company, because the device made it up.
    pub fn vendor(&self, mac: &str) -> Option<&str> {
        let value = mac_value(mac)?;
        if (value >> 40) & 0x02 != 0 {
            return None;
        }
        [Block::Small, Block::Medium, Block::Large]
            .into_iter()
            .find_map(|b| self.names.get(&(b, value >> b.shift())))
            .map(String::as_str)
    }

    /// Reads an IEEE listing: the CSV files (`oui.csv`, `mam.csv`,
    /// `oui36.csv`) or the text files (`oui.txt`, `mam.txt`, `oui36.txt`). Fails when the text has
    /// no entry, so a wrong file gives a clear message.
    pub fn from_ieee(text: &str) -> Result<Self, String> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut table = VendorTable::default();
        if text.contains("(base 16)") {
            // Text form. The "(hex)" line shows only the 24-bit parent
            // block, also in mam.txt and oui36.txt. The "(base 16)" line
            // shows the real prefix, or a range for the smaller blocks.
            for line in text.lines() {
                if let Some((prefix, name)) = line.split_once("(base 16)") {
                    table.add(&range_prefix(prefix), name);
                }
            }
        } else {
            for record in csv_records(text) {
                if let [_registry, prefix, name, ..] = record.as_slice() {
                    table.add(prefix, name);
                }
            }
        }
        if table.is_empty() {
            return Err(
                "The file is not an IEEE MAC address listing. Choose oui.csv, mam.csv, \
                 oui36.csv or oui.txt from the IEEE Registration Authority."
                    .into(),
            );
        }
        Ok(table)
    }

    /// The table as text for the data folder: one `prefix<TAB>name` line
    /// per entry, sorted, so that the file is the same for the same list.
    pub fn to_tsv(&self) -> String {
        let mut lines: Vec<String> = self
            .names
            .iter()
            .map(|((b, p), n)| {
                let digits = match b {
                    Block::Large => 6,
                    Block::Medium => 7,
                    Block::Small => 9,
                };
                format!("{p:0digits$x}\t{n}\n")
            })
            .collect();
        lines.sort();
        lines.concat()
    }

    /// Reads the text that [`VendorTable::to_tsv`] wrote. Bad lines are
    /// skipped.
    pub fn from_tsv(text: &str) -> Self {
        let mut table = VendorTable::default();
        for line in text.lines() {
            if let Some((prefix, name)) = line.split_once('\t') {
                table.add(prefix, name);
            }
        }
        table
    }

    /// Adds one entry. `prefix` may contain `-`, `:` or spaces. Entries
    /// without a real company are skipped: "Private" (the owner hid its
    /// name) and the IEEE itself (the block is split into smaller blocks).
    fn add(&mut self, prefix: &str, name: &str) {
        let digits: String = prefix
            .chars()
            .filter(|c| !matches!(c, '-' | ':' | '.' | ' ' | '\t'))
            .collect();
        let Some(block) = Block::of_digits(digits.len()) else {
            return;
        };
        let Ok(value) = u64::from_str_radix(&digits, 16) else {
            return;
        };
        let name = clean_name(name);
        if name.is_empty()
            || name.eq_ignore_ascii_case("private")
            || name.eq_ignore_ascii_case("IEEE Registration Authority")
        {
            return;
        }
        self.names.insert((block, value), name);
    }
}

/// Reads the listing file at `path`, with a size check first.
pub fn read_listing(path: &Path) -> Result<VendorTable, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("Cornwall could not read {}: {e}", path.display()))?
        .len();
    if size > MAX_LISTING_BYTES {
        return Err(format!(
            "The file {} is too large for a MAC address listing ({} MB).",
            path.display(),
            size / (1024 * 1024)
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Cornwall could not read {}: {e}", path.display()))?;
    VendorTable::from_ieee(&String::from_utf8_lossy(&bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The prefix of a "(base 16)" entry: `002272` stays as it is, and a
/// range such as `F4F5D8100000-F4F5D81FFFFF` gives the hex digits that its
/// start and end share (`F4F5D81`).
fn range_prefix(field: &str) -> String {
    let field = field.trim();
    match field.split_once('-') {
        Some((start, end)) => start
            .trim()
            .chars()
            .zip(end.trim().chars())
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .map(|(a, _)| a)
            .collect(),
        None => field.to_string(),
    }
}

/// The 48-bit value of `aa:bb:cc:dd:ee:ff` (also with `-`).
fn mac_value(mac: &str) -> Option<u64> {
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    parts.iter().try_fold(0u64, |acc, p| {
        if p.is_empty() || p.len() > 2 {
            return None;
        }
        u8::from_str_radix(p, 16)
            .ok()
            .map(|b| (acc << 8) | u64::from(b))
    })
}

/// One line, no control characters, single spaces, at most
/// `MAX_NAME_CHARS` characters.
fn clean_name(name: &str) -> String {
    let words: Vec<&str> = name
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect();
    let joined = words.join(" ");
    match joined.char_indices().nth(MAX_NAME_CHARS) {
        Some((cut, _)) => joined[..cut].trim_end().to_string(),
        None => joined,
    }
}

/// Splits CSV text into records of fields. Quoted fields can hold commas,
/// line breaks and `""` for one quote.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "\u{feff}Registry,Assignment,Organization Name,Organization Address\r\n\
MA-L,002272,American Micro-Fuel Device Corp.,2181 Buchanan Loop Ferndale WA US 98248 \r\n\
MA-L,F4F5D8,\"Google, Inc.\",\"1600 Amphitheatre Parkway\nMountain View CA US 94043 \"\r\n\
MA-L,0050C2,IEEE Registration Authority,445 Hoes Lane Piscataway NJ US 08554 \r\n\
MA-L,ABCDEF,Private,\r\n\
MA-L,3C5AB4,\"The \"\"Quoted\"\" Co\",Somewhere\r\n";

    const MAM: &str = "Registry,Assignment,Organization Name,Organization Address\n\
MA-M,F4F5D81,Small Maker Ltd,Street 1\n";

    const OUI36: &str = "Registry,Assignment,Organization Name,Organization Address\n\
MA-S,0050C2ABC,Tiny Block GmbH,Road 2\n";

    const TXT: &str = "OUI/MA-L                                                    Organization\n\
company_id                                                  Organization\n\
                                                            Address\n\
\n\
00-22-72   (hex)\t\tAmerican Micro-Fuel Device Corp.\n\
002272     (base 16)\t\tAmerican Micro-Fuel Device Corp.\n\
\t\t\t\t2181 Buchanan Loop\n\
\n\
F4-F5-D8   (hex)\t\tGoogle, Inc.\n\
F4F5D8     (base 16)\t\tGoogle, Inc.\n";

    #[test]
    fn csv_listing_gives_vendors() {
        let t = VendorTable::from_ieee(CSV).unwrap();
        assert_eq!(
            t.vendor("00:22:72:01:02:03"),
            Some("American Micro-Fuel Device Corp.")
        );
        assert_eq!(t.vendor("f4:f5:d8:aa:bb:cc"), Some("Google, Inc."));
        assert_eq!(t.vendor("3c:5a:b4:00:00:01"), Some("The \"Quoted\" Co"));
        assert_eq!(t.vendor("00:11:22:33:44:55"), None);
        assert_eq!(t.status().large, 3);
    }

    #[test]
    fn ieee_and_private_entries_are_skipped() {
        let t = VendorTable::from_ieee(CSV).unwrap();
        assert_eq!(t.vendor("00:50:c2:00:00:01"), None);
        assert_eq!(t.vendor("ab:cd:ef:00:00:01"), None);
    }

    #[test]
    fn text_listing_gives_the_same_vendors() {
        let t = VendorTable::from_ieee(TXT).unwrap();
        assert_eq!(
            t.vendor("00-22-72-01-02-03"),
            Some("American Micro-Fuel Device Corp.")
        );
        assert_eq!(t.vendor("f4:f5:d8:00:00:00"), Some("Google, Inc."));
        assert_eq!(t.status().large, 2);
    }

    const MAM_TXT: &str =
        "MA-M                                                         Organization\n\
F4-F5-D8   (hex)\t\tSmall Maker Ltd\n\
F4F5D8100000-F4F5D81FFFFF     (base 16)\t\tSmall Maker Ltd\n\
\t\t\t\tStreet 1\n\
\n\
00-50-C2   (hex)\t\tTiny Block GmbH\n\
0050C2ABC000-0050C2ABCFFF     (base 16)\t\tTiny Block GmbH\n";

    #[test]
    fn small_block_text_files_use_the_real_range() {
        let mut t = VendorTable::from_ieee(CSV).unwrap();
        t.merge(VendorTable::from_ieee(MAM_TXT).unwrap());
        assert_eq!(t.vendor("f4:f5:d8:1f:00:00"), Some("Small Maker Ltd"));
        // The rest of the parent block keeps its MA-L maker.
        assert_eq!(t.vendor("f4:f5:d8:2f:00:00"), Some("Google, Inc."));
        assert_eq!(t.vendor("00:50:c2:ab:c1:23"), Some("Tiny Block GmbH"));
        let s = t.status();
        assert_eq!((s.large, s.medium, s.small), (3, 1, 1));
    }

    #[test]
    fn range_prefix_keeps_the_shared_digits() {
        assert_eq!(range_prefix(" 002272     "), "002272");
        assert_eq!(range_prefix("F4F5D8100000-F4F5D81FFFFF"), "F4F5D81");
        assert_eq!(range_prefix("70B3D5000000-70B3D5000FFF "), "70B3D5000");
    }

    #[test]
    fn the_longest_prefix_wins() {
        let mut t = VendorTable::from_ieee(CSV).unwrap();
        t.merge(VendorTable::from_ieee(MAM).unwrap());
        t.merge(VendorTable::from_ieee(OUI36).unwrap());
        assert_eq!(t.vendor("f4:f5:d8:1f:00:00"), Some("Small Maker Ltd"));
        assert_eq!(t.vendor("f4:f5:d8:2f:00:00"), Some("Google, Inc."));
        assert_eq!(t.vendor("00:50:c2:ab:c1:23"), Some("Tiny Block GmbH"));
        assert_eq!(t.vendor("00:50:c2:ab:d1:23"), None);
        let s = t.status();
        assert_eq!((s.large, s.medium, s.small), (3, 1, 1));
    }

    #[test]
    fn random_macs_have_no_vendor() {
        let t = VendorTable::from_ieee(CSV).unwrap();
        // f6 = f4 with the locally administered bit set.
        assert_eq!(t.vendor("f6:f5:d8:aa:bb:cc"), None);
    }

    #[test]
    fn bad_macs_have_no_vendor() {
        let t = VendorTable::from_ieee(CSV).unwrap();
        for mac in [
            "",
            "f4:f5:d8",
            "f4:f5:d8:aa:bb:cc:dd",
            "f4:f5:d8:aa:bb:zz",
            "f4f5d8aabbcc",
        ] {
            assert_eq!(t.vendor(mac), None, "{mac}");
        }
    }

    #[test]
    fn wrong_files_are_refused() {
        assert!(VendorTable::from_ieee("").is_err());
        assert!(VendorTable::from_ieee("name,value\nfoo,bar\n").is_err());
        assert!(VendorTable::from_ieee("\u{0}\u{1}binary").is_err());
    }

    #[test]
    fn tsv_round_trip_keeps_every_block() {
        let mut t = VendorTable::from_ieee(CSV).unwrap();
        t.merge(VendorTable::from_ieee(MAM).unwrap());
        t.merge(VendorTable::from_ieee(OUI36).unwrap());
        let tsv = t.to_tsv();
        assert!(tsv.contains("0050c2abc\tTiny Block GmbH\n"));
        assert!(tsv.contains("f4f5d81\tSmall Maker Ltd\n"));
        assert_eq!(VendorTable::from_tsv(&tsv), t);
    }

    #[test]
    fn names_are_one_short_line() {
        assert_eq!(clean_name("  A \t B\r\nC  "), "A B C");
        let long = "x".repeat(200);
        assert_eq!(clean_name(&long).chars().count(), MAX_NAME_CHARS);
        assert_eq!(clean_name(&"é".repeat(100)).chars().count(), MAX_NAME_CHARS);
    }
}
