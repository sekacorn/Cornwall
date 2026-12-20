//! Serde types sent to the UI.
//!
//! Conventions:
//! - Field names are `snake_case` in JSON too.
//! - Times are Unix seconds (`i64`).
//! - Rates are bytes per second. The UI converts them to bits for display.
//! - Byte counts are `u64`.

use serde::{Deserialize, Serialize};

/// Live traffic of one process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppTraffic {
    pub pid: u32,
    pub name: String,
    /// Full path of the executable, when the OS reports it.
    pub exe: Option<String>,
    /// Download rate in bytes per second.
    pub rx_bps: u64,
    /// Upload rate in bytes per second.
    pub tx_bps: u64,
    /// Bytes received since Cornwall started watching this process.
    pub rx_total: u64,
    /// Bytes sent since Cornwall started watching this process.
    pub tx_total: u64,
}

/// One point of the live graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatePoint {
    pub ts: i64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

/// What this build can do on this machine, and why some parts are off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// `"windows"`, `"macos"`, `"linux"` or another `std::env::consts::OS` value.
    pub platform: String,
    /// The process runs with admin (Windows) or root (Unix) rights.
    pub elevated: bool,
    /// Per-app byte counts are available.
    pub per_app_traffic: bool,
    /// Cornwall can add and remove firewall block rules.
    pub firewall: bool,
    /// Cornwall can limit the speed of an app.
    pub shaping: bool,
    /// Plain-language notes that explain what is off and why, and that the
    /// user can change (for example, by restarting as administrator).
    pub notes: Vec<String>,
    /// Plain-language facts about this version that the user cannot change
    /// (for example, a feature that does not exist yet). The UI shows them
    /// less prominently than `notes`.
    #[serde(default)]
    pub info: Vec<String>,
    /// Linux: the user whose programs a block or limit changes.
    #[serde(default)]
    pub rules_user: Option<String>,
}

impl Capabilities {
    /// Capabilities with every feature off, for the current OS.
    pub fn none(note: impl Into<String>) -> Self {
        Self {
            platform: std::env::consts::OS.to_string(),
            elevated: false,
            per_app_traffic: false,
            firewall: false,
            shaping: false,
            notes: vec![note.into()],
            info: Vec::new(),
            rules_user: None,
        }
    }
}

/// Everything the dashboard needs in one poll.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Sampler tick number. It grows by one per tick, so a poller can skip
    /// a snapshot it has already shown.
    pub seq: u64,
    pub ts: i64,
    /// Total download rate of all interfaces (loopback excluded).
    pub rx_bps: u64,
    /// Total upload rate of all interfaces (loopback excluded).
    pub tx_bps: u64,
    pub apps: Vec<AppTraffic>,
    /// Up to the last 300 seconds, oldest first.
    pub history: Vec<RatePoint>,
    pub capabilities: Capabilities,
    /// Set while Cornwall cannot write its history (for example, the disk
    /// is full). Live speeds still work. Plain language, for the UI.
    pub store_error: Option<String>,
}

/// One open socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// `"tcp"` or `"udp"`.
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    /// `None` for UDP and listening sockets.
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    /// TCP state, for example `"Established"`. `None` for UDP.
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub process: Option<String>,
    /// Host name of the remote address (reverse DNS), if the user turned
    /// it on and a name is known.
    #[serde(default)]
    pub remote_name: Option<String>,
    /// Place of the remote address from the GeoIP file, if there is one.
    #[serde(default)]
    pub remote_place: Option<String>,
}

/// One device seen on the local network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub ip: String,
    /// Lowercase `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    pub custom_name: Option<String>,
    /// First seen during this scan.
    pub is_new: bool,
    /// The MAC is locally administered (phone "private address" feature).
    pub randomized_mac: bool,
    /// The maker of the network adapter, from the IEEE listing the user
    /// chose. `None` without a listing, or for a random MAC.
    #[serde(default)]
    pub vendor: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// The user's monthly data allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataPlan {
    /// Monthly cap in bytes. `0` means no cap.
    pub cap_bytes: u64,
    /// Day of the month on which the cycle restarts, 1 to 28.
    pub cycle_day: u8,
    /// Warn when usage reaches this percent of the cap, 1 to 100.
    pub warn_percent: u8,
}

impl Default for DataPlan {
    fn default() -> Self {
        Self {
            cap_bytes: 0,
            cycle_day: 1,
            warn_percent: 80,
        }
    }
}

impl DataPlan {
    /// Checks the ranges. The error text is shown to the user.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=28).contains(&self.cycle_day) {
            return Err(format!(
                "The cycle day must be from 1 to 28. You entered {}.",
                self.cycle_day
            ));
        }
        if !(1..=100).contains(&self.warn_percent) {
            return Err(format!(
                "The warning level must be from 1 to 100 percent. You entered {}.",
                self.warn_percent
            ));
        }
        Ok(())
    }
}

/// Usage in the current data plan cycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataPlanStatus {
    pub plan: DataPlan,
    /// Start of the current cycle (local midnight on `cycle_day`).
    pub cycle_start: i64,
    /// Start of the next cycle.
    pub cycle_end: i64,
    pub used_bytes: u64,
    /// `used_bytes / cap_bytes * 100`. `0.0` when there is no cap.
    pub percent: f64,
    /// Usage is at or above `warn_percent`.
    pub warn: bool,
    /// Usage is at or above the cap.
    pub over: bool,
}

/// Bytes used by one app name in a time range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUsage {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Total bytes in one time bucket of the history chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBucket {
    /// Start of the bucket.
    pub ts: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// One upload speed limit made by Cornwall (a Windows QoS policy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedLimit {
    /// Full path of the limited executable.
    pub path: String,
    /// Upload limit in bits per second.
    pub up_bps: u64,
    pub created: i64,
}

/// The saved limits, and the error of the last attempt to turn them on
/// at start (for example, after Windows restarted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitList {
    pub limits: Vec<SpeedLimit>,
    pub error: Option<String>,
}

/// One firewall block made by Cornwall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRule {
    /// Full path of the blocked executable.
    pub path: String,
    pub created: i64,
    /// `None` means permanent.
    pub expires: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_plan_validate_ranges() {
        let ok = DataPlan {
            cap_bytes: 50_000_000_000,
            cycle_day: 28,
            warn_percent: 100,
        };
        assert!(ok.validate().is_ok());
        assert!(DataPlan::default().validate().is_ok());

        for day in [0, 29, 31] {
            let p = DataPlan {
                cycle_day: day,
                ..ok
            };
            assert!(p.validate().is_err(), "cycle_day {day} must fail");
        }
        for pct in [0, 101] {
            let p = DataPlan {
                warn_percent: pct,
                ..ok
            };
            assert!(p.validate().is_err(), "warn_percent {pct} must fail");
        }
    }

    #[test]
    fn capabilities_json_uses_snake_case_keys() {
        let mut c = Capabilities::none("nettop is missing");
        c.platform = "macos".into();
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["platform"], "macos");
        assert_eq!(v["per_app_traffic"], false);
        assert_eq!(v["notes"][0], "nettop is missing");
    }

    #[test]
    fn block_rule_round_trips_permanent_as_null() {
        let b = BlockRule {
            path: r"C:\Apps\game.exe".into(),
            created: 1_766_000_000,
            expires: None,
        };
        let s = serde_json::to_string(&b).unwrap();
        assert!(s.contains("\"expires\":null"));
        assert_eq!(serde_json::from_str::<BlockRule>(&s).unwrap(), b);
    }
}
