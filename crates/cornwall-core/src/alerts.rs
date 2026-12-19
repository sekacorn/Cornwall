//! Alerts: a new device on the network, a new app that uses the network,
//! and the data plan warning level or cap.
//!
//! This module only decides what to say and when. It is pure, so the rules
//! are tested on every OS. The engine feeds it events; the app shows the
//! alerts it returns as system notifications.
//!
//! Rate limits, so alerts do not spam the user:
//! - At most one alert of each kind per [`KIND_COOLDOWN_SECS`]. Events that
//!   come in that time are merged into the next alert ("3 new apps: ...").
//! - At most [`MAX_PER_WINDOW`] alerts of all kinds per [`WINDOW_SECS`].
//!   The data plan is not held back by this limit, because it is the most
//!   important alert and each level alerts only once per cycle (the engine
//!   keeps track).

use std::collections::{BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

/// Minimum time between two alerts of the same kind.
pub const KIND_COOLDOWN_SECS: i64 = 5 * 60;
/// Length of the window for [`MAX_PER_WINDOW`].
pub const WINDOW_SECS: i64 = 60 * 60;
/// Most alerts of all kinds in one window.
pub const MAX_PER_WINDOW: usize = 6;
/// Most names in one alert text; the rest are counted.
const MAX_NAMES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    NewDevice,
    NewApp,
    DataPlan,
}

/// Which alerts the user wants. Saved in the settings table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSettings {
    pub new_device: bool,
    pub new_app: bool,
    pub data_plan: bool,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            new_device: true,
            new_app: true,
            data_plan: true,
        }
    }
}

impl AlertSettings {
    pub fn allows(&self, kind: AlertKind) -> bool {
        match kind {
            AlertKind::NewDevice => self.new_device,
            AlertKind::NewApp => self.new_app,
            AlertKind::DataPlan => self.data_plan,
        }
    }
}

/// One alert, ready to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub kind: AlertKind,
    pub title: String,
    pub body: String,
    /// Unix seconds.
    pub ts: i64,
}

/// The data plan level that an alert reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanLevel {
    Warn,
    Over,
}

/// Collects events and turns them into rate-limited alerts.
#[derive(Debug, Default)]
pub struct Alerter {
    new_devices: BTreeSet<String>,
    new_apps: BTreeSet<String>,
    /// Highest data plan level not yet reported, with the percent used.
    plan: Option<(PlanLevel, f64)>,
    last_by_kind: HashMap<AlertKind, i64>,
    sent: VecDeque<i64>,
}

impl Alerter {
    pub fn new() -> Self {
        Self::default()
    }

    /// A device that Cornwall had never seen. `label` is its name or IP.
    pub fn new_device(&mut self, label: impl Into<String>) {
        self.new_devices.insert(label.into());
    }

    /// An app name that had never used the network before.
    pub fn new_app(&mut self, name: impl Into<String>) {
        self.new_apps.insert(name.into());
    }

    /// The data plan reached `level`. A higher level replaces a lower one.
    pub fn plan_level(&mut self, level: PlanLevel, percent: f64) {
        if self.plan.is_none_or(|(l, _)| level >= l) {
            self.plan = Some((level, percent));
        }
    }

    /// Drops waiting events of kinds the user turned off.
    pub fn apply_settings(&mut self, settings: AlertSettings) {
        if !settings.new_device {
            self.new_devices.clear();
        }
        if !settings.new_app {
            self.new_apps.clear();
        }
        if !settings.data_plan {
            self.plan = None;
        }
    }

    /// The alerts that may go out at `now`. Events held back by a rate
    /// limit stay and come out, merged, in a later call. The data plan goes
    /// first, because it is the most important.
    pub fn take(&mut self, now: i64) -> Vec<Alert> {
        while self.sent.front().is_some_and(|&t| now - t >= WINDOW_SECS) {
            self.sent.pop_front();
        }
        let mut out = Vec::new();
        for kind in [AlertKind::DataPlan, AlertKind::NewDevice, AlertKind::NewApp] {
            if !self.has_pending(kind) || !self.may_send(kind, now) {
                continue;
            }
            if let Some(alert) = self.build(kind, now) {
                self.last_by_kind.insert(kind, now);
                self.sent.push_back(now);
                out.push(alert);
            }
        }
        out
    }

    fn has_pending(&self, kind: AlertKind) -> bool {
        match kind {
            AlertKind::NewDevice => !self.new_devices.is_empty(),
            AlertKind::NewApp => !self.new_apps.is_empty(),
            AlertKind::DataPlan => self.plan.is_some(),
        }
    }

    fn may_send(&self, kind: AlertKind, now: i64) -> bool {
        let cooled = self
            .last_by_kind
            .get(&kind)
            .is_none_or(|&t| now - t >= KIND_COOLDOWN_SECS);
        cooled && (kind == AlertKind::DataPlan || self.sent.len() < MAX_PER_WINDOW)
    }

    fn build(&mut self, kind: AlertKind, ts: i64) -> Option<Alert> {
        let (title, body) = match kind {
            AlertKind::NewDevice => {
                let names = std::mem::take(&mut self.new_devices);
                let title = if names.len() == 1 {
                    "New device on your network".to_string()
                } else {
                    format!("{} new devices on your network", names.len())
                };
                (title, list(&names))
            }
            AlertKind::NewApp => {
                let names = std::mem::take(&mut self.new_apps);
                let title = if names.len() == 1 {
                    "New app uses the network".to_string()
                } else {
                    format!("{} new apps use the network", names.len())
                };
                (title, list(&names))
            }
            AlertKind::DataPlan => {
                let (level, percent) = self.plan.take()?;
                match level {
                    PlanLevel::Warn => (
                        "Data plan warning".to_string(),
                        format!("You used {percent:.0} % of your data cap in this cycle."),
                    ),
                    PlanLevel::Over => (
                        "Data cap reached".to_string(),
                        format!(
                            "You used {percent:.0} % of your data cap in this cycle. \
                             Your provider can charge extra or slow down your connection."
                        ),
                    ),
                }
            }
        };
        Some(Alert {
            kind,
            title,
            body,
            ts,
        })
    }
}

/// "a, b and c", or "a, b, c and 4 more".
fn list(names: &BTreeSet<String>) -> String {
    let shown: Vec<&str> = names.iter().take(MAX_NAMES).map(String::as_str).collect();
    let rest = names.len().saturating_sub(MAX_NAMES);
    match (shown.as_slice(), rest) {
        ([one], 0) => (*one).to_string(),
        (many, 0) => {
            let (last, first) = many.split_last().unwrap_or((&"", &[]));
            format!("{} and {last}", first.join(", "))
        }
        (many, n) => format!("{} and {n} more", many.join(", ")),
    }
}

/// The data plan level of a usage, or `None` below the warning level or
/// without a cap.
pub fn plan_level(cap_bytes: u64, warn: bool, over: bool) -> Option<PlanLevel> {
    if cap_bytes == 0 {
        None
    } else if over {
        Some(PlanLevel::Over)
    } else if warn {
        Some(PlanLevel::Warn)
    } else {
        None
    }
}

/// `true` for app names that are not real program names (a PID without a
/// name). They do not make a "new app" alert.
pub fn is_placeholder_name(name: &str) -> bool {
    name.starts_with("PID ") || name.trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_766_000_000;

    #[test]
    fn one_event_makes_one_alert() {
        let mut a = Alerter::new();
        a.new_app("chrome.exe");
        let out = a.take(T0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, AlertKind::NewApp);
        assert_eq!(out[0].title, "New app uses the network");
        assert_eq!(out[0].body, "chrome.exe");
        assert!(a.take(T0 + 1).is_empty(), "nothing is left");
    }

    #[test]
    fn events_in_the_cooldown_merge_into_the_next_alert() {
        let mut a = Alerter::new();
        a.new_app("a.exe");
        assert_eq!(a.take(T0).len(), 1);
        for n in ["b.exe", "c.exe", "d.exe", "e.exe", "f.exe"] {
            a.new_app(n);
        }
        // Still in the cooldown: held back.
        assert!(a.take(T0 + KIND_COOLDOWN_SECS - 1).is_empty());
        let out = a.take(T0 + KIND_COOLDOWN_SECS);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].title, "5 new apps use the network");
        assert_eq!(out[0].body, "b.exe, c.exe, d.exe and 2 more");
    }

    #[test]
    fn kinds_have_separate_cooldowns() {
        let mut a = Alerter::new();
        a.new_app("a.exe");
        a.new_device("192.168.1.20");
        a.new_device("Phone");
        let out = a.take(T0);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].title, "2 new devices on your network");
        assert_eq!(out[0].body, "192.168.1.20 and Phone");
        assert_eq!(out[1].kind, AlertKind::NewApp);
    }

    #[test]
    fn the_window_caps_all_alerts() {
        let mut a = Alerter::new();
        let mut sent = 0;
        // One new app every cooldown for well over an hour.
        for i in 0..20 {
            a.new_app(format!("app{i}.exe"));
            sent += a.take(T0 + i * KIND_COOLDOWN_SECS).len();
        }
        // 20 cooldowns = 100 min: at most 6 in the first hour, then more.
        assert!(sent <= MAX_PER_WINDOW * 2, "sent {sent}");
        let mut b = Alerter::new();
        let mut first_hour = 0;
        for i in 0..12 {
            b.new_app(format!("x{i}"));
            first_hour += b.take(T0 + i * KIND_COOLDOWN_SECS).len();
        }
        assert_eq!(first_hour, MAX_PER_WINDOW);
    }

    #[test]
    fn data_plan_goes_first_and_keeps_the_highest_level() {
        let mut a = Alerter::new();
        a.new_app("a.exe");
        a.plan_level(PlanLevel::Warn, 81.0);
        a.plan_level(PlanLevel::Over, 102.4);
        a.plan_level(PlanLevel::Warn, 85.0); // lower: ignored
        let out = a.take(T0);
        assert_eq!(out[0].kind, AlertKind::DataPlan);
        assert_eq!(out[0].title, "Data cap reached");
        assert!(out[0].body.contains("102 %"), "{}", out[0].body);
    }

    #[test]
    fn a_full_window_does_not_hold_back_the_data_plan() {
        let mut a = Alerter::new();
        for i in 0..MAX_PER_WINDOW as i64 {
            a.new_app(format!("x{i}"));
            assert_eq!(a.take(T0 + i * KIND_COOLDOWN_SECS).len(), 1);
        }
        let now = T0 + MAX_PER_WINDOW as i64 * KIND_COOLDOWN_SECS;
        a.new_app("late.exe");
        a.plan_level(PlanLevel::Over, 100.0);
        let out = a.take(now);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, AlertKind::DataPlan);
    }

    #[test]
    fn turned_off_kinds_are_dropped() {
        let mut a = Alerter::new();
        a.new_app("a.exe");
        a.new_device("Phone");
        a.apply_settings(AlertSettings {
            new_app: false,
            ..AlertSettings::default()
        });
        let out = a.take(T0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, AlertKind::NewDevice);
    }

    #[test]
    fn plan_level_needs_a_cap() {
        assert_eq!(plan_level(0, true, true), None);
        assert_eq!(plan_level(10, false, false), None);
        assert_eq!(plan_level(10, true, false), Some(PlanLevel::Warn));
        assert_eq!(plan_level(10, true, true), Some(PlanLevel::Over));
    }

    #[test]
    fn placeholder_names_are_not_apps() {
        assert!(is_placeholder_name("PID 1234"));
        assert!(is_placeholder_name(" "));
        assert!(!is_placeholder_name("chrome.exe"));
    }

    #[test]
    fn settings_json_round_trips() {
        let s = AlertSettings {
            new_device: false,
            new_app: true,
            data_plan: true,
        };
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<AlertSettings>(&j).unwrap(), s);
        assert_eq!(
            serde_json::to_value(AlertKind::NewDevice).unwrap(),
            "new_device"
        );
    }
}
