//! SQLite storage.
//!
//! All times are Unix seconds and are passed in by the caller, so the
//! functions are deterministic and easy to test. Minute rows are keyed by
//! the start of the minute (`ts - ts % 60`). Byte counts are stored as
//! SQLite `INTEGER` (i64) and clamp at `i64::MAX`.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

use crate::alerts::{AlertSettings, PlanLevel};
use crate::lookup::LookupSettings;
use crate::model::{AppUsage, BlockRule, DataPlan, Device, SpeedLimit, UsageBucket};
use crate::parsers::{is_randomized_mac, normalize_mac};

const SCHEMA_VERSION: i32 = 1;
const DATA_PLAN_KEY: &str = "data_plan";
const ALERT_SETTINGS_KEY: &str = "alert_settings";
const PLAN_ALERTED_KEY: &str = "plan_alerted";
const LOOKUP_SETTINGS_KEY: &str = "lookup_settings";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS total_minute (
    minute INTEGER PRIMARY KEY,
    rx     INTEGER NOT NULL DEFAULT 0,
    tx     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS app_minute (
    minute INTEGER NOT NULL,
    app    TEXT    NOT NULL,
    rx     INTEGER NOT NULL DEFAULT 0,
    tx     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (minute, app)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    mac         TEXT PRIMARY KEY,
    ip          TEXT    NOT NULL,
    custom_name TEXT,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS known_apps (
    name       TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS limits (
    path    TEXT PRIMARY KEY,
    up_bps  INTEGER NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS blocks (
    path    TEXT PRIMARY KEY,
    created INTEGER NOT NULL,
    expires INTEGER
);
";

/// Errors from the store. `Display` text is safe to show to the user.
#[derive(Debug)]
pub enum StoreError {
    Db(rusqlite::Error),
    Invalid(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Db(e) => write!(f, "Database error: {e}"),
            StoreError::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Db(e)
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Start of the minute that contains `ts`.
pub fn minute_start(ts: i64) -> i64 {
    ts - ts.rem_euclid(60)
}

fn to_db(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn from_db(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens or creates the database file and turns on WAL mode.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // journal_mode returns a row, so read it instead of using execute.
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
        Self::init(conn)
    }

    /// An empty database in memory, for tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::Invalid(format!(
                "The data file was made by a newer version of Cornwall (schema {version}). \
                 Update Cornwall, or move the cornwall-data folder away."
            )));
        }
        conn.execute_batch(SCHEMA)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self { conn })
    }

    // ---- traffic ----

    /// Adds bytes to the minute that contains `ts`. Existing rows grow;
    /// they are not replaced. Runs in one transaction.
    pub fn add_minute(&mut self, ts: i64, rx: u64, tx: u64, apps: &[AppUsage]) -> Result<()> {
        let minute = minute_start(ts);
        let t = self.conn.transaction()?;
        t.execute(
            "INSERT INTO total_minute (minute, rx, tx) VALUES (?1, ?2, ?3)
             ON CONFLICT(minute) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
            params![minute, to_db(rx), to_db(tx)],
        )?;
        {
            let mut stmt = t.prepare(
                "INSERT INTO app_minute (minute, app, rx, tx) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(minute, app) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
            )?;
            for a in apps {
                if a.rx_bytes == 0 && a.tx_bytes == 0 {
                    continue;
                }
                stmt.execute(params![
                    minute,
                    a.name,
                    to_db(a.rx_bytes),
                    to_db(a.tx_bytes)
                ])?;
            }
        }
        t.commit()?;
        Ok(())
    }

    /// Total `(rx, tx)` bytes in minutes that start at or after `since`.
    pub fn total_since(&self, since: i64) -> Result<(u64, u64)> {
        let (rx, tx): (i64, i64) = self.conn.query_row(
            "SELECT COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0)
             FROM total_minute WHERE minute >= ?1",
            [minute_start(since)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((from_db(rx), from_db(tx)))
    }

    /// Bytes per app name since `since`, largest total first.
    pub fn apps_since(&self, since: i64) -> Result<Vec<AppUsage>> {
        let mut stmt = self.conn.prepare(
            "SELECT app, SUM(rx), SUM(tx) FROM app_minute WHERE minute >= ?1
             GROUP BY app ORDER BY SUM(rx) + SUM(tx) DESC, app ASC",
        )?;
        let rows = stmt.query_map([minute_start(since)], |r| {
            Ok(AppUsage {
                name: r.get(0)?,
                rx_bytes: from_db(r.get(1)?),
                tx_bytes: from_db(r.get(2)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Totals grouped in buckets of `bucket_secs` (for example 3600 for
    /// hours), oldest first. Empty buckets are left out.
    pub fn totals_bucketed(&self, since: i64, bucket_secs: i64) -> Result<Vec<UsageBucket>> {
        if bucket_secs <= 0 {
            return Err(StoreError::Invalid(
                "The bucket size must be positive.".into(),
            ));
        }
        let mut stmt = self.conn.prepare(
            "SELECT minute - (minute % ?2) AS bucket, SUM(rx), SUM(tx)
             FROM total_minute WHERE minute >= ?1
             GROUP BY bucket ORDER BY bucket",
        )?;
        let rows = stmt.query_map(params![minute_start(since), bucket_secs], |r| {
            Ok(UsageBucket {
                ts: r.get(0)?,
                rx_bytes: from_db(r.get(1)?),
                tx_bytes: from_db(r.get(2)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deletes traffic rows older than `before`. Returns the number of rows
    /// deleted. Devices, blocks and settings are kept.
    pub fn prune(&mut self, before: i64) -> Result<usize> {
        let t = self.conn.transaction()?;
        let a = t.execute("DELETE FROM total_minute WHERE minute < ?1", [before])?;
        let b = t.execute("DELETE FROM app_minute WHERE minute < ?1", [before])?;
        t.commit()?;
        Ok(a + b)
    }

    // ---- settings ----

    /// The saved data plan, or the default plan if none is saved.
    /// A damaged value also gives the default, so the app still starts.
    pub fn data_plan(&self) -> Result<DataPlan> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                [DATA_PLAN_KEY],
                |r| r.get(0),
            )
            .optional()?;
        Ok(json
            .and_then(|j| serde_json::from_str::<DataPlan>(&j).ok())
            .filter(|p| p.validate().is_ok())
            .unwrap_or_default())
    }

    /// Validates and saves the data plan.
    pub fn set_data_plan(&self, plan: &DataPlan) -> Result<()> {
        plan.validate().map_err(StoreError::Invalid)?;
        let json = serde_json::to_string(plan)
            .map_err(|e| StoreError::Invalid(format!("Could not save the data plan: {e}")))?;
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![DATA_PLAN_KEY, json],
        )?;
        Ok(())
    }

    fn setting<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let json: Option<String> = self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        // A damaged value counts as missing, so the app still starts.
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()))
    }

    fn set_setting<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let json = serde_json::to_string(value)
            .map_err(|e| StoreError::Invalid(format!("Could not save a setting: {e}")))?;
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, json],
        )?;
        Ok(())
    }

    /// Which alerts are on. All are on until the user changes them.
    pub fn alert_settings(&self) -> Result<AlertSettings> {
        Ok(self.setting(ALERT_SETTINGS_KEY)?.unwrap_or_default())
    }

    pub fn set_alert_settings(&self, settings: &AlertSettings) -> Result<()> {
        self.set_setting(ALERT_SETTINGS_KEY, settings)
    }

    /// Name and place lookups. All are off until the user changes them.
    pub fn lookup_settings(&self) -> Result<LookupSettings> {
        Ok(self.setting(LOOKUP_SETTINGS_KEY)?.unwrap_or_default())
    }

    pub fn set_lookup_settings(&self, settings: &LookupSettings) -> Result<()> {
        self.set_setting(LOOKUP_SETTINGS_KEY, settings)
    }

    /// The highest data plan level already alerted, and the start of the
    /// cycle in which it was alerted.
    pub fn plan_alerted(&self) -> Result<Option<(i64, PlanLevel)>> {
        self.setting(PLAN_ALERTED_KEY)
    }

    pub fn set_plan_alerted(&self, cycle_start: i64, level: PlanLevel) -> Result<()> {
        self.set_setting(PLAN_ALERTED_KEY, &(cycle_start, level))
    }

    /// Forgets the data plan alerts, so the levels of a changed plan alert again.
    pub fn clear_plan_alerted(&self) -> Result<()> {
        self.conn
            .execute("DELETE FROM settings WHERE key = ?1", [PLAN_ALERTED_KEY])?;
        Ok(())
    }

    // ---- known apps ----

    /// Every app name that has used the network: the saved list, plus the
    /// names in the traffic history (from before the list existed).
    pub fn known_apps(&self) -> Result<HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM known_apps UNION SELECT DISTINCT app FROM app_minute")?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<HashSet<_>, _>>()?;
        Ok(names)
    }

    /// Saves app names as known. Names that are already known stay as they are.
    pub fn add_known_apps(&mut self, names: &[String], now: i64) -> Result<()> {
        let t = self.conn.transaction()?;
        for n in names {
            t.execute(
                "INSERT OR IGNORE INTO known_apps (name, first_seen) VALUES (?1, ?2)",
                params![n, now],
            )?;
        }
        t.commit()?;
        Ok(())
    }

    /// The number of saved devices.
    pub fn device_count(&self) -> Result<usize> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    // ---- devices ----

    /// Records that `mac` was seen at `ip`. Returns `true` if the device
    /// was not known before. Keeps `first_seen` and the custom name.
    pub fn touch_device(&self, ip: &str, mac: &str, now: i64) -> Result<bool> {
        let mac = normalize_mac(mac)
            .ok_or_else(|| StoreError::Invalid(format!("\"{mac}\" is not a valid MAC address.")))?;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO devices (mac, ip, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
            params![mac, ip, now],
        )? == 1;
        if !inserted {
            self.conn.execute(
                "UPDATE devices SET ip = ?2, last_seen = ?3 WHERE mac = ?1",
                params![mac, ip, now],
            )?;
        }
        Ok(inserted)
    }

    /// Sets a custom name. The name is trimmed; an empty name removes it.
    pub fn rename_device(&self, mac: &str, name: &str) -> Result<()> {
        let mac = normalize_mac(mac)
            .ok_or_else(|| StoreError::Invalid(format!("\"{mac}\" is not a valid MAC address.")))?;
        let name = name.trim();
        let value: Option<&str> = (!name.is_empty()).then_some(name);
        let n = self.conn.execute(
            "UPDATE devices SET custom_name = ?2 WHERE mac = ?1",
            params![mac, value],
        )?;
        if n == 0 {
            return Err(StoreError::Invalid(format!(
                "No device with MAC address {mac} is known. Scan the network first."
            )));
        }
        Ok(())
    }

    /// All known devices, ordered by MAC. `is_new` is always `false` here;
    /// the scan sets it.
    pub fn devices(&self) -> Result<Vec<Device>> {
        let mut stmt = self.conn.prepare(
            "SELECT mac, ip, custom_name, first_seen, last_seen FROM devices ORDER BY mac",
        )?;
        let rows = stmt.query_map([], |r| {
            let mac: String = r.get(0)?;
            Ok(Device {
                randomized_mac: is_randomized_mac(&mac),
                mac,
                ip: r.get(1)?,
                custom_name: r.get(2)?,
                is_new: false,
                vendor: None,
                first_seen: r.get(3)?,
                last_seen: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- firewall blocks ----

    /// Saves a block. A second block for the same path replaces the first.
    /// Paths are Windows paths, so letter case does not matter: a block for
    /// `C:\App\a.exe` replaces one for `c:\app\A.EXE`.
    pub fn add_block(&mut self, path: &str, created: i64, expires: Option<i64>) -> Result<()> {
        let t = self.conn.transaction()?;
        t.execute(
            "DELETE FROM blocks WHERE path = ?1 COLLATE NOCASE AND path <> ?1",
            [path],
        )?;
        t.execute(
            "INSERT INTO blocks (path, created, expires) VALUES (?1, ?2, ?3)
             ON CONFLICT(path) DO UPDATE SET created = excluded.created, expires = excluded.expires",
            params![path, created, expires],
        )?;
        t.commit()?;
        Ok(())
    }

    /// Removes a block, whatever the letter case of `path`. Returns `true`
    /// if it existed.
    pub fn remove_block(&self, path: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM blocks WHERE path = ?1 COLLATE NOCASE", [path])?
            > 0)
    }

    /// Saves an upload limit. Like blocks, letter case does not matter:
    /// a limit for `C:\App\a.exe` replaces one for `c:\app\A.EXE`.
    pub fn set_limit(&mut self, limit: &SpeedLimit) -> Result<()> {
        let t = self.conn.transaction()?;
        t.execute(
            "DELETE FROM limits WHERE path = ?1 COLLATE NOCASE AND path <> ?1",
            [&limit.path],
        )?;
        t.execute(
            "INSERT INTO limits (path, up_bps, created) VALUES (?1, ?2, ?3)
             ON CONFLICT(path) DO UPDATE SET up_bps = excluded.up_bps, created = excluded.created",
            params![limit.path, to_db(limit.up_bps), limit.created],
        )?;
        t.commit()?;
        Ok(())
    }

    /// Removes a limit, whatever the letter case of `path`. Returns `true`
    /// if it existed.
    pub fn remove_limit(&self, path: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM limits WHERE path = ?1 COLLATE NOCASE", [path])?
            > 0)
    }

    /// Removes every saved block and limit. Returns how many of each.
    pub fn clear_blocks_and_limits(&mut self) -> Result<(usize, usize)> {
        let t = self.conn.transaction()?;
        let blocks = t.execute("DELETE FROM blocks", [])?;
        let limits = t.execute("DELETE FROM limits", [])?;
        t.commit()?;
        Ok((blocks, limits))
    }

    /// All upload limits, oldest first.
    pub fn limits(&self) -> Result<Vec<SpeedLimit>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, up_bps, created FROM limits ORDER BY created, path")?;
        let rows = stmt.query_map([], |r| {
            Ok(SpeedLimit {
                path: r.get(0)?,
                up_bps: from_db(r.get(1)?),
                created: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Runs raw SQL. Tests use it to make writes fail on purpose.
    #[cfg(test)]
    pub(crate) fn exec_for_test(&self, sql: &str) {
        self.conn.execute_batch(sql).unwrap();
    }

    /// All blocks, oldest first.
    pub fn blocks(&self) -> Result<Vec<BlockRule>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, created, expires FROM blocks ORDER BY created, path")?;
        let rows = stmt.query_map([], |r| {
            Ok(BlockRule {
                path: r.get(0)?,
                created: r.get(1)?,
                expires: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Midnight UTC: a multiple of 60 and of 3600.
    const T0: i64 = 1_766_102_400;

    fn app(name: &str, rx: u64, tx: u64) -> AppUsage {
        AppUsage {
            name: name.into(),
            rx_bytes: rx,
            tx_bytes: tx,
        }
    }

    fn mem() -> Store {
        Store::open_in_memory().unwrap()
    }

    #[test]
    fn minute_start_floors_including_negative() {
        assert_eq!(minute_start(T0 + 59), T0);
        assert_eq!(minute_start(T0 + 60), T0 + 60);
        assert_eq!(minute_start(-1), -60);
    }

    #[test]
    fn add_minute_adds_to_existing_rows() {
        let mut s = mem();
        s.add_minute(T0 + 5, 100, 10, &[app("chrome", 80, 8), app("idle", 0, 0)])
            .unwrap();
        // Same minute, later second: must add, not replace.
        s.add_minute(T0 + 40, 50, 5, &[app("chrome", 20, 2), app("steam", 30, 3)])
            .unwrap();
        // Next minute: separate row.
        s.add_minute(T0 + 61, 1, 1, &[app("chrome", 1, 1)]).unwrap();

        assert_eq!(s.total_since(T0).unwrap(), (151, 16));
        assert_eq!(s.total_since(T0 + 60).unwrap(), (1, 1));

        let apps = s.apps_since(T0).unwrap();
        assert_eq!(apps, vec![app("chrome", 101, 11), app("steam", 30, 3)]);
        // Zero-byte apps are not stored.
        let n: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM app_minute WHERE app = 'idle'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn total_since_on_empty_db_is_zero() {
        assert_eq!(mem().total_since(0).unwrap(), (0, 0));
        assert!(mem().apps_since(0).unwrap().is_empty());
    }

    #[test]
    fn totals_bucketed_groups_by_hour() {
        let mut s = mem();
        s.add_minute(T0, 10, 1, &[]).unwrap();
        s.add_minute(T0 + 59 * 60, 20, 2, &[]).unwrap();
        s.add_minute(T0 + 3600, 5, 5, &[]).unwrap();
        s.add_minute(T0 + 3 * 3600 + 120, 7, 0, &[]).unwrap();

        let b = s.totals_bucketed(T0, 3600).unwrap();
        let got: Vec<(i64, u64, u64)> = b.iter().map(|x| (x.ts, x.rx_bytes, x.tx_bytes)).collect();
        assert_eq!(
            got,
            vec![(T0, 30, 3), (T0 + 3600, 5, 5), (T0 + 3 * 3600, 7, 0)]
        );
        assert!(s.totals_bucketed(T0, 0).is_err());
    }

    #[test]
    fn prune_deletes_only_old_traffic() {
        let mut s = mem();
        s.add_minute(T0, 1, 1, &[app("a", 1, 1)]).unwrap();
        s.add_minute(T0 + 120, 2, 2, &[app("a", 2, 2)]).unwrap();
        s.touch_device("192.168.1.5", "aa:bb:cc:dd:ee:ff", T0)
            .unwrap();
        s.add_block(r"C:\x.exe", T0, None).unwrap();

        assert_eq!(s.prune(T0 + 60).unwrap(), 2);
        assert_eq!(s.total_since(0).unwrap(), (2, 2));
        assert_eq!(s.apps_since(0).unwrap(), vec![app("a", 2, 2)]);
        assert_eq!(s.devices().unwrap().len(), 1);
        assert_eq!(s.blocks().unwrap().len(), 1);
    }

    #[test]
    fn data_plan_default_round_trip_and_validation() {
        let s = mem();
        assert_eq!(s.data_plan().unwrap(), DataPlan::default());

        let plan = DataPlan {
            cap_bytes: 100_000_000_000,
            cycle_day: 15,
            warn_percent: 90,
        };
        s.set_data_plan(&plan).unwrap();
        assert_eq!(s.data_plan().unwrap(), plan);

        let bad = DataPlan {
            cycle_day: 30,
            ..plan
        };
        assert!(matches!(s.set_data_plan(&bad), Err(StoreError::Invalid(_))));
        // The bad plan was not saved.
        assert_eq!(s.data_plan().unwrap(), plan);
    }

    #[test]
    fn damaged_data_plan_falls_back_to_default() {
        let s = mem();
        s.conn
            .execute(
                "INSERT INTO settings (key, value) VALUES ('data_plan', '{not json')",
                [],
            )
            .unwrap();
        assert_eq!(s.data_plan().unwrap(), DataPlan::default());
    }

    #[test]
    fn touch_device_reports_new_once_and_keeps_first_seen() {
        let s = mem();
        assert!(s
            .touch_device("192.168.1.5", "A0-B5-49-12-34-56", T0)
            .unwrap());
        // Same device, other spelling, new IP, later.
        assert!(!s
            .touch_device("192.168.1.9", "a0:b5:49:12:34:56", T0 + 600)
            .unwrap());

        let d = s.devices().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].mac, "a0:b5:49:12:34:56");
        // 0xa0 = 1010_0000: vendor address, not randomized.
        assert_eq!(d[0].ip, "192.168.1.9");
        assert_eq!((d[0].first_seen, d[0].last_seen), (T0, T0 + 600));
        assert!(!d[0].randomized_mac);

        assert!(s
            .touch_device("192.168.1.7", "3a:1f:8c:00:ab:cd", T0)
            .unwrap());
        assert!(s.devices().unwrap()[0].randomized_mac); // 3a:.. sorts first
        assert!(s.touch_device("192.168.1.8", "not-a-mac", T0).is_err());
    }

    #[test]
    fn rename_device_trims_and_empty_removes() {
        let s = mem();
        s.touch_device("192.168.1.5", "aa:bb:cc:dd:ee:ff", T0)
            .unwrap();

        s.rename_device("aa:bb:cc:dd:ee:ff", "  Living room TV  ")
            .unwrap();
        assert_eq!(
            s.devices().unwrap()[0].custom_name.as_deref(),
            Some("Living room TV")
        );
        // A later scan keeps the name.
        s.touch_device("192.168.1.6", "aa:bb:cc:dd:ee:ff", T0 + 60)
            .unwrap();
        assert_eq!(
            s.devices().unwrap()[0].custom_name.as_deref(),
            Some("Living room TV")
        );

        s.rename_device("AA-BB-CC-DD-EE-FF", "   ").unwrap();
        assert_eq!(s.devices().unwrap()[0].custom_name, None);

        assert!(s.rename_device("00:11:22:33:44:55", "x").is_err());
    }

    #[test]
    fn alert_settings_and_plan_alerted_persist() {
        let s = mem();
        assert_eq!(s.alert_settings().unwrap(), AlertSettings::default());
        let off = AlertSettings {
            new_app: false,
            ..AlertSettings::default()
        };
        s.set_alert_settings(&off).unwrap();
        assert_eq!(s.alert_settings().unwrap(), off);

        assert_eq!(s.plan_alerted().unwrap(), None);
        s.set_plan_alerted(T0, PlanLevel::Warn).unwrap();
        assert_eq!(s.plan_alerted().unwrap(), Some((T0, PlanLevel::Warn)));
        s.clear_plan_alerted().unwrap();
        assert!(!s.lookup_settings().unwrap().reverse_dns, "off by default");
        s.set_lookup_settings(&LookupSettings { reverse_dns: true })
            .unwrap();
        assert!(s.lookup_settings().unwrap().reverse_dns);
        assert_eq!(s.plan_alerted().unwrap(), None);
    }

    #[test]
    fn known_apps_include_the_traffic_history() {
        let mut s = mem();
        s.add_minute(T0, 1, 1, &[app("old.exe", 1, 1)]).unwrap();
        s.add_known_apps(&["new.exe".into(), "new.exe".into()], T0)
            .unwrap();
        let known = s.known_apps().unwrap();
        assert!(known.contains("old.exe") && known.contains("new.exe"));
        assert_eq!(known.len(), 2);
        assert_eq!(s.device_count().unwrap(), 0);
    }

    #[test]
    fn limits_replace_by_path_and_ignore_letter_case() {
        let mut s = mem();
        let l = |path: &str, up_bps, created| SpeedLimit {
            path: path.into(),
            up_bps,
            created,
        };
        s.set_limit(&l(r"C:\App\a.exe", 1_000_000, T0)).unwrap();
        s.set_limit(&l(r"c:\app\A.EXE", 5_000_000, T0 + 1)).unwrap();
        s.set_limit(&l(r"D:\b.exe", 64_000, T0 + 2)).unwrap();
        let all = s.limits().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], l(r"c:\app\A.EXE", 5_000_000, T0 + 1));
        assert!(s.remove_limit(r"C:\APP\A.exe").unwrap());
        assert!(!s.remove_limit(r"C:\APP\A.exe").unwrap());
        assert_eq!(s.limits().unwrap().len(), 1);
    }

    #[test]
    fn blocks_ignore_letter_case_like_windows_paths() {
        let mut s = mem();
        s.add_block(r"C:\Apps\Game.exe", T0, Some(T0 + 900))
            .unwrap();
        // The same program with other letter case replaces the block.
        s.add_block(r"c:\apps\GAME.EXE", T0 + 5, None).unwrap();
        let b = s.blocks().unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].path, r"c:\apps\GAME.EXE");
        assert_eq!(b[0].expires, None);
        // Unblocking with yet another case finds it.
        assert!(s.remove_block(r"C:\APPS\game.exe").unwrap());
        assert!(s.blocks().unwrap().is_empty());
    }

    #[test]
    fn clear_removes_all_blocks_and_limits() {
        let mut s = mem();
        s.add_block(r"C:\a.exe", T0, None).unwrap();
        s.add_block(r"C:\b.exe", T0, Some(T0 + 60)).unwrap();
        s.set_limit(&SpeedLimit {
            path: r"C:\a.exe".into(),
            up_bps: 1_000_000,
            created: T0,
        })
        .unwrap();
        assert_eq!(s.clear_blocks_and_limits().unwrap(), (2, 1));
        assert!(s.blocks().unwrap().is_empty());
        assert!(s.limits().unwrap().is_empty());
        assert_eq!(s.clear_blocks_and_limits().unwrap(), (0, 0));
    }

    #[test]
    fn blocks_add_replace_remove() {
        let mut s = mem();
        s.add_block(r"C:\Games\game.exe", T0 + 10, Some(T0 + 910))
            .unwrap();
        s.add_block(r"C:\Apps\app.exe", T0, None).unwrap();
        // Blocking the same path again replaces the expiry.
        s.add_block(r"C:\Games\game.exe", T0 + 20, None).unwrap();

        let b = s.blocks().unwrap();
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].path, r"C:\Apps\app.exe");
        assert_eq!(b[1].created, T0 + 20);
        assert_eq!(b[1].expires, None);

        assert!(s.remove_block(r"C:\Games\game.exe").unwrap());
        assert!(!s.remove_block(r"C:\Games\game.exe").unwrap());
        assert_eq!(s.blocks().unwrap().len(), 1);
    }

    #[test]
    fn file_db_uses_wal_and_persists() {
        let dir = std::env::temp_dir().join(format!("cornwall-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cornwall.db");
        {
            let mut s = Store::open(&path).unwrap();
            let mode: String = s
                .conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
            s.add_minute(T0, 42, 7, &[]).unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.total_since(0).unwrap(), (42, 7));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn newer_schema_is_refused() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        assert!(matches!(Store::init(conn), Err(StoreError::Invalid(_))));
    }
}
