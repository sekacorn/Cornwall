//! Windows Firewall block rules.
//!
//! A block is two rules, one outbound and one inbound, both named
//! `Cornwall block: <path>`, added with `netsh advfirewall firewall`. One
//! `delete rule name=...` removes both. The list of blocks lives in SQLite
//! (see [`list`]); Cornwall never parses `netsh ... show rule`, because its
//! output is localized. Only exit codes are read.
//!
//! The path checks and the argument builders are pure, so their tests run
//! on every OS. On other OSes, [`block`] and [`unblock`] return a "not
//! supported" error. Linux blocks apps in another way: see
//! [`crate::linuxctl`].

use crate::model::BlockRule;
use crate::store::Store;

const RULE_PREFIX: &str = "Cornwall block: ";
/// Longest temporary block: 7 days.
pub const MAX_MINUTES: u32 = 7 * 24 * 60;

#[cfg(not(windows))]
const NOT_SUPPORTED: &str = "Blocking apps is not supported on this platform. Cornwall can \
     block apps only on Windows and Linux.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Out,
    In,
}

impl Dir {
    fn as_str(self) -> &'static str {
        match self {
            Dir::Out => "out",
            Dir::In => "in",
        }
    }
}

/// Checks a program path before it goes to netsh. The error text is shown
/// to the user.
///
/// Rules: an absolute Windows path (`C:\...` or `\\server\...`) to a file
/// that ends in `.exe`, with no `"` and no control characters.
pub fn validate_path(path: &str) -> Result<(), String> {
    validate_program(path, "block")
}

/// [`validate_path`] for any action: `verb` goes into the error text
/// ("Cornwall cannot <verb> ..."). Linux has its own path rules.
pub(crate) fn validate_program(path: &str, verb: &str) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        validate_unix_program(path, verb)
    }
    #[cfg(not(target_os = "linux"))]
    {
        validate_windows_program(path, verb)
    }
}

/// The checks that every OS shares.
fn validate_common(path: &str, verb: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("Cornwall cannot {verb} \"{path}\": {why}"));
    if path.trim().is_empty() {
        return Err(format!(
            "Cornwall cannot {verb} an app without a program path."
        ));
    }
    if path.contains('"') {
        return bad("the path contains a quotation mark (\").");
    }
    if path.chars().any(char::is_control) {
        return bad("the path contains a control character.");
    }
    if path != path.trim() {
        return bad("the path starts or ends with a space.");
    }
    Ok(())
}

/// Linux rules: an absolute path, as `/proc/<pid>/exe` shows it, with no
/// `"` and no control characters, and no `/./` or `/../` parts.
pub(crate) fn validate_unix_program(path: &str, verb: &str) -> Result<(), String> {
    validate_common(path, verb)?;
    let bad = |why: &str| Err(format!("Cornwall cannot {verb} \"{path}\": {why}"));
    if !path.starts_with('/') || path.len() < 2 || path.ends_with('/') {
        return bad("the path must be a full path, for example /usr/bin/app.");
    }
    if path.split('/').any(|part| part == "." || part == "..") {
        return bad("the path must not contain . or .. parts.");
    }
    if path.len() > 4096 {
        return bad("the path is too long.");
    }
    Ok(())
}

/// Windows rules: see [`validate_path`].
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn validate_windows_program(path: &str, verb: &str) -> Result<(), String> {
    validate_common(path, verb)?;
    let bad = |why: &str| Err(format!("Cornwall cannot {verb} \"{path}\": {why}"));
    let b = path.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = path.starts_with("\\\\") && path.len() > 2;
    if !drive && !unc {
        return bad("the path must be a full path, for example C:\\Program Files\\App\\app.exe.");
    }
    if !path.to_ascii_lowercase().ends_with(".exe") {
        return bad("the path must end in .exe.");
    }
    Ok(())
}

/// Checks the length of a temporary block. `None` is permanent.
pub fn validate_minutes(minutes: Option<u32>) -> Result<(), String> {
    match minutes {
        Some(m) if m == 0 || m > MAX_MINUTES => Err(format!(
            "A temporary block must last from 1 to {MAX_MINUTES} minutes (7 days). \
             You entered {m}."
        )),
        _ => Ok(()),
    }
}

/// The name of both rules of a block.
pub fn rule_name(path: &str) -> String {
    format!("{RULE_PREFIX}{path}")
}

/// `netsh` arguments that add the rule for one direction.
pub fn add_args(path: &str, dir: Dir) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", rule_name(path)),
        format!("dir={}", dir.as_str()),
        "action=block".into(),
        format!("program={path}"),
        "enable=yes".into(),
    ]
}

/// `netsh` arguments that delete both rules of a block.
pub fn delete_args(path: &str) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={}", rule_name(path)),
    ]
}

/// `netsh` arguments whose exit code says whether a rule with this name
/// exists (0: yes). The output is not read.
pub fn exists_args(path: &str) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "show".into(),
        "rule".into(),
        format!("name={}", rule_name(path)),
    ]
}

/// The end time of a block that starts at `now`.
pub fn expires_at(now: i64, minutes: Option<u32>) -> Option<i64> {
    minutes.map(|m| now + i64::from(m) * 60)
}

#[cfg(windows)]
mod netsh {
    use crate::oscmd;

    /// Runs netsh. `Ok(true)` when it exits with 0.
    pub fn run(args: &[String]) -> Result<bool, String> {
        let out = oscmd::run(&oscmd::system32("netsh.exe"), args)?;
        Ok(out.status.success())
    }
}

/// Adds the outbound and inbound block rules for `path`. Old Cornwall
/// rules for the same path are removed first, so a block never has
/// duplicate rules. Returns the rule to save with [`Store::add_block`].
pub fn block(path: &str, minutes: Option<u32>, now: i64) -> Result<BlockRule, String> {
    validate_path(path)?;
    validate_minutes(minutes)?;
    #[cfg(windows)]
    {
        let _ = netsh::run(&delete_args(path));
        for dir in [Dir::Out, Dir::In] {
            if !netsh::run(&add_args(path, dir))? {
                // Do not leave half a block behind.
                let _ = netsh::run(&delete_args(path));
                return Err(format!(
                    "Windows Firewall did not accept the block rule for {path}. \
                     Cornwall must run as administrator to block apps."
                ));
            }
        }
        Ok(BlockRule {
            path: path.to_string(),
            created: now,
            expires: expires_at(now, minutes),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = now;
        Err(NOT_SUPPORTED.into())
    }
}

/// Removes the block rules for `path`. A rule that is already gone (for
/// example, the user deleted it in Windows Firewall) counts as removed.
pub fn unblock(path: &str) -> Result<(), String> {
    validate_path(path)?;
    #[cfg(windows)]
    {
        if netsh::run(&delete_args(path))? {
            return Ok(());
        }
        // `delete` fails when no rule matches. Check with the exit code of
        // `show` whether a rule is still there.
        if netsh::run(&exists_args(path))? {
            Err(format!(
                "Windows Firewall did not remove the block rule for {path}. \
                 Cornwall must run as administrator to unblock apps."
            ))
        } else {
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        Err(NOT_SUPPORTED.into())
    }
}

/// All blocks that Cornwall made, oldest first.
pub fn list(store: &Store) -> Result<Vec<BlockRule>, String> {
    store.blocks().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r"C:\Program Files\Some App\app.exe";

    #[test]
    fn valid_paths_pass() {
        for p in [
            APP,
            r"c:\x.EXE",
            r"D:\Games\Game (x64)\game.exe",
            r"\\server\share\tool.exe",
            r"C:\Users\Zoë\Ünïcode\app.exe",
        ] {
            assert_eq!(validate_windows_program(p, "block"), Ok(()), "{p}");
        }
    }

    #[test]
    fn linux_paths_follow_linux_rules() {
        for p in [
            "/usr/bin/curl",
            "/opt/My App/app",
            "/home/zoë/.local/bin/tool",
        ] {
            assert_eq!(validate_unix_program(p, "block"), Ok(()), "{p}");
        }
        let cases = [
            ("", "without a program path"),
            ("usr/bin/curl", "full path"),
            (r"C:\app.exe", "full path"),
            ("/", "full path"),
            ("/usr/bin/", "full path"),
            ("/usr/../bin/sh", ". or .."),
            ("/usr/./bin/sh", ". or .."),
            ("/usr/bin/a\tb", "control character"),
            ("/usr/bin/a\"b", "quotation mark"),
        ];
        for (p, why) in cases {
            let err = validate_unix_program(p, "block").unwrap_err();
            assert!(err.contains(why), "{p:?}: {err}");
        }
    }

    #[test]
    fn invalid_paths_are_rejected_with_a_reason() {
        let cases = [
            ("", "without a program path"),
            ("   ", "without a program path"),
            (r#"C:\a"b.exe"#, "quotation mark"),
            (r#"C:\app.exe" dir=in action=allow"#, "quotation mark"),
            ("C:\\app\n.exe", "control character"),
            (" C:\\app.exe", "space"),
            (r"C:\app.bat", ".exe"),
            (r"C:\app.exe.txt", ".exe"),
            ("app.exe", "full path"),
            (r"..\app.exe", "full path"),
            (r"C:app.exe", "full path"),
            ("/usr/bin/app.exe", "full path"),
        ];
        for (p, why) in cases {
            let err = validate_windows_program(p, "block").unwrap_err();
            assert!(err.contains(why), "{p:?}: {err}");
        }
    }

    #[test]
    fn minutes_must_be_1_to_7_days() {
        assert!(validate_minutes(None).is_ok());
        assert!(validate_minutes(Some(1)).is_ok());
        assert!(validate_minutes(Some(MAX_MINUTES)).is_ok());
        assert!(validate_minutes(Some(0)).is_err());
        assert!(validate_minutes(Some(MAX_MINUTES + 1)).is_err());
    }

    #[test]
    fn add_args_are_one_argument_per_netsh_token() {
        assert_eq!(
            add_args(APP, Dir::Out),
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                r"name=Cornwall block: C:\Program Files\Some App\app.exe",
                "dir=out",
                "action=block",
                r"program=C:\Program Files\Some App\app.exe",
                "enable=yes",
            ]
        );
        let inbound = add_args(APP, Dir::In);
        assert_eq!(inbound[5], "dir=in");
        assert_eq!(inbound.len(), 9);
    }

    #[test]
    fn delete_and_exists_args_name_the_same_rule() {
        let name = r"name=Cornwall block: C:\Program Files\Some App\app.exe";
        assert_eq!(
            delete_args(APP),
            ["advfirewall", "firewall", "delete", "rule", name]
        );
        assert_eq!(
            exists_args(APP),
            ["advfirewall", "firewall", "show", "rule", name]
        );
        assert_eq!(add_args(APP, Dir::Out)[4], name);
    }

    #[test]
    fn expiry_is_minutes_after_now_or_never() {
        assert_eq!(expires_at(1_000, None), None);
        assert_eq!(expires_at(1_000, Some(15)), Some(1_900));
    }

    /// A valid program path on this OS.
    #[cfg(target_os = "linux")]
    const NATIVE: &str = "/usr/bin/app";
    #[cfg(not(target_os = "linux"))]
    const NATIVE: &str = APP;

    #[test]
    fn bad_input_is_rejected_before_any_firewall_call() {
        // These must fail on every OS without running netsh.
        assert!(block("app.exe", None, 0).unwrap_err().contains("full path"));
        assert!(block(NATIVE, Some(0), 0).unwrap_err().contains("1 to"));
        assert!(unblock("a.bat").unwrap_err().contains("full path"));
    }

    #[cfg(not(windows))]
    #[test]
    fn other_platforms_say_not_supported() {
        assert!(block(NATIVE, None, 0)
            .unwrap_err()
            .contains("not supported"));
        assert!(unblock(NATIVE).unwrap_err().contains("not supported"));
    }
}
