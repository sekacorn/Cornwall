//! Removes every rule that Cornwall made: `Cornwall --cleanup` and the
//! "Remove all Cornwall rules" button in Settings.
//!
//! - Windows: every Windows Firewall rule whose name starts with
//!   `Cornwall block: ` and every QoS policy whose name starts with
//!   `Cornwall limit `, also rules that Cornwall's list does not know
//!   (for example from another copy of Cornwall). Needs administrator
//!   rights. The PowerShell script is a constant; it reads no user data.
//! - Linux: the nftables table `inet cornwall`, the tc qdiscs `c0de:` and
//!   the cgroups below `/sys/fs/cgroup/cornwall`, with
//!   `Cornwall --cleanup-system` as root (pkexec asks for the password).
//! - macOS: Cornwall makes no rules.
//!
//! Each item that was removed comes back as one line of text. The report
//! format of the Windows script is pure, so its test runs on every OS.

/// One line of the Windows script per removed item:
/// `rule<TAB>direction<TAB>name` or `qos<TAB>name<TAB>program`.
#[cfg(windows)]
const PS_REMOVE_ALL: &str = "$ErrorActionPreference = 'Stop'; \
     [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; \
     $rules = @(Get-NetFirewallRule -DisplayName 'Cornwall block: *' -ErrorAction SilentlyContinue); \
     foreach ($r in $rules) { \
       Remove-NetFirewallRule -InputObject $r; \
       \"rule`t$($r.Direction)`t$($r.DisplayName)\" \
     }; \
     $pols = @(Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | \
       Where-Object { $_.Name -like 'Cornwall limit *' }); \
     foreach ($p in $pols) { \
       Remove-NetQosPolicy -Name $p.Name -PolicyStore ActiveStore -Confirm:$false; \
       \"qos`t$($p.Name)`t$($p.AppPathName)\" \
     }";

/// The lines of the Windows script, in words. Other lines are skipped.
pub fn parse_windows_report(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim_start_matches('\u{feff}').trim_end_matches('\r'))
        .filter_map(|line| {
            let f: Vec<&str> = line.splitn(3, '\t').collect();
            match f.as_slice() {
                ["rule", dir, name] if !name.is_empty() => {
                    Some(format!("Windows Firewall rule ({dir}): {name}"))
                }
                ["qos", name, app] if !name.is_empty() => Some(if app.is_empty() {
                    format!("QoS policy {name}")
                } else {
                    format!("QoS policy {name} ({app})")
                }),
                _ => None,
            }
        })
        .collect()
}

/// Removes every Cornwall rule from the system and returns what it
/// removed. Cornwall's own list (SQLite) is not changed here.
pub fn remove_system_rules() -> Result<Vec<String>, String> {
    #[cfg(windows)]
    {
        if !is_elevated::is_elevated() {
            return Err("Removing Cornwall's rules needs administrator rights. \
                 Start Cornwall as administrator, then try again."
                .into());
        }
        let exe = crate::oscmd::system32(r"WindowsPowerShell\v1.0\powershell.exe");
        let args = [
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            PS_REMOVE_ALL.to_string(),
        ];
        let out = crate::oscmd::run(&exe, &args)?;
        let removed = parse_windows_report(&String::from_utf8_lossy(&out.stdout));
        if out.status.success() {
            Ok(removed)
        } else {
            let detail = String::from_utf8_lossy(&out.stderr)
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|l| format!(" Details: {}", l.trim()))
                .unwrap_or_default();
            Err(format!(
                "Windows did not remove all of Cornwall's rules ({} removed).{detail}",
                removed.len()
            ))
        }
    }
    #[cfg(target_os = "linux")]
    {
        crate::linuxctl::client::cleanup_system()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(Vec::new())
    }
}

/// Removes every saved block and limit from the Cornwall databases at
/// `dbs` that exist, so Cornwall does not set them again at its next
/// start. A file that does not exist is skipped; none is made.
pub fn clear_saved_rules(dbs: &[std::path::PathBuf]) -> Vec<Result<String, String>> {
    let mut out = Vec::new();
    for db in dbs.iter().filter(|p| p.is_file()) {
        let result = crate::store::Store::open(db)
            .and_then(|mut s| s.clear_blocks_and_limits())
            .map(|(b, l)| {
                format!(
                    "Cornwall's list in {}: {b} blocks and {l} upload limits",
                    db.display()
                )
            })
            .map_err(|e| format!("Cornwall could not change {}: {e}", db.display()));
        out.push(result);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_report_in_words() {
        let text = "\u{feff}rule\tOutbound\tCornwall block: C:\\Games\\a b.exe\r\n\
                    rule\tInbound\tCornwall block: C:\\Games\\a b.exe\r\n\
                    qos\tCornwall limit 0123abcd\tC:\\App\\x.exe\r\n\
                    qos\tCornwall limit ff\t\r\n\
                    WARNING: something\r\n\
                    rule\tOutbound\t\r\n";
        assert_eq!(
            parse_windows_report(text),
            vec![
                "Windows Firewall rule (Outbound): Cornwall block: C:\\Games\\a b.exe",
                "Windows Firewall rule (Inbound): Cornwall block: C:\\Games\\a b.exe",
                "QoS policy Cornwall limit 0123abcd (C:\\App\\x.exe)",
                "QoS policy Cornwall limit ff",
            ]
        );
        assert!(parse_windows_report("").is_empty());
    }

    #[test]
    fn saved_rules_are_cleared_only_in_existing_files() {
        let dir = std::env::temp_dir().join(format!("cornwall-cleanup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("cornwall.db");
        {
            let mut s = crate::store::Store::open(&db).unwrap();
            s.add_block("/usr/bin/curl", 1, None).unwrap();
        }
        let missing = dir.join("none").join("cornwall.db");
        let report = clear_saved_rules(&[db.clone(), missing.clone()]);
        assert_eq!(report.len(), 1, "{report:?}");
        let line = report[0].as_ref().unwrap();
        assert!(line.contains("1 blocks and 0 upload limits"), "{line}");
        assert!(!missing.exists());
        assert!(crate::store::Store::open(&db)
            .unwrap()
            .blocks()
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
