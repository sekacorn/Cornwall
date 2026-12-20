//! Upload speed limits per app, with Windows QoS policies.
//!
//! Windows has a built-in QoS throttle for the traffic that an app sends.
//! Cornwall adds one policy per program, with `New-NetQosPolicy
//! -AppPathNameMatchCondition <path> -ThrottleRateActionBitsPerSecond <bps>`.
//! No driver and no third-party code is used. The limits:
//! - Windows can only throttle traffic that leaves the computer. Download
//!   speed cannot be limited this way.
//! - The policies go in the `ActiveStore`. Policies in the persistent
//!   `localhost` store only take effect after a Group Policy refresh. The
//!   `ActiveStore` is cleared when Windows restarts, so the list of limits
//!   lives in SQLite and [`reapply`] turns them on again at start.
//! - Policies need administrator rights.
//!
//! The policy name is `Cornwall limit <hash of the path>`, so it is short
//! and stable. The PowerShell scripts are constants. The path, the rate and
//! the name go to PowerShell in environment variables, so user data is
//! never part of a command line. The checks and the list format are pure,
//! so their tests run on every OS.

use crate::model::SpeedLimit;

const NAME_PREFIX: &str = "Cornwall limit ";
/// Lowest limit: 64 kbit/s.
pub const MIN_BPS: u64 = 64_000;
/// Highest limit: 10 Gbit/s.
pub const MAX_BPS: u64 = 10_000_000_000;

#[cfg(not(windows))]
const NOT_SUPPORTED: &str = "Speed limits are not supported on this platform. Cornwall can \
     limit the upload speed of apps only on Windows and Linux.";

/// Environment variable with the policies to set, one per line:
/// `name<TAB>bps<TAB>path`.
#[cfg(windows)]
const ENV_LIST: &str = "CORNWALL_QOS_LIST";
/// Environment variable with the name of the policy to remove.
#[cfg(windows)]
const ENV_NAME: &str = "CORNWALL_QOS_NAME";

/// Sets each policy in `$env:CORNWALL_QOS_LIST`. An old policy with the
/// same name is removed first. Any error stops the script with exit code 1.
#[cfg(windows)]
const PS_SET: &str = "$ErrorActionPreference = 'Stop'; \
     foreach ($line in ($env:CORNWALL_QOS_LIST -split \"`n\")) { \
       if (-not $line) { continue }; \
       $f = $line -split \"`t\", 3; \
       Remove-NetQosPolicy -Name $f[0] -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; \
       New-NetQosPolicy -Name $f[0] -AppPathNameMatchCondition $f[2] \
         -ThrottleRateActionBitsPerSecond ([uint64]$f[1]) -PolicyStore ActiveStore | Out-Null \
     }";

/// Removes the policy `$env:CORNWALL_QOS_NAME`. Exit code 1 if it is still there.
#[cfg(windows)]
const PS_REMOVE: &str = "$ErrorActionPreference = 'Stop'; \
     Remove-NetQosPolicy -Name $env:CORNWALL_QOS_NAME -PolicyStore ActiveStore \
       -Confirm:$false -ErrorAction SilentlyContinue; \
     if (Get-NetQosPolicy -Name $env:CORNWALL_QOS_NAME -PolicyStore ActiveStore \
       -ErrorAction SilentlyContinue) { exit 1 }";

/// Checks a program path. The error text is shown to the user.
pub fn validate_path(path: &str) -> Result<(), String> {
    crate::firewall::validate_program(path, "limit")
}

/// Checks a limit in bits per second.
pub fn validate_rate(bps: u64) -> Result<(), String> {
    if (MIN_BPS..=MAX_BPS).contains(&bps) {
        Ok(())
    } else {
        Err(format!(
            "An upload limit must be from 64 kbit/s to 10 Gbit/s. You entered {bps} bit/s."
        ))
    }
}

/// The QoS policy name for `path`. Windows paths ignore letter case, so
/// the name does too.
pub fn policy_name(path: &str) -> String {
    // FNV-1a, 64 bit: small, stable across Rust versions and platforms.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    // ASCII only, like SQLite NOCASE, so each saved row has its own name.
    for b in path.to_ascii_lowercase().bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{NAME_PREFIX}{h:016x}")
}

/// The value of the policy list variable for `limits`.
pub fn list_env(limits: &[SpeedLimit]) -> String {
    limits
        .iter()
        .map(|l| format!("{}\t{}\t{}\n", policy_name(&l.path), l.up_bps, l.path))
        .collect()
}

#[cfg(windows)]
mod ps {
    use crate::oscmd;

    /// Runs a PowerShell script. `Ok(true)` when it exits with 0.
    pub fn run(script: &str, env: &[(&str, &str)]) -> Result<bool, String> {
        let exe = oscmd::system32(r"WindowsPowerShell\v1.0\powershell.exe");
        let args = [
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            script.to_string(),
        ];
        let out = oscmd::run_env(&exe, &args, env)?;
        Ok(out.status.success())
    }
}

/// Limits the upload speed of the program at `path`. Returns the limit to
/// save with [`crate::store::Store::set_limit`].
pub fn limit(path: &str, up_bps: u64, now: i64) -> Result<SpeedLimit, String> {
    validate_path(path)?;
    validate_rate(up_bps)?;
    let l = SpeedLimit {
        path: path.to_string(),
        up_bps,
        created: now,
    };
    #[cfg(windows)]
    {
        let list = list_env(std::slice::from_ref(&l));
        if !ps::run(PS_SET, &[(ENV_LIST, &list)])? {
            return Err(format!(
                "Windows did not accept the upload limit for {path}. \
                 Cornwall must run as administrator to limit apps."
            ));
        }
        Ok(l)
    }
    #[cfg(not(windows))]
    {
        let _ = l;
        Err(NOT_SUPPORTED.into())
    }
}

/// Removes the limit of the program at `path`. A policy that is already
/// gone counts as removed.
pub fn unlimit(path: &str) -> Result<(), String> {
    validate_path(path)?;
    #[cfg(windows)]
    {
        let name = policy_name(path);
        if ps::run(PS_REMOVE, &[(ENV_NAME, &name)])? {
            Ok(())
        } else {
            Err(format!(
                "Windows did not remove the upload limit for {path}. \
                 Cornwall must run as administrator to remove limits."
            ))
        }
    }
    #[cfg(not(windows))]
    {
        Err(NOT_SUPPORTED.into())
    }
}

/// Sets `limits` again. Call it at start, because Windows clears the
/// policies when it restarts. Policies of other Cornwall copies (with
/// another data folder) are left alone.
pub fn reapply(limits: &[SpeedLimit]) -> Result<(), String> {
    #[cfg(windows)]
    {
        let list = list_env(limits);
        if ps::run(PS_SET, &[(ENV_LIST, &list)])? {
            Ok(())
        } else {
            Err(
                "Windows did not accept the saved upload limits. Open the Block & Limit tab \
                 and set them again."
                    .into(),
            )
        }
    }
    #[cfg(not(windows))]
    {
        let _ = limits;
        Err(NOT_SUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r"C:\Program Files\Some App\app.exe";

    #[test]
    fn rates_must_be_64_kbit_to_10_gbit() {
        assert!(validate_rate(MIN_BPS).is_ok());
        assert!(validate_rate(1_000_000).is_ok());
        assert!(validate_rate(MAX_BPS).is_ok());
        assert!(validate_rate(0).is_err());
        assert!(validate_rate(MIN_BPS - 1).is_err());
        assert!(validate_rate(MAX_BPS + 1)
            .unwrap_err()
            .contains("64 kbit/s"));
    }

    /// A valid program path on this OS.
    #[cfg(target_os = "linux")]
    const NATIVE: &str = "/usr/bin/app";
    #[cfg(not(target_os = "linux"))]
    const NATIVE: &str = APP;

    #[test]
    fn paths_are_checked_like_blocks() {
        assert!(validate_path(NATIVE).is_ok());
        let e = validate_path("app.exe").unwrap_err();
        assert!(e.starts_with("Cornwall cannot limit"), "{e}");
        assert!(validate_path(r#"C:\a"b.exe"#).is_err());
    }

    #[test]
    fn policy_name_is_stable_short_and_ignores_case() {
        let n = policy_name(APP);
        assert!(n.starts_with("Cornwall limit "));
        assert_eq!(n.len(), NAME_PREFIX.len() + 16);
        assert_eq!(n, policy_name(&APP.to_uppercase()));
        assert_ne!(n, policy_name(r"C:\other.exe"));
        // Pinned, so a change of the hash (which would orphan policies)
        // breaks this test.
        assert_eq!(policy_name(r"c:\a.exe"), policy_name(r"C:\A.EXE"));
        // Non-ASCII letters keep their case, as in SQLite NOCASE.
        assert_ne!(policy_name("C:\\Ü\\a.exe"), policy_name("C:\\ü\\a.exe"));
        assert_eq!(policy_name(""), "Cornwall limit cbf29ce484222325");
    }

    #[test]
    fn list_env_has_one_tab_separated_line_per_limit() {
        let limits = [
            SpeedLimit {
                path: APP.into(),
                up_bps: 1_000_000,
                created: 0,
            },
            SpeedLimit {
                path: r"D:\b.exe".into(),
                up_bps: 64_000,
                created: 0,
            },
        ];
        let env = list_env(&limits);
        let lines: Vec<&str> = env.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            format!("{}\t1000000\t{APP}", policy_name(APP)).as_str()
        );
        assert!(lines[1].ends_with("\t64000\tD:\\b.exe"));
        assert_eq!(list_env(&[]), "");
    }

    #[test]
    fn bad_input_is_rejected_before_any_powershell_call() {
        assert!(limit("app.exe", 1_000_000, 0)
            .unwrap_err()
            .contains("full path"));
        assert!(limit(NATIVE, 1, 0).unwrap_err().contains("64 kbit/s"));
        assert!(unlimit("a.bat").unwrap_err().contains("full path"));
    }

    #[cfg(not(windows))]
    #[test]
    fn other_platforms_say_not_supported() {
        assert!(limit(NATIVE, 1_000_000, 0)
            .unwrap_err()
            .contains("not supported"));
        assert!(unlimit(NATIVE).unwrap_err().contains("not supported"));
    }
}
