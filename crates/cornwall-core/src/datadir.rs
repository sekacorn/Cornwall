//! Where Cornwall keeps its data.
//!
//! Cornwall is portable: its data goes into `cornwall-data/` next to the
//! executable, so it moves with it (for example on a USB stick). When that
//! folder cannot be written (a read-only drive, or `C:\Program Files`
//! without admin rights), the data goes into the data folder of the OS.

use std::path::{Path, PathBuf};

/// Name of the data folder next to the executable.
pub const PORTABLE_DIR: &str = "cornwall-data";

/// `true` if Cornwall can create `dir` and write a file in it.
pub fn is_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".cornwall-write-test-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Chooses the data folder: `<exe_dir>/cornwall-data` if it is writable,
/// else `os_dir` (the OS data folder for this app) if it is writable.
pub fn choose(exe_dir: Option<&Path>, os_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = exe_dir.map(|d| d.join(PORTABLE_DIR)) {
        if is_writable(&dir) {
            return Ok(dir);
        }
    }
    match os_dir {
        Some(dir) if is_writable(&dir) => Ok(dir),
        Some(dir) => Err(format!(
            "Cornwall cannot write its data. It tried the folder next to the program and \
             {}. Move Cornwall to a folder that you can write to.",
            dir.display()
        )),
        None => Err(
            "Cornwall cannot write its data. Move Cornwall to a folder that you \
             can write to."
                .into(),
        ),
    }
}

/// The folder of the running executable.
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("cornwall-datadir-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn portable_folder_wins_when_writable() {
        let exe = temp("exe");
        let os = temp("os");
        assert_eq!(
            choose(Some(&exe), Some(os.clone())).unwrap(),
            exe.join(PORTABLE_DIR)
        );
        assert!(!os.exists(), "the OS folder must not be created");
        let _ = std::fs::remove_dir_all(&exe);
    }

    #[test]
    fn os_folder_is_used_when_the_portable_one_cannot_be_written() {
        // A file where the exe folder should be: nothing can be created in it.
        let blocker = temp("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let os = temp("os2");
        assert_eq!(choose(Some(&blocker), Some(os.clone())).unwrap(), os);
        let _ = std::fs::remove_file(&blocker);
        let _ = std::fs::remove_dir_all(&os);
    }

    #[test]
    fn no_writable_folder_is_a_clear_error() {
        let blocker = temp("blocker2");
        std::fs::write(&blocker, b"x").unwrap();
        let err = choose(Some(&blocker), Some(blocker.join("os"))).unwrap_err();
        assert!(err.contains("cannot write"), "{err}");
        assert!(choose(None, None).is_err());
        let _ = std::fs::remove_file(&blocker);
    }
}
