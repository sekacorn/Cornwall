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

/// The folder of the program file that the user started. For a Linux
/// AppImage this is the folder of the `.AppImage` file: the executable
/// itself runs from a read-only mount in `/tmp`, and the AppImage runtime
/// gives the path of the file in the `APPIMAGE` environment variable.
pub fn exe_dir() -> Option<PathBuf> {
    let appimage = if cfg!(target_os = "linux") {
        std::env::var_os("APPIMAGE")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
    } else {
        None
    };
    program_dir(appimage, std::env::current_exe().ok())
}

/// The folder of `appimage` if it is an absolute path, else of `exe`.
pub fn program_dir(appimage: Option<PathBuf>, exe: Option<PathBuf>) -> Option<PathBuf> {
    appimage
        .filter(|p| p.is_absolute())
        .or(exe)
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
    fn an_appimage_keeps_its_data_next_to_the_appimage_file() {
        // Absolute on every OS, so the test runs on Windows CI too.
        let root = std::env::temp_dir();
        let mount = root.join(".mount_CornwaXYZ").join("usr").join("bin");
        let exe = Some(mount.join("Cornwall"));
        let apps = root.join("Apps");
        assert_eq!(
            program_dir(Some(apps.join("Cornwall.AppImage")), exe.clone()),
            Some(apps)
        );
        // Without APPIMAGE, or with a relative value, the executable counts.
        assert_eq!(program_dir(None, exe.clone()), Some(mount.clone()));
        assert_eq!(
            program_dir(Some(PathBuf::from("Cornwall.AppImage")), exe),
            Some(mount)
        );
        assert_eq!(program_dir(None, None), None);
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
