//! `Cornwall --cleanup`: removes every rule that Cornwall made and prints
//! what it removed. It opens no window.
//!
//! On Windows, run it from an administrator terminal. On Linux, pkexec
//! asks for the password. It also empties the list of blocks and limits
//! in Cornwall's data folders, so Cornwall does not set them again.

use std::io::Write;
use std::path::PathBuf;

use cornwall_core::{cleanup, datadir, engine};

/// The app identifier in tauri.conf.json. Tauri keeps the OS data folder
/// at `<data folder of the OS>/<identifier>`.
const IDENTIFIER: &str = "io.github.sekacorn.cornwall";

pub const ARG: &str = "--cleanup";

/// Runs the clean-up. Returns the exit code.
pub fn run() -> i32 {
    let mut out = output();
    let _ = writeln!(out, "Cornwall clean-up");
    let mut code = 0;
    match cleanup::remove_system_rules() {
        Ok(removed) if removed.is_empty() => {
            let _ = writeln!(out, "No Cornwall rules were found on this computer.");
        }
        Ok(removed) => {
            let _ = writeln!(out, "Removed:");
            for line in removed {
                let _ = writeln!(out, "  {line}");
            }
        }
        Err(e) => {
            let _ = writeln!(out, "Error: {e}");
            code = 1;
        }
    }
    if code == 0 {
        let home = match store_user() {
            StoreUser::Same => None,
            StoreUser::Dropped(home) => Some(home),
            StoreUser::Skip(why) => {
                let _ = writeln!(out, "{why}");
                let _ = out.flush();
                return code;
            }
        };
        for result in cleanup::clear_saved_rules(&databases(home)) {
            match result {
                Ok(line) => {
                    let _ = writeln!(out, "  {line}");
                }
                Err(e) => {
                    let _ = writeln!(out, "Error: {e}");
                    code = 1;
                }
            }
        }
    }
    let _ = out.flush();
    code
}

/// Who empties the saved list.
enum StoreUser {
    /// This process, as it is.
    Same,
    /// The sudo user: this process gave up root. The path is that user's
    /// home folder.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Dropped(PathBuf),
    /// Nobody. The text says why and what to do.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Skip(String),
}

/// As root on Linux, opening the user's database would leave files of
/// root in the user's data folder. So, after all root work is done, the
/// process becomes the user in `SUDO_UID`. It cannot become root again.
fn store_user() -> StoreUser {
    #[cfg(target_os = "linux")]
    {
        use cornwall_core::linuxctl::{client, parse_owner_uid};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return StoreUser::Same;
        }
        let skip = StoreUser::Skip(
            "Cornwall's list of blocks and limits did not change, because the clean-up runs \
             as root and not through sudo. To empty the list, run `Cornwall --cleanup` as \
             your own user, or click Remove all Cornwall rules in Settings."
                .into(),
        );
        let Ok(uid) = parse_owner_uid(std::env::var("SUDO_UID").ok().as_deref()) else {
            return skip;
        };
        let Some(user) = client::user_entry(uid).filter(|_| uid != 0) else {
            return skip;
        };
        match drop_root(uid, user.gid) {
            Ok(()) => StoreUser::Dropped(user.home),
            Err(e) => StoreUser::Skip(format!(
                "Cornwall's list of blocks and limits did not change: {e}"
            )),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        StoreUser::Same
    }
}

/// Gives up root for good: groups, then group, then user. Checks that
/// root cannot come back.
#[cfg(target_os = "linux")]
fn drop_root(uid: u32, gid: u32) -> Result<(), String> {
    // SAFETY: these calls take plain numbers and a pointer to one gid
    // that lives for the call.
    unsafe {
        if libc::setgroups(1, &gid) != 0 {
            return Err("Cornwall could not set the groups of the sudo user.".into());
        }
        if libc::setgid(gid) != 0 {
            return Err("Cornwall could not set the group of the sudo user.".into());
        }
        if libc::setuid(uid) != 0 {
            return Err("Cornwall could not become the sudo user.".into());
        }
        if libc::getuid() != uid
            || libc::geteuid() != uid
            || libc::getegid() != gid
            || libc::setuid(0) == 0
        {
            return Err("Cornwall could not give up root rights.".into());
        }
    }
    Ok(())
}

/// The databases that Cornwall can use: next to the program, and in the
/// data folder of the OS. `home`: the home folder of the sudo user, whose
/// data folder is used in place of the one from the environment (sudo
/// changes HOME and removes XDG_DATA_HOME).
fn databases(home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = datadir::exe_dir() {
        dirs.push(d.join(datadir::PORTABLE_DIR));
    }
    let os_dir = match home {
        Some(h) => Some(h.join(".local/share").join(IDENTIFIER)),
        None => os_data_dir(),
    };
    if let Some(d) = os_dir {
        dirs.push(d);
    }
    dirs.dedup();
    dirs.into_iter().map(|d| d.join(engine::DB_FILE)).collect()
}

/// The data folder of the OS for Cornwall, as Tauri chooses it.
fn os_data_dir() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    };
    base.map(|b| b.join(IDENTIFIER))
}

/// Where the text goes. A Windows release build has no console of its
/// own, so it writes to the console of the terminal that started it.
fn output() -> Box<dyn Write> {
    #[cfg(all(windows, not(debug_assertions)))]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(process_id: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        // SAFETY: AttachConsole takes a plain number and has no other
        // preconditions. It fails if there is no parent console.
        if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } != 0 {
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open("CONOUT$") {
                return Box::new(f);
            }
        }
    }
    Box::new(std::io::stdout())
}
