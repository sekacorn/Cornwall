//! The GUI side: starts the root helper and sends it the rules.
//!
//! The helper is this same program with `--helper`. Without root rights,
//! pkexec starts it, and the desktop asks for the password. In an AppImage,
//! the program is the `.AppImage` file, because root cannot read the
//! AppImage's private mount.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::helper::find_tool;
use super::{encode_apply, owner_when_root, parse_reply, Rule, CLEANUP_SYSTEM_ARG, HELPER_ARG};

/// Longest wait for the first answer: the user types the password.
const FIRST_WAIT: Duration = Duration::from_secs(300);
/// Longest wait for a later answer.
const WAIT: Duration = Duration::from_secs(60);

/// Why an `apply` failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    /// The helper is running and did not accept the rules. The old rules
    /// are still in effect.
    Rejected(String),
    /// The helper is gone (or never started). No rule is in effect.
    Stopped(String),
}

impl ApplyError {
    pub fn text(&self) -> &str {
        match self {
            ApplyError::Rejected(t) | ApplyError::Stopped(t) => t,
        }
    }
}

/// Checks that this computer has what blocks and limits need. The error
/// text tells the user what is missing.
pub fn available() -> Result<(), String> {
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
        return Err(
            "Blocking apps and upload limits on Linux need cgroup v2, which this \
             system does not use."
                .into(),
        );
    }
    if find_tool("nft").is_none() {
        return Err(
            "Blocking apps and upload limits on Linux need the nft program. \
             Install the package nftables, then restart Cornwall."
                .into(),
        );
    }
    if find_tool("tc").is_none() {
        return Err(
            "Blocking apps and upload limits on Linux need the tc program. \
             Install the package iproute2, then restart Cornwall."
                .into(),
        );
    }
    if !crate::backend::is_root() && find_tool("pkexec").is_none() {
        return Err(
            "Blocking apps and upload limits on Linux need pkexec to ask for your \
             password. Install the package polkit (or pkexec), then restart Cornwall."
                .into(),
        );
    }
    Ok(())
}

/// The user whose programs the rules change. Without root, the user who
/// runs Cornwall (pkexec gives the helper this user). As root, see
/// [`owner_when_root`].
pub fn rules_owner_uid() -> u32 {
    if crate::backend::is_root() {
        owner_when_root(
            std::env::var("SUDO_UID").ok().as_deref(),
            std::env::var("PKEXEC_UID").ok().as_deref(),
        )
    } else {
        // SAFETY: getuid has no preconditions and cannot fail.
        unsafe { libc::getuid() }
    }
}

/// A user account, from the system's user database.
pub struct UserEntry {
    pub name: String,
    pub gid: u32,
    pub home: PathBuf,
}

/// The account of `uid`, or `None` if the system does not know it.
pub fn user_entry(uid: u32) -> Option<UserEntry> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: passwd is a plain C struct; all zero is a valid value.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer points to memory that lives for the call, and
    // buf.len() is the size of buf.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() || pwd.pw_dir.is_null() {
        return None;
    }
    // SAFETY: on success, pw_name and pw_dir point to NUL-terminated
    // strings in buf, which is still alive.
    let (name, dir) = unsafe { (CStr::from_ptr(pwd.pw_name), CStr::from_ptr(pwd.pw_dir)) };
    Some(UserEntry {
        name: name.to_string_lossy().into_owned(),
        gid: pwd.pw_gid,
        home: PathBuf::from(OsStr::from_bytes(dir.to_bytes())),
    })
}

/// The name of `uid` for the UI, or "user <uid>".
pub fn owner_name(uid: u32) -> String {
    user_entry(uid)
        .map(|u| u.name)
        .unwrap_or_else(|| format!("user {uid}"))
}

/// The program to start as the helper.
fn helper_program() -> Result<PathBuf, String> {
    if let Some(appimage) = std::env::var_os("APPIMAGE").map(PathBuf::from) {
        if appimage.is_file() {
            return Ok(appimage);
        }
    }
    std::env::current_exe().map_err(|e| format!("Cornwall could not find its own program: {e}"))
}

pub struct Client {
    /// Always `Some` until the client is dropped.
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    /// The end of the helper's (or pkexec's) error output.
    stderr: Arc<Mutex<String>>,
    answered: bool,
}

impl Client {
    /// Starts the helper. It waits for the first command, so the password
    /// dialog shows while [`Client::apply`] waits.
    pub fn start() -> Result<Self, String> {
        available()?;
        let program = helper_program()?;
        let mut cmd = if crate::backend::is_root() {
            // pkexec sets PKEXEC_UID. Without pkexec, Cornwall itself runs
            // as root and chooses the user: see rules_owner_uid.
            let mut c = Command::new(&program);
            c.env("PKEXEC_UID", rules_owner_uid().to_string());
            c
        } else {
            let pkexec = find_tool("pkexec").ok_or("pkexec is missing.")?;
            let mut c = Command::new(pkexec);
            c.arg(&program);
            c
        };
        let mut child = cmd
            .arg(HELPER_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Cornwall could not start its helper: {e}"))?;

        let stdin = child.stdin.take();
        let (tx, lines) = mpsc::channel();
        if let Some(out) = child.stdout.take() {
            let spawned = std::thread::Builder::new()
                .name("cornwall-helper-out".into())
                .spawn(move || {
                    for line in BufReader::new(out).lines().map_while(Result::ok) {
                        if tx.send(line).is_err() {
                            return;
                        }
                    }
                });
            if let Err(e) = spawned {
                let _ = child.kill();
                return Err(format!("Cornwall could not start a thread: {e}"));
            }
        }
        let stderr = Arc::new(Mutex::new(String::new()));
        if let Some(mut err) = child.stderr.take() {
            let keep = Arc::clone(&stderr);
            let _ = std::thread::Builder::new()
                .name("cornwall-helper-err".into())
                .spawn(move || {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = err.read(&mut buf) {
                        if n == 0 {
                            return;
                        }
                        let mut s = keep.lock().unwrap_or_else(|e| e.into_inner());
                        s.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if s.len() > 2000 {
                            let cut = s.len() - 1000;
                            let cut = (cut..s.len())
                                .find(|&i| s.is_char_boundary(i))
                                .unwrap_or(s.len());
                            s.replace_range(..cut, "");
                        }
                    }
                });
        }
        Ok(Self {
            child: Some(child),
            stdin,
            lines,
            stderr,
            answered: false,
        })
    }

    /// Closes stdin, so the helper removes its rules and ends, and waits up
    /// to `limit` for that. Returns true if it ended.
    pub fn stop(mut self, limit: Duration) -> bool {
        drop(self.stdin.take());
        self.child
            .as_mut()
            .is_some_and(|c| wait_code(c, limit).is_some() || matches!(c.try_wait(), Ok(Some(_))))
    }

    /// The helper is still running.
    pub fn alive(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    /// Sends the full list of rules and waits for the answer.
    pub fn apply(&mut self, rules: &[Rule]) -> Result<(), ApplyError> {
        let msg = encode_apply(rules);
        let sent = match self.stdin.as_mut() {
            Some(s) => s.write_all(msg.as_bytes()).and_then(|()| s.flush()),
            None => Err(std::io::ErrorKind::BrokenPipe.into()),
        };
        if sent.is_err() {
            // The helper can end at once with an error line (for example,
            // nft is missing). Show that line, not only the exit code.
            if let Ok(line) = self.lines.recv_timeout(Duration::from_secs(2)) {
                if let Some(Err(e)) = parse_reply(&line) {
                    return Err(ApplyError::Stopped(e));
                }
            }
            return Err(ApplyError::Stopped(self.stop_reason()));
        }
        let wait = if self.answered { WAIT } else { FIRST_WAIT };
        match self.lines.recv_timeout(wait) {
            Ok(line) => {
                self.answered = true;
                match parse_reply(&line) {
                    Some(Ok(())) => Ok(()),
                    Some(Err(e)) => Err(if self.alive() {
                        ApplyError::Rejected(e)
                    } else {
                        ApplyError::Stopped(e)
                    }),
                    None => Err(ApplyError::Rejected(
                        "The Cornwall helper gave an answer that Cornwall does not know.".into(),
                    )),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(c) = self.child.as_mut() {
                    let _ = c.kill();
                }
                Err(ApplyError::Stopped(
                    "The Cornwall helper did not answer in time, so Cornwall stopped it.".into(),
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(ApplyError::Stopped(self.stop_reason()))
            }
        }
    }

    /// Why the helper ended, in words for the user.
    fn stop_reason(&mut self) -> String {
        let code = self
            .child
            .as_mut()
            .and_then(|c| wait_code(c, Duration::from_secs(2)));
        let detail = self
            .stderr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string());
        let base = match code {
            // pkexec: the dialog was closed, or the password was wrong.
            Some(126) => "Cornwall did not get the password, so it cannot block or limit \
                 apps. Try again to see the password dialog."
                .to_string(),
            Some(127) => "Cornwall did not get the rights to block or limit apps.".to_string(),
            Some(c) => format!("The Cornwall helper stopped (exit code {c})."),
            None => "The Cornwall helper stopped.".to_string(),
        };
        match detail {
            Some(d) => format!("{base} Details: {d}"),
            None => base,
        }
    }
}

/// Runs `Cornwall --cleanup-system` as root (pkexec asks for the
/// password) and returns what it removed, one item per line.
pub fn cleanup_system() -> Result<Vec<String>, String> {
    let program = helper_program()?;
    let mut cmd = if crate::backend::is_root() {
        Command::new(&program)
    } else {
        let pkexec = find_tool("pkexec").ok_or(
            "Cornwall needs pkexec to remove its rules. Install the package polkit (or pkexec).",
        )?;
        let mut c = Command::new(pkexec);
        c.arg(&program);
        c
    };
    let out = cmd
        .arg(CLEANUP_SYSTEM_ARG)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Cornwall could not start its clean-up: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect());
    }
    let detail = String::from_utf8_lossy(&out.stderr)
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| format!(" Details: {}", l.trim()))
        .unwrap_or_default();
    Err(match out.status.code() {
        Some(126) | Some(127) => {
            format!("Cornwall did not get the password, so it removed no rules.{detail}")
        }
        Some(c) => format!("The Cornwall clean-up stopped (exit code {c}).{detail}"),
        None => format!("The Cornwall clean-up stopped.{detail}"),
    })
}

/// The exit code, if the process ends within `limit`.
fn wait_code(child: &mut Child, limit: Duration) -> Option<i32> {
    let step = Duration::from_millis(50);
    let mut waited = Duration::ZERO;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return status.code();
        }
        if waited >= limit {
            return None;
        }
        std::thread::sleep(step);
        waited += step;
    }
}

impl Drop for Client {
    /// Closing stdin tells the helper to remove its rules and end. A
    /// thread waits for it, so no zombie process stays.
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = std::thread::Builder::new()
                .name("cornwall-helper-wait".into())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }
}
