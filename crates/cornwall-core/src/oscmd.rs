//! Runs the system tools that Cornwall uses (`arp`, `netsh`, `powershell`).
//!
//! - The tool is started from its absolute path. A bare name would also be
//!   looked for next to Cornwall.exe and in the current folder, so a file
//!   with the same name there could run, with administrator rights.
//! - On Windows the tool gets no console window. The release build has no
//!   console, so without this flag every call would flash a window.
//! - Arguments go through `Command::args`. No shell is used.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// `%SystemRoot%\System32\<exe>`.
#[cfg(windows)]
pub(crate) fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join(exe)
}

/// Runs `program` with `args` and waits. Output is captured. The error text
/// is safe to show to the user.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn run(program: &PathBuf, args: &[String]) -> Result<Output, String> {
    run_env(program, args, &[])
}

#[cfg_attr(not(windows), allow(dead_code))]
/// [`run`] with extra environment variables. Values given this way are
/// data for the tool and are never parsed as part of a command line.
pub(crate) fn run_env(
    program: &PathBuf,
    args: &[String],
    env: &[(&str, &str)],
) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// CREATE_NO_WINDOW
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
        .map_err(|e| format!("Cornwall could not run {}: {e}", program.display()))
}
