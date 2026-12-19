//! Per-OS traffic backends behind one trait.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
