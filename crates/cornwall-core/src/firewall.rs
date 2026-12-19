//! Windows Firewall block rules.
//!
//! Phase 5 adds `block`, `unblock` and `list`. Until then `unblock` reports
//! that it is not available, so the engine keeps expired blocks in the list
//! and tries again later.

/// Removes the block rules for `path`.
pub fn unblock(_path: &str) -> Result<(), String> {
    Err("Blocking apps is not available in this version.".into())
}
