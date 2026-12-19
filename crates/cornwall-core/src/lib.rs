//! Cornwall engine: traffic sampling, storage, LAN devices and firewall rules.
//!
//! This crate has no Tauri dependency. OS-specific code lives only in `backend`
//! and in `firewall` (Windows).

pub mod backend;
pub mod devices;
pub mod engine;
pub mod firewall;
pub mod model;
pub mod parsers;
pub mod store;
