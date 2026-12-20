//! Cornwall engine: traffic sampling, storage, LAN devices and firewall rules.
//!
//! This crate has no Tauri dependency. OS-specific code lives in `backend`,
//! `firewall` (Windows), `linuxctl` (Linux) and `oscmd` (paths of the system
//! tools).

pub mod alerts;
pub mod backend;
pub mod cleanup;
pub mod datadir;
pub mod devices;
pub mod engine;
pub mod firewall;
pub mod linuxctl;
pub mod lookup;
pub mod model;
mod oscmd;
pub mod parsers;
pub mod shaping;
pub mod store;
pub mod vendors;
