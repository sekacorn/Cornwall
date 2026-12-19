//! Looks up the host name and the place of addresses.
//!
//! Run:
//! - `cargo run -p cornwall-core --example lookup -- 8.8.8.8 1.1.1.1`
//! - `cargo run -p cornwall-core --example lookup -- --geoip C:\path\file.mmdb 8.8.8.8`
//!
//! The host name lookup sends each address to the DNS server of this computer.

use std::net::IpAddr;
use std::path::PathBuf;

use cornwall_core::lookup::{is_public, reverse_dns, GeoDb};

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    let mut geo = None;
    if args.peek().map(String::as_str) == Some("--geoip") {
        args.next();
        let path = PathBuf::from(args.next().unwrap_or_default());
        match GeoDb::open(&path) {
            Ok(db) => {
                let s = db.status();
                println!("GeoIP: {:?}, built {:?}", s.database_type, s.built);
                geo = Some(db);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
    for a in args {
        let Ok(ip) = a.parse::<IpAddr>() else {
            eprintln!("{a}: not an IP address");
            continue;
        };
        let name = if is_public(ip) { reverse_dns(ip) } else { None };
        let place = geo.as_ref().and_then(|g| g.place(ip));
        println!("{ip}\tname={name:?}\tplace={place:?}");
    }
}
