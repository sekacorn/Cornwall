//! Scans the local network and prints the devices.
//!
//! Run: `cargo run -p cornwall-core --example scan` (quick scan)
//! or `cargo run -p cornwall-core --example scan -- --deep` (deep scan).
//! Scan only networks you own or have permission to scan.

use cornwall_core::engine::Engine;

fn main() {
    let deep = std::env::args().any(|a| a == "--deep");
    let dir = std::env::var_os("CORNWALL_DATA_DIR")
        .map(Into::into)
        .unwrap_or_else(|| std::env::temp_dir().join("cornwall-watch"));
    let engine = match Engine::start(&dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    match cornwall_core::devices::local_ipv4() {
        Ok(ip) => println!("This computer: {ip}"),
        Err(e) => println!("This computer: unknown ({e})"),
    }
    println!("{} scan ...", if deep { "Deep" } else { "Quick" });
    let devices = match engine.scan_devices(deep) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    println!("{} device(s):", devices.len());
    for d in &devices {
        let mut tags = Vec::new();
        if d.is_new {
            tags.push("new");
        }
        if d.randomized_mac {
            tags.push("private address");
        }
        println!(
            "  {:<15}  {}  {:<20}  {}",
            d.ip,
            d.mac,
            d.custom_name.as_deref().unwrap_or(""),
            tags.join(", ")
        );
    }
}
