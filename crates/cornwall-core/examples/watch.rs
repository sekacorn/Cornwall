//! Prints the top 10 apps by speed every second.
//!
//! Run: `cargo run -p cornwall-core --example watch`
//! Stop with Ctrl+C. Data goes to a temporary folder, or to the folder in
//! the `CORNWALL_DATA_DIR` environment variable.

use std::time::Duration;

use cornwall_core::engine::Engine;

fn speed(bytes_per_sec: u64) -> String {
    let bits = bytes_per_sec as f64 * 8.0;
    match bits {
        b if b >= 1e9 => format!("{:.1} Gbit/s", b / 1e9),
        b if b >= 1e6 => format!("{:.1} Mbit/s", b / 1e6),
        b if b >= 1e3 => format!("{:.1} kbit/s", b / 1e3),
        b => format!("{b:.0} bit/s"),
    }
}

fn size(bytes: u64) -> String {
    let b = bytes as f64;
    match b {
        b if b >= 1e9 => format!("{:.1} GB", b / 1e9),
        b if b >= 1e6 => format!("{:.1} MB", b / 1e6),
        b if b >= 1e3 => format!("{:.1} KB", b / 1e3),
        b => format!("{b:.0} B"),
    }
}

fn main() {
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

    let caps = engine.capabilities();
    println!("Cornwall watch. Data folder: {}", dir.display());
    println!(
        "platform={} elevated={} per_app_traffic={} firewall={} shaping={}",
        caps.platform, caps.elevated, caps.per_app_traffic, caps.firewall, caps.shaping
    );
    for n in &caps.notes {
        println!("note: {n}");
    }

    // Poll faster than the 1 s sampler and print each tick once.
    let mut last_seq = 0u64;
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let s = engine.snapshot();
        if s.seq == last_seq {
            continue;
        }
        if last_seq != 0 && s.seq != last_seq + 1 {
            println!("\n(skipped {} tick(s))", s.seq - last_seq - 1);
        }
        last_seq = s.seq;
        println!(
            "\n== tick {:>5}  total  down {:>12}  up {:>12}",
            s.seq,
            speed(s.rx_bps),
            speed(s.tx_bps)
        );
        if s.apps.is_empty() {
            println!("   (no per-app traffic)");
        }
        for a in s.apps.iter().take(10) {
            println!(
                "{:>7}  {:<28.28}  down {:>12}  up {:>12}  total {:>9}",
                a.pid,
                a.name,
                speed(a.rx_bps),
                speed(a.tx_bps),
                size(a.rx_total + a.tx_total)
            );
        }
    }
}
