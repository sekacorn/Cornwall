//! Adds, removes and lists Cornwall upload limits (Windows, admin).
//!
//! Run:
//! - `cargo run -p cornwall-core --example limit -- add "C:\path\app.exe" <bits per second>`
//! - `cargo run -p cornwall-core --example limit -- remove "C:\path\app.exe"`
//! - `cargo run -p cornwall-core --example limit -- list`
//!
//! The engine turns the saved limits on again at start, so `list` also
//! shows whether that worked.

use cornwall_core::engine::Engine;

fn usage() -> ! {
    eprintln!("Usage: limit add <path> <bps> | limit remove <path> | limit list");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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

    let result = match args.first().map(String::as_str) {
        Some("add") => {
            let path = args.get(1).unwrap_or_else(|| usage());
            let bps = args
                .get(2)
                .and_then(|b| b.parse::<u64>().ok())
                .unwrap_or_else(|| usage());
            engine
                .limit_app(path, bps)
                .map(|l| println!("Limited {} to {} bit/s.", l.path, l.up_bps))
        }
        Some("remove") => {
            let path = args.get(1).unwrap_or_else(|| usage());
            engine
                .unlimit_app(path)
                .map(|()| println!("Removed the limit of {path}."))
        }
        Some("list") => {
            // Give the start-up reapply thread time to finish.
            std::thread::sleep(std::time::Duration::from_secs(5));
            engine.list_limits().map(|list| {
                for l in &list.limits {
                    println!("{}\t{} bit/s", l.path, l.up_bps);
                }
                if list.limits.is_empty() {
                    println!("No limits.");
                }
                if let Some(e) = list.error {
                    println!("Start error: {e}");
                }
            })
        }
        _ => usage(),
    };
    engine.shutdown();
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
