//! Adds, removes and lists Cornwall firewall blocks (Windows, admin).
//!
//! Run:
//! - `cargo run -p cornwall-core --example block -- add "C:\path\app.exe" [minutes]`
//! - `cargo run -p cornwall-core --example block -- remove "C:\path\app.exe"`
//! - `cargo run -p cornwall-core --example block -- list`

use cornwall_core::engine::Engine;

fn usage() -> ! {
    eprintln!("Usage: block add <path> [minutes] | block remove <path> | block list");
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
            let minutes = match args.get(2).map(|m| m.parse::<u32>()) {
                None => None,
                Some(Ok(m)) => Some(m),
                Some(Err(_)) => usage(),
            };
            engine.block_app(path, minutes).map(|r| {
                let until = r.expires.map_or("permanent".to_string(), |t| {
                    format!("ends at unix time {t}")
                });
                println!("Blocked {} ({until}).", r.path);
            })
        }
        Some("remove") => {
            let path = args.get(1).unwrap_or_else(|| usage());
            engine
                .unblock_app(path)
                .map(|()| println!("Unblocked {path}."))
        }
        Some("list") => engine.list_blocks().map(|blocks| {
            if blocks.is_empty() {
                println!("No blocks.");
            }
            for b in blocks {
                let until = b.expires.map_or("permanent".to_string(), |t| {
                    format!("ends at unix time {t}")
                });
                println!("{}  ({until})", b.path);
            }
        }),
        _ => usage(),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
