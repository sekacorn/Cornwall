// Hide the console window in Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleanup;
mod commands;

use std::sync::Arc;
use std::time::Duration;

use commands::AppState;
use cornwall_core::datadir;
use cornwall_core::engine::Engine;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager, RunEvent, WindowEvent};
use tauri_plugin_notification::NotificationExt;

const MAIN_WINDOW: &str = "main";
/// How often waiting alerts are shown. The engine applies the rate limits.
const ALERT_POLL: Duration = Duration::from_secs(5);

/// Opens the data folder (next to the exe, else the OS data folder) and
/// starts the engine. An error is kept for the UI; the app still opens.
fn start_engine(app: &App) -> AppState {
    let os_dir = app.path().app_data_dir().ok();
    let engine = datadir::choose(datadir::exe_dir().as_deref(), os_dir)
        .and_then(|dir| Engine::start(&dir))
        .map(Arc::new);
    if let Err(e) = &engine {
        eprintln!("{e}");
    }
    AppState(engine)
}

/// Shows the engine's alerts as system notifications, on its own thread.
/// The thread ends with the process.
fn start_alerts(app: &App, engine: Arc<Engine>) {
    let handle = app.handle().clone();
    let spawned = std::thread::Builder::new()
        .name("cornwall-alerts".into())
        .spawn(move || loop {
            std::thread::sleep(ALERT_POLL);
            for alert in engine.take_alerts() {
                let shown = handle
                    .notification()
                    .builder()
                    .title(&alert.title)
                    .body(&alert.body)
                    .show();
                if let Err(e) = shown {
                    eprintln!("Cornwall could not show a notification: {e}");
                }
            }
        });
    if let Err(e) = spawned {
        eprintln!("Cornwall could not start its alert thread: {e}");
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(MAIN_WINDOW) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// On Linux the tray icon needs the appindicator library, which Tauri
/// loads when the icon is made. Without it Tauri panics, and the release
/// build aborts on a panic, so look for the library first.
#[cfg(target_os = "linux")]
fn tray_library_present() -> bool {
    const NAMES: [&std::ffi::CStr; 4] = [
        c"libayatana-appindicator3.so.1",
        c"libayatana-appindicator3.so",
        c"libappindicator3.so.1",
        c"libappindicator3.so",
    ];
    NAMES.iter().any(|name| {
        // SAFETY: `name` is a NUL-terminated string. A handle that dlopen
        // returns is closed again at once; the library stays loadable.
        unsafe {
            let handle = libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
            if handle.is_null() {
                false
            } else {
                libc::dlclose(handle);
                true
            }
        }
    })
}

/// Windows and macOS have the tray built in.
#[cfg(not(target_os = "linux"))]
fn tray_library_present() -> bool {
    true
}

/// Tray icon with Show and Quit. A left click on the icon shows the window.
fn build_tray(app: &App) -> tauri::Result<()> {
    let show = MenuItemBuilder::with_id("show", "Show Cornwall").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "Quit").build(app)?;
    let menu = MenuBuilder::new(app).items(&[&show, &quit]).build()?;
    let mut tray = TrayIconBuilder::with_id("main")
        .tooltip("Cornwall")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

fn main() {
    // The root helper for blocks and upload limits on Linux. It has no
    // window: it only talks to the Cornwall that started it.
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some(cornwall_core::linuxctl::HELPER_ARG) {
        std::process::exit(cornwall_core::linuxctl::run_helper());
    }
    // The root part of `--cleanup` on Linux, started with pkexec.
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some(cornwall_core::linuxctl::CLEANUP_SYSTEM_ARG) {
        std::process::exit(cornwall_core::linuxctl::cleanup_system());
    }
    if std::env::args().nth(1).as_deref() == Some(cleanup::ARG) {
        std::process::exit(cleanup::run());
    }

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let state = start_engine(app);
            if let Ok(engine) = &state.0 {
                start_alerts(app, Arc::clone(engine));
            }
            app.manage(state);
            // Without a tray, closing the window would hide Cornwall with no
            // way back, so a tray error is reported but the app still runs.
            if !tray_library_present() {
                eprintln!(
                    "Cornwall has no tray icon, because the library \
                     libayatana-appindicator3 is not installed."
                );
            } else if let Err(e) = build_tray(app) {
                eprintln!("Cornwall could not add its tray icon: {e}");
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window hides it to the tray; Quit in the tray exits.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.app_handle().tray_by_id("main").is_some() {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::snapshot,
            commands::connections,
            commands::scan_devices,
            commands::known_devices,
            commands::rename_device,
            commands::history,
            commands::top_apps,
            commands::plan_status,
            commands::set_plan,
            commands::block_app,
            commands::unblock_app,
            commands::list_blocks,
            commands::data_dir,
            commands::own_exe,
            commands::limit_app,
            commands::unlimit_app,
            commands::list_limits,
            commands::remove_all_rules,
            commands::lookup_settings,
            commands::set_lookup_settings,
            commands::geoip_status,
            commands::choose_geoip,
            commands::remove_geoip,
            commands::vendor_status,
            commands::choose_vendors,
            commands::remove_vendors,
            commands::alert_settings,
            commands::set_alert_settings,
            commands::relaunch_as_admin,
        ])
        .build(tauri::generate_context!());

    let app = match app {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Cornwall could not start: {e}");
            std::process::exit(1);
        }
    };
    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            // Save the current minute before the process ends.
            if let Ok(engine) = &handle.state::<AppState>().0 {
                engine.shutdown();
            }
        }
    });
}
