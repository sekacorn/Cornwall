//! Tauri commands. Each one returns its error as a string for the UI.
//!
//! Slow commands (scans, netsh, database queries, the socket table) run on
//! a blocking thread, so the UI thread and the async runtime never wait.

use std::sync::Arc;

use cornwall_core::alerts::AlertSettings;
use cornwall_core::engine::Engine;
use cornwall_core::lookup::{GeoIpStatus, LookupSettings};
use cornwall_core::model::{
    AppUsage, BlockRule, Connection, DataPlan, DataPlanStatus, Device, LimitList, Snapshot,
    SpeedLimit, UsageBucket,
};
use cornwall_core::vendors::VendorStatus;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

/// The engine, or the reason it could not start. The app keeps running
/// without an engine, so the UI can show the reason.
pub struct AppState(pub Result<Arc<Engine>, String>);

impl AppState {
    fn engine(&self) -> Result<Arc<Engine>, String> {
        self.0.clone()
    }
}

/// Runs `f` with the engine on a blocking thread.
async fn blocking<T, F>(state: State<'_, AppState>, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&Engine) -> Result<T, String> + Send + 'static,
{
    let engine = state.engine()?;
    tauri::async_runtime::spawn_blocking(move || f(&engine))
        .await
        .map_err(|e| format!("Cornwall stopped a background task: {e}"))?
}

/// Live speeds and the last 5 minutes. Fast: it copies the live data.
#[tauri::command]
pub fn snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    Ok(state.engine()?.snapshot())
}

#[tauri::command]
pub async fn connections(state: State<'_, AppState>) -> Result<Vec<Connection>, String> {
    blocking(state, |e| e.connections()).await
}

#[tauri::command]
pub async fn scan_devices(state: State<'_, AppState>, deep: bool) -> Result<Vec<Device>, String> {
    blocking(state, move |e| e.scan_devices(deep)).await
}

#[tauri::command]
pub async fn known_devices(state: State<'_, AppState>) -> Result<Vec<Device>, String> {
    blocking(state, |e| e.known_devices()).await
}

#[tauri::command]
pub async fn rename_device(
    state: State<'_, AppState>,
    mac: String,
    name: String,
) -> Result<(), String> {
    blocking(state, move |e| e.rename_device(&mac, &name)).await
}

#[tauri::command]
pub async fn history(state: State<'_, AppState>, hours: u32) -> Result<Vec<UsageBucket>, String> {
    blocking(state, move |e| e.history(hours)).await
}

#[tauri::command]
pub async fn top_apps(state: State<'_, AppState>, hours: u32) -> Result<Vec<AppUsage>, String> {
    blocking(state, move |e| e.top_apps(hours)).await
}

#[tauri::command]
pub async fn plan_status(state: State<'_, AppState>) -> Result<DataPlanStatus, String> {
    blocking(state, |e| e.plan_status()).await
}

#[tauri::command]
pub async fn set_plan(
    state: State<'_, AppState>,
    plan: DataPlan,
) -> Result<DataPlanStatus, String> {
    blocking(state, move |e| e.set_plan(plan)).await
}

#[tauri::command]
pub async fn block_app(
    state: State<'_, AppState>,
    path: String,
    minutes: Option<u32>,
) -> Result<BlockRule, String> {
    blocking(state, move |e| e.block_app(&path, minutes)).await
}

#[tauri::command]
pub async fn unblock_app(state: State<'_, AppState>, path: String) -> Result<(), String> {
    blocking(state, move |e| e.unblock_app(&path)).await
}

#[tauri::command]
pub async fn list_blocks(state: State<'_, AppState>) -> Result<Vec<BlockRule>, String> {
    blocking(state, |e| e.list_blocks()).await
}

#[tauri::command]
pub async fn limit_app(
    state: State<'_, AppState>,
    path: String,
    up_bps: u64,
) -> Result<SpeedLimit, String> {
    blocking(state, move |e| e.limit_app(&path, up_bps)).await
}

#[tauri::command]
pub async fn unlimit_app(state: State<'_, AppState>, path: String) -> Result<(), String> {
    blocking(state, move |e| e.unlimit_app(&path)).await
}

#[tauri::command]
pub async fn list_limits(state: State<'_, AppState>) -> Result<LimitList, String> {
    blocking(state, |e| e.list_limits()).await
}

#[tauri::command]
pub async fn remove_all_rules(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    blocking(state, |e| e.remove_all_rules()).await
}

#[tauri::command]
pub fn lookup_settings(state: State<'_, AppState>) -> Result<LookupSettings, String> {
    Ok(state.engine()?.lookup_settings())
}

#[tauri::command]
pub async fn set_lookup_settings(
    state: State<'_, AppState>,
    settings: LookupSettings,
) -> Result<(), String> {
    blocking(state, move |e| e.set_lookup_settings(settings)).await
}

#[tauri::command]
pub fn geoip_status(state: State<'_, AppState>) -> Result<GeoIpStatus, String> {
    Ok(state.engine()?.geoip_status())
}

/// Shows a file dialog for a `.mmdb` file and imports it. `Ok(None)` if
/// the user closed the dialog without a file.
#[tauri::command]
pub async fn choose_geoip(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<GeoIpStatus>, String> {
    let engine = state.engine()?;
    tauri::async_runtime::spawn_blocking(move || {
        let picked = app
            .dialog()
            .file()
            .set_title("Choose a GeoIP database (.mmdb)")
            .add_filter("MaxMind DB", &["mmdb"])
            .blocking_pick_file();
        let Some(file) = picked else {
            return Ok(None);
        };
        let path = file
            .into_path()
            .map_err(|e| format!("Cornwall could not use the chosen file: {e}"))?;
        engine.import_geoip(&path).map(Some)
    })
    .await
    .map_err(|e| format!("Cornwall stopped a background task: {e}"))?
}

#[tauri::command]
pub fn vendor_status(state: State<'_, AppState>) -> Result<VendorStatus, String> {
    Ok(state.engine()?.vendor_status())
}

/// Shows a file dialog for IEEE listing files and adds them to the vendor
/// list. `Ok(None)` if the user closed the dialog without a file.
#[tauri::command]
pub async fn choose_vendors(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<VendorStatus>, String> {
    let engine = state.engine()?;
    tauri::async_runtime::spawn_blocking(move || {
        let picked = app
            .dialog()
            .file()
            .set_title("Choose IEEE MAC address listings (oui.csv, mam.csv, oui36.csv)")
            .add_filter("IEEE listing", &["csv", "txt"])
            .blocking_pick_files();
        let Some(files) = picked else {
            return Ok(None);
        };
        let paths = files
            .into_iter()
            .map(|f| {
                f.into_path()
                    .map_err(|e| format!("Cornwall could not use the chosen file: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        engine.import_vendors(&paths).map(Some)
    })
    .await
    .map_err(|e| format!("Cornwall stopped a background task: {e}"))?
}

#[tauri::command]
pub async fn remove_vendors(state: State<'_, AppState>) -> Result<(), String> {
    blocking(state, |e| e.remove_vendors()).await
}

#[tauri::command]
pub async fn remove_geoip(state: State<'_, AppState>) -> Result<(), String> {
    blocking(state, |e| e.remove_geoip()).await
}

#[tauri::command]
pub fn alert_settings(state: State<'_, AppState>) -> Result<AlertSettings, String> {
    Ok(state.engine()?.alert_settings())
}

#[tauri::command]
pub async fn set_alert_settings(
    state: State<'_, AppState>,
    settings: AlertSettings,
) -> Result<(), String> {
    blocking(state, move |e| e.set_alert_settings(settings)).await
}

/// The full path of the running Cornwall executable. The Firewall tab
/// leaves it out of the list, because Cornwall cannot block itself.
#[tauri::command]
pub fn own_exe() -> Option<String> {
    cornwall_core::engine::own_exe()
}

/// The folder where Cornwall keeps its data, or the reason it has none.
#[tauri::command]
pub fn data_dir(state: State<'_, AppState>) -> Result<String, String> {
    Ok(state.engine()?.data_dir().display().to_string())
}

/// Starts Cornwall again with admin rights (Windows shows the UAC prompt),
/// then quits this copy. If the user says no, this copy keeps running.
#[tauri::command]
pub async fn relaunch_as_admin(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(cornwall_core::backend::relaunch_as_admin)
        .await
        .map_err(|e| format!("Cornwall stopped a background task: {e}"))??;
    // `exit` runs the Exit event, which saves the current minute.
    app.exit(0);
    Ok(())
}
