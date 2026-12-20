// Types and calls for the Rust engine. The types mirror
// crates/cornwall-core/src/model.rs (snake_case keys, Unix seconds,
// rates in bytes per second).

import { invoke } from "@tauri-apps/api/core";

export interface AppTraffic {
  pid: number;
  name: string;
  exe: string | null;
  rx_bps: number;
  tx_bps: number;
  rx_total: number;
  tx_total: number;
}

export interface RatePoint {
  ts: number;
  rx_bps: number;
  tx_bps: number;
}

export interface Capabilities {
  platform: string;
  elevated: boolean;
  per_app_traffic: boolean;
  firewall: boolean;
  shaping: boolean;
  notes: string[];
  /** Fixed facts about this version; shown less prominently. */
  info: string[];
  /** Linux: the user whose programs a block or limit changes. */
  rules_user?: string | null;
}

export interface Snapshot {
  seq: number;
  ts: number;
  rx_bps: number;
  tx_bps: number;
  apps: AppTraffic[];
  history: RatePoint[];
  capabilities: Capabilities;
  store_error: string | null;
}

export interface Connection {
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string | null;
  remote_port: number | null;
  state: string | null;
  pid: number | null;
  process: string | null;
  /** Host name from reverse DNS, if it is on and known. */
  remote_name: string | null;
  /** Place from the GeoIP file, if there is one. */
  remote_place: string | null;
}

export interface LookupSettings {
  reverse_dns: boolean;
}

export interface GeoIpStatus {
  loaded: boolean;
  database_type: string | null;
  attribution: string | null;
  /** Unix seconds. */
  built: number | null;
  error: string | null;
}

export interface VendorStatus {
  loaded: boolean;
  /** Prefixes from MA-L, MA-M and MA-S listings. */
  large: number;
  medium: number;
  small: number;
  error: string | null;
}

export interface Device {
  ip: string;
  mac: string;
  custom_name: string | null;
  is_new: boolean;
  randomized_mac: boolean;
  /** Maker of the network adapter, from the IEEE listing the user chose. */
  vendor: string | null;
  first_seen: number;
  last_seen: number;
}

export interface DataPlan {
  cap_bytes: number;
  cycle_day: number;
  warn_percent: number;
}

export interface DataPlanStatus {
  plan: DataPlan;
  cycle_start: number;
  cycle_end: number;
  used_bytes: number;
  percent: number;
  warn: boolean;
  over: boolean;
}

export interface AppUsage {
  name: string;
  rx_bytes: number;
  tx_bytes: number;
}

export interface SpeedLimit {
  path: string;
  /** Upload limit in bits per second. */
  up_bps: number;
  created: number;
}

export interface LimitList {
  limits: SpeedLimit[];
  /** Why the saved limits could not be turned on at start. */
  error: string | null;
}

export interface AlertSettings {
  new_device: boolean;
  new_app: boolean;
  data_plan: boolean;
}

export interface BlockRule {
  path: string;
  created: number;
  expires: number | null;
}

/** Calls a command. Errors from Rust are strings; anything else becomes one. */
async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw new Error(typeof e === "string" ? e : String(e));
  }
}

export const api = {
  snapshot: () => call<Snapshot>("snapshot"),
  connections: () => call<Connection[]>("connections"),
  scanDevices: (deep: boolean) => call<Device[]>("scan_devices", { deep }),
  knownDevices: () => call<Device[]>("known_devices"),
  renameDevice: (mac: string, name: string) => call<void>("rename_device", { mac, name }),
  topApps: (hours: number) => call<AppUsage[]>("top_apps", { hours }),
  planStatus: () => call<DataPlanStatus>("plan_status"),
  setPlan: (plan: DataPlan) => call<DataPlanStatus>("set_plan", { plan }),
  blockApp: (path: string, minutes: number | null) =>
    call<BlockRule>("block_app", { path, minutes }),
  unblockApp: (path: string) => call<void>("unblock_app", { path }),
  listBlocks: () => call<BlockRule[]>("list_blocks"),
  limitApp: (path: string, upBps: number) => call<SpeedLimit>("limit_app", { path, upBps }),
  unlimitApp: (path: string) => call<void>("unlimit_app", { path }),
  listLimits: () => call<LimitList>("list_limits"),
  removeAllRules: () => call<string[]>("remove_all_rules"),
  relaunchAsAdmin: () => call<void>("relaunch_as_admin"),
  ownExe: () => call<string | null>("own_exe"),
  lookupSettings: () => call<LookupSettings>("lookup_settings"),
  setLookupSettings: (settings: LookupSettings) =>
    call<void>("set_lookup_settings", { settings }),
  geoipStatus: () => call<GeoIpStatus>("geoip_status"),
  chooseGeoip: () => call<GeoIpStatus | null>("choose_geoip"),
  removeGeoip: () => call<void>("remove_geoip"),
  vendorStatus: () => call<VendorStatus>("vendor_status"),
  chooseVendors: () => call<VendorStatus | null>("choose_vendors"),
  removeVendors: () => call<void>("remove_vendors"),
  alertSettings: () => call<AlertSettings>("alert_settings"),
  setAlertSettings: (settings: AlertSettings) => call<void>("set_alert_settings", { settings }),
};

/** The message of an error thrown by `api`. */
export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
