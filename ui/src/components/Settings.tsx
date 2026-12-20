import { useEffect, useState } from "react";
import {
  api,
  errorText,
  type AlertSettings,
  type GeoIpStatus,
  type VendorStatus,
} from "../api";
import { formatDate } from "../format";

const OPTIONS: { key: keyof AlertSettings; label: string; help: string }[] = [
  {
    key: "new_device",
    label: "New device on my network",
    help: "Every 5 minutes, Cornwall reads the list of devices that this computer knows. This sends nothing on the network.",
  },
  {
    key: "new_app",
    label: "New app uses the network",
    help: "An alert when a program uses the network for the first time.",
  },
  {
    key: "data_plan",
    label: "Data plan warning and data cap",
    help: "One alert at your warning level and one at your data cap, in each cycle. Set the cap in the Data Plan tab.",
  },
];

export function Settings() {
  const [settings, setSettings] = useState<AlertSettings | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.alertSettings().then(setSettings, (e) => setError(errorText(e)));
  }, []);

  const toggle = async (key: keyof AlertSettings) => {
    if (!settings) return;
    const next = { ...settings, [key]: !settings[key] };
    setSettings(next);
    try {
      await api.setAlertSettings(next);
      setError(null);
    } catch (e) {
      setSettings(settings);
      setError(errorText(e));
    }
  };

  return (
    <div className="tab">
      <h2>Alerts</h2>
      <p className="muted">
        Cornwall shows alerts as system notifications. To prevent too many alerts, Cornwall
        shows at most one alert of each type in 5 minutes and at most 6 alerts for devices and apps in one hour. It
        puts events that occur in that time into the next alert.
      </p>
      {error && <p className="error">{error}</p>}
      {settings && (
        <div className="settings-list">
          {OPTIONS.map((o) => (
            <label key={o.key} className="setting">
              <input
                type="checkbox"
                checked={settings[o.key]}
                onChange={() => void toggle(o.key)}
              />
              <span>
                <strong>{o.label}</strong>
                <span className="muted">{o.help}</span>
              </span>
            </label>
          ))}
        </div>
      )}
      <NamesAndPlaces />

      <DeviceMakers />

      <RemoveAllRules />
    </div>
  );
}

/** Removes every Cornwall block and limit from the system, with a second click to confirm. */
function RemoveAllRules() {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [removed, setRemoved] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const remove = async () => {
    setBusy(true);
    setError(null);
    setRemoved(null);
    try {
      setRemoved(await api.removeAllRules());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      setAsking(false);
    }
  };

  return (
    <>
      <h2>Remove all Cornwall rules</h2>
      <div className="settings-list">
        <div className="setting">
          <span>
            <span className="muted">
              Removes every block and upload limit that Cornwall made on this computer, also rules
              that are not in the Block &amp; Limit tab (for example from another copy of Cornwall).
              Then the list in the Block &amp; Limit tab is empty. On Windows, Cornwall must run as
              administrator. On Linux, Cornwall asks for your password. You can also run{" "}
              <code>Cornwall --cleanup</code> in a terminal.
            </span>
            {error && <span className="error">{error}</span>}
            {removed && removed.length === 0 && (
              <span>Cornwall found no rules to remove.</span>
            )}
            {removed && removed.length > 0 && (
              <span>
                Removed:
                <ul>
                  {removed.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              </span>
            )}
            <span className="settings-actions">
              {asking ? (
                <>
                  <span>Remove all blocks and upload limits?</span>
                  <button disabled={busy} onClick={() => void remove()}>
                    {busy ? "Working…" : "Yes, remove all"}
                  </button>
                  <button disabled={busy} onClick={() => setAsking(false)}>
                    Cancel
                  </button>
                </>
              ) : (
                <button onClick={() => setAsking(true)}>Remove all Cornwall rules…</button>
              )}
            </span>
          </span>
        </div>
      </div>
    </>
  );
}

/** Reverse DNS and the GeoIP file. Both are off until the user turns them on. */
function NamesAndPlaces() {
  const [dns, setDns] = useState<boolean | null>(null);
  const [geo, setGeo] = useState<GeoIpStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.lookupSettings().then((s) => setDns(s.reverse_dns), (e) => setError(errorText(e)));
    api.geoipStatus().then(setGeo, (e) => setError(errorText(e)));
  }, []);

  const toggleDns = async () => {
    if (dns === null) return;
    const next = !dns;
    setDns(next);
    try {
      await api.setLookupSettings({ reverse_dns: next });
      setError(null);
    } catch (e) {
      setDns(!next);
      setError(errorText(e));
    }
  };

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      setGeo(await api.geoipStatus());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h2>Names and places</h2>
      <p className="muted">
        The Connections tab can show the host name and the place of each remote address. Both
        are off at the first start.
      </p>
      {error && <p className="error">{error}</p>}
      <div className="settings-list">
        {dns !== null && (
          <label className="setting">
            <input type="checkbox" checked={dns} onChange={() => void toggleDns()} />
            <span>
              <strong>Show host names (reverse DNS)</strong>
              <span className="muted">
                Cornwall sends each remote address to the DNS server of your computer to get its
                name. Thus, your DNS server sees these addresses. Cornwall does not look up
                addresses on your local network.
              </span>
            </span>
          </label>
        )}
        <div className="setting">
          <span>
            <strong>Show places (GeoIP)</strong>
            <span className="muted">
              Cornwall does not download a GeoIP database. Get a free country or city database
              in MaxMind DB format (.mmdb), for example GeoLite2 from MaxMind or IP to Country
              Lite from DB-IP. Cornwall copies the file into its data folder and reads it on this
              computer only.
            </span>
            {geo?.loaded ? (
              <span>
                In use: {geo.database_type}
                {geo.built !== null && `, made on ${formatDate(geo.built)}`}
              </span>
            ) : (
              <span className="muted">No GeoIP database.</span>
            )}
            {geo?.loaded && geo.database_type?.toUpperCase().startsWith("DBIP") && (
              <span className="muted">IP Geolocation by DB-IP (db-ip.com), license CC BY 4.0.</span>
            )}
            {geo?.error && <span className="error">{geo.error}</span>}
            <span className="settings-actions">
              <button disabled={busy} onClick={() => void run(() => api.chooseGeoip())}>
                {busy ? "Working…" : geo?.loaded ? "Choose another file…" : "Choose file…"}
              </button>
              {geo?.loaded && (
                <button disabled={busy} onClick={() => void run(() => api.removeGeoip())}>
                  Remove
                </button>
              )}
            </span>
          </span>
        </div>
      </div>
    </>
  );
}

/** The IEEE MAC listing for the Maker column of the Devices tab. */
function DeviceMakers() {
  const [status, setStatus] = useState<VendorStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.vendorStatus().then(setStatus, (e) => setError(errorText(e)));
  }, []);

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      setStatus(await api.vendorStatus());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const total = status ? status.large + status.medium + status.small : 0;

  return (
    <>
      <h2>Device makers</h2>
      {error && <p className="error">{error}</p>}
      <div className="settings-list">
        <div className="setting">
          <span>
            <strong>Show the maker of each device</strong>
            <span className="muted">
              The first part of a MAC address tells who made the network adapter. Cornwall does
              not download this list. Download oui.csv from the IEEE Registration Authority
              (standards.ieee.org/products-programs/regauth). You can also add mam.csv and oui36.csv for
              smaller makers. Cornwall keeps only the prefixes and names in its data folder.
            </span>
            {status?.loaded ? (
              <span>
                In use: {total.toLocaleString()} prefixes
                {status.medium + status.small > 0 &&
                  ` (${status.large.toLocaleString()} large, ${status.medium.toLocaleString()} medium, ${status.small.toLocaleString()} small blocks)`}
              </span>
            ) : (
              <span className="muted">No list.</span>
            )}
            {status?.error && <span className="error">{status.error}</span>}
            <span className="settings-actions">
              <button disabled={busy} onClick={() => void run(() => api.chooseVendors())}>
                {busy ? "Working…" : status?.loaded ? "Add or update files…" : "Choose files…"}
              </button>
              {status?.loaded && (
                <button disabled={busy} onClick={() => void run(() => api.removeVendors())}>
                  Remove
                </button>
              )}
            </span>
          </span>
        </div>
      </div>
    </>
  );
}
