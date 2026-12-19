import { useEffect, useState } from "react";
import { api, errorText, type AlertSettings, type GeoIpStatus } from "../api";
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
    </div>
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
