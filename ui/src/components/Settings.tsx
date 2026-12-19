import { useEffect, useState } from "react";
import { api, errorText, type AlertSettings } from "../api";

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
    </div>
  );
}
