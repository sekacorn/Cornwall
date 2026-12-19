import { useEffect, useState } from "react";
import { api, errorText, type Device } from "../api";
import { formatTime } from "../format";
import { useSort } from "../hooks";

type Col = "name" | "ip" | "mac" | "vendor" | "last_seen";

/** Sorts IPv4 addresses by number, so .2 comes before .10. */
function ipKey(ip: string): number {
  return ip.split(".").reduce((n, part) => n * 256 + (Number(part) || 0), 0);
}

const key = (d: Device, c: Col): string | number =>
  c === "ip"
    ? ipKey(d.ip)
    : c === "name"
      ? (d.custom_name ?? "").toLowerCase()
      : c === "mac"
        ? d.mac
        : c === "vendor"
          ? (d.vendor ?? "").toLowerCase()
          : d.last_seen;

function NameCell({ device, onSaved }: { device: Device; onSaved: (d: Device) => void }) {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(device.custom_name ?? "");
  const [error, setError] = useState<string | null>(null);

  const save = async () => {
    const name = value.trim();
    try {
      await api.renameDevice(device.mac, name);
      onSaved({ ...device, custom_name: name || null });
      setEditing(false);
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  if (!editing) {
    return (
      <button
        className="link"
        title="Click to rename"
        onClick={() => {
          setValue(device.custom_name ?? "");
          setEditing(true);
        }}
      >
        {device.custom_name || <span className="muted">Add a name</span>}
      </button>
    );
  }
  return (
    <span className="rename">
      <input
        autoFocus
        value={value}
        maxLength={64}
        placeholder="Name (empty removes it)"
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") void save();
          if (e.key === "Escape") setEditing(false);
        }}
        aria-label={`Name for ${device.ip}`}
      />
      <button onClick={() => void save()}>Save</button>
      <button className="ghost" onClick={() => setEditing(false)}>
        Cancel
      </button>
      {error && <span className="error">{error}</span>}
    </span>
  );
}

export function Devices() {
  const [devices, setDevices] = useState<Device[]>([]);
  const [scanned, setScanned] = useState(false);
  const [busy, setBusy] = useState<"quick" | "deep" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { sorted, sortBy, arrow } = useSort(devices, "ip" as Col, key, "asc");

  // Show the devices from earlier scans until the user starts a new one.
  useEffect(() => {
    api.knownDevices().then(setDevices, (e) => setError(errorText(e)));
  }, []);

  const scan = async (deep: boolean) => {
    setBusy(deep ? "deep" : "quick");
    setError(null);
    try {
      setDevices(await api.scanDevices(deep));
      setScanned(true);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(null);
    }
  };

  const replace = (d: Device) =>
    setDevices((list) => list.map((x) => (x.mac === d.mac ? d : x)));

  const header = (col: Col, label: string) => (
    <th>
      <button className="sort" onClick={() => sortBy(col)}>
        {label}
        {arrow(col)}
      </button>
    </th>
  );

  return (
    <div className="tab">
      <div className="toolbar">
        <button onClick={() => void scan(false)} disabled={busy !== null}>
          {busy === "quick" ? "Scanning…" : "Quick scan"}
        </button>
        <button onClick={() => void scan(true)} disabled={busy !== null}>
          {busy === "deep" ? "Scanning…" : "Deep scan"}
        </button>
        <span className="muted">Scan only networks you own or have permission to scan.</span>
      </div>
      <p className="muted">
        {scanned
          ? `${devices.length} device(s) found in this scan.`
          : devices.length === 0
            ? "No devices yet. Run a quick scan to list the devices this computer knows. A deep scan also contacts every address on your network, so it finds more."
            : "Devices from earlier scans. Run a scan to update the list."}
      </p>
      {error && <p className="error">{error}</p>}
      {devices.length > 0 && (
        <table>
          <thead>
            <tr>
              {header("name", "Name")}
              {header("ip", "IP address")}
              {header("mac", "MAC address")}
              {header("vendor", "Maker")}
              {header("last_seen", "Last seen")}
            </tr>
          </thead>
          <tbody>
            {sorted.map((d) => (
              <tr key={d.mac}>
                <td>
                  <NameCell device={d} onSaved={replace} />
                </td>
                <td className="mono">{d.ip}</td>
                <td className="mono">
                  {d.mac}
                  {d.is_new && <span className="badge new">new</span>}
                  {d.randomized_mac && (
                    <span
                      className="badge private"
                      title="This device uses a random MAC address (a privacy feature of phones and laptops). It can change, so the device can show as new again."
                    >
                      private address
                    </span>
                  )}
                </td>
                <td className="vendor" title={d.vendor ?? undefined}>
                  {d.vendor ?? <span className="muted">—</span>}
                </td>
                <td>{formatTime(d.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
