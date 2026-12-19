import { useEffect, useMemo, useState } from "react";
import { api, errorText, type AppTraffic, type BlockRule, type Capabilities } from "../api";
import { formatRemaining, formatSpeed, formatTime, shortPath } from "../format";
import { usePoll } from "../hooks";

const DURATIONS: { label: string; minutes: number | null }[] = [
  { label: "Permanent", minutes: null },
  { label: "15 min", minutes: 15 },
  { label: "1 h", minutes: 60 },
];

/** One row per program path, with the summed live speed of its processes. */
function programs(apps: AppTraffic[], ownExe: string | null) {
  const own = ownExe?.toLowerCase();
  const byPath = new Map<string, { path: string; name: string; bps: number }>();
  for (const a of apps) {
    if (!a.exe) continue;
    const k = a.exe.toLowerCase();
    // Cornwall cannot block itself, so it is not offered.
    if (k === own) continue;
    const p = byPath.get(k) ?? { path: a.exe, name: a.name, bps: 0 };
    p.bps += a.rx_bps + a.tx_bps;
    byPath.set(k, p);
  }
  // Sorted by name, not speed: rows must not move under the mouse.
  return [...byPath.values()].sort(
    (a, b) => a.name.localeCompare(b.name) || a.path.localeCompare(b.path),
  );
}

export function Firewall({
  apps,
  caps,
  now,
  active,
}: {
  apps: AppTraffic[];
  caps: Capabilities;
  now: number;
  active: boolean;
}) {
  const [blocks, setBlocks] = useState<BlockRule[]>([]);
  const [minutes, setMinutes] = useState<number | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ownExe, setOwnExe] = useState<string | null>(null);
  useEffect(() => {
    api.ownExe().then(setOwnExe, () => setOwnExe(null));
  }, []);
  const list = useMemo(() => programs(apps, ownExe), [apps, ownExe]);
  const blocked = new Set(blocks.map((b) => b.path.toLowerCase()));

  const load = async () => {
    try {
      setBlocks(await api.listBlocks());
    } catch (e) {
      setError(errorText(e));
    }
  };
  // Expired blocks leave the list within a minute, so refresh it.
  usePoll(load, 15_000, active);

  const run = async (path: string, action: () => Promise<unknown>) => {
    setBusy(path);
    setError(null);
    try {
      await action();
      await load();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="tab">
      {error && <p className="error">{error}</p>}

      <h2>Blocked apps</h2>
      {blocks.length === 0 ? (
        <p className="muted">No app is blocked.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Program</th>
              <th>Blocked since</th>
              <th>Ends</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {blocks.map((b) => (
              <tr key={b.path}>
                <td className="mono path" title={b.path}>
                  {shortPath(b.path)}
                </td>
                <td>{formatTime(b.created)}</td>
                <td>
                  {b.expires === null
                    ? "Permanent"
                    : b.expires <= now
                      ? "Ending…"
                      : `in ${formatRemaining(b.expires, now)}`}
                </td>
                <td className="num">
                  <button
                    disabled={!caps.firewall || busy !== null}
                    onClick={() => void run(b.path, () => api.unblockApp(b.path))}
                  >
                    {busy === b.path ? "Working…" : "Unblock"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Block an app</h2>
      <div className="toolbar">
        <span>Block for:</span>
        {DURATIONS.map((d) => (
          <label key={d.label} className="radio">
            <input
              type="radio"
              name="duration"
              checked={minutes === d.minutes}
              onChange={() => setMinutes(d.minutes)}
            />
            {d.label}
          </label>
        ))}
      </div>
      {!caps.per_app_traffic ? (
        <p className="muted">
          The list of apps needs traffic per app, which is off. See the note above.
        </p>
      ) : list.length === 0 ? (
        <p className="muted">
          Apps appear here when they use the network. Cornwall needs the program path, so
          system processes without one are not listed.
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>App</th>
              <th>Program</th>
              <th className="num">Speed now</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((p) => (
              <tr key={p.path}>
                <td>{p.name}</td>
                <td className="mono path" title={p.path}>
                  {shortPath(p.path)}
                </td>
                <td className="num">{formatSpeed(p.bps)}</td>
                <td className="num">
                  {blocked.has(p.path.toLowerCase()) ? (
                    <span className="muted">Blocked</span>
                  ) : (
                    <button
                      className="danger"
                      disabled={!caps.firewall || busy !== null}
                      onClick={() => void run(p.path, () => api.blockApp(p.path, minutes))}
                    >
                      {busy === p.path ? "Working…" : "Block"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
