import { useEffect, useMemo, useState } from "react";
import {
  api,
  errorText,
  type AppTraffic,
  type BlockRule,
  type Capabilities,
  type SpeedLimit,
} from "../api";
import { formatBits, formatRemaining, formatSpeed, formatTime, shortPath } from "../format";
import { usePoll } from "../hooks";

const DURATIONS: { label: string; minutes: number | null }[] = [
  { label: "Permanent", minutes: null },
  { label: "15 min", minutes: 15 },
  { label: "1 h", minutes: 60 },
];

/** Upload limits offered, in bits per second. */
const RATES = [256_000, 512_000, 1_000_000, 2_000_000, 5_000_000, 10_000_000, 20_000_000, 50_000_000];

/** One row per program path, with the summed live speed of its processes. */
function programs(apps: AppTraffic[], ownExe: string | null) {
  const own = ownExe?.toLowerCase();
  const byPath = new Map<string, { path: string; name: string; bps: number; up: number }>();
  for (const a of apps) {
    if (!a.exe) continue;
    const k = a.exe.toLowerCase();
    // Cornwall cannot block itself, so it is not offered.
    if (k === own) continue;
    const p = byPath.get(k) ?? { path: a.exe, name: a.name, bps: 0, up: 0 };
    p.bps += a.rx_bps + a.tx_bps;
    p.up += a.tx_bps;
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
  const [limits, setLimits] = useState<SpeedLimit[]>([]);
  const [limitError, setLimitError] = useState<string | null>(null);
  const [rate, setRate] = useState(1_000_000);
  const [minutes, setMinutes] = useState<number | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ownExe, setOwnExe] = useState<string | null>(null);
  useEffect(() => {
    api.ownExe().then(setOwnExe, () => setOwnExe(null));
  }, []);
  const list = useMemo(() => programs(apps, ownExe), [apps, ownExe]);
  const linux = caps.platform === "linux";
  const blocked = new Set(blocks.map((b) => b.path.toLowerCase()));
  const limitOf = new Map(limits.map((l) => [l.path.toLowerCase(), l.up_bps]));

  const load = async () => {
    try {
      const [b, l] = await Promise.all([api.listBlocks(), api.listLimits()]);
      setBlocks(b);
      setLimits(l.limits);
      setLimitError(l.error);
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
      {/* On Linux, one helper enforces blocks and limits, so its error covers both. */}
      {linux && limitError && <p className="error">{limitError}</p>}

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

      <h2>Upload limits</h2>
      {!linux && limitError && <p className="error">{limitError}</p>}
      {!linux && limits.length > 0 && !caps.shaping && (
        <p className="muted">
          Windows removes the limits when it restarts. Cornwall turns them on again when it
          starts as administrator.
        </p>
      )}
      {limits.length === 0 ? (
        <p className="muted">No app has an upload limit.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Program</th>
              <th>Limited since</th>
              <th className="num">Upload limit</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {limits.map((l) => (
              <tr key={l.path}>
                <td className="mono path" title={l.path}>
                  {shortPath(l.path)}
                </td>
                <td>{formatTime(l.created)}</td>
                <td className="num">{formatBits(l.up_bps)}</td>
                <td className="num">
                  <button
                    disabled={!caps.shaping || busy !== null}
                    onClick={() => void run(l.path, () => api.unlimitApp(l.path))}
                  >
                    {busy === l.path ? "Working…" : "Remove limit"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Block or limit an app</h2>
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
        <span className="sep" />
        <label>
          Upload limit:{" "}
          <select value={rate} onChange={(e) => setRate(Number(e.target.value))}>
            {RATES.map((r) => (
              <option key={r} value={r}>
                {formatBits(r)}
              </option>
            ))}
          </select>
        </label>
      </div>
      {linux ? (
        <>
          <p className="muted">
            Linux limits only the upload speed of an app. A block or limit also covers the
            programs that the app starts. A limit applies to the connections that the app opens
            after you set it.
          </p>
          <p className="muted">
            When you block an app, Cornwall closes its open connections. If your Linux kernel
            does not allow this, the open connections stay until the app closes them. Restart the
            app to stop them.
          </p>
          {caps.rules_user && (
            <p>
              Rules apply to: <strong>{caps.rules_user}</strong>
            </p>
          )}
          <p className="muted">
            A block or limit applies only to the programs of this user. The same program of another
            user, or a program that runs as root, is not changed.
          </p>
        </>
      ) : (
        <>
          <p className="muted">
            Windows can limit only the upload speed of an app. It cannot limit the download speed.
          </p>
          <p className="muted">
            Blocks this program for all users on this computer. An upload limit also applies to all
            users.
          </p>
        </>
      )}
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
              <th className="num">Upload now</th>
              <th />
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
                <td className="num">{formatSpeed(p.up)}</td>
                <td className="num">
                  {limitOf.has(p.path.toLowerCase()) ? (
                    <span className="muted">
                      Limited to {formatBits(limitOf.get(p.path.toLowerCase()) ?? 0)}
                    </span>
                  ) : (
                    <button
                      disabled={!caps.shaping || busy !== null}
                      onClick={() => void run(p.path, () => api.limitApp(p.path, rate))}
                    >
                      {busy === p.path ? "Working…" : "Limit upload"}
                    </button>
                  )}
                </td>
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
