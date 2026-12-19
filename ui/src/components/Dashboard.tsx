import { useMemo, useRef } from "react";
import type { AppTraffic, Snapshot } from "../api";
import { formatBytes, formatSpeed } from "../format";
import { useSort } from "../hooks";
import { SpeedGraph } from "./SpeedGraph";

type Col = "name" | "pid" | "rx_bps" | "tx_bps" | "rx_total" | "tx_total";

const COLS: { col: Col; label: string; num: boolean }[] = [
  { col: "name", label: "App", num: false },
  { col: "pid", label: "PID", num: true },
  { col: "rx_bps", label: "Download", num: true },
  { col: "tx_bps", label: "Upload", num: true },
  { col: "rx_total", label: "Received", num: true },
  { col: "tx_total", label: "Sent", num: true },
];

/** Weight of the newest tick in the smoothed speed used for sorting. */
const SMOOTHING = 0.3;

/**
 * A sort key for a speed that changes only on a clear change: the smoothed
 * speed in steps of about 40 %. Rows in the same step keep their order, so
 * the table does not jump every second.
 */
function speedStep(bps: number): number {
  return Math.round(Math.log2(bps + 1) * 2);
}

export function Dashboard({ snap }: { snap: Snapshot }) {
  // Smoothed speeds per PID, updated once per tick.
  const smooth = useRef(new Map<number, { rx: number; tx: number }>());
  const seenSeq = useRef(-1);
  if (snap.seq !== seenSeq.current) {
    seenSeq.current = snap.seq;
    const next = new Map<number, { rx: number; tx: number }>();
    for (const a of snap.apps) {
      const old = smooth.current.get(a.pid);
      next.set(
        a.pid,
        old
          ? {
              rx: old.rx + SMOOTHING * (a.rx_bps - old.rx),
              tx: old.tx + SMOOTHING * (a.tx_bps - old.tx),
            }
          : { rx: a.rx_bps, tx: a.tx_bps },
      );
    }
    smooth.current = next;
  }

  // Start from the previous order: the sort is stable, so ties keep it.
  const order = useRef(new Map<number, number>());
  const rows = useMemo(
    () =>
      [...snap.apps].sort(
        (a, b) =>
          (order.current.get(a.pid) ?? 1e9) - (order.current.get(b.pid) ?? 1e9),
      ),
    [snap.apps],
  );
  const key = (a: AppTraffic, c: Col): string | number => {
    const s = smooth.current.get(a.pid);
    if (c === "name") return a.name.toLowerCase();
    if (c === "rx_bps") return speedStep(s?.rx ?? a.rx_bps);
    if (c === "tx_bps") return speedStep(s?.tx ?? a.tx_bps);
    return a[c];
  };
  const { sorted, sortBy, arrow } = useSort(rows, "rx_bps" as Col, key);
  order.current = new Map(sorted.map((a, i) => [a.pid, i]));
  const perApp = snap.capabilities.per_app_traffic;

  return (
    <div className="tab">
      <div className="speeds">
        <div className="speed rx">
          <span className="speed-label">Download</span>
          <span className="speed-value">{formatSpeed(snap.rx_bps)}</span>
        </div>
        <div className="speed tx">
          <span className="speed-label">Upload</span>
          <span className="speed-value">{formatSpeed(snap.tx_bps)}</span>
        </div>
      </div>

      <SpeedGraph history={snap.history} now={snap.ts} />

      <h2>Apps</h2>
      {!perApp ? (
        <p className="muted">Traffic per app is off on this computer. See the note above.</p>
      ) : sorted.length === 0 ? (
        <p className="muted">No app has used the network since Cornwall started.</p>
      ) : (
        <table>
          <thead>
            <tr>
              {COLS.map(({ col, label, num }) => (
                <th key={col} className={num ? "num" : undefined}>
                  <button className="sort" onClick={() => sortBy(col)}>
                    {label}
                    {arrow(col)}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sorted.map((a) => (
              <tr key={a.pid}>
                <td title={a.exe ?? undefined}>{a.name}</td>
                <td className="num">{a.pid}</td>
                <td className="num">{formatSpeed(a.rx_bps)}</td>
                <td className="num">{formatSpeed(a.tx_bps)}</td>
                <td className="num">{formatBytes(a.rx_total)}</td>
                <td className="num">{formatBytes(a.tx_total)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
