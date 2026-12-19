import type { RatePoint } from "../api";
import { formatSpeed } from "../format";

const WINDOW_S = 300;
const W = 1000;
const H = 220;

/** A round axis top above `v` (bytes/s): 1, 2 or 5 times a power of 10 in bits. */
function niceMax(v: number): number {
  const bits = Math.max(v * 8, 8_000);
  const p = 10 ** Math.floor(Math.log10(bits));
  const m = [1, 2, 5, 10].find((f) => f * p >= bits) ?? 10;
  return (m * p) / 8;
}

function path(points: RatePoint[], end: number, max: number, pick: (p: RatePoint) => number) {
  return points
    .map((p, i) => {
      const x = ((p.ts - (end - WINDOW_S)) / WINDOW_S) * W;
      const y = H - (pick(p) / max) * H;
      return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join("");
}

/** Download and upload over the last 5 minutes, as plain SVG. */
export function SpeedGraph({ history, now }: { history: RatePoint[]; now: number }) {
  const end = history.length ? history[history.length - 1].ts : now;
  const max = niceMax(Math.max(0, ...history.map((p) => Math.max(p.rx_bps, p.tx_bps))));
  const grid = [0.25, 0.5, 0.75, 1];
  return (
    <figure className="graph">
      <div className="graph-area">
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img"
          aria-label="Download and upload speed, last 5 minutes">
          {grid.map((g) => (
            <line key={g} x1={0} x2={W} y1={H - g * H} y2={H - g * H} className="grid" />
          ))}
          <path d={path(history, end, max, (p) => p.rx_bps)} className="line rx" />
          <path d={path(history, end, max, (p) => p.tx_bps)} className="line tx" />
        </svg>
        {grid.map((g) => (
          <span key={g} className="graph-label" style={{ bottom: `${g * 100}%` }}>
            {formatSpeed(max * g)}
          </span>
        ))}
      </div>
      <figcaption>
        <span>5 min ago</span>
        <span>
          <i className="dot rx" /> Download <i className="dot tx" /> Upload
        </span>
        <span>now</span>
      </figcaption>
    </figure>
  );
}
