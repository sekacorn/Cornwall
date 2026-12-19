import { useMemo, useState } from "react";
import { api, errorText, type Connection } from "../api";
import { usePoll, useSort } from "../hooks";

type Col = "process" | "protocol" | "local" | "remote" | "state";

const COLS: { col: Col; label: string }[] = [
  { col: "process", label: "App" },
  { col: "protocol", label: "Protocol" },
  { col: "local", label: "Local" },
  { col: "remote", label: "Remote" },
  { col: "state", label: "State" },
];

/** "1.2.3.4:80", or "[::1]:80" for IPv6. */
function endpoint(addr: string | null, port: number | null): string {
  if (addr === null) return "";
  const a = addr.includes(":") ? `[${addr}]` : addr;
  return port === null ? a : `${a}:${port}`;
}

/** PID 0: Windows has closed the socket (for example TimeWait), so no app owns it. */
const isClosed = (c: Connection) => c.pid === 0;

const text = (c: Connection) => ({
  process: isClosed(c)
    ? "(closed)"
    : c.process
      ? `${c.process} (${c.pid})`
      : c.pid !== null
        ? `PID ${c.pid}`
        : "",
  protocol: c.protocol.toUpperCase(),
  local: endpoint(c.local_addr, c.local_port),
  remote: endpoint(c.remote_addr, c.remote_port),
  state: c.state ?? "",
  /** Host name and place, for example "dns.google · United States". */
  where: [c.remote_name, c.remote_place].filter(Boolean).join(" · "),
});

/** One table row: identical sockets merged, with their count. */
interface Row {
  conn: Connection;
  t: ReturnType<typeof text>;
  count: number;
}

function merge(conns: Connection[]): Row[] {
  const rows = new Map<string, Row>();
  for (const c of conns) {
    const t = text(c);
    const k = [t.process, t.protocol, t.local, t.remote, t.state].join("|");
    const row = rows.get(k);
    if (row) row.count++;
    else rows.set(k, { conn: c, t, count: 1 });
  }
  return [...rows.values()];
}

// Closed sockets sort after every app.
const key = (r: Row, col: Col) =>
  col === "process" && isClosed(r.conn) ? "\uffff" : r.t[col].toLowerCase();

export function Connections({ active }: { active: boolean }) {
  const [rows, setRows] = useState<Connection[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  usePoll(
    async () => {
      try {
        setRows(await api.connections());
        setError(null);
      } catch (e) {
        setError(errorText(e));
      }
    },
    3000,
    active,
  );

  const filtered = useMemo(() => {
    const merged = merge(rows);
    const f = filter.trim().toLowerCase();
    if (!f) return merged;
    return merged.filter((r) => Object.values(r.t).some((v) => v.toLowerCase().includes(f)));
  }, [rows, filter]);
  const shown = filtered.reduce((n, r) => n + r.count, 0);
  const { sorted, sortBy, arrow } = useSort(filtered, "process" as Col, key, "asc");

  return (
    <div className="tab">
      <div className="toolbar">
        <input
          type="search"
          placeholder="Filter by app, address, name, place, port or state"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          aria-label="Filter connections"
        />
        <span className="muted">
          {shown} of {rows.length} · updates every 3 s
        </span>
      </div>
      {error && <p className="error">{error}</p>}
      <table>
        <thead>
          <tr>
            {COLS.map(({ col, label }) => (
              <th key={col}>
                <button className="sort" onClick={() => sortBy(col)}>
                  {label}
                  {arrow(col)}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map(({ conn, t, count }) => {
            return (
              <tr key={`${t.process}|${t.protocol}|${t.local}|${t.remote}|${t.state}`}>
                <td className={isClosed(conn) ? "muted" : undefined}>
                  {t.process}
                  {count > 1 && <span className="count">×{count}</span>}
                </td>
                <td>{t.protocol}</td>
                <td className="mono">{t.local}</td>
                <td className="mono">
                  {t.remote}
                  {t.where && (
                    <div className="where" title={t.where}>
                      {t.where}
                    </div>
                  )}
                </td>
                <td>{t.state}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
