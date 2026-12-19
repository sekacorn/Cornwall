import { useEffect, useState } from "react";
import { api, errorText, type AppUsage, type DataPlanStatus } from "../api";
import { formatBytes, formatDate } from "../format";
import { usePoll } from "../hooks";

const GB = 1_000_000_000;

export function DataPlan({ active }: { active: boolean }) {
  const [status, setStatus] = useState<DataPlanStatus | null>(null);
  const [top, setTop] = useState<AppUsage[]>([]);
  const [cap, setCap] = useState("");
  const [day, setDay] = useState("1");
  const [warn, setWarn] = useState("80");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  // Fill the form once, from the saved plan.
  useEffect(() => {
    api.planStatus().then(
      (s) => {
        setCap(s.plan.cap_bytes ? String(+(s.plan.cap_bytes / GB).toFixed(3)) : "");
        setDay(String(s.plan.cycle_day));
        setWarn(String(s.plan.warn_percent));
      },
      (e) => setError(errorText(e)),
    );
  }, []);

  usePoll(
    async () => {
      try {
        const s = await api.planStatus();
        setStatus(s);
        const hours = Math.max(1, Math.ceil((Date.now() / 1000 - s.cycle_start) / 3600));
        setTop((await api.topApps(hours)).slice(0, 10));
      } catch (e) {
        setError(errorText(e));
      }
    },
    10_000,
    active,
  );

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaved(false);
    const capGb = cap.trim() === "" ? 0 : Number(cap);
    if (!Number.isFinite(capGb) || capGb < 0) {
      setError("The data cap must be a number of GB, or empty for no cap.");
      return;
    }
    try {
      const s = await api.setPlan({
        cap_bytes: Math.round(capGb * GB),
        cycle_day: Number(day),
        warn_percent: Number(warn),
      });
      setStatus(s);
      setError(null);
      setSaved(true);
    } catch (err) {
      setError(errorText(err));
    }
  };

  const pct = status ? Math.min(100, status.percent) : 0;
  const level = status?.over ? "over" : status?.warn ? "warn" : "ok";

  return (
    <div className="tab">
      {status && (
        <section className="plan-usage">
          <p>
            <strong>{formatBytes(status.used_bytes)}</strong>
            {status.plan.cap_bytes > 0 && <> of {formatBytes(status.plan.cap_bytes)}</>} used
            since {formatDate(status.cycle_start)}. The cycle restarts on{" "}
            {formatDate(status.cycle_end)}.
          </p>
          {status.plan.cap_bytes > 0 ? (
            <>
              <div
                className={`progress ${level}`}
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(pct)}
              >
                <div style={{ width: `${pct}%` }} />
              </div>
              <p className={`muted level-${level}`}>
                {status.percent.toFixed(1)} %
                {status.over
                  ? " — you are over your data cap."
                  : status.warn
                    ? ` — you passed your warning level of ${status.plan.warn_percent} %.`
                    : ""}
              </p>
            </>
          ) : (
            <p className="muted">No data cap is set.</p>
          )}
        </section>
      )}

      <form className="plan-form" onSubmit={save}>
        <label>
          Data cap (GB)
          <input
            type="number"
            min={0}
            step="any"
            placeholder="No cap"
            value={cap}
            onChange={(e) => setCap(e.target.value)}
          />
        </label>
        <label>
          Cycle starts on day
          <input
            type="number"
            min={1}
            max={28}
            required
            value={day}
            onChange={(e) => setDay(e.target.value)}
          />
        </label>
        <label>
          Warn at (%)
          <input
            type="number"
            min={1}
            max={100}
            required
            value={warn}
            onChange={(e) => setWarn(e.target.value)}
          />
        </label>
        <button className="primary" type="submit">
          Save
        </button>
        {saved && <span className="muted">Saved.</span>}
      </form>
      {error && <p className="error">{error}</p>}

      {top.length > 0 && (
        <>
          <h2>Top apps in this cycle</h2>
          <table>
            <thead>
              <tr>
                <th>App</th>
                <th className="num">Received</th>
                <th className="num">Sent</th>
              </tr>
            </thead>
            <tbody>
              {top.map((a) => (
                <tr key={a.name}>
                  <td>{a.name}</td>
                  <td className="num">{formatBytes(a.rx_bytes)}</td>
                  <td className="num">{formatBytes(a.tx_bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
