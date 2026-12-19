import { useRef, useState } from "react";
import { api, errorText, type Snapshot } from "./api";
import { Banner } from "./components/Banner";
import { Connections } from "./components/Connections";
import { Dashboard } from "./components/Dashboard";
import { DataPlan } from "./components/DataPlan";
import { Devices } from "./components/Devices";
import { Firewall } from "./components/Firewall";
import { Settings } from "./components/Settings";
import { usePoll } from "./hooks";

type Tab = "dashboard" | "connections" | "devices" | "plan" | "firewall" | "settings";

export default function App() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("dashboard");
  const lastSeq = useRef(-1);

  // The engine ticks once a second. Polling twice as often and keeping
  // only new ticks (by `seq`) shows each tick once, without skips.
  usePoll(async () => {
    try {
      const s = await api.snapshot();
      setError(null);
      if (s.seq !== lastSeq.current) {
        lastSeq.current = s.seq;
        setSnap(s);
      }
    } catch (e) {
      setError(errorText(e));
    }
  }, 500);

  if (!snap) {
    return (
      <main className="app">
        <h1>Cornwall</h1>
        {error ? <p className="error">{error}</p> : <p className="muted">Starting…</p>}
      </main>
    );
  }

  const caps = snap.capabilities;
  const tabs: { id: Tab; label: string }[] = [
    { id: "dashboard", label: "Dashboard" },
    { id: "connections", label: "Connections" },
    { id: "devices", label: "Devices" },
    { id: "plan", label: "Data Plan" },
  ];
  const showFirewall = caps.firewall || caps.platform === "windows";
  if (showFirewall) tabs.push({ id: "firewall", label: "Block & Limit" });
  tabs.push({ id: "settings", label: "Settings" });
  const current = tab === "firewall" && !showFirewall ? "dashboard" : tab;

  return (
    <main className="app">
      <header className="top">
        <h1>Cornwall</h1>
        <nav className="tabs" role="tablist">
          {tabs.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={current === t.id}
              className={current === t.id ? "active" : undefined}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </nav>
      </header>

      <Banner caps={caps} storeError={snap.store_error} />
      {error && <p className="error">{error}</p>}

      {/* Tabs stay mounted, so scan results and form input survive a tab change. */}
      <div hidden={current !== "dashboard"}>
        <Dashboard snap={snap} />
      </div>
      <div hidden={current !== "connections"}>
        <Connections active={current === "connections"} />
      </div>
      <div hidden={current !== "devices"}>
        <Devices />
      </div>
      <div hidden={current !== "plan"}>
        <DataPlan active={current === "plan"} />
      </div>
      {showFirewall && (
        <div hidden={current !== "firewall"}>
          <Firewall apps={snap.apps} caps={caps} now={snap.ts} active={current === "firewall"} />
        </div>
      )}
      <div hidden={current !== "settings"}>
        <Settings />
      </div>
    </main>
  );
}
