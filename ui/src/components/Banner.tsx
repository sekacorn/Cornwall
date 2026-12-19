import { useState } from "react";
import { api, errorText, type Capabilities } from "../api";

/** Notes on what is off and why, plus the admin restart on Windows. */
export function Banner({ caps, storeError }: { caps: Capabilities; storeError: string | null }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canRestart = caps.platform === "windows" && !caps.elevated;

  const info = caps.info ?? [];
  const infoLine = info.length > 0 && <p className="info-line">{info.join(" ")}</p>;
  if (!caps.notes.length && !storeError && !canRestart) return infoLine || null;

  const restart = async () => {
    setBusy(true);
    setError(null);
    try {
      // On success this copy exits, so nothing runs after the call.
      await api.relaunchAsAdmin();
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };

  return (
    <>
    <section className="banner" role="status">
      <div className="banner-text">
        {storeError && <p className="banner-error">{storeError}</p>}
        {caps.notes.map((n) => (
          <p key={n}>{n}</p>
        ))}
        {error && <p className="banner-error">{error}</p>}
      </div>
      {canRestart && (
        <button className="primary" onClick={restart} disabled={busy}>
          {busy ? "Waiting for approval…" : "Restart as administrator"}
        </button>
      )}
    </section>
    {infoLine}
    </>
  );
}
