import { useEffect, useMemo, useRef, useState } from "react";

/**
 * Calls `fn` now and then every `ms` while `active` is true. A call does
 * not start while the previous one is still running.
 */
export function usePoll(fn: () => Promise<void>, ms: number, active = true): void {
  const fnRef = useRef(fn);
  fnRef.current = fn;
  useEffect(() => {
    if (!active) return;
    let stopped = false;
    let timer: number | undefined;
    const tick = async () => {
      try {
        await fnRef.current();
      } finally {
        if (!stopped) timer = window.setTimeout(tick, ms);
      }
    };
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [ms, active]);
}

export type SortDir = "asc" | "desc";

/** Sort state for a table. Clicking the same column again flips the order. */
export function useSort<T, K extends string>(
  rows: T[],
  initial: K,
  key: (row: T, col: K) => string | number,
  initialDir: SortDir = "desc",
) {
  const [col, setCol] = useState<K>(initial);
  const [dir, setDir] = useState<SortDir>(initialDir);
  const sorted = useMemo(() => {
    const out = [...rows];
    out.sort((a, b) => {
      const x = key(a, col);
      const y = key(b, col);
      const c =
        typeof x === "number" && typeof y === "number"
          ? x - y
          : String(x).localeCompare(String(y), undefined, { numeric: true });
      return dir === "asc" ? c : -c;
    });
    return out;
    // `key` is a pure accessor from the caller, so it is not a dependency.
  }, [rows, col, dir]);
  const sortBy = (c: K) => {
    if (c === col) {
      setDir(dir === "asc" ? "desc" : "asc");
      return;
    }
    setCol(c);
    // Numbers start with the largest first, text with A first.
    const sample = rows[0];
    setDir(sample !== undefined && typeof key(sample, c) === "number" ? "desc" : "asc");
  };
  const arrow = (c: K) => (c === col ? (dir === "asc" ? " ▲" : " ▼") : "");
  return { sorted, sortBy, arrow };
}
