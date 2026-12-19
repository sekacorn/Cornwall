// Number formatting. Decimal units (1 KB = 1000 B), as network speeds
// and data plans use them.

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"];
const BIT_UNITS = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];

function scale(value: number, units: string[]): string {
  let v = Math.max(0, value);
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  const digits = i === 0 || v >= 100 ? 0 : 1;
  return `${v.toFixed(digits)} ${units[i]}`;
}

/** A byte count: "512 B", "3.4 MB". */
export function formatBytes(bytes: number): string {
  return scale(bytes, BYTE_UNITS);
}

/** A rate in bytes per second, shown in bits: "12.3 Mbit/s". */
export function formatSpeed(bytesPerSec: number): string {
  return scale(bytesPerSec * 8, BIT_UNITS);
}

/** A rate that is already in bits per second, for example an upload limit. */
export function formatBits(bitsPerSec: number): string {
  return scale(bitsPerSec, BIT_UNITS);
}

/**
 * A long path shortened in the middle, so the program name stays visible:
 * "C:\\Program Files\\…\\app\\codex.exe". Short paths are unchanged.
 */
export function shortPath(path: string, max = 64): string {
  if (path.length <= max) return path;
  const sep = path.includes("\\") ? "\\" : "/";
  const parts = path.split(sep);
  const file = parts.pop() ?? "";
  let head = parts.slice(0, 2).join(sep);
  let tail = file;
  // Add folders from the end while they fit.
  for (let i = parts.length - 1; i >= 2; i--) {
    const next = parts[i] + sep + tail;
    if (head.length + next.length + 3 > max) break;
    tail = next;
  }
  if (head.length + tail.length + 3 > max) head = parts[0] ?? "";
  return `${head}${sep}…${sep}${tail}`;
}

/** A Unix time in seconds as local date and time. */
export function formatTime(unix: number): string {
  return new Date(unix * 1000).toLocaleString();
}

/** A Unix time in seconds as a local date. */
export function formatDate(unix: number): string {
  return new Date(unix * 1000).toLocaleDateString();
}

/** Time left until `unix`, from `now` (both seconds): "14 min", "2 h 5 min". */
export function formatRemaining(unix: number, now: number): string {
  const s = Math.max(0, unix - now);
  if (s < 60) return "less than 1 min";
  const m = Math.ceil(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
}
