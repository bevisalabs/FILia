const UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 2 : v < 100 ? 1 : 0)} ${UNITS[i]}`;
}

const nf = new Intl.NumberFormat();
export const num = (n: number) => nf.format(n);

export function date(unix: number | null): string {
  if (unix === null) return "–";
  return new Date(unix * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Nanoseconds since the Unix epoch, as a local date and time. */
export function dateNs(ns: number | null): string {
  return ns === null ? "–" : date(Math.floor(ns / 1e9));
}

export const pct = (x: number) => `${Math.round(x * 100)} %`;

/** Splits a path into directory and file name (either separator). */
export function splitPath(p: string): { dir: string; name: string } {
  const i = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return i < 0 ? { dir: "", name: p } : { dir: p.slice(0, i + 1), name: p.slice(i + 1) };
}

/** Shortens a path for display by dropping a common root prefix. */
export function relative(p: string, roots: string[]): string {
  for (const r of roots) {
    if (p === r) return p;
    if (p.startsWith(r) && (p[r.length] === "/" || p[r.length] === "\\")) return p.slice(r.length + 1);
  }
  return p;
}

/** Removes scan-root prefixes from paths mentioned in free text (e.g. a reason). */
export function shortenRoots(text: string, roots: string[]): string {
  let out = text;
  for (const r of [...roots].sort((a, b) => b.length - a.length)) {
    out = out.split(r + "/").join("").split(r + "\\").join("");
  }
  return out;
}

/** A duration given in nanoseconds: "0.4 s", "12 s", "3 min 4 s", "2 h 5 min". */
export function duration(ns: number): string {
  const s = ns / 1e9;
  if (s < 10) return `${s.toFixed(1)} s`;
  if (s < 60) return `${Math.round(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s - m * 60)} s`;
  const h = Math.floor(m / 60);
  return `${h} h ${m - h * 60} min`;
}

/** A time limit in seconds: "5 min", "90 s", "no limit". */
export function seconds(s: number): string {
  if (s === 0) return "no limit";
  if (s % 3600 === 0) return `${s / 3600} h`;
  if (s % 60 === 0) return `${s / 60} min`;
  return `${s} s`;
}

/** Seconds as a clock: "0:05", "1:42", "1:02:03" (as in the terminal). */
export function clock(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const mm = Math.floor(s / 60) % 60, ss = s % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return s >= 3600 ? `${Math.floor(s / 3600)}:${pad(mm)}:${pad(ss)}` : `${Math.floor(s / 60)}:${pad(ss)}`;
}

/** Characters a reader would not see as they are (controls, direction overrides, invisible
 *  ones) written as <U+XXXX>: file names are attacker-controlled. Text only, never HTML. */
export const visible = (s: string) =>
  s.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]/g,
    (c) => `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}>`);
