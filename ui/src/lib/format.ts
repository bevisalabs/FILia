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
