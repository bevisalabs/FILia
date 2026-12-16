import type {
  ChangeQuery, ChangeRow, GroupDetail, ManagerStatus, GroupQuery, GroupRow, Issues, Overview, Page, PairDetail, PairQuery, PairRow,
  Snapshot, VariantView,
} from "./types";

/** Where the UI gets its data: the local `filia serve` API, or a snapshot
 *  embedded in the page by `filia export --html`. Both answer the same queries
 *  with the same semantics (the API does it in SQLite). */
export interface DataSource {
  readonly mode: "server" | "export";
  overview(): Promise<Overview>;
  groups(q: GroupQuery): Promise<Page<GroupRow>>;
  group(id: number): Promise<GroupDetail | null>;
  pairs(q: PairQuery): Promise<Page<PairRow>>;
  pair(id: number): Promise<PairDetail | null>;
  issues(): Promise<Issues>;
  changes(q: ChangeQuery): Promise<Page<ChangeRow>>;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function apiGet<T>(path: string, params: Record<string, string | number | undefined> = {}): Promise<T> {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") qs.set(k, String(v));
  }
  const url = `/api/${path}${qs.size ? `?${qs}` : ""}`;
  // the session cookie (HttpOnly, SameSite=Strict) authenticates
  const res = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (!res.ok) throw new ApiError(res.status, (await res.text()) || res.statusText);
  return (await res.json()) as T;
}

/** Status of `filia manager`; `null` when served by `filia serve`. */
export function managerStatus(): Promise<ManagerStatus | null> {
  return apiGet<ManagerStatus | null>("manager");
}

export class ApiSource implements DataSource {
  readonly mode = "server" as const;

  /** `watch`: a watch of the manager; none for `filia serve`. */
  constructor(private watch: string | null = null) {}

  private get<T>(path: string, params: Record<string, string | number | undefined> = {}): Promise<T> {
    return apiGet<T>(path, this.watch ? { ...params, w: this.watch } : params);
  }

  overview() { return this.get<Overview>("overview"); }
  groups(q: GroupQuery) { return this.get<Page<GroupRow>>("groups", { ...q }); }
  async group(id: number) {
    try { return await this.get<GroupDetail>(`groups/${id}`); }
    catch (e) { if (e instanceof ApiError && e.status === 404) return null; throw e; }
  }
  pairs(q: PairQuery) { return this.get<Page<PairRow>>("pairs", { ...q }); }
  async pair(id: number) {
    try { return await this.get<PairDetail>(`pairs/${id}`); }
    catch (e) { if (e instanceof ApiError && e.status === 404) return null; throw e; }
  }
  issues() { return this.get<Issues>("issues"); }
  changes(q: ChangeQuery) { return this.get<Page<ChangeRow>>("changes", { ...q }); }
}

const MAX_LIMIT = 500;

function page<T>(all: T[], offset = 0, limit = 100): Page<T> {
  const l = Math.min(Math.max(limit, 1), MAX_LIMIT);
  return { total: all.length, offset, items: all.slice(offset, offset + l) };
}

const cmp = (a: number | string, b: number | string) => (a < b ? -1 : a > b ? 1 : 0);

/** Answers queries from an embedded snapshot, mirroring the SQL in filia-store. */
export class LocalSource implements DataSource {
  readonly mode = "export" as const;
  private groupById = new Map<number, GroupDetail>();
  private pairById = new Map<number, PairRow>();

  constructor(private snap: Snapshot) {
    for (const g of snap.groups) this.groupById.set(g.group.id, g);
    for (const p of snap.pairs) this.pairById.set(p.id, p);
  }

  async overview() { return this.snap.overview; }

  async groups(q: GroupQuery) {
    const needle = q.q?.trim().toLowerCase();
    let rows = this.snap.groups.filter((g) => {
      const kind = g.group.kind;
      if (q.kind === "truncated") { if (kind !== "partial" || g.group.truncated_count === 0) return false; }
      else if (q.kind && kind !== q.kind) return false;
      return !needle || g.members.some((m) => m.path.toLowerCase().includes(needle));
    }).map((g) => g.group);
    const sort = q.sort ?? "reclaimable";
    rows = rows.sort((a, b) => {
      switch (sort) {
        case "size": return cmp(b.size, a.size) || cmp(a.id, b.id);
        case "members": return cmp(b.member_count, a.member_count) || cmp(b.size, a.size) || cmp(a.id, b.id);
        case "path": return cmp(a.first_path, b.first_path) || cmp(a.id, b.id);
        default: return cmp(b.reclaimable_bytes, a.reclaimable_bytes) || cmp(b.size, a.size) || cmp(a.id, b.id);
      }
    });
    return page(rows, q.offset, q.limit);
  }

  async group(id: number) { return this.groupById.get(id) ?? null; }

  async pairs(q: PairQuery) {
    const needle = q.q?.trim().toLowerCase();
    const rel = q.relation;
    let rows = this.snap.pairs.filter((p) => {
      if (rel === "contains") { if (p.relation !== "a_contains_b" && p.relation !== "b_contains_a") return false; }
      else if (rel && p.relation !== rel) return false;
      return !needle || p.a.path.toLowerCase().includes(needle) || p.b.path.toLowerCase().includes(needle);
    });
    const sort = q.sort ?? "common";
    rows = rows.sort((a, b) => {
      switch (sort) {
        case "similarity": return cmp(b.jaccard, a.jaccard) || cmp(b.common, a.common) || cmp(a.id, b.id);
        case "unique": return cmp(b.only_a + b.only_b, a.only_a + a.only_b) || cmp(a.id, b.id);
        case "path": return cmp(a.a.path, b.a.path) || cmp(a.b.path, b.b.path) || cmp(a.id, b.id);
        default: return cmp(b.common, a.common) || cmp(b.jaccard, a.jaccard) || cmp(a.id, b.id);
      }
    });
    return page(rows, q.offset, q.limit);
  }

  async pair(id: number) {
    const pair = this.pairById.get(id);
    if (!pair) return null;
    const a_files = this.snap.folder_files[pair.a.id] ?? [];
    const b_files = this.snap.folder_files[pair.b.id] ?? [];
    const variants: Record<string, VariantView[]> = {};
    for (const f of [...a_files, ...b_files]) {
      if (f.partial_group !== null) variants[f.partial_group] = this.groupById.get(f.partial_group)?.variants ?? [];
    }
    return { pair, a_files, b_files, a_total: pair.a.file_count, b_total: pair.b.file_count, variants };
  }

  async issues() { return this.snap.issues; }

  async changes(q: ChangeQuery) {
    const needle = q.q?.trim().toLowerCase();
    // the snapshot is sorted like the SQL query: by path, then kind
    const rows = this.snap.changes.filter((c) =>
      (!q.kind || c.kind === q.kind)
      && (!needle || c.path.toLowerCase().includes(needle) || (c.from ?? "").toLowerCase().includes(needle)));
    return page(rows, q.offset, q.limit);
  }
}

/** Embedded snapshot → export mode; otherwise talk to the local server. */
export function createSource(): DataSource {
  const el = document.getElementById("filia-data");
  if (el?.textContent) return new LocalSource(JSON.parse(el.textContent) as Snapshot);
  return new ApiSource();
}
