import type {
  BlockDiff, BlockQuery, ChangeQuery, EvidenceQuery, FindingEvidence, FindingQuery, FindingRow, ChangeRow, Copies, HexDiff, HexQuery, CopyKind, CopyRow, FileRow, FolderRef, FolderSet, GroupDetail, GroupSet,
  SetFolder, SetQuery, SetRoot, SetRootQuery, TileFile, GroupQuery, GroupRow, Issues, Overview, Page, PairDetail, PairQuery, PairRow,
  LiveStatus, Snapshot, VariantView, CheckInfo, CheckStatus, PictureView,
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
  setRoots(q: SetRootQuery): Promise<Page<SetRoot>>;
  folderSet(root: number, q: SetQuery): Promise<FolderSet | null>;
  copies(file: number): Promise<Copies | null>;
  groupSet(group: number, q: SetQuery): Promise<GroupSet | null>;
  /** Byte comparison; reads the files, so only with a server (null in an export). */
  blockdiff(q: BlockQuery): Promise<BlockDiff | null>;
  hexdiff(q: HexQuery): Promise<HexDiff | null>;
  findings(q: FindingQuery): Promise<Page<FindingRow>>;
  /** The bytes behind a finding; reads the file, so only with a server (null in an export). */
  findingEvidence(id: number, q?: EvidenceQuery): Promise<FindingEvidence | null>;
  /** Where a picture of phase 5 comes from: the server's `/api/artifacts/ID`, or the data: URI
   *  embedded in the export; null when neither holds it. */
  pictureUrl(p: PictureView): string | null;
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

/** The scan running under `filia scan --serve`; null for `filia serve` (no scan runs there). */
export function liveStatus(): Promise<LiveStatus | null> {
  return apiGet<LiveStatus | null>("live");
}

/** The single-file checks of this server; null when it cannot check files (an older server, or none). */
export async function checkInfo(): Promise<CheckInfo | null> {
  try { return await apiGet<CheckInfo>("check"); }
  catch (e) { if (e instanceof ApiError && e.status === 404) return null; throw e; }
}

export function checkStatus(id: string): Promise<CheckStatus> {
  return apiGet<CheckStatus>(`check/${encodeURIComponent(id)}`);
}

/** Uploads one file (the raw bytes) for a single-file check: the one request that writes.
 *  The session cookie, the upload token in X-Filia-Token, and the page's own Origin (set by the browser). */
export async function uploadCheck(file: File, token: string, sandbox: boolean): Promise<{ id: string }> {
  const qs = new URLSearchParams({ name: file.name, sandbox: sandbox ? "1" : "0" });
  const res = await fetch(`/api/check?${qs}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-Filia-Token": token, "Content-Type": "application/octet-stream", Accept: "application/json" },
    body: file,
  });
  if (!res.ok) throw new ApiError(res.status, (await res.text()) || res.statusText);
  return (await res.json()) as { id: string };
}

export class ApiSource implements DataSource {
  readonly mode = "server" as const;

  /** `base`: "" for the server's own result, `check/<id>/r/` for a check's result. */
  constructor(private base = "") {}

  private get<T>(path: string, params: Record<string, string | number | undefined> = {}): Promise<T> {
    return apiGet<T>(this.base + path, params);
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
  setRoots(q: SetRootQuery) { return this.get<Page<SetRoot>>("sets", { ...q }); }
  folderSet(root: number, q: SetQuery) { return this.orNull(this.get<FolderSet>(`sets/${root}`, { ...q })); }
  copies(file: number) { return this.orNull(this.get<Copies>(`files/${file}/copies`)); }
  groupSet(group: number, q: SetQuery) { return this.orNull(this.get<GroupSet>(`groups/${group}/set`, { ...q })); }
  blockdiff(q: BlockQuery) { return this.orNull(this.get<BlockDiff>("blockdiff", { ...q })); }
  hexdiff(q: HexQuery) { return this.orNull(this.get<HexDiff>("hexdiff", { ...q })); }
  findings(q: FindingQuery) { return this.get<Page<FindingRow>>("findings", { ...q }); }
  findingEvidence(id: number, q: EvidenceQuery = {}) { return this.orNull(this.get<FindingEvidence>(`findings/${id}/evidence`, { ...q })); }
  pictureUrl(p: PictureView) { return p.id === null ? null : `/api/${this.base}artifacts/${p.id}`; }

  private async orNull<T>(p: Promise<T>): Promise<T | null> {
    try { return await p; }
    catch (e) { if (e instanceof ApiError && e.status === 404) return null; throw e; }
  }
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

  // folder sets, computed like Store::set_roots / folder_set / copies

  private files = new Map<number, FileRow>();
  private indexFiles() {
    if (this.files.size) return;
    for (const fs of Object.values(this.snap.folder_files)) for (const f of fs) this.files.set(f.id, f);
    for (const g of this.snap.groups) for (const f of g.members) this.files.set(f.id, f);
  }

  private tile(f: FileRow): TileFile {
    const pg = f.partial_group !== null ? this.groupById.get(f.partial_group) : undefined;
    const v = f.variant;
    let trunc_pct: number | null = null;
    if (f.truncated_of !== null) {
      this.indexFiles();
      const longest = this.files.get(f.truncated_of)?.size ?? 0;
      if (longest > 0) trunc_pct = Math.max(1, Math.floor((f.size * 100) / longest));
    }
    const isLonger = !!pg && v !== null && pg.variants.some((x) => x.prefix_of.includes(v));
    const complete = isLonger && trunc_pct === null;
    const copies = pg && v !== null ? pg.variants[v]?.files.length ?? 1
      : f.full_group !== null ? this.groupById.get(f.full_group)?.group.member_count ?? 1 : 1;
    const key = f.partial_group !== null && v !== null ? `p${f.partial_group}.${v}` : f.full_group !== null ? `g${f.full_group}` : `u${f.id}`;
    return {
      id: f.id, name: splitName(f.path), size: f.size, key, copies: Math.max(1, copies),
      trunc_pct, complete, other_version: f.partial_group !== null && trunc_pct === null && !complete,
    };
  }

  private partners(root: number) {
    return this.snap.pairs
      .filter((p) => p.a.id === root || p.b.id === root)
      .map((p) => {
        const aSide = p.a.id === root;
        const rel = p.relation === "identical" || p.relation === "overlap" ? p.relation
          : (p.relation === "a_contains_b") === aSide ? "root_contains" : "contains_root";
        return { pair: p, other: aSide ? p.b : p.a, rootRef: aSide ? p.a : p.b, partial: aSide ? p.partial_only_b : p.partial_only_a, rel };
      })
      .sort((x, y) =>
        cmp(y.pair.common + y.pair.partial_only_a + y.pair.partial_only_b, x.pair.common + x.pair.partial_only_a + x.pair.partial_only_b)
        || cmp(y.pair.jaccard, x.pair.jaccard) || cmp(x.other.path, y.other.path));
  }

  async setRoots(q: SetRootQuery) {
    const m = new Map<number, SetRoot>();
    for (const p of this.snap.pairs) {
      for (const f of [p.a, p.b]) {
        const r = m.get(f.id) ?? { folder: f, partners: 0, shared: 0 };
        r.partners += 1; r.shared += p.common;
        m.set(f.id, r);
      }
    }
    const needle = q.q?.trim().toLowerCase();
    const rows = [...m.values()]
      .filter((r) => !needle || r.folder.path.toLowerCase().includes(needle))
      .sort((a, b) => cmp(b.partners, a.partners) || cmp(b.shared, a.shared) || cmp(a.folder.path, b.folder.path));
    return page(rows, q.offset, q.limit);
  }

  async folderSet(root: number, q: SetQuery) {
    const all = this.partners(root);
    if (!all.length) return null;
    const files = Math.min(Math.max(q.files ?? 600, 1), 5000);
    const offset = q.offset ?? 0;
    const limit = Math.min(Math.max(q.limit ?? 20, 1), 100);
    const tiles = (id: number) => (this.snap.folder_files[id] ?? []).slice(0, files).map((f) => this.tile(f));
    const folders: SetFolder[] = [];
    const rootRef: FolderRef = all[0]!.rootRef;
    if (offset === 0) {
      const t = tiles(root);
      folders.push({ folder: rootRef, pair_id: null, files: t, relation: null, keep_this: null, reason: null,
        shared: t.filter((x) => x.copies > 1).length,
        partial: t.filter((x) => x.trunc_pct !== null || x.complete || x.other_version).length });
    }
    for (const p of all.slice(offset, offset + limit)) {
      folders.push({ folder: p.other, pair_id: p.pair.id, shared: p.pair.common, partial: p.partial, files: tiles(p.other.id),
        relation: p.rel as SetFolder["relation"], keep_this: p.pair.keep_folder === p.other.id, reason: p.pair.reason });
    }
    return { root: rootRef, partners: all.length, offset, folders };
  }

  async findings(q: FindingQuery) {
    // the snapshot is sorted like the SQL query: severity, rule, path
    const rank: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };
    const sev = q.severity ?? "";
    const min = sev.startsWith("atleast-") ? rank[sev.slice(8)] : undefined;
    const needle = q.q?.trim().toLowerCase();
    const rows = this.snap.findings.filter((f) =>
      (!sev || (min !== undefined ? rank[f.severity]! <= min : f.severity === sev))
      && (!q.rule || f.rule === q.rule)
      && (!needle || f.path.toLowerCase().includes(needle) || f.detail.toLowerCase().includes(needle)));
    return page(rows, q.offset, q.limit);
  }

  // the export holds no file contents
  async blockdiff(_q: BlockQuery): Promise<BlockDiff | null> { return null; }
  async hexdiff(_q: HexQuery): Promise<HexDiff | null> { return null; }
  async findingEvidence(_id: number, _q?: EvidenceQuery): Promise<FindingEvidence | null> { return null; }
  /** Only a data: URI of an image, as `filia export --html` embeds it. */
  pictureUrl(p: PictureView) { return p.data?.startsWith("data:image/png;base64,") ? p.data : null; }

  async groupSet(group: number, q: SetQuery) {
    const detail = this.groupById.get(group);
    if (!detail) return null;
    const files = Math.min(Math.max(q.files ?? 600, 1), 5000);
    const byFolder = new Map<number, number[]>();
    for (const m of detail.members) byFolder.set(m.folder_id, [...(byFolder.get(m.folder_id) ?? []), m.id]);
    const refs = [...byFolder.keys()].map((id) => this.snap.folders[id]).filter((r): r is FolderRef => !!r)
      .sort((a, b) => cmp(a.path, b.path));
    const offset = q.offset ?? 0;
    const limit = Math.min(Math.max(q.limit ?? 20, 1), 100);
    const folders: SetFolder[] = refs.slice(offset, offset + limit).map((r) => {
      const all = this.snap.folder_files[r.id] ?? [];
      const members = new Set(byFolder.get(r.id));
      // the first `files` files, plus every member wherever it is (name order)
      const shown = all.filter((f, i) => i < files || members.has(f.id));
      return { folder: r, pair_id: null, shared: members.size, partial: 0, relation: null, keep_this: null, reason: null,
        files: shown.map((f) => this.tile(f)) };
    });
    return { detail, folders_total: refs.length, offset, folders };
  }

  async copies(file: number) {
    this.indexFiles();
    const f = this.files.get(file);
    if (!f) return null;
    const row = (x: FileRow, kind: CopyKind): CopyRow => ({ file_id: x.id, path: x.path, size: x.size, kind });
    let all: CopyRow[] = [];
    const pg = f.partial_group !== null ? this.groupById.get(f.partial_group) : undefined;
    const fg = f.full_group !== null ? this.groupById.get(f.full_group) : undefined;
    if (pg && f.variant !== null) {
      const mine = f.variant;
      const pre = (s: number, l: number) => pg.variants[s]?.prefix_of.includes(l) ?? false;
      all = pg.members.map((x) => row(x,
        x.id === f.id ? "this" : x.variant === mine ? "identical" : x.variant !== null && pre(x.variant, mine) ? "truncated"
          : x.variant !== null && pre(mine, x.variant) ? "complete" : "other"));
    } else if (fg) {
      all = fg.members.map((x) => row(x, x.id === f.id ? "this" : "identical"));
    } else {
      all = [row(f, "this")];
    }
    const rank: Record<CopyKind, number> = { this: 0, identical: 1, complete: 2, truncated: 3, other: 4 };
    all.sort((a, b) => cmp(rank[a.kind], rank[b.kind]) || cmp(a.path, b.path));
    return {
      file: row(f, "this"),
      copies: all.filter((c) => c.kind === "this" || c.kind === "identical").length,
      total: all.length,
      items: all.slice(0, 1000),
    };
  }

  async changes(q: ChangeQuery) {
    const needle = q.q?.trim().toLowerCase();
    // the snapshot is sorted like the SQL query: by path, then kind
    const rows = this.snap.changes.filter((c) =>
      (!q.kind || c.kind === q.kind)
      && (!needle || c.path.toLowerCase().includes(needle) || (c.from ?? "").toLowerCase().includes(needle)));
    return page(rows, q.offset, q.limit);
  }
}

function splitName(p: string): string {
  return p.slice(Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\")) + 1);
}

/** Embedded snapshot → export mode; otherwise talk to the local server. */
export function createSource(): DataSource {
  const el = document.getElementById("filia-data");
  if (el?.textContent) return new LocalSource(JSON.parse(el.textContent) as Snapshot);
  return new ApiSource();
}
