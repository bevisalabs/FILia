// Mirrors crates/filia-store/src/view.rs

export interface Stats {
  files: number;
  folders: number;
  bytes_total: number;
  bytes_hashed: number;
  prefix_hashed_files: number;
  full_hashed_files: number;
  empty_files: number;
  full_groups: number;
  partial_groups: number;
  hardlink_groups: number;
  reclaimable_bytes: number;
  truncated_files: number;
  folder_pairs: number;
  errors: number;
  excluded: number;
  reused_files: number;
}

export type Kind = "full" | "partial" | "hardlink";

export interface GroupRow {
  id: number;
  kind: Kind;
  size: number;
  member_count: number;
  reclaimable_bytes: number;
  truncated_count: number;
  first_path: string;
}

export interface FileRow {
  id: number;
  path: string;
  folder_id: number;
  size: number;
  mtime: number | null;
  full_md5: string | null;
  full_dup: boolean;
  partial_dup: boolean;
  full_group: number | null;
  partial_group: number | null;
  variant: number | null;
  truncated_of: number | null;
  truncated_of_path: string | null;
  hardlink_of: number | null;
}

export interface VariantView {
  idx: number;
  size: number;
  full_md5: string;
  files: number[];
  prefix_of: number[];
}

export interface GroupDetail {
  group: GroupRow;
  members: FileRow[];
  variants: VariantView[];
}

export interface FolderRef {
  id: number;
  path: string;
  file_count: number;
  total_bytes: number;
  newest_mtime: number | null;
}

export type Relation = "identical" | "a_contains_b" | "b_contains_a" | "overlap";

export interface PairRow {
  id: number;
  a: FolderRef;
  b: FolderRef;
  relation: Relation;
  common: number;
  only_a: number;
  only_b: number;
  partial_only_a: number;
  partial_only_b: number;
  a_more_complete: number;
  b_more_complete: number;
  jaccard: number;
  keep: "A" | "B";
  keep_folder: number;
  reason: string;
}

export interface PairDetail {
  pair: PairRow;
  a_files: FileRow[];
  b_files: FileRow[];
  a_total: number;
  b_total: number;
  variants: Record<string, VariantView[]>;
}

export interface Issues {
  errors_total: number;
  errors: { path: string; message: string }[];
  empty_total: number;
  empty_files: string[];
}

export interface Overview {
  tool_version: string;
  hasher: string;
  prefix_size: number;
  created_unix: number;
  roots: string[];
  exclude: string[];
  ignore_files: string[];
  stats: Stats;
  changes: ChangeSummary | null;
  inspection: InspectionSummary | null;
  top_groups: GroupRow[];
  top_pairs: PairRow[];
}

export interface ChangeSummary {
  fallback: string | null;
  previous_started_ns: number | null;
  unchanged: number;
  modified: number;
  new: number;
  moved: number;
  removed: number;
  dropped: number;
}

export type ChangeKind = "new" | "modified" | "moved" | "removed";

export interface ChangeRow {
  kind: ChangeKind;
  path: string;
  from: string | null;
  how: "same_volume" | "content" | null;
  size: number;
  file_id: number | null;
}

export interface ChangeQuery {
  kind?: string;
  q?: string;
  offset?: number;
  limit?: number;
}

export interface Page<T> {
  total: number;
  offset: number;
  items: T[];
}

export interface Snapshot {
  overview: Overview;
  groups: GroupDetail[];
  pairs: PairRow[];
  folder_files: Record<string, FileRow[]>;
  folders: Record<string, FolderRef>;
  issues: Issues;
  changes: ChangeRow[];
  findings: FindingRow[];
}

export interface GroupQuery {
  kind?: string;
  q?: string;
  sort?: string;
  offset?: number;
  limit?: number;
}

export interface PairQuery {
  relation?: string;
  q?: string;
  sort?: string;
  offset?: number;
  limit?: number;
}

// Manager (`filia manager`), mirrors crates/filia-manager/src/{manager,history}.rs

export interface RunChanges {
  new: number;
  modified: number;
  moved: number;
  removed: number;
  fallback?: string;
}

export interface Run {
  started_unix: number;
  finished_unix: number;
  ok: boolean;
  error?: string;
  report?: string;
  files: number;
  bytes_total: number;
  bytes_read: number;
  reused_files: number;
  full_groups: number;
  partial_groups: number;
  reclaimable_bytes: number;
  errors: number;
  changes?: RunChanges;
  findings?: number;
}

export interface RunningInfo {
  started_unix: number;
  phase: "walk" | "prefix" | "full" | "folders";
  done: number;
  total: number;
  bytes_done: number;
  bytes_total: number;
}

export interface WatchStatus {
  name: string;
  paths: string[];
  every: string | null;
  exclude: string[];
  config_error: string | null;
  start_error: string | null;
  running: RunningInfo | null;
  next_run_unix: number | null;
  has_report: boolean;
  report_file: string | null;
  history: Run[];
}

export interface ManagerStatus {
  now_unix: number;
  home: string;
  watches: WatchStatus[];
}

// Folder sets (tile maps of many folders), mirrors view.rs

export interface SetRoot { folder: FolderRef; partners: number; shared: number }
export interface SetRootQuery { q?: string; offset?: number; limit?: number }

export interface TileFile {
  id: number;
  name: string;
  size: number;
  key: string;
  copies: number;
  trunc_pct: number | null;
  complete: boolean;
  other_version: boolean;
}

export interface SetFolder {
  folder: FolderRef;
  pair_id: number | null;
  shared: number;
  partial: number;
  /** Compared with the root. */
  relation: "identical" | "root_contains" | "contains_root" | "overlap" | null;
  keep_this: boolean | null;
  reason: string | null;
  files: TileFile[];
}

export interface GroupSet { detail: GroupDetail; folders_total: number; offset: number; folders: SetFolder[] }

export interface FolderSet { root: FolderRef; partners: number; offset: number; folders: SetFolder[] }
export interface SetQuery { offset?: number; limit?: number; files?: number }

export type CopyKind = "this" | "identical" | "truncated" | "complete" | "other";
export interface CopyRow { file_id: number; path: string; size: number; kind: CopyKind }
export interface Copies { file: CopyRow; copies: number; total: number; items: CopyRow[] }

// Byte comparison (filia serve / manager only), mirrors filia-web/src/hexdiff.rs
export interface HexSide { id: number; path: string; size: number; changed: boolean }
export interface HexDiff {
  a: HexSide; b: HexSide;
  diff: number | null; searched_to: number; identical_to_end: boolean; at_end_of_shorter: boolean;
  start: number; len: number; a_hex: string; b_hex: string;
}
export interface HexQuery { a: number; b: number; from?: number; at?: number; len?: number }
export interface BlockDiff { a: HexSide; b: HexSide; block: number; diff_blocks: number[]; more: boolean; compared_to: number }
export interface BlockQuery { a: number; b: number; block?: number }

// Inspection add-on (anomalies in photos and videos), mirrors view.rs
export type Severity = "high" | "medium" | "low" | "info";
export interface RuleCount {
  id: string; severity: Severity; title: string; description: string; references: string[]; ruleset: string; count: number;
}
// How far the inspected files were looked at (null in older results)
export interface CoverageCounts { full: number; partial: number; name_only: number; none: number }
export interface InspectionSummary {
  rulesets: string[]; inspected: number; reused: number; covered: CoverageCounts | null; total: number; files: number;
  by_severity: Record<Severity, number>; rules: RuleCount[];
}
export interface FindingRow {
  id: number; file_id: number; path: string; size: number; rule: string; severity: Severity; title: string; detail: string; offset: number | null;
  /** The bytes behind the finding are stored (results of FILia 0.1.4 and later). */
  has_evidence: boolean;
}
// The bytes behind a finding (filia serve / manager only), mirrors filia-web/src/evidence.rs
export interface FindingEvidence {
  finding: FindingRow;
  /** What the rule saw at scan time; `offset` is null when the bytes are not a copy of the file (names, decoded text). */
  evidence: { location: string; offset: number | null; hex: string; start: number; len: number } | null;
  file: HexSide | null; file_error: string | null;
  /** The file as it is now, around the match. */
  window: { start: number; len: number; hex: string } | null;
  /** File range of the match: [offset, length]. */
  mark: [number, number] | null;
}
export interface EvidenceQuery { at?: number; len?: number }
export interface FindingQuery { severity?: string; rule?: string; q?: string; offset?: number; limit?: number }
