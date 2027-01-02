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
  /** Nanoseconds since the Unix epoch; null where an older FILia did not record it. */
  started_ns: number | null;
  finished_ns: number | null;
  /** The configuration of the scan; null for results of FILia 0.1. */
  config: ConfigView | null;
  roots: string[];
  exclude: string[];
  ignore_files: string[];
  stats: Stats;
  changes: ChangeSummary | null;
  inspection: InspectionSummary | null;
  top_groups: GroupRow[];
  top_pairs: PairRow[];
  /** Phase 5, the sandbox, when it was enabled. */
  sandbox: SandboxView | null;
  /** The engine overview of a single-file check; null (or absent in older results) for a scan. */
  check?: CheckSummary | null;
}

// The single-file check, mirrors crates/filia-core/src/check.rs and crates/filia-web/src/check.rs
export type EngineState = "clean" | "findings" | "not-checked" | "not-installed" | "not-available" | "off" | "not-applicable" | "planned";
export interface EngineRow {
  key: string;
  /** "static", "sandbox", "observer" or "planned". */
  group: string;
  label: string;
  detail: string;
  state: EngineState;
  note: string;
  rules?: string[];
  worst?: Severity | null;
  findings: number;
  ms?: number | null;
  version?: string | null;
}
export interface EngineCounts { findings: number; clean: number; not_run: number; total: number }
export interface Upload { sent: number; stored: number; stopped?: string | null }
export interface CheckSummary {
  /** The name as given: attacker-controlled, shown as text only. */
  name: string;
  file: number;
  size: number;
  sha256: string;
  content?: string | null;
  extension?: string | null;
  verdict?: Severity | null;
  engines: EngineRow[];
  counts: EngineCounts;
  upload?: Upload | null;
  ms: number;
}
export interface HostEngine { state: EngineState; note: string }
export interface CheckHost { sandbox: HostEngine; sandbox_vm: HostEngine; yara: HostEngine; rulesets: string[] }
export interface LiveEngine {
  key: string; group: string; label: string;
  phase: "queued" | "running" | "done";
  state: EngineState | null; note: string; rules: string[]; worst: Severity | null;
}
export interface CheckStatus {
  id: string;
  name: string;
  size: number;
  sha256: string | null;
  state: "running" | "writing" | "done" | "failed";
  step: string;
  error: string | null;
  started_unix_ms: number;
  elapsed_ms: number;
  sandbox: boolean;
  engines: LiveEngine[];
  findings: Record<Severity, number>;
  upload: Upload | null;
}
export interface CheckInfo {
  upload: boolean;
  token: string | null;
  host: CheckHost | null;
  main: boolean;
  focus: string | null;
  busy: boolean;
  checks: CheckStatus[];
  dir: string;
  reserve: number;
  keep: boolean;
}

/** Phase 5 of a scan: the files selected for the sandbox. */
export interface SandboxView {
  select: string;
  selection: string;
  /** "done", "partial" (time budget reached), "not-run" (no engine, image or VM runtime), "failed", or "not-available" (older builds). */
  status: string;
  message: string;
  matched: number;
  total: number;
  /** outcome: "opened", "not-reached", "error", or "" when the phase did not run.
   *  android: the phone's state of the file: "pending", "done", "error", "not-run", or absent (not for the phone). */
  files: { file_id: number; path: string; reason: string; outcome?: string; android?: string }[];
  /** The pictures phase 5 made (audio spectrograms), per file: every file that has one. */
  pictures?: FilePictures[];
  /** The Android phase: the phone opens every file in scope after the rest of the scan, in the background. */
  android?: AndroidPhase;
}

/** The Android phase of phase 5 (in the background after the result is written). */
export interface AndroidPhase {
  /** "pending" (not started yet), "running", "paused" (stopped or out of time: resumable), "done", or "not-run". */
  status: string;
  message?: string;
  total: number;
  done: number;
  seconds?: number;
  reused?: number;
  updated_ns?: number;
}

/** The pictures of one file of phase 5. */
export interface FilePictures {
  file_id: number;
  path: string;
  items: PictureView[];
}

/** One picture of phase 5: the spectrogram of an audio file or of one audio stream of a video.
 *  Time runs left to right (0 to `ms`), frequency from 0 Hz at the bottom to `rate / 2` (Nyquist) at the top. */
export interface PictureView {
  /** Id in the result file (`/api/artifacts/ID`); null when the result does not hold it (see `note`, `path`). */
  id: number | null;
  name: string;
  /** "audio", and N of audio-spectrogram-N.png (the audio stream, from 0). */
  analysis: string;
  index: number;
  /** e.g. "audio stream 1 (aac, eng, 12.0 s)", or "audio" for an audio file. */
  label: string;
  /** Sample rate in Hz, 0 when not known. */
  rate: number;
  /** Length of the analysed samples in ms, 0 when not known. */
  ms: number;
  size: number;
  /** Why it is not in the result or this export. */
  note: string;
  /** Where an older FILia wrote it, next to the result file. */
  path: string;
  /** The PNG as a data: URI (the HTML export only). */
  data?: string;
}

/** A scan running under `filia scan --serve` (`/api/live`). */
export interface LiveStatus {
  state: "scanning" | "sandbox" | "writing" | "done" | "failed";
  error: string | null;
  started_unix_ms: number;
  elapsed_ms: number;
  output: string;
  roots: string[];
  config: string;
  step: number;
  steps: number;
  overall: number;
  phases: LivePhase[];
  found_files: number;
  found_bytes: number;
  read_bytes: number;
  inspected_files: number;
  duplicates: {
    full_groups: number; partial_groups: number; hardlink_groups: number; reclaimable_bytes: number; folder_pairs: number;
    top: { size: number; copies: number; reclaimable_bytes: number; paths: string[] }[];
  } | null;
  findings: { total: number; by_severity: Record<Severity, number>; items: { path: string; rule: string; severity: Severity; detail: string }[] };
  sandbox: { status: string; message: string; selected: number } | null;
}

export interface LivePhase {
  key: string;
  label: string;
  state: "pending" | "running" | "done" | "skipped";
  done: number;
  total: number;
  bytes: number;
  total_bytes: number;
  elapsed_ms: number;
  fraction: number | null;
  rate: number | null;
  rate_unit: "B/s" | "files/s";
  eta_secs: number | null;
  note: string | null;
}

export interface ConfigSource {
  kind: "defaults" | "file" | "result" | string;
  path?: string;
  sha256?: string;
  overrides?: string[];
}

/** The stored scan configuration (resolved TOML) and its values as JSON. */
export interface ConfigView {
  toml: string;
  values: {
    version?: number;
    scan?: { paths?: string[]; exclude?: string[]; exclude_from?: string[]; ignore_files?: boolean; follow_symlinks?: boolean; min_size?: number; prefix_size?: number };
    output?: { file?: string; keep?: number; json_pretty?: boolean };
    inspect?: { enabled?: boolean; scope?: string; rules?: string[]; time_limit?: number; open_archives?: boolean; temp_limit?: number; yara?: { enabled?: boolean; rulesets?: string[] } };
    sandbox?: { enabled?: boolean; select?: string; min_severity?: string; also_rules?: string[]; also_signals?: string[]; max_time?: number; runtime?: string };
    performance?: { threads?: number; split_rules?: boolean };
  } | null;
  sha256: string;
  inspect_sha256: string;
  source: ConfigSource;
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

// Byte comparison (filia serve only), mirrors filia-web/src/hexdiff.rs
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
// The bytes behind a finding (filia serve only), mirrors filia-web/src/evidence.rs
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
