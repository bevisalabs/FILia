//! JSON shapes served to the web UI (and embedded in the HTML export).
//! `ui/src/lib/types.ts` mirrors these types.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub tool_version: String,
    pub hasher: String,
    pub prefix_size: u64,
    /// When the result was written (Unix seconds).
    pub created_unix: u64,
    /// When the scan started and finished (with the inspection), nanoseconds
    /// since the Unix epoch; `None` where an older FILia did not record it.
    pub started_ns: Option<i64>,
    pub finished_ns: Option<i64>,
    /// The configuration of the scan; `None` for results of FILia 0.1.
    pub config: Option<ConfigView>,
    pub roots: Vec<String>,
    /// Exclude patterns of the scan.
    pub exclude: Vec<String>,
    /// `.filiaignore` files that were applied.
    pub ignore_files: Vec<String>,
    pub stats: filia_core::Stats,
    /// Set for a rescan (`scan --update`).
    pub changes: Option<ChangeSummary>,
    /// Set when the inspection add-on ran (`scan --inspect`).
    pub inspection: Option<InspectionSummary>,
    /// Largest wins first.
    pub top_groups: Vec<GroupRow>,
    /// Folder pairs with the most files in common.
    pub top_pairs: Vec<PairRow>,
    /// Phase 5, the sandbox, when it was enabled.
    pub sandbox: Option<SandboxView>,
    /// The engine overview of a single-file check (`filia check`, the
    /// upload of `filia serve`); `None` for a scan.
    #[serde(default)]
    pub check: Option<filia_core::CheckSummary>,
}

/// Phase 5 of the scan: the files selected for the sandbox.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxView {
    pub select: String,
    pub selection: String,
    /// `done`, `partial` (time budget), `not-run`, `failed`, or
    /// `not-available` (results of builds without the sandbox).
    pub status: String,
    pub message: String,
    pub matched: u64,
    /// All selected files (the first [`SandboxView::MAX_FILES`]).
    pub total: u64,
    pub files: Vec<SandboxFileRow>,
    /// The pictures phase 5 made (the audio analysis' spectrograms), per file: every file that
    /// has one, also beyond [`SandboxView::MAX_FILES`].
    #[serde(default)]
    pub pictures: Vec<FilePictures>,
    /// The Android phase (in the background after the rest of the scan), when selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<filia_core::AndroidPhase>,
}

impl SandboxView {
    pub const MAX_FILES: usize = 1000;
}

/// A picture as stored (`Store::artifact`).
#[derive(Debug, Clone)]
pub struct Artifact {
    pub file_id: u64,
    pub name: String,
    /// Always `image/png`.
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// The pictures of one file of phase 5.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilePictures {
    pub file_id: u64,
    pub path: String,
    pub items: Vec<PictureView>,
}

/// One picture of phase 5, e.g. the spectrogram of one audio stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PictureView {
    /// Id in the result file: `filia serve` serves it at `/api/artifacts/ID`; `None` when the
    /// result does not hold the picture (see `note`, `path`).
    pub id: Option<u64>,
    /// `audio-spectrogram-N.png`.
    pub name: String,
    /// The analysis that made it (`audio`) and its number N (the audio stream, from 0).
    pub analysis: String,
    pub index: u64,
    /// What it shows, e.g. `audio stream 1 (aac, eng, 12.0 s)`, `audio`.
    pub label: String,
    /// Sample rate in Hz (frequency axis 0 to `rate / 2`), 0 when not known.
    pub rate: u64,
    /// Length of the analysed samples in milliseconds (time axis), 0 when not known.
    pub ms: u64,
    pub size: u64,
    /// Why it is not in the result (or not in this export), empty otherwise.
    pub note: String,
    /// Where an older FILia wrote it, next to the result file.
    pub path: String,
    /// The PNG as a `data:` URI: only in the HTML export (within its size budget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

impl PictureView {
    /// The total size of the pictures the HTML export embeds; later ones are left out with a
    /// note (the server shows them all).
    pub const EXPORT_BUDGET: usize = 32 << 20;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxFileRow {
    pub file_id: u64,
    pub path: String,
    pub reason: String,
    /// `opened`, `not-reached`, `error`, or empty (the phase did not run).
    #[serde(default)]
    pub outcome: String,
    /// The phone: `pending`, `done`, `error`, `not-run`, or empty (not for the phone).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub android: String,
}

/// The configuration a result was made with.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigView {
    /// As stored: resolved TOML.
    pub toml: String,
    /// The same as JSON, for display.
    pub values: serde_json::Value,
    pub sha256: String,
    pub inspect_sha256: String,
    pub source: filia_core::ConfigSource,
}

/// Counts of a rescan; the lists are queried with [`ChangeQuery`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeSummary {
    pub fallback: Option<String>,
    pub previous_started_ns: Option<i64>,
    pub unchanged: u64,
    pub modified: u64,
    pub new: u64,
    pub moved: u64,
    pub removed: u64,
    pub dropped: u64,
}

impl ChangeSummary {
    pub fn of(c: &filia_core::Changes) -> Self {
        Self {
            fallback: c.fallback.clone(),
            previous_started_ns: c.previous_started_ns,
            unchanged: c.unchanged,
            modified: c.modified,
            new: c.new,
            moved: c.moved.len() as u64,
            removed: c.removed.len() as u64,
            dropped: c.dropped,
        }
    }
}

/// One entry of the change list: a new, modified, moved or removed file.
#[derive(Debug, Clone, Serialize)]
pub struct ChangeRow {
    /// `new`, `modified`, `moved` or `removed`.
    pub kind: String,
    pub path: String,
    /// Previous path of a moved file.
    pub from: Option<String>,
    /// How a move was recognized: `same_volume` or `content`.
    pub how: Option<String>,
    pub size: u64,
    /// The file in this scan (not set for removed files).
    pub file_id: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ChangeQuery {
    /// `new`, `modified`, `moved`, `removed`; empty: all four.
    pub kind: Option<String>,
    /// Substring of the path (or the previous path of a move).
    pub q: Option<String>,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_limit")]
    pub limit: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    pub total: u64,
    pub offset: u64,
    pub items: Vec<T>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupRow {
    pub id: u64,
    pub kind: String,
    /// Common size (full, hardlink) or largest variant (partial).
    pub size: u64,
    pub member_count: u64,
    pub reclaimable_bytes: u64,
    /// Files that are proven truncated copies (partial groups).
    pub truncated_count: u64,
    pub first_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRow {
    pub id: u64,
    pub path: String,
    pub folder_id: u64,
    pub size: u64,
    pub mtime: Option<i64>,
    pub full_md5: Option<String>,
    pub full_dup: bool,
    pub partial_dup: bool,
    pub full_group: Option<u64>,
    pub partial_group: Option<u64>,
    pub variant: Option<u64>,
    pub truncated_of: Option<u64>,
    pub truncated_of_path: Option<String>,
    pub hardlink_of: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VariantView {
    pub idx: u64,
    pub size: u64,
    pub full_md5: String,
    pub files: Vec<u64>,
    /// Indices of longer variants this one is an exact beginning of.
    pub prefix_of: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupDetail {
    pub group: GroupRow,
    pub members: Vec<FileRow>,
    pub variants: Vec<VariantView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderRef {
    pub id: u64,
    pub path: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub newest_mtime: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairRow {
    pub id: u64,
    pub a: FolderRef,
    pub b: FolderRef,
    pub relation: String,
    pub common: u64,
    pub only_a: u64,
    pub only_b: u64,
    pub partial_only_a: u64,
    pub partial_only_b: u64,
    pub a_more_complete: u64,
    pub b_more_complete: u64,
    pub jaccard: f64,
    pub keep: String,
    pub keep_folder: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairDetail {
    pub pair: PairRow,
    pub a_files: Vec<FileRow>,
    pub b_files: Vec<FileRow>,
    /// Set when a folder has more files than returned.
    pub a_total: u64,
    pub b_total: u64,
    /// Variants of the partial groups the listed files belong to.
    pub variants: BTreeMap<u64, Vec<VariantView>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IssueRow {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Issues {
    pub errors_total: u64,
    pub errors: Vec<IssueRow>,
    pub empty_total: u64,
    pub empty_files: Vec<String>,
}

/// Everything the UI needs, for the self-contained HTML export.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub overview: Overview,
    pub groups: Vec<GroupDetail>,
    pub pairs: Vec<PairRow>,
    /// Files of every folder that is part of a pair or holds a group member.
    pub folder_files: BTreeMap<u64, Vec<FileRow>>,
    /// Those folders.
    pub folders: BTreeMap<u64, FolderRef>,
    pub issues: Issues,
    /// All changes of a rescan, sorted by path (empty otherwise).
    pub changes: Vec<ChangeRow>,
    /// All findings of the inspection add-on (empty otherwise).
    pub findings: Vec<FindingRow>,
}

fn default_limit() -> u64 {
    100
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GroupQuery {
    /// `full`, `partial`, `hardlink`, or `truncated` (partial groups with truncated copies).
    pub kind: Option<String>,
    /// Substring of any member path (case-insensitive for ASCII).
    pub q: Option<String>,
    /// `reclaimable` (default), `size`, `members`, `path`.
    pub sort: Option<String>,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_limit")]
    pub limit: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PairQuery {
    /// `identical`, `contains`, `overlap`.
    pub relation: Option<String>,
    /// Substring of either folder path.
    pub q: Option<String>,
    /// `common` (default), `similarity`, `unique`, `path`.
    pub sort: Option<String>,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_limit")]
    pub limit: u64,
}

/// A folder that shares files with other folders, as an entry point to its set.
#[derive(Debug, Clone, Serialize)]
pub struct SetRoot {
    pub folder: FolderRef,
    /// Folders that share at least one file with it.
    pub partners: u64,
    /// Identical files in common, summed over all partners.
    pub shared: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SetRootQuery {
    /// Substring of the folder path.
    pub q: Option<String>,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_limit")]
    pub limit: u64,
}

/// One file as a tile of the tile map.
#[derive(Debug, Clone, Serialize)]
pub struct TileFile {
    pub id: u64,
    /// File name without the folder.
    pub name: String,
    pub size: u64,
    /// Equal for files with identical content: `p<group>.<variant>`,
    /// `g<group>`, or `u<file>` for a file without copies.
    pub key: String,
    /// Files with this exact content in the whole scan, this one included.
    pub copies: u64,
    /// A truncated copy: its size in percent of the longest version.
    pub trunc_pct: Option<u64>,
    /// The longest version; other files are truncated copies of it.
    pub complete: bool,
    /// Shares the first bytes with other files, but is neither a truncated copy
    /// nor a complete version of them (an edited version).
    pub other_version: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetFolder {
    pub folder: FolderRef,
    /// The folder pair with the set's root (`None` for the root itself).
    pub pair_id: Option<u64>,
    /// Identical files in common with the root (the root: its files with copies).
    pub shared: u64,
    /// Files in different versions, compared with the root.
    pub partial: u64,
    /// Compared with the root: `identical`, `root_contains`, `contains_root`, `overlap`.
    pub relation: Option<String>,
    /// The suggestion of the pair with the root: keep this folder (`true`) or the root.
    pub keep_this: Option<bool>,
    /// Why, in words.
    pub reason: Option<String>,
    /// Tiles listed; at most the query's `files`.
    pub files: Vec<TileFile>,
}

/// A folder and every folder that shares files with it, most shared first.
#[derive(Debug, Clone, Serialize)]
pub struct FolderSet {
    pub root: FolderRef,
    /// Folders sharing files with the root (the root not counted).
    pub partners: u64,
    pub offset: u64,
    /// The root first (on the first page), then the partners.
    pub folders: Vec<SetFolder>,
}

fn default_set_limit() -> u64 {
    20
}
fn default_set_files() -> u64 {
    600
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetQuery {
    /// Partner folders to skip (paging).
    #[serde(default)]
    pub offset: u64,
    /// Partner folders to return (at most 100).
    #[serde(default = "default_set_limit")]
    pub limit: u64,
    /// Tiles per folder (at most 5000).
    #[serde(default = "default_set_files")]
    pub files: u64,
}

impl Default for SetQuery {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: default_set_limit(),
            files: default_set_files(),
        }
    }
}

/// A duplicate group with the folders that hold its files, as tile maps.
#[derive(Debug, Clone, Serialize)]
pub struct GroupSet {
    pub detail: GroupDetail,
    /// Folders holding at least one member.
    pub folders_total: u64,
    pub offset: u64,
    /// Sorted by path; `shared` = members in that folder.
    pub folders: Vec<SetFolder>,
}

/// A file of the report on disk (for reading its bytes, e.g. a hex diff).
#[derive(Debug, Clone)]
pub struct FileLocation {
    pub id: u64,
    pub path: std::path::PathBuf,
    pub display: String,
    pub size: u64,
    pub mtime: Option<i64>,
}

/// Where a file's content occurs.
#[derive(Debug, Clone, Serialize)]
pub struct CopyRow {
    pub file_id: u64,
    pub path: String,
    pub size: u64,
    /// `this`, `identical`, `truncated` (a truncated copy of this file),
    /// `complete` (this file is a truncated copy of it) or `other` (another version).
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Copies {
    pub file: CopyRow,
    /// Files with exactly this content, this one included.
    pub copies: u64,
    /// All rows, of which `items` lists at most 1000.
    pub total: u64,
    pub items: Vec<CopyRow>,
}

/// Counts of the inspection add-on.
#[derive(Debug, Clone, Serialize)]
pub struct InspectionSummary {
    pub rulesets: Vec<String>,
    /// Photos and videos inspected, and how many results came from the previous scan.
    pub inspected: u64,
    pub reused: u64,
    /// The inspected files by how far they were looked at (fully, partly, by
    /// name only, not at all); `None` in results of older FILia versions.
    pub covered: Option<filia_core::CoverageCounts>,
    /// Findings in all.
    pub total: u64,
    /// Files with at least one finding.
    pub files: u64,
    /// "high", "medium", "low", "info" → count (all four present).
    pub by_severity: BTreeMap<String, u64>,
    /// The rules that fired, highest severity first, with their counts.
    pub rules: Vec<RuleCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleCount {
    #[serde(flatten)]
    pub rule: filia_core::RuleInfo,
    pub count: u64,
}

/// One finding, with its file.
#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    /// Id of the finding in this result.
    pub id: u64,
    pub file_id: u64,
    pub path: String,
    pub size: u64,
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub offset: Option<u64>,
    /// The bytes behind the finding are stored (see `Store::finding`).
    pub has_evidence: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FindingQuery {
    /// "high", "medium", "low", "info", or "atleast-medium" etc.; empty: all.
    pub severity: Option<String>,
    /// A rule id.
    pub rule: Option<String>,
    /// Substring of the path or the detail.
    pub q: Option<String>,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_limit")]
    pub limit: u64,
}
