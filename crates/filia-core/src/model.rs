//! Data model of a scan result. Serialized as the JSON report.

use crate::hash::Digest;
use crate::util::{ser_path, ser_paths};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub type FileId = usize;
pub type FolderId = usize;
pub type GroupId = usize;

/// Version of the report layout; bump on incompatible changes.
pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub id: FileId,
    #[serde(serialize_with = "ser_path")]
    pub path: PathBuf,
    pub size: u64,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: Option<i64>,
    /// Modification time in nanoseconds; used to recognize unchanged files on a rescan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtime_ns: Option<i64>,
    /// Status change time in nanoseconds (Unix only); changes on every write,
    /// even if a program restores the mtime afterwards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctime_ns: Option<i64>,
    /// `(device, inode)` (Unix only); recognizes moves within a volume.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inode: Option<(u64, u64)>,
    pub folder: FolderId,
    /// MD5 (or configured hasher) of the first `prefix_size` bytes.
    pub prefix_digest: Option<Digest>,
    /// Digest of the whole content, only computed when needed.
    pub full_digest: Option<Digest>,
    /// Has at least one other file with identical content.
    pub full_dup: bool,
    /// Shares the prefix with at least one file whose content differs.
    pub partial_dup: bool,
    /// This file is an exact beginning of a longer file (a truncated copy, e.g. an
    /// interrupted download). Points to a file of the longest such version.
    /// Proven by full comparison.
    pub truncated_of: Option<FileId>,
    /// Set when this path is a hardlink of an earlier file (same inode).
    pub hardlink_of: Option<FileId>,
    /// Digests of the first `k` bytes for the sizes `k` of shorter files that
    /// share this file's prefix. They prove truncated copies and are kept so a
    /// rescan does not have to read the file again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checkpoints: Vec<(u64, Digest)>,
    /// How the file changed since the previous scan (`None` without `--update`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
}

/// Classification of a file relative to the previous scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Same path, size and timestamps: results reused, nothing read.
    Unchanged,
    /// New path that matches a file that disappeared (see [`Move`]).
    Moved,
    /// Same path, but size or timestamps differ: read again.
    Modified,
    /// No counterpart in the previous scan.
    New,
}

impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Moved => "moved",
            Self::Modified => "modified",
            Self::New => "new",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Unchanged, Self::Moved, Self::Modified, Self::New]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// How a moved file was recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveKind {
    /// Same device and inode (a rename or move within one volume); nothing read.
    SameVolume,
    /// Same size, mtime and prefix digest as a file that disappeared (e.g. a
    /// move to another volume); only the prefix was read.
    Content,
}

impl MoveKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SameVolume => "same_volume",
            Self::Content => "content",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::SameVolume, Self::Content]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Move {
    pub file: FileId,
    #[serde(serialize_with = "ser_path")]
    pub from: PathBuf,
    pub how: MoveKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct Removed {
    #[serde(serialize_with = "ser_path")]
    pub path: PathBuf,
    pub size: u64,
}

/// How serious an anomaly found by the inspection add-on is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Info, Self::Low, Self::Medium, Self::High]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// An anomaly in a file, reported by a rule of the inspection add-on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub file: FileId,
    /// Id of the rule that fired.
    pub rule: String,
    pub severity: Severity,
    /// What was found and where (location, matched text, sizes).
    pub detail: String,
    /// Byte offset of the anomaly, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// The bytes that led to the finding, as the rule saw them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

/// The bytes behind a finding: the matched text with what surrounds it (e.g.
/// the whole script in a metadata field), or the start of the data a check
/// reported (appended data, a disguised file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Where the bytes come from, e.g. "EXIF ImageDescription", "file name",
    /// "data after the end of the JPEG image".
    pub location: String,
    /// File offset of the first byte, if the bytes are an exact copy of the
    /// file there (not for names, or text decoded from UTF-16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// At most [`Evidence::MAX`] bytes.
    #[serde(with = "hex_bytes")]
    pub bytes: Vec<u8>,
    /// The part of `bytes` that matched: `bytes[start..start + len]`.
    pub start: u32,
    pub len: u32,
}

impl Evidence {
    /// Most bytes kept per finding.
    pub const MAX: usize = 4096;
    /// Bytes kept before the match.
    pub const BEFORE: usize = 512;

    /// The bytes around `region[start..end]`: from up to [`Self::BEFORE`]
    /// bytes before the match to at most [`Self::MAX`] bytes in all.
    /// `offset`: file offset of `region[0]`, if `region` is a copy of the file.
    pub fn around(
        location: impl Into<String>,
        offset: Option<u64>,
        region: &[u8],
        start: usize,
        end: usize,
    ) -> Self {
        let end = end.min(region.len());
        let start = start.min(end);
        let from = start.saturating_sub(Self::BEFORE);
        let to = region.len().min(from + Self::MAX);
        let end = end.min(to);
        Self {
            location: location.into(),
            offset: offset.map(|o| o + from as u64),
            bytes: region[from..to].to_vec(),
            start: (start - from) as u32,
            len: (end - start) as u32,
        }
    }

    /// The bytes as hex digits, two per byte.
    pub fn hex(&self) -> String {
        hex_bytes::encode(&self.bytes)
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn encode(b: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b {
            s.push(D[(x >> 4) as usize] as char);
            s.push(D[(x & 15) as usize] as char);
        }
        s
    }

    pub fn decode(s: &str) -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            return None;
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
            .collect()
    }

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        decode(&s).ok_or_else(|| D::Error::custom("expected hex digits"))
    }
}

pub use hex_bytes::decode as decode_hex;

/// A rule that fired, as described by its ruleset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleInfo {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub references: Vec<String>,
    /// `name@version` of the ruleset it comes from.
    pub ruleset: String,
}

/// Result of the optional inspection add-on (`scan --inspect`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Inspection {
    /// `name@version` of every ruleset used.
    pub rulesets: Vec<String>,
    /// Files inspected: photos, videos, PDFs and archives by name and content, other files
    /// by name only.
    pub inspected: u64,
    /// Of those, results taken over from the previous scan (rescans).
    #[serde(default)]
    pub reused: u64,
    /// Sorted by severity (highest first), then file.
    pub findings: Vec<Finding>,
    /// The rules that fired.
    pub rules: Vec<RuleInfo>,
    /// How far each inspected file was looked at, by file id. Findings say
    /// what was found; this says where nothing *could* have been found
    /// (an archive that was not opened, a check stopped by a guard, a file
    /// read by name only). Empty in results of older FILia versions.
    #[serde(default)]
    pub coverage: Vec<FileCoverage>,
    /// The files of `coverage` counted by level.
    #[serde(default)]
    pub covered: CoverageCounts,
}

/// How completely the inspection add-on looked at one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageLevel {
    /// Name and whole content checked, with every file inside it (an
    /// archive that was opened and whose files were all checked).
    Full,
    /// Content checked, but part of it was not: an archive or attachment
    /// that was not opened, encrypted members, a guard (time, temporary
    /// space) that stopped the check. `reasons` says which.
    Partial,
    /// By design only the name (and the type of the content) was checked:
    /// the content is not a photo, video, PDF or archive (default scope).
    NameOnly,
    /// The content could not be checked at all (it could not be read).
    None,
}

impl CoverageLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::NameOnly => "name_only",
            Self::None => "none",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Full, Self::Partial, Self::NameOnly, Self::None]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// The coverage of one file of a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCoverage {
    pub file: FileId,
    #[serde(flatten)]
    pub coverage: Coverage,
}

/// How far the inspection looked at one file, and why not further.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Coverage {
    pub level: CoverageLevel,
    /// The inspection stages that ran on it, in order: `name` (name
    /// checks), `identify` (type from the content), `walk` (structure,
    /// unpacking), `rules`.
    pub stages: Vec<String>,
    /// What the content is (a type id such as `jpeg` or `zip`, or a format
    /// name for types FILia only identifies), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Files inside it that were checked (archive members, attachments,
    /// data appended to an image), at every depth.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub inside: u64,
    /// Why it is not `full` (empty when it is).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Files counted by [`CoverageLevel`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageCounts {
    pub full: u64,
    pub partial: u64,
    pub name_only: u64,
    pub none: u64,
}

impl CoverageCounts {
    pub fn of<'a>(c: impl IntoIterator<Item = &'a FileCoverage>) -> Self {
        let mut n = Self::default();
        for c in c {
            n.add(c.coverage.level);
        }
        n
    }
    pub fn add(&mut self, l: CoverageLevel) {
        match l {
            CoverageLevel::Full => self.full += 1,
            CoverageLevel::Partial => self.partial += 1,
            CoverageLevel::NameOnly => self.name_only += 1,
            CoverageLevel::None => self.none += 1,
        }
    }
    /// The one-line summary printed after a scan, e.g. "12 files fully
    /// inspected, 2 partly, 30 by name only, 0 not inspected".
    pub fn line(&self) -> String {
        format!(
            "{} files fully inspected, {} partly, {} by name only, {} not inspected",
            self.full, self.partial, self.name_only, self.none
        )
    }
}

/// What changed since the previous scan (`scan --update`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Changes {
    /// Why results of the previous scan could not be reused (different hash
    /// algorithm, prefix size or result format). Changes are still classified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// Start of the previous scan, nanoseconds since the Unix epoch.
    pub previous_started_ns: Option<i64>,
    pub unchanged: u64,
    pub modified: u64,
    pub new: u64,
    /// Files of the previous scan found under a new path. Sorted by `file`.
    pub moved: Vec<Move>,
    /// Files of the previous scan that are gone. Sorted by path.
    pub removed: Vec<Removed>,
    /// Files of the previous scan that are outside the current roots or
    /// excluded now; they are neither removed nor compared.
    pub dropped: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Folder {
    pub id: FolderId,
    #[serde(serialize_with = "ser_path")]
    pub path: PathBuf,
    /// Number of regular files directly inside this folder.
    pub file_count: u64,
    pub total_bytes: u64,
    pub newest_mtime: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Identical content.
    Full,
    /// Same first `prefix_size` bytes, but content differs (e.g. truncated or edited copy).
    Partial,
    /// Several paths to the same inode; deleting one frees nothing.
    Hardlink,
}

impl MatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Hardlink => "hardlink",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Full, Self::Partial, Self::Hardlink]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DupGroup {
    pub id: GroupId,
    pub kind: MatchKind,
    /// Common size (`Full`, `Hardlink`); `None` for `Partial` groups.
    pub size: Option<u64>,
    pub prefix_digest: Option<Digest>,
    pub full_digest: Option<Digest>,
    pub members: Vec<FileId>,
    /// Bytes freed by keeping one copy (`Full` only, hardlinks not counted twice).
    pub reclaimable_bytes: u64,
    /// `Partial` only: the distinct contents sharing the prefix.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<Variant>,
}

/// One distinct content within a partial group.
#[derive(Debug, Clone, Serialize)]
pub struct Variant {
    pub size: u64,
    pub full_digest: Digest,
    /// Files with exactly this content (identical copies, hardlinks).
    pub files: Vec<FileId>,
    /// Indices of longer variants of which this one is an exact beginning,
    /// i.e. this variant is a truncated copy of them. Empty: it diverges.
    pub prefix_of: Vec<usize>,
}

impl Variant {
    pub fn is_truncated(&self) -> bool {
        !self.prefix_of.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderRelation {
    /// Same content multiset.
    Identical,
    /// A contains every file of B (and more).
    AContainsB,
    /// B contains every file of A (and more).
    BContainsA,
    /// Some files in common, some unique on both sides.
    Overlap,
}

impl FolderRelation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identical => "identical",
            Self::AContainsB => "a_contains_b",
            Self::BContainsA => "b_contains_a",
            Self::Overlap => "overlap",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Identical,
            Self::AContainsB,
            Self::BContainsA,
            Self::Overlap,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Side {
    A,
    B,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderPair {
    pub a: FolderId,
    pub b: FolderId,
    pub relation: FolderRelation,
    /// Files with identical content in both folders (multiset intersection).
    pub common: u64,
    /// Files of A without an identical counterpart in B.
    pub only_a: u64,
    pub only_b: u64,
    /// Of `only_a`: files that have a differing version (partial match) in B.
    pub partial_only_a: u64,
    pub partial_only_b: u64,
    /// Partial groups where B holds a truncated copy of a version present in A
    /// (proven by full comparison), i.e. A has the more complete files.
    pub a_more_complete: u64,
    pub b_more_complete: u64,
    /// `common / (common + only_a + only_b)`.
    pub jaccard: f64,
    pub keep: Side,
    pub keep_folder: FolderId,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanIssue {
    #[serde(serialize_with = "ser_path")]
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub files: u64,
    pub folders: u64,
    pub bytes_total: u64,
    /// Bytes actually read for hashing; shows the effect of the prefix stage.
    pub bytes_hashed: u64,
    pub prefix_hashed_files: u64,
    pub full_hashed_files: u64,
    pub empty_files: u64,
    pub full_groups: u64,
    pub partial_groups: u64,
    pub hardlink_groups: u64,
    pub reclaimable_bytes: u64,
    /// Files proven to be truncated copies of a longer file.
    pub truncated_files: u64,
    pub folder_pairs: u64,
    pub errors: u64,
    /// Files and folders skipped by exclude patterns (a folder counts once).
    #[serde(default)]
    pub excluded: u64,
    /// Files whose digests were taken from the previous scan instead of being read.
    #[serde(default)]
    pub reused_files: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub hasher: String,
    pub prefix_size: u64,
    /// When the scan started, nanoseconds since the Unix epoch.
    pub started_ns: Option<i64>,
    /// When the scan (with the inspection, if any) finished, nanoseconds since
    /// the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_ns: Option<i64>,
    #[serde(serialize_with = "ser_paths")]
    pub roots: Vec<PathBuf>,
    /// Exclude patterns given on the command line.
    pub exclude: Vec<String>,
    /// `.filiaignore` files that were applied.
    #[serde(serialize_with = "ser_paths")]
    pub ignore_files: Vec<PathBuf>,
    pub files: Vec<FileEntry>,
    pub folders: Vec<Folder>,
    pub groups: Vec<DupGroup>,
    pub folder_pairs: Vec<FolderPair>,
    pub empty_files: Vec<FileId>,
    pub errors: Vec<ScanIssue>,
    pub stats: Stats,
    /// Set by `scan --update`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<Changes>,
    /// Set by the inspection add-on (`inspect.enabled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<Inspection>,
    /// The configuration the scan ran with (`None` in results of FILia 0.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ConfigRecord>,
    /// Phase 5, the sandbox (`sandbox.enabled`): which files were selected
    /// and what became of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxPhase>,
    /// Set by a single-file check (`filia check`, the upload of `filia
    /// serve`): one row per engine of the investigation tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<crate::check::CheckSummary>,
}

/// Phase 5 of a scan: the files selected for the sandbox, and its outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPhase {
    /// `suspicious`, `containers`, `in-scope` or `all`.
    pub select: String,
    /// The selection in words.
    pub selection: String,
    /// `done` (every selected file opened), `partial` (the time budget
    /// `sandbox.max_time` ran out: some files were not reached), `not-run`
    /// (no container engine, image or VM runtime: nothing was opened, the
    /// static result stands alone), `failed`; `not-available` in results of
    /// builds without the sandbox.
    pub status: String,
    /// What happened, for people.
    pub message: String,
    /// Files that matched the selection.
    pub matched: u64,
    /// The selected files, in the order they were sent (the most suspicious
    /// first), each with what became of it.
    pub files: Vec<SandboxFile>,
    /// The Android guest's phase (`sandbox.guests` has `"android"`): it opens every file in
    /// scope the phone can open, after the rest of the scan, in the background (owner, 2 Jan
    /// 2027); `status` and the other fields above describe the rest (Linux VMs, analyses).
    /// `None` when Android is not selected, and in results of older FILia versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<AndroidPhase>,
}

impl SandboxPhase {
    /// Whether the dynamic check ran (fully or until its time budget).
    pub fn ran(&self) -> bool {
        matches!(self.status.as_str(), "done" | "partial")
    }

    /// The files the phone still has to open.
    pub fn android_pending(&self) -> usize {
        self.files
            .iter()
            .filter(|f| f.android == ANDROID_PENDING)
            .count()
    }

    /// The files the phone opened or tried to (done or error).
    pub fn android_done(&self) -> usize {
        self.files
            .iter()
            .filter(|f| f.android == ANDROID_DONE || f.android == ANDROID_ERROR)
            .count()
    }

    /// Whether the Android phase still has work: pending files and not given up.
    pub fn android_open(&self) -> bool {
        self.android
            .as_ref()
            .is_some_and(|a| a.status != "not-run" && a.status != "done")
            && self.android_pending() > 0
    }

    /// Recounts [`AndroidPhase::total`] and [`AndroidPhase::done`] from the files.
    pub fn recount_android(&mut self) {
        let total = self.files.iter().filter(|f| !f.android.is_empty()).count() as u64;
        let done = self.android_done() as u64;
        if let Some(a) = self.android.as_mut() {
            a.total = total;
            a.done = done;
        }
    }
}

/// [`SandboxFile::android`]: the phone has still to open it.
pub const ANDROID_PENDING: &str = "pending";
/// [`SandboxFile::android`]: the phone opened it; its findings are in the result.
pub const ANDROID_DONE: &str = "done";
/// [`SandboxFile::android`]: the phone's run of it failed (an FM-108 finding says why).
pub const ANDROID_ERROR: &str = "error";
/// [`SandboxFile::android`]: Android is selected but cannot run here (an FM-108 finding).
pub const ANDROID_NOT_RUN: &str = "not-run";

/// The Android phase of phase 5: the phone opens the files one at a time, after the rest of the
/// scan has written its result; each file's findings are added to the result as it finishes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidPhase {
    /// `pending` (the rest of the scan is written, the phone has not started yet), `running`,
    /// `paused` (stopped, its time budget `sandbox.android_max_time` ran out, or the background
    /// run ended early: `filia scan --resume RESULT` or a rescan goes on), `done`, or `not-run`
    /// (Android cannot run here; FM-108 findings say why).
    pub status: String,
    /// What happened, for people.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// Files for the phone (every file in scope of a type it opens).
    pub total: u64,
    /// Of them, opened (or failed).
    pub done: u64,
    /// Seconds the phone spent so far, over all runs of the phase.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seconds: u64,
    /// Files whose phone result was taken over from an earlier result (same content).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reused: u64,
    /// When the phase last changed, nanoseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_ns: Option<i64>,
}

/// One file of phase 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxFile {
    pub file: FileId,
    /// Why it was selected, e.g. "FM-001 (high)", "zip archive", "all files".
    pub reason: String,
    /// What became of it: `opened`, `not-reached` (time budget), `error`
    /// (no program could open it, or it was gone); empty when the phase did
    /// not run.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outcome: String,
    /// The program runs on it, one per program (empty in results of older
    /// FILia versions and when the phase did not run).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runs: Vec<SandboxRun>,
    /// Pictures the sandbox made of it (the audio analysis' spectrograms), drawn on the host
    /// from raw numbers. A `.filia` result keeps the PNG in its `artifacts` table (`id`); a
    /// JSON result keeps it next to the result file (`RESULT.d/`, `path`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<SandboxArtifact>,
    /// The phone (the Android guest): `pending`, `done`, `error` or `not-run`
    /// ([`ANDROID_PENDING`] …); empty when the phone does not open this file (not a type it
    /// opens, or Android is not selected) and in results of older FILia versions.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub android: String,
}

/// One picture of phase 5, e.g. `audio-spectrogram-0.png` (the first audio stream).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxArtifact {
    /// `audio-spectrogram-N.png`: N counts the audio streams from 0 (an audio file: 0).
    pub name: String,
    /// What it shows, e.g. `audio stream 1 (aac, eng, 12.0 s)` for a stream of a video, or
    /// `audio` for an audio file; empty in results of older FILia versions.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// Sample rate of the analysed samples in Hz: the picture's frequency axis runs from 0 at
    /// the bottom to `rate / 2` (Nyquist) at the top; 0 when not known.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rate: u64,
    /// Length of the analysed samples in milliseconds (the time axis, left to right; at most
    /// the analysis' own limit); 0 when not known.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ms: u64,
    /// Size of the PNG in bytes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: u64,
    /// Its id in the `.filia` result file's `artifacts` table (served by `filia serve` at
    /// `/api/artifacts/ID`); `None` in a JSON result and when it was not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// Where it was written, relative to the result file's folder (`r.json.d/…`): JSON results
    /// and `.filia` results of FILia before result store layout 6; empty otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Why it was not kept, e.g. over the size limit of the result file; empty when kept.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// The PNG (never part of the JSON; a `.filia` result stores it in its own table).
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

impl SandboxArtifact {
    /// The largest picture a result file keeps. A spectrogram is at most 1600 × 1024 levels
    /// drawn as an indexed PNG (one byte per pixel): typically 100–400 KiB, and even
    /// incompressible levels stay under 1.6 MiB plus the PNG's own overhead.
    pub const MAX_BYTES: usize = 2 * 1024 * 1024;

    /// A PNG drawn by FILia, with what it shows.
    pub fn png(name: String, label: String, rate: u64, ms: u64, bytes: Vec<u8>) -> Self {
        Self {
            size: bytes.len() as u64,
            name,
            label,
            rate,
            ms,
            bytes,
            ..Self::default()
        }
    }

    /// The analysis that made it (`audio` for `audio-spectrogram-N.png`) and the index N.
    pub fn analysis_and_index(&self) -> (String, u64) {
        let stem = self.name.strip_suffix(".png").unwrap_or(&self.name);
        match stem.rsplit_once('-') {
            Some((head, n)) if n.bytes().all(|b| b.is_ascii_digit()) && !n.is_empty() => (
                head.split('-').next().unwrap_or(head).to_string(),
                n.parse().unwrap_or(0),
            ),
            _ => (stem.split('-').next().unwrap_or(stem).to_string(), 0),
        }
    }
}

/// One program run of phase 5 on one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRun {
    /// The program, e.g. `7z`, `bsdtar`, `qpdf`.
    pub tool: String,
    /// What the file was opened as (`zip`, `pdf`, …).
    #[serde(default)]
    pub kind: String,
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub timed_out: bool,
    /// Stopped at the disk or memory limit.
    #[serde(default)]
    pub limit: bool,
    pub ms: u64,
    /// Its findings' rule ids (sandbox rules, FM-100…119).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst: Option<Severity>,
    /// Lines of system-call log (0: no trace).
    #[serde(default)]
    pub syscalls: u64,
    /// Files it created while it ran.
    #[serde(default)]
    pub extracted: u64,
}

/// The fully resolved scan configuration stored with a result, so the result
/// can be reproduced and a rescan repeats the same settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRecord {
    /// The effective configuration as TOML: absolute paths, every default
    /// written out (`filia config show --from RESULT` prints it).
    pub toml: String,
    /// SHA-256 of everything that can change results (the configuration
    /// without `[output]` and `[performance]`).
    pub sha256: String,
    /// SHA-256 of the `[inspect]` table and the names of the loaded rulesets.
    pub inspect_sha256: String,
    /// Where the configuration came from.
    pub source: ConfigSource,
}

/// Where a scan's configuration came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSource {
    /// `defaults` (no file), `file` (`-c FILE` or `./filia.toml`) or
    /// `result` (the configuration stored in the previous result).
    pub kind: String,
    /// The file, for `file` and `result`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// SHA-256 of that file's bytes, for `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `--set` overrides applied on top, as given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<String>,
}

impl ScanReport {
    pub fn file(&self, path: impl AsRef<Path>) -> Option<&FileEntry> {
        let path = path.as_ref();
        self.files.iter().find(|f| f.path == path)
    }

    pub fn folder(&self, path: impl AsRef<Path>) -> Option<&Folder> {
        let path = path.as_ref();
        self.folders.iter().find(|f| f.path == path)
    }

    pub fn groups_of(&self, kind: MatchKind) -> impl Iterator<Item = &DupGroup> {
        self.groups.iter().filter(move |g| g.kind == kind)
    }

    /// Group of the given kind containing `file`, if any.
    pub fn group_containing(&self, kind: MatchKind, file: FileId) -> Option<&DupGroup> {
        self.groups_of(kind).find(|g| g.members.contains(&file))
    }

    pub fn member_paths(&self, group: &DupGroup) -> Vec<&Path> {
        group
            .members
            .iter()
            .map(|&id| self.files[id].path.as_path())
            .collect()
    }

    /// Folder pair for two folder paths, in either order.
    pub fn folder_pair(&self, x: impl AsRef<Path>, y: impl AsRef<Path>) -> Option<&FolderPair> {
        let (x, y) = (self.folder(x)?.id, self.folder(y)?.id);
        self.folder_pairs
            .iter()
            .find(|p| (p.a == x && p.b == y) || (p.a == y && p.b == x))
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::Evidence;

    #[test]
    fn around_keeps_context_and_stays_bounded() {
        let region: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let e = Evidence::around("x", Some(100), &region, 2000, 2010);
        assert_eq!(e.bytes.len(), Evidence::MAX);
        assert_eq!((e.start, e.len), (Evidence::BEFORE as u32, 10));
        assert_eq!(e.offset, Some(100 + 2000 - Evidence::BEFORE as u64));
        assert_eq!(e.bytes[e.start as usize], region[2000]);
        // a match at the start, a short region, a match longer than the cap
        let e = Evidence::around("x", None, b"abc", 0, 2);
        assert_eq!(
            (e.bytes.as_slice(), e.start, e.len, e.offset),
            (&b"abc"[..], 0, 2, None)
        );
        let e = Evidence::around("x", None, &region, 10, 9000);
        assert_eq!((e.start, e.len as usize), (10, Evidence::MAX - 10));
    }

    #[test]
    fn bytes_are_hex_in_json() {
        let e = Evidence::around("x", Some(0), b"\x00<?php", 1, 6);
        let j = serde_json::to_value(&e).unwrap();
        assert_eq!(j["bytes"], "003c3f706870");
        assert_eq!(serde_json::from_value::<Evidence>(j).unwrap(), e);
    }
}
