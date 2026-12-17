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
}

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
    /// Files inspected: photos and videos by name and content, other files
    /// by name only.
    pub inspected: u64,
    /// Of those, results taken over from the previous scan (rescans).
    #[serde(default)]
    pub reused: u64,
    /// Sorted by severity (highest first), then file.
    pub findings: Vec<Finding>,
    /// The rules that fired.
    pub rules: Vec<RuleInfo>,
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
    /// Set by the inspection add-on (`scan --inspect`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<Inspection>,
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
