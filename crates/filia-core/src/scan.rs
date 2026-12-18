//! Orchestrates the pipeline: walk → prefix hash → full comparison → folder analysis.

use crate::error::{Error, Result};
use crate::folder::{self, DefaultScorer, FolderScorer};
use crate::hash::{ContentHasher, Digest, Md5Hasher};
use crate::model::*;
use crate::progress::{Event, NoProgress, Phase, Progress};
use crate::walk::{self, RootRules, WalkOptions};
use rayon::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 50 KiB, as specified.
pub const DEFAULT_PREFIX_SIZE: u64 = 50 * 1024;
pub const MAX_PREFIX_SIZE: u64 = 64 * 1024 * 1024;
/// Read buffer per worker thread for full hashing.
const READ_BUF: usize = 2 * 1024 * 1024;
/// A file whose mtime is this close to (or after) the start of the previous
/// scan may have changed unnoticed during it; it is read again. Covers the
/// 2 s timestamp resolution of FAT.
const RACY_WINDOW_NS: i64 = 2_000_000_000;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Number of leading bytes hashed in the prefix stage.
    pub prefix_size: u64,
    pub follow_symlinks: bool,
    /// Ignore files smaller than this (0 = include empty files).
    pub min_size: u64,
    /// Worker threads; `None` = number of CPUs.
    pub threads: Option<usize>,
    /// Exclude patterns (see [`crate::exclude`]).
    pub exclude: Vec<String>,
    /// Apply `.filiaignore` at the top of each scan root.
    pub ignore_files: bool,
    /// Rescan only: classify changes but read every file again (`--rehash`).
    pub rehash: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            prefix_size: DEFAULT_PREFIX_SIZE,
            follow_symlinks: false,
            min_size: 0,
            threads: None,
            exclude: Vec::new(),
            ignore_files: true,
            rehash: false,
        }
    }
}

/// Scans with MD5 and the default folder scorer.
pub fn scan(roots: &[PathBuf], opts: &ScanOptions) -> Result<ScanReport> {
    scan_with(
        roots,
        opts,
        &Md5Hasher,
        &DefaultScorer::default(),
        &NoProgress,
    )
}

/// Scans with a custom hasher, folder scorer and progress sink.
pub fn scan_with<H, S, P>(
    roots: &[PathBuf],
    opts: &ScanOptions,
    hasher: &H,
    scorer: &S,
    progress: &P,
) -> Result<ScanReport>
where
    H: ContentHasher,
    S: FolderScorer + ?Sized,
    P: Progress + ?Sized,
{
    run(roots, opts, None, hasher, scorer, progress)
}

/// Rescans after changes on disk, reusing the results of `previous` for every
/// file that is unchanged or was moved. The result equals a fresh scan; its
/// `changes` field says what changed.
pub fn rescan(roots: &[PathBuf], opts: &ScanOptions, previous: &ScanReport) -> Result<ScanReport> {
    rescan_with(
        roots,
        opts,
        previous,
        &Md5Hasher,
        &DefaultScorer::default(),
        &NoProgress,
    )
}

/// [`rescan`] with a custom hasher, folder scorer and progress sink.
pub fn rescan_with<H, S, P>(
    roots: &[PathBuf],
    opts: &ScanOptions,
    previous: &ScanReport,
    hasher: &H,
    scorer: &S,
    progress: &P,
) -> Result<ScanReport>
where
    H: ContentHasher,
    S: FolderScorer + ?Sized,
    P: Progress + ?Sized,
{
    run(roots, opts, Some(previous), hasher, scorer, progress)
}

fn run<H, S, P>(
    roots: &[PathBuf],
    opts: &ScanOptions,
    previous: Option<&ScanReport>,
    hasher: &H,
    scorer: &S,
    progress: &P,
) -> Result<ScanReport>
where
    H: ContentHasher,
    S: FolderScorer + ?Sized,
    P: Progress + ?Sized,
{
    if opts.prefix_size == 0 || opts.prefix_size > MAX_PREFIX_SIZE {
        return Err(Error::InvalidOption(format!(
            "prefix size must be between 1 and {MAX_PREFIX_SIZE} bytes"
        )));
    }
    let started_ns = walk::unix_nanos(std::time::SystemTime::now());
    let roots = walk::normalize_roots(roots)?;
    let walk_opts = WalkOptions {
        follow_symlinks: opts.follow_symlinks,
        min_size: opts.min_size,
        threads: opts.threads,
        exclude: opts.exclude.clone(),
        ignore_files: opts.ignore_files,
    };
    let rules = RootRules::new(&roots, &walk_opts)?;
    let mut pool = rayon::ThreadPoolBuilder::new();
    if let Some(n) = opts.threads {
        pool = pool.num_threads(n.max(1));
    }
    let pool = pool.build().map_err(|e| Error::ThreadPool(e.to_string()))?;

    progress.event(Event::PhaseStarted {
        phase: Phase::Walk,
        total: 0,
        total_bytes: 0,
    });
    let walked = walk::walk(&rules, &walk_opts, &|size| {
        progress.event(Event::Advanced {
            phase: Phase::Walk,
            bytes: size,
        })
    });
    progress.event(Event::PhaseFinished { phase: Phase::Walk });

    pool.install(|| {
        let mut engine = Engine::new(hasher, progress, opts, walked);
        engine.started_ns = started_ns;
        engine.run(scorer, roots, previous, &rules)
    })
}

struct Engine<'a, H: ContentHasher, P: ?Sized> {
    hasher: &'a H,
    progress: &'a P,
    opts: &'a ScanOptions,
    files: Vec<FileEntry>,
    folders: Vec<Folder>,
    /// Hash state after the prefix, kept for files longer than the prefix.
    states: Vec<Option<H::State>>,
    failed: Vec<bool>,
    errors: Vec<ScanIssue>,
    bytes_hashed: AtomicU64,
    prefix_hashed: u64,
    full_hashed: u64,
    reused: u64,
    started_ns: Option<i64>,
    ignore_files: Vec<PathBuf>,
    excluded: u64,
}

/// A read of one file in the full-comparison stage.
struct FullJob<S> {
    id: FileId,
    /// Offsets at which to take a digest (ascending).
    checkpoints: Vec<u64>,
    /// Hash state after the prefix, if the prefix was just read.
    state: Option<S>,
    /// The whole file (`true`), or only up to the last checkpoint because the
    /// full digest is known from the previous scan.
    full: bool,
}

struct PrefixOut<S> {
    digest: Digest,
    state: Option<S>,
}

struct FullOut {
    digest: Option<Digest>,
    checkpoints: Vec<(u64, Digest)>,
}

/// Matching of the current files against the previous scan.
struct Baseline<'p> {
    prev: &'p ScanReport,
    /// Digests may be reused (same hasher and prefix size, timestamps known).
    reuse: bool,
    /// Files with an mtime at or after this may have changed unnoticed.
    racy_from: i64,
    fallback: Option<String>,
}

impl Baseline<'_> {
    fn fallback(&self) -> Option<String> {
        self.fallback.clone()
    }

    fn racy(&self, old: &FileEntry) -> bool {
        old.mtime_ns.is_none_or(|m| m >= self.racy_from)
    }
}

impl<'a, H: ContentHasher, P: Progress + ?Sized> Engine<'a, H, P> {
    fn new(
        hasher: &'a H,
        progress: &'a P,
        opts: &'a ScanOptions,
        walked: walk::WalkOutput,
    ) -> Self {
        // folders sorted by path → stable ids
        let parent_of = |p: &Path| p.parent().map(Path::to_path_buf).unwrap_or_default();
        let folder_paths: BTreeSet<PathBuf> =
            walked.files.iter().map(|f| parent_of(&f.path)).collect();
        let mut folders: Vec<Folder> = folder_paths
            .into_iter()
            .enumerate()
            .map(|(id, path)| Folder {
                id,
                path,
                file_count: 0,
                total_bytes: 0,
                newest_mtime: None,
            })
            .collect();
        let folder_id: HashMap<PathBuf, FolderId> =
            folders.iter().map(|f| (f.path.clone(), f.id)).collect();

        let mut first_inode: HashMap<(u64, u64), FileId> = HashMap::new();
        let mut files = Vec::with_capacity(walked.files.len());
        for (id, raw) in walked.files.into_iter().enumerate() {
            let folder = folder_id[&parent_of(&raw.path)];
            let mtime = raw.mtime_ns.map(|n| n.div_euclid(1_000_000_000));
            let fo = &mut folders[folder];
            fo.file_count += 1;
            fo.total_bytes += raw.size;
            fo.newest_mtime = fo.newest_mtime.max(mtime);
            let hardlink_of = match raw.inode {
                Some(ino) if raw.size > 0 => match first_inode.get(&ino) {
                    Some(&first) => Some(first),
                    None => {
                        first_inode.insert(ino, id);
                        None
                    }
                },
                _ => None,
            };
            files.push(FileEntry {
                id,
                path: raw.path,
                size: raw.size,
                mtime,
                mtime_ns: raw.mtime_ns,
                ctime_ns: raw.ctime_ns,
                inode: raw.inode,
                folder,
                prefix_digest: None,
                full_digest: None,
                full_dup: false,
                partial_dup: false,
                truncated_of: None,
                hardlink_of,
                checkpoints: Vec::new(),
                change: None,
            });
        }
        let n = files.len();
        Self {
            hasher,
            progress,
            opts,
            files,
            folders,
            states: (0..n).map(|_| None).collect(),
            failed: vec![false; n],
            errors: walked.errors,
            bytes_hashed: AtomicU64::new(0),
            prefix_hashed: 0,
            full_hashed: 0,
            reused: 0,
            started_ns: None,
            ignore_files: walked.ignore_files,
            excluded: walked.excluded,
        }
    }

    fn run<S: FolderScorer + ?Sized>(
        mut self,
        scorer: &S,
        roots: Vec<PathBuf>,
        previous: Option<&ScanReport>,
        rules: &RootRules,
    ) -> Result<ScanReport> {
        // Rescan: take over results of unchanged and moved files
        let mut changes = None;
        let mut by_content = Vec::new();
        let baseline = previous.map(|prev| self.baseline(prev));
        if let Some(b) = &baseline {
            let (c, pending) = self.match_previous(b, rules);
            changes = Some(c);
            by_content = pending;
        }

        // Stage 1: prefix of every non-empty file, no size pre-filter
        let reps: Vec<FileId> = (0..self.files.len())
            .filter(|&i| {
                let f = &self.files[i];
                f.size > 0 && f.hardlink_of.is_none() && f.prefix_digest.is_none()
            })
            .collect();
        self.hash_prefixes(&reps);
        if let (Some(b), Some(c)) = (&baseline, changes.as_mut()) {
            self.match_moved_by_content(b, c, by_content);
        }

        #[cfg(not(unix))]
        self.resolve_hardlinks();

        // Stage 2: full comparison inside prefix groups
        self.hash_full();
        let groups = self.build_groups();

        // Stage 3: folders
        self.progress.event(Event::PhaseStarted {
            phase: Phase::FolderAnalysis,
            total: 0,
            total_bytes: 0,
        });
        let folder_pairs = folder::analyze(&self.files, &self.folders, &groups, scorer);
        self.progress.event(Event::PhaseFinished {
            phase: Phase::FolderAnalysis,
        });

        let empty_files: Vec<FileId> = self
            .files
            .iter()
            .filter(|f| f.size == 0)
            .map(|f| f.id)
            .collect();
        let count = |k| groups.iter().filter(|g| g.kind == k).count() as u64;
        let stats = Stats {
            files: self.files.len() as u64,
            folders: self.folders.len() as u64,
            bytes_total: self
                .files
                .iter()
                .filter(|f| f.hardlink_of.is_none())
                .map(|f| f.size)
                .sum(),
            bytes_hashed: self.bytes_hashed.load(Ordering::Relaxed),
            prefix_hashed_files: self.prefix_hashed,
            full_hashed_files: self.full_hashed,
            empty_files: empty_files.len() as u64,
            full_groups: count(MatchKind::Full),
            partial_groups: count(MatchKind::Partial),
            hardlink_groups: count(MatchKind::Hardlink),
            reclaimable_bytes: groups.iter().map(|g| g.reclaimable_bytes).sum(),
            truncated_files: self
                .files
                .iter()
                .filter(|f| f.truncated_of.is_some())
                .count() as u64,
            folder_pairs: folder_pairs.len() as u64,
            errors: self.errors.len() as u64,
            excluded: self.excluded,
            reused_files: self.reused,
        };
        self.errors.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(ScanReport {
            schema_version: SCHEMA_VERSION,
            tool_version: crate::VERSION.to_string(),
            hasher: self.hasher.name().to_string(),
            prefix_size: self.opts.prefix_size,
            started_ns: self.started_ns,
            finished_ns: walk::unix_nanos(std::time::SystemTime::now()),
            roots,
            exclude: self.opts.exclude.clone(),
            ignore_files: self.ignore_files,
            files: self.files,
            folders: self.folders,
            groups,
            folder_pairs,
            empty_files,
            errors: self.errors,
            stats,
            changes,
            inspection: None,
            config: None,
            sandbox: None,
            check: None,
        })
    }

    fn baseline<'p>(&self, prev: &'p ScanReport) -> Baseline<'p> {
        let mut fallback = None;
        if self.opts.rehash {
            fallback = Some("--rehash was given".into());
        } else if prev.hasher != self.hasher.name() {
            fallback = Some(format!(
                "the previous scan used the {} hash, this one uses {}",
                prev.hasher,
                self.hasher.name()
            ));
        } else if prev.prefix_size != self.opts.prefix_size {
            fallback = Some(format!(
                "the previous scan used a prefix of {} bytes, this one {}",
                prev.prefix_size, self.opts.prefix_size
            ));
        } else if prev.started_ns.is_none() {
            fallback = Some("the previous result file is from an older FILia version".into());
        }
        Baseline {
            prev,
            reuse: fallback.is_none(),
            racy_from: prev
                .started_ns
                .map_or(i64::MIN, |s| s.saturating_sub(RACY_WINDOW_NS)),
            fallback,
        }
    }

    /// Classifies every current file against the previous scan and takes over
    /// digests where they are still valid. Returns files that may be moved
    /// copies; they are decided by their prefix digest after stage 1.
    fn match_previous(
        &mut self,
        b: &Baseline<'_>,
        rules: &RootRules,
    ) -> (Changes, Vec<(FileId, Vec<FileId>)>) {
        let prev = b.prev;
        let by_path: HashMap<&Path, FileId> = prev
            .files
            .iter()
            .map(|f| (f.path.as_path(), f.id))
            .collect();
        let mut seen = vec![false; prev.files.len()];
        let mut changes = Changes {
            fallback: b.fallback(),
            previous_started_ns: prev.started_ns,
            ..Changes::default()
        };
        let mut unmatched = Vec::new();
        for id in 0..self.files.len() {
            let f = &self.files[id];
            match by_path.get(f.path.as_path()) {
                Some(&o) => {
                    seen[o] = true;
                    let old = &prev.files[o];
                    if same_file_state(old, f) {
                        // a "racy" file is unchanged as far as can be seen, but is read again
                        self.files[id].change = Some(Change::Unchanged);
                        self.take_over(b, id, old);
                    } else {
                        self.files[id].change = Some(Change::Modified);
                    }
                }
                None => unmatched.push(id),
            }
        }

        // files of the previous scan that are gone from their path
        let mut by_inode: HashMap<(u64, u64), FileId> = HashMap::new();
        let mut by_meta: HashMap<(u64, i64), Vec<FileId>> = HashMap::new();
        let mut claimed = vec![false; prev.files.len()];
        for old in &prev.files {
            if seen[old.id] {
                continue;
            }
            // outside the scan now, or unreadable now (then it is not known to be gone)
            let unreadable = self.errors.iter().any(|e| old.path.starts_with(&e.path));
            if old.size < self.opts.min_size || !rules.covers(&old.path) || unreadable {
                changes.dropped += 1;
                claimed[old.id] = true;
                continue;
            }
            if let Some(ino) = old.inode {
                by_inode.insert(ino, old.id);
            }
            if let Some(m) = old.mtime_ns {
                by_meta.entry((old.size, m)).or_default().push(old.id);
            }
        }

        let mut by_content = Vec::new();
        for id in unmatched {
            let f = &self.files[id];
            let same_volume = f
                .inode
                .and_then(|i| by_inode.get(&i))
                .copied()
                .filter(|&o| {
                    let old = &prev.files[o];
                    !claimed[o] && old.size == f.size && old.mtime_ns == f.mtime_ns
                });
            if let Some(o) = same_volume {
                claimed[o] = true;
                let old = &prev.files[o];
                self.files[id].change = Some(Change::Moved);
                self.take_over(b, id, old);
                changes.moved.push(Move {
                    file: id,
                    from: old.path.clone(),
                    how: MoveKind::SameVolume,
                });
                continue;
            }
            let candidates: Vec<FileId> = f
                .mtime_ns
                .and_then(|m| by_meta.get(&(f.size, m)))
                .into_iter()
                .flatten()
                .copied()
                .filter(|&o| prev.files[o].prefix_digest.is_some())
                .collect();
            let size = f.size;
            self.files[id].change = Some(Change::New);
            if !candidates.is_empty() && size > 0 {
                by_content.push((id, candidates));
            }
        }
        changes.removed = prev
            .files
            .iter()
            .filter(|o| !seen[o.id] && !claimed[o.id])
            .map(|o| Removed {
                path: o.path.clone(),
                size: o.size,
            })
            .collect();
        (changes, by_content)
    }

    /// Second half of move detection: a new file with the same size, mtime and
    /// prefix digest as a file that disappeared is that file, moved.
    fn match_moved_by_content(
        &mut self,
        b: &Baseline<'_>,
        changes: &mut Changes,
        by_content: Vec<(FileId, Vec<FileId>)>,
    ) {
        let prev = b.prev;
        let mut removed: HashMap<PathBuf, usize> = changes
            .removed
            .iter()
            .enumerate()
            .map(|(i, r)| (r.path.clone(), i))
            .collect();
        let mut gone = vec![false; changes.removed.len()];
        for (id, candidates) in by_content {
            let Some(prefix) = self.files[id].prefix_digest else {
                continue;
            };
            let matching: Vec<&FileEntry> = candidates
                .iter()
                .map(|&o| &prev.files[o])
                .filter(|o| o.prefix_digest == Some(prefix))
                .filter(|o| removed.contains_key(&o.path))
                .collect();
            let Some(first) = matching.first() else {
                continue;
            };
            let idx = removed.remove(&first.path).expect("checked above");
            gone[idx] = true;
            self.files[id].change = Some(Change::Moved);
            changes.moved.push(Move {
                file: id,
                from: first.path.clone(),
                how: MoveKind::Content,
            });
            // the full digest only if every candidate agrees on it
            let full = first.full_digest;
            if b.reuse && full.is_some() && matching.iter().all(|o| o.full_digest == full) {
                self.states[id] = None;
                self.take_over(b, id, first);
            }
        }
        let mut i = 0;
        changes.removed.retain(|_| {
            i += 1;
            !gone[i - 1]
        });
        changes.moved.sort_by_key(|m| m.file);
        for f in &self.files {
            match f.change {
                Some(Change::Unchanged) => changes.unchanged += 1,
                Some(Change::Modified) => changes.modified += 1,
                Some(Change::New) => changes.new += 1,
                _ => {}
            }
        }
    }

    /// Takes over the digests of `old` for file `id` (same content).
    fn take_over(&mut self, b: &Baseline<'_>, id: FileId, old: &FileEntry) {
        if !b.reuse || old.prefix_digest.is_none() || b.racy(old) {
            return;
        }
        let f = &mut self.files[id];
        if f.prefix_digest.is_none() {
            f.prefix_digest = old.prefix_digest;
        }
        f.full_digest = old.full_digest;
        f.checkpoints = old.checkpoints.clone();
        self.reused += 1;
    }

    /// Representatives (no hardlink aliases, not failed) grouped by prefix digest; only groups of 2+.
    fn prefix_groups(&self) -> BTreeMap<Digest, Vec<FileId>> {
        let mut m: BTreeMap<Digest, Vec<FileId>> = BTreeMap::new();
        for f in &self.files {
            if let Some(d) = f
                .prefix_digest
                .filter(|_| f.hardlink_of.is_none() && !self.failed[f.id])
            {
                m.entry(d).or_default().push(f.id);
            }
        }
        m.retain(|_, v| v.len() > 1);
        m
    }

    fn hash_prefixes(&mut self, ids: &[FileId]) {
        let phase = Phase::Prefix;
        let prefix = self.opts.prefix_size;
        let total_bytes = ids.iter().map(|&i| self.files[i].size.min(prefix)).sum();
        self.progress.event(Event::PhaseStarted {
            phase,
            total: ids.len() as u64,
            total_bytes,
        });
        let (hasher, files, bytes, progress) =
            (self.hasher, &self.files, &self.bytes_hashed, self.progress);
        let results: Vec<(FileId, io::Result<PrefixOut<H::State>>)> = ids
            .par_iter()
            .map(|&id| {
                let f = &files[id];
                let r = read_prefix(hasher, &f.path, f.size, prefix, bytes);
                progress.event(Event::Advanced {
                    phase,
                    bytes: f.size.min(prefix),
                });
                (id, r)
            })
            .collect();
        for (id, r) in results {
            match r {
                Ok(out) => {
                    self.prefix_hashed += 1;
                    let f = &mut self.files[id];
                    f.prefix_digest = Some(out.digest);
                    if f.size <= prefix {
                        f.full_digest = Some(out.digest);
                    }
                    self.states[id] = out.state;
                }
                Err(e) => self.fail(id, e),
            }
        }
        self.progress.event(Event::PhaseFinished { phase });
    }

    /// Without inode numbers (Windows), hardlinks are detected among files with
    /// matching prefixes only; hardlinks always share content, so none is missed.
    #[cfg(not(unix))]
    fn resolve_hardlinks(&mut self) {
        for ids in self.prefix_groups().into_values() {
            let mut seen: HashMap<same_file::Handle, FileId> = HashMap::new();
            for id in ids {
                if let Ok(h) = same_file::Handle::from_path(&self.files[id].path) {
                    match seen.get(&h) {
                        Some(&first) => {
                            self.files[id].hardlink_of = Some(first);
                            self.states[id] = None;
                        }
                        None => {
                            seen.insert(h, id);
                        }
                    }
                }
            }
        }
    }

    /// Fully hashes every file longer than the prefix that shares its prefix
    /// with another file, regardless of size, in a single pass per file.
    /// Digests known from the previous scan are not computed again; a file
    /// whose full digest is known is read only up to the checkpoints it lacks.
    fn hash_full(&mut self) {
        let prefix = self.opts.prefix_size;
        let mut needed: HashMap<FileId, Vec<u64>> = HashMap::new();
        for ids in self.prefix_groups().values() {
            let sizes: BTreeSet<u64> = ids.iter().map(|&i| self.files[i].size).collect();
            for &id in ids {
                let size = self.files[id].size;
                if size > prefix {
                    needed.insert(id, sizes.range(prefix + 1..size).copied().collect());
                }
            }
        }
        let mut jobs: Vec<FullJob<H::State>> = Vec::new();
        for (id, f) in self.files.iter_mut().enumerate() {
            let want = needed.get(&id);
            // keep only digests a fresh scan would have computed, so a rescan
            // gives exactly the same report
            f.checkpoints
                .retain(|(o, _)| want.is_some_and(|w| w.contains(o)));
            let Some(want) = want else {
                if f.size > prefix {
                    f.full_digest = None;
                }
                continue;
            };
            let missing: Vec<u64> = want
                .iter()
                .copied()
                .filter(|o| !f.checkpoints.iter().any(|(k, _)| k == o))
                .collect();
            let full = f.full_digest.is_none();
            if full || !missing.is_empty() {
                let state = if full { self.states[id].take() } else { None };
                jobs.push(FullJob {
                    id,
                    checkpoints: missing,
                    state,
                    full,
                });
            }
        }
        if jobs.is_empty() {
            return;
        }
        let files = &self.files;
        let span = |j: &FullJob<H::State>| -> (u64, u64) {
            let start = if j.state.is_some() { prefix } else { 0 };
            let end = if j.full {
                files[j.id].size
            } else {
                *j.checkpoints.last().expect("partial job has checkpoints")
            };
            (start, end)
        };
        // largest first: keeps all workers busy until the end
        jobs.sort_by_key(|j| {
            let (a, b) = span(j);
            std::cmp::Reverse(b - a)
        });
        let phase = Phase::Full;
        let total_bytes = jobs
            .iter()
            .map(|j| {
                let (a, b) = span(j);
                b - a
            })
            .sum();
        self.progress.event(Event::PhaseStarted {
            phase,
            total: jobs.len() as u64,
            total_bytes,
        });
        let (hasher, bytes, progress) = (self.hasher, &self.bytes_hashed, self.progress);
        let results: Vec<(FileId, bool, io::Result<FullOut>)> = jobs
            .into_par_iter()
            .map(|j| {
                let (start, end) = span(&j);
                let f = &files[j.id];
                // large files report their bytes while they are read
                let reported = std::cell::Cell::new(0u64);
                let on_read = |n: u64| {
                    let n = n.min((end - start).saturating_sub(reported.get()));
                    if n > 0 {
                        reported.set(reported.get() + n);
                        progress.event(Event::Read { phase, bytes: n });
                    }
                };
                let r = read_range(
                    hasher,
                    &f.path,
                    f.size,
                    prefix,
                    j.state,
                    &j.checkpoints,
                    end,
                    bytes,
                    &on_read,
                );
                progress.event(Event::Advanced {
                    phase,
                    bytes: (end - start).saturating_sub(reported.get()),
                });
                (j.id, j.full, r)
            })
            .collect();
        for (id, full, r) in results {
            match r {
                Ok(out) => {
                    let f = &mut self.files[id];
                    if full {
                        self.full_hashed += 1;
                        f.full_digest = out.digest;
                    }
                    f.checkpoints.extend(out.checkpoints);
                    f.checkpoints.sort_by_key(|(o, _)| *o);
                }
                Err(e) => self.fail(id, e),
            }
        }
        self.progress.event(Event::PhaseFinished { phase });
    }

    fn fail(&mut self, id: FileId, e: io::Error) {
        self.failed[id] = true;
        let f = &mut self.files[id];
        f.prefix_digest = None;
        f.full_digest = None;
        f.checkpoints.clear();
        self.errors.push(ScanIssue {
            path: f.path.clone(),
            message: e.to_string(),
        });
    }

    /// Digest of the first `k` bytes of representative `id`.
    fn digest_at(&self, id: FileId, k: u64) -> Option<Digest> {
        let f = &self.files[id];
        if k == f.size {
            f.full_digest
        } else if k == self.opts.prefix_size {
            f.prefix_digest
        } else {
            f.checkpoints.iter().find(|(o, _)| *o == k).map(|(_, d)| *d)
        }
    }

    fn build_groups(&mut self) -> Vec<DupGroup> {
        let mut aliases: BTreeMap<FileId, Vec<FileId>> = BTreeMap::new();
        for f in &self.files {
            if let Some(rep) = f.hardlink_of {
                aliases.entry(rep).or_default().push(f.id);
            }
        }
        let expand = |reps: &[FileId]| -> Vec<FileId> {
            let mut v = reps.to_vec();
            for r in reps {
                v.extend(aliases.get(r).into_iter().flatten());
            }
            v.sort_unstable();
            v
        };

        let mut groups: Vec<DupGroup> = Vec::new();
        let mut truncated_of: Vec<(Vec<FileId>, FileId)> = Vec::new();
        for (prefix, ids) in self.prefix_groups() {
            // distinct contents, ordered by size
            let mut classes: BTreeMap<(u64, Digest), Vec<FileId>> = BTreeMap::new();
            for id in ids {
                if let Some(d) = self.files[id].full_digest {
                    classes
                        .entry((self.files[id].size, d))
                        .or_default()
                        .push(id);
                }
            }
            for ((size, digest), reps) in &classes {
                if reps.len() > 1 {
                    let members = expand(reps);
                    for &m in &members {
                        self.files[m].full_dup = true;
                    }
                    groups.push(DupGroup {
                        id: 0,
                        kind: MatchKind::Full,
                        size: Some(*size),
                        prefix_digest: Some(prefix),
                        full_digest: Some(*digest),
                        members,
                        reclaimable_bytes: (reps.len() as u64 - 1) * size,
                        variants: Vec::new(),
                    });
                }
            }
            if classes.len() < 2 {
                continue;
            }
            let mut variants: Vec<Variant> = classes
                .iter()
                .map(|((size, d), reps)| Variant {
                    size: *size,
                    full_digest: *d,
                    files: expand(reps),
                    prefix_of: Vec::new(),
                })
                .collect();
            let reps: Vec<FileId> = classes.values().map(|r| r[0]).collect();
            for s in 0..variants.len() {
                for l in s + 1..variants.len() {
                    let (ss, ls) = (variants[s].size, variants[l].size);
                    if ss < ls && self.digest_at(reps[l], ss) == Some(variants[s].full_digest) {
                        variants[s].prefix_of.push(l);
                    }
                }
                // the longest version this one is a beginning of
                if let Some(&l) = variants[s].prefix_of.last() {
                    truncated_of.push((variants[s].files.clone(), reps[l]));
                }
            }
            let members = expand(&classes.into_values().flatten().collect::<Vec<_>>());
            for &m in &members {
                self.files[m].partial_dup = true;
            }
            groups.push(DupGroup {
                id: 0,
                kind: MatchKind::Partial,
                size: None,
                prefix_digest: Some(prefix),
                full_digest: None,
                members,
                reclaimable_bytes: 0,
                variants,
            });
        }
        for (files, longer) in truncated_of {
            for f in files {
                self.files[f].truncated_of = Some(longer);
            }
        }
        for (&rep, al) in &aliases {
            let mut members = vec![rep];
            members.extend(al);
            members.sort_unstable();
            let r = &self.files[rep];
            let (size, p, d) = (r.size, r.prefix_digest, r.full_digest);
            groups.push(DupGroup {
                id: 0,
                kind: MatchKind::Hardlink,
                size: Some(size),
                prefix_digest: p,
                full_digest: d,
                members,
                reclaimable_bytes: 0,
                variants: Vec::new(),
            });
            // aliases show the digests of their representative
            for &a in al {
                self.files[a].prefix_digest = p;
                self.files[a].full_digest = d;
            }
        }

        groups.sort_by(|a, b| (a.kind, &a.members).cmp(&(b.kind, &b.members)));
        for (i, g) in groups.iter_mut().enumerate() {
            g.id = i;
        }
        groups
    }
}

thread_local! {
    static BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; READ_BUF]);
}

fn read_prefix<H: ContentHasher>(
    hasher: &H,
    path: &Path,
    size: u64,
    prefix: u64,
    bytes: &AtomicU64,
) -> io::Result<PrefixOut<H::State>> {
    let mut file = File::open(path)?;
    let mut state = hasher.begin();
    let want = size.min(prefix);
    let read = stream(hasher, &mut state, &mut file, want, bytes, &|_| {})?;
    if read != want {
        return Err(io::Error::other(
            "file changed during scan (shorter than reported)",
        ));
    }
    let digest = hasher.finish(state.clone());
    let state = (size > prefix).then_some(state);
    Ok(PrefixOut { digest, state })
}

/// Reads a file from the start (or, given the state after the prefix, from
/// the end of the prefix) up to `end`, taking a digest at every offset in
/// `checkpoints` (ascending). If `end` is the file size, the full digest is
/// returned too.
#[allow(clippy::too_many_arguments)]
fn read_range<H: ContentHasher>(
    hasher: &H,
    path: &Path,
    size: u64,
    prefix: u64,
    state: Option<H::State>,
    checkpoints: &[u64],
    end: u64,
    bytes: &AtomicU64,
    on_read: &dyn Fn(u64),
) -> io::Result<FullOut> {
    let changed = || io::Error::other("file changed during scan (size differs)");
    let mut file = File::open(path)?;
    if file.metadata()?.len() != size {
        return Err(changed());
    }
    let (mut state, mut pos) = match state {
        Some(s) => (s, prefix.min(size)),
        None => (hasher.begin(), 0),
    };
    file.seek(SeekFrom::Start(pos))?;
    let mut out = Vec::with_capacity(checkpoints.len());
    for &cp in checkpoints {
        if cp <= pos || cp >= size || cp > end {
            continue;
        }
        if stream(hasher, &mut state, &mut file, cp - pos, bytes, on_read)? != cp - pos {
            return Err(changed());
        }
        pos = cp;
        out.push((cp, hasher.finish(state.clone())));
    }
    if end < size {
        return Ok(FullOut {
            digest: None,
            checkpoints: out,
        });
    }
    pos += stream(hasher, &mut state, &mut file, u64::MAX, bytes, on_read)?;
    if pos != size {
        return Err(changed());
    }
    Ok(FullOut {
        digest: Some(hasher.finish(state)),
        checkpoints: out,
    })
}

/// Same size, nanosecond mtime, and (where known) inode and ctime.
fn same_file_state(old: &FileEntry, new: &FileEntry) -> bool {
    fn agree<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
        a.is_none() || b.is_none() || a == b
    }
    old.size == new.size
        && old.mtime_ns.is_some()
        && old.mtime_ns == new.mtime_ns
        && agree(old.ctime_ns, new.ctime_ns)
        && agree(old.inode, new.inode)
}

/// Feeds up to `limit` bytes into the hash state; returns the number of bytes read.
/// Bytes read before `stream` reports them (`on_read`).
const REPORT_EVERY: u64 = 16 << 20;

fn stream<H: ContentHasher>(
    hasher: &H,
    state: &mut H::State,
    file: &mut File,
    limit: u64,
    bytes: &AtomicU64,
    on_read: &dyn Fn(u64),
) -> io::Result<u64> {
    BUF.with(|buf| {
        let mut buf = buf.borrow_mut();
        let mut total = 0u64;
        let mut unreported = 0u64;
        while total < limit {
            if unreported >= REPORT_EVERY {
                on_read(unreported);
                unreported = 0;
            }
            let want = (limit - total).min(buf.len() as u64) as usize;
            let n = match file.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            hasher.update(state, &buf[..n]);
            total += n as u64;
            unreported += n as u64;
        }
        bytes.fetch_add(total, Ordering::Relaxed);
        Ok(total)
    })
}
