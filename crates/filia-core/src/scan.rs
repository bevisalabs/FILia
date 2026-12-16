//! Orchestrates the pipeline: walk → prefix hash → full hash → folder expansion → folder analysis.

use crate::error::{Error, Result};
use crate::folder::{self, DefaultScorer, FolderScorer};
use crate::hash::{ContentHasher, Digest, Md5Hasher};
use crate::model::*;
use crate::progress::{Event, NoProgress, Phase, Progress};
use crate::walk::{self, WalkOptions};
use rayon::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 50 KiB, as specified.
pub const DEFAULT_PREFIX_SIZE: u64 = 50 * 1024;
const MAX_PREFIX_SIZE: u64 = 64 * 1024 * 1024;
const READ_BUF: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Number of leading bytes hashed in the prefix stage.
    pub prefix_size: u64,
    /// Only hash files whose size occurs more than once. Faster, but misses
    /// partial matches between files of different sizes (truncated copies).
    pub same_size_only: bool,
    pub follow_symlinks: bool,
    /// Ignore files smaller than this (0 = include empty files).
    pub min_size: u64,
    /// Worker threads; `None` = number of CPUs.
    pub threads: Option<usize>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            prefix_size: DEFAULT_PREFIX_SIZE,
            same_size_only: false,
            follow_symlinks: false,
            min_size: 0,
            threads: None,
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
    if opts.prefix_size == 0 || opts.prefix_size > MAX_PREFIX_SIZE {
        return Err(Error::InvalidOption(format!(
            "prefix size must be between 1 and {MAX_PREFIX_SIZE} bytes"
        )));
    }
    let roots = walk::normalize_roots(roots)?;
    let mut pool = rayon::ThreadPoolBuilder::new();
    if let Some(n) = opts.threads {
        pool = pool.num_threads(n.max(1));
    }
    let pool = pool.build().map_err(|e| Error::ThreadPool(e.to_string()))?;

    progress.event(Event::PhaseStarted {
        phase: Phase::Walk,
        total: 0,
    });
    let walked = walk::walk(
        &roots,
        &WalkOptions {
            follow_symlinks: opts.follow_symlinks,
            min_size: opts.min_size,
            threads: opts.threads,
        },
    );
    progress.event(Event::PhaseFinished { phase: Phase::Walk });

    pool.install(|| {
        let mut engine = Engine::new(hasher, progress, opts, walked);
        engine.run(scorer, roots)
    })
}

struct Engine<'a, H: ContentHasher, P: ?Sized> {
    hasher: &'a H,
    progress: &'a P,
    opts: &'a ScanOptions,
    files: Vec<FileEntry>,
    folders: Vec<Folder>,
    /// Hash state after the prefix, for files longer than the prefix.
    states: Vec<Option<H::State>>,
    failed: Vec<bool>,
    errors: Vec<ScanIssue>,
    bytes_hashed: AtomicU64,
    prefix_hashed: u64,
    full_hashed: u64,
}

struct PrefixOut<S> {
    digest: Digest,
    state: Option<S>,
}

impl<'a, H: ContentHasher, P: Progress + ?Sized> Engine<'a, H, P> {
    fn new(
        hasher: &'a H,
        progress: &'a P,
        opts: &'a ScanOptions,
        walked: walk::WalkOutput,
    ) -> Self {
        // folders sorted by path → stable ids
        let folder_paths: BTreeSet<PathBuf> = walked
            .files
            .iter()
            .map(|f| f.path.parent().map(Path::to_path_buf).unwrap_or_default())
            .collect();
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
            let parent = raw.path.parent().map(Path::to_path_buf).unwrap_or_default();
            let folder = folder_id[&parent];
            let fo = &mut folders[folder];
            fo.file_count += 1;
            fo.total_bytes += raw.size;
            fo.newest_mtime = fo.newest_mtime.max(raw.mtime);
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
                mtime: raw.mtime,
                folder,
                prefix_digest: None,
                full_digest: None,
                full_dup: false,
                partial_dup: false,
                hardlink_of,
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
        }
    }

    fn is_representative(&self, id: FileId) -> bool {
        let f = &self.files[id];
        f.size > 0 && f.hardlink_of.is_none()
    }

    fn run<S: FolderScorer + ?Sized>(
        &mut self,
        scorer: &S,
        roots: Vec<PathBuf>,
    ) -> Result<ScanReport> {
        // Stage 1: prefix hashes
        let reps: Vec<FileId> = (0..self.files.len())
            .filter(|&i| self.is_representative(i))
            .collect();
        let initial: Vec<FileId> = if self.opts.same_size_only {
            let mut count: HashMap<u64, u32> = HashMap::new();
            for &i in &reps {
                *count.entry(self.files[i].size).or_default() += 1;
            }
            reps.into_iter()
                .filter(|&i| count[&self.files[i].size] > 1)
                .collect()
        } else {
            reps
        };
        self.hash_prefixes(&initial, Phase::Prefix);

        // Stage 2 (+3): group, full-hash collisions; expand folders until nothing new
        let mut groups = self.regroup();
        loop {
            let interesting: BTreeSet<FolderId> = self
                .files
                .iter()
                .filter(|f| f.full_dup || f.partial_dup)
                .map(|f| f.folder)
                .collect();
            let missing: Vec<FileId> = (0..self.files.len())
                .filter(|&i| {
                    self.is_representative(i)
                        && self.files[i].prefix_digest.is_none()
                        && !self.failed[i]
                        && interesting.contains(&self.files[i].folder)
                })
                .collect();
            if missing.is_empty() {
                break;
            }
            self.hash_prefixes(&missing, Phase::FolderExpansion);
            groups = self.regroup();
        }

        // Stage 4: folders
        self.progress.event(Event::PhaseStarted {
            phase: Phase::FolderAnalysis,
            total: 0,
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
            folder_pairs: folder_pairs.len() as u64,
            errors: self.errors.len() as u64,
        };
        self.errors.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(ScanReport {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            hasher: self.hasher.name().to_string(),
            prefix_size: self.opts.prefix_size,
            same_size_only: self.opts.same_size_only,
            roots,
            files: std::mem::take(&mut self.files),
            folders: std::mem::take(&mut self.folders),
            groups,
            folder_pairs,
            empty_files,
            errors: std::mem::take(&mut self.errors),
            stats,
        })
    }

    fn hash_prefixes(&mut self, ids: &[FileId], phase: Phase) {
        let total = ids.len() as u64;
        self.progress.event(Event::PhaseStarted { phase, total });
        let done = AtomicU64::new(0);
        let prefix = self.opts.prefix_size;
        let (hasher, files, bytes, progress) =
            (self.hasher, &self.files, &self.bytes_hashed, self.progress);
        let results: Vec<(FileId, io::Result<PrefixOut<H::State>>)> = ids
            .par_iter()
            .map(|&id| {
                let f = &files[id];
                let r = read_prefix(hasher, &f.path, f.size, prefix, bytes);
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                progress.event(Event::Advanced { phase, done: d });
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

    fn hash_full(&mut self, ids: Vec<FileId>) {
        if ids.is_empty() {
            return;
        }
        let total = ids.len() as u64;
        self.progress.event(Event::PhaseStarted {
            phase: Phase::Full,
            total,
        });
        let prefix = self.opts.prefix_size;
        let jobs: Vec<(FileId, Option<H::State>)> = ids
            .into_iter()
            .map(|id| (id, self.states[id].take()))
            .collect();
        let done = AtomicU64::new(0);
        let (hasher, files, bytes, progress) =
            (self.hasher, &self.files, &self.bytes_hashed, self.progress);
        let results: Vec<(FileId, io::Result<Digest>)> = jobs
            .into_par_iter()
            .map(|(id, state)| {
                let f = &files[id];
                let r = read_rest(hasher, &f.path, f.size, prefix, state, bytes);
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                progress.event(Event::Advanced {
                    phase: Phase::Full,
                    done: d,
                });
                (id, r)
            })
            .collect();
        for (id, r) in results {
            match r {
                Ok(d) => {
                    self.full_hashed += 1;
                    self.files[id].full_digest = Some(d);
                }
                Err(e) => self.fail(id, e),
            }
        }
        self.progress
            .event(Event::PhaseFinished { phase: Phase::Full });
    }

    fn fail(&mut self, id: FileId, e: io::Error) {
        self.failed[id] = true;
        let f = &mut self.files[id];
        f.prefix_digest = None;
        f.full_digest = None;
        self.errors.push(ScanIssue {
            path: f.path.clone(),
            message: e.to_string(),
        });
    }

    /// Recomputes all groups from the current digests, full-hashing what is needed.
    fn regroup(&mut self) -> Vec<DupGroup> {
        let prefix_size = self.opts.prefix_size;
        let by_prefix = |files: &[FileEntry], failed: &[bool]| {
            let mut m: BTreeMap<Digest, Vec<FileId>> = BTreeMap::new();
            for f in files {
                if let Some(d) = f
                    .prefix_digest
                    .filter(|_| f.size > 0 && f.hardlink_of.is_none() && !failed[f.id])
                {
                    m.entry(d).or_default().push(f.id);
                }
            }
            m.retain(|_, v| v.len() > 1);
            m
        };

        // full hash: equal size within a prefix collision, longer than the prefix
        let mut need = Vec::new();
        for ids in by_prefix(&self.files, &self.failed).values() {
            let mut by_size: HashMap<u64, Vec<FileId>> = HashMap::new();
            for &id in ids {
                by_size.entry(self.files[id].size).or_default().push(id);
            }
            for (size, same) in by_size {
                if same.len() > 1 && size > prefix_size {
                    need.extend(
                        same.into_iter()
                            .filter(|&i| self.files[i].full_digest.is_none()),
                    );
                }
            }
        }
        need.sort_unstable();
        self.hash_full(need);

        // aliases (hardlinks) per representative
        let mut aliases: HashMap<FileId, Vec<FileId>> = HashMap::new();
        for f in &self.files {
            if let Some(rep) = f.hardlink_of {
                aliases.entry(rep).or_default().push(f.id);
            }
        }
        let expand = |reps: &[FileId]| -> Vec<FileId> {
            let mut v: Vec<FileId> = reps.to_vec();
            for r in reps {
                if let Some(a) = aliases.get(r) {
                    v.extend(a);
                }
            }
            v.sort_unstable();
            v
        };

        for f in &mut self.files {
            f.full_dup = false;
            f.partial_dup = false;
        }

        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum Class {
            Content(u64, Digest),
            Unique(FileId),
        }
        let mut groups: Vec<DupGroup> = Vec::new();
        for (prefix, ids) in by_prefix(&self.files, &self.failed) {
            let mut classes: BTreeMap<Class, Vec<FileId>> = BTreeMap::new();
            for id in &ids {
                let f = &self.files[*id];
                let c = match f.full_digest {
                    Some(d) => Class::Content(f.size, d),
                    None => Class::Unique(*id),
                };
                classes.entry(c).or_default().push(*id);
            }
            let distinct = classes.len();
            for (c, reps) in &classes {
                if let (Class::Content(size, d), true) = (c, reps.len() > 1) {
                    let members = expand(reps);
                    for &m in &members {
                        self.files[m].full_dup = true;
                    }
                    groups.push(DupGroup {
                        id: 0,
                        kind: MatchKind::Full,
                        size: Some(*size),
                        prefix_digest: Some(prefix),
                        full_digest: Some(*d),
                        members,
                        reclaimable_bytes: (reps.len() as u64 - 1) * size,
                    });
                }
            }
            if distinct > 1 {
                let members = expand(&ids);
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
                });
            }
        }
        for (rep, al) in &aliases {
            let mut members = vec![*rep];
            members.extend(al);
            members.sort_unstable();
            let r = &self.files[*rep];
            groups.push(DupGroup {
                id: 0,
                kind: MatchKind::Hardlink,
                size: Some(r.size),
                prefix_digest: r.prefix_digest,
                full_digest: r.full_digest,
                members,
                reclaimable_bytes: 0,
            });
        }
        // hardlink aliases show the digests of their representative
        for (rep, al) in &aliases {
            let (p, d) = (self.files[*rep].prefix_digest, self.files[*rep].full_digest);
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
    let file = File::open(path)?;
    let mut state = hasher.begin();
    let want = size.min(prefix);
    let read = stream(hasher, &mut state, file.take(want), bytes)?;
    if read != want {
        return Err(io::Error::other(
            "file changed during scan (shorter than reported)",
        ));
    }
    let digest = hasher.finish(state.clone());
    let state = (size > prefix).then_some(state);
    Ok(PrefixOut { digest, state })
}

fn read_rest<H: ContentHasher>(
    hasher: &H,
    path: &Path,
    size: u64,
    prefix: u64,
    state: Option<H::State>,
    bytes: &AtomicU64,
) -> io::Result<Digest> {
    let mut file = File::open(path)?;
    let (mut state, offset) = match state {
        Some(s) => (s, prefix.min(size)),
        None => (hasher.begin(), 0),
    };
    file.seek(SeekFrom::Start(offset))?;
    let read = stream(hasher, &mut state, file, bytes)?;
    if offset + read != size {
        return Err(io::Error::other("file changed during scan (size differs)"));
    }
    Ok(hasher.finish(state))
}

/// Feeds the reader into the hash state until EOF; returns the number of bytes read.
fn stream<H: ContentHasher, R: Read>(
    hasher: &H,
    state: &mut H::State,
    mut r: R,
    bytes: &AtomicU64,
) -> io::Result<u64> {
    BUF.with(|buf| {
        let mut buf = buf.borrow_mut();
        let mut total = 0u64;
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            hasher.update(state, &buf[..n]);
            total += n as u64;
        }
        bytes.fetch_add(total, Ordering::Relaxed);
        Ok(total)
    })
}
