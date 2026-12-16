//! Orchestrates the pipeline: walk → prefix hash → full comparison → folder analysis.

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
/// Read buffer per worker thread for full hashing.
const READ_BUF: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Number of leading bytes hashed in the prefix stage.
    pub prefix_size: u64,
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
        total_bytes: 0,
    });
    let walked = walk::walk(
        &roots,
        &WalkOptions {
            follow_symlinks: opts.follow_symlinks,
            min_size: opts.min_size,
            threads: opts.threads,
        },
        &|| {
            progress.event(Event::Advanced {
                phase: Phase::Walk,
                bytes: 0,
            })
        },
    );
    progress.event(Event::PhaseFinished { phase: Phase::Walk });

    pool.install(|| Engine::new(hasher, progress, opts, walked).run(scorer, roots))
}

struct Engine<'a, H: ContentHasher, P: ?Sized> {
    hasher: &'a H,
    progress: &'a P,
    opts: &'a ScanOptions,
    files: Vec<FileEntry>,
    folders: Vec<Folder>,
    /// Hash state after the prefix, kept for files longer than the prefix.
    states: Vec<Option<H::State>>,
    /// Digests of the first `k` bytes, for the sizes `k` of other members of
    /// the file's prefix group (used to prove truncated copies).
    checkpoints: HashMap<FileId, Vec<(u64, Digest)>>,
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

struct FullOut {
    digest: Digest,
    checkpoints: Vec<(u64, Digest)>,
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
                truncated_of: None,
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
            checkpoints: HashMap::new(),
            failed: vec![false; n],
            errors: walked.errors,
            bytes_hashed: AtomicU64::new(0),
            prefix_hashed: 0,
            full_hashed: 0,
        }
    }

    fn run<S: FolderScorer + ?Sized>(
        mut self,
        scorer: &S,
        roots: Vec<PathBuf>,
    ) -> Result<ScanReport> {
        // Stage 1: prefix of every non-empty file, no size pre-filter
        let reps: Vec<FileId> = (0..self.files.len())
            .filter(|&i| self.files[i].size > 0 && self.files[i].hardlink_of.is_none())
            .collect();
        self.hash_prefixes(&reps);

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
        };
        self.errors.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(ScanReport {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            hasher: self.hasher.name().to_string(),
            prefix_size: self.opts.prefix_size,
            roots,
            files: self.files,
            folders: self.folders,
            groups,
            folder_pairs,
            empty_files,
            errors: self.errors,
            stats,
        })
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
    fn hash_full(&mut self) {
        let prefix = self.opts.prefix_size;
        let mut jobs: Vec<(FileId, Vec<u64>, Option<H::State>)> = Vec::new();
        for ids in self.prefix_groups().values() {
            let sizes: BTreeSet<u64> = ids.iter().map(|&i| self.files[i].size).collect();
            for &id in ids {
                let size = self.files[id].size;
                if size > prefix && self.files[id].full_digest.is_none() {
                    let cps: Vec<u64> = sizes.range(prefix + 1..size).copied().collect();
                    jobs.push((id, cps, self.states[id].take()));
                }
            }
        }
        if jobs.is_empty() {
            return;
        }
        // largest first: keeps all workers busy until the end
        jobs.sort_by_key(|(id, _, _)| std::cmp::Reverse(self.files[*id].size));
        let phase = Phase::Full;
        let total_bytes = jobs
            .iter()
            .map(|(id, _, _)| self.files[*id].size - prefix)
            .sum();
        self.progress.event(Event::PhaseStarted {
            phase,
            total: jobs.len() as u64,
            total_bytes,
        });
        let (hasher, files, bytes, progress) =
            (self.hasher, &self.files, &self.bytes_hashed, self.progress);
        let results: Vec<(FileId, io::Result<FullOut>)> = jobs
            .into_par_iter()
            .map(|(id, cps, state)| {
                let f = &files[id];
                let r = read_rest(hasher, &f.path, f.size, prefix, state, &cps, bytes);
                progress.event(Event::Advanced {
                    phase,
                    bytes: f.size - prefix,
                });
                (id, r)
            })
            .collect();
        for (id, r) in results {
            match r {
                Ok(out) => {
                    self.full_hashed += 1;
                    self.files[id].full_digest = Some(out.digest);
                    if !out.checkpoints.is_empty() {
                        self.checkpoints.insert(id, out.checkpoints);
                    }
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
            self.checkpoints
                .get(&id)?
                .iter()
                .find(|(o, _)| *o == k)
                .map(|(_, d)| *d)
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
    let read = stream(hasher, &mut state, &mut file, want, bytes)?;
    if read != want {
        return Err(io::Error::other(
            "file changed during scan (shorter than reported)",
        ));
    }
    let digest = hasher.finish(state.clone());
    let state = (size > prefix).then_some(state);
    Ok(PrefixOut { digest, state })
}

/// Continues hashing after the prefix to the end of the file, taking a digest
/// snapshot at every offset in `checkpoints` (ascending, within the file).
fn read_rest<H: ContentHasher>(
    hasher: &H,
    path: &Path,
    size: u64,
    prefix: u64,
    state: Option<H::State>,
    checkpoints: &[u64],
    bytes: &AtomicU64,
) -> io::Result<FullOut> {
    let mut file = File::open(path)?;
    let (mut state, mut pos) = match state {
        Some(s) => (s, prefix.min(size)),
        None => (hasher.begin(), 0),
    };
    file.seek(SeekFrom::Start(pos))?;
    let changed = || io::Error::other("file changed during scan (size differs)");
    let mut out = Vec::with_capacity(checkpoints.len());
    for &cp in checkpoints {
        if cp <= pos || cp >= size {
            continue;
        }
        if stream(hasher, &mut state, &mut file, cp - pos, bytes)? != cp - pos {
            return Err(changed());
        }
        pos = cp;
        out.push((cp, hasher.finish(state.clone())));
    }
    pos += stream(hasher, &mut state, &mut file, u64::MAX, bytes)?;
    if pos != size {
        return Err(changed());
    }
    Ok(FullOut {
        digest: hasher.finish(state),
        checkpoints: out,
    })
}

/// Feeds up to `limit` bytes into the hash state; returns the number of bytes read.
fn stream<H: ContentHasher>(
    hasher: &H,
    state: &mut H::State,
    file: &mut File,
    limit: u64,
    bytes: &AtomicU64,
) -> io::Result<u64> {
    BUF.with(|buf| {
        let mut buf = buf.borrow_mut();
        let mut total = 0u64;
        while total < limit {
            let want = (limit - total).min(buf.len() as u64) as usize;
            let n = match file.read(&mut buf[..want]) {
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
