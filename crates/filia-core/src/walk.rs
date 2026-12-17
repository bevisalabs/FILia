//! Stage 0: walk the scan roots and collect metadata. Reads no file content
//! (apart from the small `.filiaignore` file at the top of each root).

use crate::error::{Error, Result};
use crate::exclude::{self, Excluder, IGNORE_FILE};
use crate::model::ScanIssue;
use std::collections::HashSet;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub struct WalkOptions {
    pub follow_symlinks: bool,
    /// Files smaller than this are ignored entirely.
    pub min_size: u64,
    /// `None`: rayon default pool.
    pub threads: Option<usize>,
    /// Exclude patterns for every root (see [`crate::exclude`]).
    pub exclude: Vec<String>,
    /// Also read `<root>/.filiaignore`.
    pub ignore_files: bool,
}

#[derive(Debug, Clone)]
pub struct RawFile {
    pub path: PathBuf,
    pub size: u64,
    /// Modification time, nanoseconds since the Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Status change time (Unix only), nanoseconds since the Unix epoch.
    pub ctime_ns: Option<i64>,
    /// `(device, inode)` on Unix, used to detect hardlinks and moves.
    pub inode: Option<(u64, u64)>,
}

#[derive(Debug, Default)]
pub struct WalkOutput {
    /// Sorted by path, no duplicates.
    pub files: Vec<RawFile>,
    pub errors: Vec<ScanIssue>,
    /// `.filiaignore` files that were applied.
    pub ignore_files: Vec<PathBuf>,
    /// Files and folders skipped by exclude patterns (a folder counts once).
    pub excluded: u64,
}

/// Exclude rules of each root, as used by the walk; also answers whether a path
/// of an earlier scan is excluded now.
#[derive(Debug, Clone)]
pub struct RootRules {
    pub roots: Vec<(PathBuf, Arc<Excluder>)>,
    pub ignore_files: Vec<PathBuf>,
}

impl RootRules {
    pub fn new(roots: &[PathBuf], opts: &WalkOptions) -> Result<Self> {
        let mut out = Vec::with_capacity(roots.len());
        let mut ignore_files = Vec::new();
        for root in roots {
            let mut patterns = opts.exclude.clone();
            if opts.ignore_files
                && let Some(p) = exclude::read_ignore_file(root)?
            {
                ignore_files.push(root.join(IGNORE_FILE));
                patterns.extend(p);
            }
            out.push((root.clone(), Arc::new(Excluder::new(&patterns)?)));
        }
        Ok(Self {
            roots: out,
            ignore_files,
        })
    }

    /// Whether `path` lies inside one of the roots and is not excluded there.
    pub fn covers(&self, path: &Path) -> bool {
        self.roots.iter().any(|(root, ex)| {
            path.strip_prefix(root)
                .is_ok_and(|rel| !rel.as_os_str().is_empty() && !excluded(ex, rel))
        })
    }
}

fn excluded(ex: &Excluder, rel: &Path) -> bool {
    rel == Path::new(IGNORE_FILE) || ex.excludes(rel)
}

/// Canonicalizes the roots, drops roots nested inside other roots and sorts them.
pub fn normalize_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if roots.is_empty() {
        return Err(Error::InvalidOption(
            "at least one scan root is required".into(),
        ));
    }
    let mut canon = Vec::with_capacity(roots.len());
    for r in roots {
        let c = dunce::canonicalize(r).map_err(|source| Error::Root {
            path: r.clone(),
            source,
        })?;
        canon.push(c);
    }
    canon.sort();
    canon.dedup();
    let mut out: Vec<PathBuf> = Vec::with_capacity(canon.len());
    for c in canon {
        // sorted order puts a parent before its children
        if !out.iter().any(|p| c.starts_with(p)) {
            out.push(c);
        }
    }
    Ok(out)
}

/// Walks already normalized roots; `on_file` is called for every file found,
/// with its size (0 if its metadata cannot be read).
pub fn walk(rules: &RootRules, opts: &WalkOptions, on_file: &dyn Fn(u64)) -> WalkOutput {
    let mut out = WalkOutput {
        ignore_files: rules.ignore_files.clone(),
        ..WalkOutput::default()
    };
    let excluded_count = Arc::new(AtomicU64::new(0));
    // jwalk keeps the error of a folder it cannot read to itself; folders that were
    // found but never read are reported as errors after the walk
    let read_ok: Arc<Mutex<HashSet<PathBuf>>> = Arc::default();
    let mut found_dirs: Vec<PathBuf> = Vec::new();
    for (root, ex) in &rules.roots {
        let parallelism = match opts.threads {
            Some(n) => jwalk::Parallelism::RayonNewPool(n.max(1)),
            None => jwalk::Parallelism::RayonDefaultPool {
                busy_timeout: std::time::Duration::from_secs(1),
            },
        };
        let mut walker = jwalk::WalkDir::new(root)
            .sort(true)
            .skip_hidden(false)
            .follow_links(opts.follow_symlinks)
            .parallelism(parallelism);
        {
            // excluded entries are dropped before jwalk descends into them
            let (root, ex, count) = (root.clone(), Arc::clone(ex), Arc::clone(&excluded_count));
            let read_ok = Arc::clone(&read_ok);
            walker = walker.process_read_dir(move |_depth, dir, _state, children| {
                read_ok
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(dir.to_path_buf());
                let Ok(base) = dir.strip_prefix(&root) else {
                    return;
                };
                children.retain(|c| match c {
                    Ok(e) => {
                        let rel = base.join(&e.file_name);
                        let skip = rel == Path::new(IGNORE_FILE) || ex.matches_entry(&rel);
                        if skip {
                            count.fetch_add(1, Ordering::Relaxed);
                        }
                        !skip
                    }
                    Err(_) => true,
                });
            });
        }
        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    let path = e
                        .path()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| root.clone());
                    out.errors.push(ScanIssue {
                        path,
                        message: e.to_string(),
                    });
                    continue;
                }
            };
            if entry.depth > 0 && entry.file_type().is_dir() {
                found_dirs.push(entry.path());
            }
            // With follow_links=false a symlink reports file_type symlink and is skipped here.
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            match entry.metadata() {
                Ok(md) => {
                    on_file(md.len());
                    if md.len() >= opts.min_size {
                        out.files.push(raw_file(path, &md));
                    }
                }
                Err(e) => {
                    on_file(0);
                    out.errors.push(ScanIssue {
                        path,
                        message: e.to_string(),
                    })
                }
            }
        }
    }
    out.excluded = excluded_count.load(Ordering::Relaxed);
    let read_ok = read_ok.lock().unwrap_or_else(|e| e.into_inner());
    for d in found_dirs {
        if !read_ok.contains(&d) {
            let message = match std::fs::read_dir(&d) {
                Err(e) => format!("folder not scanned: {e}"),
                Ok(_) => "folder not scanned: it could not be read during the walk".into(),
            };
            out.errors.push(ScanIssue { path: d, message });
        }
    }
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out.files.dedup_by(|a, b| a.path == b.path);
    out
}

/// Nanoseconds since the Unix epoch (`None` before 1970 or beyond 2262).
pub fn unix_nanos(t: SystemTime) -> Option<i64> {
    let d = t.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos()).ok()
}

fn raw_file(path: PathBuf, md: &Metadata) -> RawFile {
    RawFile {
        path,
        size: md.len(),
        mtime_ns: md.modified().ok().and_then(unix_nanos),
        ctime_ns: ctime_of(md),
        inode: inode_of(md),
    }
}

#[cfg(unix)]
fn inode_of(md: &Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((md.dev(), md.ino()))
}

#[cfg(not(unix))]
fn inode_of(_md: &Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn ctime_of(md: &Metadata) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    md.ctime()
        .checked_mul(1_000_000_000)?
        .checked_add(md.ctime_nsec())
}

#[cfg(not(unix))]
fn ctime_of(_md: &Metadata) -> Option<i64> {
    None
}
