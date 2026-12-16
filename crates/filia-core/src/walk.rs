//! Stage 0: walk the scan roots and collect metadata. Reads no file content.

use crate::error::{Error, Result};
use crate::model::ScanIssue;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub follow_symlinks: bool,
    /// Files smaller than this are ignored entirely.
    pub min_size: u64,
    /// `None`: rayon default pool.
    pub threads: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct RawFile {
    pub path: PathBuf,
    pub size: u64,
    pub mtime: Option<i64>,
    /// `(device, inode)` on Unix, used to detect hardlinks.
    pub inode: Option<(u64, u64)>,
}

#[derive(Debug, Default)]
pub struct WalkOutput {
    /// Sorted by path, no duplicates.
    pub files: Vec<RawFile>,
    pub errors: Vec<ScanIssue>,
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
        let c = std::fs::canonicalize(r).map_err(|source| Error::Root {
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

/// Walks already normalized roots; `on_file` is called for every file found.
pub fn walk(roots: &[PathBuf], opts: &WalkOptions, on_file: &dyn Fn()) -> WalkOutput {
    let mut out = WalkOutput::default();
    for root in roots {
        let parallelism = match opts.threads {
            Some(n) => jwalk::Parallelism::RayonNewPool(n.max(1)),
            None => jwalk::Parallelism::RayonDefaultPool {
                busy_timeout: std::time::Duration::from_secs(1),
            },
        };
        let walker = jwalk::WalkDir::new(root)
            .sort(true)
            .skip_hidden(false)
            .follow_links(opts.follow_symlinks)
            .parallelism(parallelism);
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
            // With follow_links=false a symlink reports file_type symlink and is skipped here.
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            on_file();
            match entry.metadata() {
                Ok(md) => {
                    if md.len() >= opts.min_size {
                        out.files.push(raw_file(path, &md));
                    }
                }
                Err(e) => out.errors.push(ScanIssue {
                    path,
                    message: e.to_string(),
                }),
            }
        }
    }
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out.files.dedup_by(|a, b| a.path == b.path);
    out
}

fn raw_file(path: PathBuf, md: &Metadata) -> RawFile {
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    RawFile {
        path,
        size: md.len(),
        mtime,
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
