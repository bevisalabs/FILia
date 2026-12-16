//! Exclude patterns: `--exclude` options and `.filiaignore` files.
//!
//! Rules (one pattern per line in `.filiaignore`, `#` starts a comment):
//! * a pattern **without** `/` matches the name of any file or folder at any
//!   depth: `node_modules`, `*.tmp`, `.git`, `Thumbs.db`;
//! * a pattern **with** `/` matches the path relative to the scan root, using
//!   `/` as separator on every platform: `Photos/cache`, `backup/**/*.bak`;
//!   a leading `/` is allowed and means the same (anchored at the root);
//! * `*` and `?` stay within one path component, `**` spans components;
//! * an excluded folder is not entered at all, so nothing below it is read;
//! * a trailing `/` is ignored (patterns match files and folders alike).
//!
//! Matching ignores case on Windows and macOS, whose file systems usually do.

use crate::error::{Error, Result};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::path::{Component, Path, PathBuf};

/// Name of the per-root ignore file.
pub const IGNORE_FILE: &str = ".filiaignore";

const CASE_INSENSITIVE: bool = cfg!(any(windows, target_os = "macos"));

/// Compiled exclude patterns for one scan root.
#[derive(Debug, Clone)]
pub struct Excluder {
    names: GlobSet,
    paths: GlobSet,
    empty: bool,
}

impl Excluder {
    /// Compiles `patterns`; invalid patterns are an error naming the pattern.
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Result<Self> {
        let mut names = GlobSetBuilder::new();
        let mut paths = GlobSetBuilder::new();
        let mut empty = true;
        for raw in patterns {
            let raw = raw.as_ref();
            let p = raw.trim();
            let p = p.trim_end_matches('/');
            if p.is_empty() || p.starts_with('#') {
                continue;
            }
            let anchored = p.contains('/');
            let p = p.trim_start_matches('/');
            if p.is_empty() {
                continue;
            }
            let glob = GlobBuilder::new(p)
                .literal_separator(true)
                .case_insensitive(CASE_INSENSITIVE)
                .backslash_escape(!cfg!(windows))
                .build()
                .map_err(|e| Error::InvalidOption(format!("exclude pattern {raw:?}: {e}")))?;
            if anchored {
                paths.add(glob);
            } else {
                names.add(glob);
            }
            empty = false;
        }
        let build = |b: GlobSetBuilder| {
            b.build()
                .map_err(|e| Error::InvalidOption(format!("exclude patterns: {e}")))
        };
        Ok(Self {
            names: build(names)?,
            paths: build(paths)?,
            empty,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.empty
    }

    /// `rel` is the entry's path relative to the scan root. Only the entry
    /// itself is tested; callers skip excluded folders, so their contents are
    /// never tested.
    pub fn matches_entry(&self, rel: &Path) -> bool {
        if self.empty {
            return false;
        }
        if let Some(name) = rel.file_name()
            && self.names.is_match(Path::new(name))
        {
            return true;
        }
        !self.paths.is_empty() && self.paths.is_match(slash_path(rel))
    }

    /// Whether `rel` or any folder above it (up to the root) is excluded.
    pub fn excludes(&self, rel: &Path) -> bool {
        if self.empty {
            return false;
        }
        let mut prefix = PathBuf::new();
        for c in rel.components() {
            if let Component::Normal(n) = c {
                prefix.push(n);
                if self.matches_entry(&prefix) {
                    return true;
                }
            }
        }
        false
    }
}

/// `a/b/c` with `/` on every platform, so path patterns are portable.
fn slash_path(rel: &Path) -> PathBuf {
    if cfg!(windows) {
        let parts: Vec<_> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_string_lossy()),
                _ => None,
            })
            .collect();
        PathBuf::from(parts.join("/"))
    } else {
        rel.to_path_buf()
    }
}

/// Reads the patterns of `<root>/.filiaignore`, if the file exists.
pub fn read_ignore_file(root: &Path) -> Result<Option<Vec<String>>> {
    let path = root.join(IGNORE_FILE);
    match std::fs::read_to_string(&path) {
        Ok(s) => Ok(Some(s.lines().map(str::to_string).collect())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::InvalidOption(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(p: &[&str]) -> Excluder {
        Excluder::new(p).unwrap()
    }

    #[test]
    fn names_match_at_any_depth() {
        let e = ex(&["node_modules", "*.tmp", "# comment", "  ", "Thumbs.db"]);
        assert!(e.matches_entry(Path::new("node_modules")));
        assert!(e.matches_entry(Path::new("a/b/node_modules")));
        assert!(e.matches_entry(Path::new("x/file.tmp")));
        assert!(e.matches_entry(Path::new("Thumbs.db")));
        assert!(!e.matches_entry(Path::new("a/node_modules_old")));
        assert!(!e.matches_entry(Path::new("a/file.tmp.jpg")));
        assert!(e.excludes(Path::new("a/node_modules/pkg/index.js")));
        assert!(!e.excludes(Path::new("a/pkg/index.js")));
    }

    #[test]
    fn paths_are_anchored_at_the_root() {
        let e = ex(&[
            "Photos/cache",
            "/Downloads",
            "backup/**/*.bak",
            "logs/*.log",
        ]);
        assert!(e.matches_entry(Path::new("Photos/cache")));
        assert!(!e.matches_entry(Path::new("x/Photos/cache")));
        assert!(e.matches_entry(Path::new("Downloads")));
        assert!(!e.matches_entry(Path::new("a/Downloads")));
        assert!(e.matches_entry(Path::new("backup/a/b/c.bak")));
        assert!(e.matches_entry(Path::new("backup/c.bak")));
        assert!(e.matches_entry(Path::new("logs/a.log")));
        assert!(
            !e.matches_entry(Path::new("logs/old/a.log")),
            "* stays in one component"
        );
        assert!(e.excludes(Path::new("Photos/cache/thumb/1.jpg")));
    }

    #[test]
    fn trailing_slash_and_empty_sets() {
        let e = ex(&["build/"]);
        assert!(e.matches_entry(Path::new("src/build")));
        let none = ex(&["", "# only comments"]);
        assert!(none.is_empty());
        assert!(!none.excludes(Path::new("anything")));
    }

    #[test]
    fn invalid_pattern_is_reported() {
        let err = Excluder::new(&["a[b"]).unwrap_err().to_string();
        assert!(err.contains("a[b"), "{err}");
    }
}
