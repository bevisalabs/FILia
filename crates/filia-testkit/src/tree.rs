//! A temporary directory tree with helpers to create realistic copies.

use std::fs;
use std::path::{Path, PathBuf};

pub struct Tree {
    /// `None` for a persistent tree (see [`Tree::persistent`]).
    _dir: Option<tempfile::TempDir>,
    root: PathBuf,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("filia-test-")
            .tempdir()
            .expect("tempdir");
        // the scanner canonicalizes roots (e.g. /var → /private/var on macOS,
        // 8.3 short names on Windows) the same way
        let root = dunce::canonicalize(dir.path()).expect("canonicalize");
        Self {
            _dir: Some(dir),
            root,
        }
    }

    /// A tree in an existing, empty directory that is kept after the tree is dropped.
    pub fn persistent(dir: &Path) -> Self {
        fs::create_dir_all(dir).expect("mkdir");
        assert!(
            fs::read_dir(dir).expect("read_dir").next().is_none(),
            "{} is not empty",
            dir.display()
        );
        Self {
            _dir: None,
            root: dunce::canonicalize(dir).expect("canonicalize"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `rel` uses `/` as separator on every platform.
    pub fn path(&self, rel: impl AsRef<Path>) -> PathBuf {
        let mut p = self.root.clone();
        for c in rel.as_ref().components() {
            p.push(c);
        }
        p
    }

    /// Path relative to the root with `/` separators, for readable assertions.
    pub fn rel(&self, path: &Path) -> String {
        let r = path.strip_prefix(&self.root).unwrap_or(path);
        r.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }

    pub fn mkdir(&self, rel: impl AsRef<Path>) -> PathBuf {
        let p = self.path(rel);
        fs::create_dir_all(&p).expect("mkdir");
        p
    }

    pub fn write(&self, rel: impl AsRef<Path>, bytes: &[u8]) -> PathBuf {
        let p = self.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, bytes).expect("write");
        p
    }

    pub fn read(&self, rel: impl AsRef<Path>) -> Vec<u8> {
        fs::read(self.path(rel)).expect("read")
    }

    /// Exact copy.
    pub fn copy(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> PathBuf {
        let data = self.read(from);
        self.write(to, &data)
    }

    /// Copies a whole directory (files only, recursively).
    pub fn copy_dir(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) {
        let (from, to) = (self.path(from), self.path(to));
        for e in walk(&from) {
            let rel = e.strip_prefix(&from).unwrap();
            let dst = to.join(rel);
            fs::create_dir_all(dst.parent().unwrap()).unwrap();
            fs::copy(&e, &dst).unwrap();
        }
    }

    /// Copy cut off after `len` bytes, like an interrupted download.
    pub fn truncated_copy(
        &self,
        from: impl AsRef<Path>,
        to: impl AsRef<Path>,
        len: usize,
    ) -> PathBuf {
        let mut data = self.read(from);
        data.truncate(len);
        self.write(to, &data)
    }

    /// Same size, one byte changed at `offset`, like an edited document.
    pub fn modified_copy(
        &self,
        from: impl AsRef<Path>,
        to: impl AsRef<Path>,
        offset: usize,
    ) -> PathBuf {
        let mut data = self.read(from);
        data[offset] ^= 0x5A;
        self.write(to, &data)
    }

    /// Copy with extra bytes appended, like a log that kept growing.
    pub fn appended_copy(
        &self,
        from: impl AsRef<Path>,
        to: impl AsRef<Path>,
        extra: &[u8],
    ) -> PathBuf {
        let mut data = self.read(from);
        data.extend_from_slice(extra);
        self.write(to, &data)
    }

    pub fn hardlink(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> PathBuf {
        let to = self.path(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::hard_link(self.path(from), &to).expect("hardlink");
        to
    }

    #[cfg(unix)]
    pub fn symlink(&self, target: impl AsRef<Path>, link: impl AsRef<Path>) -> PathBuf {
        let link = self.path(link);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(self.path(target), &link).expect("symlink");
        link
    }
}

/// All regular files below `dir` (no symlinks followed), sorted.
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}
