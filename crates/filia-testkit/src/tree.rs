//! A temporary directory tree with helpers to create realistic copies.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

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

    pub fn remove(&self, rel: impl AsRef<Path>) {
        fs::remove_file(self.path(rel)).expect("remove");
    }

    pub fn remove_dir(&self, rel: impl AsRef<Path>) {
        fs::remove_dir_all(self.path(rel)).expect("remove_dir");
    }

    /// Rename / move within the volume: same inode, same timestamps.
    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> PathBuf {
        let to = self.path(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::rename(self.path(from), &to).expect("rename");
        to
    }

    /// Move the way `mv` does it across volumes: copy (new inode), keep the
    /// modification time, delete the original.
    pub fn move_by_copy(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> PathBuf {
        let from = self.path(from);
        let mtime = fs::metadata(&from).unwrap().modified().unwrap();
        let to = self.path(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(&from, &to).expect("copy");
        set_mtime(&to, mtime);
        fs::remove_file(&from).unwrap();
        to
    }

    pub fn mtime(&self, rel: impl AsRef<Path>) -> SystemTime {
        fs::metadata(self.path(rel)).unwrap().modified().unwrap()
    }

    pub fn set_mtime(&self, rel: impl AsRef<Path>, t: SystemTime) {
        set_mtime(&self.path(rel), t);
    }

    /// Moves the modification time of every file `by` into the past, so a
    /// following scan does not treat them as possibly changed during the scan.
    pub fn age_all(&self, by: Duration) {
        for p in walk(&self.root) {
            let t = fs::metadata(&p).unwrap().modified().unwrap();
            set_mtime(&p, t - by);
        }
    }

    /// Gives every file the current time as its mtime, as if all had just
    /// been written (however long creating the tree took).
    pub fn touch_all(&self) {
        let now = std::time::SystemTime::now();
        for p in walk(&self.root) {
            set_mtime(&p, now);
        }
    }

    /// Overwrites `rel` in place, keeping its size, then gives it its old mtime
    /// back, like a tool that restores timestamps after editing.
    pub fn edit_keeping_mtime(&self, rel: impl AsRef<Path>, offset: usize) {
        let p = self.path(rel);
        let mtime = fs::metadata(&p).unwrap().modified().unwrap();
        let mut data = fs::read(&p).unwrap();
        data[offset] ^= 0x5A;
        fs::write(&p, &data).unwrap();
        set_mtime(&p, mtime);
    }

    #[cfg(unix)]
    pub fn symlink(&self, target: impl AsRef<Path>, link: impl AsRef<Path>) -> PathBuf {
        let link = self.path(link);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(self.path(target), &link).expect("symlink");
        link
    }
}

fn set_mtime(p: &Path, t: SystemTime) {
    let f = fs::OpenOptions::new()
        .write(true)
        .open(p)
        .expect("open for mtime");
    f.set_modified(t).expect("set mtime");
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
