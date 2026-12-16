//! Brute-force reference implementation: reads every file completely and
//! derives the expected relations by direct byte comparison (no hashing).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Expected {
    /// Non-empty files with an identical twin stored in a different inode.
    pub full_dup: BTreeSet<PathBuf>,
    /// Files that share the first `prefix` bytes with a file of different content.
    pub partial_dup: BTreeSet<PathBuf>,
    /// Sets of paths with identical content spanning at least two inodes.
    pub full_groups: BTreeSet<BTreeSet<PathBuf>>,
    /// Sets of paths sharing a prefix and having at least two distinct contents.
    pub partial_groups: BTreeSet<BTreeSet<PathBuf>>,
    pub empty: BTreeSet<PathBuf>,
    pub reclaimable_bytes: u64,
}

type Inode = (u64, u64);

#[cfg(unix)]
fn inode(p: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(p).unwrap();
    (m.dev(), m.ino())
}

#[cfg(not(unix))]
fn inode(p: &Path) -> (u64, u64) {
    // without inode support every path is its own file
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    p.hash(&mut h);
    (0, h.finish())
}

pub fn oracle(root: &Path, prefix: usize) -> Expected {
    let mut exp = Expected::default();
    // content → paths, content → inodes
    let mut by_content: BTreeMap<Vec<u8>, Vec<(PathBuf, Inode)>> = BTreeMap::new();
    for p in crate::tree::walk(root) {
        let data = fs::read(&p).unwrap();
        if data.is_empty() {
            exp.empty.insert(p);
            continue;
        }
        let ino = inode(&p);
        by_content.entry(data).or_default().push((p, ino));
    }

    for (data, paths) in &by_content {
        let inodes: BTreeSet<_> = paths.iter().map(|(_, i)| *i).collect();
        if inodes.len() > 1 {
            let set: BTreeSet<PathBuf> = paths.iter().map(|(p, _)| p.clone()).collect();
            exp.full_dup.extend(set.iter().cloned());
            exp.full_groups.insert(set);
            exp.reclaimable_bytes += (inodes.len() as u64 - 1) * data.len() as u64;
        }
    }

    // prefix classes: first min(len, prefix) bytes
    let mut by_prefix: BTreeMap<&[u8], Vec<&Vec<u8>>> = BTreeMap::new();
    for data in by_content.keys() {
        by_prefix
            .entry(&data[..data.len().min(prefix)])
            .or_default()
            .push(data);
    }
    for contents in by_prefix.values().filter(|c| c.len() > 1) {
        let set: BTreeSet<PathBuf> = contents
            .iter()
            .flat_map(|c| by_content[*c].iter().map(|(p, _)| p.clone()))
            .collect();
        exp.partial_dup.extend(set.iter().cloned());
        exp.partial_groups.insert(set);
    }
    exp
}
