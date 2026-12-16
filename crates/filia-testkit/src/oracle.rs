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
    /// `(shorter, longer)`: within a partial group, the content of `shorter`
    /// is an exact beginning of the content of `longer`.
    pub truncations: BTreeSet<(PathBuf, PathBuf)>,
    /// For every truncated file: the paths holding its longest complete version.
    pub longest_version: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    pub empty: BTreeSet<PathBuf>,
    pub reclaimable_bytes: u64,
}

/// File identity (device + inode / volume + file index) on every platform.
type Inode = same_file::Handle;

fn inode(p: &Path) -> Inode {
    same_file::Handle::from_path(p).unwrap()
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
        let inodes: Vec<&Inode> = paths.iter().map(|(_, i)| i).fold(Vec::new(), |mut v, i| {
            if !v.contains(&i) {
                v.push(i);
            }
            v
        });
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
    let paths_of =
        |c: &Vec<u8>| -> Vec<PathBuf> { by_content[c].iter().map(|(p, _)| p.clone()).collect() };
    for contents in by_prefix.values().filter(|c| c.len() > 1) {
        let set: BTreeSet<PathBuf> = contents.iter().flat_map(|c| paths_of(c)).collect();
        exp.partial_dup.extend(set.iter().cloned());
        exp.partial_groups.insert(set);
        // byte-wise: is one content the exact beginning of another?
        for s in contents {
            let longer: Vec<&&Vec<u8>> = contents
                .iter()
                .filter(|l| l.len() > s.len() && l.starts_with(s))
                .collect();
            for l in &longer {
                for sp in paths_of(s) {
                    for lp in paths_of(l) {
                        exp.truncations.insert((sp.clone(), lp));
                    }
                }
            }
            if let Some(max) = longer.iter().map(|l| l.len()).max() {
                let best: BTreeSet<PathBuf> = longer
                    .iter()
                    .filter(|l| l.len() == max)
                    .flat_map(|l| paths_of(l))
                    .collect();
                for sp in paths_of(s) {
                    exp.longest_version.insert(sp, best.clone());
                }
            }
        }
    }
    exp
}
