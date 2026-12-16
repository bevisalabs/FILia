#![allow(dead_code)]

use filia_core::{MatchKind, ScanOptions, ScanReport};
use filia_testkit::{Expected, Tree, oracle};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub fn scan(tree: &Tree) -> ScanReport {
    scan_opts(tree, &ScanOptions::default())
}

pub fn scan_opts(tree: &Tree, opts: &ScanOptions) -> ScanReport {
    filia_core::scan(&[tree.root().to_path_buf()], opts).expect("scan")
}

pub fn file<'a>(r: &'a ScanReport, tree: &Tree, rel: &str) -> &'a filia_core::FileEntry {
    r.file(tree.path(rel))
        .unwrap_or_else(|| panic!("{rel} not in report"))
}

/// Member paths of the group of `kind` containing `rel`, relative to the root.
pub fn group_of(
    r: &ScanReport,
    tree: &Tree,
    kind: MatchKind,
    rel: &str,
) -> Option<BTreeSet<String>> {
    let id = file(r, tree, rel).id;
    r.group_containing(kind, id)
        .map(|g| r.member_paths(g).into_iter().map(|p| tree.rel(p)).collect())
}

/// The file `rel` is proven to be a truncated copy of (relative path).
pub fn truncated_of(r: &ScanReport, tree: &Tree, rel: &str) -> Option<String> {
    file(r, tree, rel)
        .truncated_of
        .map(|id| tree.rel(&r.files[id].path))
}

pub fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// The same relations, derived from the scan report, in oracle form.
pub fn from_report(r: &ScanReport) -> Expected {
    let paths = |ids: &[usize]| -> BTreeSet<PathBuf> {
        ids.iter().map(|&i| r.files[i].path.clone()).collect()
    };
    let flagged = |pred: fn(&filia_core::FileEntry) -> bool| -> BTreeSet<PathBuf> {
        r.files
            .iter()
            .filter(|f| pred(f))
            .map(|f| f.path.clone())
            .collect()
    };
    let mut truncations = BTreeSet::new();
    for g in r.groups_of(MatchKind::Partial) {
        for v in &g.variants {
            for &l in &v.prefix_of {
                for &s in &v.files {
                    for &lf in &g.variants[l].files {
                        truncations.insert((r.files[s].path.clone(), r.files[lf].path.clone()));
                    }
                }
            }
        }
    }
    Expected {
        full_dup: flagged(|f| f.full_dup),
        partial_dup: flagged(|f| f.partial_dup),
        full_groups: r
            .groups_of(MatchKind::Full)
            .map(|g| paths(&g.members))
            .collect(),
        partial_groups: r
            .groups_of(MatchKind::Partial)
            .map(|g| paths(&g.members))
            .collect(),
        truncations,
        longest_version: Default::default(),
        empty: paths(&r.empty_files),
        reclaimable_bytes: r.stats.reclaimable_bytes,
    }
}

/// Compares the scan with the brute-force oracle and prints a readable diff.
pub fn assert_matches_oracle(r: &ScanReport, root: &Path, prefix: usize) {
    let want = oracle(root, prefix);
    let got = from_report(r);
    let rel = |p: &Path| p.strip_prefix(root).unwrap_or(p).display().to_string();
    let rels = |s: &BTreeSet<PathBuf>| -> Vec<String> { s.iter().map(|p| rel(p)).collect() };
    let diff = |name: &str, g: &BTreeSet<PathBuf>, w: &BTreeSet<PathBuf>| {
        let missing: BTreeSet<_> = w.difference(g).cloned().collect();
        let extra: BTreeSet<_> = g.difference(w).cloned().collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "{name}: missing {:?}, unexpected {:?}",
            rels(&missing),
            rels(&extra)
        );
    };
    diff("full_dup", &got.full_dup, &want.full_dup);
    diff("partial_dup", &got.partial_dup, &want.partial_dup);
    diff("empty", &got.empty, &want.empty);
    assert_eq!(got.full_groups, want.full_groups, "full groups differ");
    assert_eq!(
        got.partial_groups, want.partial_groups,
        "partial groups differ"
    );
    assert_eq!(
        got.reclaimable_bytes, want.reclaimable_bytes,
        "reclaimable bytes differ"
    );

    let pairs = |s: BTreeSet<&(PathBuf, PathBuf)>| -> Vec<String> {
        s.into_iter()
            .map(|(a, b)| format!("{} is beginning of {}", rel(a), rel(b)))
            .collect()
    };
    assert!(
        got.truncations == want.truncations,
        "truncations differ:\n missing {:?}\n unexpected {:?}",
        pairs(want.truncations.difference(&got.truncations).collect()),
        pairs(got.truncations.difference(&want.truncations).collect())
    );
    // every truncated file points to one of its longest complete versions
    for f in &r.files {
        match (f.truncated_of, want.longest_version.get(&f.path)) {
            (None, None) => {}
            (Some(id), Some(best)) => assert!(
                best.contains(&r.files[id].path),
                "{} points to {}, expected one of {:?}",
                rel(&f.path),
                rel(&r.files[id].path),
                rels(best)
            ),
            (got, want) => panic!(
                "{}: truncated_of {:?}, expected one of {:?}",
                rel(&f.path),
                got,
                want.map(rels)
            ),
        }
    }
    assert!(
        r.errors.is_empty(),
        "unexpected scan errors: {:?}",
        r.errors
    );
}
