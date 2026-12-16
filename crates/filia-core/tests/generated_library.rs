//! End-to-end checks on generated, realistic file trees. Every result is
//! verified against a brute-force oracle that compares all files byte by byte.

mod common;

use common::*;
use filia_core::{FolderRelation, MatchKind, ScanOptions};
use filia_testkit::{KIB, PREFIX, Rng, Tree, content, generate_library};

#[test]
fn library_matches_oracle_for_several_seeds() {
    for seed in [1, 2, 3, 1234, 0xF11A] {
        let lib = generate_library(seed, 1);
        let r = scan(&lib.tree);
        assert_matches_oracle(&r, lib.tree.root(), PREFIX);
    }
}

#[test]
fn library_folder_suggestions() {
    let lib = generate_library(99, 1);
    let r = scan(&lib.tree);
    for e in &lib.folders {
        let p = r
            .folder_pair(lib.tree.path(&e.keep), lib.tree.path(&e.other))
            .unwrap_or_else(|| panic!("missing pair {:?} <-> {:?}", e.keep, e.other));
        assert_eq!(
            r.folders[p.keep_folder].path,
            lib.tree.path(&e.keep),
            "{:?} vs {:?} ({}): {}",
            e.keep,
            e.other,
            e.why,
            p.reason
        );
        let keep_is_a = r.folders[p.a].path == lib.tree.path(&e.keep);
        match e.relation {
            "identical" => assert_eq!(p.relation, FolderRelation::Identical),
            "contains" => {
                // completeness: the kept side has no file the other lacks (modulo partial versions)
                let other_strict = if keep_is_a {
                    p.only_b - p.partial_only_b
                } else {
                    p.only_a - p.partial_only_a
                };
                assert_eq!(other_strict, 0, "{}", p.reason);
            }
            _ => {}
        }
    }
}

#[test]
fn library_known_relations() {
    let lib = generate_library(5, 1);
    let t = &lib.tree;
    let r = scan(t);

    // interrupted download and its source
    assert_eq!(
        group_of(&r, t, MatchKind::Partial, "Downloads/holiday.mp4"),
        Some(set(&[
            "Downloads/holiday.mp4",
            "Downloads/holiday.mp4.part"
        ]))
    );
    // re-downloaded installer
    assert_eq!(
        group_of(&r, t, MatchKind::Full, "Downloads/setup.exe"),
        Some(set(&["Downloads/setup (1).exe", "Downloads/setup.exe"]))
    );
    // PDFs sharing a > 50 KiB embedded font are partial, never full matches
    let c0 = file(&r, t, "Documents/Contracts/contract-0.pdf");
    assert!(c0.partial_dup && !c0.full_dup);
    assert!(!file(&r, t, "Documents/Contracts/terms.pdf").partial_dup);
    // grown log
    assert!(file(&r, t, "Projects/app/logs/app.log").partial_dup);
    // small identical notes
    assert!(file(&r, t, "Desktop/todo.txt").full_dup);
    // empty markers
    assert_eq!(r.stats.empty_files, 3);
    #[cfg(unix)]
    assert_eq!(
        group_of(
            &r,
            t,
            MatchKind::Hardlink,
            "Pictures/Favorites/best-of-winter.jpg"
        ),
        Some(set(&[
            "Pictures/2024/Winter/IMG_2000.jpg",
            "Pictures/Favorites/best-of-winter.jpg"
        ]))
    );
    // the prefix stage saves I/O: far less is read than stored
    assert!(r.stats.bytes_hashed < r.stats.bytes_total, "{:?}", r.stats);
}

#[test]
fn library_same_size_only_finds_all_full_duplicates() {
    let lib = generate_library(11, 1);
    let fast = scan_opts(
        &lib.tree,
        &ScanOptions {
            same_size_only: true,
            ..Default::default()
        },
    );
    let want = filia_testkit::oracle(lib.tree.root(), PREFIX);
    let got = from_report(&fast);
    assert_eq!(got.full_groups, want.full_groups);
    assert!(fast.stats.bytes_hashed <= scan(&lib.tree).stats.bytes_hashed);
}

/// Random operations on random files, with sizes clustered around the prefix
/// boundary, checked against the oracle. Catches edge cases the scenarios miss.
/// More seeds: `FILIA_FUZZ_SEEDS=500 cargo test randomized`.
#[test]
fn randomized_trees_match_oracle() {
    let seeds: u64 = std::env::var("FILIA_FUZZ_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    for seed in 0..seeds {
        let mut rng = Rng::new(seed);
        let t = Tree::new();
        let dirs = ["a", "b", "a/x", "c/y/z", "d"];
        let sizes = [
            1,
            100,
            4 * KIB,
            PREFIX - 1,
            PREFIX,
            PREFIX + 1,
            2 * PREFIX,
            300 * KIB,
        ];
        let mut made: Vec<String> = Vec::new();
        for i in 0..40 {
            let dir = rng.pick(&dirs);
            let name = format!("{dir}/f{i}.bin");
            if made.is_empty() || rng.chance(0.35) {
                let size = *rng.pick(&sizes);
                t.write(&name, &content::binary(&mut rng.fork(), size));
            } else {
                let src = rng.pick(&made).clone();
                let len = t.read(&src).len();
                match rng.range(0, 6) {
                    0 | 1 => {
                        t.copy(&src, &name);
                    }
                    2 => {
                        let cut = *rng.pick(&[1, PREFIX - 1, PREFIX, PREFIX + 1, len / 2]);
                        t.truncated_copy(&src, &name, cut.min(len));
                    }
                    3 if len > 0 => {
                        let off = *rng.pick(&[0, PREFIX - 1, PREFIX, len - 1]);
                        t.modified_copy(&src, &name, off.min(len - 1));
                    }
                    4 => {
                        t.appended_copy(&src, &name, b"more data");
                    }
                    _ => {
                        #[cfg(unix)]
                        t.hardlink(&src, &name);
                        #[cfg(not(unix))]
                        t.copy(&src, &name);
                    }
                }
            }
            made.push(name);
        }
        let r = scan(&t);
        assert_matches_oracle(&r, t.root(), PREFIX);
    }
}
