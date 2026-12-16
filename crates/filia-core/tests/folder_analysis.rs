//! Folder comparison and keep-suggestions.

mod common;

use common::*;
use filia_core::{FolderRelation, ScanReport, Side};
use filia_testkit::{KIB, Rng, Tree, content};

fn pair<'a>(r: &'a ScanReport, t: &Tree, x: &str, y: &str) -> &'a filia_core::FolderPair {
    r.folder_pair(t.path(x), t.path(y))
        .unwrap_or_else(|| panic!("no folder pair {x} <-> {y}"))
}

fn kept(r: &ScanReport, p: &filia_core::FolderPair) -> std::path::PathBuf {
    r.folders[p.keep_folder].path.clone()
}

fn photos(t: &Tree, dir: &str, n: usize, seed: u64) {
    let mut rng = Rng::new(seed);
    for i in 0..n {
        let size = rng.range(50 * KIB, 250 * KIB);
        t.write(
            format!("{dir}/IMG_{i:04}.jpg"),
            &content::jpeg(&mut rng.fork(), size),
        );
    }
}

#[test]
fn superset_folder_is_kept() {
    let t = Tree::new();
    photos(&t, "Photos2021", 25, 1);
    for i in 0..20 {
        t.copy(
            format!("Photos2021/IMG_{i:04}.jpg"),
            format!("old/Photos/IMG_{i:04}.jpg"),
        );
    }
    let r = scan(&t);
    let p = pair(&r, &t, "Photos2021", "old/Photos");
    assert_eq!(p.common, 20);
    assert_eq!(p.only_a + p.only_b, 5);
    assert_eq!(kept(&r, p), t.path("Photos2021"));
    assert!(matches!(
        p.relation,
        FolderRelation::AContainsB | FolderRelation::BContainsA
    ));
    assert!(p.reason.contains("plus 5 more"), "{}", p.reason);
    assert!((p.jaccard - 0.8).abs() < 1e-9);
}

#[test]
fn rest_of_folder_is_checked_for_further_duplicates() {
    // one obvious duplicate pulls in the whole folder: the other files are
    // compared too, so the pair reports all common files, not just the first hit
    let t = Tree::new();
    photos(&t, "A", 6, 2);
    t.copy_dir("A", "B");
    t.write("A/unique.txt", &content::text(&mut Rng::new(3), 4 * KIB));
    let r = scan(&t);
    let p = pair(&r, &t, "A", "B");
    assert_eq!(p.common, 6);
    assert_eq!(kept(&r, p), t.path("A"));
}

#[test]
fn identical_folders_prefer_the_non_copy_name() {
    let t = Tree::new();
    photos(&t, "Music Copy", 4, 4);
    t.copy_dir("Music Copy", "Music");
    let r = scan(&t);
    let p = pair(&r, &t, "Music", "Music Copy");
    assert_eq!(p.relation, FolderRelation::Identical);
    assert_eq!(p.jaccard, 1.0);
    assert_eq!(kept(&r, p), t.path("Music"));
    assert!(p.reason.contains("identical"), "{}", p.reason);
}

#[test]
fn folder_with_complete_files_beats_folder_with_truncated_copies() {
    let t = Tree::new();
    let mut rng = Rng::new(5);
    for i in 0..5 {
        t.write(
            format!("Album/{i:02}.mp3"),
            &content::mp3(&mut rng.fork(), 400 * KIB, "x"),
        );
    }
    t.copy_dir("Album", "Album (2)");
    t.truncated_copy("Album/01.mp3", "Album (2)/01.mp3", 150 * KIB);
    t.truncated_copy("Album/03.mp3", "Album (2)/03.mp3", 200 * KIB);

    let r = scan(&t);
    let p = pair(&r, &t, "Album", "Album (2)");
    assert_eq!(p.common, 3);
    assert_eq!(
        p.relation,
        FolderRelation::Overlap,
        "raw content sets overlap …"
    );
    assert_eq!(
        p.partial_only_a + p.partial_only_b,
        4,
        "… but all differences are partial versions"
    );
    assert_eq!(kept(&r, p), t.path("Album"));
    assert!(p.reason.contains("incomplete"), "{}", p.reason);
}

#[test]
fn edited_files_do_not_count_as_more_complete() {
    let t = Tree::new();
    let mut rng = Rng::new(20);
    for i in 0..4 {
        t.write(
            format!("Docs/{i}.pdf"),
            &content::pdf(&mut rng.fork(), 200 * KIB, None),
        );
    }
    t.copy_dir("Docs", "Docs2");
    // same size, edited after the prefix: a different version, not a truncated one
    t.modified_copy("Docs/0.pdf", "Docs2/0.pdf", 150 * KIB);
    let r = scan(&t);
    let p = pair(&r, &t, "Docs", "Docs2");
    assert_eq!((p.common, p.partial_only_a, p.partial_only_b), (3, 1, 1));
    assert_eq!((p.a_more_complete, p.b_more_complete), (0, 0));
    assert!(p.reason.contains("equivalent"), "{}", p.reason);
}

#[test]
fn overlap_prefers_folder_with_more_unique_files() {
    let t = Tree::new();
    photos(&t, "Laptop/Pictures", 10, 6);
    t.copy_dir("Laptop/Pictures", "Phone/Pictures");
    let mut rng = Rng::new(7);
    for i in 0..5 {
        t.write(
            format!("Laptop/Pictures/L{i}.jpg"),
            &content::jpeg(&mut rng.fork(), 90 * KIB),
        );
    }
    for i in 0..2 {
        t.write(
            format!("Phone/Pictures/P{i}.jpg"),
            &content::jpeg(&mut rng.fork(), 90 * KIB),
        );
    }
    let r = scan(&t);
    let p = pair(&r, &t, "Laptop/Pictures", "Phone/Pictures");
    assert_eq!(p.relation, FolderRelation::Overlap);
    assert_eq!((p.common, p.only_a + p.only_b), (10, 7));
    assert_eq!(kept(&r, p), t.path("Laptop/Pictures"));
}

#[test]
fn unrelated_folders_produce_no_pair() {
    let t = Tree::new();
    photos(&t, "A", 3, 8);
    photos(&t, "B", 3, 9);
    let r = scan(&t);
    assert!(r.folder_pairs.is_empty());
}

#[test]
fn duplicates_inside_one_folder_produce_no_pair() {
    let t = Tree::new();
    photos(&t, "A", 2, 10);
    t.copy("A/IMG_0000.jpg", "A/IMG_0000 (1).jpg");
    let r = scan(&t);
    assert_eq!(r.stats.full_groups, 1);
    assert!(r.folder_pairs.is_empty());
}

#[test]
fn keep_side_and_keep_folder_are_consistent() {
    let lib = filia_testkit::generate_library(7, 1);
    let r = scan(&lib.tree);
    for p in &r.folder_pairs {
        let expected = if p.keep == Side::A { p.a } else { p.b };
        assert_eq!(p.keep_folder, expected);
        assert!(p.a < p.b);
        assert!(!p.reason.is_empty());
        assert_eq!(p.common + p.only_a, count_nonempty(&r, p.a));
        assert_eq!(p.common + p.only_b, count_nonempty(&r, p.b));
    }
}

fn count_nonempty(r: &ScanReport, folder: usize) -> u64 {
    r.files
        .iter()
        .filter(|f| f.folder == folder && f.size > 0)
        .count() as u64
}
