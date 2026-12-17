//! File-level detection: full vs. partial matches, prefix boundary, I/O behaviour.

mod common;

use common::*;
use filia_core::{MatchKind, ScanOptions};
use filia_testkit::{KIB, MIB, PREFIX, Rng, Tree, content};

#[test]
fn identical_photo_in_two_folders_is_a_full_match() {
    let t = Tree::new();
    let mut rng = Rng::new(1);
    t.write("Camera/IMG_0001.jpg", &content::jpeg(&mut rng, 300 * KIB));
    t.copy("Camera/IMG_0001.jpg", "Sorted/Beach/IMG_0001.jpg");
    t.write("Camera/IMG_0002.jpg", &content::jpeg(&mut rng, 300 * KIB));

    let r = scan(&t);
    assert_eq!(
        group_of(&r, &t, MatchKind::Full, "Camera/IMG_0001.jpg"),
        Some(set(&["Camera/IMG_0001.jpg", "Sorted/Beach/IMG_0001.jpg"]))
    );
    let f = file(&r, &t, "Camera/IMG_0001.jpg");
    assert!(f.full_dup && !f.partial_dup);
    assert!(!file(&r, &t, "Camera/IMG_0002.jpg").full_dup);
    assert_eq!(r.stats.full_groups, 1);
    assert_eq!(r.stats.partial_groups, 0);
    assert_eq!(r.stats.reclaimable_bytes, 300 * KIB as u64);
}

#[test]
fn three_copies_form_one_group() {
    let t = Tree::new();
    let data = content::mp3(&mut Rng::new(2), 2 * MIB, "Song");
    for p in ["a/song.mp3", "b/song.mp3", "c/renamed.mp3"] {
        t.write(p, &data);
    }
    let r = scan(&t);
    assert_eq!(r.stats.full_groups, 1);
    assert_eq!(
        r.groups_of(MatchKind::Full).next().unwrap().members.len(),
        3
    );
    assert_eq!(r.stats.reclaimable_bytes, 2 * 2 * MIB as u64);
}

#[test]
fn small_files_below_prefix_size_are_compared_completely() {
    let t = Tree::new();
    let mut rng = Rng::new(3);
    let note = content::text(&mut rng, 2 * KIB);
    t.write("Desktop/todo.txt", &note);
    t.write("Documents/todo.txt", &note);
    // same size, different content
    t.write("Documents/other.txt", &content::text(&mut rng, 2 * KIB));

    let r = scan(&t);
    assert_eq!(
        group_of(&r, &t, MatchKind::Full, "Desktop/todo.txt"),
        Some(set(&["Desktop/todo.txt", "Documents/todo.txt"]))
    );
    assert!(!file(&r, &t, "Documents/other.txt").full_dup);
    assert!(!file(&r, &t, "Documents/other.txt").partial_dup);
    // small files: the prefix pass already covered the whole file
    assert_eq!(r.stats.full_hashed_files, 0);
}

#[test]
fn interrupted_download_is_a_partial_match() {
    let t = Tree::new();
    t.write(
        "Downloads/movie.mp4",
        &content::mp4(&mut Rng::new(4), 3 * MIB),
    );
    t.truncated_copy("Downloads/movie.mp4", "Downloads/movie.mp4.part", MIB);

    let r = scan(&t);
    let full = file(&r, &t, "Downloads/movie.mp4");
    let part = file(&r, &t, "Downloads/movie.mp4.part");
    assert!(full.partial_dup && part.partial_dup);
    assert!(!full.full_dup && !part.full_dup);
    assert_eq!(full.prefix_digest, part.prefix_digest);
    assert_eq!(
        group_of(&r, &t, MatchKind::Partial, "Downloads/movie.mp4"),
        Some(set(&["Downloads/movie.mp4", "Downloads/movie.mp4.part"]))
    );
    // no size filter: both are compared completely, which proves the truncation
    assert_eq!(r.stats.full_hashed_files, 2);
    assert_eq!(
        truncated_of(&r, &t, "Downloads/movie.mp4.part").as_deref(),
        Some("Downloads/movie.mp4")
    );
    assert_eq!(truncated_of(&r, &t, "Downloads/movie.mp4"), None);
    assert_eq!(r.stats.truncated_files, 1);
    let g = r.group_containing(MatchKind::Partial, part.id).unwrap();
    assert_eq!(g.variants.len(), 2);
    assert!(g.variants[0].is_truncated() && !g.variants[1].is_truncated());
}

#[test]
fn truncated_copies_are_distinguished_from_edited_ones_by_full_comparison() {
    let t = Tree::new();
    t.write("v/original.mp4", &content::mp4(&mut Rng::new(40), 2 * MIB));
    t.truncated_copy("v/original.mp4", "v/interrupted.mp4", 700 * KIB);
    t.appended_copy("v/original.mp4", "v/with-trailer.mp4", b"trailing metadata");
    t.modified_copy("v/original.mp4", "v/edited-same-size.mp4", MIB);
    // edited after 500 KiB, then cut: shares 50 KiB but is NOT a beginning of the original
    t.modified_copy("v/original.mp4", "v/tmp.mp4", 500 * KIB);
    t.truncated_copy("v/tmp.mp4", "v/edited-and-cut.mp4", 900 * KIB);
    std::fs::remove_file(t.path("v/tmp.mp4")).unwrap();

    let r = scan(&t);
    // the longest version a truncated copy belongs to is reported
    assert_eq!(
        truncated_of(&r, &t, "v/interrupted.mp4").as_deref(),
        Some("v/with-trailer.mp4")
    );
    assert_eq!(
        truncated_of(&r, &t, "v/original.mp4").as_deref(),
        Some("v/with-trailer.mp4")
    );
    assert_eq!(truncated_of(&r, &t, "v/edited-same-size.mp4"), None);
    assert_eq!(
        truncated_of(&r, &t, "v/edited-and-cut.mp4"),
        None,
        "diverged, not truncated"
    );
    assert_eq!(truncated_of(&r, &t, "v/with-trailer.mp4"), None);
    assert_eq!(r.stats.partial_groups, 1);
    assert_matches_oracle(&r, t.root(), PREFIX);
}

#[test]
fn truncation_proof_reads_every_candidate_once() {
    let t = Tree::new();
    let sizes = [3 * MIB, 2 * MIB, MIB, 600 * KIB, 100 * KIB];
    t.write("full.bin", &content::binary(&mut Rng::new(41), sizes[0]));
    for (i, &n) in sizes.iter().enumerate().skip(1) {
        t.truncated_copy("full.bin", format!("cut-{i}.bin"), n);
    }
    let r = scan(&t);
    assert_eq!(r.stats.truncated_files, 4);
    // checkpoints are taken during the single full pass; nothing is read twice
    let total: usize = sizes.iter().sum();
    assert_eq!(r.stats.bytes_hashed, total as u64);
    assert_matches_oracle(&r, t.root(), PREFIX);
}

#[test]
fn edited_document_with_same_size_is_partial_after_full_compare() {
    let t = Tree::new();
    t.write(
        "Docs/report.pdf",
        &content::pdf(&mut Rng::new(5), 400 * KIB, None),
    );
    t.modified_copy("Docs/report.pdf", "Docs/report-final.pdf", 300 * KIB);

    let r = scan(&t);
    assert!(file(&r, &t, "Docs/report.pdf").partial_dup);
    assert!(!file(&r, &t, "Docs/report.pdf").full_dup);
    assert_eq!(
        r.stats.full_hashed_files, 2,
        "same size + same prefix must trigger full hashing"
    );
    assert_ne!(
        file(&r, &t, "Docs/report.pdf").full_digest,
        file(&r, &t, "Docs/report-final.pdf").full_digest
    );
}

#[test]
fn growing_log_file_is_partial() {
    let t = Tree::new();
    let mut rng = Rng::new(6);
    t.write("old/app.log", &content::log(&mut rng, 3000));
    t.appended_copy("old/app.log", "new/app.log", &content::log(&mut rng, 100));
    let r = scan(&t);
    assert!(file(&r, &t, "new/app.log").partial_dup);
    assert_eq!(r.stats.full_groups, 0);
    // the old log is the beginning of the new one
    assert_eq!(
        truncated_of(&r, &t, "old/app.log").as_deref(),
        Some("new/app.log")
    );
}

#[test]
fn difference_in_first_bytes_means_no_relation() {
    let t = Tree::new();
    t.write("a.bin", &content::binary(&mut Rng::new(7), 500 * KIB));
    t.modified_copy("a.bin", "b.bin", 10);
    let r = scan(&t);
    assert!(r.groups.is_empty());
    assert_eq!(r.stats.full_hashed_files, 0);
}

#[test]
fn prefix_boundary_is_exact() {
    let t = Tree::new();
    let base = content::binary(&mut Rng::new(8), PREFIX * 3);
    t.write("base.bin", &base);
    t.modified_copy("base.bin", "diff-last-prefix-byte.bin", PREFIX - 1);
    t.modified_copy("base.bin", "diff-first-byte-after-prefix.bin", PREFIX);
    t.truncated_copy("base.bin", "exactly-prefix.bin", PREFIX);
    t.truncated_copy("base.bin", "one-below-prefix.bin", PREFIX - 1);

    let r = scan(&t);
    assert_eq!(
        group_of(&r, &t, MatchKind::Partial, "base.bin"),
        Some(set(&[
            "base.bin",
            "diff-first-byte-after-prefix.bin",
            "exactly-prefix.bin"
        ]))
    );
    assert!(!file(&r, &t, "diff-last-prefix-byte.bin").partial_dup);
    assert!(!file(&r, &t, "one-below-prefix.bin").partial_dup);
    assert_matches_oracle(&r, t.root(), PREFIX);
}

#[test]
fn custom_prefix_size_is_honoured() {
    let t = Tree::new();
    t.write("a.bin", &content::binary(&mut Rng::new(9), 64 * KIB));
    t.modified_copy("a.bin", "b.bin", 20 * KIB);
    let small = ScanOptions {
        prefix_size: 16 * KIB as u64,
        ..Default::default()
    };
    assert!(file(&scan_opts(&t, &small), &t, "a.bin").partial_dup);
    let big = ScanOptions {
        prefix_size: 32 * KIB as u64,
        ..Default::default()
    };
    assert!(!file(&scan_opts(&t, &big), &t, "a.bin").partial_dup);
}

#[test]
fn copies_plus_truncated_copy_are_both_full_and_partial() {
    let t = Tree::new();
    t.write("v/clip.mp4", &content::mp4(&mut Rng::new(10), MIB));
    t.copy("v/clip.mp4", "w/clip.mp4");
    t.truncated_copy("v/clip.mp4", "x/clip.mp4", 200 * KIB);

    let r = scan(&t);
    let f = file(&r, &t, "v/clip.mp4");
    assert!(f.full_dup && f.partial_dup);
    let x = file(&r, &t, "x/clip.mp4");
    assert!(!x.full_dup && x.partial_dup);
    assert_eq!(r.stats.full_groups, 1);
    assert_eq!(r.stats.partial_groups, 1);
}

#[test]
fn empty_files_are_listed_but_not_duplicates() {
    let t = Tree::new();
    t.write("a/.keep", b"");
    t.write("b/.keep", b"");
    t.write("b/__init__.py", b"");
    let r = scan(&t);
    assert_eq!(r.stats.empty_files, 3);
    assert!(r.groups.is_empty());
    assert_eq!(r.stats.bytes_hashed, 0);
}

#[test]
fn only_the_prefix_is_read_for_unique_large_files() {
    let t = Tree::new();
    let mut rng = Rng::new(11);
    for i in 0..20 {
        t.write(
            format!("videos/{i}.mp4"),
            &content::mp4(&mut rng.fork(), MIB),
        );
    }
    let r = scan(&t);
    assert!(r.groups.is_empty());
    assert_eq!(r.stats.bytes_hashed, 20 * PREFIX as u64);
    assert_eq!(r.stats.full_hashed_files, 0);
}

#[test]
fn duplicates_are_read_exactly_once() {
    let t = Tree::new();
    t.write("a/big.bin", &content::binary(&mut Rng::new(12), 4 * MIB));
    t.copy("a/big.bin", "b/big.bin");
    let r = scan(&t);
    assert_eq!(r.stats.full_groups, 1);
    // prefix state is continued: 2 × file size, not 2 × (size + prefix)
    assert_eq!(r.stats.bytes_hashed, 2 * 4 * MIB as u64);
}

#[test]
fn hardlinks_are_not_reported_as_reclaimable_duplicates() {
    let t = Tree::new();
    t.write("a/photo.jpg", &content::jpeg(&mut Rng::new(14), 200 * KIB));
    t.hardlink("a/photo.jpg", "b/photo-link.jpg");

    let r = scan(&t);
    assert_eq!(r.stats.hardlink_groups, 1);
    assert_eq!(r.stats.full_groups, 0);
    assert_eq!(r.stats.reclaimable_bytes, 0);
    let link = file(&r, &t, "b/photo-link.jpg");
    assert_eq!(link.hardlink_of, Some(file(&r, &t, "a/photo.jpg").id));
    // the content is read once only (Unix knows inodes before reading)
    #[cfg(unix)]
    assert_eq!(r.stats.bytes_hashed, PREFIX as u64);

    // a real copy next to the hardlinks: one full group with all three paths, 1 copy reclaimable
    t.copy("a/photo.jpg", "c/photo.jpg");
    let r = scan(&t);
    assert_eq!(
        group_of(&r, &t, MatchKind::Full, "c/photo.jpg"),
        Some(set(&["a/photo.jpg", "b/photo-link.jpg", "c/photo.jpg"]))
    );
    assert_eq!(r.stats.reclaimable_bytes, 200 * KIB as u64);
    assert_matches_oracle(&r, t.root(), PREFIX);
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed_by_default() {
    let t = Tree::new();
    t.write(
        "data/photo.jpg",
        &content::jpeg(&mut Rng::new(15), 100 * KIB),
    );
    t.symlink("data/photo.jpg", "links/photo.jpg");
    t.symlink("data", "links/data-dir");

    let r = scan(&t);
    assert_eq!(r.stats.files, 1);
    assert!(r.groups.is_empty());

    let follow = ScanOptions {
        follow_symlinks: true,
        ..Default::default()
    };
    let r = scan_opts(&t, &follow);
    assert_eq!(
        r.stats.files, 3,
        "file, file symlink, file inside dir symlink"
    );
    assert_eq!(
        r.stats.full_groups, 0,
        "same inode is never a reclaimable duplicate"
    );
    assert_eq!(r.stats.hardlink_groups, 1);
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_file_names_are_handled() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let t = Tree::new();
    let name = OsStr::from_bytes(b"caf\xe9.jpg");
    t.write(
        std::path::Path::new("a").join(name),
        &content::jpeg(&mut Rng::new(16), 80 * KIB),
    );
    t.copy(std::path::Path::new("a").join(name), "b/cafe.jpg");
    let r = scan(&t);
    assert_eq!(r.stats.full_groups, 1);
    let json = serde_json::to_string(&r).expect("report serializes");
    assert!(json.contains("caf\u{FFFD}.jpg"));
}

#[test]
fn overlapping_roots_do_not_duplicate_entries() {
    let t = Tree::new();
    t.write("x/a.txt", b"hello world");
    t.write("x/y/b.txt", b"hello world");
    let r = filia_core::scan(
        &[t.path("x/y"), t.root().to_path_buf(), t.path("x")],
        &ScanOptions::default(),
    )
    .unwrap();
    assert_eq!(r.roots, vec![t.root().to_path_buf()]);
    assert_eq!(r.stats.files, 2);
    assert_eq!(r.stats.full_groups, 1);
}

#[test]
fn min_size_skips_small_files() {
    let t = Tree::new();
    t.write("a/small.txt", b"tiny");
    t.write("b/small.txt", b"tiny");
    t.write("a/big.bin", &content::binary(&mut Rng::new(17), 10 * KIB));
    t.copy("a/big.bin", "b/big.bin");
    let r = scan_opts(
        &t,
        &ScanOptions {
            min_size: KIB as u64,
            ..Default::default()
        },
    );
    assert_eq!(r.stats.files, 2);
    assert_eq!(r.stats.full_groups, 1);
}

#[test]
fn missing_root_is_an_error() {
    let t = Tree::new();
    let err = filia_core::scan(&[t.path("does-not-exist")], &ScanOptions::default()).unwrap_err();
    assert!(err.to_string().contains("not accessible"), "{err}");
}

#[test]
fn invalid_prefix_size_is_rejected() {
    let t = Tree::new();
    let err = scan_opts_result(
        &t,
        ScanOptions {
            prefix_size: 0,
            ..Default::default()
        },
    );
    assert!(err.is_err());
}

fn scan_opts_result(t: &Tree, o: ScanOptions) -> filia_core::Result<filia_core::ScanReport> {
    filia_core::scan(&[t.root().to_path_buf()], &o)
}

#[test]
fn results_are_deterministic_across_runs_and_thread_counts() {
    let lib = filia_testkit::generate_library(42, 1);
    let one = ScanOptions {
        threads: Some(1),
        ..Default::default()
    };
    let many = ScanOptions {
        threads: Some(8),
        ..Default::default()
    };
    // everything but the start and finish times must be identical
    let run = |o: &ScanOptions| {
        let mut r = scan_opts(&lib.tree, o);
        r.started_ns = None;
        r.finished_ns = None;
        serde_json::to_string(&r).unwrap()
    };
    let (a, b, c) = (run(&one), run(&many), run(&many));
    assert_eq!(a, b);
    assert_eq!(b, c);
}
