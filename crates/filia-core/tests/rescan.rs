//! `rescan` (scan --update): results must equal a fresh scan of the changed
//! tree, changes must be classified correctly, and unchanged files must not
//! be read again.

mod common;

use common::assert_matches_oracle;
use filia_core::{Change, MoveKind, ScanOptions, ScanReport};
use filia_testkit::{Tree, generate_library};
use std::collections::BTreeSet;
use std::time::Duration;

const PREFIX: usize = 50 * 1024;
const HOUR: Duration = Duration::from_secs(3600);

fn scan(t: &Tree, o: &ScanOptions) -> ScanReport {
    filia_core::scan(&[t.root().to_path_buf()], o).expect("scan")
}

fn rescan(t: &Tree, o: &ScanOptions, prev: &ScanReport) -> ScanReport {
    filia_core::rescan(&[t.root().to_path_buf()], o, prev).expect("rescan")
}

/// Everything that must be identical between a rescan and a fresh scan.
fn result_of(r: &ScanReport) -> serde_json::Value {
    let mut v = serde_json::to_value(r).unwrap();
    v["started_ns"] = serde_json::Value::Null;
    v["finished_ns"] = serde_json::Value::Null;
    v["changes"] = serde_json::Value::Null;
    for f in v["files"].as_array_mut().unwrap() {
        f.as_object_mut().unwrap().remove("change");
    }
    for k in [
        "bytes_hashed",
        "prefix_hashed_files",
        "full_hashed_files",
        "reused_files",
    ] {
        v["stats"][k] = serde_json::Value::Null;
    }
    v
}

/// First differences between two JSON values, as `path: a != b` lines.
fn json_diff(a: &serde_json::Value, b: &serde_json::Value, at: &str, out: &mut Vec<String>) {
    use serde_json::Value::{Array, Object};
    if out.len() >= 10 || a == b {
        return;
    }
    match (a, b) {
        (Object(x), Object(y)) => {
            let keys: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let null = serde_json::Value::Null;
                json_diff(
                    x.get(k).unwrap_or(&null),
                    y.get(k).unwrap_or(&null),
                    &format!("{at}.{k}"),
                    out,
                );
            }
        }
        (Array(x), Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                json_diff(p, q, &format!("{at}[{i}]"), out);
            }
        }
        _ => out.push(format!("{at}: rescan {a} != fresh {b}")),
    }
}

fn assert_same_as_fresh(t: &Tree, o: &ScanOptions, re: &ScanReport) -> ScanReport {
    let fresh = scan(t, o);
    let mut diff = Vec::new();
    json_diff(&result_of(re), &result_of(&fresh), "", &mut diff);
    assert!(
        diff.is_empty(),
        "rescan differs from a fresh scan:\n{}",
        diff.join("\n")
    );
    if o.exclude.is_empty() {
        // the oracle reads the whole tree, without exclude rules
        assert_matches_oracle(re, t.root(), o.prefix_size as usize);
    }
    fresh
}

fn rels(t: &Tree, r: &ScanReport, change: Change) -> BTreeSet<String> {
    r.files
        .iter()
        .filter(|f| f.change == Some(change))
        .map(|f| t.rel(&f.path))
        .collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn unchanged_tree_is_not_read_again() {
    let lib = generate_library(3, 1);
    lib.tree.age_all(HOUR);
    let o = ScanOptions::default();
    let first = scan(&lib.tree, &o);
    let re = rescan(&lib.tree, &o, &first);

    let fresh = assert_same_as_fresh(&lib.tree, &o, &re);
    let s = &re.stats;
    assert_eq!(s.bytes_hashed, 0, "nothing read");
    assert_eq!((s.prefix_hashed_files, s.full_hashed_files), (0, 0));
    assert!(fresh.stats.bytes_hashed > 1_000_000);
    let c = re.changes.as_ref().unwrap();
    assert_eq!(c.fallback, None);
    assert_eq!(c.unchanged, re.files.len() as u64);
    assert_eq!(
        (c.modified, c.new, c.moved.len(), c.removed.len()),
        (0, 0, 0, 0)
    );
    let with_content = re.files.iter().filter(|f| f.size > 0).count() as u64;
    assert_eq!(s.reused_files, with_content);
}

/// The realistic case: renames, moves (within and across volumes), edits,
/// deletions and new copies, all at once.
#[test]
fn changes_are_classified_and_only_changed_data_is_read() {
    let lib = generate_library(7, 1);
    let t = &lib.tree;
    t.age_all(HOUR);
    let o = ScanOptions::default();
    let first = scan(t, &o);

    t.rename("Downloads/setup (1).exe", "Downloads/setup-copy.exe");
    t.rename("Music/Artist/Album (2)", "Music/Old Album");
    t.move_by_copy("Documents/Contracts/terms.pdf", "Archive/terms.pdf");
    t.write("Documents/Finance/notes.txt", b"rewritten notes");
    t.appended_copy(
        "Projects/app/logs/error.log",
        "Projects/app/logs/error.log",
        b"\nERROR again\n",
    );
    t.remove("Pictures/2023/Summer - Copy/IMG_1001.jpg");
    t.remove_dir("Backup/logs");
    // a second interrupted download of the movie: joins its partial group
    t.truncated_copy(
        "Downloads/holiday.mp4",
        "Downloads/holiday (2).mp4.part",
        300 * 1024,
    );
    t.write("Desktop/new.txt", b"brand new");

    let re = rescan(t, &o, &first);
    assert_same_as_fresh(t, &o, &re);
    let c = re.changes.as_ref().unwrap();
    assert_eq!(c.fallback, None);

    assert_eq!(
        rels(t, &re, Change::Modified),
        set(&["Documents/Finance/notes.txt", "Projects/app/logs/error.log"])
    );
    assert_eq!(
        rels(t, &re, Change::New),
        set(&["Desktop/new.txt", "Downloads/holiday (2).mp4.part"])
    );
    let removed: BTreeSet<String> = c.removed.iter().map(|r| t.rel(&r.path)).collect();
    assert_eq!(
        removed,
        set(&[
            "Backup/logs/app.log",
            "Pictures/2023/Summer - Copy/IMG_1001.jpg"
        ])
    );

    let moved: BTreeSet<(String, String)> = c
        .moved
        .iter()
        .map(|m| (t.rel(&m.from), t.rel(&re.files[m.file].path)))
        .collect();
    let album: Vec<String> = first
        .files
        .iter()
        .map(|f| t.rel(&f.path))
        .filter(|p| p.starts_with("Music/Artist/Album (2)/"))
        .collect();
    let mut want: BTreeSet<(String, String)> = album
        .iter()
        .map(|p| {
            (
                p.clone(),
                p.replace("Music/Artist/Album (2)", "Music/Old Album"),
            )
        })
        .collect();
    want.insert((
        "Downloads/setup (1).exe".into(),
        "Downloads/setup-copy.exe".into(),
    ));
    want.insert((
        "Documents/Contracts/terms.pdf".into(),
        "Archive/terms.pdf".into(),
    ));
    assert_eq!(moved, want);
    for m in &c.moved {
        let to = t.rel(&re.files[m.file].path);
        if to == "Archive/terms.pdf" {
            assert_eq!(
                m.how,
                MoveKind::Content,
                "new inode: recognized by its prefix"
            );
        } else if cfg!(unix) {
            assert_eq!(m.how, MoveKind::SameVolume, "{to}: recognized by its inode");
        }
    }
    assert_eq!(
        c.unchanged as usize,
        re.files.len() - 4 - c.moved.len(),
        "everything else is unchanged"
    );

    // I/O: only files without reusable results had their prefix read ...
    let must_read = re
        .files
        .iter()
        .filter(|f| f.size > 0 && f.hardlink_of.is_none())
        .filter(|f| match f.change {
            Some(Change::New | Change::Modified) => true,
            Some(Change::Moved) => c
                .moved
                .iter()
                .any(|m| m.file == f.id && m.how == MoveKind::Content),
            _ => false,
        })
        .count() as u64;
    assert_eq!(re.stats.prefix_hashed_files, must_read);
    // ... and data was read in full only for them, plus the first 300 KiB of
    // the two longer movie files, to prove the new truncated copy
    let changed_bytes: u64 = re
        .files
        .iter()
        .filter(|f| {
            matches!(
                f.change,
                Some(Change::New | Change::Modified | Change::Moved)
            )
        })
        .filter(|f| {
            f.change != Some(Change::Moved)
                || c.moved
                    .iter()
                    .any(|m| m.file == f.id && m.how == MoveKind::Content)
        })
        .map(|f| f.size)
        .sum();
    assert!(
        re.stats.bytes_hashed <= changed_bytes + 2 * 300 * 1024,
        "read {} bytes, changed files hold {changed_bytes}",
        re.stats.bytes_hashed
    );
    let part = re.file(t.path("Downloads/holiday (2).mp4.part")).unwrap();
    assert_eq!(
        re.files[part.truncated_of.unwrap()].path,
        t.path("Downloads/holiday.mp4"),
        "the new partial download is proven to be a beginning of the movie"
    );
}

#[test]
fn rescans_can_be_chained() {
    let lib = generate_library(11, 1);
    let t = &lib.tree;
    t.age_all(HOUR);
    let o = ScanOptions::default();
    let a = scan(t, &o);
    t.copy("Downloads/setup.exe", "Downloads/setup (2).exe");
    t.age_all(HOUR); // the new copy is old enough to be trusted next time
    let b = rescan(t, &o, &a);
    assert_same_as_fresh(t, &o, &b);
    t.remove("Downloads/setup (2).exe");
    let c = rescan(t, &o, &b);
    assert_same_as_fresh(t, &o, &c);
    assert_eq!(c.stats.bytes_hashed, 0);
    let ch = c.changes.unwrap();
    assert_eq!(ch.removed.len(), 1);
    assert_eq!(t.rel(&ch.removed[0].path), "Downloads/setup (2).exe");
}

#[test]
fn files_written_just_before_the_previous_scan_are_read_again() {
    // no aging: every file was modified within the racy window of the first scan
    let lib = generate_library(5, 1);
    // generating the tree can take longer than the racy window on slow
    // machines (Windows CI): make every file brand new right before the scan
    lib.tree.touch_all();
    let o = ScanOptions::default();
    let first = scan(&lib.tree, &o);
    let re = rescan(&lib.tree, &o, &first);
    let fresh = assert_same_as_fresh(&lib.tree, &o, &re);
    assert_eq!(re.stats.reused_files, 0);
    assert_eq!(re.stats.bytes_hashed, fresh.stats.bytes_hashed);
    let c = re.changes.unwrap();
    assert_eq!(
        c.unchanged,
        re.files.len() as u64,
        "still classified as unchanged"
    );
}

#[cfg(unix)]
#[test]
fn edit_with_restored_mtime_is_detected_by_ctime() {
    let lib = generate_library(9, 1);
    let t = &lib.tree;
    t.age_all(HOUR);
    let o = ScanOptions::default();
    let first = scan(t, &o);
    // one byte after the prefix: same size, same mtime, only the ctime changes
    t.edit_keeping_mtime("Downloads/setup (1).exe", PREFIX + 100);
    let re = rescan(t, &o, &first);
    assert_same_as_fresh(t, &o, &re);
    assert_eq!(
        rels(t, &re, Change::Modified),
        set(&["Downloads/setup (1).exe"])
    );
    let f = re.file(t.path("Downloads/setup (1).exe")).unwrap();
    assert!(!f.full_dup, "no longer identical to setup.exe");
    assert!(f.partial_dup);
}

#[test]
fn different_settings_fall_back_to_reading_everything() {
    let lib = generate_library(13, 1);
    lib.tree.age_all(HOUR);
    let first = scan(&lib.tree, &ScanOptions::default());
    let o = ScanOptions {
        prefix_size: 40 * 1024,
        ..Default::default()
    };
    let re = rescan(&lib.tree, &o, &first);
    let fresh = assert_same_as_fresh(&lib.tree, &o, &re);
    assert_eq!(re.stats.bytes_hashed, fresh.stats.bytes_hashed);
    let c = re.changes.unwrap();
    assert!(c.fallback.unwrap().contains("prefix"));
    assert_eq!(c.unchanged, re.files.len() as u64);

    let o = ScanOptions {
        rehash: true,
        ..Default::default()
    };
    let re = rescan(&lib.tree, &o, &first);
    assert_eq!(re.stats.reused_files, 0);
    assert!(re.changes.unwrap().fallback.unwrap().contains("--rehash"));
}

#[test]
fn excluded_or_out_of_scope_files_are_dropped_not_removed() {
    let lib = generate_library(17, 1);
    let t = &lib.tree;
    t.age_all(HOUR);
    let first = scan(t, &ScanOptions::default());
    let o = ScanOptions {
        exclude: vec!["Backup".into()],
        ..Default::default()
    };
    let re = rescan(t, &o, &first);
    assert_same_as_fresh(t, &o, &re);
    let in_backup = first
        .files
        .iter()
        .filter(|f| t.rel(&f.path).starts_with("Backup/"))
        .count() as u64;
    assert!(in_backup > 0);
    let c = re.changes.unwrap();
    assert_eq!(c.dropped, in_backup);
    assert!(c.removed.is_empty());
    assert_eq!(re.stats.bytes_hashed, 0, "the rest is unchanged");

    // a narrower root: everything outside it is dropped as well
    let sub = vec![t.path("Downloads")];
    let re = filia_core::rescan(&sub, &ScanOptions::default(), &first).unwrap();
    let c = re.changes.unwrap();
    assert!(c.removed.is_empty());
    assert_eq!(c.unchanged as usize, re.files.len());
    assert_eq!(c.dropped as usize, first.files.len() - re.files.len());
}

#[test]
fn ambiguous_moves_reuse_nothing_they_cannot_prove() {
    // two files with the same size, mtime and prefix but different endings
    // disappear; one new file with that size, mtime and prefix appears
    let t = Tree::new();
    let mut a = vec![7u8; 2 * PREFIX];
    let mut b = a.clone();
    a[2 * PREFIX - 1] = 1;
    b[2 * PREFIX - 1] = 2;
    t.write("x/a.bin", &a);
    t.write("x/b.bin", &b);
    t.write("other/a-twin.bin", &a);
    t.age_all(HOUR);
    let when = t.mtime("x/a.bin");
    t.set_mtime("x/b.bin", when);
    let o = ScanOptions::default();
    let first = scan(&t, &o);
    t.move_by_copy("x/a.bin", "y/moved.bin");
    t.remove("x/b.bin");
    let re = rescan(&t, &o, &first);
    assert_same_as_fresh(&t, &o, &re);
    let moved = re.file(t.path("y/moved.bin")).unwrap();
    assert_eq!(moved.change, Some(Change::Moved));
    assert!(moved.full_dup, "proven by reading it, not by guessing");
    assert!(re.stats.full_hashed_files >= 1);
}

#[cfg(unix)]
#[test]
fn files_in_a_folder_that_became_unreadable_are_not_reported_as_removed() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tree::new();
    t.write("open/a.txt", b"a");
    t.write("locked/b.txt", b"b");
    t.write("locked/c.txt", b"c");
    t.age_all(HOUR);
    let o = ScanOptions::default();
    let first = scan(&t, &o);
    let locked = t.path("locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = std::fs::read_dir(&locked).is_err(); // not when running as root
    let re = rescan(&t, &o, &first);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    if unreadable {
        let c = re.changes.unwrap();
        assert!(c.removed.is_empty(), "{:?}", c.removed);
        assert_eq!(c.dropped, 2);
        assert_eq!(re.errors.len(), 1);
    }
}
