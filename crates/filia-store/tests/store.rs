use filia_core::{ScanOptions, ScanReport};
use filia_store::view::{GroupQuery, PairQuery};
use filia_store::{Store, write_report};
use filia_testkit::{KIB, Rng, Tree, content, generate_library};
use std::path::PathBuf;

fn scan(t: &Tree) -> ScanReport {
    filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap()
}

fn stored(r: &ScanReport) -> (tempfile::TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.filia");
    write_report(r, &path).unwrap();
    let store = Store::open(&path).unwrap();
    (dir, path, store)
}

#[test]
fn report_round_trips_exactly() {
    for seed in [1, 2, 3] {
        let lib = generate_library(seed, 1);
        let r = scan(&lib.tree);
        let (_d, _p, store) = stored(&r);
        let back = store.load_report().unwrap();
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::to_value(&back).unwrap(),
            "seed {seed}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_paths_round_trip_exactly() {
    use std::os::unix::ffi::OsStrExt;
    let t = Tree::new();
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
    t.write(std::path::Path::new("a").join(name), b"hello");
    let r = scan(&t);
    let (_d, _p, store) = stored(&r);
    let back = store.load_report().unwrap();
    assert_eq!(back.files[0].path, r.files[0].path, "raw bytes preserved");
}

#[test]
fn group_queries_filter_sort_and_page() {
    let lib = generate_library(4, 2);
    let r = scan(&lib.tree);
    let (_d, _p, store) = stored(&r);

    let all = store
        .groups(&GroupQuery {
            limit: 500,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all.total as usize, r.groups.len());
    // default sort: reclaimable bytes descending
    assert!(
        all.items
            .windows(2)
            .all(|w| w[0].reclaimable_bytes >= w[1].reclaimable_bytes)
    );

    for kind in ["full", "partial", "hardlink"] {
        let p = store
            .groups(&GroupQuery {
                kind: Some(kind.into()),
                limit: 500,
                ..Default::default()
            })
            .unwrap();
        let want = r.groups.iter().filter(|g| g.kind.as_str() == kind).count();
        assert_eq!(p.total as usize, want, "{kind}");
        assert!(p.items.iter().all(|g| g.kind == kind));
    }
    let tr = store
        .groups(&GroupQuery {
            kind: Some("truncated".into()),
            limit: 500,
            ..Default::default()
        })
        .unwrap();
    assert!(
        tr.total > 0
            && tr
                .items
                .iter()
                .all(|g| g.kind == "partial" && g.truncated_count > 0)
    );

    // search by member path
    let s = store
        .groups(&GroupQuery {
            q: Some("SETUP (1)".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(s.total, 1, "case-insensitive substring");

    // paging is consistent with the full list
    let p1 = store
        .groups(&GroupQuery {
            limit: 3,
            ..Default::default()
        })
        .unwrap();
    let p2 = store
        .groups(&GroupQuery {
            limit: 3,
            offset: 3,
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<u64> = p1.items.iter().chain(&p2.items).map(|g| g.id).collect();
    let want: Vec<u64> = all.items.iter().take(6).map(|g| g.id).collect();
    assert_eq!(ids, want);

    for sort in ["size", "members", "path"] {
        store
            .groups(&GroupQuery {
                sort: Some(sort.into()),
                ..Default::default()
            })
            .unwrap();
    }
    assert!(
        store
            .groups(&GroupQuery {
                sort: Some("1; DROP TABLE files".into()),
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        store
            .groups(&GroupQuery {
                kind: Some("nope".into()),
                ..Default::default()
            })
            .is_err()
    );
}

#[test]
fn group_detail_shows_variants_and_truncations() {
    let t = Tree::new();
    t.write("v/movie.mp4", &content::mp4(&mut Rng::new(1), 400 * KIB));
    t.truncated_copy("v/movie.mp4", "v/movie.part", 120 * KIB);
    let r = scan(&t);
    let (_d, _p, store) = stored(&r);
    let g = store.groups(&GroupQuery::default()).unwrap().items[0].clone();
    assert_eq!(
        (g.kind.as_str(), g.truncated_count, g.size),
        ("partial", 1, 400 * KIB as u64)
    );
    let d = store.group(g.id).unwrap().unwrap();
    assert_eq!(d.members.len(), 2);
    assert_eq!(d.variants.len(), 2);
    assert_eq!(d.variants[0].prefix_of, vec![1]);
    let part = d
        .members
        .iter()
        .find(|m| m.path.ends_with("movie.part"))
        .unwrap();
    assert!(
        part.truncated_of_path
            .as_deref()
            .unwrap()
            .ends_with("movie.mp4")
    );
    assert_eq!(part.variant, Some(0));
    assert!(store.group(9999).unwrap().is_none());
}

#[test]
fn pair_queries_and_detail() {
    let lib = generate_library(5, 1);
    let r = scan(&lib.tree);
    let (_d, _p, store) = stored(&r);
    let all = store
        .pairs(&PairQuery {
            limit: 500,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all.total as usize, r.folder_pairs.len());
    assert!(all.items.windows(2).all(|w| w[0].common >= w[1].common));

    let ident = store
        .pairs(&PairQuery {
            relation: Some("identical".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(ident.items.iter().all(|p| p.relation == "identical"));
    let contains = store
        .pairs(&PairQuery {
            relation: Some("contains".into()),
            limit: 500,
            ..Default::default()
        })
        .unwrap();
    assert!(contains.total > 0);
    assert!(
        contains
            .items
            .iter()
            .all(|p| p.relation.ends_with("contains_a") || p.relation.ends_with("contains_b"))
    );

    let album = store
        .pairs(&PairQuery {
            q: Some("Album (2)".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(album.total, 1);
    let d = store.pair(album.items[0].id).unwrap().unwrap();
    assert!(d.pair.reason.contains("Album"));
    assert_eq!(d.a_files.len() as u64, d.pair.a.file_count);
    // the truncated track's group variants are delivered with the comparison
    assert!(
        d.a_files
            .iter()
            .chain(&d.b_files)
            .any(|f| f.truncated_of.is_some())
    );
    assert!(!d.variants.is_empty());
}

#[test]
fn overview_issues_and_snapshot() {
    let lib = generate_library(6, 1);
    let r = scan(&lib.tree);
    let (_d, _p, store) = stored(&r);
    let o = store.overview().unwrap();
    assert_eq!(o.stats, r.stats);
    assert_eq!(o.roots.len(), 1);
    assert!(o.top_groups.len() <= 10 && !o.top_groups.is_empty());
    assert!(o.created_unix > 1_700_000_000);
    let i = store.issues(100).unwrap();
    assert_eq!(i.empty_total, 3);
    let s = store.snapshot().unwrap();
    assert_eq!(s.groups.len(), r.groups.len());
    assert_eq!(s.pairs.len(), r.folder_pairs.len());
    for p in &s.pairs {
        assert!(s.folder_files.contains_key(&p.a.id) && s.folder_files.contains_key(&p.b.id));
    }
}

#[test]
fn foreign_files_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.filia");
    std::fs::write(&p, b"not a database at all, just text").unwrap();
    assert!(Store::open(&p).is_err());
    let p2 = dir.path().join("other.sqlite");
    rusqlite_free_db(&p2);
    let e = Store::open(&p2).err().unwrap().to_string();
    assert!(e.contains("not a FILia result file"), "{e}");
}

/// An SQLite database without FILia tables, created via a FILia write of an
/// empty report and a removed meta row would need rusqlite; instead write an
/// empty SQLite header file.
fn rusqlite_free_db(p: &std::path::Path) {
    // smallest valid SQLite database: a single 512-byte page with header
    let mut page = vec![0u8; 512];
    page[..16].copy_from_slice(b"SQLite format 3\0");
    page[16..18].copy_from_slice(&512u16.to_be_bytes());
    page[18] = 1;
    page[19] = 1;
    page[21] = 64;
    page[22] = 32;
    page[23] = 32;
    page[28..32].copy_from_slice(&1u32.to_be_bytes());
    page[44..48].copy_from_slice(&4u32.to_be_bytes());
    page[47] = 4;
    page[56..60].copy_from_slice(&1u32.to_be_bytes());
    page[100] = 0x0d; // empty leaf table page
    page[105..107].copy_from_slice(&512u16.to_be_bytes());
    std::fs::write(p, page).unwrap();
}

#[test]
fn opened_store_is_read_only() {
    let t = Tree::new();
    t.write("a.txt", b"x");
    let r = scan(&t);
    let (_d, path, _store) = stored(&r);
    let before = std::fs::read(&path).unwrap();
    let store = Store::open(&path).unwrap();
    store.overview().unwrap();
    store.snapshot().unwrap();
    drop(store);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "reading never modifies the file"
    );
}

/// A rescan report with changes, checkpoints and exclude patterns survives the
/// result file, and a rescan from the stored file reuses its results.
#[test]
fn rescan_report_round_trips_and_serves_as_baseline() {
    use filia_store::view::ChangeQuery;
    use std::time::Duration;

    let lib = generate_library(21, 1);
    let t = &lib.tree;
    t.write(".filiaignore", b"Projects\n");
    t.age_all(Duration::from_secs(3600));
    let o = ScanOptions {
        exclude: vec!["*.log".into()],
        ..Default::default()
    };
    let first = filia_core::scan(&[t.root().to_path_buf()], &o).unwrap();
    let (_d1, _p1, store1) = stored(&first);
    let base = store1.load_report().unwrap();

    t.rename("Downloads/setup (1).exe", "Downloads/renamed.exe");
    t.move_by_copy("Documents/Contracts/terms.pdf", "Archive/terms.pdf");
    t.remove("Desktop/todo.txt");
    t.write("Desktop/new.txt", b"new");
    t.write("Documents/Finance/notes.txt", b"edited");
    let re = filia_core::rescan(&[t.root().to_path_buf()], &o, &base).unwrap();
    assert!(re.stats.reused_files > 0);
    assert!(re.files.iter().any(|f| !f.checkpoints.is_empty()));

    let (_d2, _p2, store) = stored(&re);
    assert_eq!(store.version(), filia_store::SCHEMA_VERSION);
    let back = store.load_report().unwrap();
    assert_eq!(
        serde_json::to_value(&re).unwrap(),
        serde_json::to_value(&back).unwrap()
    );

    let ov = store.overview().unwrap();
    assert_eq!(ov.exclude, vec!["*.log"]);
    assert_eq!(ov.ignore_files.len(), 1);
    let c = ov.changes.unwrap();
    assert_eq!((c.moved, c.removed, c.new, c.modified), (2, 1, 1, 1));
    assert_eq!(c.fallback, None);

    let all = store
        .changes(&ChangeQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all.total, 5);
    let kinds: Vec<&str> = all.items.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(kinds.iter().filter(|k| **k == "moved").count(), 2);
    let moved = store
        .changes(&ChangeQuery {
            kind: Some("moved".into()),
            q: Some("terms".into()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(moved.total, 1);
    let m = &moved.items[0];
    assert!(m.path.ends_with("terms.pdf") && m.from.as_deref().unwrap().contains("Contracts"));
    assert_eq!(m.how.as_deref(), Some("content"));
    assert!(
        store
            .changes(&ChangeQuery {
                kind: Some("bogus".into()),
                ..Default::default()
            })
            .is_err()
    );
    assert_eq!(store.snapshot().unwrap().changes.len(), 5);

    // the stored rescan is itself a valid baseline: nothing changed since
    let again = filia_core::rescan(&[t.root().to_path_buf()], &o, &back).unwrap();
    let ch = again.changes.unwrap();
    assert_eq!(
        (ch.new, ch.modified, ch.moved.len(), ch.removed.len()),
        (0, 0, 0, 0)
    );
}

/// Result files of schema 1 (before rescans existed) can still be browsed and
/// classify changes, but their results are not reused.
#[test]
fn schema_1_files_are_still_readable() {
    let lib = generate_library(22, 1);
    let r = scan(&lib.tree);
    let (_d, path, store) = stored(&r);
    drop(store);
    {
        // downgrade the file to the old layout
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "UPDATE meta SET value = '1' WHERE key = 'schema_version';
             DELETE FROM meta WHERE key IN ('started_ns', 'exclude', 'changes');
             DROP TABLE checkpoints; DROP TABLE moves; DROP TABLE removed; DROP TABLE ignore_files;
             ALTER TABLE files DROP COLUMN mtime_ns; ALTER TABLE files DROP COLUMN ctime_ns;
             ALTER TABLE files DROP COLUMN dev; ALTER TABLE files DROP COLUMN ino;
             DROP INDEX files_change; ALTER TABLE files DROP COLUMN change;",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.version(), 1);
    assert!(store.overview().unwrap().changes.is_none());
    assert_eq!(store.snapshot().unwrap().groups.len(), r.groups.len());
    let old = store.load_report().unwrap();
    assert_eq!(old.started_ns, None);
    let re = filia_core::rescan(
        &[lib.tree.root().to_path_buf()],
        &ScanOptions::default(),
        &old,
    )
    .unwrap();
    let c = re.changes.unwrap();
    assert!(c.fallback.unwrap().contains("older"));
    assert_eq!(re.stats.reused_files, 0);
}
