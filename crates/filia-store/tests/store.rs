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

/// Folder sets: a folder with every folder that shares files with it, tiles
/// with copy counts, and all locations of one file's content.
#[test]
fn folder_sets_tiles_and_copies() {
    use filia_store::view::{SetQuery, SetRootQuery};
    let t = Tree::new();
    let mut rng = Rng::new(7);
    let logo = content::binary(&mut rng, 80 * KIB);
    let movie = content::binary(&mut rng, 300 * KIB);
    let edited = {
        let mut m = movie.clone();
        m[100 * KIB] ^= 1;
        m
    };
    // logo.png in 12 project folders, with a unique file each
    for i in 0..12 {
        t.write(format!("projects/p{i:02}/logo.png"), &logo);
        t.write(
            format!("projects/p{i:02}/notes.txt"),
            format!("project {i}").as_bytes(),
        );
    }
    // the root also holds a movie; p00 a truncated copy, p01 an edited one
    t.write("projects/p00/movie.mp4", &movie);
    t.write("projects/p01/movie.mp4.part", &movie[..120 * KIB]);
    t.write("projects/p02/movie-edit.mp4", &edited);
    let r = scan(&t);
    let (_d, _p, store) = stored(&r);
    let id_of = |rel: &str| r.folder(t.path(rel)).unwrap().id as u64;
    let root = id_of("projects/p00");

    let roots = store
        .set_roots(&SetRootQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(roots.total, 12);
    assert_eq!(
        roots.items[0].partners, 11,
        "every project shares the logo with all others"
    );
    let found = store
        .set_roots(&SetRootQuery {
            q: Some("p03".into()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found.total, 1);

    let set = store
        .folder_set(root, &SetQuery::default())
        .unwrap()
        .unwrap();
    assert_eq!(set.partners, 11);
    assert_eq!(set.folders.len(), 12, "the root, then all 11 partners");
    assert_eq!(set.folders[0].folder.id, root);
    assert_eq!(set.folders[0].pair_id, None);
    // the two folders with the movie share more with p00, so they come first
    let second: Vec<&str> = set.folders[1..3]
        .iter()
        .map(|f| f.folder.path.as_str())
        .collect();
    assert!(
        second
            .iter()
            .all(|p| p.ends_with("p01") || p.ends_with("p02")),
        "{second:?}"
    );

    let tile = |folder: u64, name: &str| {
        let s = store
            .folder_set(folder, &SetQuery::default())
            .unwrap()
            .unwrap();
        s.folders[0]
            .files
            .iter()
            .find(|f| f.name == name)
            .cloned()
            .unwrap()
    };
    let logo0 = tile(root, "logo.png");
    let logo5 = tile(id_of("projects/p05"), "logo.png");
    assert_eq!(logo0.copies, 12);
    assert_eq!(logo0.key, logo5.key, "same content, same key");
    assert_eq!(tile(root, "notes.txt").copies, 1);
    let movie0 = tile(root, "movie.mp4");
    assert!(movie0.complete && movie0.trunc_pct.is_none());
    let part = tile(id_of("projects/p01"), "movie.mp4.part");
    assert_eq!(part.trunc_pct, Some(40));
    assert!(tile(id_of("projects/p02"), "movie-edit.mp4").other_version);

    // paging and limits
    let page = store
        .folder_set(
            root,
            &SetQuery {
                offset: 5,
                limit: 3,
                files: 1,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(page.folders.len(), 3, "no root on later pages");
    assert!(page.folders.iter().all(|f| f.files.len() == 1));
    assert!(
        store
            .folder_set(9_999_999, &SetQuery::default())
            .unwrap()
            .is_none()
    );

    // all locations of the logo, and the versions of the movie
    let c = store.copies(logo0.id).unwrap().unwrap();
    assert_eq!((c.copies, c.total), (12, 12));
    assert_eq!(c.items[0].kind, "this");
    assert!(c.items[1..].iter().all(|x| x.kind == "identical"));
    let m = store.copies(movie0.id).unwrap().unwrap();
    let kinds: Vec<&str> = m.items.iter().map(|x| x.kind.as_str()).collect();
    assert_eq!(kinds, ["this", "truncated", "other"]);
    let p = store.copies(part.id).unwrap().unwrap();
    assert!(
        p.items
            .iter()
            .any(|x| x.kind == "complete" && x.path.ends_with("movie.mp4"))
    );
    assert!(store.copies(9_999_999).unwrap().is_none());
}

/// Findings of the inspection add-on survive the result file and can be filtered.
#[test]
fn inspection_findings_round_trip_and_query() {
    use filia_store::view::FindingQuery;
    let t = Tree::new();
    t.write(
        "p/invoice.jpg",
        b"AT&TFORM\0\0\x01\0DJVU(metadata \"\\c${system('id')};\")",
    );
    // a complete 1x1 PNG
    t.write(
        "p/real-png.jpg",
        b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0\x90\x77\x53\xde\
          \0\0\0\x0cIDAT\x78\xda\x63\x60\x60\x60\0\0\0\x04\0\x01\xc8\xea\xeb\xf9\
          \0\0\0\0IEND\xaeB`\x82",
    );
    t.write("p/notes.txt", b"only its name is checked");
    let mut r = scan(&t);
    filia_inspect::inspect_report(
        &mut r,
        &filia_inspect::Ruleset::bundled(),
        None,
        &filia_core::NoProgress,
    );
    let (_d, _p, store) = stored(&r);
    let back = store.load_report().unwrap();
    assert_eq!(
        serde_json::to_value(&r).unwrap(),
        serde_json::to_value(&back).unwrap()
    );

    let s = store.inspection_summary().unwrap().unwrap();
    assert_eq!(s.inspected, 3, "notes.txt by name");
    // how far each file was looked at survives too (in the round trip above)
    assert_eq!(back.inspection.as_ref().unwrap().coverage.len(), 3);
    let c = s.covered.expect("coverage counts");
    assert_eq!((c.full, c.name_only), (2, 1));
    assert_eq!(store.coverage().unwrap().len(), 3);
    assert_eq!((s.by_severity["high"], s.by_severity["info"]), (2, 1));
    assert_eq!(s.files, 2);
    assert_eq!(s.rules[0].rule.id, "FM-001");
    assert!(store.overview().unwrap().inspection.is_some());

    let all = store
        .findings(&FindingQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all.total, 3);
    assert_eq!(all.items[0].severity, "high", "highest first");
    let q = |sev: &str| {
        store
            .findings(&FindingQuery {
                severity: Some(sev.into()),
                limit: 100,
                ..Default::default()
            })
            .unwrap()
            .total
    };
    assert_eq!(
        (q("high"), q("info"), q("atleast-medium"), q("atleast-info")),
        (2, 1, 2, 3)
    );
    assert!(
        store
            .findings(&FindingQuery {
                severity: Some("severe".into()),
                ..Default::default()
            })
            .is_err()
    );
    let by_rule = store
        .findings(&FindingQuery {
            rule: Some("FM-006".into()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        by_rule.items[0].title,
        "Photo or video format differs from the extension"
    );
    let by_text = store
        .findings(&FindingQuery {
            q: Some("system(".into()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(by_text.total, 1);
    assert_eq!(store.snapshot().unwrap().findings.len(), 3);

    // the bytes behind a finding, kept with it
    assert!(
        r.inspection
            .as_ref()
            .unwrap()
            .findings
            .iter()
            .any(|f| f.evidence.is_some())
    );
    let row = &by_text.items[0];
    assert!(row.has_evidence);
    let (again, ev) = store.finding(row.id).unwrap().unwrap();
    assert_eq!(again.id, row.id);
    let ev = ev.unwrap();
    let hit = &ev.bytes[ev.start as usize..(ev.start + ev.len) as usize];
    assert!(String::from_utf8_lossy(hit).contains("system"), "{ev:?}");
    assert!(store.finding(999_999).unwrap().is_none());

    // a report without the add-on has no inspection
    let (_d2, _p2, plain) = stored(&scan(&t));
    assert!(plain.inspection_summary().unwrap().is_none());
    assert_eq!(plain.findings(&FindingQuery::default()).unwrap().total, 0);
}

/// A report with phase 5 on its first two files: a spectrogram each, one picture too large to
/// keep, one that is not a PNG, one of an older result that has only a path.
fn with_pictures(r: &mut ScanReport, big: usize) -> Vec<u8> {
    use filia_core::{SandboxArtifact, SandboxFile, SandboxPhase};
    let png = [b"\x89PNG\r\n\x1a\n".as_slice(), b"levels as a picture"].concat();
    let file = |id: usize, artifacts: Vec<SandboxArtifact>| SandboxFile {
        file: id,
        reason: "audio".into(),
        outcome: "opened".into(),
        runs: Vec::new(),
        artifacts,
        android: String::new(),
    };
    let mut huge = png.clone();
    huge.resize(big, 7);
    r.sandbox = Some(SandboxPhase {
        select: "in-scope".into(),
        selection: "audio".into(),
        status: "done".into(),
        message: "2 files opened".into(),
        matched: 2,
        android: None,
        files: vec![
            file(
                0,
                vec![
                    SandboxArtifact::png(
                        "audio-spectrogram-0.png".into(),
                        "audio stream 1 (aac, eng)".into(),
                        48000,
                        2500,
                        png.clone(),
                    ),
                    SandboxArtifact::png(
                        "audio-spectrogram-1.png".into(),
                        "audio stream 2 (opus)".into(),
                        48000,
                        2500,
                        huge,
                    ),
                ],
            ),
            file(
                1,
                vec![
                    SandboxArtifact::png(
                        "audio-spectrogram-0.png".into(),
                        "audio".into(),
                        44100,
                        1000,
                        b"GIF89a not a png".to_vec(),
                    ),
                    SandboxArtifact {
                        name: "audio-spectrogram-1.png".into(),
                        path: "r.filia.d/1-audio-spectrogram-1.png".into(),
                        ..SandboxArtifact::default()
                    },
                ],
            ),
        ],
    });
    png
}

#[test]
fn spectrograms_are_kept_in_the_result_file_within_the_size_limit() {
    let lib = generate_library(4, 1);
    let mut r = scan(&lib.tree);
    let max = filia_core::SandboxArtifact::MAX_BYTES;
    let png = with_pictures(&mut r, max + 1);
    let (_d, path, store) = stored(&r);
    // no folder next to the result: the result is one file
    assert!(!path.with_file_name("report.filia.d").exists());

    let view = store.overview().unwrap().sandbox.unwrap();
    assert_eq!(view.pictures.len(), 2);
    let a = &view.pictures[0];
    assert_eq!(a.file_id, 0);
    let p = &a.items[0];
    assert_eq!(p.id, Some(1));
    assert_eq!((p.analysis.as_str(), p.index), ("audio", 0));
    assert_eq!(p.label, "audio stream 1 (aac, eng)");
    assert_eq!((p.rate, p.ms, p.size), (48000, 2500, png.len() as u64));
    assert!(p.data.is_none(), "only the export embeds the bytes");
    // over the limit: not kept, said why
    let big = &a.items[1];
    assert_eq!(big.id, None);
    assert!(big.note.contains("over the"), "{}", big.note);
    assert_eq!(big.size, max as u64 + 1);
    // not a PNG: not kept; an older result's path stays as it was
    let b = &view.pictures[1];
    assert_eq!(b.items[0].id, None);
    assert!(b.items[0].note.contains("not a PNG"));
    assert_eq!(b.items[1].path, "r.filia.d/1-audio-spectrogram-1.png");

    // by id only, the bytes as drawn
    let got = store.artifact(1).unwrap().unwrap();
    assert_eq!(got.bytes, png);
    assert_eq!(got.mime, "image/png");
    assert_eq!(got.file_id, 0);
    assert!(store.artifact(2).unwrap().is_none());
    assert!(store.artifact(0).unwrap().is_none());
    assert!(store.artifact(u64::MAX).unwrap().is_none());

    // the round trip: loaded back with the bytes, written again, the same pictures
    let back = store.load_report().unwrap();
    let f0 = &back.sandbox.as_ref().unwrap().files[0];
    assert_eq!(f0.artifacts[0].bytes, png);
    assert_eq!(f0.artifacts[0].id, Some(1));
    let again = path.with_file_name("again.filia");
    write_report(&back, &again).unwrap();
    let s2 = Store::open(&again).unwrap();
    assert_eq!(s2.artifact(1).unwrap().unwrap().bytes, png);
    assert_eq!(
        s2.overview().unwrap().sandbox,
        store.overview().unwrap().sandbox
    );
    // the JSON of the result names the picture by id, never its bytes
    let json = serde_json::to_string(&back).unwrap();
    assert!(json.contains("\"id\":1"), "{json}");
    assert!(!json.contains("levels as a picture"));
}

#[test]
fn the_export_snapshot_embeds_spectrograms_as_data_uris() {
    let lib = generate_library(5, 1);
    let mut r = scan(&lib.tree);
    let png = with_pictures(&mut r, 10);
    let (_d, _p, store) = stored(&r);
    let snap = store.snapshot().unwrap();
    let p = &snap.overview.sandbox.as_ref().unwrap().pictures[0].items[0];
    use base64::Engine as _;
    assert_eq!(
        p.data.as_deref().unwrap(),
        format!(
            "data:image/png;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(&png)
        )
    );
}

#[test]
fn a_damaged_picture_row_is_not_served() {
    let lib = generate_library(6, 1);
    let mut r = scan(&lib.tree);
    with_pictures(&mut r, 10);
    let (_d, path, store) = stored(&r);
    drop(store);
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute("UPDATE artifacts SET mime = 'text/html' WHERE id = 1", [])
        .unwrap();
    drop(c);
    let store = Store::open(&path).unwrap();
    assert!(store.artifact(1).unwrap().is_none());
}

/// The background Android phase adds each file's findings to a written result in place, in one
/// transaction: a reader (the page of `filia serve`) that reads meanwhile always sees a whole
/// result, the counts only grow, and the phone's earlier findings
/// of a file it opens again are replaced, not doubled.
#[test]
fn the_android_phase_adds_findings_in_place_while_readers_read() {
    use filia_core::{AndroidPhase, Finding, RuleInfo, Severity};
    use filia_store::view::FindingQuery;
    use filia_store::{SandboxUpdate, update_sandbox};
    let lib = generate_library(5, 1);
    let mut r = scan(&lib.tree);
    with_pictures(&mut r, 64);
    r.inspection = Some(Default::default());
    let n = 40.min(r.files.len());
    {
        let p = r.sandbox.as_mut().unwrap();
        p.files.clear();
        for id in 0..n {
            p.files.push(filia_core::SandboxFile {
                file: id,
                reason: "in scope".into(),
                outcome: "opened".into(),
                runs: Vec::new(),
                artifacts: Vec::new(),
                android: "pending".into(),
            });
        }
        p.android = Some(AndroidPhase {
            status: "running".into(),
            total: n as u64,
            ..Default::default()
        });
    }
    let (_d, path, _store) = stored(&r);
    let phone =
        |rule: &str, d: &str| d.starts_with("sandbox (android)") && rule.starts_with("FM-1");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let path = path.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let (mut reads, mut last_done, mut last_total) = (0u64, 0u64, 0u64);
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let s = Store::open(&path).expect("a reader always opens the result");
                let v = s.overview().expect("and reads it whole").sandbox.unwrap();
                let a = v.android.unwrap();
                let total = s.findings(&FindingQuery::default()).unwrap().total;
                assert!(
                    a.done >= last_done && total >= last_total,
                    "never backwards"
                );
                // read after the record: at least its files' findings (one per file)
                assert!(total >= a.done, "{total} findings, {} files", a.done);
                (last_done, last_total) = (a.done, total);
                reads += 1;
            }
            reads
        })
    };
    let mut phase = r.sandbox.clone().unwrap();
    let rule = RuleInfo {
        id: "FM-105".into(),
        severity: Severity::High,
        title: "network".into(),
        description: "the phone tried the network".into(),
        references: Vec::new(),
        ruleset: "filia-sandbox@test".into(),
    };
    for id in 0..n {
        phase.files[id].android = "done".into();
        phase.android.as_mut().unwrap().done = id as u64 + 1;
        let f = vec![Finding {
            file: id,
            rule: "FM-105".into(),
            severity: Severity::High,
            detail: format!("sandbox (android): dns evil{id}.example"),
            offset: None,
            evidence: None,
        }];
        update_sandbox(
            &path,
            &SandboxUpdate {
                phase: &phase,
                files: &[id],
                findings: &f,
                rules: std::slice::from_ref(&rule),
            },
            &phone,
        )
        .unwrap();
    }
    // the first file again: its phone finding is replaced
    let again = vec![Finding {
        file: 0,
        rule: "FM-114".into(),
        severity: Severity::Low,
        detail: "sandbox (android): deviation".into(),
        offset: None,
        evidence: None,
    }];
    update_sandbox(
        &path,
        &SandboxUpdate {
            phase: &phase,
            files: &[0],
            findings: &again,
            rules: &[],
        },
        &phone,
    )
    .unwrap();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(reader.join().unwrap() > 0);
    let s = Store::open(&path).unwrap();
    let back = s.load_report().unwrap();
    let i = back.inspection.unwrap();
    assert_eq!(i.findings.len(), n);
    assert_eq!(i.findings.iter().filter(|f| f.file == 0).count(), 1);
    assert!(i.findings.iter().any(|f| f.file == 0 && f.rule == "FM-114"));
    assert!(i.rules.iter().any(|x| x.id == "FM-105"));
    let p = back.sandbox.unwrap();
    assert!(p.files.iter().all(|f| f.android == "done"));
    assert_eq!(p.android.unwrap().done, n as u64);
}
