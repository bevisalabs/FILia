//! Watches, scan runs with history and pruning, locking, and the scheduler.

use filia_core::NoProgress;
use filia_manager::{Error, Home, Manager, Watch, latest_report, run_watch};
use filia_testkit::{Tree, generate_library};
use filia_web::Reports;
use std::time::Duration;

const HOUR: Duration = Duration::from_secs(3600);

fn home() -> (tempfile::TempDir, Home) {
    let d = tempfile::tempdir().unwrap();
    let h = Home::new(d.path().join("home"));
    (d, h)
}

fn watch(name: &str, t: &Tree) -> Watch {
    Watch::new(name, vec![t.root().to_path_buf()])
}

#[test]
fn watches_are_saved_listed_and_removed() {
    let (_d, home) = home();
    let t = Tree::new();
    let mut w = watch("photos", &t);
    w.every = "6h".parse().unwrap();
    w.save(&home, false).unwrap();
    assert!(matches!(w.save(&home, false), Err(Error::Exists(_))));
    w.keep = 3;
    w.save(&home, true).unwrap();
    assert_eq!(Watch::load(&home, "photos").unwrap(), w);
    watch("docs", &t).save(&home, false).unwrap();
    assert_eq!(Watch::names(&home).unwrap(), vec!["docs", "photos"]);

    Watch::remove(&home, "docs", true).unwrap();
    assert_eq!(Watch::names(&home).unwrap(), vec!["photos"]);
    assert!(matches!(
        Watch::load(&home, "docs"),
        Err(Error::NoSuchWatch(_))
    ));
    assert!(matches!(
        Watch::remove(&home, "docs", false),
        Err(Error::NoSuchWatch(_))
    ));
    assert!(Watch::load(&home, "../etc").is_err(), "names are validated");

    // a broken file is reported with its path
    std::fs::write(home.watch_file("broken"), "paths = 5").unwrap();
    let err = Watch::load(&home, "broken").unwrap_err().to_string();
    assert!(err.contains("broken.toml"), "{err}");
}

#[test]
fn runs_rescan_record_history_and_keep_the_newest_results() {
    let (_d, home) = home();
    let lib = generate_library(41, 1);
    let t = &lib.tree;
    t.age_all(HOUR);
    let mut w = watch("lib", t);
    w.keep = 2;
    w.save(&home, false).unwrap();

    let first = run_watch(&home, &w, &NoProgress).unwrap();
    assert!(first.ok, "{:?}", first.error);
    assert!(first.changes.is_none(), "first run is a full scan");
    assert!(first.bytes_read > 0);

    t.write("Desktop/new.txt", b"new file");
    t.remove("Documents/todo.txt");
    // only the new file: touching the others would change their ctime
    t.set_mtime("Desktop/new.txt", std::time::SystemTime::now() - HOUR);
    let second = run_watch(&home, &w, &NoProgress).unwrap();
    let c = second.changes.clone().unwrap();
    assert_eq!((c.new, c.removed, c.fallback), (1, 1, None));
    assert!(second.reused_files > 0);
    assert!(
        second.bytes_read < first.bytes_read / 10,
        "only the new file was read"
    );

    let third = run_watch(&home, &w, &NoProgress).unwrap();
    assert_eq!(third.bytes_read, 0, "nothing changed");

    let dir = home.results_dir("lib");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".filia"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 2, "keep = 2: {files:?}");
    assert_eq!(files[1], third.report.clone().unwrap());
    assert_eq!(latest_report(&home, "lib").unwrap(), dir.join(&files[1]));
    let store = filia_store::Store::open(&dir.join(&files[1])).unwrap();
    assert_eq!(store.stats().unwrap().files, third.files);

    let status = Manager::new(home.clone()).status();
    let h = &status.watches[0].history;
    assert_eq!(h.len(), 3);
    assert_eq!(h[0], third, "newest first");
    assert_eq!(h[2], first);
}

#[test]
fn failed_scans_are_recorded() {
    let (_d, home) = home();
    let t = Tree::new();
    t.write("a.txt", b"a");
    let w = watch("gone", &t);
    w.save(&home, false).unwrap();
    let root = t.root().to_path_buf();
    drop(t); // the folder disappears (an unmounted disk, say)
    let r = run_watch(&home, &w, &NoProgress).unwrap();
    assert!(!r.ok);
    let folder = root.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        r.error.as_deref().unwrap().contains(&folder),
        "{:?}",
        r.error
    );
    let status = Manager::new(home).status();
    assert!(!status.watches[0].history[0].ok);
    assert!(!status.watches[0].has_report);
}

#[test]
fn a_watch_is_never_scanned_twice_at_the_same_time() {
    let (_d, home) = home();
    let t = Tree::new();
    t.write("a.txt", b"a");
    let w = watch("busy", &t);
    let dir = home.results_dir("busy");
    std::fs::create_dir_all(&dir).unwrap();
    // another process (filia watch run, or the manager) holds the lock
    let held = std::fs::File::create(dir.join("lock")).unwrap();
    held.lock().unwrap();
    assert!(matches!(
        run_watch(&home, &w, &NoProgress),
        Err(Error::Busy(_))
    ));
    held.unlock().unwrap();
    assert!(run_watch(&home, &w, &NoProgress).unwrap().ok);
}

#[test]
fn the_scheduler_runs_due_watches_and_serves_their_results() {
    let (_d, home) = home();
    let a = Tree::new();
    a.write("x/1.bin", b"same");
    a.write("y/1.bin", b"same");
    let b = Tree::new();
    b.write("z.txt", b"unique");
    let mut wa = watch("a", &a);
    wa.every = "1h".parse().unwrap();
    wa.save(&home, false).unwrap();
    let mut wb = watch("b", &b);
    wb.every = "1d".parse().unwrap();
    wb.save(&home, false).unwrap();

    let m = Manager::new(home.clone());
    let now = filia_manager::now_unix();
    assert!(
        m.store(Some("a")).is_none(),
        "nothing to show before the first scan"
    );
    // never scanned: both due; one scan per tick
    let r1 = m.tick(now).unwrap();
    let r2 = m.tick(now).unwrap();
    assert!(r1.ok && r2.ok);
    assert!(m.tick(now).is_none(), "nothing due any more");
    assert_eq!(m.due(now + 3600 + 5), Some("a".into()));
    assert_eq!(
        m.due(now + 2 * 86_400),
        Some("a".into()),
        "the most overdue first"
    );

    let sa = m.store(Some("a")).unwrap();
    assert_eq!(sa.lock().unwrap().stats().unwrap().full_groups, 1);
    assert!(m.store(Some("nope")).is_none());
    assert!(m.store(None).is_none(), "the manager has no unnamed report");

    let status = Reports::status(&m).unwrap();
    let ws = status["watches"].as_array().unwrap();
    assert_eq!(ws.len(), 2);
    assert_eq!(ws[0]["name"], "a");
    assert_eq!(ws[0]["every"], "1h");
    assert_eq!(ws[0]["has_report"], true);
    assert_eq!(ws[0]["running"], serde_json::Value::Null);

    // changes made on the command line are picked up without a restart
    Watch::remove(&home, "b", false).unwrap();
    let mut wa2 = wa.clone();
    wa2.every = "30m".parse().unwrap();
    wa2.save(&home, true).unwrap();
    m.refresh();
    let st = m.status();
    assert_eq!(st.watches.len(), 1);
    assert_eq!(st.watches[0].every.as_deref(), Some("30m"));
    std::fs::write(home.watch_file("bad"), "paths = []").unwrap();
    m.refresh();
    let bad = m
        .status()
        .watches
        .into_iter()
        .find(|w| w.name == "bad")
        .unwrap();
    assert!(bad.config_error.is_some());
    assert_eq!(bad.next_run_unix, None, "a broken watch is not scheduled");
}

#[test]
fn the_manager_token_is_kept_and_private() {
    let (_d, home) = home();
    let t1 = home.manager_token().unwrap();
    let t2 = home.manager_token().unwrap();
    assert_eq!(t1, t2);
    assert_eq!(t1.len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(home.root().join("manager.token"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "not readable by others: {mode:o}");
    }
}
