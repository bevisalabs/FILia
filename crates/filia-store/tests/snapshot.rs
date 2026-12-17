//! A served result file can be replaced while it is open (Windows refuses
//! to rename over an open file, so `serve` reads a private copy there).

use filia_core::{ScanOptions, scan};
use filia_store::{Store, write_report};

#[test]
fn a_snapshot_does_not_hold_the_file() {
    let t = filia_testkit::Tree::new();
    t.write("a/x.txt", b"same");
    t.write("b/x.txt", b"same");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    let r = scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    write_report(&r, &path).unwrap();
    let store = Store::open_snapshot(&path).unwrap();
    // the original can go away (Windows would refuse this for an open file)
    std::fs::remove_file(&path).unwrap();
    assert_eq!(store.load_report().unwrap().stats.files, 2);
    // and be replaced by a rename, as a rescan does
    write_report(&r, &path).unwrap();
    assert_eq!(store.load_report().unwrap().stats.files, 2);
}
