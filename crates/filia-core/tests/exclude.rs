//! `--exclude` patterns and `.filiaignore` files.

use filia_core::{MatchKind, ScanOptions, ScanReport};
use filia_testkit::Tree;
use std::collections::BTreeSet;

fn scan(t: &Tree, exclude: &[&str]) -> ScanReport {
    let o = ScanOptions {
        exclude: exclude.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    filia_core::scan(&[t.root().to_path_buf()], &o).expect("scan")
}

fn paths(t: &Tree, r: &ScanReport) -> BTreeSet<String> {
    r.files.iter().map(|f| t.rel(&f.path)).collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn sample() -> Tree {
    let t = Tree::new();
    let data = vec![42u8; 60 * 1024];
    t.write("src/app.js", &data);
    t.write("src/node_modules/pkg/index.js", &data);
    t.write("lib/node_modules/other/index.js", &data);
    t.write("Photos/cache/thumb.jpg", b"thumbnail");
    t.write("Photos/2024/cache/keep.jpg", b"not the root cache");
    t.write("Photos/2024/a.jpg", b"photo");
    t.write("tmp/file.tmp", b"scratch");
    t.write("docs/report.tmp.pdf", b"a pdf, not a .tmp");
    t
}

#[test]
fn name_patterns_exclude_at_any_depth_and_skip_whole_folders() {
    let t = sample();
    let r = scan(&t, &["node_modules", "*.tmp"]);
    assert_eq!(
        paths(&t, &r),
        set(&[
            "Photos/2024/a.jpg",
            "Photos/2024/cache/keep.jpg",
            "Photos/cache/thumb.jpg",
            "docs/report.tmp.pdf",
            "src/app.js",
        ])
    );
    // two node_modules folders (each counted once) and one .tmp file
    assert_eq!(r.stats.excluded, 3);
    // the copies inside node_modules are not reported as duplicates of app.js
    assert_eq!(r.groups_of(MatchKind::Full).count(), 0);
    assert_eq!(r.exclude, vec!["node_modules", "*.tmp"]);
}

#[test]
fn path_patterns_are_relative_to_the_scan_root() {
    let t = sample();
    let r = scan(&t, &["Photos/cache", "/tmp", "**/node_modules/**"]);
    let p = paths(&t, &r);
    assert!(!p.contains("Photos/cache/thumb.jpg"));
    assert!(
        p.contains("Photos/2024/cache/keep.jpg"),
        "anchored at the root"
    );
    assert!(!p.contains("tmp/file.tmp"));
    assert!(!p.iter().any(|x| x.contains("node_modules")));
}

#[test]
fn filiaignore_in_the_root_is_applied_and_not_scanned_itself() {
    let t = sample();
    t.write(
        ".filiaignore",
        b"# build output and caches\nnode_modules\n\nPhotos/cache/\n",
    );
    let r = scan(&t, &["*.tmp"]);
    assert_eq!(
        paths(&t, &r),
        set(&[
            "Photos/2024/a.jpg",
            "Photos/2024/cache/keep.jpg",
            "docs/report.tmp.pdf",
            "src/app.js",
        ])
    );
    assert_eq!(r.ignore_files, vec![t.path(".filiaignore")]);

    let o = ScanOptions {
        ignore_files: false,
        ..Default::default()
    };
    let r = filia_core::scan(&[t.root().to_path_buf()], &o).unwrap();
    assert!(r.ignore_files.is_empty());
    assert!(paths(&t, &r).contains("src/node_modules/pkg/index.js"));
}

#[cfg(unix)]
#[test]
fn excluded_folders_are_never_entered() {
    use std::os::unix::fs::PermissionsExt;
    let t = sample();
    let secret = t.mkdir("private");
    t.write("private/a.txt", b"x");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    // root ignores permissions; only check when the folder is really unreadable
    let unreadable = std::fs::read_dir(&secret).is_err();
    let r = scan(&t, &["private"]);
    let r_all = scan(&t, &[]);
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    if unreadable {
        // without the pattern the walk stops there, and says so
        assert_eq!(r_all.errors.len(), 1, "{:?}", r_all.errors);
        assert_eq!(r_all.errors[0].path, secret);
        assert!(r_all.errors[0].message.contains("folder not scanned"));
    }
}

#[test]
fn invalid_patterns_are_rejected_before_scanning() {
    let t = sample();
    let o = ScanOptions {
        exclude: vec!["Photos/[unclosed".into()],
        ..Default::default()
    };
    let err = filia_core::scan(&[t.root().to_path_buf()], &o)
        .unwrap_err()
        .to_string();
    assert!(err.contains("[unclosed"), "{err}");
}

#[test]
fn each_root_has_its_own_filiaignore() {
    let a = Tree::new();
    let b = Tree::new();
    a.write("cache/x.bin", b"aaa");
    a.write("keep/y.bin", b"bbb");
    b.write("cache/x.bin", b"aaa");
    a.write(".filiaignore", b"cache\n");
    let r = filia_core::scan(
        &[a.root().to_path_buf(), b.root().to_path_buf()],
        &ScanOptions::default(),
    )
    .unwrap();
    let all: BTreeSet<_> = r.files.iter().map(|f| f.path.clone()).collect();
    assert!(!all.contains(&a.path("cache/x.bin")));
    assert!(all.contains(&b.path("cache/x.bin")), "b has no ignore file");
    assert!(all.contains(&a.path("keep/y.bin")));
}
