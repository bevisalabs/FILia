//! Throughput check on a large generated tree. Not run by default:
//!
//! ```sh
//! FILIA_SCALE_FILES=100000 cargo test --release --test scale -- --ignored --nocapture
//! ```

use filia_core::{MatchKind, ScanOptions};
use filia_testkit::{Tree, generate_bulk};
use std::time::{Duration, Instant};

#[test]
#[ignore = "slow; run explicitly"]
fn scale_throughput() {
    let n: usize = std::env::var("FILIA_SCALE_FILES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30_000);
    let t = Tree::new();
    let start = Instant::now();
    let planted = generate_bulk(&t, 7, n);
    // old enough to be trusted by the rescan below
    t.age_all(Duration::from_secs(3600));
    eprintln!(
        "generated {} files, {:.2} GiB in {:.1?}",
        planted.files,
        planted.bytes as f64 / (1u64 << 30) as f64,
        start.elapsed()
    );

    let start = Instant::now();
    let r = filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    let secs = start.elapsed().as_secs_f64();
    let s = &r.stats;
    eprintln!(
        "scanned {} files in {secs:.2}s: {:.0} files/s, read {:.2} GiB ({:.0}% of data), {:.0} MiB/s",
        s.files,
        s.files as f64 / secs,
        s.bytes_hashed as f64 / (1u64 << 30) as f64,
        100.0 * s.bytes_hashed as f64 / s.bytes_total.max(1) as f64,
        s.bytes_hashed as f64 / (1 << 20) as f64 / secs
    );
    eprintln!("{s:#?}");

    assert_eq!(s.files as usize, n);
    assert!(r.errors.is_empty());
    // every planted copy is a member of a full group, every truncated copy is proven
    let in_full: usize = r
        .groups_of(MatchKind::Full)
        .map(|g| g.members.len() - 1)
        .sum();
    assert!(in_full >= planted.copies, "{in_full} < {}", planted.copies);
    assert!(s.truncated_files as usize >= planted.truncated);

    // rescan after a few changes: only the changed files are read
    let changed = (n / 100).max(1);
    let all = filia_testkit::walk(t.root());
    for (i, p) in all.iter().take(changed).enumerate() {
        let mut data = std::fs::read(p).unwrap();
        data.push(i as u8);
        std::fs::write(p, &data).unwrap();
    }
    let start = Instant::now();
    let re = filia_core::rescan(&[t.root().to_path_buf()], &ScanOptions::default(), &r).unwrap();
    let secs = start.elapsed().as_secs_f64();
    let c = re.changes.as_ref().unwrap();
    eprintln!(
        "rescan after modifying {changed} files: {secs:.2}s, read {:.1} MiB, {} unchanged, {} modified, {} files reused",
        re.stats.bytes_hashed as f64 / (1 << 20) as f64,
        c.unchanged,
        c.modified,
        re.stats.reused_files
    );
    assert_eq!(c.modified as usize, changed);
    assert!(re.stats.bytes_hashed < s.bytes_hashed / 10);
}
