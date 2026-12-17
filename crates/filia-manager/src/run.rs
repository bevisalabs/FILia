//! Running one scan of a watch: a rescan of its latest result, written as a
//! new result file, recorded in the history; old results are pruned.

use crate::error::{Error, Result, io};
use crate::history::{self, Run, RunChanges};
use crate::home::Home;
use crate::time::{now_unix, utc_stamp};
use crate::watch::Watch;
use filia_core::{DefaultScorer, Md5Hasher, Progress, ScanReport};
use std::fs::File;
use std::path::{Path, PathBuf};

/// The newest result file of a watch, if any.
pub fn latest_report(home: &Home, name: &str) -> Option<PathBuf> {
    results(&home.results_dir(name)).pop()
}

/// Result files, oldest first (their names are UTC time stamps).
fn results(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return vec![];
    };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "filia"))
        .collect();
    v.sort();
    v
}

/// Holds `<results>/lock` while a scan runs; released when dropped (also if
/// the process dies), so `filia watch run` and the manager never scan the same
/// watch at the same time.
struct Lock(#[allow(dead_code)] File);

fn lock(dir: &Path, name: &str) -> Result<Lock> {
    let path = dir.join("lock");
    let f = File::create(&path).map_err(io(&path))?;
    match f.try_lock() {
        Ok(()) => Ok(Lock(f)),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Busy(name.into())),
        Err(std::fs::TryLockError::Error(e)) => Err(io(&path)(e)),
    }
}

/// Scans `watch` now. A failed scan is recorded in the history too; the
/// returned error is only for problems before the scan could start (another
/// scan of the same watch is running, the results folder is not writable).
pub fn run_watch<P: Progress + ?Sized>(home: &Home, watch: &Watch, progress: &P) -> Result<Run> {
    let dir = home.results_dir(&watch.name);
    std::fs::create_dir_all(&dir).map_err(io(&dir))?;
    let _lock = lock(&dir, &watch.name)?;
    // leftovers of a scan that was stopped while writing its result
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "filia-partial") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let started = now_unix();
    let mut run = match scan(home, watch, &dir, started, progress) {
        Ok(run) => run,
        Err(e) => Run {
            started_unix: started,
            ok: false,
            error: Some(e.to_string()),
            ..Run::default()
        },
    };
    run.finished_unix = now_unix();
    history::append(&dir, &run)?;
    if run.ok {
        prune(&dir, watch.keep);
    }
    Ok(run)
}

fn scan<P: Progress + ?Sized>(
    home: &Home,
    watch: &Watch,
    dir: &Path,
    started: i64,
    progress: &P,
) -> Result<Run> {
    let opts = watch.scan_options();
    let (hasher, scorer) = (Md5Hasher, DefaultScorer::default());
    // a previous result that cannot be read only costs reuse, not the scan
    let previous: Option<ScanReport> = latest_report(home, &watch.name)
        .and_then(|p| filia_store::Store::open(&p).ok()?.load_report().ok());
    let rules = watch
        .inspect
        .then(|| filia_inspect::Ruleset::load(&watch.rules))
        .transpose()
        .map_err(|e| Error::Invalid(format!("inspection rules: {e}")))?;
    let mut report = match &previous {
        Some(prev) => {
            filia_core::rescan_with(&watch.paths, &opts, prev, &hasher, &scorer, progress)?
        }
        None => filia_core::scan_with(&watch.paths, &opts, &hasher, &scorer, progress)?,
    };
    if let Some(rules) = &rules {
        filia_inspect::inspect_report(&mut report, rules, previous.as_ref(), progress);
    }
    drop(previous);
    // one result per second at most; a second run in the same second waits
    let mut stamp = started;
    while dir.join(format!("{}.filia", utc_stamp(stamp))).exists() {
        stamp += 1;
    }
    let file = format!("{}.filia", utc_stamp(stamp));
    filia_store::write_report(&report, &dir.join(&file))?;
    let s = &report.stats;
    Ok(Run {
        started_unix: started,
        finished_unix: 0,
        ok: true,
        error: None,
        report: Some(file),
        files: s.files,
        bytes_total: s.bytes_total,
        bytes_read: s.bytes_hashed,
        reused_files: s.reused_files,
        full_groups: s.full_groups,
        partial_groups: s.partial_groups,
        reclaimable_bytes: s.reclaimable_bytes,
        errors: s.errors,
        findings: report.inspection.as_ref().map(|i| {
            i.findings
                .iter()
                .filter(|f| f.severity >= filia_core::Severity::Medium)
                .count() as u64
        }),
        changes: report.changes.as_ref().map(|c| RunChanges {
            new: c.new,
            modified: c.modified,
            moved: c.moved.len() as u64,
            removed: c.removed.len() as u64,
            fallback: c.fallback.clone(),
        }),
    })
}

/// Deletes the oldest result files beyond `keep`. A file still open elsewhere
/// (Windows) is left for the next run.
fn prune(dir: &Path, keep: usize) {
    let all = results(dir);
    let excess = all.len().saturating_sub(keep.max(1));
    for p in &all[..excess] {
        let _ = std::fs::remove_file(p);
    }
}
