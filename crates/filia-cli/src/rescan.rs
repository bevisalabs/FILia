//! `filia scan --rescan`: rescan the result file named by `output.file` in
//! place, for scheduled runs (systemd timer, cron, launchd, Task Scheduler).
//! A lock keeps two runs from scanning into the same file; older results are
//! kept as time-stamped copies up to `output.keep`.

use anyhow::{Context, Result, bail};
use filia_core::ScanReport;
use std::fs::File;
use std::path::{Path, PathBuf};

/// Held while a rescan runs; released when dropped (also when the process
/// dies), so a manual and a scheduled run never write the same file.
pub struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // explicitly: a child process forked at this moment shares the descriptor
        // until it execs, and closing ours alone would keep the lock held
        let _ = self.0.unlock();
    }
}

pub(crate) fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Takes `<output>.lock`, and removes what a stopped run left behind.
pub fn lock(output: &Path) -> Result<Lock> {
    let path = with_suffix(output, ".lock");
    if let Some(dir) = output.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let f = File::create(&path).with_context(|| format!("cannot create {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => bail!(
            "busy: another `filia scan` is writing {} (lock {}): a `--rescan`, or the phone's phase in the background (`filia scan --status {}`; `--wait` or `--stop` it)",
            output.display(),
            path.display(),
            output.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(e).with_context(|| format!("cannot lock {}", path.display()));
        }
    }
    for leftover in [
        output.with_extension("filia-partial"),
        with_suffix(output, ".partial"),
    ] {
        let _ = std::fs::remove_file(leftover);
    }
    Ok(Lock(f))
}

/// Whether another process holds `<output>.lock` (a rescan, or the Android phase). The lock
/// file is not truncated or left locked.
pub fn held(output: &Path) -> bool {
    let path = with_suffix(output, ".lock");
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
    else {
        return false;
    };
    match f.try_lock() {
        Ok(()) => {
            let _ = f.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(_) => false,
    }
}

/// `20261216T212205Z`: sortable, valid in file names on every platform.
pub fn utc_stamp(unix: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil(unix);
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// `2026-12-16 21:22 UTC`, for the command line.
#[cfg_attr(not(feature = "download"), allow(dead_code))]
pub fn utc_display(unix: i64) -> String {
    let (y, m, d, hh, mm, _) = civil(unix);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

/// Unix seconds → (year, month, day, hour, minute, second) in UTC
/// (Howard Hinnant's days-to-civil algorithm).
fn civil(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        (secs % 3600 / 60) as u32,
        (secs % 60) as u32,
    )
}

fn stem_of(output: &Path) -> String {
    output
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Whether `name` is `<stem>.<stamp>.filia`.
fn is_copy(name: &str, stem: &str) -> bool {
    name.strip_prefix(stem)
        .and_then(|r| r.strip_prefix('.'))
        .and_then(|r| r.strip_suffix(".filia"))
        .is_some_and(|s| {
            let b = s.as_bytes();
            // 20261216T212205Z, optionally followed by -N
            b.len() >= 16
                && b[..8].iter().all(u8::is_ascii_digit)
                && b[8] == b'T'
                && b[9..15].iter().all(u8::is_ascii_digit)
                && b[15] == b'Z'
                && (b.len() == 16
                    || (b[16] == b'-' && b.len() > 17 && b[17..].iter().all(u8::is_ascii_digit)))
        })
}

/// The time-stamped older results of `output`, oldest first.
pub fn copies(output: &Path) -> Vec<PathBuf> {
    let dir = output
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stem = stem_of(output);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .filter(|e| is_copy(&e.file_name().to_string_lossy(), &stem))
        .map(|e| e.path())
        .collect();
    // by time stamp, then by the -N of copies made in the same second
    let key = |p: &PathBuf| {
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        let mid = name[stem.len() + 1..name.len() - ".filia".len()].to_string();
        let (stamp, n) = mid.split_once('-').unwrap_or((&mid, "0"));
        (stamp.to_string(), n.parse::<u64>().unwrap_or(0))
    };
    v.sort_by_cached_key(key);
    v
}

/// Writes `report` over `output`. With `keep > 1` the previous result is kept
/// first as `<stem>.<UTC time of its scan>.filia`, and copies beyond `keep`
/// (current one included) are deleted, oldest first. The new file replaces
/// the old one in a single rename, so readers never see a missing file.
pub fn replace(
    report: &ScanReport,
    output: &Path,
    keep: u32,
    previous_started_ns: Option<i64>,
) -> Result<()> {
    if keep > 1 && output.exists() {
        let unix = previous_started_ns
            .map(|ns| ns.div_euclid(1_000_000_000))
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64)
            });
        let stamp = utc_stamp(unix);
        let dir = output.parent().unwrap_or(Path::new("."));
        let stem = stem_of(output);
        let mut copy = dir.join(format!("{stem}.{stamp}.filia"));
        let mut n = 1;
        while copy.exists() {
            copy = dir.join(format!("{stem}.{stamp}-{n}.filia"));
            n += 1;
        }
        // a second name for the same file; a copy where links are not possible
        if std::fs::hard_link(output, &copy).is_err() {
            std::fs::copy(output, &copy).with_context(|| {
                format!("cannot keep {} as {}", output.display(), copy.display())
            })?;
        }
    }
    filia_store::write_report(report, output)
        .with_context(|| format!("cannot write {}", output.display()))?;
    let old = copies(output);
    let excess = old.len().saturating_sub(keep.max(1) as usize - 1);
    for p in &old[..excess] {
        // a file still open elsewhere (Windows) goes at the next run
        let _ = std::fs::remove_file(p);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        assert_eq!(utc_stamp(951_782_400), "20000229T000000Z");
        assert_eq!(utc_stamp(1_797_456_125), "20261216T212205Z");
        assert_eq!(utc_display(1_797_456_125), "2026-12-16 21:22 UTC");
    }

    #[test]
    fn copies_are_recognized() {
        assert!(is_copy("photos.20261216T212205Z.filia", "photos"));
        assert!(is_copy("photos.20261216T212205Z-2.filia", "photos"));
        assert!(!is_copy("photos.filia", "photos"));
        assert!(!is_copy("photos.2026.filia", "photos"));
        assert!(!is_copy("other.20261216T212205Z.filia", "photos"));
        assert!(!is_copy("photos.x.20261216T212205Z.filia", "photos"));
    }
}
