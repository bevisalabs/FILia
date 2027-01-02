//! The Android phase of `filia scan` in the background (owner, 2 Jan 2027: "on every file, on
//! by default, running in the background; the other results shall be already available").
//!
//! The scan runs the static checks, the Linux VMs and the analyses, writes its result, prints
//! its summary and ends (its exit status covers the findings known then). When the phone has
//! files left, the scan first starts a **worker**: the same `filia` binary as
//! `filia scan --resume RESULT --android-worker`, in a process group of its own (Ctrl-C in
//! the terminal does not reach it), with its output in `RESULT.android.log`. The worker
//!
//! * holds the result's lock (`RESULT.lock`, as `--rescan` does), so no rescan or second
//!   worker writes the file meanwhile, and writes its pid to `RESULT.android.pid`;
//! * runs the phone's runs with the setup stored in the result, through the same scripts,
//!   jails and `setpriv --pdeathsig` as every VM run (if the worker dies, its VMs get TERM);
//! * adds each file's findings to the result **in place**, one SQLite transaction per file
//!   ([`filia_store::update_sandbox`]): `filia serve` of the result (and the page of
//!   `scan --serve`) shows them as they come;
//! * on SIGTERM or Ctrl-C (`filia scan --stop RESULT`) stops its VM, leaves the file it was
//!   opening pending and records the phase as `paused`; `filia scan --resume RESULT` or a
//!   rescan goes on where it stopped.
//!
//! `filia scan --wait-android` runs the same phase in the scan's own process after the early
//! result and summary, and its exit status covers every finding; `filia scan --wait RESULT`
//! waits for a worker and does the same.

use crate::phase5::{self, AndroidEnd};
use crate::rescan::{self, with_suffix};
use anyhow::{Context, Result, bail};
use filia_core::{ScanReport, Severity};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Set to stop the Android phase of this process (SIGTERM, Ctrl-C).
pub static STOP: AtomicBool = AtomicBool::new(false);
/// This process runs the Android phase: an interrupt stops it cleanly (the file being opened
/// stays pending, the result records `paused`) instead of ending the process at once.
pub static GRACEFUL: AtomicBool = AtomicBool::new(false);

/// `RESULT.android.pid`: the worker's process id.
pub fn pid_file(result: &Path) -> PathBuf {
    with_suffix(result, ".android.pid")
}

/// `RESULT.android.log`: the worker's output.
pub fn log_file(result: &Path) -> PathBuf {
    with_suffix(result, ".android.log")
}

/// The argument that marks the worker (hidden).
#[cfg(unix)]
pub const WORKER_ARG: &str = "--android-worker";

/// Starts the worker for `result` (after the scan wrote it and released its lock). Returns its
/// process id.
#[cfg(unix)]
pub fn spawn(result: &Path) -> Result<u32> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().context("cannot find the filia program to continue with")?;
    let log_path = log_file(result);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("cannot write {}", log_path.display()))?;
    let mut c = std::process::Command::new(exe);
    c.arg("scan")
        .arg("--resume")
        .arg(result)
        .arg(WORKER_ARG)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        // its own process group: Ctrl-C and the terminal's job control do not reach it
        .process_group(0);
    let mut child = c
        .spawn()
        .context("cannot start the Android phase in the background")?;
    let pid = child.id();
    // reaped here if this process lives longer (scan --serve)
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

#[cfg(not(unix))]
pub fn spawn(_: &Path) -> Result<u32> {
    bail!("the sandbox (and its phone) runs on Linux only")
}

/// Takes the result's lock; the worker waits a little (the scan that started it has just
/// released it).
fn take_lock(result: &Path, worker: bool) -> Result<rescan::Lock> {
    let t = Instant::now();
    loop {
        match rescan::lock(result) {
            Ok(l) => return Ok(l),
            Err(_) if worker && t.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) => return Err(e),
        }
    }
}

/// The identity of the result file: replaced by a new scan, it changes.
#[cfg(unix)]
fn identity(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn identity(p: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(p).ok().map(|m| (m.len(), 0))
}

fn load(result: &Path) -> Result<ScanReport> {
    crate::open_store(result)?
        .load_report()
        .with_context(|| format!("cannot read {}", result.display()))
}

/// One line about the phone's phase of a result, e.g. "Android: 12 of 28 files done, running".
pub fn line(report: &ScanReport, running: Option<bool>) -> Option<String> {
    let p = report.sandbox.as_ref()?;
    let a = p.android.as_ref()?;
    let mut status = a.status.clone();
    // recorded as running, but no process holds the lock: it ended without finishing
    if running == Some(false) && (a.status == "running" || a.status == "pending") {
        status =
            "paused (the background run ended without finishing; see RESULT.android.log)".into();
    }
    let found = report
        .inspection
        .iter()
        .flat_map(|i| &i.findings)
        .filter(|f| phase5::is_android_finding(&f.rule, &f.detail))
        .count();
    Some(format!(
        "Android: {} of {} {} done, {status}; {} from the phone{}",
        a.done,
        a.total,
        if a.total == 1 { "file" } else { "files" },
        plural(found, "finding", "findings"),
        if a.seconds > 0 {
            format!(", {} on the phone so far", phase5::human_secs(a.seconds))
        } else {
            String::new()
        }
    ))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `filia scan --resume RESULT` (and the worker, and `--wait-android` in the scan's own
/// process): the phone opens the pending files of `result` and adds its findings to it, file by
/// file. Returns the result as it is at the end.
pub fn resume(result: &Path, worker: bool, quiet: bool) -> Result<ScanReport> {
    let _lock = take_lock(result, worker)?;
    let pid = pid_file(result);
    std::fs::write(&pid, format!("{}\n", std::process::id()))
        .with_context(|| format!("cannot write {}", pid.display()))?;
    struct RemovePid(PathBuf);
    impl Drop for RemovePid {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _pid = RemovePid(pid);
    let mut report = load(result)?;
    let Some(phase) = report.sandbox.as_ref() else {
        bail!(
            "{} has no sandbox phase: nothing for the phone",
            result.display()
        );
    };
    if phase.android.is_none() {
        bail!(
            "{}: the phone was not selected for this scan (sandbox.guests); nothing to resume",
            result.display()
        );
    }
    let stored = report
        .config
        .clone()
        .context("the result has no stored configuration: the phone's setup is not known")?;
    // the setup the scan ran with, whatever ./filia.toml says now
    let args = crate::config::ConfigArgs {
        config: None,
        no_config: true,
        set: Vec::new(),
    };
    let eff = crate::config::effective(&args, Some((result, &stored)), true)?;
    let s = &eff.config.sandbox;
    GRACEFUL.store(true, Ordering::SeqCst);
    crate::sandbox::remove_containers_on_interrupt();
    let full = crate::sandbox::runner_with(s, &eff.config.performance);
    let android = full.as_ref().map_err(Clone::clone).and_then(|r| {
        r.android_only()
            .ok_or_else(|| match phase5::Runner::android(r) {
                phase5::Android::Problem(why) => why,
                _ => "Android is not selected in the stored setup (sandbox.guests)".to_string(),
            })
    });
    let deadline =
        (s.android_max_time > 0).then(|| Instant::now() + Duration::from_secs(s.android_max_time));
    let started = identity(result);
    if !quiet {
        if let Some(l) = line(&report, None) {
            eprintln!("{l}");
        }
        if s.android_max_time > 0 {
            eprintln!(
                "  time budget of this run: sandbox.android_max_time = \"{}\"",
                phase5::human_secs(s.android_max_time)
            );
        }
    }
    let write_phase = |report: &ScanReport| -> Result<()> {
        if identity(result) != started {
            bail!("{} was replaced meanwhile", result.display());
        }
        let p = report.sandbox.as_ref().expect("phase 5");
        filia_store::update_sandbox(
            result,
            &filia_store::SandboxUpdate {
                phase: p,
                files: &[],
                findings: &[],
                rules: &[],
            },
            &|_, _| false,
        )
        .with_context(|| format!("cannot update {}", result.display()))
    };
    let mut failed: Option<String> = None;
    let mut step = |st: &phase5::AndroidStep<'_>| {
        if failed.is_some() {
            return;
        }
        let r = if identity(result) != started {
            Err(anyhow::anyhow!(
                "{} was replaced meanwhile",
                result.display()
            ))
        } else {
            filia_store::update_sandbox(
                result,
                &filia_store::SandboxUpdate {
                    phase: st.phase,
                    files: &[st.file],
                    findings: st.findings,
                    rules: st.rules,
                },
                &phase5::is_android_finding,
            )
            .with_context(|| format!("cannot update {}", result.display()))
        };
        match r {
            Ok(()) => {
                if !quiet {
                    let a = st.phase.android.as_ref();
                    let worst = st.findings.iter().map(|f| f.severity).max();
                    eprintln!(
                        "  [{}/{}] {}: {}",
                        a.map_or(0, |a| a.done),
                        a.map_or(0, |a| a.total),
                        filia_inspect::visible(&st.path.to_string_lossy()),
                        match worst {
                            Some(w) => format!(
                                "{} (worst {})",
                                plural(st.findings.len(), "finding", "findings"),
                                w.as_str()
                            ),
                            None => "no finding".into(),
                        }
                    );
                }
            }
            Err(e) => {
                // the result is gone or replaced: stop, nothing more can be recorded
                failed = Some(format!("{e:#}"));
                STOP.store(true, Ordering::SeqCst);
                #[cfg(target_os = "linux")]
                filia_sandbox::vm::stop_live();
            }
        }
    };
    // recorded as running before the first file, so --status says so
    {
        let p = report.sandbox.as_mut().expect("phase 5");
        let pending = p.android_pending();
        let a = p.android.get_or_insert_with(Default::default);
        if android.is_ok() && pending > 0 {
            a.status = "running".into();
        }
    }
    write_phase(&report)?;
    let end = phase5::run_android(
        &mut report,
        android
            .as_ref()
            .map(|r| r as &dyn phase5::Runner)
            .map_err(Clone::clone),
        deadline,
        &STOP,
        &mut step,
    );
    if let Some(e) = failed {
        bail!("the phone's phase stopped: {e}");
    }
    write_phase(&report)?;
    if !quiet {
        if let Some(l) = line(&report, None) {
            eprintln!("{l}");
        }
        if let Some(a) = report.sandbox.as_ref().and_then(|p| p.android.as_ref()) {
            eprintln!("  {}", a.message);
        }
    }
    if end == AndroidEnd::NotRun && worker {
        // the log says why; the result records it as paused
        eprintln!("the phone did not run");
    }
    Ok(report)
}

/// `filia scan --status RESULT`.
pub fn status(result: &Path) -> Result<()> {
    let report = load(result)?;
    let running = rescan::held(result);
    match line(&report, Some(running)) {
        Some(l) => {
            println!("{l}");
            if let Some(a) = report.sandbox.as_ref().and_then(|p| p.android.as_ref()) {
                println!("  {}", a.message);
            }
            if running {
                if let Some(pid) = read_pid(result) {
                    println!(
                        "  running in the background (pid {pid}); log: {}",
                        log_file(result).display()
                    );
                }
            } else if report.sandbox.as_ref().is_some_and(|p| p.android_open()) {
                println!(
                    "  not running: filia scan --resume {} goes on",
                    result.display()
                );
            }
        }
        None => println!(
            "Android: not selected for this scan (sandbox.guests), or a result of an older FILia"
        ),
    }
    Ok(())
}

fn read_pid(result: &Path) -> Option<u32> {
    std::fs::read_to_string(pid_file(result))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether `pid` is a FILia running the Android phase (its command line says so).
#[cfg(target_os = "linux")]
fn is_android_phase(pid: u32) -> bool {
    let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<&[u8]> = cmd.split(|&b| b == 0).collect();
    let has = |a: &str| args.contains(&a.as_bytes());
    has("scan") && (has(WORKER_ARG) || has("--resume") || has("--wait-android"))
}

/// `filia scan --stop RESULT`: TERM to the worker, then wait until it has recorded where it
/// stopped.
#[cfg(target_os = "linux")]
pub fn stop(result: &Path) -> Result<()> {
    if !rescan::held(result) {
        println!("Android: no phase runs on {}", result.display());
        return status(result);
    }
    let Some(pid) = read_pid(result) else {
        bail!(
            "{} is locked, but not by the phone's phase (no {}): a rescan? Not stopped",
            result.display(),
            pid_file(result).display()
        );
    };
    if !is_android_phase(pid) {
        bail!(
            "{} is locked, but pid {pid} is not the phone's phase: not stopped",
            result.display()
        );
    }
    let _ = std::process::Command::new("/bin/sh")
        .args(["-c", "kill -TERM \"$1\"", "filia-stop", &pid.to_string()])
        .status();
    eprintln!("Stopping the phone's phase (pid {pid}) …");
    let t = Instant::now();
    while rescan::held(result) {
        if t.elapsed() > Duration::from_secs(120) {
            bail!("pid {pid} did not stop within 2 minutes");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    status(result)
}

#[cfg(not(target_os = "linux"))]
pub fn stop(_: &Path) -> Result<()> {
    bail!("the sandbox (and its phone) runs on Linux only")
}

/// `filia scan --wait RESULT`: waits until no Android phase runs on it, then the verdict over
/// every finding (`--fail-on`). A phase that ended unfinished is an error (exit status 1).
pub fn wait(result: &Path, fail_on: Option<Severity>, quiet: bool) -> Result<()> {
    let mut last = String::new();
    while rescan::held(result) {
        if !quiet
            && let Ok(r) = load(result)
            && let Some(l) = line(&r, Some(true))
            && l != last
        {
            eprintln!("{l}");
            last = l;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let report = load(result)?;
    finish(result, &report, fail_on, quiet)
}

/// The end of a waited-for Android phase: its line, an error if it is unfinished, the exit
/// status of `--fail-on` over every finding.
pub fn finish(
    result: &Path,
    report: &ScanReport,
    fail_on: Option<Severity>,
    quiet: bool,
) -> Result<()> {
    if !quiet && let Some(l) = line(report, Some(false)) {
        eprintln!("{l}");
    }
    let open = report.sandbox.as_ref().is_some_and(|p| p.android_open());
    if open {
        bail!(
            "the phone's phase did not finish ({}); `filia scan --resume {}` goes on",
            report
                .sandbox
                .as_ref()
                .and_then(|p| p.android.as_ref())
                .map_or(String::new(), |a| a.message.clone()),
            result.display()
        );
    }
    if let Some(limit) = fail_on
        && report
            .inspection
            .iter()
            .flat_map(|i| &i.findings)
            .any(|f| f.severity >= limit)
    {
        std::process::exit(1);
    }
    Ok(())
}
