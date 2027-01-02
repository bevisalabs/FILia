//! Phase 5 of a scan: the sandbox, after the static scan (`[sandbox]` in the
//! configuration). It selects the files to open with the real programs in
//! throw-away VMs or containers, hands them to a [`Runner`] (the
//! `filia-sandbox` add-on, see [`crate::sandbox::runner`]), and records the
//! outcome in the result (`ScanReport::sandbox`) and the sandbox findings
//! with the static ones.
//!
//! When the sandbox cannot run (no container engine, no image, no VM
//! runtime), the static result is still complete: the phase records the
//! selection with status `not-run` and the scan ends with exit status 1.

use filia_config::{Sandbox, SandboxSelect};
use filia_core::{FileId, Finding, MatchKind, SandboxFile, SandboxPhase, ScanReport, Severity};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What became of one file in the sandbox.
#[derive(Debug, Clone, Default)]
pub struct Opened {
    pub file: FileId,
    /// Its findings, as FILia findings of `file`.
    pub findings: Vec<Finding>,
    /// Program runs that could not happen (engine errors, unreadable file).
    pub errors: Vec<String>,
    /// At least one program ran on it.
    pub opened: bool,
    /// Each program run on it, with its findings' rule ids.
    pub runs: Vec<filia_core::SandboxRun>,
    /// Pictures made of it (PNG, drawn on the host), with what they show.
    pub artifacts: Vec<filia_core::SandboxArtifact>,
}

/// The phone (the Android guest of the VM sandbox) as a runner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Android {
    /// `sandbox.guests` has no `"android"` (or the engine is not the VM sandbox).
    NotSelected,
    /// Selected, but it cannot run here: why (not installed, not activated).
    Problem(String),
    /// Selected and activated: its runs come after the rest of the scan.
    Ready,
}

/// Opens files in the sandbox. One call per scan, with every selected file.
pub trait Runner {
    /// What runs the files, e.g. "docker, runtime kata" (for the message).
    fn name(&self) -> String;
    /// The phone: whether it is selected and can run. A runner never runs it itself: the
    /// Android phase has its own runner ([`run_android`]).
    fn android(&self) -> Android {
        Android::NotSelected
    }
    /// Opens `files` (id and path), starting none after `deadline`; calls
    /// `done` for each file as it finishes. Files not started get no entry.
    fn run(
        &self,
        files: &[(FileId, PathBuf)],
        deadline: Option<Instant>,
        done: &(dyn Fn(&Opened) + Sync),
    ) -> Vec<Opened>;
}

/// What the selection needs besides the result: the inspection scope and
/// the signals of each rule (from the loaded rules).
#[derive(Debug, Clone)]
pub struct Context {
    pub scope: filia_inspect::Scope,
    pub signals: HashMap<String, Vec<String>>,
}

impl Context {
    pub fn new(scope: filia_inspect::Scope, rules: Option<&filia_inspect::Ruleset>) -> Self {
        let signals = rules
            .map(|r| {
                r.rules
                    .iter()
                    .map(|x| (x.info.id.clone(), x.signals().to_vec()))
                    .collect()
            })
            .unwrap_or_default();
        Self { scope, signals }
    }

    fn signals_of(&self, rule: &str) -> &[String] {
        self.signals.get(rule).map_or(&[], Vec::as_slice)
    }
}

/// Signals of an incomplete static check: an archive not opened, a PDF not
/// fully read, a guard stop, encrypted content.
const INCOMPLETE: &[&str] = &[
    "unpack:closed",
    "unpack:unsupported",
    "unpack:depth",
    "unpack:encrypted",
    "unpack:damaged",
    "pdf:uninspected",
    "pdf:encrypted",
    "limit",
];

/// A rule of the sandbox itself (its findings never make a file suspicious).
#[cfg(target_os = "linux")]
fn is_sandbox_rule(id: &str) -> bool {
    filia_sandbox::is_rule(id)
}

/// Outside Linux (no `filia-sandbox`): the sandbox's id range, FM-100…FM-119,
/// for results made on Linux.
#[cfg(not(target_os = "linux"))]
fn is_sandbox_rule(id: &str) -> bool {
    id.strip_prefix("FM-")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| (100..=119).contains(&n))
}

#[cfg(target_os = "linux")]
fn sandbox_rule_infos(findings: &[Finding]) -> Vec<filia_core::RuleInfo> {
    filia_sandbox::rule_infos(findings)
}

/// Outside Linux the runner never runs, so there are no sandbox findings.
#[cfg(not(target_os = "linux"))]
fn sandbox_rule_infos(_: &[Finding]) -> Vec<filia_core::RuleInfo> {
    Vec::new()
}

/// The first bytes of a file as a container kind, as the sandbox add-on
/// tells them apart (archives, compressed files, PDFs).
fn container_kind(head: &[u8]) -> Option<&'static str> {
    let starts = |m: &[u8]| head.starts_with(m);
    Some(
        if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
            "zip archive"
        } else if starts(b"7z\xbc\xaf\x27\x1c") {
            "7z archive"
        } else if starts(b"Rar!\x1a\x07") {
            "RAR archive"
        } else if head.get(257..262) == Some(b"ustar") {
            "tar archive"
        } else if starts(b"\x1f\x8b") {
            "gzip file"
        } else if starts(b"BZh") {
            "bzip2 file"
        } else if starts(b"\xfd7zXZ\x00") {
            "xz file"
        } else if starts(b"\x28\xb5\x2f\xfd") {
            "zstd file"
        } else if head.windows(5).any(|w| w == b"%PDF-") {
            "PDF"
        } else {
            return None;
        },
    )
}

fn sniff(path: &Path) -> Option<&'static str> {
    let mut head = Vec::with_capacity(1024);
    std::fs::File::open(path)
        .ok()?
        .take(1024)
        .read_to_end(&mut head)
        .ok()?;
    container_kind(&head)
}

/// Whether `path` is an archive, PDF or media file the inspection reads by
/// content in `scope`.
fn in_scope(path: &Path, scope: filia_inspect::Scope) -> bool {
    filia_inspect::in_scope(path)
        || (scope != filia_inspect::Scope::Media && filia_inspect::identified_by_content(path))
}

/// The files for the sandbox, in the order they are sent (the most
/// suspicious first), and how many matched. Hardlinks and identical copies
/// of a selected file are left out: the content is opened once. Sandbox
/// findings of an earlier run do not select a file.
pub fn select(report: &ScanReport, s: &Sandbox, ctx: &Context) -> (u64, Vec<SandboxFile>) {
    // the first member of each group of identical files stands for the others
    let copy_of = copies(report);
    let static_findings = || {
        report
            .inspection
            .iter()
            .flat_map(|i| &i.findings)
            .filter(|f| !is_sandbox_rule(&f.rule))
    };
    // per file: the worst static finding, and whether its check was incomplete
    let mut worst: HashMap<FileId, &Finding> = HashMap::new();
    let mut incomplete: HashSet<FileId> = HashSet::new();
    for f in static_findings() {
        let e = worst.entry(f.file).or_insert(f);
        if f.severity > e.severity {
            *e = f;
        }
        if ctx
            .signals_of(&f.rule)
            .iter()
            .any(|x| INCOMPLETE.contains(&x.as_str()))
        {
            incomplete.insert(f.file);
        }
    }
    let label = |f: &Finding| format!("{} ({})", f.rule, f.severity.as_str());
    let candidates = report
        .files
        .iter()
        .filter(|f| f.hardlink_of.is_none() && f.size > 0);
    // (rank: higher first, file, reason)
    let mut picked: Vec<((bool, Option<Severity>), FileId, String)> = match s.select {
        SandboxSelect::Suspicious => {
            let min = s.min_severity.severity();
            let mut best: HashMap<FileId, &Finding> = HashMap::new();
            for f in static_findings() {
                if f.severity >= min
                    || s.matches_rule(&f.rule)
                    || s.matches_signals(ctx.signals_of(&f.rule))
                {
                    let e = best.entry(f.file).or_insert(f);
                    if f.severity > e.severity {
                        *e = f;
                    }
                }
            }
            best.into_iter()
                .filter(|(id, _)| report.files[*id].size > 0)
                .map(|(id, f)| ((false, Some(f.severity)), id, label(f)))
                .collect()
        }
        SandboxSelect::Containers => candidates
            .filter_map(|f| sniff(&f.path).map(|k| ((false, None), f.id, k.to_string())))
            .collect(),
        SandboxSelect::InScope => candidates
            .filter(|f| in_scope(&f.path, ctx.scope))
            .map(|f| {
                let w = worst.get(&f.id);
                let inc = incomplete.contains(&f.id);
                let reason = match (inc, w) {
                    (true, Some(w)) => format!("not fully inspected: {}", label(w)),
                    (false, Some(w)) => label(w),
                    (_, None) => sniff(&f.path).unwrap_or("in scope").to_string(),
                };
                ((inc, w.map(|w| w.severity)), f.id, reason)
            })
            .collect(),
        SandboxSelect::All => candidates
            .map(|f| ((false, None), f.id, "all files".to_string()))
            .collect(),
    };
    // identical copies: once, as their first member
    let mut seen: HashSet<FileId> = HashSet::new();
    picked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| report.files[a.1].path.cmp(&report.files[b.1].path))
    });
    picked.retain(|(_, id, _)| seen.insert(*copy_of.get(id).unwrap_or(id)));
    let matched = picked.len() as u64;
    let files = picked
        .into_iter()
        .map(|(_, file, reason)| SandboxFile {
            file,
            reason,
            outcome: String::new(),
            runs: Vec::new(),
            artifacts: Vec::new(),
            android: String::new(),
        })
        .collect();
    (matched, files)
}

/// The first member of each group of identical files, for every other member.
fn copies(report: &ScanReport) -> HashMap<FileId, FileId> {
    let mut copy_of: HashMap<FileId, FileId> = HashMap::new();
    for g in report.groups_of(MatchKind::Full) {
        if let Some((&first, rest)) = g.members.split_first() {
            for &m in rest {
                copy_of.insert(m, first);
            }
        }
    }
    copy_of
}

/// Whether the phone opens a file of this name (the VM sandbox's list of types).
#[cfg(target_os = "linux")]
fn phone_opens(path: &Path) -> bool {
    filia_sandbox::vm::android_opens(path)
}

/// Outside Linux there is no phone.
#[cfg(not(target_os = "linux"))]
fn phone_opens(_: &Path) -> bool {
    false
}

/// A finding the phone made (its detail names the guest: `sandbox (android): …`).
pub fn is_android_finding(rule: &str, detail: &str) -> bool {
    is_sandbox_rule(rule) && detail.starts_with("sandbox (android)")
}

/// The files for the phone (owner, 2 Jan 2027: every file, by default): every file in scope
/// (as `select = "in-scope"`) of a type the phone opens, whatever `select` picked for the rest;
/// identical copies and hardlinks once.
pub fn android_files(report: &ScanReport, ctx: &Context) -> Vec<FileId> {
    let copy_of = copies(report);
    let mut seen: HashSet<FileId> = HashSet::new();
    let mut v: Vec<FileId> = report
        .files
        .iter()
        .filter(|f| f.hardlink_of.is_none() && f.size > 0)
        .filter(|f| phone_opens(&f.path) && in_scope(&f.path, ctx.scope))
        .map(|f| f.id)
        .collect();
    v.sort_by(|a, b| report.files[*a].path.cmp(&report.files[*b].path));
    v.retain(|id| seen.insert(*copy_of.get(id).unwrap_or(id)));
    v
}

/// The order of the phone's types when nothing else tells files apart: the formats whose
/// readers parse the most (documents and containers, then video, then the rarer image
/// formats, then JPEG and PNG, then audio).
fn type_rank(path: &Path) -> u8 {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" | "zip" => 0,
        "mp4" | "m4v" | "mkv" | "webm" | "3gp" => 1,
        "heic" | "heif" | "avif" | "webp" | "gif" => 2,
        "png" | "jpg" | "jpeg" => 3,
        _ => 4,
    }
}

/// The phone's order (owner, 2 Jan 2027: the most useful partial result first): files with a
/// finding (static or of the Linux VMs) first, the most severe first; then by type
/// ([`type_rank`]); then by path. `files` are indices into `phase.files`.
pub fn android_order(report: &ScanReport, phase: &SandboxPhase, files: &mut [usize]) {
    let mut worst: HashMap<FileId, Severity> = HashMap::new();
    for f in report.inspection.iter().flat_map(|i| &i.findings) {
        if is_android_finding(&f.rule, &f.detail) {
            continue;
        }
        let e = worst.entry(f.file).or_insert(f.severity);
        *e = (*e).max(f.severity);
    }
    let key = |i: &usize| {
        let id = phase.files[*i].file;
        let path = &report.files[id].path;
        (
            std::cmp::Reverse(worst.get(&id).copied()),
            type_rank(path),
            path.clone(),
        )
    };
    files.sort_by_cached_key(key);
}

/// Where a file of an earlier result is in this one: same path and unchanged, moved here, or
/// the same full checksum. For taking over the phone's result of a file it already opened.
fn earlier_of(report: &ScanReport, previous: &ScanReport) -> HashMap<FileId, FileId> {
    let by_path: HashMap<&Path, FileId> = previous
        .files
        .iter()
        .map(|f| (f.path.as_path(), f.id))
        .collect();
    let by_digest: HashMap<filia_core::Digest, FileId> = previous
        .files
        .iter()
        .filter_map(|f| Some((f.full_digest?, f.id)))
        .collect();
    let moved_from: HashMap<FileId, &Path> = report
        .changes
        .iter()
        .flat_map(|c| &c.moved)
        .map(|m| (m.file, m.from.as_path()))
        .collect();
    let mut out = HashMap::new();
    for f in &report.files {
        let old = match f.change {
            Some(filia_core::Change::Unchanged) => by_path.get(f.path.as_path()).copied(),
            Some(filia_core::Change::Moved) => {
                moved_from.get(&f.id).and_then(|p| by_path.get(p).copied())
            }
            _ => None,
        }
        .or_else(|| f.full_digest.and_then(|d| by_digest.get(&d).copied()))
        .filter(|&o| previous.files[o].size == f.size);
        if let Some(o) = old {
            out.insert(f.id, o);
        }
    }
    out
}

/// After the rest of phase 5: the files for the phone get their Android state in the record
/// (`pending`; `done` when an earlier result has the phone's result of the same content, which
/// is taken over; `not-run` with an FM-108 finding when Android cannot run here) and the
/// record its [`AndroidPhase`]. Files for the phone that the rest of phase 5 did not select
/// are added to the record. Nothing runs here: the phone's runs come after the result is
/// written ([`run_android`]).
pub fn mark_android(
    report: &mut ScanReport,
    ctx: &Context,
    android: &Android,
    previous: Option<&ScanReport>,
) {
    if *android == Android::NotSelected {
        return;
    }
    let wanted = android_files(report, ctx);
    let earlier = previous.map(|p| (p, earlier_of(report, p)));
    let has_note: HashSet<FileId> = report
        .inspection
        .iter()
        .flat_map(|i| &i.findings)
        .filter(|f| f.rule == "FM-108" && is_android_finding(&f.rule, &f.detail))
        .map(|f| f.file)
        .collect();
    let Some(phase) = report.sandbox.as_mut() else {
        return;
    };
    if !phase.ran() {
        // no sandbox at all: the phase's own status says why
        phase.android = Some(filia_core::AndroidPhase {
            status: "not-run".into(),
            message: "The sandbox did not run, so the phone did not either.".into(),
            total: 0,
            done: 0,
            ..Default::default()
        });
        return;
    }
    let mut row: HashMap<FileId, usize> = phase
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.file, i))
        .collect();
    for &id in &wanted {
        if let std::collections::hash_map::Entry::Vacant(e) = row.entry(id) {
            e.insert(phase.files.len());
            phase.files.push(SandboxFile {
                file: id,
                reason: "for the phone: every file in scope".into(),
                outcome: String::new(),
                runs: Vec::new(),
                artifacts: Vec::new(),
                android: String::new(),
            });
        }
    }
    let mut reused = 0u64;
    let mut taken: Vec<Finding> = Vec::new();
    let mut problem_notes: Vec<Finding> = Vec::new();
    for &id in &wanted {
        let f = &mut phase.files[row[&id]];
        match android {
            Android::Problem(why) => {
                f.android = filia_core::ANDROID_NOT_RUN.into();
                if !has_note.contains(&id) {
                    problem_notes.push(Finding {
                        file: id,
                        rule: "FM-108".into(),
                        severity: Severity::Medium,
                        detail: format!(
                            "sandbox (android): not opened on the phone (Android is selected): {why}"
                        ),
                        offset: None,
                        evidence: None,
                    });
                }
            }
            _ => {
                f.android = filia_core::ANDROID_PENDING.into();
                // the phone's result of the same content in the earlier result
                if let Some((p, map)) = &earlier
                    && let Some(&old) = map.get(&id)
                    && let Some(of) = p.sandbox.as_ref().and_then(|s| {
                        s.files
                            .iter()
                            .find(|x| x.file == old && x.android == filia_core::ANDROID_DONE)
                    })
                {
                    f.android = filia_core::ANDROID_DONE.into();
                    f.runs.retain(|r| r.tool != "android");
                    f.runs
                        .extend(of.runs.iter().filter(|r| r.tool == "android").cloned());
                    if f.outcome.is_empty() {
                        f.outcome = "opened".into();
                    }
                    taken.extend(
                        p.inspection
                            .iter()
                            .flat_map(|i| &i.findings)
                            .filter(|x| x.file == old && is_android_finding(&x.rule, &x.detail))
                            .map(|x| Finding {
                                file: id,
                                ..x.clone()
                            }),
                    );
                    reused += 1;
                }
            }
        }
    }
    let total = wanted.len() as u64;
    let (status, message) = match android {
        Android::Problem(why) => (
            "not-run",
            format!(
                "The phone did not run: {why}. {} for it got an FM-108 finding.",
                plural(wanted.len(), "file", "files")
            ),
        ),
        _ if total == reused => (
            "done",
            if total == 0 {
                "No file for the phone.".to_string()
            } else {
                format!(
                    "The phone's results of all {} were taken over from the earlier result (same content).",
                    plural(wanted.len(), "file", "files")
                )
            },
        ),
        _ => (
            "pending",
            format!(
                "The phone opens {} after the rest of the scan, in the background{}.",
                plural((total - reused) as usize, "file", "files"),
                if reused > 0 {
                    format!(
                        "; {} taken over from the earlier result (same content)",
                        plural(reused as usize, "result is", "results are")
                    )
                } else {
                    String::new()
                }
            ),
        ),
    };
    phase.android = Some(filia_core::AndroidPhase {
        status: status.into(),
        message,
        total,
        done: reused,
        reused,
        updated_ns: now_ns(),
        ..Default::default()
    });
    phase.recount_android();
    let i = report.inspection.get_or_insert_with(Default::default);
    i.findings.extend(taken);
    i.findings.extend(problem_notes);
    sort_and_list_rules(report);
}

fn now_ns() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
}

/// What one file of the Android phase changed, for the result file.
pub struct AndroidStep<'a> {
    /// The phase record after it.
    pub phase: &'a SandboxPhase,
    /// The file (its earlier phone findings are replaced), its path and its phone findings now.
    pub file: FileId,
    pub path: &'a Path,
    pub findings: &'a [Finding],
    /// The sandbox rules of the result after it.
    pub rules: &'a [filia_core::RuleInfo],
}

/// How the Android phase ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidEnd {
    /// Every file is through.
    Done,
    /// `sandbox.android_max_time` ran out.
    Budget,
    /// Stopped (`filia scan --stop`, Ctrl-C, SIGTERM).
    Stopped,
    /// The phone cannot run.
    NotRun,
}

/// The Android phase: the phone opens the pending files of `report`'s phase 5, the most useful
/// first ([`android_order`]), starting none after `deadline` or once `stop` is set. After each
/// file, its findings replace its earlier phone findings in `report` and `step` is called (to
/// write them to the result file). A file whose run was cut by a stop stays pending.
pub fn run_android(
    report: &mut ScanReport,
    runner: Result<&dyn Runner, String>,
    deadline: Option<Instant>,
    stop: &std::sync::atomic::AtomicBool,
    step: &mut (dyn FnMut(&AndroidStep<'_>) + Send),
) -> AndroidEnd {
    use std::sync::atomic::Ordering;
    let Some(phase) = report.sandbox.as_ref() else {
        return AndroidEnd::Done;
    };
    let mut pending: Vec<usize> = phase
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| f.android == filia_core::ANDROID_PENDING)
        .map(|(i, _)| i)
        .collect();
    android_order(report, phase, &mut pending);
    let started = Instant::now();
    let seconds_before = phase.android.as_ref().map_or(0, |a| a.seconds);
    let set = |report: &mut ScanReport, status: &str, message: String| {
        let p = report.sandbox.as_mut().expect("phase 5");
        let a = p.android.get_or_insert_with(Default::default);
        a.status = status.into();
        a.message = message;
        a.seconds = seconds_before + started.elapsed().as_secs();
        a.updated_ns = now_ns();
        p.recount_android();
    };
    let runner = match runner {
        Ok(r) => r,
        Err(why) => {
            set(
                report,
                "paused",
                format!(
                    "The phone could not start: {why}. {} still pending: filia scan --resume RESULT goes on.",
                    plural(pending.len(), "file is", "files are")
                ),
            );
            return AndroidEnd::NotRun;
        }
    };
    if pending.is_empty() {
        let n = report.sandbox.as_ref().map_or(0, |p| p.android_done());
        set(
            report,
            "done",
            format!("The phone opened {}.", plural(n, "file", "files")),
        );
        return AndroidEnd::Done;
    }
    set(
        report,
        "running",
        format!(
            "The phone opens {}, one at a time, the files with findings first.",
            plural(pending.len(), "file", "files")
        ),
    );
    let send: Vec<(FileId, PathBuf)> = {
        let p = report.sandbox.as_ref().expect("phase 5");
        pending
            .iter()
            .map(|&i| {
                let id = p.files[i].file;
                (id, report.files[id].path.clone())
            })
            .collect()
    };
    let row: HashMap<FileId, usize> = pending
        .iter()
        .map(|&i| (report.sandbox.as_ref().expect("phase 5").files[i].file, i))
        .collect();
    // the runner calls back from its own thread; the result is updated there, one file at a
    // time, so a reader of the result file sees each file as it finishes
    let shared = std::sync::Mutex::new((report, step));
    let finished = |o: &Opened| {
        // a run cut by a stop is not a result: the file stays pending
        if stop.load(Ordering::SeqCst) && (!o.opened || !o.errors.is_empty()) {
            return;
        }
        let Some(&i) = row.get(&o.file) else { return };
        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
        let (report, step) = &mut *g;
        let mine: Vec<Finding> = o.findings.clone();
        {
            let ins = report.inspection.get_or_insert_with(Default::default);
            ins.findings
                .retain(|f| !(f.file == o.file && is_android_finding(&f.rule, &f.detail)));
            ins.findings.extend(mine.iter().cloned());
        }
        sort_and_list_rules(report);
        {
            let p = report.sandbox.as_mut().expect("phase 5");
            let f = &mut p.files[i];
            f.android = if o.opened {
                filia_core::ANDROID_DONE
            } else {
                filia_core::ANDROID_ERROR
            }
            .into();
            f.runs.retain(|r| r.tool != "android");
            f.runs
                .extend(o.runs.iter().filter(|r| r.tool == "android").cloned());
            if f.outcome.is_empty() {
                f.outcome = if o.opened { "opened" } else { "error" }.into();
            }
            let a = p.android.get_or_insert_with(Default::default);
            a.seconds = seconds_before + started.elapsed().as_secs();
            a.updated_ns = now_ns();
            p.recount_android();
        }
        let rules: Vec<filia_core::RuleInfo> = report
            .inspection
            .iter()
            .flat_map(|i| &i.rules)
            .filter(|r| is_sandbox_rule(&r.id))
            .cloned()
            .collect();
        step(&AndroidStep {
            phase: report.sandbox.as_ref().expect("phase 5"),
            file: o.file,
            path: &report.files[o.file].path,
            findings: &mine,
            rules: &rules,
        });
    };
    let _ = runner.run(&send, deadline, &finished);
    let (report, _) = shared.into_inner().unwrap_or_else(|p| p.into_inner());
    let p = report.sandbox.as_ref().expect("phase 5");
    let left = p.android_pending();
    let done = p.android_done();
    let errors = p
        .files
        .iter()
        .filter(|f| f.android == filia_core::ANDROID_ERROR)
        .count();
    let spent = human_secs(started.elapsed().as_secs());
    let mut tail = String::new();
    if errors > 0 {
        tail = format!(
            " {} could not be opened on the phone (FM-108).",
            plural(errors, "file", "files")
        );
    }
    if left == 0 {
        set(
            report,
            "done",
            format!(
                "The phone opened {} ({spent} in this run).{tail}",
                plural(done, "file", "files")
            ),
        );
        AndroidEnd::Done
    } else if stop.load(Ordering::SeqCst) {
        set(
            report,
            "paused",
            format!(
                "Stopped after {done} of {}; {left} pending: filia scan --resume RESULT goes on.{tail}",
                plural(done + left, "file", "files")
            ),
        );
        AndroidEnd::Stopped
    } else {
        set(
            report,
            "paused",
            format!(
                "sandbox.android_max_time reached after {done} of {}; {left} pending: filia scan --resume RESULT (or a rescan) goes on.{tail}",
                plural(done + left, "file", "files")
            ),
        );
        AndroidEnd::Budget
    }
}

/// Sorts the findings (most severe first) and lists the sandbox rules of the findings.
fn sort_and_list_rules(report: &mut ScanReport) {
    let i = report.inspection.get_or_insert_with(Default::default);
    i.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.rule.cmp(&b.rule))
    });
    let sandbox: Vec<Finding> = i
        .findings
        .iter()
        .filter(|f| is_sandbox_rule(&f.rule))
        .cloned()
        .collect();
    i.rules.retain(|x| !is_sandbox_rule(&x.id));
    i.rules.extend(sandbox_rule_infos(&sandbox));
    i.rules
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A duration for people: "8h", "90m", "45s".
pub fn human_secs(s: u64) -> String {
    if s >= 3600 && s.is_multiple_of(3600) {
        format!("{}h", s / 3600)
    } else if s >= 60 && s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

/// Runs phase 5 on `report` (when `[sandbox] enabled`) and stores the
/// outcome in it. `runner` is the sandbox, or why it cannot run. Never fails
/// the scan itself: the caller checks [`SandboxPhase::ran`].
pub fn run(
    report: &mut ScanReport,
    s: &Sandbox,
    ctx: &Context,
    runner: Result<&dyn Runner, String>,
    finding: &(dyn Fn(&Path, &Finding) + Sync),
    tick: &(dyn Fn(u64, u64) + Sync),
) {
    let (matched, mut files) = select(report, s, ctx);
    let n = files.len();
    let (status, message) = match runner {
        Err(why) => (
            "not-run",
            format!(
                "The sandbox did not run: {why}. Nothing was opened; {} selected. The static result stands alone.",
                plural(n, "file was", "files were")
            ),
        ),
        Ok(_) if n == 0 => ("done", "No file matched the selection.".to_string()),
        Ok(r) => {
            let started = Instant::now();
            let deadline = (s.max_time > 0).then(|| started + Duration::from_secs(s.max_time));
            let mut gone = 0usize;
            let mut send: Vec<(FileId, PathBuf)> = Vec::new();
            for f in &mut files {
                let p = &report.files[f.file].path;
                if p.is_file() {
                    send.push((f.file, p.clone()));
                } else {
                    f.outcome = "error".into();
                    gone += 1;
                }
            }
            let total = n as u64;
            let count = std::sync::atomic::AtomicU64::new(gone as u64);
            tick(gone as u64, total);
            let paths: HashMap<FileId, &Path> =
                send.iter().map(|(id, p)| (*id, p.as_path())).collect();
            let outcomes = r.run(&send, deadline, &|o: &Opened| {
                let k = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                tick(k, total);
                if let Some(p) = paths.get(&o.file) {
                    for f in &o.findings {
                        finding(p, f);
                    }
                }
            });
            let by_file: HashMap<FileId, &Opened> = outcomes.iter().map(|o| (o.file, o)).collect();
            let (mut opened, mut errors, mut not_reached) = (0usize, gone, 0usize);
            for f in files.iter_mut().filter(|f| f.outcome.is_empty()) {
                if let Some(o) = by_file.get(&f.file) {
                    f.runs = o.runs.clone();
                    f.artifacts = o.artifacts.clone();
                }
                f.outcome = match by_file.get(&f.file) {
                    Some(o) if o.opened => {
                        opened += 1;
                        "opened"
                    }
                    Some(_) => {
                        errors += 1;
                        "error"
                    }
                    None => {
                        not_reached += 1;
                        "not-reached"
                    }
                }
                .into();
            }
            let found: Vec<Finding> = outcomes.iter().flat_map(|o| o.findings.clone()).collect();
            let k = found.len();
            merge(report, &outcomes, found);
            let mut msg = format!(
                "Opened {opened} of {} with {} in {}: {}.",
                plural(n, "file", "files"),
                r.name(),
                human_secs(started.elapsed().as_secs()),
                plural(k, "finding", "findings")
            );
            if not_reached > 0 {
                msg.push_str(&format!(
                    " {} not reached within sandbox.max_time = \"{}\".",
                    plural(not_reached, "file was", "files were"),
                    human_secs(s.max_time)
                ));
            }
            if errors > 0 {
                msg.push_str(&format!(
                    " {} could not be opened (no program ran, or it is no longer where the scan found it).",
                    plural(errors, "file", "files")
                ));
            }
            if let Some(e) = outcomes.iter().flat_map(|o| &o.errors).next() {
                msg.push_str(&format!(" First error of a program run: {e}"));
            }
            let status = if opened == 0 && errors > 0 {
                "failed"
            } else if not_reached > 0 {
                "partial"
            } else {
                "done"
            };
            (status, msg)
        }
    };
    report.sandbox = Some(SandboxPhase {
        select: s.select.as_str().to_string(),
        selection: s.describe_selection(),
        status: status.to_string(),
        message,
        matched,
        files,
        android: None,
    });
}

/// Adds the sandbox findings to the result: earlier sandbox findings of the
/// files opened now are replaced; the sandbox rules and ruleset are listed.
fn merge(report: &mut ScanReport, outcomes: &[Opened], found: Vec<Finding>) {
    let redone: HashSet<FileId> = outcomes
        .iter()
        .filter(|o| o.opened)
        .map(|o| o.file)
        .collect();
    let i = report.inspection.get_or_insert_with(Default::default);
    i.findings
        .retain(|f| !(redone.contains(&f.file) && is_sandbox_rule(&f.rule)));
    i.findings.extend(found);
    // the sandbox rules name their ruleset (`filia-sandbox@VERSION`) in
    // `RuleInfo::ruleset`; `rulesets` stays the list the inspection compares
    // on a rescan
    sort_and_list_rules(report);
}

/// The phase in the terminal summary.
pub fn print(report: &ScanReport) {
    let Some(p) = &report.sandbox else {
        return;
    };
    let n = p.files.len();
    eprintln!(
        "Sandbox (phase 5): {} selected ({})",
        plural(n, "file", "files"),
        p.selection
    );
    eprintln!("  {}", p.message);
    for f in p.files.iter().take(10) {
        eprintln!(
            "  • {}  {}{}{}",
            filia_inspect::visible(&report.files[f.file].path.to_string_lossy()),
            f.reason,
            if f.outcome.is_empty() || f.outcome == "opened" {
                String::new()
            } else {
                format!("  [{}]", f.outcome)
            },
            if f.android.is_empty() {
                String::new()
            } else {
                format!("  [phone: {}]", f.android)
            }
        );
    }
    if n > 10 {
        eprintln!("  … {} more in the result", n - 10);
    }
    if let Some(a) = &p.android {
        eprintln!(
            "  Android: {} of {} done, {}. {}",
            a.done,
            plural(a.total as usize, "file", "files"),
            a.status,
            a.message
        );
    }
}

#[cfg(test)]
mod tests {
    // the phone's tests run on Linux only (its types come from filia-sandbox)
    #![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
    use super::*;
    use filia_config::MinSeverity;
    use filia_core::Inspection;

    fn finding(file: FileId, rule: &str, severity: Severity) -> Finding {
        Finding {
            file,
            rule: rule.into(),
            severity,
            detail: String::new(),
            offset: None,
            evidence: None,
        }
    }

    /// A scan of a folder with these files (name, content).
    fn scan(files: &[(&str, &[u8])]) -> (tempfile::TempDir, ScanReport) {
        let dir = tempfile::tempdir().unwrap();
        for (name, data) in files {
            std::fs::write(dir.path().join(name), data).unwrap();
        }
        let r = filia_core::scan(
            &[dir.path().to_path_buf()],
            &filia_core::ScanOptions::default(),
        )
        .unwrap();
        (dir, r)
    }

    fn id(r: &ScanReport, name: &str) -> FileId {
        r.files
            .iter()
            .find(|f| f.path.file_name().is_some_and(|n| n == name))
            .unwrap()
            .id
    }

    fn names(r: &ScanReport, files: &[SandboxFile]) -> Vec<String> {
        files
            .iter()
            .map(|f| {
                r.files[f.file]
                    .path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    /// The signals of the rules of [`sample`], as the rule files have them.
    fn ctx(scope: filia_inspect::Scope) -> Context {
        let mut signals = HashMap::new();
        for (rule, sig) in [
            ("FM-012", "trailing:archive"),
            ("FM-060", "container:zip"),
            ("FM-066", "unpack:closed"),
            ("FM-023", "jpeg:truncated"),
        ] {
            signals.insert(rule.to_string(), vec![sig.to_string()]);
        }
        Context { scope, signals }
    }

    fn sample() -> (tempfile::TempDir, ScanReport) {
        let (d, mut r) = scan(&[
            ("a.jpg", b"jpeg with a shell command"),
            ("b.gif", b"gif with php"),
            ("c.png", b"png, appended archive"),
            ("d.txt", b"plain"),
            ("e.zip", b"PK\x03\x04 zip"),
            ("e-copy.zip", b"PK\x03\x04 zip"),
            ("f.pdf", b"%PDF-1.7 pdf"),
            ("g.jpg", b"truncated jpeg"),
            ("h.dat", b"\xff\xd8\xff a jpeg by content"),
        ]);
        let f = vec![
            finding(id(&r, "a.jpg"), "FM-040", Severity::High),
            finding(id(&r, "a.jpg"), "FM-023", Severity::Info),
            finding(id(&r, "b.gif"), "FM-043", Severity::Medium),
            finding(id(&r, "c.png"), "FM-012", Severity::Low),
            finding(id(&r, "e.zip"), "FM-060", Severity::Low),
            finding(id(&r, "e-copy.zip"), "FM-060", Severity::Low),
            finding(id(&r, "e-copy.zip"), "FM-066", Severity::Medium),
            finding(id(&r, "g.jpg"), "FM-023", Severity::Info),
            // a finding of an earlier sandbox run selects nothing
            finding(id(&r, "d.txt"), "FM-105", Severity::High),
        ];
        r.inspection = Some(Inspection {
            rulesets: Vec::new(),
            inspected: r.files.len() as u64,
            reused: 0,
            findings: f,
            rules: Vec::new(),
            coverage: Vec::new(),
            covered: Default::default(),
        });
        (d, r)
    }

    #[test]
    fn suspicious_by_severity_and_signals_most_severe_first() {
        let (_d, r) = sample();
        let s = Sandbox::default();
        let c = ctx(filia_inspect::Scope::Media);
        let (matched, files) = select(&r, &s, &c);
        // e.zip and e-copy.zip are identical: opened once
        assert_eq!(
            names(&r, &files),
            ["a.jpg", "b.gif", "e-copy.zip", "c.png"],
            "{files:?}"
        );
        assert_eq!(matched, 4);
        assert_eq!(files[0].reason, "FM-040 (high)");
        assert_eq!(files[2].reason, "FM-066 (medium)");
        // by its signal trailing:archive, at low severity
        assert_eq!(files[3].reason, "FM-012 (low)");

        let only_high = Sandbox {
            min_severity: MinSeverity::High,
            also_signals: Vec::new(),
            ..Sandbox::default()
        };
        assert_eq!(names(&r, &select(&r, &only_high, &c).1), ["a.jpg"]);
        let by_rule = Sandbox {
            min_severity: MinSeverity::High,
            also_signals: Vec::new(),
            also_rules: vec!["FM-04*".into()],
            ..Sandbox::default()
        };
        assert_eq!(names(&r, &select(&r, &by_rule, &c).1), ["a.jpg", "b.gif"]);
        let info = Sandbox {
            min_severity: MinSeverity::Info,
            ..Sandbox::default()
        };
        assert_eq!(select(&r, &info, &c).1.len(), 5);
    }

    #[test]
    fn containers_by_their_first_bytes_and_all_files() {
        let (_d, r) = sample();
        let c = ctx(filia_inspect::Scope::Media);
        let s = Sandbox {
            select: SandboxSelect::Containers,
            ..Sandbox::default()
        };
        let (_, files) = select(&r, &s, &c);
        assert_eq!(names(&r, &files), ["e-copy.zip", "f.pdf"]);
        assert_eq!(files[0].reason, "zip archive");
        assert_eq!(files[1].reason, "PDF");
        let all = Sandbox {
            select: SandboxSelect::All,
            ..Sandbox::default()
        };
        let (matched, files) = select(&r, &all, &c);
        assert_eq!(matched, 8, "one of the two identical zips");
        assert!(files.iter().all(|f| f.reason == "all files"));
    }

    #[test]
    fn in_scope_not_fully_inspected_and_flagged_first() {
        let (_d, r) = sample();
        let s = Sandbox {
            select: SandboxSelect::InScope,
            ..Sandbox::default()
        };
        let (_, files) = select(&r, &s, &ctx(filia_inspect::Scope::Media));
        assert_eq!(
            names(&r, &files),
            ["e-copy.zip", "a.jpg", "b.gif", "c.png", "g.jpg", "f.pdf"],
            "{files:?}"
        );
        assert_eq!(files[0].reason, "not fully inspected: FM-066 (medium)");
        assert_eq!(files[5].reason, "PDF");
        // by content: h.dat is a JPEG whatever its name says
        let (_, files) = select(&r, &s, &ctx(filia_inspect::Scope::Content));
        assert!(names(&r, &files).contains(&"h.dat".to_string()));
    }

    #[test]
    fn without_a_sandbox_the_selection_is_recorded_and_nothing_opened() {
        let (_d, mut r) = sample();
        let before = r.inspection.as_ref().unwrap().findings.len();
        run(
            &mut r,
            &Sandbox::default(),
            &ctx(filia_inspect::Scope::Media),
            Err("no container engine found".into()),
            &|_, _| {},
            &|_, _| {},
        );
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.status, "not-run");
        assert!(!p.ran());
        assert_eq!(p.select, "suspicious");
        assert!(
            p.message.contains("no container engine found"),
            "{}",
            p.message
        );
        assert!(p.message.contains("4 files were selected"), "{}", p.message);
        assert_eq!(p.files.len(), 4);
        assert_eq!(r.inspection.as_ref().unwrap().findings.len(), before);
    }

    /// Opens the first `limit` files and finds FM-105 in the first.
    struct Fake {
        limit: usize,
    }
    impl Runner for Fake {
        fn name(&self) -> String {
            "a fake".into()
        }
        fn run(
            &self,
            files: &[(FileId, PathBuf)],
            _: Option<Instant>,
            done: &(dyn Fn(&Opened) + Sync),
        ) -> Vec<Opened> {
            let mut out = Vec::new();
            for (i, (file, _)) in files.iter().take(self.limit).enumerate() {
                let o = Opened {
                    file: *file,
                    findings: if i == 0 {
                        vec![finding(*file, "FM-105", Severity::High)]
                    } else {
                        Vec::new()
                    },
                    errors: Vec::new(),
                    opened: true,
                    runs: Vec::new(),
                    artifacts: Vec::new(),
                };
                done(&o);
                out.push(o);
            }
            out
        }
    }

    #[test]
    fn a_runner_adds_its_findings_and_rules_to_the_result() {
        let (_d, mut r) = sample();
        let ticks = std::sync::Mutex::new(Vec::new());
        run(
            &mut r,
            &Sandbox::default(),
            &ctx(filia_inspect::Scope::Media),
            Ok(&Fake { limit: usize::MAX }),
            &|_, _| {},
            &|d, t| ticks.lock().unwrap().push((d, t)),
        );
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.status, "done");
        assert!(
            p.message.starts_with("Opened 4 of 4 files with a fake"),
            "{}",
            p.message
        );
        assert!(p.files.iter().all(|f| f.outcome == "opened"));
        assert_eq!(ticks.lock().unwrap().last(), Some(&(4, 4)));
        let i = r.inspection.as_ref().unwrap();
        assert!(
            i.findings
                .iter()
                .any(|f| f.rule == "FM-105" && f.file == p.files[0].file)
        );
        // the rule descriptions come from filia-sandbox, built on Linux only
        #[cfg(target_os = "linux")]
        {
            let rule = i.rules.iter().find(|x| x.id == "FM-105").unwrap();
            assert!(rule.ruleset.starts_with("filia-sandbox@"));
        }
        assert!(i.rulesets.is_empty(), "compared on a rescan: unchanged");
    }

    #[test]
    fn files_not_reached_in_the_time_budget_are_reported() {
        let (_d, mut r) = sample();
        let s = Sandbox {
            max_time: 8 * 3600,
            ..Sandbox::default()
        };
        run(
            &mut r,
            &s,
            &ctx(filia_inspect::Scope::Media),
            Ok(&Fake { limit: 1 }),
            &|_, _| {},
            &|_, _| {},
        );
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.status, "partial");
        assert!(p.ran());
        assert!(
            p.message
                .contains("3 files were not reached within sandbox.max_time = \"8h\""),
            "{}",
            p.message
        );
        let outcomes: Vec<&str> = p.files.iter().map(|f| f.outcome.as_str()).collect();
        assert_eq!(
            outcomes,
            ["opened", "not-reached", "not-reached", "not-reached"]
        );
    }

    /// The phone: opens `files` in the order given (recorded), each with an FM-105 finding, the
    /// first `limit`; `stop_after`: sets `stop` after that many and cuts the next run short.
    struct Phone<'a> {
        limit: usize,
        order: std::sync::Mutex<Vec<FileId>>,
        stop_after: Option<(usize, &'a std::sync::atomic::AtomicBool)>,
    }
    impl Runner for Phone<'_> {
        fn name(&self) -> String {
            "a phone".into()
        }
        fn android(&self) -> Android {
            Android::Ready
        }
        fn run(
            &self,
            files: &[(FileId, PathBuf)],
            _: Option<Instant>,
            done: &(dyn Fn(&Opened) + Sync),
        ) -> Vec<Opened> {
            let mut out = Vec::new();
            for (i, (file, _)) in files.iter().take(self.limit).enumerate() {
                self.order.lock().unwrap().push(*file);
                let cut = self.stop_after.is_some_and(|(n, _)| i == n);
                let o = Opened {
                    file: *file,
                    findings: if cut {
                        Vec::new()
                    } else {
                        vec![Finding {
                            detail: "sandbox (android): dns evil.example".into(),
                            ..finding(*file, "FM-105", Severity::High)
                        }]
                    },
                    errors: if cut {
                        vec!["android: interrupted".into()]
                    } else {
                        Vec::new()
                    },
                    opened: !cut,
                    runs: vec![filia_core::SandboxRun {
                        tool: "android".into(),
                        kind: "jpg".into(),
                        exit_code: Some(3),
                        timed_out: false,
                        limit: false,
                        ms: 35_000,
                        rules: vec!["FM-105".into()],
                        worst: Some(Severity::High),
                        syscalls: 0,
                        extracted: 0,
                    }],
                    artifacts: Vec::new(),
                };
                done(&o);
                out.push(o);
                if let Some((n, stop)) = self.stop_after
                    && i + 1 == n
                {
                    stop.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                if cut {
                    break;
                }
            }
            out
        }
    }

    fn phone(limit: usize) -> Phone<'static> {
        Phone {
            limit,
            order: Default::default(),
            stop_after: None,
        }
    }

    fn name_of(r: &ScanReport, id: FileId) -> String {
        r.files[id]
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    /// The rest of phase 5 (selection "suspicious") with the phone selected and ready.
    fn with_phone_pending() -> (tempfile::TempDir, ScanReport) {
        let (d, mut r) = sample();
        let c = ctx(filia_inspect::Scope::Media);
        run(
            &mut r,
            &Sandbox::default(),
            &c,
            Ok(&Fake { limit: usize::MAX }),
            &|_, _| {},
            &|_, _| {},
        );
        mark_android(&mut r, &c, &Android::Ready, None);
        (d, r)
    }

    // the phone's types come from filia-sandbox, built on Linux only
    #[cfg(target_os = "linux")]
    #[test]
    fn the_phone_gets_every_file_in_scope_after_the_rest() {
        let (_d, r) = with_phone_pending();
        let p = r.sandbox.as_ref().unwrap();
        let a = p.android.as_ref().unwrap();
        assert_eq!(a.status, "pending");
        // every photo, PDF and zip in scope, not only the four the selection picked; one of the
        // identical zips; not the text file, not h.dat (the phone goes by the name)
        let mut phone: Vec<String> = p
            .files
            .iter()
            .filter(|f| f.android == "pending")
            .map(|f| name_of(&r, f.file))
            .collect();
        phone.sort();
        assert_eq!(phone.len(), 6, "{phone:?}");
        for n in ["a.jpg", "b.gif", "c.png", "f.pdf", "g.jpg"] {
            assert!(phone.contains(&n.to_string()), "{n} in {phone:?}");
        }
        assert_eq!(a.total, 6);
        assert_eq!(a.done, 0);
        // added for the phone: in the record, not opened by the rest
        let f = p
            .files
            .iter()
            .find(|f| name_of(&r, f.file) == "f.pdf")
            .unwrap();
        assert_eq!(f.reason, "for the phone: every file in scope");
        assert!(f.outcome.is_empty());
        // the rest opened its four and nothing ran on the phone yet
        assert_eq!(p.status, "done");
        assert!(
            p.files
                .iter()
                .all(|f| f.runs.iter().all(|x| x.tool != "android"))
        );
    }

    // the phone's types come from filia-sandbox, built on Linux only
    #[cfg(target_os = "linux")]
    #[test]
    fn the_phone_opens_the_files_with_findings_first_then_by_type() {
        let (_d, mut r) = with_phone_pending();
        let ph = phone(usize::MAX);
        let steps = std::sync::Mutex::new(Vec::new());
        let stop = std::sync::atomic::AtomicBool::new(false);
        let end = run_android(&mut r, Ok(&ph), None, &stop, &mut |st| {
            let a = st.phase.android.as_ref().unwrap();
            steps
                .lock()
                .unwrap()
                .push((st.file, a.done, st.findings.len(), st.rules.len()));
        });
        assert_eq!(end, AndroidEnd::Done);
        let order: Vec<String> = ph
            .order
            .lock()
            .unwrap()
            .iter()
            .map(|&id| name_of(&r, id))
            .collect();
        // a.jpg (high), the zip and b.gif (medium: the container first), c.png (low),
        // g.jpg (info), then f.pdf without a finding
        assert_eq!(
            order,
            ["a.jpg", "e-copy.zip", "b.gif", "c.png", "g.jpg", "f.pdf"],
            "{order:?}"
        );
        // one step per file, the count growing, each with its findings and the rules
        let steps = steps.into_inner().unwrap();
        assert_eq!(steps.len(), 6);
        assert!(
            steps
                .iter()
                .enumerate()
                .all(|(i, s)| s.1 == i as u64 + 1 && s.2 == 1 && s.3 > 0)
        );
        let p = r.sandbox.as_ref().unwrap();
        let a = p.android.as_ref().unwrap();
        assert_eq!((a.status.as_str(), a.done, a.total), ("done", 6, 6));
        assert!(
            p.files
                .iter()
                .filter(|f| !f.android.is_empty())
                .all(|f| f.android == "done"
                    && f.runs.iter().any(|x| x.tool == "android")
                    && f.outcome == "opened")
        );
        let i = r.inspection.as_ref().unwrap();
        assert_eq!(
            i.findings
                .iter()
                .filter(|f| is_android_finding(&f.rule, &f.detail))
                .count(),
            6
        );
        // the Linux VMs' finding of a.jpg stays
        assert!(
            i.findings
                .iter()
                .any(|f| f.rule == "FM-105" && !is_android_finding(&f.rule, &f.detail))
        );
        // a second run opens nothing and changes nothing
        let again = phone(usize::MAX);
        assert_eq!(
            run_android(&mut r, Ok(&again), None, &stop, &mut |_| {}),
            AndroidEnd::Done
        );
        assert!(again.order.lock().unwrap().is_empty());
    }

    // the phone's types come from filia-sandbox, built on Linux only
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stop_keeps_the_cut_file_pending_and_a_budget_pauses() {
        let (_d, mut r) = with_phone_pending();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let ph = Phone {
            limit: usize::MAX,
            order: Default::default(),
            stop_after: Some((2, &stop)),
        };
        let mut steps = 0;
        let end = run_android(&mut r, Ok(&ph), None, &stop, &mut |_| steps += 1);
        assert_eq!(end, AndroidEnd::Stopped);
        assert_eq!(steps, 2, "the cut third file is not a result");
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.android_done(), 2);
        assert_eq!(p.android_pending(), 4);
        let a = p.android.as_ref().unwrap();
        assert_eq!(a.status, "paused");
        assert!(a.message.contains("filia scan --resume"), "{}", a.message);
        assert!(p.android_open());
        // resumed: the four left, none of the first two again
        let stop2 = std::sync::atomic::AtomicBool::new(false);
        let rest = phone(1);
        let end = run_android(&mut r, Ok(&rest), Some(Instant::now()), &stop2, &mut |_| {});
        assert_eq!(end, AndroidEnd::Budget, "one file, then out of time");
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.android_done(), 3);
        assert!(
            p.android
                .as_ref()
                .unwrap()
                .message
                .contains("android_max_time")
        );
        let last = phone(usize::MAX);
        assert_eq!(
            run_android(&mut r, Ok(&last), None, &stop2, &mut |_| {}),
            AndroidEnd::Done
        );
        assert_eq!(last.order.lock().unwrap().len(), 3);
        // the phone cannot start: paused, nothing lost
        let (_d, mut r) = with_phone_pending();
        let end = run_android(
            &mut r,
            Err("not activated".into()),
            None,
            &stop2,
            &mut |_| {},
        );
        assert_eq!(end, AndroidEnd::NotRun);
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.android.as_ref().unwrap().status, "paused");
        assert_eq!(p.android_pending(), 6);
    }

    /// Several phones at once (the scheduler may run N Android runs): their results arrive from
    /// several threads at the same time; each file is recorded once, the count never skips.
    struct Phones;
    impl Runner for Phones {
        fn name(&self) -> String {
            "three phones".into()
        }
        fn run(
            &self,
            files: &[(FileId, PathBuf)],
            _: Option<Instant>,
            done: &(dyn Fn(&Opened) + Sync),
        ) -> Vec<Opened> {
            std::thread::scope(|s| {
                for chunk in files.chunks(2) {
                    s.spawn(move || {
                        for (file, _) in chunk {
                            done(&Opened {
                                file: *file,
                                findings: vec![Finding {
                                    detail: "sandbox (android): dns evil.example".into(),
                                    ..finding(*file, "FM-105", Severity::High)
                                }],
                                opened: true,
                                ..Default::default()
                            });
                        }
                    });
                }
            });
            Vec::new()
        }
    }

    // the phone's types come from filia-sandbox, built on Linux only
    #[cfg(target_os = "linux")]
    #[test]
    fn results_of_phones_in_parallel_are_recorded_one_at_a_time() {
        let (_d, mut r) = with_phone_pending();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut seen = Vec::new();
        let end = run_android(&mut r, Ok(&Phones), None, &stop, &mut |st| {
            seen.push(st.phase.android.as_ref().unwrap().done);
        });
        assert_eq!(end, AndroidEnd::Done);
        assert_eq!(seen, [1, 2, 3, 4, 5, 6]);
        let i = r.inspection.as_ref().unwrap();
        assert_eq!(
            i.findings
                .iter()
                .filter(|f| is_android_finding(&f.rule, &f.detail))
                .count(),
            6
        );
    }

    // the phone's types come from filia-sandbox, built on Linux only
    #[cfg(target_os = "linux")]
    #[test]
    fn android_selected_but_not_ready_is_a_finding_per_file() {
        let (_d, mut r) = sample();
        let c = ctx(filia_inspect::Scope::Media);
        run(
            &mut r,
            &Sandbox::default(),
            &c,
            Ok(&Fake { limit: usize::MAX }),
            &|_, _| {},
            &|_, _| {},
        );
        mark_android(&mut r, &c, &Android::Problem("not activated".into()), None);
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.android.as_ref().unwrap().status, "not-run");
        assert!(!p.android_open());
        let notes: Vec<&Finding> = r
            .inspection
            .iter()
            .flat_map(|i| &i.findings)
            .filter(|f| f.rule == "FM-108" && f.severity == Severity::Medium)
            .collect();
        assert_eq!(notes.len(), 6, "never silence: {notes:?}");
        assert!(notes[0].detail.contains("not activated"));
        // not selected: nothing changes
        let (_d, mut r) = sample();
        run(
            &mut r,
            &Sandbox::default(),
            &c,
            Ok(&Fake { limit: usize::MAX }),
            &|_, _| {},
            &|_, _| {},
        );
        mark_android(&mut r, &c, &Android::NotSelected, None);
        assert!(r.sandbox.as_ref().unwrap().android.is_none());
    }

    // the phone's types come from filia-sandbox, built on Linux only
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rescan_takes_over_what_the_phone_already_opened() {
        let (_d, mut old) = with_phone_pending();
        let stop = std::sync::atomic::AtomicBool::new(false);
        // the phone opened two of six before it was stopped
        run_android(
            &mut old,
            Ok(&phone(2)),
            Some(Instant::now() + Duration::from_secs(3600)),
            &stop,
            &mut |_| {},
        );
        assert_eq!(old.sandbox.as_ref().unwrap().android_done(), 2);
        // the same files, unchanged
        let mut new = old.clone();
        for f in &mut new.files {
            f.change = Some(filia_core::Change::Unchanged);
        }
        new.sandbox = None;
        new.inspection
            .as_mut()
            .unwrap()
            .findings
            .retain(|f| !is_sandbox_rule(&f.rule));
        let c = ctx(filia_inspect::Scope::Media);
        run(
            &mut new,
            &Sandbox::default(),
            &c,
            Ok(&Fake { limit: usize::MAX }),
            &|_, _| {},
            &|_, _| {},
        );
        mark_android(&mut new, &c, &Android::Ready, Some(&old));
        let p = new.sandbox.as_ref().unwrap();
        let a = p.android.as_ref().unwrap();
        assert_eq!((a.reused, a.done, a.total), (2, 2, 6));
        assert_eq!(p.android_pending(), 4);
        assert!(a.message.contains("taken over"), "{}", a.message);
        let taken = new
            .inspection
            .iter()
            .flat_map(|i| &i.findings)
            .filter(|f| is_android_finding(&f.rule, &f.detail))
            .count();
        assert_eq!(taken, 2);
        // the rest: only the four
        let rest = phone(usize::MAX);
        run_android(&mut new, Ok(&rest), None, &stop, &mut |_| {});
        assert_eq!(rest.order.lock().unwrap().len(), 4);
        // a changed file is opened again
        let mut changed = old.clone();
        for f in &mut changed.files {
            f.change = Some(filia_core::Change::Modified);
            f.full_digest = None;
        }
        changed.sandbox = None;
        run(
            &mut changed,
            &Sandbox::default(),
            &c,
            Ok(&Fake { limit: usize::MAX }),
            &|_, _| {},
            &|_, _| {},
        );
        mark_android(&mut changed, &c, &Android::Ready, Some(&old));
        assert_eq!(
            changed
                .sandbox
                .as_ref()
                .unwrap()
                .android
                .as_ref()
                .unwrap()
                .reused,
            0
        );
    }

    #[test]
    fn sandbox_ids_are_not_used_by_the_bundled_rules() {
        let rules = filia_inspect::Ruleset::load(&[]).unwrap();
        for r in &rules.rules {
            assert!(
                !is_sandbox_rule(&r.info.id),
                "{} is a sandbox id",
                r.info.id
            );
        }
    }

    #[test]
    fn container_kinds() {
        assert_eq!(container_kind(b"PK\x03\x04"), Some("zip archive"));
        assert_eq!(container_kind(b"Rar!\x1a\x07\x01"), Some("RAR archive"));
        assert_eq!(container_kind(b"junk %PDF-1.4"), Some("PDF"));
        assert_eq!(container_kind(b"\xff\xd8\xff"), None);
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(container_kind(&tar), Some("tar archive"));
    }
}
