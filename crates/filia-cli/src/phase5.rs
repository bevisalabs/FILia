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
    /// Pictures made of it (PNG, drawn on the host), by name.
    pub artifacts: Vec<(String, Vec<u8>)>,
}

/// Opens files in the sandbox. One call per scan, with every selected file.
pub trait Runner {
    /// What runs the files, e.g. "docker, runtime kata" (for the message).
    fn name(&self) -> String;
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
    let mut copy_of: HashMap<FileId, FileId> = HashMap::new();
    for g in report.groups_of(MatchKind::Full) {
        if let Some((&first, rest)) = g.members.split_first() {
            for &m in rest {
                copy_of.insert(m, first);
            }
        }
    }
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
        })
        .collect();
    (matched, files)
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
                    f.artifacts = o
                        .artifacts
                        .iter()
                        .map(|(name, png)| filia_core::SandboxArtifact {
                            name: name.clone(),
                            path: String::new(),
                            bytes: png.clone(),
                        })
                        .collect();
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
    // the sandbox rules name their ruleset (`filia-sandbox@VERSION`) in
    // `RuleInfo::ruleset`; `rulesets` stays the list the inspection compares
    // on a rescan
    i.rules.retain(|x| !is_sandbox_rule(&x.id));
    i.rules.extend(sandbox_rule_infos(&sandbox));
    i.rules
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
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
            "  • {}  {}{}",
            filia_inspect::visible(&report.files[f.file].path.to_string_lossy()),
            f.reason,
            if f.outcome.is_empty() || f.outcome == "opened" {
                String::new()
            } else {
                format!("  [{}]", f.outcome)
            }
        );
    }
    if n > 10 {
        eprintln!("  … {} more in the result", n - 10);
    }
}

#[cfg(test)]
mod tests {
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
