//! Phase 5 of a scan: the sandbox, after the static scan (`[sandbox]` in the
//! configuration). It selects the files to open with the real programs in
//! throw-away VMs or containers, hands them to a [`Runner`], and records the
//! outcome in the result (`ScanReport::sandbox`).
//!
//! The runner is the sandbox add-on (`filia-sandbox`, [`crate::sandbox::AddOn`]).
//! When it cannot run here (no engine, image or VM runtime), the phase still
//! records the selection, says why, and opens nothing.

use filia_config::{Sandbox, SandboxSelect};
use filia_core::{
    FileId, Finding, MatchKind, RuleInfo, SandboxFile, SandboxPhase, ScanReport, Severity,
};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

/// Opens files in the sandbox. One call per scan, with every selected file.
pub trait Runner {
    /// What runs the files, e.g. "podman, kata" (for the message).
    fn name(&self) -> String;
    /// Opens `files` and returns what was seen, as findings of those files.
    fn run(&self, report: &ScanReport, files: &[SandboxFile]) -> anyhow::Result<Vec<Finding>>;
    /// The rule set of its findings: (name, `name@version`).
    fn ruleset(&self) -> Option<(String, String)> {
        None
    }
    /// Why it cannot run here (no engine, runtime or image), if so.
    fn unavailable(&self) -> Option<&str> {
        None
    }
    /// Descriptions of the rules of `found`.
    fn rules(&self, _found: &[Finding]) -> Vec<RuleInfo> {
        Vec::new()
    }
}

/// A runner that could not be set up: the phase records why.
struct Unavailable(String);

impl Runner for Unavailable {
    fn name(&self) -> String {
        "the sandbox".into()
    }
    fn run(&self, _: &ScanReport, _: &[SandboxFile]) -> anyhow::Result<Vec<Finding>> {
        anyhow::bail!("{}", self.0)
    }
    fn unavailable(&self) -> Option<&str> {
        Some(&self.0)
    }
}

/// The sandbox add-on (`filia-sandbox`), set up from `[sandbox]`.
#[cfg(target_os = "linux")]
pub fn runner(settings: &Sandbox) -> Option<Box<dyn Runner>> {
    Some(match crate::sandbox::AddOn::from_config(settings) {
        Ok(a) => Box::new(a),
        Err(e) => Box::new(Unavailable(format!("{e:#}"))),
    })
}

/// Outside Linux: the selection is recorded, nothing is opened.
#[cfg(not(target_os = "linux"))]
pub fn runner(_settings: &Sandbox) -> Option<Box<dyn Runner>> {
    Some(Box::new(Unavailable(
        crate::sandbox::LINUX_ONLY.to_string(),
    )))
}

/// Name of the sandbox's rule set (`filia_sandbox::RULESET`).
const SANDBOX_RULESET: &str = "filia-sandbox";

/// Findings of the sandbox itself, which never make a file suspicious.
fn from_sandbox(f: &Finding, report: &ScanReport) -> bool {
    report.inspection.as_ref().is_some_and(|i| {
        i.rules
            .iter()
            .any(|r| r.id == f.rule && r.ruleset.starts_with(SANDBOX_RULESET))
    })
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

/// The files for the sandbox, in order (most severe first for
/// `suspicious`, else by path), and how many matched before `max_files`.
/// Hardlinks and identical copies of a selected file are left out: the
/// content is opened once.
pub fn select(report: &ScanReport, s: &Sandbox) -> (u64, Vec<SandboxFile>) {
    // the first member of each group of identical files stands for the others
    let mut copy_of: HashMap<FileId, FileId> = HashMap::new();
    for g in report.groups_of(MatchKind::Full) {
        if let Some((&first, rest)) = g.members.split_first() {
            for &m in rest {
                copy_of.insert(m, first);
            }
        }
    }
    let candidates = report
        .files
        .iter()
        .filter(|f| f.hardlink_of.is_none() && f.size > 0);
    let mut picked: Vec<(Option<Severity>, FileId, String)> = match s.select {
        SandboxSelect::Suspicious => {
            let min = s.min_severity.severity();
            let mut best: HashMap<FileId, &Finding> = HashMap::new();
            for f in report.inspection.iter().flat_map(|i| &i.findings) {
                if from_sandbox(f, report) {
                    continue;
                }
                if f.severity >= min || s.matches_rule(&f.rule) {
                    let e = best.entry(f.file).or_insert(f);
                    if f.severity > e.severity {
                        *e = f;
                    }
                }
            }
            best.into_iter()
                .filter(|(id, _)| report.files[*id].size > 0)
                .map(|(id, f)| {
                    (
                        Some(f.severity),
                        id,
                        format!("{} ({})", f.rule, f.severity.as_str()),
                    )
                })
                .collect()
        }
        SandboxSelect::Containers => candidates
            .filter_map(|f| sniff(&f.path).map(|k| (None, f.id, k.to_string())))
            .collect(),
        SandboxSelect::All => candidates
            .map(|f| (None, f.id, "all files".to_string()))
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
    if s.max_files > 0 {
        picked.truncate(usize::try_from(s.max_files).unwrap_or(usize::MAX));
    }
    let files = picked
        .into_iter()
        .map(|(_, file, reason)| SandboxFile { file, reason })
        .collect();
    (matched, files)
}

/// Runs phase 5 on `report` (when `[sandbox] enabled`) and stores the
/// outcome in it. Never fails the scan: a failing runner is recorded.
pub fn run(report: &mut ScanReport, s: &Sandbox, runner: Option<&dyn Runner>) {
    let (matched, files) = select(report, s);
    let n = files.len();
    let files_word = if n == 1 { "file" } else { "files" };
    let (status, message) = match runner {
        None => (
            "not-available",
            format!(
                "The sandbox runner is not part of this build of FILia: nothing was opened. \
                 {n} {files_word} would be sent to it."
            ),
        ),
        Some(r) if r.unavailable().is_some() => (
            "not-available",
            format!(
                "The sandbox cannot run here, nothing was opened: {}. {n} {files_word} would be sent to it.",
                r.unavailable().unwrap_or_default()
            ),
        ),
        Some(_) if n == 0 => ("done", "No file matched the selection.".to_string()),
        Some(r) => match r.run(report, &files) {
            Ok(found) => {
                let k = found.len();
                let ruleset = r.ruleset();
                let rules = r.rules(&found);
                let rerun: HashSet<FileId> = files.iter().map(|f| f.file).collect();
                let i = report.inspection.get_or_insert_with(Default::default);
                {
                    // a rerun replaces the sandbox findings of its files
                    if let Some((name, full)) = &ruleset {
                        let old: HashSet<String> = i
                            .rules
                            .iter()
                            .filter(|x| x.ruleset.starts_with(name.as_str()))
                            .map(|x| x.id.clone())
                            .collect();
                        i.findings
                            .retain(|f| !(rerun.contains(&f.file) && old.contains(&f.rule)));
                        let kept: HashSet<String> = i
                            .findings
                            .iter()
                            .filter(|f| old.contains(&f.rule))
                            .map(|f| f.rule.clone())
                            .collect();
                        i.rules.retain(|x| {
                            !x.ruleset.starts_with(name.as_str()) || kept.contains(&x.id)
                        });
                        for x in rules {
                            if !i.rules.iter().any(|y| y.id == x.id) {
                                i.rules.push(x);
                            }
                        }
                        i.rulesets.retain(|x| !x.starts_with(name.as_str()));
                        i.rulesets.push(full.clone());
                    }
                    i.findings.extend(found);
                    i.findings.sort_by(|a, b| {
                        b.severity
                            .cmp(&a.severity)
                            .then(a.file.cmp(&b.file))
                            .then(a.rule.cmp(&b.rule))
                    });
                }
                (
                    "done",
                    format!("Opened {n} {files_word} with {}: {k} findings.", r.name()),
                )
            }
            Err(e) => ("failed", format!("The sandbox failed: {e:#}")),
        },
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

/// The phase in the terminal summary.
pub fn print(report: &ScanReport) {
    let Some(p) = &report.sandbox else {
        return;
    };
    let n = p.files.len();
    eprintln!(
        "Sandbox (phase 5): {n} {} selected ({}){}",
        if n == 1 { "file" } else { "files" },
        p.selection,
        if p.matched > n as u64 {
            format!(", {} matched, limited by sandbox.max_files", p.matched)
        } else {
            String::new()
        }
    );
    eprintln!("  {}", p.message);
    for f in p.files.iter().take(10) {
        eprintln!(
            "  • {}  {}",
            filia_inspect::visible(&report.files[f.file].path.to_string_lossy()),
            f.reason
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
        ]);
        let f = vec![
            finding(id(&r, "a.jpg"), "FM-040", Severity::High),
            finding(id(&r, "a.jpg"), "FM-023", Severity::Info),
            finding(id(&r, "b.gif"), "FM-043", Severity::Medium),
            finding(id(&r, "c.png"), "FM-012", Severity::Medium),
            finding(id(&r, "e.zip"), "FM-060", Severity::Low),
            finding(id(&r, "e-copy.zip"), "FM-060", Severity::Low),
            finding(id(&r, "g.jpg"), "FM-023", Severity::Info),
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
    fn suspicious_by_severity_and_rules_most_severe_first() {
        let (_d, r) = sample();
        let s = Sandbox::default();
        let (matched, files) = select(&r, &s);
        // e.zip and e-copy.zip are identical: opened once
        assert_eq!(
            names(&r, &files),
            ["a.jpg", "b.gif", "c.png", "e-copy.zip"],
            "{files:?}"
        );
        assert_eq!(matched, 4);
        assert_eq!(files[0].reason, "FM-040 (high)");
        assert_eq!(files[3].reason, "FM-060 (low)");

        let only_high = Sandbox {
            min_severity: MinSeverity::High,
            also_rules: Vec::new(),
            ..Sandbox::default()
        };
        assert_eq!(names(&r, &select(&r, &only_high).1), ["a.jpg"]);
        let info = Sandbox {
            min_severity: MinSeverity::Info,
            ..Sandbox::default()
        };
        assert_eq!(select(&r, &info).1.len(), 5);
    }

    #[test]
    fn max_files_keeps_the_most_severe() {
        let (_d, r) = sample();
        let s = Sandbox {
            max_files: 2,
            ..Sandbox::default()
        };
        let (matched, files) = select(&r, &s);
        assert_eq!(matched, 4);
        assert_eq!(names(&r, &files), ["a.jpg", "b.gif"]);
    }

    #[test]
    fn containers_by_their_first_bytes_and_all_files() {
        let (_d, r) = sample();
        let c = Sandbox {
            select: SandboxSelect::Containers,
            ..Sandbox::default()
        };
        let (_, files) = select(&r, &c);
        assert_eq!(names(&r, &files), ["e-copy.zip", "f.pdf"]);
        assert_eq!(files[0].reason, "zip archive");
        assert_eq!(files[1].reason, "PDF");
        let all = Sandbox {
            select: SandboxSelect::All,
            ..Sandbox::default()
        };
        let (matched, files) = select(&r, &all);
        assert_eq!(matched, 7, "one of the two identical zips");
        assert!(files.iter().all(|f| f.reason == "all files"));
    }

    #[test]
    fn without_a_runner_the_selection_is_recorded_and_nothing_opened() {
        let (_d, mut r) = sample();
        let before = r.inspection.as_ref().unwrap().findings.len();
        run(&mut r, &Sandbox::default(), None);
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.status, "not-available");
        assert_eq!(p.select, "suspicious");
        assert!(p.message.contains("nothing was opened"), "{}", p.message);
        assert!(p.message.contains("4 files would be sent"), "{}", p.message);
        assert_eq!(p.files.len(), 4);
        assert_eq!(r.inspection.as_ref().unwrap().findings.len(), before);
    }

    struct Fake;
    impl Runner for Fake {
        fn name(&self) -> String {
            "a fake".into()
        }
        fn run(&self, _: &ScanReport, files: &[SandboxFile]) -> anyhow::Result<Vec<Finding>> {
            Ok(vec![finding(files[0].file, "FM-104", Severity::High)])
        }
    }

    #[test]
    fn a_runner_adds_its_findings_to_the_result() {
        let (_d, mut r) = sample();
        run(&mut r, &Sandbox::default(), Some(&Fake));
        let p = r.sandbox.as_ref().unwrap();
        assert_eq!(p.status, "done");
        assert_eq!(p.message, "Opened 4 files with a fake: 1 findings.");
        let f = &r.inspection.as_ref().unwrap().findings;
        assert!(f.iter().any(|f| f.rule == "FM-104"));
        assert_eq!(f[0].severity, Severity::High);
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
