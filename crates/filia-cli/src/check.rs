//! `filia scan FILE` (formerly `filia check FILE`): one file through the whole investigation tree, with
//! one row per engine (name checks, content type and structure, bitstream,
//! YARA, models, the sandbox with each of its programs and what the runs left
//! behind). The same code runs a file uploaded to the page of `filia serve`
//! ([`CliChecker`]).
//!
//! The result is a normal result with one file plus the engine overview
//! (`ScanReport::check`), so every view of a scan works on it. An engine that
//! did not run (not installed, not available, off, not for this type,
//! planned) is shown as such and never counted as clean; a quiet sandbox
//! never lowers a static finding.

use crate::config::{self, ConfigArgs, Effective};
use crate::phase5;
use anyhow::{Context, Result, bail};
use filia_config::{Config, SandboxSelect};
use filia_core::{
    CheckSummary, EngineCounts, EngineRow, EngineState, FileId, Finding, Progress, ScanReport,
    Severity,
};
use filia_inspect::Ruleset;
use filia_web::{CheckHost, CheckJob, CheckLive, Checker, HostEngine};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

#[derive(clap::Args)]
pub struct CheckArgs {
    /// The file to check (it is read where it lies, never changed).
    file: PathBuf,
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Also show the check in the browser: its engines live, then the result
    /// (a local page; Ctrl+C stops it). More files can be checked there.
    #[arg(long)]
    serve: bool,
    /// Print the result as JSON (the whole result, with the engine overview
    /// in "check") instead of the table.
    #[arg(long)]
    json: bool,
    /// Write the result to this .filia (or .json) file.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Do not open the file in the sandbox, even if it is available.
    #[arg(long)]
    no_sandbox: bool,
    /// Overwrite an existing result file.
    #[arg(long)]
    force: bool,
}

/// The static rows, in the order shown.
const STATIC: [(&str, &str); 6] = [
    ("names", "Name checks"),
    ("structure", "Content type and structure"),
    ("bitstream", "Bitstream checks"),
    ("yara", "YARA"),
    ("models", "Models (M1 names, M3 structure)"),
    ("clamav", "ClamAV"),
];

/// Content types whose coded data the bitstream checks decode (FM-090…092)
/// or whose samples they count (FM-140…143).
const BITSTREAM_TYPES: &[&str] = &["jpeg", "png", "mp4", "mov", "3gp", "wav", "rf64", "aiff"];

/// Which engine a rule belongs to.
pub fn engine_of(rule: &str) -> &'static str {
    if rule.starts_with("FN-") {
        return "names";
    }
    match rule.strip_prefix("FM-").and_then(|n| n.parse::<u32>().ok()) {
        Some(80..=89) => "yara",
        Some(90..=99 | 140..=143) => "bitstream",
        Some(100..=119) => "sandbox",
        _ => "structure",
    }
}

/// The observers of the sandbox runs and the sandbox rules they cover.
const OBSERVERS: [(&str, &str, &[&str], &str); 4] = [
    (
        "network",
        "Network",
        &["FM-105"],
        "no network use (containers: none in the system-call trace; VMs: nothing at the sink)",
    ),
    (
        "files",
        "File-system writes",
        &["FM-100", "FM-101", "FM-102", "FM-103"],
        "nothing written or linked outside the target folder; canary files unchanged",
    ),
    (
        "processes",
        "Programs and system calls",
        &["FM-104", "FM-110", "FM-111", "FM-112"],
        "no other program started, no system call only an escape needs, no guest kernel fault, no sensitive file read",
    ),
    (
        "trace",
        "Trace integrity",
        &["FM-108", "FM-113", "FM-114"],
        "a trace came back from every run; nothing harmless files of the type never cause",
    ),
];

/// YARA on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YaraState {
    /// Rule sets loaded (their names).
    Loaded(Vec<String>),
    NotInstalled,
    NotInBuild,
}

impl YaraState {
    pub fn of(rules: &Ruleset) -> Self {
        match &rules.yara {
            Some(y) => Self::Loaded(y.names.clone()),
            None if !filia_inspect::yara::AVAILABLE => Self::NotInBuild,
            None => Self::NotInstalled,
        }
    }
}

/// The sandbox for this check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxState {
    /// Not asked for.
    Off,
    /// Asked for, but it cannot run here (why).
    Unavailable(String),
    /// It ran (phase 5 is in the result).
    Ran,
}

/// What a set of rules covers, e.g. "FN-001 … FN-131 · 72 rules".
fn span(rules: &Ruleset, engine: &str) -> String {
    let ids: Vec<&str> = rules
        .rules
        .iter()
        .map(|r| r.info.id.as_str())
        .filter(|id| engine_of(id) == engine)
        .collect();
    match (ids.iter().min(), ids.iter().max()) {
        (Some(a), Some(b)) => format!("{a} … {b} · {} rules", ids.len()),
        _ => String::new(),
    }
}

fn version_of(rules: &Ruleset, engine: &str) -> Option<String> {
    rules
        .rules
        .iter()
        .find(|r| engine_of(&r.info.id) == engine)
        .map(|r| r.info.ruleset.clone())
}

/// Fills a row from the findings of its engine.
fn with_findings(mut row: EngineRow, found: &[&Finding]) -> EngineRow {
    let mut f: Vec<&&Finding> = found.iter().collect();
    f.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule.cmp(&b.rule)));
    for x in &f {
        if !row.rules.contains(&x.rule) {
            row.rules.push(x.rule.clone());
        }
    }
    row.findings = f.len() as u64;
    row.worst = f.first().map(|x| x.severity);
    if !f.is_empty() && row.state == EngineState::Clean {
        row.state = EngineState::Findings;
    }
    row
}

/// The engine rows of a check of `file` in `report` (after the inspection
/// and, if it ran, phase 5).
pub fn engines(
    report: &ScanReport,
    file: FileId,
    rules: &Ruleset,
    yara: &YaraState,
    sandbox: &SandboxState,
) -> Vec<EngineRow> {
    let ins = report.inspection.as_ref();
    let found: Vec<&Finding> = ins
        .map(|i| i.findings.iter().filter(|f| f.file == file).collect())
        .unwrap_or_default();
    let of = |engine: &str| -> Vec<&Finding> {
        found
            .iter()
            .copied()
            .filter(|f| engine_of(&f.rule) == engine)
            .collect()
    };
    let coverage = ins.and_then(|i| i.coverage.iter().find(|c| c.file == file));
    let content = coverage.and_then(|c| c.coverage.content.clone());
    let unread = coverage.is_none_or(|c| c.coverage.level == filia_core::CoverageLevel::None);
    let reasons = coverage
        .map(|c| c.coverage.reasons.join("; "))
        .unwrap_or_else(|| "the inspection did not run".into());
    let mut rows = Vec::new();
    let st = "static";

    // name checks: always
    let mut r =
        EngineRow::new("names", st, STATIC[0].1, EngineState::Clean).detail(span(rules, "names"));
    r.version = version_of(rules, "names");
    rows.push(with_findings(r, &of("names")));

    // content type and structure
    let mut r = EngineRow::new(
        "structure",
        st,
        STATIC[1].1,
        if unread {
            EngineState::NotChecked
        } else {
            EngineState::Clean
        },
    )
    .detail(span(rules, "structure"));
    r.version = version_of(rules, "structure");
    r.note = if unread {
        format!("not checked: {reasons}")
    } else {
        let mut n = format!(
            "read as {}",
            content.as_deref().unwrap_or("an unknown type")
        );
        if let Some(c) = coverage.filter(|c| c.coverage.inside > 0) {
            n.push_str(&format!(", {} files inside checked", c.coverage.inside));
        }
        if coverage.is_some_and(|c| c.coverage.level == filia_core::CoverageLevel::Partial) {
            n.push_str(&format!("; checked only in part: {reasons}"));
        }
        n
    };
    rows.push(with_findings(r, &of("structure")));

    // bitstream: coded image and video data
    let bits = of("bitstream");
    let applies = content
        .as_deref()
        .is_some_and(|t| BITSTREAM_TYPES.contains(&t));
    let mut r = EngineRow::new(
        "bitstream",
        st,
        STATIC[2].1,
        if unread {
            EngineState::NotChecked
        } else if applies || !bits.is_empty() {
            EngineState::Clean
        } else {
            EngineState::NotApplicable
        },
    )
    .detail(span(rules, "bitstream"));
    r.version = version_of(rules, "bitstream");
    r.note = match r.state {
        EngineState::NotApplicable => format!(
            "not for this type ({}): JPEG, PNG, MP4/MOV video and WAV/AIFF samples only",
            content.as_deref().unwrap_or("unknown")
        ),
        EngineState::NotChecked => format!("not checked: {reasons}"),
        _ => "coding tables and coded data decode as their format says".into(),
    };
    rows.push(with_findings(r, &bits));

    // YARA: optional rule sets of the user
    let r = match yara {
        YaraState::Loaded(names) => with_findings(
            EngineRow::new(
                "yara",
                st,
                STATIC[3].1,
                if unread {
                    EngineState::NotChecked
                } else {
                    EngineState::Clean
                },
            )
            .detail(names.join(", "))
            .note(if unread {
                format!("not checked: {reasons}")
            } else {
                String::new()
            }),
            &of("yara"),
        ),
        YaraState::NotInstalled => {
            EngineRow::new("yara", st, STATIC[3].1, EngineState::NotInstalled)
                .detail("FM-080 · your rule bundle")
                .note("no YARA rule set installed (`filia bundle install`, inspect.yara)")
        }
        YaraState::NotInBuild => EngineRow::new("yara", st, STATIC[3].1, EngineState::NotAvailable)
            .detail("FM-080")
            .note("this FILia is built without the YARA engine (cargo feature `yara`)"),
    };
    rows.push(r);

    rows.push(
        EngineRow::new("models", st, STATIC[4].1, EngineState::NotAvailable)
            .detail("optional")
            .note("no model runs in this build yet (inspect.model is reserved); the rules above do not need one"),
    );
    rows.push(
        EngineRow::new("clamav", "planned", STATIC[5].1, EngineState::Planned)
            .detail("optional external engine")
            .note("signatures from a local, offline database"),
    );

    // the sandbox
    let sb = "sandbox";
    let phase = report.sandbox.as_ref();
    let sb_found = of("sandbox");
    // the VM sandbox (engine "vm") names itself in the phase's message
    let vm = phase.is_some_and(|p| p.message.contains("the VM sandbox"));
    let label = if vm {
        "Sandbox · Linux VM"
    } else {
        "Sandbox · container"
    };
    match (sandbox, phase) {
        (SandboxState::Off, _) => rows.push(
            EngineRow::new("sandbox", sb, "Sandbox · container", EngineState::Off)
                .note("not asked for: the file was not opened by any program"),
        ),
        (SandboxState::Unavailable(why), _) => rows.push(
            EngineRow::new(
                "sandbox",
                sb,
                "Sandbox · container",
                EngineState::NotAvailable,
            )
            .note(format!("did not run: {why}")),
        ),
        (SandboxState::Ran, None) => rows.push(
            EngineRow::new(
                "sandbox",
                sb,
                "Sandbox · container",
                EngineState::NotChecked,
            )
            .note("the sandbox was started but left no result"),
        ),
        (SandboxState::Ran, Some(p)) => {
            let me = p.files.iter().find(|f| f.file == file);
            let runs = me.map(|f| f.runs.as_slice()).unwrap_or_default();
            if runs.is_empty() {
                let why = match me.map(|f| f.outcome.as_str()) {
                    Some("not-reached") => "not reached within sandbox.max_time".to_string(),
                    Some("error") | None | Some("") => {
                        format!("no program could open it: {}", p.message)
                    }
                    Some(o) => format!("{o}: {}", p.message),
                };
                rows.push(with_findings(
                    EngineRow::new("sandbox", sb, label, EngineState::NotChecked).note(why),
                    &sb_found,
                ));
            }
            for run in runs {
                let mut r = EngineRow::new(
                    &format!("sandbox:{}", run.tool),
                    sb,
                    &run.tool,
                    if run.rules.is_empty() {
                        EngineState::Clean
                    } else {
                        EngineState::Findings
                    },
                )
                .detail(run.kind.clone());
                r.rules = run.rules.clone();
                r.worst = run.worst;
                r.findings = sb_found
                    .iter()
                    .filter(|f| run.rules.contains(&f.rule))
                    .count() as u64;
                r.ms = Some(run.ms);
                r.note = if run.timed_out {
                    "stopped at the time limit".into()
                } else if run.limit {
                    "stopped at the memory or disk limit".into()
                } else {
                    match run.exit_code {
                        Some(c) => format!("exit {c}"),
                        None => "ended without an exit status".into(),
                    }
                };
                if vm {
                    r.note.push_str(if run.tool == "android" {
                        " · the phone, compared with harmless files of the type"
                    } else {
                        " · single-use VM, eBPF sensor, sink, baseline"
                    });
                } else if run.syscalls == 0 {
                    r.note.push_str(" · no system-call trace");
                }
                rows.push(r);
            }
        }
    }
    if !vm {
        rows.push(
            EngineRow::new(
                "sandbox-vm",
                sb,
                "Sandbox · Linux VM",
                EngineState::NotAvailable,
            )
            .detail("one single-use VM per program, eBPF sensor")
            .note("not used: [sandbox] engine = \"vm\" runs it (docs/SANDBOX.md)"),
        );
    }
    if *sandbox == SandboxState::Ran && phase.is_some_and(|p| p.ran()) {
        for (key, label, ids, quiet) in OBSERVERS {
            let mine: Vec<&Finding> = sb_found
                .iter()
                .copied()
                .filter(|f| ids.contains(&f.rule.as_str()))
                .collect();
            let state = if key == "trace" && !mine.is_empty() {
                EngineState::NotChecked
            } else {
                EngineState::Clean
            };
            let r = EngineRow::new(key, "observer", label, state)
                .detail("over all runs")
                .note(if mine.is_empty() {
                    quiet.to_string()
                } else {
                    mine.iter()
                        .map(|f| f.detail.clone())
                        .take(3)
                        .collect::<Vec<_>>()
                        .join("; ")
                });
            rows.push(with_findings(r, &mine));
        }
    }
    let android_ran = phase.is_some_and(|p| {
        p.files
            .iter()
            .any(|f| f.file == file && f.runs.iter().any(|r| r.tool == "android"))
    });
    if !android_ran {
        rows.push(
            EngineRow::new(
                "android",
                "planned",
                "Sandbox · Android guest",
                if vm {
                    EngineState::NotAvailable
                } else {
                    EngineState::Planned
                },
            )
            .note(if vm {
                "not run: Android not selected (sandbox.guests), not activated, or a type the phone does not open; nothing is claimed"
            } else {
                "stock Android opening the file in its own VM (engine \"vm\"); nothing was run, so nothing is claimed"
            }),
        );
    }
    rows
}

/// The finding of a stopped upload: FM-024 "Inspection stopped early".
fn stopped_upload(
    rules: &Ruleset,
    file: FileId,
    why: &str,
) -> Option<(Finding, filia_core::RuleInfo)> {
    let r = rules.rules.iter().find(|r| r.info.id == "FM-024")?;
    Some((
        Finding {
            file,
            rule: r.info.id.clone(),
            severity: r.info.severity,
            detail: why.to_string(),
            offset: None,
            evidence: None,
        },
        r.info.clone(),
    ))
}

fn sha256_of(path: &Path) -> std::io::Result<String> {
    use sha2::Digest;
    let mut f = std::fs::File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The findings of the inspection, to the live page as they are found.
struct LiveProgress<'a>(&'a CheckLive);

impl Progress for LiveProgress<'_> {
    fn finding(&self, _: &Path, f: &Finding) {
        self.0.finding(f.severity);
    }
}

/// Runs the investigation tree on `job.file`. `root` is what is scanned:
/// the folder holding only the upload, or the file itself.
// outside Linux the sandbox runner is uninhabited: the phone's part is unreachable there
#[cfg_attr(not(target_os = "linux"), allow(unreachable_code, unused_variables))]
pub fn run(
    eff: &Effective,
    rules: &Ruleset,
    job: &CheckJob,
    root: &Path,
    live: &CheckLive,
) -> Result<ScanReport> {
    let c = &eff.config;
    let started = Instant::now();
    let sandbox_wanted = job.sandbox;
    let mut plan: Vec<(&str, &str, &str)> = STATIC
        .iter()
        .map(|(k, l)| (*k, if *k == "clamav" { "planned" } else { "static" }, *l))
        .collect();
    plan.push(("sandbox", "sandbox", "Sandbox · container"));
    plan.push(("sandbox-vm", "sandbox", "Sandbox · Linux VM"));
    plan.push(("android", "planned", "Sandbox · Android guest"));
    live.plan(&plan);

    // the file, as a result with one file
    live.step("Reading the file");
    let opts = filia_core::ScanOptions {
        prefix_size: c.scan.prefix_size,
        follow_symlinks: false,
        min_size: 0,
        threads: (c.performance.threads > 0).then_some(c.performance.threads),
        exclude: Vec::new(),
        ignore_files: false,
        rehash: false,
    };
    let mut report = filia_core::scan_with(
        &[root.to_path_buf()],
        &opts,
        &filia_core::Md5Hasher,
        &filia_core::DefaultScorer::default(),
        &filia_core::NoProgress,
    )
    .context("cannot read the file")?;
    let Some(file) = report
        .files
        .iter()
        .position(|f| f.path.file_name() == job.file.file_name())
    else {
        let why = report.errors.first().map_or_else(
            || "it is not a regular file".to_string(),
            |e| e.message.clone(),
        );
        bail!(
            "cannot read {}: {why}",
            crate::inspect::shown_path(&job.file)
        );
    };
    let size = report.files[file].size;
    let sha256 = match &job.sha256 {
        Some(h) => h.clone(),
        None => sha256_of(&job.file).context("cannot read the file")?,
    };
    live.sha256(&sha256);

    // the static engines: name checks, structure, bitstream, YARA
    for (k, _) in STATIC.iter().take(4) {
        live.running(k, "reading the bytes");
    }
    live.step("Static checks");
    config::apply_inspect_settings(c);
    filia_inspect::inspect_report_scoped(
        &mut report,
        rules,
        None,
        &LiveProgress(live),
        config::parallelism(c),
        filia_inspect::Scope::All,
    )
    .context("cannot start the inspection threads")?;
    if let Some(why) = job.upload.as_ref().and_then(|u| u.stopped.as_deref())
        && let Some((f, info)) = stopped_upload(rules, file, why)
    {
        live.finding(f.severity);
        let i = report.inspection.get_or_insert_with(Default::default);
        i.findings.insert(0, f);
        if !i.rules.iter().any(|r| r.id == info.id) {
            i.rules.push(info);
        }
    }
    let yara = YaraState::of(rules);
    let static_rows = engines(&report, file, rules, &yara, &SandboxState::Off);
    for r in static_rows.iter().filter(|r| r.group == "static") {
        live.done(r);
    }

    // the sandbox: every program for the file's type
    let sandbox = if !sandbox_wanted {
        SandboxState::Off
    } else {
        let mut s = c.sandbox.clone();
        s.select = SandboxSelect::All;
        s.max_time = 0;
        match crate::sandbox::runner(&s) {
            Err(why) => SandboxState::Unavailable(why),
            Ok(runner) => {
                live.running("sandbox", "opening the file with the programs for its type");
                live.step("Sandbox");
                let ctx = phase5::Context::new(filia_inspect::Scope::All, Some(rules));
                // the other programs first, then the phone (owner, 2 Jan 2027: the other
                // results are there while the phone still works)
                let rest = runner.without_android();
                phase5::run(
                    &mut report,
                    &s,
                    &ctx,
                    Ok(&rest as &dyn phase5::Runner),
                    &|_, f| live.finding(f.severity),
                    &|_, _| {},
                );
                phase5::mark_android(&mut report, &ctx, &phase5::Runner::android(&runner), None);
                if report.sandbox.as_ref().is_some_and(|p| p.android_open())
                    && let Some(phone) = runner.android_only()
                {
                    let rows = engines(&report, file, rules, &yara, &SandboxState::Ran);
                    if rows.iter().any(|r| r.key.starts_with("sandbox:")) {
                        live.remove("sandbox");
                    }
                    for r in rows
                        .iter()
                        .filter(|r| r.group != "static" && r.key != "android")
                    {
                        live.done(r);
                    }
                    live.remove("android");
                    live.pending(
                        "sandbox:android",
                        "sandbox",
                        "android",
                        "pending: the phone opens it now, after the other engines (about half a minute)",
                    );
                    live.step("Android guest");
                    phase5::run_android(
                        &mut report,
                        Ok(&phone as &dyn phase5::Runner),
                        None,
                        &crate::android::STOP,
                        &mut |st| {
                            for f in st.findings {
                                live.finding(f.severity);
                            }
                        },
                    );
                }
                SandboxState::Ran
            }
        }
    };
    let rows = engines(&report, file, rules, &yara, &sandbox);
    if rows.iter().any(|r| r.key.starts_with("sandbox:")) {
        live.remove("sandbox");
    }
    if rows.iter().any(|r| r.key == "sandbox:android") {
        live.remove("android");
    }
    for r in rows.iter().filter(|r| r.group != "static") {
        live.done(r);
    }
    let mut counts = filia_web::live::SeverityCounts::default();
    let found = report
        .inspection
        .iter()
        .flat_map(|i| &i.findings)
        .filter(|f| f.file == file);
    let mut verdict: Option<Severity> = None;
    for f in found {
        verdict = verdict.max(Some(f.severity));
        match f.severity {
            Severity::High => counts.high += 1,
            Severity::Medium => counts.medium += 1,
            Severity::Low => counts.low += 1,
            Severity::Info => counts.info += 1,
        }
    }
    live.findings(counts);
    let extension = Path::new(&job.name)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase());
    let content = report
        .inspection
        .as_ref()
        .and_then(|i| i.coverage.iter().find(|c| c.file == file))
        .and_then(|c| c.coverage.content.clone());
    report.check = Some(CheckSummary {
        name: job.name.clone(),
        file,
        size,
        sha256,
        content,
        extension,
        verdict,
        counts: EngineCounts::of(&rows),
        engines: rows,
        upload: job.upload.clone(),
        ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
    report.finished_ns = crate::now_ns();
    let rulesets = rules.names.clone();
    report.config = Some(eff.record(&rulesets));
    Ok(report)
}

/// The checker of `filia serve` and `filia check --serve`.
pub struct CliChecker {
    eff: Effective,
    rules: Ruleset,
}

impl CliChecker {
    pub fn new(eff: Effective, rules: Ruleset) -> Self {
        Self { eff, rules }
    }

    /// The check of the page: its work folder and limits from `[serve]`.
    pub fn setup(self) -> filia_web::CheckSetup {
        let s = &self.eff.config.serve;
        let dir = if s.check_dir.as_os_str().is_empty() {
            filia_web::check::default_dir()
        } else {
            s.check_dir.clone()
        };
        filia_web::CheckSetup {
            dir,
            reserve: s.check_reserve,
            keep: s.check_keep,
            checker: Arc::new(self),
        }
    }
}

/// What the sandbox can do here, for the start screen.
fn host_sandbox(c: &Config) -> HostEngine {
    let mut s = c.sandbox.clone();
    s.select = SandboxSelect::All;
    match crate::sandbox::runner(&s) {
        Ok(r) => HostEngine {
            state: EngineState::Clean,
            note: phase5::Runner::name(&r),
        },
        Err(why) => HostEngine {
            state: EngineState::NotAvailable,
            note: why,
        },
    }
}

impl Checker for CliChecker {
    fn host(&self) -> CheckHost {
        let yara = match YaraState::of(&self.rules) {
            YaraState::Loaded(n) => HostEngine {
                state: EngineState::Clean,
                note: n.join(", "),
            },
            YaraState::NotInstalled => HostEngine {
                state: EngineState::NotInstalled,
                note: "no rule set installed".into(),
            },
            YaraState::NotInBuild => HostEngine {
                state: EngineState::NotAvailable,
                note: "not in this build".into(),
            },
        };
        CheckHost {
            sandbox: host_sandbox(&self.eff.config),
            sandbox_vm: HostEngine {
                state: EngineState::NotAvailable,
                note: "not available yet".into(),
            },
            yara,
            rulesets: self.rules.names.clone(),
        }
    }

    fn run(&self, job: &CheckJob, live: &CheckLive) -> Result<(), String> {
        // an upload: its folder holds only it; a local file: the file itself
        let root = if job.upload.is_some() {
            job.file.parent().unwrap_or(&job.file).to_path_buf()
        } else {
            job.file.clone()
        };
        let report = run(&self.eff, &self.rules, job, &root, live).map_err(|e| format!("{e:#}"))?;
        live.writing();
        filia_store::write_report(&report, &job.result)
            .map_err(|e| format!("cannot write {}: {e}", job.result.display()))
    }
}

fn state_text(s: EngineState) -> &'static str {
    match s {
        EngineState::Clean => "clean",
        EngineState::Findings => "FINDINGS",
        EngineState::NotChecked => "NOT CHECKED",
        EngineState::NotInstalled => "not installed",
        EngineState::NotAvailable => "not available",
        EngineState::Off => "off",
        EngineState::NotApplicable => "not for this type",
        EngineState::Planned => "planned",
    }
}

/// The engine table on the terminal.
pub fn print(r: &ScanReport) {
    let Some(c) = &r.check else { return };
    let v = filia_inspect::visible;
    println!("{}", v(&c.name));
    println!(
        "  {} bytes · SHA-256 {} · type {}{}",
        c.size,
        c.sha256,
        c.content.as_deref().unwrap_or("unknown"),
        c.extension
            .as_deref()
            .map(|e| format!(" (extension .{})", v(e)))
            .unwrap_or_default()
    );
    println!(
        "  Verdict: {} · {} of {} engines reported findings ({} clean, {} not run)",
        c.verdict.map_or("nothing found", |s| s.as_str()),
        c.counts.findings,
        c.counts.total,
        c.counts.clean,
        c.counts.not_run
    );
    println!();
    for e in &c.engines {
        let rules = if e.rules.is_empty() {
            String::new()
        } else {
            format!(" {}", e.rules.join(", "))
        };
        println!(
            "  {:<34} {:<17}{}{}",
            v(&e.label),
            state_text(e.state),
            rules,
            if e.note.is_empty() {
                String::new()
            } else {
                format!("  {}", v(&e.note))
            }
        );
    }
    if let Some(i) = &r.inspection
        && !i.findings.is_empty()
    {
        println!();
        let title = |id: &str| {
            i.rules
                .iter()
                .find(|x| x.id == id)
                .map_or_else(|| id.to_string(), |x| x.title.clone())
        };
        for f in &i.findings {
            println!(
                "  {:<6} {} {}: {}",
                f.severity.as_str().to_uppercase(),
                f.rule,
                title(&f.rule),
                v(&f.detail)
            );
        }
    }
    println!();
    println!(
        "  A quiet sandbox never lowers a static finding; engines that did not run are never counted as clean."
    );
}

/// `filia scan FILE` (and the old `filia check FILE`): one file through every engine.
pub struct FileRun {
    pub file: PathBuf,
    pub cfg: ConfigArgs,
    pub serve: bool,
    pub json: bool,
    /// `scan FILE --json-lines`: the line of the old `inspect --json` instead of the table.
    pub json_lines: bool,
    pub output: Option<PathBuf>,
    pub force: bool,
    /// Open the file in the sandbox: `None` = as the setup says (`sandbox.enabled`; a sandbox
    /// that cannot run is then an error, as in a scan of a tree); `Some` = the old `check`
    /// (tried unless `--no-sandbox`, shown as unavailable if it cannot run).
    pub sandbox: Option<bool>,
    /// Exit with status 1 if a finding of at least this severity is found.
    pub fail_on: Option<Severity>,
}

/// The old `filia check FILE` (deprecated): the sandbox is tried unless `--no-sandbox`.
pub fn check(a: CheckArgs) -> Result<()> {
    scan_file(FileRun {
        file: a.file,
        cfg: a.cfg,
        serve: a.serve,
        json: a.json,
        json_lines: false,
        output: a.output,
        force: a.force,
        sandbox: Some(!a.no_sandbox),
        fail_on: None,
    })
}

pub fn scan_file(a: FileRun) -> Result<()> {
    let file = std::path::absolute(&a.file).unwrap_or_else(|_| a.file.clone());
    if !file.is_file() {
        bail!("{} is not a file", crate::inspect::shown_path(&file));
    }
    let eff = config::effective(&a.cfg, None, a.json)?;
    config::check_inspect(&eff)?;
    let mut problems = Vec::new();
    if let Some(p) = eff.config.check_dir_problem() {
        problems.push(p);
    }
    config::fail_on(&problems, &eff)?;
    let rules = crate::inspect::load_rules(&eff.config.inspect)?;
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let required = a.sandbox.is_none() && eff.config.sandbox.enabled;
    let sandbox = a.sandbox.unwrap_or(eff.config.sandbox.enabled);
    if let Some(o) = &a.output {
        crate::refuse_overwrite(o, a.force)?;
    }
    if a.serve {
        return serve(a, eff, rules, &file, &name, sandbox);
    }
    let live = CheckLive::new("cli", &name, 0, sandbox);
    let job = CheckJob {
        id: "cli".into(),
        file: file.clone(),
        name,
        result: PathBuf::new(),
        sandbox,
        sha256: None,
        upload: None,
    };
    if sandbox && !a.json {
        crate::sandbox::remove_containers_on_interrupt();
    }
    let mut report = run(&eff, &rules, &job, &file, &live)?;
    if let Some(o) = a.output.as_ref().filter(|o| o.as_os_str() != "-") {
        crate::write_artifacts(&mut report, o)?;
    }
    if let Some(o) = &a.output {
        if crate::is_json(o) {
            crate::write_atomic(o, a.force, |w| crate::write_json(w, &report, true))?;
        } else {
            filia_store::write_report(&report, o)
                .with_context(|| format!("cannot write {}", o.display()))?;
        }
    }
    if a.json {
        let mut out = std::io::stdout().lock();
        crate::write_json(&mut out, &report, true)?;
    } else if a.json_lines {
        // the path as given, as `inspect --json` printed it
        // (the report holds the file as the scan resolved it, e.g. a long path where the
        // argument was a short one on Windows: the checked file is the one of that name)
        let given: Vec<(PathBuf, PathBuf)> = report
            .files
            .iter()
            .filter(|f| f.path.file_name() == file.file_name())
            .map(|f| (f.path.clone(), a.file.clone()))
            .collect();
        crate::inspect::print_json_lines(&report, &given)?;
    } else {
        print(&report);
        if let Some(o) = &a.output {
            println!("  Result written to {}", o.display());
        }
    }
    if required && report.sandbox.is_none() {
        bail!(
            "the sandbox (phase 5) is on in the setup but could not run here (see the table; `filia bundle check`); the static checks ran"
        );
    }
    if let (Some(limit), Some(v)) = (a.fail_on, report.check.as_ref().and_then(|c| c.verdict))
        && v >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}

/// `filia check FILE --serve`: the page shows the check live, then its
/// result; more files can be checked there.
fn serve(
    a: FileRun,
    eff: Effective,
    rules: Ruleset,
    file: &Path,
    name: &str,
    sandbox: bool,
) -> Result<()> {
    let c = eff.config.clone();
    let setup = CliChecker::new(eff, rules).setup();
    let result = match &a.output {
        Some(o) if !crate::is_json(o) => o.clone(),
        Some(o) => bail!("--serve writes a .filia result, not {}", o.display()),
        None => {
            std::fs::create_dir_all(&setup.dir)
                .with_context(|| format!("cannot create {}", setup.dir.display()))?;
            setup
                .dir
                .join(format!("check-{}.filia", std::process::id()))
        }
    };
    let keep = setup.keep || a.output.is_some();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let opts = filia_web::ServeOptions {
            bind: c.serve.bind,
            port: c.serve.port,
            token: None,
            check: Some(setup),
        };
        let server = filia_web::Server::bind_checks(&opts)
            .await
            .context("cannot start the page (serve.bind, serve.port)")?;
        let url = server.login_url();
        let checks = server.checks().expect("set up with checks").clone();
        checks.start_local(file, name, &result, sandbox)?;
        eprintln!(
            "Checking {} (the page follows each engine live)",
            crate::inspect::shown_path(file)
        );
        eprintln!("Open: {url}");
        eprintln!("Press Ctrl+C to stop.");
        if c.serve.open {
            crate::open_browser(&url);
        }
        drop(checks);
        server
            .run(async {
                tokio::signal::ctrl_c().await.ok();
            })
            .await?;
        if !keep {
            let _ = std::fs::remove_file(&result);
            // the work folder too, if nothing else is in it
            if let Some(d) = result.parent().filter(|_| a.output.is_none()) {
                let _ = std::fs::remove_dir(d);
            }
        } else {
            eprintln!("Result kept in {}", result.display());
        }
        eprintln!("Stopped.");
        anyhow::Ok(())
    })
}

/// The check of the page of `filia serve` / `filia scan --serve`, from the
/// configuration; `None` (with a note) if its rules cannot be loaded.
pub fn setup_for(eff: &Effective) -> Option<filia_web::CheckSetup> {
    if let Some(p) = eff.config.check_dir_problem() {
        eprintln!("Note: checking single files on the page is off: {p}");
        return None;
    }
    match crate::inspect::load_rules(&eff.config.inspect) {
        Ok(rules) => Some(CliChecker::new(eff.clone(), rules).setup()),
        Err(e) => {
            eprintln!("Note: checking single files on the page is off: {e:#}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_belong_to_their_engine() {
        assert_eq!(engine_of("FN-001"), "names");
        assert_eq!(engine_of("FM-012"), "structure");
        assert_eq!(engine_of("FM-080"), "yara");
        assert_eq!(engine_of("FM-091"), "bitstream");
        assert_eq!(engine_of("FM-140"), "bitstream");
        assert_eq!(engine_of("FM-147"), "structure");
        assert_eq!(engine_of("FM-103"), "sandbox");
        assert_eq!(engine_of("FM-024"), "structure");
    }
}
