//! The anomaly-check add-on on the command line: `filia inspect`, `filia rules`,
//! and the findings in the scan summary.

use anyhow::{Context, Result, bail};
use filia_core::{CoverageLevel, ScanReport, Severity};
use filia_inspect::{Parallelism, Ruleset, Scope};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

/// Default of `--time-limit`, in seconds.
pub const DEFAULT_TIME_LIMIT: u64 = filia_inspect::source::DEFAULT_TIME_LIMIT.as_secs();

/// Default of `--temp-limit`, in GiB.
pub const DEFAULT_TEMP_LIMIT_GIB: u64 = filia_inspect::source::DEFAULT_TEMP_LIMIT >> 30;

/// Sets the temporary disk space per file, in GiB; 0: none.
pub fn set_temp_limit(gib: u64) {
    filia_inspect::source::set_temp_limit((gib > 0).then(|| gib.saturating_mul(1 << 30)));
}

/// Sets the time limit per file of the checks; 0: none.
pub fn set_time_limit(secs: u64) {
    filia_inspect::source::set_time_limit((secs > 0).then(|| std::time::Duration::from_secs(secs)));
}

fn severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("{s:?}: use info, low, medium or high"))
}

#[derive(clap::Args)]
pub struct InspectArgs {
    /// Files or folders (searched recursively).
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Load more rules (repeatable): a checkout of FILia-detect, a ruleset folder, a folder of .toml files, or one file. A ruleset with the name of a bundled one replaces it.
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Check the content of every file, not only photos, videos, PDFs and
    /// archives (recognised by extension or by content). File names are
    /// always checked.
    #[arg(long)]
    all_files: bool,
    /// Most seconds one file may take, with everything inside it (0: no
    /// limit). A file that takes longer gets a finding.
    #[arg(long, value_name = "SECS", default_value_t = DEFAULT_TIME_LIMIT)]
    time_limit: u64,
    /// With --open-archives: most temporary disk space, in GiB, that what is
    /// unpacked from one file may use (0: no limit). Reaching it is a finding.
    #[arg(long, value_name = "GIB", default_value_t = DEFAULT_TEMP_LIMIT_GIB)]
    temp_limit: u64,
    /// Models and YARA rule sets to use instead of the installed ones: a
    /// bundle from `filia models bundle` (used directly, nothing is
    /// installed; every file is checked against FILia's manifest) or a model
    /// folder.
    #[arg(long, value_name = "TAR|DIR")]
    models: Option<PathBuf>,
    /// With --models: check the bundle against this manifest instead of the
    /// one built into FILia (as for `filia models install --manifest`).
    #[arg(long, value_name = "FILE", requires = "models")]
    models_manifest: Option<PathBuf>,
    /// Open archives, compressed files and PDF attachments and check the files
    /// inside. Off by default: unpackers are a favourite target of exploits,
    /// and opening does not run in a sandbox yet.
    #[arg(long)]
    open_archives: bool,
    /// Show only findings of at least this severity (info, low, medium, high).
    #[arg(long, default_value = "info", value_parser = severity)]
    min: Severity,
    /// Exit with status 1 if a finding of at least this severity is found.
    #[arg(long, value_parser = severity)]
    fail_on: Option<Severity>,
    /// Files inspected at the same time (default: number of CPUs).
    #[arg(long, value_name = "N")]
    threads: Option<usize>,
    /// Also spread the rules of one file over the threads (helps when a few
    /// large files take most of the time).
    #[arg(long)]
    split_rules: bool,
    /// Measure instead of report: inspect the files with several thread
    /// settings, check that all give the same findings, and recommend the
    /// fastest for this machine and these files.
    #[arg(long)]
    benchmark: bool,
    /// With --benchmark: runs per setting (the median counts).
    #[arg(long, default_value_t = 3, requires = "benchmark", value_parser = clap::value_parser!(u32).range(1..=50))]
    rounds: u32,
}

impl InspectArgs {
    fn scope(&self) -> Scope {
        if self.all_files {
            Scope::All
        } else {
            Scope::Media
        }
    }
}

#[derive(clap::Args)]
pub struct RulesArgs {
    /// Load more rules (repeatable): a checkout of FILia-detect, a ruleset folder, a folder of .toml files, or one file. A ruleset with the name of a bundled one replaces it.
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Run the test cases in DIR (a checkout of FILia-detect or its tests/ folder)
    /// against the loaded rules; exit status 1 if one fails.
    #[arg(long, value_name = "DIR")]
    test: Option<PathBuf>,
}

/// Where the models come from: `--models` (a bundle or a folder) and its
/// manifest, set once before the rules are loaded; `None`: the installed ones.
static MODELS: std::sync::Mutex<Option<(PathBuf, Option<PathBuf>)>> = std::sync::Mutex::new(None);

/// Uses the models in `path` (a bundle tar or a model folder) instead of the
/// installed ones.
pub fn set_models(path: Option<PathBuf>, manifest: Option<PathBuf>) {
    *MODELS.lock().expect("not poisoned") = path.map(|p| (p, manifest));
}

/// Loads the rules and tells about replaced bundled rulesets (on stderr).
pub fn load_rules(paths: &[PathBuf]) -> Result<Ruleset> {
    let mut rules = Ruleset::load(paths).context("cannot load the inspection rules")?;
    let given = MODELS.lock().expect("not poisoned").clone();
    match given {
        None => attach_yara(&mut rules),
        Some((p, manifest)) => attach_given(&mut rules, &p, manifest.as_deref())?,
    }
    for n in &rules.notes {
        eprintln!("Rules: {n}");
    }
    Ok(rules)
}

/// `--models`: a bundle is unpacked into a temporary folder, every file
/// checked against the manifest, and used for this run only; a folder is used
/// as the model folder. Asked for explicitly, so anything refused is an error.
fn attach_given(rules: &mut Ruleset, p: &Path, manifest: Option<&Path>) -> Result<()> {
    if p.is_dir() {
        let dir = filia_models::ModelDir::new(p);
        if dir.installed().models.is_empty() {
            bail!(
                "{} holds no installed models (install a bundle there with `filia models install --models {}`)",
                p.display(),
                p.display()
            );
        }
        attach_from(rules, &dir);
        return Ok(());
    }
    let m = match manifest {
        Some(f) => filia_models::Manifest::load(f).context("cannot read the manifest")?,
        None => filia_models::Manifest::pinned(),
    };
    let tmp = tempfile::tempdir().context("cannot create a temporary folder")?;
    let dir = filia_models::ModelDir::new(tmp.path());
    let mut f = std::fs::File::open(p).with_context(|| format!("cannot open {}", p.display()))?;
    let r = filia_models::install(&mut f, &m, &dir)
        .with_context(|| format!("{} is not a usable model bundle", p.display()))?;
    if !r.refused.is_empty() {
        let list: Vec<String> = r
            .refused
            .iter()
            .map(|(f, why)| format!("{f}: {why}"))
            .collect();
        bail!(
            "the bundle {} has files that do not match the manifest: {}",
            p.display(),
            list.join("; ")
        );
    }
    eprintln!(
        "Models: {} from {} (not installed)",
        r.installed.join(", "),
        p.display()
    );
    // the rule sets are compiled now; the temporary folder goes after this
    attach_from(rules, &dir);
    Ok(())
}

/// The YARA rule sets installed with `filia models` (role `yara-rules`), if
/// this FILia has the engine. Missing or changed sets only leave it off.
fn attach_yara(rules: &mut Ruleset) {
    let Ok(dir) = crate::models::model_dir(None) else {
        return;
    };
    attach_from(rules, &dir);
}

fn attach_from(rules: &mut Ruleset, dir: &filia_models::ModelDir) {
    use filia_models::State;
    if !filia_inspect::yara::AVAILABLE {
        return;
    }
    let m = dir.installed();
    for e in m.models.iter().filter(|e| e.role == "yara-rules") {
        if let State::Changed(p) = dir.state(e) {
            eprintln!(
                "YARA: {} changed since it was installed ({}); not used",
                e.id,
                p.display()
            );
        }
    }
    let sets: Vec<(String, PathBuf)> = dir
        .verified_installed("yara-rules")
        .into_iter()
        .map(|(e, p)| (e.id, p))
        .collect();
    if sets.is_empty() {
        return;
    }
    if let Some(y) = filia_inspect::yara::Yara::load(&sets) {
        eprintln!("YARA: rule sets {}", y.names.join(", "));
        rules.attach_yara(y);
    }
}

fn label(s: Severity) -> &'static str {
    match s {
        Severity::High => "HIGH  ",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW   ",
        Severity::Info => "INFO  ",
    }
}

fn colored(s: Severity, text: &str) -> String {
    if !std::io::stdout().is_terminal() {
        return text.to_string();
    }
    let c = match s {
        Severity::High => "1;31",
        Severity::Medium => "1;33",
        Severity::Low => "33",
        Severity::Info => "2",
    };
    format!("\x1b[{c}m{text}\x1b[0m")
}

pub(crate) fn files_in(p: &Path, out: &mut Vec<PathBuf>) {
    files_in_noting(p, out, &mut Vec::new());
}

/// Like [`files_in`], and notes the folders and entries that could not be read.
pub(crate) fn files_in_noting(p: &Path, out: &mut Vec<PathBuf>, unreadable: &mut Vec<String>) {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => match std::fs::read_dir(p) {
            Ok(rd) => {
                let mut v = Vec::new();
                for e in rd {
                    match e {
                        Ok(e) => v.push(e.path()),
                        Err(e) => unreadable.push(format!("{}: {e}", shown_path(p))),
                    }
                }
                v.sort();
                for c in v {
                    files_in_noting(&c, out, unreadable);
                }
            }
            Err(e) => unreadable.push(format!("{}: {e}", shown_path(p))),
        },
        Ok(m) if m.is_file() => out.push(p.to_path_buf()),
        Ok(_) => {}
        Err(e) => unreadable.push(format!("{}: {e}", shown_path(p))),
    }
}

pub fn inspect(a: InspectArgs) -> Result<()> {
    set_models(a.models.clone(), a.models_manifest.clone());
    let rules = load_rules(&a.rules)?;
    set_time_limit(a.time_limit);
    set_temp_limit(a.temp_limit);
    filia_inspect::containers::set_open(a.open_archives);
    let mut files = Vec::new();
    for p in &a.paths {
        if !p.exists() {
            bail!("{} does not exist", p.display());
        }
        files_in(p, &mut files);
    }
    if a.benchmark {
        return crate::bench::run(&files, &rules, a.scope(), a.rounds);
    }
    let par = Parallelism {
        threads: a.threads,
        split_rules: a.split_rules,
    };
    let (mut checked, mut shown, mut worst) = (0u64, 0u64, None::<Severity>);
    let mut covered = filia_core::CoverageCounts::default();
    // results arrive in path order, so the output is the same for every setting
    filia_inspect::inspect_files(&files, &rules, a.scope(), par, |f, res| {
        checked += 1;
        covered.add(res.coverage.level);
        if res.coverage.level == CoverageLevel::None {
            for r in &res.coverage.reasons {
                eprintln!("{}: not inspected: {r}", shown_path(f));
            }
        }
        let mut hits: Vec<_> = res
            .hits
            .into_iter()
            .filter(|h| rules.rules[h.rule].info.severity >= a.min)
            .collect();
        // a file checked only in part is shown even without findings
        let partly = res.coverage.level == CoverageLevel::Partial;
        if hits.is_empty() && !partly {
            return;
        }
        hits.sort_by(|x, y| {
            rules.rules[y.rule]
                .info
                .severity
                .cmp(&rules.rules[x.rule].info.severity)
        });
        println!("{}", shown_path(f));
        if partly {
            for r in &res.coverage.reasons {
                println!("  {} {r}", colored(Severity::Medium, "PARTLY"));
            }
        }
        for h in &hits {
            let r = &rules.rules[h.rule].info;
            worst = worst.max(Some(r.severity));
            shown += 1;
            println!(
                "  {} {}  {}",
                colored(r.severity, label(r.severity)),
                r.id,
                r.title
            );
            println!(
                "         {}{}",
                h.detail,
                h.offset
                    .map(|o| format!(" (offset {o})"))
                    .unwrap_or_default()
            );
        }
    })
    .context("cannot start the inspection threads")?;
    eprintln!(
        "Checked {checked} files ({}) with {} rules ({}): {shown} finding(s).",
        if a.all_files {
            "all by name and content"
        } else {
            "photos, videos, PDFs and archives (by name or content) completely, others by name"
        },
        rules.rules.len(),
        rules.names.join(", ")
    );
    eprintln!("Coverage: {}.", covered.line());
    if let (Some(limit), Some(w)) = (a.fail_on, worst)
        && w >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}

pub fn rules(a: RulesArgs) -> Result<()> {
    let rules = load_rules(&a.rules)?;
    println!("Rulesets: {}", rules.names.join(", "));
    for r in &rules.rules {
        let i = &r.info;
        println!(
            "{} {}  {}",
            colored(i.severity, label(i.severity)),
            i.id,
            i.title
        );
    }
    if let Some(dir) = &a.test {
        let r =
            filia_inspect::cases::run_cases(&rules, dir).context("cannot read the test cases")?;
        println!();
        for p in &r.problems {
            println!("{}", colored(Severity::High, &format!("FAIL {p}")));
        }
        println!(
            "Test cases: {}/{} passed{}",
            r.passed,
            r.run,
            if r.ok() {
                String::new()
            } else {
                format!(", {} problem(s)", r.problems.len())
            }
        );
        if !r.ok() {
            std::process::exit(1);
        }
    }
    Ok(())
}

/// The findings of `scan --inspect`, before the read issues.
pub fn print_findings(r: &ScanReport, out: Option<&PathBuf>) {
    let Some(i) = &r.inspection else { return };
    let count = |s: Severity| i.findings.iter().filter(|f| f.severity == s).count();
    eprintln!();
    eprintln!(
        "Inspected {} files{}: {} high, {} medium, {} low, {} info",
        i.inspected,
        if i.reused > 0 {
            format!(" ({} unchanged, results reused)", i.reused)
        } else {
            String::new()
        },
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info)
    );
    eprintln!("Coverage: {}", i.covered.line());
    let unread: Vec<_> = i
        .coverage
        .iter()
        .filter(|c| c.coverage.level == CoverageLevel::None)
        .collect();
    for c in unread.iter().take(5) {
        eprintln!(
            "  NOT INSPECTED {}: {}",
            shown_path(&r.files[c.file].path),
            c.coverage.reasons.join("; ")
        );
    }
    if unread.len() > 5 {
        eprintln!("  … and {} more", unread.len() - 5);
    }
    let title = |id: &str| -> String {
        i.rules
            .iter()
            .find(|x| x.id == id)
            .map_or_else(|| id.to_string(), |x| x.title.clone())
    };
    let serious: Vec<_> = i
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .collect();
    for f in serious.iter().take(8) {
        eprintln!(
            "  {} {}: {}",
            label(f.severity).trim_end(),
            r.files[f.file].path.display(),
            title(&f.rule)
        );
    }
    if serious.len() > 8 {
        eprintln!("  … and {} more", serious.len() - 8);
    }
    if !i.findings.is_empty()
        && let Some(o) = out.filter(|o| o.extension().is_some_and(|e| e == "filia"))
    {
        eprintln!(
            "  All findings: the Findings page of `filia serve {}`",
            o.display()
        );
    }
}

/// A path as FILia prints it: characters a terminal would interpret or hide
/// (escape sequences, direction overrides, invisible characters) are written
/// as `<U+XXXX>`, because file names are attacker-controlled.
pub(crate) fn shown_path(p: &std::path::Path) -> String {
    filia_inspect::visible(&p.to_string_lossy())
}
