//! The anomaly-check add-on on the command line: `filia inspect`, `filia rules`,
//! and the findings in the scan summary.

use crate::config::{ConfigArgs, Effective};
use anyhow::{Context, Result, bail};
use filia_core::{CoverageLevel, ScanReport, Severity};
use filia_inspect::{Ruleset, Scope};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

fn severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("{s:?}: use info, low, medium or high"))
}

#[derive(clap::Args)]
pub struct InspectArgs {
    /// Files or folders (searched recursively).
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// The `[inspect]` and `[performance]` tables of the configuration apply
    /// (rules, scope, time limit, open archives, threads).
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Show only findings of at least this severity (info, low, medium, high).
    #[arg(long, default_value = "info", value_parser = severity)]
    min: Severity,
    /// Exit with status 1 if a finding of at least this severity is found.
    #[arg(long, value_parser = severity)]
    fail_on: Option<Severity>,
    /// Print one JSON line per file with findings (or checked only in part)
    /// instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    cmd: RulesCmd,
}

#[derive(clap::Subcommand)]
enum RulesCmd {
    /// List the rules (bundled ones and those of `inspect.rules`).
    List {
        #[command(flatten)]
        cfg: ConfigArgs,
    },
    /// Run the test cases in DIR (a checkout of FILia-detect or its tests/
    /// folder) against the rules; exit status 1 if one fails.
    Test {
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        #[command(flatten)]
        cfg: ConfigArgs,
    },
}

#[derive(clap::Args)]
pub struct BenchArgs {
    /// Files or folders (searched recursively), like the ones you inspect.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Runs per setting (the median counts).
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=50))]
    rounds: u32,
}

/// The configuration of an inspection-only command, checked, with its rules
/// loaded and its process-wide settings applied.
pub(crate) fn prepare(cfg: &ConfigArgs) -> Result<(Effective, Ruleset)> {
    let e = crate::config::effective(cfg, None, false)?;
    crate::config::check_inspect(&e)?;
    let rules = load_rules(&e.config.inspect)?;
    crate::config::apply_inspect_settings(&e.config);
    Ok((e, rules))
}

pub(crate) fn collect(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    collect_noting(paths, &mut Vec::new())
}

/// Like [`collect`], and notes the folders and entries that could not be read.
pub(crate) fn collect_noting(
    paths: &[PathBuf],
    unreadable: &mut Vec<String>,
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for p in paths {
        if !p.exists() {
            bail!("{} does not exist", p.display());
        }
        files_in_noting(p, &mut files, unreadable);
    }
    Ok(files)
}

/// Loads the rules of `[inspect]` (and the YARA rule sets of
/// `[inspect.yara]`) and tells about replaced bundled rulesets (on stderr).
pub fn load_rules(c: &filia_config::Inspect) -> Result<Ruleset> {
    let mut rules = Ruleset::load(&c.rules).context("cannot load the inspection rules")?;
    match &c.models {
        None => attach_yara(&mut rules, &c.yara),
        Some(p) => attach_given(&mut rules, p, c.models_manifest.as_deref(), &c.yara)?,
    }
    for n in &rules.notes {
        eprintln!("Rules: {n}");
    }
    Ok(rules)
}

/// Problems of `[inspect.yara]` that need the model folder: named rule sets
/// that are not installed (or changed since), or no YARA engine in this build.
pub fn yara_problems(c: &filia_config::Config) -> Vec<String> {
    let y = &c.inspect.yara;
    if !y.enabled || y.rulesets.is_empty() {
        return Vec::new();
    }
    if c.inspect.models.is_some() && filia_inspect::yara::AVAILABLE {
        // checked when the bundle or folder is opened (see `attach_given`)
        return Vec::new();
    }
    if !filia_inspect::yara::AVAILABLE {
        return vec![
            "inspect.yara.rulesets: this FILia is built without the YARA engine (cargo feature `yara`); set inspect.yara.rulesets = [] or inspect.yara.enabled = false"
                .to_string(),
        ];
    }
    let dir = match crate::models::model_dir(None) {
        Ok(d) => d,
        Err(e) => return vec![format!("inspect.yara.rulesets: {e:#}")],
    };
    let installed = dir.installed();
    let verified = dir.verified_installed("yara-rules");
    y.rulesets
        .iter()
        .filter(|id| !verified.iter().any(|(e, _)| &e.id == *id))
        .map(|id| match installed.get(id) {
            Some(e) if e.role != "yara-rules" => {
                format!("inspect.yara.rulesets: {id} is not a YARA rule set (role {})", e.role)
            }
            Some(_) => format!(
                "inspect.yara.rulesets: {id} changed since it was installed in {} (install it again with `filia bundle install`)",
                dir.root.display()
            ),
            None => format!(
                "inspect.yara.rulesets: {id} is not installed in {} (see `filia bundle list`)",
                dir.root.display()
            ),
        })
        .collect()
}

/// `inspect.models`: a bundle is unpacked into a temporary folder, every
/// file checked against the manifest, and used for this run only; a folder
/// is used as the model folder. Asked for explicitly, so anything refused is
/// an error.
fn attach_given(
    rules: &mut Ruleset,
    p: &Path,
    manifest: Option<&Path>,
    y: &filia_config::Yara,
) -> Result<()> {
    if p.is_dir() {
        let dir = filia_models::ModelDir::new(p);
        if dir.installed().models.is_empty() {
            bail!(
                "inspect.models: {} holds no installed models (install a bundle there with `filia bundle install --models {}`)",
                p.display(),
                p.display()
            );
        }
        check_named(&dir, y, p)?;
        attach_from(rules, &dir, y);
        return Ok(());
    }
    let tmp = tempfile::tempdir().context("cannot create a temporary folder")?;
    // an installation bundle of `filia bundle prepare`: its models part, every part checked
    // against its SHA256SUMS, the files against the built-in list + its manifest-extra.toml
    let (m, models_tar) = if crate::bundle::is_installation_bundle(p) {
        let parts = tmp.path().join("bundle");
        std::fs::create_dir(&parts).context("cannot create a temporary folder")?;
        let (tar, m) = crate::bundle::models_part(p, &parts, manifest).with_context(|| {
            format!(
                "inspect.models: {} is not a usable installation bundle",
                p.display()
            )
        })?;
        (m, tar)
    } else {
        let m = match manifest {
            Some(f) => {
                filia_models::Manifest::load(f).context("cannot read inspect.models_manifest")?
            }
            None => filia_models::Manifest::pinned(),
        };
        (m, p.to_path_buf())
    };
    let dir = filia_models::ModelDir::new(tmp.path().join("models"));
    let mut f = std::fs::File::open(&models_tar)
        .with_context(|| format!("cannot open {}", models_tar.display()))?;
    let r = filia_models::install(&mut f, &m, &dir).with_context(|| {
        format!(
            "inspect.models: {} is not a usable model bundle",
            p.display()
        )
    })?;
    if !r.refused.is_empty() {
        let list: Vec<String> = r
            .refused
            .iter()
            .map(|(f, why)| format!("{f}: {why}"))
            .collect();
        bail!(
            "inspect.models: the bundle {} has files that do not match the manifest: {}",
            p.display(),
            list.join("; ")
        );
    }
    eprintln!(
        "Models: {} from {} (not installed)",
        r.installed.join(", "),
        p.display()
    );
    check_named(&dir, y, p)?;
    // the rule sets are compiled now; the temporary folder goes after this
    attach_from(rules, &dir, y);
    Ok(())
}

/// `inspect.yara.rulesets` named with `inspect.models`: each must be in it.
fn check_named(dir: &filia_models::ModelDir, y: &filia_config::Yara, p: &Path) -> Result<()> {
    if !y.enabled || !filia_inspect::yara::AVAILABLE {
        return Ok(());
    }
    let verified = dir.verified_installed("yara-rules");
    let missing: Vec<&str> = y
        .rulesets
        .iter()
        .filter(|id| !verified.iter().any(|(e, _)| &e.id == *id))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        bail!(
            "inspect.yara.rulesets: {} not in {} (inspect.models)",
            missing.join(", "),
            p.display()
        );
    }
    Ok(())
}

/// The YARA rule sets installed with `filia models` (role `yara-rules`), if
/// `inspect.yara.enabled` and this FILia has the engine; with
/// `inspect.yara.rulesets`, only those. Missing or changed sets leave them
/// out (a scan checks named ones first, see [`yara_problems`]).
fn attach_yara(rules: &mut Ruleset, c: &filia_config::Yara) {
    let Ok(dir) = crate::models::model_dir(None) else {
        return;
    };
    attach_from(rules, &dir, c);
}

fn attach_from(rules: &mut Ruleset, dir: &filia_models::ModelDir, c: &filia_config::Yara) {
    use filia_models::State;
    if !c.enabled || !filia_inspect::yara::AVAILABLE {
        return;
    }
    let wanted = |id: &str| c.rulesets.is_empty() || c.rulesets.iter().any(|r| r == id);
    let m = dir.installed();
    for e in m
        .models
        .iter()
        .filter(|e| e.role == "yara-rules" && wanted(&e.id))
    {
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
        .filter(|(e, _)| wanted(&e.id))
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

/// The files under `p` (or `p` itself), sorted; notes the folders and
/// entries that could not be read.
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

pub fn bench(a: BenchArgs) -> Result<()> {
    let (e, rules) = prepare(&a.cfg)?;
    let files = collect(&a.paths)?;
    crate::bench::run(&files, &rules, crate::config::scope(&e.config), a.rounds)
}

pub fn inspect(a: InspectArgs) -> Result<()> {
    let (e, rules) = prepare(&a.cfg)?;
    let files = collect(&a.paths)?;
    let scope = crate::config::scope(&e.config);
    let par = crate::config::parallelism(&e.config);
    let (mut checked, mut shown, mut worst) = (0u64, 0u64, None::<Severity>);
    let mut covered = filia_core::CoverageCounts::default();
    // results arrive in path order, so the output is the same for every setting
    filia_inspect::inspect_files(&files, &rules, scope, par, |f, res| {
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
        if a.json {
            for h in &hits {
                worst = worst.max(Some(rules.rules[h.rule].info.severity));
                shown += 1;
            }
            let line = serde_json::json!({
                "path": f.to_string_lossy(),
                "findings": hits.iter().map(|h| {
                    let r = &rules.rules[h.rule].info;
                    serde_json::json!({
                        "rule": r.id,
                        "severity": r.severity,
                        "title": r.title,
                        "detail": h.detail,
                        "offset": h.offset,
                    })
                }).collect::<Vec<_>>(),
                "coverage": res.coverage,
            });
            println!("{line}");
            return;
        }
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
        match scope {
            Scope::All => "all by name and content",
            Scope::Content =>
                "every file of a known format by name and content, whatever its extension; others by name",
            Scope::Media => "photos, videos, PDFs and archives by name and content, others by name",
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
    let (cfg, test) = match &a.cmd {
        RulesCmd::List { cfg } => (cfg, None),
        RulesCmd::Test { dir, cfg } => (cfg, Some(dir)),
    };
    let (_, rules) = prepare(cfg)?;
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
    if let Some(dir) = test {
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

/// `scan --json-lines`: one JSON line per file with findings, or checked only in part, in the
/// format of the old `filia inspect --json` (path, findings: rule, severity, title, detail,
/// offset; coverage). Every severity; the consumer filters. `given` pairs each root as the
/// scan resolved it with the path named on the command line: the lines show the paths as
/// given (relative stays relative), in the order of the arguments, as `inspect --json` did.
/// The result file keeps the resolved, absolute paths.
pub fn print_json_lines(r: &ScanReport, given: &[(PathBuf, PathBuf)]) -> Result<()> {
    use std::io::Write;
    let Some(i) = &r.inspection else {
        return Ok(());
    };
    let mut coverage: Vec<(usize, PathBuf, &filia_core::FileCoverage)> = i
        .coverage
        .iter()
        .map(|c| {
            let (root, path) = as_given(&r.files[c.file].path, given);
            (root, path, c)
        })
        .collect();
    // per argument, then path order (that of `inspect`: each folder's entries sorted)
    coverage.sort_by(|x, y| x.0.cmp(&y.0).then_with(|| x.1.cmp(&y.1)));
    let title = |id: &str| -> String {
        i.rules
            .iter()
            .find(|x| x.id == id)
            .map_or_else(String::new, |x| x.title.clone())
    };
    let mut out = std::io::stdout().lock();
    for (_, path, c) in coverage {
        let mut hits: Vec<&filia_core::Finding> =
            i.findings.iter().filter(|f| f.file == c.file).collect();
        let partly = c.coverage.level == CoverageLevel::Partial;
        if hits.is_empty() && !partly {
            continue;
        }
        hits.sort_by_key(|x| std::cmp::Reverse(x.severity));
        let line = serde_json::json!({
            "path": path.to_string_lossy(),
            "findings": hits.iter().map(|h| serde_json::json!({
                "rule": h.rule,
                "severity": h.severity,
                "title": title(&h.rule),
                "detail": h.detail,
                "offset": h.offset,
            })).collect::<Vec<_>>(),
            "coverage": c.coverage,
        });
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// `path` (resolved by the scan) under the argument it was found through, as given: the index
/// of that argument and the path. The widest argument that holds it counts (the scan walks
/// only that one); a path under none stays as it is, after all others.
fn as_given(path: &Path, given: &[(PathBuf, PathBuf)]) -> (usize, PathBuf) {
    given
        .iter()
        .enumerate()
        .filter_map(|(n, (canon, shown))| {
            let rest = path.strip_prefix(canon).ok()?;
            let p = if rest.as_os_str().is_empty() {
                shown.clone()
            } else {
                shown.join(rest)
            };
            Some((canon.components().count(), n, p))
        })
        .min_by_key(|(depth, n, _)| (*depth, *n))
        .map_or_else(|| (given.len(), path.to_path_buf()), |(_, n, p)| (n, p))
}

/// The findings of a scan with `inspect.enabled`, before the read issues.
pub fn print_findings(r: &ScanReport, out: Option<&PathBuf>, min: Severity) {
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
    let serious: Vec<_> = i.findings.iter().filter(|f| f.severity >= min).collect();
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
