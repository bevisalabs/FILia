//! The anomaly-check add-on on the command line: `filia inspect`, `filia rules`,
//! and the findings in the scan summary.

use crate::config::{ConfigArgs, Effective};
use anyhow::{Context, Result, bail};
use filia_core::{ScanReport, Severity};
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
    /// Print one JSON line per file with findings instead of text.
    #[arg(long)]
    json: bool,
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
    let rules = load_rules(&e.config.inspect.rules)?;
    crate::config::apply_inspect_settings(&e.config);
    Ok((e, rules))
}

pub(crate) fn collect(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for p in paths {
        if !p.exists() {
            bail!("{} does not exist", p.display());
        }
        files_in(p, &mut files);
    }
    Ok(files)
}

/// Loads the rules and tells about replaced bundled rulesets (on stderr).
pub fn load_rules(paths: &[PathBuf]) -> Result<Ruleset> {
    let rules = Ruleset::load(paths).context("cannot load the inspection rules")?;
    for n in &rules.notes {
        eprintln!("Rules: {n}");
    }
    Ok(rules)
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
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            if let Ok(rd) = std::fs::read_dir(p) {
                let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                v.sort();
                for c in v {
                    files_in(&c, out);
                }
            }
        }
        Ok(m) if m.is_file() => out.push(p.to_path_buf()),
        _ => {}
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
    // results arrive in path order, so the output is the same for every setting
    filia_inspect::inspect_files(&files, &rules, scope, par, |f, res| {
        checked += 1;
        let hits = match res {
            Ok(h) => h,
            Err(e) => {
                eprintln!("{}: cannot read: {e}", shown_path(f));
                return;
            }
        };
        let mut hits: Vec<_> = hits
            .into_iter()
            .filter(|h| rules.rules[h.rule].info.severity >= a.min)
            .collect();
        if hits.is_empty() {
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
            });
            println!("{line}");
            return;
        }
        println!("{}", shown_path(f));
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
        if scope == Scope::All {
            "all by name and content"
        } else {
            "photos, videos, PDFs and archives by name and content, others by name"
        },
        rules.rules.len(),
        rules.names.join(", ")
    );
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

/// The findings of a scan with `inspect.enabled`, before the read issues.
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
