//! The anomaly-check add-on on the command line: `filia inspect`, `filia rules`,
//! and the findings in the scan summary.

use anyhow::{Context, Result, bail};
use filia_core::{ScanReport, Severity};
use filia_inspect::Ruleset;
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
    /// Load more rules from a folder of .toml rule files (repeatable).
    #[arg(long, value_name = "DIR")]
    rules: Vec<PathBuf>,
    /// Check every file, not only photos and videos (by extension).
    #[arg(long)]
    all_files: bool,
    /// Show only findings of at least this severity (info, low, medium, high).
    #[arg(long, default_value = "info", value_parser = severity)]
    min: Severity,
    /// Exit with status 1 if a finding of at least this severity is found.
    #[arg(long, value_parser = severity)]
    fail_on: Option<Severity>,
}

#[derive(clap::Args)]
pub struct RulesArgs {
    /// Load more rules from a folder of .toml rule files (repeatable).
    #[arg(long, value_name = "DIR")]
    rules: Vec<PathBuf>,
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

fn files_in(p: &Path, out: &mut Vec<PathBuf>) {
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

pub fn inspect(a: InspectArgs) -> Result<()> {
    let rules = Ruleset::load(&a.rules).context("cannot load the inspection rules")?;
    let mut files = Vec::new();
    for p in &a.paths {
        if !p.exists() {
            bail!("{} does not exist", p.display());
        }
        files_in(p, &mut files);
    }
    let (mut checked, mut shown, mut worst) = (0u64, 0u64, None::<Severity>);
    for f in files
        .iter()
        .filter(|f| a.all_files || filia_inspect::in_scope(f))
    {
        checked += 1;
        let hits = match filia_inspect::inspect_path(f, &rules) {
            Ok((_, h)) => h,
            Err(e) => {
                eprintln!("{}: cannot read: {e}", f.display());
                continue;
            }
        };
        let mut hits: Vec<_> = hits
            .into_iter()
            .filter(|h| rules.rules[h.rule].info.severity >= a.min)
            .collect();
        if hits.is_empty() {
            continue;
        }
        hits.sort_by(|x, y| {
            rules.rules[y.rule]
                .info
                .severity
                .cmp(&rules.rules[x.rule].info.severity)
        });
        println!("{}", f.display());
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
    }
    eprintln!(
        "Checked {checked} {} with {} rules ({}): {shown} finding(s).",
        if a.all_files {
            "files"
        } else {
            "photos and videos"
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
    let rules = Ruleset::load(&a.rules).context("cannot load the inspection rules")?;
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
    Ok(())
}

/// The findings of `scan --inspect`, before the read issues.
pub fn print_findings(r: &ScanReport, out: Option<&PathBuf>) {
    let Some(i) = &r.inspection else { return };
    let count = |s: Severity| i.findings.iter().filter(|f| f.severity == s).count();
    eprintln!();
    eprintln!(
        "Inspected {} photos and videos{}: {} high, {} medium, {} low, {} info",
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
