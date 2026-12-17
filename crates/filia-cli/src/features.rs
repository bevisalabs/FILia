//! `filia features`: the facts the checks find in each file, as numbers, one
//! JSON line per file and per file inside it. FILia-detect-train builds its
//! training data with this command, so models see exactly what FILia computes.
//!
//! The lines of the files inside a file come as they are found, before the
//! line of the file itself (nothing is held back, however many there are).
//! The exit status is an error when any file or folder could not be read.
//! The line of a file also sums up the files inside it (`inner.*` columns),
//! so a model can score one line per inspected file.

use anyhow::{Context, Result, bail};
use filia_inspect::{Ruleset, features, source};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct FeaturesArgs {
    /// Files or folders (searched recursively).
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Output as JSON lines (the only format; accepted for clarity in scripts).
    #[arg(long)]
    jsonl: bool,
    /// Load more rules, as for `filia inspect`; the ids of the rules that fire
    /// are part of each line.
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Most seconds one file may take (0: no limit).
    #[arg(long, value_name = "SECS", default_value_t = crate::inspect::DEFAULT_TIME_LIMIT)]
    time_limit: u64,
    /// Most temporary disk space per file in GiB, as for `filia inspect`.
    #[arg(long, value_name = "GIB", default_value_t = crate::inspect::DEFAULT_TEMP_LIMIT_GIB)]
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
    /// Open archives, compressed files and PDF attachments (off by default, as
    /// for `filia inspect`).
    #[arg(long)]
    open_archives: bool,
    /// Write to FILE instead of standard output.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Serialize)]
struct Line<'a> {
    /// The file on disk.
    path: String,
    /// For a file inside it: the way in (archive members, attached files,
    /// appended data), outermost first; empty for the file itself.
    inside: &'a [String],
    /// Rule ids that fire on this file (not on the files inside it).
    rules: Vec<&'a str>,
    /// The highest severity of those rules (`null`: none fired). The
    /// highest over a file's lines is what `filia inspect` reports for it.
    severity: Option<&'static str>,
    #[serde(flatten)]
    features: features::Features,
}

pub fn run(a: FeaturesArgs) -> Result<()> {
    crate::inspect::set_models(a.models.clone(), a.models_manifest.clone());
    let rules = crate::inspect::load_rules(&a.rules)?;
    crate::inspect::set_time_limit(a.time_limit);
    crate::inspect::set_temp_limit(a.temp_limit);
    filia_inspect::containers::set_open(a.open_archives);
    let mut files = Vec::new();
    let mut unreadable = Vec::new();
    for p in &a.paths {
        if !p.exists() {
            bail!("{} does not exist", p.display());
        }
        crate::inspect::files_in_noting(p, &mut files, &mut unreadable);
    }
    for u in &unreadable {
        eprintln!("{u}: cannot read");
    }
    let mut out: Box<dyn Write> = match &a.output {
        Some(f) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(f).with_context(|| format!("cannot create {}", f.display()))?,
        )),
        None => Box::new(std::io::BufWriter::new(std::io::stdout().lock())),
    };
    let (mut n, mut failed) = (0u64, unreadable.len() as u64);
    for f in &files {
        let path = f.to_string_lossy().into_owned();
        let (name, lossless) = match f.file_name() {
            Some(x) => match x.to_str() {
                Some(s) => (s.to_string(), true),
                None => (x.to_string_lossy().into_owned(), false),
            },
            None => (String::new(), true),
        };
        let mut src = match source::FileBytes::open(f) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}: cannot read: {e}", crate::inspect::shown_path(f));
                failed += 1;
                continue;
            }
        };
        let mut write_err: Option<std::io::Error> = None;
        let mut nesting = features::Nesting::default();
        let res =
            filia_inspect::analysis::analyze_for_features(&mut src, &name, lossless, &mut |m| {
                let mut feats =
                    features::of(&m.analysis, &m.name, m.path.len(), m.profile.as_ref());
                nesting.finish(&m.path, &mut feats);
                let (rules, severity) = fired(&rules, &m.analysis);
                let line = Line {
                    path: path.clone(),
                    inside: &m.path,
                    rules,
                    severity,
                    features: feats,
                };
                if write_err.is_none() {
                    let json = serde_json::to_string(&line).expect("features serialize");
                    if let Err(e) = writeln!(out, "{json}") {
                        write_err = Some(e);
                    }
                }
            });
        if let Some(e) = write_err {
            return Err(e).context("cannot write the features");
        }
        match res {
            Ok((top, profile)) => {
                let mut feats = features::of(&top, &name, 0, Some(&profile));
                nesting.finish(&[], &mut feats);
                let (rules, severity) = fired(&rules, &top);
                let line = Line {
                    path: path.clone(),
                    inside: &[],
                    rules,
                    severity,
                    features: feats,
                };
                writeln!(out, "{}", serde_json::to_string(&line)?)?;
                n += 1;
            }
            Err(e) => {
                eprintln!("{}: cannot read: {e}", crate::inspect::shown_path(f));
                failed += 1;
            }
        }
    }
    out.flush()?;
    eprintln!(
        "Features (schema {}) of {n} file(s){}.",
        features::SCHEMA,
        if failed > 0 {
            format!(", {failed} could not be read")
        } else {
            String::new()
        }
    );
    if failed > 0 {
        bail!("{failed} file(s) or folder(s) could not be read; the output is incomplete");
    }
    Ok(())
}

/// The ids of the rules that fire on `a`, and the highest of their severities.
fn fired<'r>(
    rules: &'r Ruleset,
    a: &filia_inspect::Analysis,
) -> (Vec<&'r str>, Option<&'static str>) {
    let hits = rules.evaluate(a);
    let top = hits
        .iter()
        .map(|h| rules.rules[h.rule].info.severity)
        .max()
        .map(|s| s.as_str());
    let ids = hits
        .into_iter()
        .map(|h| rules.rules[h.rule].info.id.as_str())
        .collect();
    (ids, top)
}
