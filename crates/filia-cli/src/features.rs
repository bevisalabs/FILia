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
    /// The `[inspect]` table applies: its rules (the ids of the rules that
    /// fire are part of each line), time limit and open archives.
    #[command(flatten)]
    cfg: crate::config::ConfigArgs,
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
    let (_, rules) = crate::inspect::prepare(&a.cfg)?;
    let mut unreadable = Vec::new();
    let files = crate::inspect::collect_noting(&a.paths, &mut unreadable)?;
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
