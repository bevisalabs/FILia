//! FILia inspection add-on: looks for anomalies in photo and video files that
//! can be dangerous for the programs that process them (thumbnailers, photo
//! managers, metadata tools): disguised formats, data appended after the
//! image, broken structures, and code or commands in metadata.
//!
//! It is optional (`filia scan --inspect`), read-only, and never decodes
//! pixels or runs anything. Built-in format checks produce *signals* and text
//! *regions*; rules (TOML, see `rules/` and `docs/RULES.md`) turn them into
//! findings. The bundled rules are compiled in; more can be loaded from folders.

pub mod analysis;
pub mod cases;
pub mod detect;
mod formats;
pub mod names;
pub mod rules;
pub mod source;
pub mod vocab;

pub use analysis::{Analysis, Region, RegionKind, Signal, analyze, analyze_name};
pub use rules::{Hit, RuleError, Ruleset};

use filia_core::{Change, Event, Finding, Inspection, Phase, Progress, RuleInfo, ScanReport};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// The file name of `path` as text, and whether that text is lossless.
fn name_of(path: &Path) -> (String, bool) {
    match path.file_name() {
        Some(n) => match n.to_str() {
            Some(s) => (s.to_string(), true),
            None => (n.to_string_lossy().into_owned(), false),
        },
        None => (String::new(), true),
    }
}

/// Analyses one file and applies the rules.
pub fn inspect_path(path: &Path, rules: &Ruleset) -> std::io::Result<(Analysis, Vec<Hit>)> {
    let mut src = source::FileBytes::open(path)?;
    let (name, lossless) = name_of(path);
    let a = analysis::analyze_named(&mut src, &name, lossless)?;
    let hits = rules.evaluate(&a);
    Ok((a, hits))
}

/// Applies the rules to the name of `path` only, without reading the file.
pub fn inspect_name(path: &Path, rules: &Ruleset) -> (Analysis, Vec<Hit>) {
    let (name, lossless) = name_of(path);
    let a = analyze_name(&name, lossless);
    let hits = rules.evaluate(&a);
    (a, hits)
}

/// Inspects a file: photos and videos completely, every other file by its
/// name only.
pub fn inspect_file(path: &Path, rules: &Ruleset) -> std::io::Result<(Analysis, Vec<Hit>)> {
    if in_scope(path) {
        inspect_path(path, rules)
    } else {
        Ok(inspect_name(path, rules))
    }
}

/// `s` with characters that a terminal or a reader would not show as they are
/// (control characters, escape sequences, direction overrides, invisible
/// characters) written as `<U+XXXX>`. Use it for every file name and detail
/// FILia prints: names are attacker-controlled.
pub fn visible(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || names::is_invisible(c) || matches!(c as u32, 0x2028 | 0x2029) {
            out.push_str(&format!("<U+{:04X}>", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a file is in the add-on's scope: photos and videos, by extension.
pub fn in_scope(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    detect::ext_class(&analysis::extension(&name)) != detect::Class::Other
}

/// Inspects the photos and videos of a report and stores the result in
/// `report.inspection`. On a rescan, findings of unchanged files are taken from
/// `previous` if it was inspected with the same rulesets.
pub fn inspect_report<P: Progress + ?Sized>(
    report: &mut ScanReport,
    rules: &Ruleset,
    previous: Option<&ScanReport>,
    progress: &P,
) {
    let reuse: HashMap<&Path, Vec<&Finding>> = previous
        .and_then(|p| p.inspection.as_ref().map(|i| (p, i)))
        .filter(|(_, i)| i.rulesets == rules.names)
        .map(|(p, i)| {
            let mut m: HashMap<&Path, Vec<&Finding>> = HashMap::new();
            for f in &i.findings {
                m.entry(p.files[f.file].path.as_path()).or_default().push(f);
            }
            m
        })
        .unwrap_or_default();
    let can_reuse = previous.is_some_and(|p| {
        p.inspection
            .as_ref()
            .is_some_and(|i| i.rulesets == rules.names)
    });
    let files: Vec<usize> = report
        .files
        .iter()
        .filter(|f| f.hardlink_of.is_none())
        .map(|f| f.id)
        .collect();
    let (old, new): (Vec<usize>, Vec<usize>) = files
        .iter()
        .partition(|&&id| can_reuse && report.files[id].change == Some(Change::Unchanged));
    let mut findings: Vec<Finding> = Vec::new();
    for &id in &old {
        for f in reuse
            .get(report.files[id].path.as_path())
            .into_iter()
            .flatten()
        {
            findings.push(Finding {
                file: id,
                ..(*f).clone()
            });
        }
    }
    progress.event(Event::PhaseStarted {
        phase: Phase::Inspect,
        total: new.len() as u64,
        total_bytes: 0,
    });
    let fresh: Vec<Finding> = new
        .par_iter()
        .flat_map_iter(|&id| {
            let f = &report.files[id];
            // empty files have no content to check, only a name
            let res = if f.size > 0 {
                inspect_file(&f.path, rules)
            } else {
                Ok(inspect_name(&f.path, rules))
            };
            progress.event(Event::Advanced {
                phase: Phase::Inspect,
                bytes: 0,
            });
            let hits = res.map(|(_, h)| h).unwrap_or_default();
            hits.into_iter().map(move |h| Finding {
                file: id,
                rule: rules.rules[h.rule].info.id.clone(),
                severity: rules.rules[h.rule].info.severity,
                detail: h.detail,
                offset: h.offset,
                evidence: h.evidence,
            })
        })
        .collect();
    progress.event(Event::PhaseFinished {
        phase: Phase::Inspect,
    });
    findings.extend(fresh);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.rule.cmp(&b.rule))
    });
    let fired: BTreeMap<&str, &RuleInfo> = rules
        .rules
        .iter()
        .map(|r| (r.info.id.as_str(), &r.info))
        .collect();
    let mut used: Vec<RuleInfo> = findings
        .iter()
        .map(|f| f.rule.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|id| fired.get(id).map(|r| (*r).clone()))
        .collect();
    used.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
    report.inspection = Some(Inspection {
        rulesets: rules.names.clone(),
        inspected: files.len() as u64,
        reused: old.len() as u64,
        findings,
        rules: used,
    });
}
