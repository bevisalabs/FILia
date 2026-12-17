//! Test cases of a rules repository (`tests/<ruleset>/*.toml`): each case
//! describes the facts of one imagined file and whether a rule must fire on
//! it. Run by `filia rules --test` and by FILia's own tests.

use crate::analysis::{Analysis, RegionKind};
use crate::rules::{RuleError, Ruleset};
use crate::vocab;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseFile {
    ruleset: String,
    #[serde(default, rename = "case")]
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    rule: String,
    fires: bool,
    #[serde(default)]
    signals: Vec<String>,
    #[serde(default)]
    text: Option<String>,
    /// Region of `text`; default "metadata".
    #[serde(default)]
    region: Option<String>,
    /// Detected content type.
    #[serde(default, rename = "type")]
    detected: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    note: Option<String>,
}

/// The outcome of a run.
#[derive(Debug, Default)]
pub struct CaseReport {
    pub run: usize,
    pub passed: usize,
    /// One line per failed case or missing coverage.
    pub problems: Vec<String>,
}

impl CaseReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

fn case_files(d: &Path, out: &mut Vec<PathBuf>) -> Result<(), RuleError> {
    let rd = std::fs::read_dir(d).map_err(|source| RuleError::Io {
        path: d.to_path_buf(),
        source,
    })?;
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    v.sort();
    for p in v {
        if p.is_dir() {
            case_files(&p, out)?;
        } else if p.extension().is_some_and(|e| e == "toml") {
            out.push(p);
        }
    }
    Ok(())
}

/// Runs every case under `dir` (a checkout's `tests/`, or the checkout itself)
/// against `rules`. Every rule of a ruleset named in the cases needs a case
/// where it fires; text rules also one where they stay silent.
pub fn run_cases(rules: &Ruleset, dir: &Path) -> Result<CaseReport, RuleError> {
    let dir = if dir.join("tests").is_dir() && dir.join("rulesets").is_dir() {
        dir.join("tests")
    } else {
        dir.to_path_buf()
    };
    let mut files = Vec::new();
    case_files(&dir, &mut files)?;
    let mut report = CaseReport::default();
    let mut sets = BTreeSet::new();
    let mut positive = BTreeSet::new();
    let mut negative = BTreeSet::new();
    for f in &files {
        let src = std::fs::read_to_string(f).map_err(|source| RuleError::Io {
            path: f.clone(),
            source,
        })?;
        let file: CaseFile = toml::from_str(&src).map_err(|e| RuleError::Invalid {
            origin: f.display().to_string(),
            message: e.to_string(),
        })?;
        let prefix = format!("{}@", file.ruleset);
        if !rules.names.iter().any(|n| n.starts_with(&prefix)) {
            report.problems.push(format!(
                "{}: ruleset {} is not loaded",
                f.display(),
                file.ruleset
            ));
            continue;
        }
        sets.insert(prefix.clone());
        for (n, c) in file.cases.iter().enumerate() {
            let at = format!("{} case {} ({})", f.display(), n + 1, c.rule);
            let Some(idx) = rules
                .rules
                .iter()
                .position(|r| r.info.id == c.rule && r.info.ruleset.starts_with(&prefix))
            else {
                report
                    .problems
                    .push(format!("{at}: no such rule in {}", file.ruleset));
                continue;
            };
            let a = match analysis_of(c) {
                Ok(a) => a,
                Err(e) => {
                    report.problems.push(format!("{at}: {e}"));
                    continue;
                }
            };
            report.run += 1;
            let fired = rules.evaluate(&a).iter().any(|h| h.rule == idx);
            if fired == c.fires {
                report.passed += 1;
            } else if c.fires {
                report
                    .problems
                    .push(format!("{at}: expected the rule to fire, it did not"));
            } else {
                report
                    .problems
                    .push(format!("{at}: expected the rule to stay silent, it fired"));
            }
            if c.fires {
                positive.insert(idx);
            } else {
                negative.insert(idx);
            }
        }
    }
    for (i, r) in rules.rules.iter().enumerate() {
        if !sets.iter().any(|p| r.info.ruleset.starts_with(p)) {
            continue;
        }
        if !positive.contains(&i) {
            report
                .problems
                .push(format!("{}: no test case where it fires", r.info.id));
        }
        if r.has_text() && !negative.contains(&i) {
            report.problems.push(format!(
                "{}: text rule without a case where it stays silent",
                r.info.id
            ));
        }
    }
    Ok(report)
}

/// The facts a case describes, as the rules see them.
fn analysis_of(c: &Case) -> Result<Analysis, String> {
    let mut a = Analysis::default();
    if let Some(t) = &c.detected {
        a.detected = Some(
            vocab::TYPES
                .iter()
                .find(|x| **x == t.as_str())
                .copied()
                .ok_or_else(|| format!("unknown type {t:?}"))?,
        );
    }
    for s in &c.signals {
        if !vocab::SIGNALS.contains(&s.as_str()) {
            return Err(format!("unknown signal {s:?}"));
        }
        a.signal(s.clone(), "test case", None);
    }
    if let Some(t) = &c.text {
        let region = c.region.as_deref().unwrap_or("metadata");
        let kind = RegionKind::parse(region).ok_or_else(|| format!("unknown region {region:?}"))?;
        a.region(kind, format!("test {region}"), 0, t.as_bytes().to_vec());
    }
    Ok(a)
}
