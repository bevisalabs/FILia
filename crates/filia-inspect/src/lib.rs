//! FILia inspection add-on: looks for anomalies in photo and video files, PDF
//! documents and archives that can be dangerous for the programs that process
//! them (thumbnailers, photo managers, metadata tools, viewers): disguised
//! formats, data appended after the image, broken structures, code or commands
//! in metadata, active content in PDFs, and the same in every file inside an
//! archive.
//!
//! It is optional (`filia scan --inspect`), read-only, and never decodes
//! pixels or runs anything. It works in stages:
//!
//! 1. **identify** the real type of a file from its content ([`detect`], with
//!    the `file-format` crate as fallback for types FILia doesn't know itself);
//! 2. **walk** the file's structure through the whole file, with no size limit,
//!    unpacking archives, compressed streams and attached files and checking
//!    each of them the same way ([`formats`], [`containers`]); only time and
//!    memory are guarded;
//! 3. **rules** (TOML, from the FILia-detect repository) turn the *signals* and
//!    text *regions* of stages 1–2 into findings.
//!
//! Stages 4 (tree model) and 5 (sandbox) are planned add-ons. [`features`] gives
//! the facts of stages 1–2 as numbers for training the models.
//!
//! Which files are read is decided by name *and* content ([`Scope`]): a
//! photo, video, PDF or archive is checked completely whatever it is called.
//! Every inspected file gets a [`Coverage`] ([`coverage`]): fully checked,
//! partly (and why), by name only, or not at all (and why).

pub mod analysis;
pub mod cases;
pub mod containers;
pub mod coverage;
pub mod detect;
pub mod features;
mod formats;
pub mod names;
pub mod rules;
pub mod source;
pub mod vocab;
pub mod yara;

pub use analysis::{
    Analysis, Member, Region, RegionKind, Signal, analyze, analyze_name, analyze_with,
};
pub use formats::pcm::{Stats as PcmStats, Thresholds as PcmThresholds};
pub use rules::{Hit, RuleError, Ruleset};

use filia_core::{
    Change, Coverage, CoverageCounts, Event, FileCoverage, Finding, Inspection, Phase, Progress,
    RuleInfo, ScanReport,
};
use rayon::prelude::*;
use source::Bytes as _;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};

/// How an inspection uses threads. Every setting gives the same findings in the
/// same order; only the speed differs (`filia inspect --benchmark` measures it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Parallelism {
    /// Files inspected at the same time; `None` = number of CPUs.
    pub threads: Option<usize>,
    /// Also spread the rules of one file over the threads: helps when a few
    /// files with much text (metadata, scripts) take most of the time.
    pub split_rules: bool,
}

impl Parallelism {
    /// A thread pool with [`threads`](Self::threads) workers.
    pub fn pool(&self) -> io::Result<rayon::ThreadPool> {
        let mut b = rayon::ThreadPoolBuilder::new().thread_name(|i| format!("filia-inspect-{i}"));
        if let Some(n) = self.threads {
            b = b.num_threads(n.max(1));
        }
        b.build().map_err(io::Error::other)
    }

    fn evaluate(&self, rules: &Ruleset, a: &Analysis) -> Vec<Hit> {
        if self.split_rules {
            rules.evaluate_parallel(a)
        } else {
            rules.evaluate(a)
        }
    }
}

/// Which files are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Photos, videos, PDFs and archives by name and content, every other file
    /// by name only. Whether a file is one of them is decided by its
    /// extension only ([`in_scope`]).
    Media,
    /// Every file whose content is a known format (stage 1 identifies it by
    /// its first bytes: photos, videos, PDFs, archives, programs), whatever
    /// its extension, and the files of [`Scope::Media`]; every file by name
    /// ([`detect::known_by_content`]): a ZIP called `notes.dat` is checked as
    /// an archive.
    Content,
    /// Every file by name and content.
    All,
}

impl Scope {
    /// Whether the content of `path` is read in this scope.
    pub fn reads(self, path: &Path) -> bool {
        match self {
            Scope::All => true,
            Scope::Media => in_scope(path),
            Scope::Content => in_scope(path) || identified_by_content(path),
        }
    }
}

/// Whether FILia knows the format of `path` by its first [`HEAD`] bytes
/// ([`detect::known_by_content`]); `false` if it cannot be read.
pub fn identified_by_content(path: &Path) -> bool {
    source::FileBytes::open(path)
        .and_then(|mut src| src.read(0, HEAD))
        .is_ok_and(|head| detect::known_by_content(&head))
}

/// Files handed to the workers at a time by [`inspect_files`]: results come
/// back in path order after each batch, so output can start before the end.
pub const BATCH: usize = 256;

/// Bytes read from a file to decide by its content whether it is in scope
/// (the same amount stage 1 looks at).
pub const HEAD: usize = 4096;

/// The result of inspecting one file: the rules' hits (in the file and in
/// every file inside it) and how far the file was looked at.
#[derive(Debug)]
pub struct Outcome {
    pub hits: Vec<Hit>,
    pub coverage: Coverage,
}

/// Inspects one file in `scope`. Never fails: a file that cannot be read
/// still gets its name checked, and its coverage says why the rest was not.
fn inspect_one(path: &Path, rules: &Ruleset, scope: Scope, par: &Parallelism) -> Outcome {
    let (name, lossless) = name_of(path);
    let by_name = |coverage: Coverage| Outcome {
        hits: par.evaluate(rules, &analyze_name(&name, lossless)),
        coverage,
    };
    let mut src = match source::FileBytes::open(path) {
        Ok(s) => s,
        Err(e) => return by_name(coverage::unreadable(&e)),
    };
    let empty = src.is_empty();
    let reads = match scope {
        Scope::All => true,
        Scope::Media => in_scope(path),
        Scope::Content => {
            in_scope(path)
                || !empty && {
                    // not a photo, video, PDF or archive by name: maybe by content
                    let head = match src.read(0, HEAD) {
                        Ok(h) => h,
                        Err(e) => return by_name(coverage::unreadable(&e)),
                    };
                    if !detect::known_by_content(&head) {
                        return by_name(coverage::name_only(scope, Some(&head)));
                    }
                    true
                }
        }
    };
    if !reads {
        return by_name(if empty {
            coverage::empty()
        } else {
            coverage::name_only(scope, None)
        });
    }
    let mut inner = Vec::new();
    let mut track = coverage::Tracker::default();
    let res =
        analysis::analyze_with_yara(&mut src, &name, lossless, rules.yara.as_deref(), &mut |m| {
            track.member(&m);
            inner.extend(
                par.evaluate(rules, &m.analysis)
                    .into_iter()
                    .map(|h| h.inside(&m)),
            );
        });
    match res {
        Ok(a) => {
            let mut hits = par.evaluate(rules, &a);
            hits.extend(inner);
            Outcome {
                hits,
                // an empty file has nothing but its name to check
                coverage: if empty {
                    coverage::empty()
                } else {
                    track.finish(&a)
                },
            }
        }
        Err(e) => by_name(coverage::unreadable(&e)),
    }
}

/// Inspects `paths` on a pool of `par.threads` workers and calls `each` for
/// every file, in the order of `paths`, from one thread at a time. A file
/// that cannot be read comes with [`CoverageLevel::None`](filia_core::CoverageLevel::None)
/// and the reason in its coverage (its name is still checked).
pub fn inspect_files<F>(
    paths: &[PathBuf],
    rules: &Ruleset,
    scope: Scope,
    par: Parallelism,
    mut each: F,
) -> io::Result<()>
where
    F: FnMut(&Path, Outcome) + Send,
{
    par.pool()?.install(|| {
        for batch in paths.chunks(BATCH) {
            let done: Vec<Outcome> = batch
                .par_iter()
                .map(|p| inspect_one(p, rules, scope, &par))
                .collect();
            for (p, r) in batch.iter().zip(done) {
                each(p, r);
            }
        }
    });
    Ok(())
}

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

/// Analyses one file and applies the rules, to the file and to every file
/// inside it (their hits say where they are, see [`Hit::inside`]).
pub fn inspect_path(path: &Path, rules: &Ruleset) -> std::io::Result<(Analysis, Vec<Hit>)> {
    let mut src = source::FileBytes::open(path)?;
    let (name, lossless) = name_of(path);
    let mut inner = Vec::new();
    let a =
        analysis::analyze_with_yara(&mut src, &name, lossless, rules.yara.as_deref(), &mut |m| {
            inner.extend(
                rules
                    .evaluate(&m.analysis)
                    .into_iter()
                    .map(|h| h.inside(&m)),
            );
        })?;
    let mut hits = rules.evaluate(&a);
    hits.extend(inner);
    Ok((a, hits))
}

/// Applies the rules to the name of `path` only, without reading the file.
pub fn inspect_name(path: &Path, rules: &Ruleset) -> (Analysis, Vec<Hit>) {
    let (name, lossless) = name_of(path);
    let a = analyze_name(&name, lossless);
    let hits = rules.evaluate(&a);
    (a, hits)
}

/// Inspects a file: photos, videos, PDFs and archives completely, every other
/// file by its name only.
pub fn inspect_file(path: &Path, rules: &Ruleset) -> std::io::Result<(Analysis, Vec<Hit>)> {
    if in_scope(path) {
        inspect_path(path, rules)
    } else {
        Ok(inspect_name(path, rules))
    }
}

/// Inspects a file as `scope` says, in the order and with the result of
/// [`inspect_files`], on the current thread.
pub fn inspect_covered(path: &Path, rules: &Ruleset, scope: Scope) -> Outcome {
    inspect_one(path, rules, scope, &Parallelism::default())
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

/// Whether a file's content is in the add-on's default scope by its name:
/// photos, videos, PDFs and archives, by extension ([`Scope::Media`]).
pub fn in_scope(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    detect::ext_in_scope(&analysis::extension(&name))
}

/// The inspection settings that change findings, as tags stored next to the
/// rulesets of a report: a rescan reuses findings of unchanged files only if
/// these are the same (e.g. a file inspected without `inspect.open_archives` is
/// checked again when archives are opened).
pub fn settings_tags() -> Vec<String> {
    settings_tags_for(Scope::Media)
}

/// [`settings_tags`] for an inspection of `scope`: each scope reads other
/// files, so findings of one are not reused by another (results of versions
/// before the coverage field have none and are not reused either).
pub fn settings_tags_for(scope: Scope) -> Vec<String> {
    let mut v = vec![match scope {
        Scope::Media => "setting:scope=media".to_string(),
        Scope::Content => "setting:scope=content".to_string(),
        Scope::All => "setting:scope=all".to_string(),
    }];
    if containers::open() {
        v.push("setting:open-archives".to_string());
        v.push(match source::temp_limit() {
            Some(l) => format!("setting:temp-limit={}MiB", l >> 20),
            None => "setting:temp-limit=none".to_string(),
        });
    }
    v.push(match source::time_limit() {
        Some(l) => format!("setting:time-limit={}s", l.as_secs()),
        None => "setting:time-limit=none".to_string(),
    });
    v
}

/// Inspects the files of a report (photos, videos, PDFs and archives, by
/// name or content, completely; every file by name) and stores the result,
/// with the coverage of every file, in `report.inspection`. On a rescan, findings of unchanged files are taken from
/// `previous` if it was inspected with the same rulesets and settings
/// (see [`settings_tags`]).
pub fn inspect_report<P: Progress + ?Sized>(
    report: &mut ScanReport,
    rules: &Ruleset,
    previous: Option<&ScanReport>,
    progress: &P,
) {
    // a pool with the default settings can always be built
    let _ = inspect_report_with(report, rules, previous, progress, Parallelism::default());
}

/// [`inspect_report`] with its own thread settings. Fails only if the thread
/// pool cannot be created; the report is then left as it was.
pub fn inspect_report_with<P: Progress + ?Sized>(
    report: &mut ScanReport,
    rules: &Ruleset,
    previous: Option<&ScanReport>,
    progress: &P,
    par: Parallelism,
) -> io::Result<()> {
    inspect_report_scoped(report, rules, previous, progress, par, Scope::Media)
}

/// [`inspect_report_with`] for a scope: [`Scope::All`] reads every file by
/// content, not only photos, videos, PDFs and archives.
pub fn inspect_report_scoped<P: Progress + ?Sized>(
    report: &mut ScanReport,
    rules: &Ruleset,
    previous: Option<&ScanReport>,
    progress: &P,
    par: Parallelism,
    scope: Scope,
) -> io::Result<()> {
    let pool = par.pool()?;
    // what the findings depend on: the rulesets and the settings that change them
    let tags: Vec<String> = rules
        .names
        .iter()
        .cloned()
        .chain(settings_tags_for(scope))
        .collect();
    let reuse: HashMap<&Path, Vec<&Finding>> = previous
        .and_then(|p| p.inspection.as_ref().map(|i| (p, i)))
        .filter(|(_, i)| i.rulesets == tags)
        .map(|(p, i)| {
            let mut m: HashMap<&Path, Vec<&Finding>> = HashMap::new();
            for f in &i.findings {
                m.entry(p.files[f.file].path.as_path()).or_default().push(f);
            }
            m
        })
        .unwrap_or_default();
    // the coverage of the previous scan's files: a file without one (a result
    // of an older FILia) is inspected again
    let reuse_coverage: HashMap<&Path, &Coverage> = previous
        .and_then(|p| p.inspection.as_ref().map(|i| (p, i)))
        .filter(|(_, i)| i.rulesets == tags)
        .map(|(p, i)| {
            i.coverage
                .iter()
                .filter_map(|c| Some((p.files.get(c.file)?.path.as_path(), &c.coverage)))
                .collect()
        })
        .unwrap_or_default();
    let files: Vec<usize> = report
        .files
        .iter()
        .filter(|f| f.hardlink_of.is_none())
        .map(|f| f.id)
        .collect();
    let (old, new): (Vec<usize>, Vec<usize>) = files.iter().partition(|&&id| {
        report.files[id].change == Some(Change::Unchanged)
            && reuse_coverage.contains_key(report.files[id].path.as_path())
    });
    let mut findings: Vec<Finding> = Vec::new();
    let mut coverage: Vec<FileCoverage> = Vec::with_capacity(files.len());
    // only findings of these rules: not those added later by others (the
    // sandbox of phase 5 adds its own, which it renews itself)
    let known: std::collections::HashSet<&str> =
        rules.rules.iter().map(|r| r.info.id.as_str()).collect();
    for &id in &old {
        coverage.push(FileCoverage {
            file: id,
            coverage: reuse_coverage[report.files[id].path.as_path()].clone(),
        });
        for f in reuse
            .get(report.files[id].path.as_path())
            .into_iter()
            .flatten()
            .filter(|f| known.contains(f.rule.as_str()))
        {
            let f = Finding {
                file: id,
                ..(*f).clone()
            };
            progress.finding(&report.files[id].path, &f);
            findings.push(f);
        }
    }
    progress.event(Event::PhaseStarted {
        phase: Phase::Inspect,
        total: new.len() as u64,
        total_bytes: 0,
    });
    let files_ref = &report.files;
    let fresh: Vec<(usize, Vec<Finding>, Coverage)> = pool.install(|| {
        new.par_iter()
            .map(|&id| {
                let f = &files_ref[id];
                // empty files have no content to check, only a name
                let out = if f.size > 0 {
                    inspect_one(&f.path, rules, scope, &par)
                } else {
                    let (name, lossless) = name_of(&f.path);
                    Outcome {
                        hits: par.evaluate(rules, &analyze_name(&name, lossless)),
                        coverage: coverage::empty(),
                    }
                };
                progress.event(Event::Advanced {
                    phase: Phase::Inspect,
                    bytes: 0,
                });
                let found: Vec<Finding> = out
                    .hits
                    .into_iter()
                    .map(|h| {
                        let found = Finding {
                            file: id,
                            rule: rules.rules[h.rule].info.id.clone(),
                            severity: rules.rules[h.rule].info.severity,
                            detail: h.detail,
                            offset: h.offset,
                            evidence: h.evidence,
                        };
                        progress.finding(&f.path, &found);
                        found
                    })
                    .collect();
                (id, found, out.coverage)
            })
            .collect()
    });
    progress.event(Event::PhaseFinished {
        phase: Phase::Inspect,
    });
    for (id, found, cov) in fresh {
        findings.extend(found);
        coverage.push(FileCoverage {
            file: id,
            coverage: cov,
        });
    }
    coverage.sort_by_key(|c| c.file);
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
        rulesets: tags,
        inspected: files.len() as u64,
        reused: old.len() as u64,
        findings,
        rules: used,
        covered: CoverageCounts::of(&coverage),
        coverage,
    });
    Ok(())
}
