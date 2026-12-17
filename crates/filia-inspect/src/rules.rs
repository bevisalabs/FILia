//! Rulesets: TOML files with rules that turn signals and text found in a file
//! into findings. The bundled ruleset is compiled in; more can be loaded from
//! folders (e.g. a separate rules repository).

use crate::analysis::{Analysis, RegionKind};
use crate::vocab;
use filia_core::{Evidence, RuleInfo, Severity};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// `BUNDLED`: the rules of the submodule `detect/`, embedded by build.rs.
include!(concat!(env!("OUT_DIR"), "/bundled.rs"));

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("{origin}: {message}")]
    Invalid { origin: String, message: String },
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileToml {
    #[serde(default)]
    ruleset: Option<MetaToml>,
    #[serde(default)]
    category: Option<CategoryToml>,
    #[serde(default, rename = "rule")]
    rules: Vec<RuleToml>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaToml {
    name: String,
    version: String,
    #[serde(default)]
    #[allow(dead_code)]
    description: String,
    /// Every rule id starts with `<id_prefix>-`.
    #[serde(default)]
    id_prefix: Option<String>,
    /// The oldest FILia that knows everything the rules use.
    #[serde(default)]
    min_filia: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CategoryToml {
    id: String,
    #[allow(dead_code)]
    title: String,
    /// The id range of the category, e.g. "FM-010..FM-019".
    ids: String,
    #[serde(default)]
    #[allow(dead_code)]
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleToml {
    id: String,
    severity: String,
    title: String,
    description: String,
    #[serde(default)]
    references: Vec<String>,
    /// Fires if any signal matches (exact, or a prefix ending in `*`).
    #[serde(default)]
    signals: Vec<String>,
    /// A regular expression (bytes, `(?i)` for case-insensitive) searched in `regions`.
    #[serde(default)]
    text: Option<String>,
    /// Where `text` is searched: "metadata", "trailing", "content", "name".
    /// Default: metadata, trailing, content.
    #[serde(default)]
    regions: Vec<String>,
    /// Only for these detected types (e.g. "jpeg", "mp4"); empty: all.
    #[serde(default)]
    types: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub info: RuleInfo,
    signals: Vec<String>,
    text: Option<Regex>,
    regions: Vec<RegionKind>,
    types: Vec<String>,
}

impl Rule {
    /// The signals that raise the rule (e.g. `unpack:closed`).
    pub fn signals(&self) -> &[String] {
        &self.signals
    }

    /// Whether the rule searches text (and so needs negative test cases).
    pub fn has_text(&self) -> bool {
        self.text.is_some()
    }
}

/// A rule that fired on a file.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: usize,
    pub detail: String,
    pub offset: Option<u64>,
    /// The bytes that matched, with their surroundings.
    pub evidence: Option<Evidence>,
}

impl Hit {
    /// This hit, found in `m` (a file inside the inspected one), as a hit on
    /// the inspected file: the detail says where it is, and offsets point into
    /// the inspected file where the member is stored there as it is.
    pub fn inside(mut self, m: &crate::analysis::Member) -> Self {
        let place = crate::visible(&m.display());
        self.detail = format!("in {place}: {}", self.detail);
        self.offset = match (m.base, self.offset) {
            (Some(b), Some(o)) => Some(b + o),
            _ => None,
        };
        if let Some(e) = &mut self.evidence {
            e.location = format!("{place}: {}", e.location);
            e.offset = match (m.base, e.offset) {
                (Some(b), Some(o)) => Some(b + o),
                _ => None,
            };
        }
        self
    }
}

#[derive(Debug, Clone)]
pub struct Ruleset {
    pub rules: Vec<Rule>,
    /// `name@version` of every loaded ruleset.
    pub names: Vec<String>,
    /// Things worth telling the user, e.g. that a checkout replaced a bundled ruleset.
    pub notes: Vec<String>,
    /// Optional YARA rule sets the user installed (`filia models`).
    pub yara: Option<std::sync::Arc<crate::yara::Yara>>,
}

/// One ruleset as parsed, before it joins the others.
struct Parsed {
    name: String,
    tag: String,
    origin: String,
    bundled: bool,
    rules: Vec<Rule>,
}

/// Where one ruleset comes from.
enum Source {
    /// A folder with `ruleset.toml` and category files.
    Dir(PathBuf),
    /// One file with `[ruleset]` and its rules.
    File(PathBuf),
}

impl Ruleset {
    /// The bundled rules only.
    pub fn bundled() -> Self {
        Self::load(&[]).expect("the bundled rules are valid")
    }

    /// The bundled rules plus the rulesets found in `paths`: a checkout of the
    /// rules repository (with `rulesets/`), a ruleset folder (with
    /// `ruleset.toml`), a folder of single-file rulesets, or one file. A loaded
    /// ruleset with the name of a bundled one replaces it.
    pub fn load(paths: &[PathBuf]) -> Result<Self, RuleError> {
        let mut sets: Vec<Parsed> = Vec::new();
        let mut i = 0;
        while i < BUNDLED.len() {
            let dir = BUNDLED[i].0.split('/').next().unwrap_or_default();
            let files: Vec<(String, String)> = BUNDLED[i..]
                .iter()
                .take_while(|(p, _)| p.split('/').next() == Some(dir))
                .map(|(p, c)| (format!("bundled {p}"), (*c).to_string()))
                .collect();
            i += files.len();
            sets.push(parse_set(&format!("bundled {dir}"), &files, true, true)?);
        }
        let mut notes = Vec::new();
        for p in paths {
            for src in discover(p)? {
                let parsed = match &src {
                    Source::Dir(d) => {
                        let files = toml_files(d)?
                            .into_iter()
                            .map(|f| read(&f).map(|c| (f.display().to_string(), c)))
                            .collect::<Result<Vec<_>, _>>()?;
                        parse_set(&d.display().to_string(), &files, true, false)?
                    }
                    Source::File(f) => {
                        let origin = f.display().to_string();
                        parse_set(&origin, &[(origin.clone(), read(f)?)], false, false)?
                    }
                };
                match sets.iter().position(|s| s.name == parsed.name) {
                    Some(i) if sets[i].bundled => {
                        notes.push(format!(
                            "{} from {} replaces the bundled {}",
                            parsed.tag, parsed.origin, sets[i].tag
                        ));
                        sets[i] = parsed;
                    }
                    Some(i) => {
                        return Err(RuleError::Invalid {
                            origin: parsed.origin,
                            message: format!(
                                "ruleset {} is loaded twice (also from {})",
                                parsed.name, sets[i].origin
                            ),
                        });
                    }
                    None => sets.push(parsed),
                }
            }
        }
        let mut seen: HashMap<String, String> = HashMap::new();
        let mut set = Self {
            rules: Vec::new(),
            names: Vec::new(),
            notes,
            yara: None,
        };
        for s in sets {
            for r in &s.rules {
                if let Some(other) = seen.insert(r.info.id.clone(), s.tag.clone()) {
                    return Err(RuleError::Invalid {
                        origin: s.origin,
                        message: format!("rule id {} is also used by {other}", r.info.id),
                    });
                }
            }
            set.names.push(s.tag);
            set.rules.extend(s.rules);
        }
        Ok(set)
    }

    /// Adds YARA rule sets: they run on every inspected file, and their names
    /// join [`names`](Self::names), so a rescan re-checks files when they change.
    pub fn attach_yara(&mut self, y: crate::yara::Yara) {
        self.names.extend(y.names.iter().cloned());
        self.notes.extend(y.notes.iter().cloned());
        self.yara = Some(std::sync::Arc::new(y));
    }

    /// The rules that fire on an analysed file, in rule order.
    pub fn evaluate(&self, a: &Analysis) -> Vec<Hit> {
        self.rules
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.evaluate(i, a))
            .collect()
    }

    /// Like [`evaluate`](Self::evaluate), but the rules are spread over the
    /// threads of the current rayon pool. Same hits in the same order; worth it
    /// when a file has much text to search (many regions, many text rules) and
    /// there are fewer files than threads.
    pub fn evaluate_parallel(&self, a: &Analysis) -> Vec<Hit> {
        use rayon::prelude::*;
        self.rules
            .par_iter()
            .enumerate()
            .with_min_len(RULES_PER_TASK)
            .filter_map(|(i, r)| r.evaluate(i, a))
            .collect()
    }
}

/// Fewest rules one thread takes at a time in [`Ruleset::evaluate_parallel`]:
/// a rule without text is cheaper than handing it to another thread.
const RULES_PER_TASK: usize = 8;

impl Rule {
    /// The hit of rule number `i` on `a`, if it fires.
    fn evaluate(&self, i: usize, a: &Analysis) -> Option<Hit> {
        let r = self;
        if !r.types.is_empty()
            && !a
                .detected
                .is_some_and(|t| r.types.iter().any(|x| type_matches(x, t)))
        {
            return None;
        }
        let mut detail = Vec::new();
        let mut offset = None;
        let mut evidence = None;
        if !r.signals.is_empty() {
            let hit = a.signals.iter().find(|s| {
                r.signals.iter().any(|p| match p.strip_suffix('*') {
                    Some(prefix) => s.id.starts_with(prefix),
                    None => s.id == *p,
                })
            });
            let s = hit?;
            detail.push(s.detail.clone());
            offset = s.offset;
            evidence = s.offset.and_then(|o| signal_evidence(a, o));
        }
        if let Some(re) = &r.text {
            let m = a
                .regions
                .iter()
                .filter(|g| r.regions.contains(&g.kind))
                .find_map(|g| re.find(&g.bytes).map(|m| (g, m.start(), m.end())));
            let (g, s, e) = m?;
            detail.push(format!("{}: {}", g.location, snippet(&g.bytes, s, e)));
            if offset.is_none() && !matches!(g.kind, RegionKind::Name | RegionKind::Shell) {
                offset = Some(g.offset + s as u64);
            }
            evidence = Some(Evidence::around(
                g.location.clone(),
                g.verbatim.then_some(g.offset),
                &g.bytes,
                s,
                e,
            ));
        }
        Some(Hit {
            rule: i,
            detail: detail.join("; "),
            offset,
            evidence,
        })
    }
}

fn read(f: &Path) -> Result<String, RuleError> {
    std::fs::read_to_string(f).map_err(|source| RuleError::Io {
        path: f.to_path_buf(),
        source,
    })
}

fn entries(d: &Path) -> Result<Vec<PathBuf>, RuleError> {
    let rd = std::fs::read_dir(d).map_err(|source| RuleError::Io {
        path: d.to_path_buf(),
        source,
    })?;
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    v.sort();
    Ok(v)
}

fn toml_files(d: &Path) -> Result<Vec<PathBuf>, RuleError> {
    Ok(entries(d)?
        .into_iter()
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "toml"))
        .collect())
}

/// The rulesets a `--rules` path stands for.
fn discover(p: &Path) -> Result<Vec<Source>, RuleError> {
    if p.is_file() {
        return Ok(vec![Source::File(p.to_path_buf())]);
    }
    if !p.is_dir() {
        return Err(RuleError::Invalid {
            origin: p.display().to_string(),
            message: "no such file or folder".into(),
        });
    }
    if p.join("ruleset.toml").is_file() {
        return Ok(vec![Source::Dir(p.to_path_buf())]);
    }
    // a checkout of the rules repository
    let base = if p.join("rulesets").is_dir() {
        p.join("rulesets")
    } else {
        p.to_path_buf()
    };
    let mut out = Vec::new();
    for e in entries(&base)? {
        if e.is_dir() && e.join("ruleset.toml").is_file() {
            out.push(Source::Dir(e));
        } else if e.is_file() && e.extension().is_some_and(|x| x == "toml") {
            out.push(Source::File(e));
        }
    }
    if out.is_empty() {
        return Err(RuleError::Invalid {
            origin: p.display().to_string(),
            message: "no rules found (expected *.toml files, a ruleset folder with ruleset.toml, or a rules repository with rulesets/)".into(),
        });
    }
    Ok(out)
}

/// "0.1.2-rc-x" -> (0, 1, 2).
fn version_triple(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split(['-', '+']).next()?.split('.');
    let t = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    );
    it.next().is_none().then_some(t)
}

/// Parses one ruleset from its files. `dir`: the first file is `ruleset.toml`
/// with only `[ruleset]`, the others hold the rules (one category each).
fn parse_set(
    origin: &str,
    files: &[(String, String)],
    dir: bool,
    bundled: bool,
) -> Result<Parsed, RuleError> {
    let bad = |file: &str, message: String| RuleError::Invalid {
        origin: file.to_string(),
        message,
    };
    let mut parsed: Vec<(&str, FileToml)> = Vec::new();
    for (name, src) in files {
        let f: FileToml = toml::from_str(src).map_err(|e| bad(name, e.to_string()))?;
        parsed.push((name.as_str(), f));
    }
    // in a folder, ruleset.toml is the one with [ruleset]
    let meta_at = parsed
        .iter()
        .position(|(n, _)| !dir || n.ends_with("ruleset.toml"))
        .ok_or_else(|| bad(origin, "a ruleset folder needs ruleset.toml".into()))?;
    let (meta_file, meta) = {
        let (n, f) = &mut parsed[meta_at];
        let m = f
            .ruleset
            .take()
            .ok_or_else(|| bad(n, "needs a [ruleset] table with name and version".into()))?;
        if dir && !f.rules.is_empty() {
            return Err(bad(
                n,
                "rules belong in the category files, not in ruleset.toml".into(),
            ));
        }
        (n.to_string(), m)
    };
    if let Some(min) = &meta.min_filia {
        let need = version_triple(min).ok_or_else(|| {
            bad(
                &meta_file,
                format!("min_filia {min:?} is not a version like 0.1.2"),
            )
        })?;
        let have = version_triple(filia_core::VERSION).unwrap_or((0, 0, 0));
        if need > have {
            return Err(bad(
                &meta_file,
                format!(
                    "ruleset {} needs FILia {min} or newer; this is FILia {}",
                    meta.name,
                    filia_core::VERSION
                ),
            ));
        }
    }
    let tag = format!("{}@{}", meta.name, meta.version);
    let mut seen: HashMap<String, ()> = HashMap::new();
    let mut rules = Vec::new();
    for (name, f) in parsed {
        if f.ruleset.is_some() {
            return Err(bad(
                name,
                "only ruleset.toml may have a [ruleset] table".into(),
            ));
        }
        let range = f
            .category
            .as_ref()
            .map(|c| {
                let stem = Path::new(name)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if c.id != stem {
                    return Err(bad(
                        name,
                        format!("[category] id {:?} must be the file name {stem:?}", c.id),
                    ));
                }
                id_range(&c.ids).ok_or_else(|| {
                    bad(
                        name,
                        format!("[category] ids {:?} must look like FM-010..FM-019", c.ids),
                    )
                })
            })
            .transpose()?;
        for r in f.rules {
            let rbad = |m: String| bad(name, format!("rule {}: {m}", r.id));
            let severity = Severity::parse(&r.severity)
                .ok_or_else(|| rbad("severity must be info, low, medium or high".into()))?;
            if let Some(prefix) = &meta.id_prefix
                && !r.id.starts_with(&format!("{prefix}-"))
            {
                return Err(rbad(format!("the id must start with {prefix}-")));
            }
            if let Some((p, lo, hi)) = &range {
                let n =
                    r.id.strip_prefix(&format!("{p}-"))
                        .and_then(|n| n.parse::<u32>().ok());
                if !n.is_some_and(|n| (*lo..=*hi).contains(&n)) {
                    return Err(rbad(format!(
                        "the id is outside the category range {p}-{lo:03}..{p}-{hi:03}"
                    )));
                }
            }
            if seen.insert(r.id.clone(), ()).is_some() {
                return Err(rbad("the id is used twice".into()));
            }
            if r.signals.is_empty() && r.text.is_none() {
                return Err(rbad("needs `signals` or `text`".into()));
            }
            let newer =
                " (unknown to this FILia: a newer ruleset may need a newer FILia, see min_filia)";
            if let Some(s) = r.signals.iter().find(|s| !vocab::signal_pattern_known(s)) {
                return Err(rbad(format!("unknown signal {s:?}{newer}")));
            }
            if let Some(t) = r.types.iter().find(|t| !vocab::TYPES.contains(&t.as_str())) {
                return Err(rbad(format!("unknown type {t:?}{newer}")));
            }
            let text = r
                .text
                .as_deref()
                .map(|t| RegexBuilder::new(t).size_limit(1 << 20).build())
                .transpose()
                .map_err(|e| rbad(e.to_string()))?;
            let regions = if r.regions.is_empty() {
                vec![
                    RegionKind::Metadata,
                    RegionKind::Trailing,
                    RegionKind::Content,
                ]
            } else {
                r.regions
                    .iter()
                    .map(|x| {
                        RegionKind::parse(x)
                            .ok_or_else(|| rbad(format!("unknown region {x:?}{newer}")))
                    })
                    .collect::<Result<_, _>>()?
            };
            rules.push(Rule {
                info: RuleInfo {
                    id: r.id,
                    severity,
                    title: r.title,
                    description: r.description,
                    references: r.references,
                    ruleset: tag.clone(),
                },
                signals: r.signals,
                text,
                regions,
                types: r.types,
            });
        }
    }
    if rules.is_empty() {
        return Err(bad(origin, format!("ruleset {tag} has no rules")));
    }
    rules.sort_by(|a, b| a.info.id.cmp(&b.info.id));
    Ok(Parsed {
        name: meta.name,
        tag,
        origin: origin.to_string(),
        bundled,
        rules,
    })
}

/// "FM-010..FM-019" -> ("FM", 10, 19).
fn id_range(s: &str) -> Option<(String, u32, u32)> {
    let (a, b) = s.split_once("..")?;
    let (pa, na) = a.rsplit_once('-')?;
    let (pb, nb) = b.rsplit_once('-')?;
    let (lo, hi) = (na.parse().ok()?, nb.parse().ok()?);
    (pa == pb && lo <= hi).then(|| (pa.to_string(), lo, hi))
}

/// The matched text with a little context, printable and short.
/// For a signal at file offset `at`: the bytes from there on, if a region
/// that is a copy of the file holds them (appended data, a disguised file's
/// content, metadata with a program in it). The match runs to the end of what
/// is kept.
fn signal_evidence(a: &Analysis, at: u64) -> Option<Evidence> {
    let g = a
        .regions
        .iter()
        .filter(|g| g.verbatim && at >= g.offset && at < g.offset + g.bytes.len() as u64)
        .min_by_key(|g| at - g.offset)?;
    let s = (at - g.offset) as usize;
    Some(Evidence::around(
        g.location.clone(),
        Some(g.offset),
        &g.bytes,
        s,
        g.bytes.len(),
    ))
}

fn snippet(b: &[u8], s: usize, e: usize) -> String {
    let from = s.saturating_sub(24);
    let to = (e + 24).min(b.len()).min(s + 160);
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    for c in String::from_utf8_lossy(&b[from..to]).chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push(' '),
            '\u{FFFD}' => out.push('·'),
            c if c.is_control() || crate::names::is_invisible(c) => {
                out.push_str(&format!("<U+{:04X}>", c as u32))
            }
            c => out.push(c),
        }
    }
    if to < b.len() {
        out.push('…');
    }
    out
}

/// Loads `dirs` relative to nothing (absolute or as given).
pub fn load_dirs<P: AsRef<Path>>(dirs: &[P]) -> Result<Ruleset, RuleError> {
    Ruleset::load(
        &dirs
            .iter()
            .map(|d| d.as_ref().to_path_buf())
            .collect::<Vec<_>>(),
    )
}

/// Whether a rule's `types` entry matches a detected type. `archive` (the only
/// archive type before 0.1.5) still matches every archive and compressed file.
fn type_matches(rule_type: &str, detected: &str) -> bool {
    rule_type == detected || (rule_type == "archive" && crate::detect::is_container(detected))
}
