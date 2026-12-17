//! Rulesets: TOML files with rules that turn signals and text found in a file
//! into findings. The bundled ruleset is compiled in; more can be loaded from
//! folders (e.g. a separate rules repository).

use crate::analysis::{Analysis, RegionKind};
use filia_core::{RuleInfo, Severity};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The rules that ship with FILia (`rules/*.toml` of this crate).
pub const BUNDLED: &[(&str, &str)] = &[("media.toml", include_str!("../rules/media.toml"))];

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
    ruleset: MetaToml,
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

/// A rule that fired on a file.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: usize,
    pub detail: String,
    pub offset: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Ruleset {
    pub rules: Vec<Rule>,
    /// `name@version` of every loaded ruleset.
    pub names: Vec<String>,
}

impl Ruleset {
    /// The bundled rules only.
    pub fn bundled() -> Self {
        Self::load(&[]).expect("the bundled rules are valid")
    }

    /// The bundled rules plus every `*.toml` in `dirs` (or the files named).
    pub fn load(dirs: &[PathBuf]) -> Result<Self, RuleError> {
        let mut set = Self {
            rules: Vec::new(),
            names: Vec::new(),
        };
        for (name, src) in BUNDLED {
            set.add(src, &format!("bundled {name}"))?;
        }
        for d in dirs {
            let files = if d.is_dir() {
                let rd = std::fs::read_dir(d).map_err(|source| RuleError::Io {
                    path: d.clone(),
                    source,
                })?;
                let mut v: Vec<PathBuf> = rd
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().is_some_and(|e| e == "toml"))
                    .collect();
                v.sort();
                v
            } else {
                vec![d.clone()]
            };
            for f in files {
                let src = std::fs::read_to_string(&f).map_err(|source| RuleError::Io {
                    path: f.clone(),
                    source,
                })?;
                set.add(&src, &f.display().to_string())?;
            }
        }
        Ok(set)
    }

    fn add(&mut self, src: &str, origin: &str) -> Result<(), RuleError> {
        let bad = |message: String| RuleError::Invalid {
            origin: origin.to_string(),
            message,
        };
        let file: FileToml = toml::from_str(src).map_err(|e| bad(e.to_string()))?;
        let tag = format!("{}@{}", file.ruleset.name, file.ruleset.version);
        if self.names.contains(&tag) {
            return Err(bad(format!("ruleset {tag} is loaded twice")));
        }
        let mut seen: HashMap<String, ()> =
            self.rules.iter().map(|r| (r.info.id.clone(), ())).collect();
        for r in file.rules {
            let severity = Severity::parse(&r.severity).ok_or_else(|| {
                bad(format!(
                    "rule {}: severity must be info, low, medium or high",
                    r.id
                ))
            })?;
            if seen.insert(r.id.clone(), ()).is_some() {
                return Err(bad(format!("rule id {} is used twice", r.id)));
            }
            if r.signals.is_empty() && r.text.is_none() {
                return Err(bad(format!("rule {}: needs `signals` or `text`", r.id)));
            }
            let text = r
                .text
                .as_deref()
                .map(|t| RegexBuilder::new(t).size_limit(1 << 20).build())
                .transpose()
                .map_err(|e| bad(format!("rule {}: {e}", r.id)))?;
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
                            .ok_or_else(|| bad(format!("rule {}: unknown region {x:?}", r.id)))
                    })
                    .collect::<Result<_, _>>()?
            };
            self.rules.push(Rule {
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
        self.names.push(tag);
        Ok(())
    }

    /// The rules that fire on an analysed file.
    pub fn evaluate(&self, a: &Analysis) -> Vec<Hit> {
        let mut out = Vec::new();
        for (i, r) in self.rules.iter().enumerate() {
            if !r.types.is_empty() && !a.detected.is_some_and(|t| r.types.iter().any(|x| x == t)) {
                continue;
            }
            let mut detail = Vec::new();
            let mut offset = None;
            if !r.signals.is_empty() {
                let hit = a.signals.iter().find(|s| {
                    r.signals.iter().any(|p| match p.strip_suffix('*') {
                        Some(prefix) => s.id.starts_with(prefix),
                        None => s.id == *p,
                    })
                });
                let Some(s) = hit else { continue };
                detail.push(s.detail.clone());
                offset = s.offset;
            }
            if let Some(re) = &r.text {
                let m = a
                    .regions
                    .iter()
                    .filter(|g| r.regions.contains(&g.kind))
                    .find_map(|g| re.find(&g.bytes).map(|m| (g, m.start(), m.end())));
                let Some((g, s, e)) = m else { continue };
                detail.push(format!("{}: {}", g.location, snippet(&g.bytes, s, e)));
                if offset.is_none() && g.kind != RegionKind::Name {
                    offset = Some(g.offset + s as u64);
                }
            }
            out.push(Hit {
                rule: i,
                detail: detail.join("; "),
                offset,
            });
        }
        out
    }
}

/// The matched text with a little context, printable and short.
fn snippet(b: &[u8], s: usize, e: usize) -> String {
    let from = s.saturating_sub(24);
    let to = (e + 24).min(b.len()).min(s + 160);
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    for &c in &b[from..to] {
        match c {
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push(' '),
            0x20..=0x7e => out.push(c as char),
            _ => out.push('·'),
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
