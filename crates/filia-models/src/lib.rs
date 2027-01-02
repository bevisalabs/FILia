//! Optional third-party models and rule sets (YARA rule sets now; Magika,
//! local LLMs and other projects' detectors later).
//!
//! FILia never bundles or downloads them while it scans, because shipping
//! another project's model would make us its redistributor, and the scanner
//! must work offline. Instead:
//!
//! 1. the user runs `filia models bundle` on a machine with internet access:
//!    it shows each licence, asks to accept it, downloads from the original
//!    source only and writes a [`Bundle`] (a tar with the files, the licence
//!    texts and an acceptance log), after checking every SHA-256 against the
//!    [`Manifest`] compiled into FILia;
//! 2. `filia models install` on the scanning machine checks every file again
//!    and unpacks it into the [`ModelDir`];
//! 3. an add-on asks [`ModelDir::verified`] for its files: a missing or
//!    changed file only turns that add-on off.
//!
//! This crate has no network code; the download is in the CLI.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}: {1}")]
    Io(String, #[source] io::Error),
    #[error("{origin}: {message}")]
    Invalid { origin: String, message: String },
}

fn io_err(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> Error {
    move |e| Error::Io(what.to_string(), e)
}

pub type Result<T> = std::result::Result<T, Error>;

/// One model or rule set.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub role: String,
    pub url: String,
    pub sha256: String,
    pub bytes: u64,
    pub licence: String,
    pub licence_url: String,
    #[serde(default)]
    pub gated: bool,
    #[serde(default)]
    pub redistributable: bool,
    #[serde(default)]
    pub notes: String,
    /// The type of detector or data, offered as a choice by `filia models
    /// bundle` (e.g. "watermark-decoder", "steganalysis", "yara-rules");
    /// empty: the same as `role`.
    #[serde(default)]
    pub category: String,
    /// What the licence allows; non-commercial and unlicensed entries are
    /// offered (owner, 18 Dec 2026) but never for a paid or hosted service.
    #[serde(default)]
    pub licence_class: LicenceClass,
    /// Where the entry comes from: [`BUILTIN`], or a manifest file with its SHA-256
    /// ("PATH (sha256 HEX)"); written into `installed.toml` and the bundle's
    /// `manifest-extra.toml`, shown by `filia bundle list|check`. Empty in a manifest file (set
    /// when it is loaded).
    #[serde(default)]
    pub origin: String,
    /// The folder of the manifest file it was listed in: its `file:` paths are relative to it.
    #[serde(skip)]
    pub base: Option<PathBuf>,
}

/// The origin of the entries compiled into FILia.
pub const BUILTIN: &str = "builtin";

/// What an entry's licence allows, as far as FILia's use goes.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum LicenceClass {
    /// MIT, Apache-2.0, BSD and the like: any use.
    #[default]
    Permissive,
    /// e.g. CC-BY-NC-4.0: only for non-commercial use.
    NonCommercial,
    /// No licence stated: use at your own risk, for your own investigation.
    Unlicensed,
}

impl LicenceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::NonCommercial => "non-commercial",
            Self::Unlicensed => "unlicensed",
        }
    }

    /// Whether the entry must be kept out of a paid or hosted service.
    pub fn restricted(self) -> bool {
        self != Self::Permissive
    }

    /// The warning shown for a restricted class (empty for permissive).
    pub fn warning(self) -> &'static str {
        match self {
            Self::Permissive => "",
            Self::NonCommercial => {
                "NON-COMMERCIAL licence: for your own non-commercial investigation only; never use it in a paid or hosted service"
            }
            Self::Unlicensed => {
                "NO LICENCE stated by its authors: for your own investigation only, at your own risk; never use it in a paid or hosted service"
            }
        }
    }
}

impl std::fmt::Display for LicenceClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The prefix of a local source: `url = "file:model.onnx"` names a file
/// relative to the manifest's folder (the user's own model, e.g. FILia's M6
/// steganalysis model; owner, 21 Dec 2026). Bundled without any network
/// access, its SHA-256 and size checked like a download's.
pub const LOCAL: &str = "file:";

impl Entry {
    /// The path of a local source (`file:` URL), relative to the manifest.
    pub fn local_path(&self) -> Option<&str> {
        self.url.strip_prefix(LOCAL)
    }

    /// The path of a local licence text (`licence_url = "file:…"`).
    pub fn local_licence(&self) -> Option<&str> {
        self.licence_url.strip_prefix(LOCAL)
    }

    /// The entry without where it was listed: two entries with the same id are the same entry
    /// when this is equal.
    fn content(&self) -> Self {
        Self {
            origin: String::new(),
            base: None,
            ..self.clone()
        }
    }

    /// Where its origin is shown: [`BUILTIN`] or the manifest file.
    pub fn origin_or_builtin(&self) -> &str {
        if self.origin.is_empty() {
            BUILTIN
        } else {
            &self.origin
        }
    }

    /// Whether it comes from the manifest compiled into FILia.
    pub fn is_builtin(&self) -> bool {
        self.origin.is_empty() || self.origin == BUILTIN
    }

    /// The type offered by `filia models bundle`: `category`, else `role`.
    pub fn kind(&self) -> &str {
        if self.category.is_empty() {
            &self.role
        } else {
            &self.category
        }
    }

    /// The file name it is stored under: the last part of the URL.
    pub fn file_name(&self) -> String {
        let url = self.local_path().unwrap_or(&self.url);
        let path = url.split(['?', '#']).next().unwrap_or(url);
        let name = path.rsplit('/').next().unwrap_or("");
        let safe: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
            .collect();
        if safe.is_empty() || safe.starts_with('.') {
            format!("{}.bin", self.id)
        } else {
            safe
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestToml {
    #[serde(default, rename = "model")]
    models: Vec<Entry>,
}

/// The list of models and rule sets FILia knows, with their hashes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub models: Vec<Entry>,
    /// Where it comes from: "compiled into FILia" or a file.
    pub origin: String,
    /// The folder local sources (`file:` URLs) are relative to: the
    /// manifest file's folder; none for the compiled-in manifest.
    pub base: Option<PathBuf>,
}

/// Whether `p` is a plain relative path below the manifest's folder: no
/// absolute path, no `..`, no backslash or drive, only safe characters.
fn local_ok(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && p.split('/')
            .all(|c| !c.is_empty() && c != "." && c != ".." && !c.starts_with('.'))
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

/// The manifest compiled into this FILia.
pub const PINNED: &str = include_str!("../models.toml");

impl Manifest {
    /// The manifest compiled into this FILia.
    pub fn pinned() -> Self {
        let mut m =
            Self::parse(PINNED, "the manifest compiled into FILia").expect("models.toml is valid");
        for e in &mut m.models {
            e.origin = BUILTIN.into();
        }
        m
    }

    /// The list a setup uses (owner decision, 1 Jan 2027: manifests of your own *add* to the
    /// built-in list): the built-in entries first (unless `builtin` is false), then those of
    /// `files` in order, each entry with its origin (`builtin`, or the file and its SHA-256) and
    /// its own base folder for `file:` paths. The same id twice with equal content is one entry
    /// (the first origin stays); with different content it is an error naming both origins.
    pub fn merged(builtin: bool, files: &[PathBuf]) -> Result<Self> {
        let mut out = if builtin {
            Self::pinned()
        } else {
            Self {
                origin: "no built-in list".into(),
                ..Self::default()
            }
        };
        let mut names = Vec::new();
        if builtin {
            names.push(BUILTIN.to_string());
        }
        for f in files {
            let bytes = fs::read(f).map_err(io_err(f.display()))?;
            let (sha, _) = sha256_of(&mut bytes.as_slice()).map_err(io_err(f.display()))?;
            let mut m = Self::load(f)?;
            // the file it is listed in now, whatever an origin line in it says
            let origin = format!("{} (sha256 {sha})", f.display());
            for e in &mut m.models {
                e.origin = origin.clone();
            }
            names.push(f.display().to_string());
            out.absorb(m.models)?;
        }
        out.origin = names.join(" + ");
        out.base = None;
        Ok(out)
    }

    /// Adds `entries` after the ones already listed: an id already listed with equal content
    /// is skipped (the first origin stays), with other content it is an error naming both
    /// origins.
    pub fn absorb(&mut self, entries: Vec<Entry>) -> Result<()> {
        for e in entries {
            match self.models.iter().find(|x| x.id == e.id) {
                Some(x) if x.content() == e.content() => {}
                Some(x) => {
                    return Err(Error::Invalid {
                        origin: e.origin_or_builtin().to_string(),
                        message: format!(
                            "model id {} is also listed by {} with other contents (url, sha256, licence …): rename one, or leave one manifest out",
                            e.id,
                            x.origin_or_builtin()
                        ),
                    });
                }
                None => self.models.push(e),
            }
        }
        Ok(())
    }

    /// Where a local source or licence (`file:` path) of entry `e` is: next to the manifest
    /// file that listed it.
    pub fn local_file_of(&self, e: &Entry, rel: &str) -> Result<PathBuf> {
        match e.base.as_ref().or(self.base.as_ref()) {
            Some(b) => Ok(b.join(rel)),
            None => self.local_file(rel),
        }
    }

    /// The entries that do not come from the built-in list, as a manifest file (for the
    /// bundle's `manifest-extra.toml`): each with its origin.
    pub fn extra_toml(entries: &[&Entry], filia_version: &str) -> String {
        let mut t = format!(
            "# The entries of this bundle that are not in FILia's built-in list, with where they\n# came from. Written by FILia {filia_version} (`filia bundle prepare`); `filia bundle install`\n# checks the bundle's files against these entries (and the built-in ones against its own\n# list). Covered by the bundle's SHA256SUMS.\n"
        );
        for e in entries.iter().filter(|e| !e.is_builtin()) {
            t.push_str(&entry_toml(e));
        }
        t
    }

    /// A manifest file of the user's (same format).
    /// Each entry gets the file as its origin ("PATH (sha256 HEX)") unless it names one (the
    /// bundle's `manifest-extra.toml` keeps the origins it records), and the file's folder as
    /// the base of its `file:` paths.
    pub fn load(p: &Path) -> Result<Self> {
        let s = fs::read_to_string(p).map_err(io_err(p.display()))?;
        let mut m = Self::parse(&s, &p.display().to_string())?;
        let (sha, _) = sha256_of(&mut s.as_bytes()).map_err(io_err(p.display()))?;
        let base = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_path_buf();
        for e in &mut m.models {
            if e.origin.is_empty() {
                e.origin = format!("{} (sha256 {sha})", p.display());
            }
            e.base = Some(base.clone());
        }
        m.base = Some(base);
        Ok(m)
    }

    /// Where a local source or licence (`file:` path) of this manifest is.
    pub fn local_file(&self, rel: &str) -> Result<PathBuf> {
        let base = self.base.as_ref().ok_or_else(|| Error::Invalid {
            origin: self.origin.clone(),
            message: format!(
                "{LOCAL}{rel}: local files are only allowed in a manifest file (--manifest FILE)"
            ),
        })?;
        Ok(base.join(rel))
    }

    pub fn parse(s: &str, origin: &str) -> Result<Self> {
        let bad = |message: String| Error::Invalid {
            origin: origin.to_string(),
            message,
        };
        let m: ManifestToml = toml::from_str(s).map_err(|e| bad(e.to_string()))?;
        let mut ids = BTreeSet::new();
        for e in &m.models {
            if e.id.is_empty()
                || !e
                    .id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
                || e.id.starts_with('.')
            {
                return Err(bad(format!(
                    "model id {:?}: use letters, digits, '.', '_' and '-'",
                    e.id
                )));
            }
            if !ids.insert(e.id.clone()) {
                return Err(bad(format!("model id {} is listed twice", e.id)));
            }
            if e.sha256.len() != 64 || !e.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(bad(format!("{}: sha256 must be 64 hex digits", e.id)));
            }
            match e.local_path() {
                Some(p) if !local_ok(p) => {
                    return Err(bad(format!(
                        "{}: {LOCAL}{p}: a local file must be a plain path relative to the manifest's folder (letters, digits, '.', '_', '-', '/'; no '..')",
                        e.id
                    )));
                }
                Some(_) => {}
                None if !e.url.starts_with("https://") && !e.url.starts_with("http://") => {
                    return Err(bad(format!(
                        "{}: url must be http(s), or {LOCAL}PATH for a file next to the manifest",
                        e.id
                    )));
                }
                None => {}
            }
            if let Some(p) = e.local_licence().filter(|p| !local_ok(p)) {
                return Err(bad(format!(
                    "{}: licence_url {LOCAL}{p}: a plain path relative to the manifest's folder",
                    e.id
                )));
            }
        }
        Ok(Self {
            models: m.models,
            origin: origin.to_string(),
            base: None,
        })
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.models.iter().find(|e| e.id == id)
    }

    /// The types of the entries (see [`Entry::kind`]), in the order they
    /// first appear, each with its entries.
    pub fn types(&self) -> Vec<TypeGroup<'_>> {
        let mut out: Vec<TypeGroup<'_>> = Vec::new();
        for e in &self.models {
            match out.iter_mut().find(|g| g.name == e.kind()) {
                Some(g) => g.entries.push(e),
                None => out.push(TypeGroup {
                    name: e.kind().to_string(),
                    entries: vec![e],
                }),
            }
        }
        out
    }

    /// The entries named in `only` (all if empty) whose type is in `types`
    /// (any type if empty); an unknown id or type is an error.
    pub fn select_by(&self, only: &[String], types: &[String]) -> Result<Vec<&Entry>> {
        let known = self.types();
        for t in types {
            if !known.iter().any(|g| &g.name == t) {
                return Err(Error::Invalid {
                    origin: self.origin.clone(),
                    message: format!(
                        "no type {t:?}; the types are: {}",
                        known
                            .iter()
                            .map(|g| g.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                });
            }
        }
        Ok(self
            .select(only)?
            .into_iter()
            .filter(|e| types.is_empty() || types.iter().any(|t| t == e.kind()))
            .collect())
    }

    /// The entries named in `only` (all if empty); an unknown id is an error.
    pub fn select(&self, only: &[String]) -> Result<Vec<&Entry>> {
        if only.is_empty() {
            return Ok(self.models.iter().collect());
        }
        only.iter()
            .map(|id| {
                self.get(id).ok_or_else(|| Error::Invalid {
                    origin: self.origin.clone(),
                    message: format!("no model with id {id:?}"),
                })
            })
            .collect()
    }
}

/// What [`fill_local`] wrote for one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filled {
    pub id: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Fills in `sha256` and `bytes` of every local entry (`url = "file:…"`) of
/// the manifest file `p` from the file next to it, keeping every other line
/// (comments included) as it is, and writes the file back. Entries with
/// another source are left alone. Returns what was filled in.
pub fn fill_local(p: &Path) -> Result<Vec<Filled>> {
    let text = fs::read_to_string(p).map_err(io_err(p.display()))?;
    let m = Manifest::load(p)?;
    let mut filled = Vec::new();
    for e in &m.models {
        if let Some(rel) = e.local_path() {
            let f = m.local_file(rel)?;
            let (sha256, bytes) = sha256_file(&f).map_err(io_err(f.display()))?;
            filled.push(Some(Filled {
                id: e.id.clone(),
                sha256,
                bytes,
            }));
        } else {
            filled.push(None);
        }
    }
    // the lines of each [[model]] table, in order: replace its sha256 and bytes
    let mut out = String::with_capacity(text.len());
    let mut idx: Option<usize> = None;
    let key = |l: &str, k: &str| {
        l.trim_start()
            .strip_prefix(k)
            .is_some_and(|r| r.trim_start().starts_with('='))
    };
    for line in text.split_inclusive('\n') {
        let t = line.trim();
        if t == "[[model]]" {
            idx = Some(idx.map_or(0, |i| i + 1));
        } else if t.starts_with('[') {
            idx = None;
        }
        // keep the line's ending (a CRLF checkout on Windows stays CRLF)
        let nl = if line.ends_with("\r\n") {
            "\r\n"
        } else if line.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        match idx.and_then(|i| filled.get(i)).and_then(Option::as_ref) {
            Some(f) if key(line, "sha256") => {
                out.push_str(&format!("sha256 = \"{}\"{nl}", f.sha256))
            }
            Some(f) if key(line, "bytes") => out.push_str(&format!("bytes = {}{nl}", f.bytes)),
            _ => out.push_str(line),
        }
    }
    // the result must read back with exactly these values
    let check = Manifest::parse(&out, &p.display().to_string())?;
    for (e, f) in check.models.iter().zip(&filled) {
        if let Some(f) = f
            && (e.sha256 != f.sha256 || e.bytes != f.bytes)
        {
            return Err(Error::Invalid {
                origin: p.display().to_string(),
                message: format!(
                    "{}: give the entry a line `sha256 = \"…\"` and a line `bytes = 0` to fill in",
                    e.id
                ),
            });
        }
    }
    let tmp = p.with_extension("toml.part");
    fs::write(&tmp, &out).map_err(io_err(tmp.display()))?;
    fs::rename(&tmp, p).map_err(io_err(p.display()))?;
    Ok(filled.into_iter().flatten().collect())
}

/// The entries of one type.
#[derive(Debug, Clone)]
pub struct TypeGroup<'m> {
    pub name: String,
    pub entries: Vec<&'m Entry>,
}

impl TypeGroup<'_> {
    pub fn bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.bytes).sum()
    }

    /// The licence classes of its entries, each once, permissive first.
    pub fn classes(&self) -> Vec<LicenceClass> {
        let mut c: Vec<LicenceClass> = self.entries.iter().map(|e| e.licence_class).collect();
        c.sort();
        c.dedup();
        c
    }

    /// How many entries of each class, e.g. "3 permissive, 1 non-commercial".
    pub fn class_summary(&self) -> String {
        self.classes()
            .iter()
            .map(|c| {
                let n = self
                    .entries
                    .iter()
                    .filter(|e| e.licence_class == *c)
                    .count();
                format!("{n} {c}")
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Reads the user's answer to the type menu of `filia models bundle`:
/// numbers (1-based, as listed) or type names, separated by commas or
/// spaces; `all` or an empty answer means every type; `none` or `q` none.
pub fn parse_type_choice(
    answer: &str,
    types: &[TypeGroup<'_>],
) -> std::result::Result<Vec<String>, String> {
    let a = answer.trim();
    if a.is_empty() || a.eq_ignore_ascii_case("all") || a == "*" {
        return Ok(types.iter().map(|g| g.name.clone()).collect());
    }
    if a.eq_ignore_ascii_case("none") || a.eq_ignore_ascii_case("q") {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    for word in a.split([',', ' ']).map(str::trim).filter(|w| !w.is_empty()) {
        let name = match word.parse::<usize>() {
            Ok(n) if n >= 1 && n <= types.len() => types[n - 1].name.clone(),
            Ok(n) => return Err(format!("{n} is not in the list (1 to {})", types.len())),
            Err(_) => match types.iter().find(|g| g.name.eq_ignore_ascii_case(word)) {
                Some(g) => g.name.clone(),
                None => return Err(format!("no type {word:?}")),
            },
        };
        if !out.contains(&name) {
            out.push(name);
        }
    }
    // in the order of the list
    out.sort_by_key(|n| types.iter().position(|g| &g.name == n));
    Ok(out)
}

/// SHA-256 of everything `r` yields, as lower-case hex, and the byte count.
pub fn sha256_of(r: &mut dyn Read) -> io::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((hex, n))
}

pub fn sha256_file(p: &Path) -> io::Result<(String, u64)> {
    sha256_of(&mut fs::File::open(p)?)
}

/// Whether a file matches its entry.
pub fn matches(e: &Entry, sha256: &str) -> bool {
    e.sha256.eq_ignore_ascii_case(sha256)
}

/// The state of one entry in a model folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Missing,
    /// Present and its SHA-256 matches.
    Installed(PathBuf),
    /// Present but changed: not used.
    Changed(PathBuf),
}

/// The local folder of installed models: `<root>/<id>/<file>`, plus
/// `<root>/<id>/LICENCE.txt` and `<root>/acceptance.log`.
#[derive(Debug, Clone)]
pub struct ModelDir {
    pub root: PathBuf,
}

impl ModelDir {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn path_of(&self, e: &Entry) -> PathBuf {
        self.root.join(&e.id).join(e.file_name())
    }

    pub fn state(&self, e: &Entry) -> State {
        let p = self.path_of(e);
        if !p.is_file() {
            return State::Missing;
        }
        match sha256_file(&p) {
            Ok((h, _)) if matches(e, &h) => State::Installed(p),
            _ => State::Changed(p),
        }
    }

    /// The entries installed here, as checked when they were installed
    /// (`installed.toml`; the manifest used then may have been the user's own).
    pub fn installed(&self) -> Manifest {
        let p = self.root.join("installed.toml");
        match fs::read_to_string(&p) {
            Ok(s) => Manifest::parse(&s, &p.display().to_string()).unwrap_or_default(),
            Err(_) => Manifest::default(),
        }
    }

    /// Installed files of `role` that are unchanged since they were installed.
    pub fn verified_installed(&self, role: &str) -> Vec<(Entry, PathBuf)> {
        let m = self.installed();
        self.verified(&m, role)
            .into_iter()
            .map(|(e, p)| (e.clone(), p))
            .collect()
    }

    /// Files of `role` that are installed and unchanged, with their entries.
    pub fn verified<'m>(&self, m: &'m Manifest, role: &str) -> Vec<(&'m Entry, PathBuf)> {
        m.models
            .iter()
            .filter(|e| e.role == role)
            .filter_map(|e| match self.state(e) {
                State::Installed(p) => Some((e, p)),
                _ => None,
            })
            .collect()
    }
}

impl ModelDir {
    /// Removes installed entries (`ids`; empty = all): their folders and their lines in
    /// `installed.toml`. Returns the ids removed.
    pub fn remove(&self, ids: &[String]) -> Result<Vec<String>> {
        let mut have = self.installed();
        let mut gone = Vec::new();
        have.models.retain(|e| {
            let drop = ids.is_empty() || ids.contains(&e.id);
            if drop {
                gone.push(e.id.clone());
            }
            !drop
        });
        for id in &gone {
            let d = self.root.join(id);
            if d.is_dir() {
                fs::remove_dir_all(&d).map_err(io_err(d.display()))?;
            }
        }
        let p = self.root.join("installed.toml");
        if p.is_file() {
            let mut text = String::from(
                "# Installed with `filia bundle install`; each file was checked against this entry.\n",
            );
            for e in &have.models {
                text.push_str(&entry_toml(e));
            }
            fs::write(&p, text).map_err(io_err(p.display()))?;
        }
        Ok(gone)
    }
}

/// Paths inside a bundle.
const ROOT: &str = "filia-models";

/// Writes a bundle: a tar with `filia-models/manifest.toml` (the entries
/// bundled), `files/<id>/<file>`, `licences/<id>.txt` and `acceptance.log`.
pub struct Bundle<W: Write> {
    tar: tar::Builder<W>,
    manifest: String,
    log: String,
}

impl<W: Write> Bundle<W> {
    pub fn new(out: W) -> Self {
        Self {
            tar: tar::Builder::new(out),
            manifest: String::from(
                "# The entries in this bundle, as listed by the manifest it was made with.\n",
            ),
            log: String::new(),
        }
    }

    fn put(&mut self, path: &str, data: &mut dyn Read, size: u64) -> io::Result<()> {
        let mut h = tar::Header::new_gnu();
        h.set_size(size);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_entry_type(tar::EntryType::Regular);
        self.tar.append_data(&mut h, format!("{ROOT}/{path}"), data)
    }

    /// Adds a downloaded file whose hash was checked, its licence text and
    /// the line of the acceptance log (`accepted`: e.g. "prompt" or "--accept-licences").
    pub fn add(
        &mut self,
        e: &Entry,
        file: &Path,
        licence_text: &str,
        accepted: &str,
        stamp: &str,
        filia_version: &str,
    ) -> io::Result<()> {
        let size = fs::metadata(file)?.len();
        self.put(
            &format!("files/{}/{}", e.id, e.file_name()),
            &mut fs::File::open(file)?,
            size,
        )?;
        self.put(
            &format!("licences/{}.txt", e.id),
            &mut licence_text.as_bytes(),
            licence_text.len() as u64,
        )?;
        self.manifest.push_str(&entry_toml(e));
        self.log.push_str(&format!(
            "{stamp}\t{}\t{}\t{}\taccepted by {accepted}\tFILia {filia_version}\tsha256 {}\n",
            e.id, e.licence, e.url, e.sha256
        ));
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        let m = std::mem::take(&mut self.manifest);
        self.put("manifest.toml", &mut m.as_bytes(), m.len() as u64)?;
        let l = std::mem::take(&mut self.log);
        self.put("acceptance.log", &mut l.as_bytes(), l.len() as u64)?;
        self.tar.into_inner()
    }
}

fn q(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn entry_toml(e: &Entry) -> String {
    format!(
        "\n[[model]]\nid = {}\nrole = {}\nurl = {}\nsha256 = {}\nbytes = {}\nlicence = {}\nlicence_url = {}\ngated = {}\nredistributable = {}\nnotes = {}\ncategory = {}\nlicence_class = {}\n",
        q(&e.id),
        q(&e.role),
        q(&e.url),
        q(&e.sha256),
        e.bytes,
        q(&e.licence),
        q(&e.licence_url),
        e.gated,
        e.redistributable,
        q(&e.notes),
        q(&e.category),
        q(e.licence_class.as_str())
    ) + &if e.origin.is_empty() {
        String::new()
    } else {
        format!("origin = {}\n", q(&e.origin))
    }
}

/// What [`install`] did.
#[derive(Debug, Default)]
pub struct Installed {
    pub installed: Vec<String>,
    /// (path in the bundle, why it was not installed)
    pub refused: Vec<(String, String)>,
}

/// Installs a bundle into `dir`, checking every file against `m` (the
/// manifest of this FILia, not the one inside the bundle). A file that is not
/// in `m` or whose hash differs is refused; nothing else is touched.
pub fn install(bundle: &mut dyn Read, m: &Manifest, dir: &ModelDir) -> Result<Installed> {
    let mut out = Installed::default();
    let mut ar = tar::Archive::new(bundle);
    let mut log = String::new();
    let mut licences: Vec<(String, Vec<u8>)> = Vec::new();
    fs::create_dir_all(&dir.root).map_err(io_err(dir.root.display()))?;
    for entry in ar.entries().map_err(io_err("the bundle"))? {
        let mut f = entry.map_err(io_err("the bundle"))?;
        let path = String::from_utf8_lossy(&f.path_bytes()).into_owned();
        let Some(rel) = path.strip_prefix(&format!("{ROOT}/")) else {
            out.refused
                .push((path, "not part of a FILia model bundle".into()));
            continue;
        };
        let parts: Vec<&str> = rel.split('/').collect();
        match parts.as_slice() {
            ["files", id, name] => {
                let Some(e) = m.get(id) else {
                    out.refused
                        .push((path.clone(), format!("{id} is not in {}", m.origin)));
                    continue;
                };
                if *name != e.file_name() {
                    out.refused
                        .push((path.clone(), format!("expected {}", e.file_name())));
                    continue;
                }
                let target = dir.path_of(e);
                let folder = target.parent().expect("has a parent").to_path_buf();
                fs::create_dir_all(&folder).map_err(io_err(folder.display()))?;
                let tmp = folder.join(format!(".{name}.part"));
                {
                    let mut w = fs::File::create(&tmp).map_err(io_err(tmp.display()))?;
                    io::copy(&mut f, &mut w).map_err(io_err(tmp.display()))?;
                    w.sync_all().map_err(io_err(tmp.display()))?;
                }
                let (h, _) = sha256_file(&tmp).map_err(io_err(tmp.display()))?;
                if !matches(e, &h) {
                    let _ = fs::remove_file(&tmp);
                    out.refused.push((
                        path.clone(),
                        format!("SHA-256 {h} differs from {} in {}", e.sha256, m.origin),
                    ));
                    continue;
                }
                fs::rename(&tmp, &target).map_err(io_err(target.display()))?;
                out.installed.push(e.id.clone());
            }
            ["licences", file] => {
                let id = file.strip_suffix(".txt").unwrap_or(file).to_string();
                let mut text = Vec::new();
                f.read_to_end(&mut text).map_err(io_err(&path))?;
                licences.push((id, text));
            }
            ["acceptance.log"] => {
                f.read_to_string(&mut log).map_err(io_err(&path))?;
            }
            ["manifest.toml"] => {}
            _ => out
                .refused
                .push((path.clone(), "unknown entry in the bundle".into())),
        }
    }
    for (id, text) in licences {
        if out.installed.contains(&id) {
            let p = dir.root.join(&id).join("LICENCE.txt");
            fs::write(&p, text).map_err(io_err(p.display()))?;
        }
    }
    if !out.installed.is_empty() {
        let mut have = dir.installed();
        have.models.retain(|e| !out.installed.contains(&e.id));
        for id in &out.installed {
            if let Some(e) = m.get(id) {
                have.models.push(e.clone());
            }
        }
        let mut text = String::from(
            "# Installed with `filia bundle install`; each file was checked against this entry\n# (origin: the built-in list, or the manifest file it came from). Later bundles add to it;\n# `filia bundle clean --models` removes entries.\n",
        );
        for e in &have.models {
            text.push_str(&entry_toml(e));
        }
        let p = dir.root.join("installed.toml");
        fs::write(&p, text).map_err(io_err(p.display()))?;
    }
    if !log.is_empty() {
        let p = dir.root.join("acceptance.log");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .map_err(io_err(p.display()))?;
        f.write_all(log.as_bytes()).map_err(io_err(p.display()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(sha: &str) -> Manifest {
        Manifest::parse(
            &format!(
                "[[model]]\nid = \"rules-a\"\nrole = \"yara-rules\"\nurl = \"https://example.org/r/a.yar?x=1\"\nsha256 = \"{sha}\"\nbytes = 5\nlicence = \"MIT\"\nlicence_url = \"https://example.org/LICENSE\"\n"
            ),
            "test",
        )
        .unwrap()
    }

    #[test]
    fn the_pinned_manifest_is_valid() {
        let _ = Manifest::pinned();
    }

    #[test]
    fn bundle_and_install_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.yar");
        fs::write(&src, b"rule").unwrap();
        let (h, n) = sha256_file(&src).unwrap();
        assert_eq!(n, 4);
        let m = manifest(&h);
        let e = &m.models[0];
        assert_eq!(e.file_name(), "a.yar");
        let mut b = Bundle::new(Vec::new());
        b.add(
            e,
            &src,
            "MIT licence text",
            "prompt",
            "2026-12-17 15:00 UTC",
            "0.1.5",
        )
        .unwrap();
        let tar = b.finish().unwrap();

        let md = ModelDir::new(dir.path().join("models"));
        assert_eq!(md.state(e), State::Missing);
        let r = install(&mut tar.as_slice(), &m, &md).unwrap();
        assert_eq!(r.installed, ["rules-a"]);
        assert!(r.refused.is_empty(), "{:?}", r.refused);
        assert!(matches!(md.state(e), State::Installed(_)));
        assert_eq!(md.verified(&m, "yara-rules").len(), 1);
        assert_eq!(md.verified_installed("yara-rules").len(), 1);
        assert_eq!(md.installed().models, m.models);
        assert!(md.root.join("rules-a/LICENCE.txt").is_file());
        let log = fs::read_to_string(md.root.join("acceptance.log")).unwrap();
        assert!(log.contains("rules-a\tMIT") && log.contains("accepted by prompt"));

        // a changed file is not used
        fs::write(md.path_of(e), b"rule x").unwrap();
        assert!(matches!(md.state(e), State::Changed(_)));
        assert!(md.verified(&m, "yara-rules").is_empty());

        // a bundle checked against another manifest: refused
        let other = manifest(&"0".repeat(64));
        let r = install(&mut tar.as_slice(), &other, &md).unwrap();
        assert!(r.installed.is_empty());
        assert!(r.refused[0].1.contains("differs"), "{:?}", r.refused);
    }

    #[test]
    fn bad_manifests_are_explained() {
        let e = |s: &str| Manifest::parse(s, "m").unwrap_err().to_string();
        let ok = "id = \"x\"\nrole = \"r\"\nurl = \"https://e/x\"\nbytes = 1\nlicence = \"MIT\"\nlicence_url = \"https://e/l\"\n";
        assert!(e(&format!("[[model]]\n{ok}sha256 = \"abc\"\n")).contains("64 hex"));
        let full = format!("[[model]]\n{ok}sha256 = \"{}\"\n", "a".repeat(64));
        assert!(e(&format!("{full}{full}")).contains("twice"));
        assert!(e(&full.replace("\"x\"", "\"../x\"")).contains("model id"));
    }

    fn typed() -> Manifest {
        let one = |id: &str, extra: &str| {
            format!(
                "[[model]]\nid = \"{id}\"\nrole = \"r-{id}\"\nurl = \"https://e/{id}\"\nsha256 = \"{}\"\nbytes = 10\nlicence = \"MIT\"\nlicence_url = \"https://e/l\"\n{extra}\n",
                "a".repeat(64)
            )
        };
        let s = [
            one("tm-q", "category = \"watermark-decoder\""),
            one("rules", "role = \"yara-rules\"").replace("role = \"r-rules\"\n", ""),
            one(
                "ss",
                "category = \"watermark-decoder\"\nlicence_class = \"non-commercial\"",
            ),
            one(
                "stego",
                "category = \"steganalysis\"\nlicence_class = \"unlicensed\"",
            ),
        ]
        .concat();
        Manifest::parse(&s, "typed").unwrap()
    }

    #[test]
    fn types_and_licence_classes() {
        let m = typed();
        assert_eq!(m.get("rules").unwrap().kind(), "yara-rules");
        assert_eq!(
            m.get("rules").unwrap().licence_class,
            LicenceClass::Permissive
        );
        let t = m.types();
        let names: Vec<&str> = t.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["watermark-decoder", "yara-rules", "steganalysis"]);
        assert_eq!(t[0].entries.len(), 2);
        assert_eq!(t[0].bytes(), 20);
        assert_eq!(t[0].class_summary(), "1 permissive, 1 non-commercial");
        assert!(LicenceClass::NonCommercial.restricted() && !LicenceClass::Permissive.restricted());
        assert!(
            LicenceClass::Unlicensed
                .warning()
                .contains("hosted service")
        );
        let bad = Manifest::parse(
            &format!(
                "[[model]]\nid = \"x\"\nrole = \"r\"\nurl = \"https://e/x\"\nsha256 = \"{}\"\nbytes = 1\nlicence = \"MIT\"\nlicence_url = \"https://e/l\"\nlicence_class = \"free\"\n",
                "a".repeat(64)
            ),
            "m",
        );
        assert!(bad.is_err());
    }

    #[test]
    fn selecting_by_type() {
        let m = typed();
        let ids = |v: Vec<&Entry>| v.iter().map(|e| e.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(m.select_by(&[], &[]).unwrap()).len(), 4);
        assert_eq!(
            ids(m.select_by(&[], &["watermark-decoder".into()]).unwrap()),
            ["tm-q", "ss"]
        );
        assert_eq!(
            ids(m
                .select_by(&["tm-q".into(), "stego".into()], &["steganalysis".into()])
                .unwrap()),
            ["stego"]
        );
        let e = m.select_by(&[], &["audio".into()]).unwrap_err().to_string();
        assert!(
            e.contains("no type \"audio\"") && e.contains("steganalysis"),
            "{e}"
        );
    }

    #[test]
    fn the_type_menu_answer() {
        let m = typed();
        let t = m.types();
        let all = ["watermark-decoder", "yara-rules", "steganalysis"];
        assert_eq!(parse_type_choice("", &t).unwrap(), all);
        assert_eq!(parse_type_choice(" all ", &t).unwrap(), all);
        assert!(parse_type_choice("none", &t).unwrap().is_empty());
        assert_eq!(
            parse_type_choice("3,1", &t).unwrap(),
            ["watermark-decoder", "steganalysis"]
        );
        assert_eq!(
            parse_type_choice("Steganalysis 1 1", &t).unwrap(),
            ["watermark-decoder", "steganalysis"]
        );
        assert!(parse_type_choice("4", &t).unwrap_err().contains("1 to 3"));
        assert!(parse_type_choice("0", &t).is_err());
        assert!(
            parse_type_choice("audio", &t)
                .unwrap_err()
                .contains("audio")
        );
    }

    const LOCAL_M6: &str = "# the owner's own model, next to this file\n[[model]]\nid = \"m6\"\nrole = \"m6-jpeg-stego\"\ncategory = \"steganalysis\"\nurl = \"file:model.onnx\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\nbytes = 0   # filled in\nlicence = \"own\"\nlicence_url = \"file:LICENCE.txt\"\n\n[[model]]\nid = \"web\"\nrole = \"r\"\nurl = \"https://e/w.onnx\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nbytes = 7\nlicence = \"MIT\"\nlicence_url = \"https://e/l\"\n";

    #[test]
    fn local_sources_are_plain_relative_paths() {
        let m = Manifest::parse(LOCAL_M6, "m").unwrap();
        let e = m.get("m6").unwrap();
        assert_eq!(e.local_path(), Some("model.onnx"));
        assert_eq!(e.local_licence(), Some("LICENCE.txt"));
        assert_eq!(e.file_name(), "model.onnx");
        assert_eq!(m.get("web").unwrap().local_path(), None);
        // the compiled-in manifest has no folder: no local files
        assert!(m.local_file("model.onnx").is_err());
        let sub = LOCAL_M6.replace("file:model.onnx", "file:v2/model.onnx");
        let m2 = Manifest::parse(&sub, "m").unwrap();
        assert_eq!(m2.get("m6").unwrap().file_name(), "model.onnx");
        for bad in [
            "file:../model.onnx",
            "file:/etc/passwd",
            "file:",
            "file:a//b",
            "file:./m",
            "file:.hidden",
            "file:C:/m",
            "ftp://e/m",
        ] {
            let s = LOCAL_M6.replace("file:model.onnx", bad);
            let err = Manifest::parse(&s, "m").unwrap_err().to_string();
            assert!(err.contains("m6:"), "{bad}: {err}");
        }
        let s = LOCAL_M6.replace("file:LICENCE.txt", "file:../LICENCE");
        assert!(Manifest::parse(&s, "m").is_err());
    }

    #[test]
    fn fill_bundle_and_install_a_local_model() {
        let dir = tempfile::tempdir().unwrap();
        let mf = dir.path().join("manifest.toml");
        fs::write(&mf, LOCAL_M6).unwrap();
        // a missing file is an error, nothing is written
        let err = fill_local(&mf).unwrap_err().to_string();
        assert!(err.contains("model.onnx"), "{err}");
        assert_eq!(fs::read_to_string(&mf).unwrap(), LOCAL_M6);
        fs::write(dir.path().join("model.onnx"), b"onnx bytes").unwrap();
        let f = fill_local(&mf).unwrap();
        let (h, n) = sha256_file(&dir.path().join("model.onnx")).unwrap();
        assert_eq!(
            f,
            [Filled {
                id: "m6".into(),
                sha256: h.clone(),
                bytes: n
            }]
        );
        let text = fs::read_to_string(&mf).unwrap();
        assert!(text.starts_with("# the owner's own model"), "{text}");
        assert!(
            text.contains(&format!("sha256 = \"{h}\"\nbytes = 10\n")),
            "{text}"
        );
        // the other entry is untouched
        assert!(text.contains("bytes = 7\n") && text.contains(&"a".repeat(64)));
        let m = Manifest::load(&mf).unwrap();
        assert_eq!(m.base.as_deref(), Some(dir.path()));
        let e = m.get("m6").unwrap();
        let src = m.local_file(e.local_path().unwrap()).unwrap();
        let mut b = Bundle::new(Vec::new());
        b.add(e, &src, "own", "prompt", "now", "0").unwrap();
        let tar = b.finish().unwrap();
        let md = ModelDir::new(dir.path().join("models"));
        let r = install(&mut tar.as_slice(), &m, &md).unwrap();
        assert_eq!(r.installed, ["m6"]);
        assert!(matches!(md.state(e), State::Installed(_)));
        assert!(md.root.join("m6/model.onnx").is_file());
        // installed.toml keeps the local url and reads back
        assert_eq!(md.installed().models[0].url, "file:model.onnx");
        assert_eq!(md.verified_installed("m6-jpeg-stego").len(), 1);
        // a changed model file no longer matches the filled-in manifest
        fs::write(dir.path().join("model.onnx"), b"other").unwrap();
        let (h2, _) = sha256_file(&dir.path().join("model.onnx")).unwrap();
        assert!(!matches(e, &h2));
    }

    #[test]
    fn categories_survive_bundle_and_install() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("d.onnx");
        fs::write(&src, b"onnx").unwrap();
        let (h, _) = sha256_file(&src).unwrap();
        let m = Manifest::parse(
            &format!(
                "[[model]]\nid = \"wm\"\nrole = \"watermark-x\"\ncategory = \"watermark-decoder\"\nlicence_class = \"non-commercial\"\nurl = \"https://e/d.onnx\"\nsha256 = \"{h}\"\nbytes = 4\nlicence = \"CC-BY-NC-4.0\"\nlicence_url = \"https://e/l\"\n"
            ),
            "t",
        )
        .unwrap();
        let mut b = Bundle::new(Vec::new());
        b.add(&m.models[0], &src, "nc", "prompt", "now", "0")
            .unwrap();
        let tar = b.finish().unwrap();
        let md = ModelDir::new(dir.path().join("models"));
        install(&mut tar.as_slice(), &m, &md).unwrap();
        let got = md.installed();
        assert_eq!(got.models, m.models);
        assert_eq!(got.models[0].licence_class, LicenceClass::NonCommercial);
        assert_eq!(got.models[0].kind(), "watermark-decoder");
    }

    #[test]
    fn manifests_add_to_the_built_in_list() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("m6");
        fs::create_dir(&sub).unwrap();
        let entry = |id: &str, sha: &str| {
            format!(
                "[[model]]\nid = \"{id}\"\nrole = \"r\"\ncategory = \"steganalysis\"\nurl = \"file:model.onnx\"\nsha256 = \"{sha}\"\nbytes = 1\nlicence = \"own\"\nlicence_url = \"file:LICENCE.txt\"\n"
            )
        };
        let a = sub.join("manifest.toml");
        fs::write(&a, entry("m6-v2", &"a".repeat(64))).unwrap();
        let m = Manifest::merged(true, std::slice::from_ref(&a)).unwrap();
        let pinned = Manifest::pinned();
        // built-in first, then the file's
        assert_eq!(m.models.len(), pinned.models.len() + 1);
        assert!(
            m.models[..pinned.models.len()]
                .iter()
                .all(Entry::is_builtin)
        );
        let e = m.get("m6-v2").unwrap();
        assert!(
            e.origin.contains("manifest.toml (sha256 ") && !e.is_builtin(),
            "{}",
            e.origin
        );
        // file: paths are relative to their own manifest
        assert_eq!(
            m.local_file_of(e, "model.onnx").unwrap(),
            sub.join("model.onnx")
        );
        // without the built-in list: only the file's
        let only = Manifest::merged(false, std::slice::from_ref(&a)).unwrap();
        assert_eq!(only.models.len(), 1);
        // the same entry twice: one; other contents under the same id: an error naming both
        let b = dir.path().join("again.toml");
        fs::write(&b, entry("m6-v2", &"a".repeat(64))).unwrap();
        // (a different folder is the same entry: base is not content)
        assert_eq!(
            Manifest::merged(false, &[a.clone(), b.clone()])
                .unwrap()
                .models
                .len(),
            1
        );
        fs::write(&b, entry("m6-v2", &"b".repeat(64))).unwrap();
        let err = Manifest::merged(false, &[a.clone(), b.clone()])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("again.toml") && err.contains("manifest.toml"),
            "{err}"
        );
        // a built-in id with other contents: an error too
        let id = &pinned.models[0].id;
        fs::write(&b, format!("[[model]]\nid = \"{id}\"\nrole = \"x\"\nurl = \"https://example.org/x\"\nsha256 = \"{}\"\nbytes = 1\nlicence = \"x\"\nlicence_url = \"https://example.org/l\"\n", "c".repeat(64))).unwrap();
        let err = Manifest::merged(true, std::slice::from_ref(&b))
            .unwrap_err()
            .to_string();
        assert!(err.contains("builtin"), "{err}");
        // the extra list: only the user's entries, with their origins; it reads back
        let extra = Manifest::extra_toml(&m.models.iter().collect::<Vec<_>>(), "0.2.0");
        let back = Manifest::parse(&extra, "extra").unwrap();
        assert_eq!(back.models.len(), 1);
        assert_eq!(back.models[0].origin, e.origin);
        assert!(extra.contains("FILia 0.2.0"));
    }

    #[test]
    fn installs_add_and_clean_removes() {
        let dir = tempfile::tempdir().unwrap();
        let md = ModelDir::new(dir.path().join("models"));
        for (id, body) in [("rules-a", "rule a"), ("rules-b", "rule b")] {
            let src = dir.path().join(format!("{id}.yar"));
            fs::write(&src, body).unwrap();
            let (h, _) = sha256_file(&src).unwrap();
            let m = Manifest::parse(
                &format!(
                    "[[model]]\nid = \"{id}\"\nrole = \"yara-rules\"\nurl = \"https://example.org/{id}.yar\"\nsha256 = \"{h}\"\nbytes = 6\nlicence = \"MIT\"\nlicence_url = \"https://example.org/L\"\norigin = \"x.toml (sha256 1)\"\n"
                ),
                "t",
            )
            .unwrap();
            let mut b = Bundle::new(Vec::new());
            b.add(&m.models[0], &src, "MIT", "prompt", "now", "0.2.0")
                .unwrap();
            let tar = b.finish().unwrap();
            install(&mut tar.as_slice(), &m, &md).unwrap();
        }
        // the second bundle added to the first, origins kept
        let have = md.installed();
        assert_eq!(have.models.len(), 2);
        assert_eq!(have.models[0].origin, "x.toml (sha256 1)");
        assert_eq!(md.remove(&["rules-a".to_string()]).unwrap(), ["rules-a"]);
        assert_eq!(md.installed().models.len(), 1);
        assert!(!md.root.join("rules-a").exists());
        assert_eq!(md.remove(&[]).unwrap(), ["rules-b"]);
        assert!(md.installed().models.is_empty());
    }
}
