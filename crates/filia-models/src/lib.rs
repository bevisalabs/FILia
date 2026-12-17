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
}

impl Entry {
    /// The file name it is stored under: the last part of the URL.
    pub fn file_name(&self) -> String {
        let path = self.url.split(['?', '#']).next().unwrap_or(&self.url);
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
}

/// The manifest compiled into this FILia.
pub const PINNED: &str = include_str!("../models.toml");

impl Manifest {
    /// The manifest compiled into this FILia.
    pub fn pinned() -> Self {
        Self::parse(PINNED, "the manifest compiled into FILia").expect("models.toml is valid")
    }

    /// A manifest file of the user's (same format).
    pub fn load(p: &Path) -> Result<Self> {
        let s = fs::read_to_string(p).map_err(io_err(p.display()))?;
        Self::parse(&s, &p.display().to_string())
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
            if !e.url.starts_with("https://") && !e.url.starts_with("http://") {
                return Err(bad(format!("{}: url must be http(s)", e.id)));
            }
        }
        Ok(Self {
            models: m.models,
            origin: origin.to_string(),
        })
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.models.iter().find(|e| e.id == id)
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
        "\n[[model]]\nid = {}\nrole = {}\nurl = {}\nsha256 = {}\nbytes = {}\nlicence = {}\nlicence_url = {}\ngated = {}\nredistributable = {}\nnotes = {}\n",
        q(&e.id),
        q(&e.role),
        q(&e.url),
        q(&e.sha256),
        e.bytes,
        q(&e.licence),
        q(&e.licence_url),
        e.gated,
        e.redistributable,
        q(&e.notes)
    )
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
            "# Installed with `filia models install`; each file was checked against this entry.\n",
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
}
