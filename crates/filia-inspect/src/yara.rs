//! Optional: YARA rule sets run by the yara-x engine (BSD-3-Clause, pure Rust).
//!
//! FILia ships no YARA rules of other projects: the user installs rule sets
//! with `filia models bundle` / `install` (role `yara-rules`), accepting each
//! set's licence. A file a rule matches gets the signal `yara:match`, which the
//! FILia-detect rule FM-080 turns into a finding naming the YARA rule. Built
//! with the cargo feature `yara`; without it, or without installed sets,
//! nothing changes.

use crate::analysis::Analysis;
#[cfg(feature = "yara")]
use crate::source;
use crate::source::Bytes;
use std::io;
use std::path::{Path, PathBuf};

/// Content held in memory at most for a YARA scan of data that is not a file
/// of its own on disk (data appended inside another file). Files on disk and
/// unpacked archive members are scanned from their file.
pub const MAX_IN_MEMORY: u64 = 256 << 20;

/// The compiled rule sets.
pub struct Yara {
    #[cfg(feature = "yara")]
    rules: yara_x::Rules,
    /// `yara:<id>` of every loaded set, for the report's ruleset list.
    pub names: Vec<String>,
    /// Rules that were left out (unsupported modules, syntax errors), per file.
    pub notes: Vec<String>,
}

impl std::fmt::Debug for Yara {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Yara").field("names", &self.names).finish()
    }
}

/// Whether this FILia was built with the YARA engine.
pub const AVAILABLE: bool = cfg!(feature = "yara");

impl Yara {
    /// Compiles the rule sets `sets` (id, file): `.yar`/`.yara` files, or ZIP
    /// files of them, as rule set releases are published. `None` if no rule
    /// could be compiled, or the engine is not built in.
    #[cfg(feature = "yara")]
    pub fn load(sets: &[(String, PathBuf)]) -> Option<Self> {
        let mut c = yara_x::Compiler::new();
        let mut names = Vec::new();
        let mut notes = Vec::new();
        let mut any = false;
        for (id, path) in sets {
            let sources = match read_sources(path) {
                Ok(s) => s,
                Err(e) => {
                    notes.push(format!("{id}: cannot read {}: {e}", path.display()));
                    continue;
                }
            };
            c.new_namespace(id);
            let (mut ok, mut bad) = (0, 0);
            for (file, text) in sources {
                match c.add_source(yara_x::SourceCode::from(text.as_str()).with_origin(&file)) {
                    Ok(_) => ok += 1,
                    Err(e) => {
                        bad += 1;
                        if notes.len() < 50 {
                            let first = e.to_string();
                            let first = first.lines().next().unwrap_or_default();
                            notes.push(format!("{id}: {file} left out: {first}"));
                        }
                    }
                }
            }
            if ok > 0 {
                any = true;
                names.push(format!("yara:{id}"));
            }
            if bad > 0 {
                notes.push(format!("{id}: {ok} rule file(s) loaded, {bad} left out"));
            }
        }
        any.then(|| Self {
            rules: c.build(),
            names,
            notes,
        })
    }

    #[cfg(not(feature = "yara"))]
    pub fn load(_sets: &[(String, PathBuf)]) -> Option<Self> {
        None
    }

    /// Runs the rules on `src` and adds a `yara:match` signal per matching rule.
    #[cfg(feature = "yara")]
    pub fn scan(&self, src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
        let mut s = yara_x::Scanner::new(&self.rules);
        if let Some(left) = source::time_left() {
            s.set_timeout(left.max(std::time::Duration::from_millis(1)));
        }
        let data;
        let res = match src.path() {
            Some(p) => s.scan_file(p),
            None => {
                if src.len() > MAX_IN_MEMORY {
                    a.signal(
                        "limit",
                        format!(
                            "the YARA rules were not run on these {} bytes: more than {} MiB of data that is not a file of its own",
                            src.len(),
                            MAX_IN_MEMORY >> 20
                        ),
                        None,
                    );
                    return Ok(());
                }
                data = read_all(src)?;
                s.scan(&data)
            }
        };
        match res {
            Ok(r) => {
                for m in r.matching_rules() {
                    let at = m
                        .patterns()
                        .flat_map(|p| p.matches().map(|x| x.range().start as u64))
                        .min();
                    a.signal(
                        "yara:match",
                        format!(
                            "YARA rule {} from the rule set {} matched",
                            m.identifier(),
                            m.namespace()
                        ),
                        at,
                    );
                }
                Ok(())
            }
            Err(yara_x::ScanError::Timeout) => Err(source::guard_error(
                "stopped in the YARA rules at the time limit per file",
            )),
            Err(e) => {
                a.signal("limit", format!("the YARA rules could not run: {e}"), None);
                Ok(())
            }
        }
    }

    #[cfg(not(feature = "yara"))]
    pub fn scan(&self, _src: &mut dyn Bytes, _a: &mut Analysis) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "yara")]
fn read_all(src: &mut dyn Bytes) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(src.len() as usize);
    let mut pos = 0;
    while pos < src.len() {
        let c = src.read(pos, 16 << 20)?;
        if c.is_empty() {
            break;
        }
        pos += c.len() as u64;
        v.extend_from_slice(&c);
    }
    Ok(v)
}

/// (name, text) of the rule files in `p`: the file itself, or the `.yar` and
/// `.yara` files inside a ZIP.
#[cfg_attr(not(feature = "yara"), allow(dead_code))]
fn read_sources(p: &Path) -> io::Result<Vec<(String, String)>> {
    let bytes = std::fs::read(p)?;
    if !bytes.starts_with(b"PK\x03\x04") {
        return Ok(vec![(
            p.display().to_string(),
            String::from_utf8_lossy(&bytes).into_owned(),
        )]);
    }
    let mut z = zip::ZipArchive::new(io::Cursor::new(bytes)).map_err(io::Error::other)?;
    let mut out = Vec::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(io::Error::other)?;
        let name = f.name().map(|n| n.into_owned()).unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        if f.is_file() && (lower.ends_with(".yar") || lower.ends_with(".yara")) {
            let mut s = Vec::new();
            io::Read::read_to_end(&mut f, &mut s)?;
            out.push((name, String::from_utf8_lossy(&s).into_owned()));
        }
    }
    Ok(out)
}
