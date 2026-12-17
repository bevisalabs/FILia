//! The scan configuration of FILia: one TOML file (`version = 1`) with every
//! setting of a scan and of the inspection add-on.
//!
//! * [`Config`]: the keys and their defaults (the defaults are FILia's
//!   behaviour without a file);
//! * [`parse`] / [`load_file`]: parse with errors that name file, line and
//!   column; unknown keys are errors (with a "did you mean");
//! * [`Config::apply_set`]: one `--set key=value` override (value in TOML
//!   syntax, a bare word is a string);
//! * [`Config::to_toml`], [`Config::sha256`], [`Config::inspect_sha256`]: the
//!   canonical form stored with a result and its hashes;
//! * [`Config::validate`]: every check possible without scanning;
//! * [`template`]: the commented file written by `filia config init`.
//!
//! Precedence: built-in defaults < file < `--set` < dedicated command line
//! arguments (PATHS, `-o`). Lists are replaced, never merged.

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// The format version this FILia writes and reads.
pub const FORMAT_VERSION: u32 = 1;
/// The file used automatically when it is in the current folder.
pub const DEFAULT_FILE: &str = "filia.toml";
/// Default of `output.file`.
pub const DEFAULT_OUTPUT: &str = "filia-report.filia";
/// Default of `inspect.time_limit`, in seconds.
pub const DEFAULT_TIME_LIMIT: u64 = 300;

/// A configuration problem, ready to print (it names the file, and where
/// possible the line, column and key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A whole scan configuration. `Default` is FILia's behaviour without a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Format version; must be [`FORMAT_VERSION`].
    pub version: u32,
    #[serde(default)]
    pub scan: Scan,
    #[serde(default)]
    pub output: Output,
    #[serde(default)]
    pub inspect: Inspect,
    #[serde(default)]
    pub performance: Performance,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            scan: Scan::default(),
            output: Output::default(),
            inspect: Inspect::default(),
            performance: Performance::default(),
        }
    }
}

/// `[scan]`: what is scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scan {
    /// Folders scanned together; PATHS on the command line replace them.
    pub paths: Vec<PathBuf>,
    /// Exclude patterns, as in `.filiaignore`.
    pub exclude: Vec<String>,
    /// Files with one exclude pattern per line.
    pub exclude_from: Vec<PathBuf>,
    /// Apply `.filiaignore` at the top of each root.
    pub ignore_files: bool,
    pub follow_symlinks: bool,
    /// Ignore files smaller than this many bytes.
    #[serde(deserialize_with = "de_min_size")]
    pub min_size: u64,
    /// Bytes compared in the first stage.
    #[serde(deserialize_with = "de_prefix_size")]
    pub prefix_size: u64,
}

impl Default for Scan {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            exclude: Vec::new(),
            exclude_from: Vec::new(),
            ignore_files: true,
            follow_symlinks: false,
            min_size: 0,
            prefix_size: filia_core::DEFAULT_PREFIX_SIZE,
        }
    }
}

/// `[output]`: where the result goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Output {
    /// `.filia` (SQLite), `.json`, or `-` for JSON on standard output.
    pub file: PathBuf,
    /// With `--rescan`: result files kept (the current one and older copies).
    pub keep: u32,
    pub json_pretty: bool,
}

impl Default for Output {
    fn default() -> Self {
        Self {
            file: PathBuf::from(DEFAULT_OUTPUT),
            keep: 1,
            json_pretty: false,
        }
    }
}

/// Which files the inspection reads by content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Photos, videos, PDFs and archives by content, every file by name.
    #[default]
    Media,
    /// Every file by name and content.
    All,
}

/// `[inspect]`: the anomaly add-on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Inspect {
    pub enabled: bool,
    pub scope: Scope,
    /// More rules: FILia-detect checkouts, ruleset folders, `.toml` files.
    pub rules: Vec<PathBuf>,
    /// Seconds one file may take with everything inside it; 0 = no limit.
    #[serde(deserialize_with = "de_time_limit")]
    pub time_limit: u64,
    /// Open archives, compressed files and PDF attachments.
    pub open_archives: bool,
    /// Reserved: YARA rulesets (`filia models`, planned).
    pub yara: Yara,
    /// Reserved: Magika file type model (`filia models`, planned).
    pub magika: Toggle,
    /// Reserved: stage 4, the tree model.
    pub model: Toggle,
    /// Reserved: stage 5, the sandbox.
    pub sandbox: Sandbox,
}

impl Default for Inspect {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: Scope::Media,
            rules: Vec::new(),
            time_limit: DEFAULT_TIME_LIMIT,
            open_archives: false,
            yara: Yara::default(),
            magika: Toggle::default(),
            model: Toggle::default(),
            sandbox: Sandbox::default(),
        }
    }
}

/// `[inspect.yara]` (reserved).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Yara {
    pub rulesets: Vec<String>,
}

/// A reserved table with only `enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Toggle {
    pub enabled: bool,
}

/// `[inspect.sandbox]` (reserved).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sandbox {
    pub mode: SandboxMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    #[default]
    Off,
    Landlock,
    Gvisor,
}

/// `[performance]`: speed only, never results.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Performance {
    /// Worker threads; 0 = number of CPUs.
    pub threads: usize,
    /// Also spread the rules of one file over the threads.
    pub split_rules: bool,
}

/// Every key, as `table.key`. Tables are listed too (`inspect.yara`).
pub const KEYS: &[&str] = &[
    "version",
    "scan",
    "scan.paths",
    "scan.exclude",
    "scan.exclude_from",
    "scan.ignore_files",
    "scan.follow_symlinks",
    "scan.min_size",
    "scan.prefix_size",
    "output",
    "output.file",
    "output.keep",
    "output.json_pretty",
    "inspect",
    "inspect.enabled",
    "inspect.scope",
    "inspect.rules",
    "inspect.time_limit",
    "inspect.open_archives",
    "inspect.yara",
    "inspect.yara.rulesets",
    "inspect.magika",
    "inspect.magika.enabled",
    "inspect.model",
    "inspect.model.enabled",
    "inspect.sandbox",
    "inspect.sandbox.mode",
    "performance",
    "performance.threads",
    "performance.split_rules",
];

const TABLES: &[&str] = &[
    "scan",
    "output",
    "inspect",
    "inspect.yara",
    "inspect.magika",
    "inspect.model",
    "inspect.sandbox",
    "performance",
];

// ---------------------------------------------------------------------------
// sizes and durations

/// Parses a size: `51200`, `50K`, `50KiB`, `1M`, `1 MiB` (binary units).
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let bad = || format!("{s:?} is not a size (use bytes, or \"50KiB\", \"1M\": binary units)");
    let n: u64 = num.parse().map_err(|_| bad())?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        "t" | "tb" | "tib" => 1 << 40,
        _ => return Err(bad()),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("{s:?} is too large"))
}

/// Parses a duration in seconds: `300`, `"300s"`, `"5m"`, `"1h"`; 0 = no limit.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let bad =
        || format!("{s:?} is not a duration (use 300, \"300s\", \"5m\" or \"1h\"; 0 = no limit)");
    let n: u64 = num.parse().map_err(|_| bad())?;
    let mult = match unit.trim() {
        "" | "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        _ => return Err(bad()),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("{s:?} is too long"))
}

struct NumberOrText(fn(&str) -> Result<u64, String>, &'static str);

impl Visitor<'_> for NumberOrText {
    type Value = u64;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
        Ok(v)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
        u64::try_from(v).map_err(|_| E::custom(format!("{v} is negative")))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
        (self.0)(v).map_err(E::custom)
    }
}

fn de_min_size<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(parse_size, "a size: bytes or \"4KiB\""))
}

fn de_prefix_size<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(parse_size, "a size: bytes or \"50KiB\""))
}

fn de_time_limit<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(
        parse_duration,
        "a duration: seconds or \"5m\"",
    ))
}

// ---------------------------------------------------------------------------
// parsing

/// 1-based line and column of byte `offset` in `text`.
fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, col)
}

/// The dotted key whose value is at `offset`, as far as it can be told from
/// the text: the nearest `key =` at or above it, under the nearest `[table]`.
fn key_at(text: &str, offset: usize) -> Option<String> {
    let before = &text[..offset.min(text.len())];
    let mut key = None;
    // the line of the offset itself (up to the offset) comes first
    for line in before.lines().rev() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if t.starts_with('[') {
            let table = t.trim_start_matches('[').split(']').next()?.trim();
            return key.map(|k: String| format!("{table}.{k}"));
        }
        if key.is_none()
            && let Some((k, _)) = t.split_once('=')
        {
            let k = k.trim().trim_matches('"');
            if !k.is_empty() && k.chars().all(|c| c.is_alphanumeric() || "_-.".contains(c)) {
                key = Some(k.to_string());
            }
        }
    }
    key
}

fn suggest(name: &str, candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .map(|c| (strsim::damerau_levenshtein(name, c), *c))
        .filter(|(d, c)| *d <= (c.len() / 3).max(2))
        .min()
        .map(|(_, c)| c.to_string())
}

/// `unknown key `scan.exlude` (did you mean `scan.exclude`?)`, from serde's
/// "unknown field `exlude`, expected one of `paths`, …".
fn unknown_key(message: &str) -> Option<String> {
    let rest = message.strip_prefix("unknown field `")?;
    let (field, rest) = rest.split_once('`')?;
    let expected: Vec<&str> = rest.split('`').skip(1).step_by(2).collect();
    // which table: the one whose keys are exactly the expected ones
    let table = std::iter::once("")
        .chain(TABLES.iter().copied())
        .find(|t| {
            let keys: Vec<&str> = KEYS
                .iter()
                .filter_map(|k| {
                    let k = if t.is_empty() {
                        Some(*k)
                    } else {
                        k.strip_prefix(t)?.strip_prefix('.')
                    }?;
                    (!k.contains('.')).then_some(k)
                })
                .collect();
            !expected.is_empty()
                && keys.len() == expected.len()
                && expected.iter().all(|e| keys.contains(e))
        })?;
    let full = |k: &str| {
        if table.is_empty() {
            k.to_string()
        } else {
            format!("{table}.{k}")
        }
    };
    Some(match suggest(field, &expected) {
        Some(s) => format!(
            "unknown key `{}` (did you mean `{}`?)",
            full(field),
            full(&s)
        ),
        None => format!(
            "unknown key `{}` (known keys here: {})",
            full(field),
            expected.join(", ")
        ),
    })
}

fn describe(e: &toml::de::Error, text: &str, name: &str) -> Error {
    let msg = e.message().trim_end();
    let msg = unknown_key(msg).unwrap_or_else(|| {
        match e
            .span()
            .and_then(|s| key_at(text, s.end.max(s.start + 1).min(text.len())))
        {
            Some(k) if !msg.contains("missing field") => format!("{k}: {msg}"),
            _ => msg.to_string(),
        }
    });
    match e.span() {
        Some(s) => {
            let (l, c) = line_col(text, s.start);
            Error(format!("{name}:{l}:{c}: {msg}"))
        }
        None => Error(format!("{name}: {msg}")),
    }
}

/// Parses a configuration from `text`; `name` (usually the file name) is used
/// in error messages. Relative paths are left as they are (see
/// [`Config::resolve_paths`]).
pub fn parse(text: &str, name: &str) -> Result<Config, Error> {
    // the version first: a newer file should say so, not fail on its new keys
    let table: toml::Table = toml::from_str(text).map_err(|e| describe(&e, text, name))?;
    match table.get("version") {
        None => {
            return Err(Error(format!(
                "{name}: `version = {FORMAT_VERSION}` is missing (the format version of the file, required)"
            )));
        }
        Some(toml::Value::Integer(v)) if *v == i64::from(FORMAT_VERSION) => {}
        Some(toml::Value::Integer(v)) if *v > i64::from(FORMAT_VERSION) => {
            return Err(Error(format!(
                "{name}: version {v} needs a newer FILia (this is {}, which reads version {FORMAT_VERSION})",
                filia_core::VERSION
            )));
        }
        Some(v) => {
            return Err(Error(format!(
                "{name}: version: {v} is not a format version (use version = {FORMAT_VERSION})"
            )));
        }
    }
    let c: Config = toml::from_str(text).map_err(|e| describe(&e, text, name))?;
    c.check_values()
        .map_err(|m| Error(format!("{name}: {m}")))?;
    Ok(c)
}

/// Reads and parses a configuration file; relative paths in it are resolved
/// against its folder. Also returns the SHA-256 of the file's bytes.
pub fn load_file(path: &Path) -> Result<(Config, String), Error> {
    let name = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| Error(format!("cannot read {name}: {e}")))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error(format!("{name}: not UTF-8 text")))?;
    let mut c = parse(text, &name)?;
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let base = abs.parent().unwrap_or(Path::new("/"));
    c.resolve_paths(base);
    Ok((c, hex(&Sha256::digest(&bytes))))
}

/// `./filia.toml` in `dir`, if there is one.
pub fn discover(dir: &Path) -> Option<PathBuf> {
    let p = dir.join(DEFAULT_FILE);
    p.is_file().then_some(p)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// `p` with a leading `~/` expanded and, if relative, joined to `base`;
/// `.` components are dropped.
pub fn resolve_path(p: &Path, base: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let expanded = match (s.strip_prefix("~/").or(s.strip_prefix("~\\")), s == "~") {
        (Some(rest), _) => home_dir().map(|h| h.join(rest)),
        (None, true) => home_dir(),
        _ => None,
    }
    .unwrap_or_else(|| p.to_path_buf());
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        base.join(expanded)
    };
    joined
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect()
}

impl Config {
    /// Range checks that serde's types cannot express.
    fn check_values(&self) -> Result<(), String> {
        if self.output.keep == 0 {
            return Err("output.keep: must be at least 1 (the current result)".into());
        }
        if self.scan.prefix_size == 0 || self.scan.prefix_size > filia_core::MAX_PREFIX_SIZE {
            return Err(format!(
                "scan.prefix_size: must be between 1 and {} bytes",
                filia_core::MAX_PREFIX_SIZE
            ));
        }
        Ok(())
    }

    /// Resolves relative paths (and `~/`) against `base`: the folder of the
    /// configuration file, or the current folder for defaults and `--set`.
    /// Absolute paths are kept, so this can be applied again.
    pub fn resolve_paths(&mut self, base: &Path) {
        for p in self
            .scan
            .paths
            .iter_mut()
            .chain(self.scan.exclude_from.iter_mut())
            .chain(self.inspect.rules.iter_mut())
        {
            *p = resolve_path(p, base);
        }
        if self.output.file.as_os_str() != "-" {
            self.output.file = resolve_path(&self.output.file, base);
        }
    }

    /// Applies one `--set KEY=VALUE`. The value is TOML (`true`, `3`,
    /// `["a", "b"]`, `"text"`); anything that is not valid TOML is taken as a
    /// string, so `--set inspect.scope=all` works. Relative paths in the value
    /// are resolved against `base`.
    pub fn apply_set(&mut self, set: &str, base: &Path) -> Result<(), Error> {
        let fail = |m: String| Error(format!("--set {set}: {m}"));
        let (key, value) = set
            .split_once('=')
            .ok_or_else(|| fail("use KEY=VALUE, e.g. inspect.enabled=true".into()))?;
        let key = key.trim();
        if !KEYS.contains(&key) {
            return Err(fail(match suggest(key, KEYS) {
                Some(s) => format!("unknown key `{key}` (did you mean `{s}`?)"),
                None => format!("unknown key `{key}` (see `filia config init` for all keys)"),
            }));
        }
        if TABLES.contains(&key) {
            return Err(fail(format!(
                "`{key}` is a table; set its keys one by one, e.g. {key}.…=…"
            )));
        }
        let value = value.trim();
        let value = toml::from_str::<toml::Table>(&format!("v = {value}"))
            .ok()
            .and_then(|mut t| t.remove("v"))
            .unwrap_or_else(|| toml::Value::String(value.to_string()));
        let mut root = toml::Table::try_from(&*self).map_err(|e| fail(e.to_string()))?;
        let mut parts: Vec<&str> = key.split('.').collect();
        let last = parts.pop().unwrap_or(key);
        let mut t = &mut root;
        for p in parts {
            t = t
                .entry(p)
                .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                .as_table_mut()
                .ok_or_else(|| fail(format!("{p} is not a table")))?;
        }
        t.insert(last.to_string(), value);
        let mut c: Config = toml::Value::Table(root)
            .try_into()
            .map_err(|e: toml::de::Error| fail(format!("{key}: {}", e.message().trim_end())))?;
        if c.version != FORMAT_VERSION {
            return Err(fail(format!("only version {FORMAT_VERSION} is supported")));
        }
        c.check_values().map_err(fail)?;
        c.resolve_paths(base);
        *self = c;
        Ok(())
    }

    /// The canonical TOML form: every key, in a fixed order.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("a configuration serializes")
    }

    /// SHA-256 of everything that can change results: the canonical form
    /// without `[output]` and `[performance]`.
    pub fn sha256(&self) -> String {
        #[derive(Serialize)]
        struct Results<'a> {
            version: u32,
            scan: &'a Scan,
            inspect: &'a Inspect,
        }
        let t = toml::to_string(&Results {
            version: self.version,
            scan: &self.scan,
            inspect: &self.inspect,
        })
        .expect("a configuration serializes");
        hex(&Sha256::digest(t.as_bytes()))
    }

    /// SHA-256 of the `[inspect]` table and the names of the loaded rulesets.
    pub fn inspect_sha256(&self, rulesets: &[String]) -> String {
        let mut t = toml::to_string(&self.inspect).expect("a configuration serializes");
        for r in rulesets {
            t.push_str("\nruleset ");
            t.push_str(r);
        }
        hex(&Sha256::digest(t.as_bytes()))
    }

    /// The exclude patterns: `scan.exclude` and the lines of the
    /// `scan.exclude_from` files.
    pub fn exclude_patterns(&self) -> Result<Vec<String>, Error> {
        let mut v = self.scan.exclude.clone();
        for f in &self.scan.exclude_from {
            let text = std::fs::read_to_string(f).map_err(|e| {
                Error(format!(
                    "scan.exclude_from: cannot read {}: {e}",
                    f.display()
                ))
            })?;
            v.extend(text.lines().map(str::to_string));
        }
        Ok(v)
    }

    /// Every check possible without scanning (except loading the rules, which
    /// the caller does when it needs them): the folders exist, the exclude
    /// patterns compile, the reserved tables are at their defaults. Returns
    /// all problems, not only the first.
    pub fn validate(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.scan.paths.is_empty() {
            v.push(
                "scan.paths: no folders to scan (give PATHS on the command line or set scan.paths)"
                    .to_string(),
            );
        }
        for p in &self.scan.paths {
            if !p.exists() {
                v.push(format!("scan.paths: {} does not exist", p.display()));
            }
        }
        match self.exclude_patterns() {
            Ok(pats) => {
                if let Err(e) = filia_core::exclude::Excluder::new(&pats) {
                    v.push(format!("scan.exclude: {e}"));
                }
            }
            Err(e) => v.push(e.0),
        }
        for p in &self.inspect.rules {
            if !p.exists() {
                v.push(format!("inspect.rules: {} does not exist", p.display()));
            }
        }
        v.extend(self.reserved());
        v
    }

    /// Reserved keys set to anything but their defaults.
    pub fn reserved(&self) -> Vec<String> {
        let later = "is not available in this version of FILia";
        let mut v = Vec::new();
        let i = &self.inspect;
        if !i.yara.rulesets.is_empty() {
            v.push(format!(
                "inspect.yara.rulesets {later} (YARA rulesets come with `filia models`, planned)"
            ));
        }
        if i.magika.enabled {
            v.push(format!(
                "inspect.magika.enabled {later} (the model comes with `filia models`, planned)"
            ));
        }
        if i.model.enabled {
            v.push(format!("inspect.model.enabled {later} (stage 4, planned)"));
        }
        if i.sandbox.mode != SandboxMode::Off {
            v.push(format!("inspect.sandbox.mode {later} (stage 5, planned)"));
        }
        v
    }
}

/// The starting points of `filia config init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Duplicates only (the defaults).
    Duplicates,
    /// Duplicates and the anomaly checks of photos, videos, PDFs and archives.
    Inspect,
    /// Every file checked by content, archives opened.
    Thorough,
}

const TEMPLATE: &str = include_str!("template.toml");

/// The commented configuration file of `filia config init --preset …`.
pub fn template(preset: Preset) -> String {
    let (enabled, scope, open) = match preset {
        Preset::Duplicates => (false, "media", false),
        Preset::Inspect => (true, "media", false),
        Preset::Thorough => (true, "all", true),
    };
    TEMPLATE
        .replace("{{enabled}}", &enabled.to_string())
        .replace("{{scope}}", scope)
        .replace("{{open_archives}}", &open.to_string())
}

#[cfg(test)]
mod tests;
