//! Configuration of a watched folder set: `<home>/watches/<name>.toml`.

use crate::error::{Error, Result, io};
use crate::home::Home;
use filia_core::ScanOptions;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

/// How often a watch is scanned: `90s`, `30m`, `6h`, `1d`, `2w`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interval(u64);

impl Interval {
    pub const MIN: Interval = Interval(60);

    pub fn secs(self) -> u64 {
        self.0
    }
}

impl FromStr for Interval {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let t = s.trim();
        let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
        let (num, unit) = t.split_at(split);
        let bad = || {
            Error::Invalid(format!(
                "invalid interval {s:?} (examples: 30m, 6h, 1d, 1w)"
            ))
        };
        let n: u64 = num.parse().map_err(|_| bad())?;
        let mult = match unit.trim() {
            "s" => 1,
            "m" | "min" => 60,
            "h" => 3600,
            "d" => 86_400,
            "w" => 7 * 86_400,
            _ => return Err(bad()),
        };
        let secs = n.checked_mul(mult).ok_or_else(bad)?;
        if secs < Self::MIN.0 {
            return Err(Error::Invalid(format!(
                "interval {s:?} is shorter than one minute"
            )));
        }
        Ok(Self(secs))
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        for (unit, n) in [("w", 7 * 86_400), ("d", 86_400), ("h", 3600), ("m", 60)] {
            if s.is_multiple_of(n) {
                return write!(f, "{}{unit}", s / n);
            }
        }
        write!(f, "{s}s")
    }
}

impl Serialize for Interval {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Interval {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

fn default_every() -> Interval {
    Interval(86_400)
}
fn default_prefix() -> u64 {
    filia_core::DEFAULT_PREFIX_SIZE
}
fn default_keep() -> usize {
    10
}
fn yes() -> bool {
    true
}

/// A watched folder set. Field docs double as the documentation of the file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    /// The file name without `.toml`; not stored in the file.
    #[serde(skip)]
    pub name: String,
    /// Folders scanned together (duplicates are found across all of them).
    pub paths: Vec<PathBuf>,
    /// Time between two scans.
    #[serde(default = "default_every")]
    pub every: Interval,
    /// Exclude patterns, as `filia scan --exclude`.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Apply `.filiaignore` at the top of each folder.
    #[serde(default = "yes")]
    pub ignore_files: bool,
    /// Bytes compared in the first stage (default 51200 = 50 KiB).
    #[serde(default = "default_prefix")]
    pub prefix_size: u64,
    /// Ignore files smaller than this many bytes.
    #[serde(default)]
    pub min_size: u64,
    #[serde(default)]
    pub follow_symlinks: bool,
    /// Number of result files kept (the oldest are deleted).
    #[serde(default = "default_keep")]
    pub keep: usize,
    /// Add-on: check file names, and photos, videos, PDFs and archives by content, for anomalies on every scan.
    #[serde(default)]
    pub inspect: bool,
    /// More rule folders for the anomaly checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PathBuf>,
}

/// Watch names become file names: letters, digits, `-`, `_`, `.`; at most 64.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "invalid watch name {name:?}: use letters, digits, '-', '_' and '.' (max. 64, not starting with '.')"
        )))
    }
}

impl Watch {
    pub fn new(name: impl Into<String>, paths: Vec<PathBuf>) -> Self {
        Self {
            name: name.into(),
            paths,
            every: default_every(),
            exclude: Vec::new(),
            ignore_files: true,
            prefix_size: default_prefix(),
            min_size: 0,
            follow_symlinks: false,
            keep: default_keep(),
            inspect: false,
            rules: Vec::new(),
        }
    }

    pub fn scan_options(&self) -> ScanOptions {
        ScanOptions {
            prefix_size: self.prefix_size,
            follow_symlinks: self.follow_symlinks,
            min_size: self.min_size,
            threads: None,
            exclude: self.exclude.clone(),
            ignore_files: self.ignore_files,
            rehash: false,
        }
    }

    /// Checks everything that can be checked without scanning.
    pub fn validate(&self) -> Result<()> {
        validate_name(&self.name)?;
        if self.paths.is_empty() {
            return Err(Error::Invalid("a watch needs at least one folder".into()));
        }
        if self.keep == 0 {
            return Err(Error::Invalid("keep must be at least 1".into()));
        }
        if self.paths.iter().any(|p| p.to_str().is_none()) {
            return Err(Error::Invalid(
                "folder names that are not valid UTF-8 cannot be stored in a watch".into(),
            ));
        }
        filia_core::exclude::Excluder::new(&self.exclude)?;
        Ok(())
    }

    /// The configuration file text, with a header explaining the fields.
    pub fn to_toml(&self) -> String {
        let body = toml::to_string(self).expect("watch serializes");
        format!(
            "# FILia watch {:?}: scanned every `every` by `filia manager`.\n\
             # Change it with `filia watch add {} ... --force` or edit this file;\n\
             # the manager picks up changes on its next check.\n\
             # every: 30m, 6h, 1d, 1w | exclude: patterns as `filia scan --exclude`\n\
             # prefix_size, min_size: bytes | keep: result files kept\n\
             # inspect: check photos, videos, PDFs and archives for anomalies | rules: more rule folders\n\n{body}",
            self.name, self.name
        )
    }

    pub fn from_toml(name: &str, text: &str) -> Result<Self> {
        let mut w: Watch = toml::from_str(text).map_err(|e| Error::Invalid(e.to_string()))?;
        w.name = name.to_string();
        w.validate()?;
        Ok(w)
    }

    /// Loads `<home>/watches/<name>.toml`.
    pub fn load(home: &Home, name: &str) -> Result<Self> {
        validate_name(name)?;
        let path = home.watch_file(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NoSuchWatch(name.into()));
            }
            Err(e) => return Err(io(&path)(e)),
        };
        Self::from_toml(name, &text).map_err(|e| Error::Config {
            path,
            message: e.to_string(),
        })
    }

    /// Writes the configuration atomically. Refuses to replace an existing
    /// watch unless `replace`.
    pub fn save(&self, home: &Home, replace: bool) -> Result<PathBuf> {
        self.validate()?;
        let dir = home.watches_dir();
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let path = home.watch_file(&self.name);
        if path.exists() && !replace {
            return Err(Error::Exists(self.name.clone()));
        }
        let tmp = dir.join(format!(".{}.toml.partial", self.name));
        std::fs::write(&tmp, self.to_toml()).map_err(io(&tmp))?;
        std::fs::rename(&tmp, &path).map_err(io(&path))?;
        Ok(path)
    }

    /// Names of all watches, sorted.
    pub fn names(home: &Home) -> Result<Vec<String>> {
        let dir = home.watches_dir();
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(io(&dir)(e)),
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name().into_string().ok()?;
                let n = n.strip_suffix(".toml")?.to_string();
                validate_name(&n).ok().map(|_| n)
            })
            .collect();
        names.sort();
        Ok(names)
    }

    /// Deletes the configuration; results are kept unless `results`.
    pub fn remove(home: &Home, name: &str, results: bool) -> Result<()> {
        validate_name(name)?;
        let path = home.watch_file(name);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NoSuchWatch(name.into()));
            }
            Err(e) => return Err(io(&path)(e)),
        }
        if results {
            let dir = home.results_dir(name);
            if dir.exists() {
                std::fs::remove_dir_all(&dir).map_err(io(&dir))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals() {
        for (s, secs, shown) in [
            ("30m", 1800, "30m"),
            ("6h", 21_600, "6h"),
            ("1d", 86_400, "1d"),
            ("2w", 1_209_600, "2w"),
            ("90s", 90, "90s"),
            ("120m", 7200, "2h"),
        ] {
            let i: Interval = s.parse().unwrap();
            assert_eq!(i.secs(), secs, "{s}");
            assert_eq!(i.to_string(), shown);
        }
        for bad in ["", "5", "10x", "30s", "-1h", "h"] {
            assert!(bad.parse::<Interval>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn names() {
        for ok in ["photos", "Backup-2024", "a.b_c"] {
            validate_name(ok).unwrap();
        }
        for bad in ["", ".hidden", "a/b", "..", "a b", &"x".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn toml_round_trip_and_defaults() {
        let mut w = Watch::new("photos", vec!["/data/photos".into(), "/mnt/b".into()]);
        w.every = "6h".parse().unwrap();
        w.exclude = vec!["*.tmp".into()];
        let text = w.to_toml();
        assert!(text.starts_with("# FILia watch"));
        assert!(text.contains("every = \"6h\""));
        assert_eq!(Watch::from_toml("photos", &text).unwrap(), w);

        let minimal = Watch::from_toml("m", "paths = [\"/x\"]\n").unwrap();
        assert_eq!(minimal.every.to_string(), "1d");
        assert_eq!(minimal.keep, 10);
        assert!(minimal.ignore_files);

        let err = Watch::from_toml("m", "paths = [\"/x\"]\nevry = \"1d\"\n").unwrap_err();
        assert!(err.to_string().contains("evry"), "{err}");
        assert!(Watch::from_toml("m", "paths = []\n").is_err());
        assert!(Watch::from_toml("m", "paths = [\"/x\"]\nexclude = [\"a[b\"]\n").is_err());
    }
}
