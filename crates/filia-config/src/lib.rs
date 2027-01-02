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
//! * [`starter`]: the short file written by `filia config init` (the
//!   answers of its questions); [`template`]: every key, commented
//!   (`filia config init --full`).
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
/// Default of `inspect.temp_limit`, in bytes (64 GiB).
pub const DEFAULT_TEMP_LIMIT: u64 = 64 << 30;
/// Smallest `inspect.temp_limit` other than 0 (1 MiB): a bare number is
/// bytes, so `temp_limit = 64` is surely meant as GiB.
pub const MIN_TEMP_LIMIT: u64 = 1 << 20;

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
    pub sandbox: Sandbox,
    #[serde(default)]
    pub serve: Serve,
    #[serde(default)]
    pub performance: Performance,
    /// `[bundle]`: what `filia bundle prepare` puts into the installation bundle besides what
    /// `[inspect]` and `[sandbox]` select. Left out of the canonical form while it has its
    /// defaults (older results keep their form) and never part of `config.sha256`: it changes
    /// what is installed, not what a scan with the installed parts finds.
    #[serde(default, skip_serializing_if = "Bundle::is_default")]
    pub bundle: Bundle,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            scan: Scan::default(),
            output: Output::default(),
            inspect: Inspect::default(),
            sandbox: Sandbox::default(),
            serve: Serve::default(),
            performance: Performance::default(),
            bundle: Bundle::default(),
        }
    }
}

/// `[bundle]`: the extra entries of the installation bundle (`filia bundle prepare`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Bundle {
    /// Entries of the model manifest by id, in addition to the ones the setup selects by
    /// itself (the YARA rule sets of `[inspect.yara]`, the watermark decoders of
    /// `sandbox.watermark`), e.g. your own steganalysis model.
    pub models: Vec<String>,
    /// Model manifests of your own (same format as the built-in one, e.g.
    /// `models/m6/manifest.toml` with a local `file:` entry): their entries are **added** to
    /// the built-in list, in this order (owner decision, 1 Jan 2027). `filia bundle prepare`
    /// puts the entries it bundles from them into the bundle (`manifest-extra.toml`), so
    /// `filia bundle install` needs no manifest; set here on the machine that scans, the
    /// bundle's entries must match them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<PathBuf>,
    /// Use the list built into FILia as well (`false`: only `manifests`, the old replace).
    #[serde(skip_serializing_if = "is_true")]
    pub builtin: bool,
    /// The old single manifest (before 1 Jan 2027, it *replaced* the built-in list): read as
    /// a one-element `manifests`; `filia config check` says so.
    #[serde(skip_serializing_if = "is_no_path")]
    pub manifest: PathBuf,
}

fn is_true(b: &bool) -> bool {
    *b
}

impl Default for Bundle {
    fn default() -> Self {
        Self {
            models: Vec::new(),
            manifests: Vec::new(),
            builtin: true,
            manifest: PathBuf::new(),
        }
    }
}

impl Bundle {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// The manifest files of the setup: `manifests`, and the old `manifest` after them.
    pub fn manifest_files(&self) -> Vec<PathBuf> {
        let mut v = self.manifests.clone();
        if !self.manifest.as_os_str().is_empty() && !v.contains(&self.manifest) {
            v.push(self.manifest.clone());
        }
        v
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
    /// Photos, videos, PDFs and archives by content, every file by name. A
    /// file is one of them by its extension *or* by its content, so a
    /// mis-named photo or archive is still read.
    #[default]
    Media,
    /// Every file identified by content (its first bytes are a known
    /// format: photo, video, PDF, archive, program), whatever its extension,
    /// besides those of `media`; every file by name.
    Content,
    /// Every file by name and content.
    All,
}

/// `[inspect]`: the static checks of `filia scan` (names, structure incl. audio, PDF,
/// archives, YARA). On by default: the built-in "static" profile.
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
    /// With `open_archives`: bytes of temporary disk space what is unpacked
    /// from one file may use; 0 = no limit.
    #[serde(deserialize_with = "de_temp_limit")]
    pub temp_limit: u64,
    /// Models and YARA rule sets to use instead of the installed ones: a
    /// bundle from `filia bundle prepare` (used directly, nothing installed;
    /// every file checked against the manifest) or a model folder. Unset:
    /// the installed ones.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models: Option<PathBuf>,
    /// With `models` (a bundle): check it against this manifest instead of
    /// the one built into FILia.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models_manifest: Option<PathBuf>,
    /// YARA rule sets installed with `filia bundle install`.
    pub yara: Yara,
    /// Reserved: Magika file type model (`filia bundle`, planned).
    pub magika: Toggle,
    /// Reserved: stage 4, the tree model.
    pub model: Toggle,
}

impl Default for Inspect {
    fn default() -> Self {
        Self {
            // the built-in "static" profile (owner, 26 Dec 2026): `filia scan` without a
            // file runs every static check; `filia index` is the checksums-only run
            enabled: true,
            scope: Scope::Media,
            rules: Vec::new(),
            time_limit: DEFAULT_TIME_LIMIT,
            open_archives: false,
            temp_limit: DEFAULT_TEMP_LIMIT,
            models: None,
            models_manifest: None,
            yara: Yara::default(),
            magika: Toggle::default(),
            model: Toggle::default(),
        }
    }
}

/// `[inspect.yara]`: YARA rule sets installed with `filia bundle install` (role
/// `yara-rules`), run by the yara-x engine if FILia is built with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Yara {
    /// Run the installed rule sets (without any installed, nothing changes).
    pub enabled: bool,
    /// Only these installed rule sets, by id; `[]` = every installed one.
    pub rulesets: Vec<String>,
}

impl Default for Yara {
    fn default() -> Self {
        Self {
            enabled: true,
            rulesets: Vec::new(),
        }
    }
}

/// A reserved table with only `enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Toggle {
    pub enabled: bool,
}

/// Which files phase 5 (the sandbox) opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxSelect {
    /// Files with a static finding of at least `min_severity`, or of one of
    /// `also_rules` / `also_signals` (needs `inspect.enabled`).
    #[default]
    Suspicious,
    /// Archives, compressed files and PDFs, by their first bytes.
    Containers,
    /// Every archive, PDF and media file the inspection reads by content
    /// (`inspect.scope`); files not fully inspected and flagged ones first.
    InScope,
    /// Every file.
    All,
}

impl SandboxSelect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Suspicious => "suspicious",
            Self::Containers => "containers",
            Self::InScope => "in-scope",
            Self::All => "all",
        }
    }
}

/// The watermark detectors' runtime in the Linux guest image (`[sandbox] watermark`): what
/// the bundle step builds in. Detectors whose models need PyTorch run only with `full`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxWatermark {
    /// No watermark runtime (no PyPI or PyTorch download in the bundle step).
    #[default]
    Off,
    /// The runtime without PyTorch (ONNX detectors only; 0.9 GiB smaller).
    Onnx,
    /// The whole runtime, PyTorch included (+1.5 GiB).
    Full,
}

impl SandboxWatermark {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Onnx => "onnx",
            Self::Full => "full",
        }
    }
}

/// What `[sandbox] analyses` may name.
pub const SANDBOX_ANALYSES: &[&str] = &["watermark", "steganalysis", "audio", "auto"];

/// The guest kinds `[sandbox] guests` may name: each is one sub-bundle of the bundle step.
pub const SANDBOX_GUESTS: &[&str] = &["linux", "android"];

/// A finding severity, as in the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MinSeverity {
    Info,
    Low,
    #[default]
    Medium,
    High,
}

impl MinSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// The severity of the rules.
    pub fn severity(self) -> filia_core::Severity {
        match self {
            Self::Info => filia_core::Severity::Info,
            Self::Low => filia_core::Severity::Low,
            Self::Medium => filia_core::Severity::Medium,
            Self::High => filia_core::Severity::High,
        }
    }
}

/// The programs the sandbox can open files with (`filia sandbox open --tool`).
pub const SANDBOX_TOOLS: &[&str] = &["unzip", "7z", "bsdtar", "unrar", "pdfdetach", "pdftotext"];

/// Signals whose findings send a file to the sandbox at any severity, by
/// default those of archives: an archive disguised as a photo, appended to
/// one or inside its metadata (`*:archive`), archives and compressed files
/// and everything about unpacking them, also archives not opened
/// (`container:*`, `unpack:*`), files attached to PDFs and PDFs not fully
/// checked. Signals are the facts behind the rules (`signals = […]` in the
/// rule files), so the selection follows the rules when their ids change.
pub const DEFAULT_SANDBOX_SIGNALS: &[&str] = &[
    "*:archive",
    "container:*",
    "unpack:*",
    "pdf:embedded-file",
    "pdf:uninspected",
];

/// Whether `text` matches `pattern`, where one `*` matches any run of
/// characters.
pub fn wildcard(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((pre, post)) => {
            text.len() >= pre.len() + post.len() && text.starts_with(pre) && text.ends_with(post)
        }
    }
}

/// `[sandbox]`: phase 5, after the static scan: open the selected files with
/// the real programs in throw-away VMs or containers (the `filia sandbox`
/// add-on). Off by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sandbox {
    pub enabled: bool,
    pub select: SandboxSelect,
    /// `select = "suspicious"`: files with a finding at least this severe.
    pub min_severity: MinSeverity,
    /// `select = "suspicious"`: also files with a finding of one of these
    /// rules, at any severity. A `*` matches any rest of the id.
    pub also_rules: Vec<String>,
    /// `select = "suspicious"`: also files with a finding raised by one of
    /// these signals, at any severity (`*` matches any part).
    pub also_signals: Vec<String>,
    /// Time budget of the phase: no file is started after it (those in
    /// progress finish); the files not reached are listed. 0 = no limit.
    #[serde(deserialize_with = "de_max_time")]
    pub max_time: u64,
    /// `engine = "vm"` with `"android"` in `guests`: the time budget of the Android phase,
    /// which runs after the rest of the scan has written its result (in the background; owner,
    /// 2 Jan 2027). No file is started on the phone after it; the rest stay pending and
    /// `filia scan --resume RESULT` or a rescan goes on with them. Counted per run of the
    /// phase. 0 = no limit (the default). `max_time` is the budget of the rest of phase 5.
    /// Counts in `config.sha256`; left out of the canonical form while 0.
    #[serde(deserialize_with = "de_max_time", skip_serializing_if = "is_zero")]
    pub android_max_time: u64,
    /// `"vm"`: FILia's own KVM VMs (the VM sandbox of the analysis host: a jailed QEMU per run,
    /// the installed sub-bundles of `guests`; no container engine). Or a container engine:
    /// `"auto"` (docker when Kata Containers is installed, since Kata does not support Podman;
    /// else podman if it answers, else docker), `"podman"`, `"docker"`.
    pub engine: String,
    /// OCI runtime: `"auto"` (Kata Containers if the engine has it, else
    /// gVisor, else the engine's default), or a name such as `"kata"`,
    /// `"runsc"` (gVisor), `"runc"`.
    pub runtime: String,
    /// Also run without a VM per run (gVisor or the host kernel).
    pub allow_shared_kernel: bool,
    /// Programs to open the files with; `[]` = the usual ones for each type.
    pub tools: Vec<String>,
    /// Seconds one program run may take.
    #[serde(deserialize_with = "de_sandbox_timeout")]
    pub timeout: u64,
    /// Memory limit per run, e.g. `"2g"`; `"none"` = the engine's default.
    pub memory: String,
    /// Stop a run that writes more than this many bytes; 0 = no limit.
    #[serde(deserialize_with = "de_disk")]
    pub disk: u64,
    /// Runs at the same time; 0 = min(CPUs / 2, memory / 3 GiB), at least 1.
    pub parallel: usize,
    /// The guest kinds selected for analysis (`"linux"`, `"android"`): the bundle step
    /// (`filia bundle prepare`) prepares exactly these sub-bundles; Android also needs the
    /// Linux sub-bundle's sink, which the bundle step adds.
    pub guests: Vec<String>,
    /// The watermark detectors' runtime the Linux sub-bundle carries.
    pub watermark: SandboxWatermark,
    /// `engine = "vm"`: the analyses that run in the VM besides the programs, on the files of
    /// the selection they read: `"watermark"` (the installed watermark decoders on photos and
    /// videos), `"steganalysis"` (an installed steganalysis model, e.g. FILia's own M6, on
    /// JPEGs; experimental), `"audio"` (the audio analysis of the decoded samples), or
    /// `"auto"`: each one the installed image and models can run. `[]` = none (the old
    /// behaviour). Counts in `config.sha256`; left out of the canonical form while empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub analyses: Vec<String>,
    /// `engine = "vm"`: the installed Linux sub-bundle to use (its version); `""` = the newest
    /// installed one. Counts in `config.sha256` (another image gives other results); left out
    /// of the canonical form while empty, so older results keep their hash.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vm_version: String,
    /// `engine = "vm"`: a folder with the sandbox scripts (`vm/`, `android-spike/`, as in
    /// `crates/filia-sandbox` of FILia's source); `""` = the scripts built into this binary,
    /// written once to a read-only folder `scripts/VERSION-ID` in FILia's data folder and
    /// compared with the built-in copy before every use. Counts in `config.sha256` like
    /// `vm_version`.
    #[serde(skip_serializing_if = "is_no_path")]
    pub vm_scripts: PathBuf,
    /// `engine = "vm"`, Android: how long each phase of the phone's analysis (scan, thumbnail,
    /// VIEW, helper) must be quiet before the next one: `"standard"` (two checks 1 s apart, as
    /// before) or `"short"` (three checks 0.25 s apart; about 5 s less per phone run, once the
    /// hp-dl380-g9 test shows the same items). Counts in `config.sha256` (it may change what the
    /// phone shows); left out of the canonical form while `"standard"`.
    #[serde(skip_serializing_if = "is_standard")]
    pub android_quiet: String,
}

fn is_standard(s: &str) -> bool {
    s == "standard"
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn is_no_path(p: &Path) -> bool {
    p.as_os_str().is_empty()
}

impl Sandbox {
    /// `sandbox.analyses` named one by one that this setup cannot run: they need the VM sandbox,
    /// and watermark and steganalysis the watermark runtime in the image. (`"auto"` takes only
    /// what is installed, so it is never a problem.)
    pub fn analysis_problems(&self) -> Vec<String> {
        let named = |a: &str| self.analyses.iter().any(|x| x == a);
        let mut v = Vec::new();
        if !self.enabled {
            return v;
        }
        let explicit: Vec<&str> = ["watermark", "steganalysis", "audio"]
            .into_iter()
            .filter(|a| named(a))
            .collect();
        if !explicit.is_empty() && self.engine != "vm" {
            v.push(format!(
                "sandbox.analyses: {} run(s) only in the VM sandbox (engine = \"vm\"), not with engine {:?}",
                explicit.join(", "),
                self.engine
            ));
        }
        if (named("watermark") || named("steganalysis"))
            && self.engine == "vm"
            && self.watermark == SandboxWatermark::Off
        {
            v.push(
                "sandbox.analyses: watermark and steganalysis need the watermark runtime in the image: set sandbox.watermark = \"onnx\" (or \"full\") and prepare the bundle again"
                    .to_string(),
            );
        }
        v
    }

    /// `sandbox.guests`: known guest kinds, at least one, none twice.
    pub fn guest_problems(&self) -> Vec<String> {
        let g = &self.guests;
        let mut v = Vec::new();
        if g.is_empty() {
            v.push("sandbox.guests: no guest selected (\"linux\", \"android\")".to_string());
        }
        for (i, x) in g.iter().enumerate() {
            if !SANDBOX_GUESTS.contains(&x.as_str()) {
                v.push(format!(
                    "sandbox.guests: unknown guest {x:?} (\"linux\", \"android\")"
                ));
            } else if g[..i].contains(x) {
                v.push(format!("sandbox.guests: {x:?} is named twice"));
            }
        }
        v
    }
}

impl Default for Sandbox {
    fn default() -> Self {
        Self {
            enabled: false,
            select: SandboxSelect::Suspicious,
            min_severity: MinSeverity::Medium,
            also_rules: Vec::new(),
            also_signals: DEFAULT_SANDBOX_SIGNALS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            max_time: 0,
            android_max_time: 0,
            engine: "auto".into(),
            runtime: "auto".into(),
            allow_shared_kernel: false,
            tools: Vec::new(),
            timeout: 300,
            memory: "2g".into(),
            disk: 20 << 30,
            parallel: 0,
            guests: vec!["linux".into()],
            watermark: SandboxWatermark::Off,
            analyses: Vec::new(),
            vm_version: String::new(),
            vm_scripts: PathBuf::new(),
            android_quiet: "standard".into(),
        }
    }
}

impl Sandbox {
    /// Whether a finding of `rule` matches `also_rules`.
    pub fn matches_rule(&self, rule: &str) -> bool {
        self.also_rules.iter().any(|p| wildcard(p, rule))
    }

    /// Whether one of `signals` matches `also_signals`.
    pub fn matches_signals(&self, signals: &[String]) -> bool {
        self.also_signals
            .iter()
            .any(|p| signals.iter().any(|s| wildcard(p, s)))
    }

    /// The selection in words, e.g. "suspicious: a static finding of at
    /// least medium severity, or of the signals *:archive, unpack:*".
    pub fn describe_selection(&self) -> String {
        match self.select {
            SandboxSelect::Suspicious => {
                let mut also = Vec::new();
                if !self.also_rules.is_empty() {
                    also.push(format!("of the rules {}", self.also_rules.join(", ")));
                }
                if !self.also_signals.is_empty() {
                    also.push(format!("of the signals {}", self.also_signals.join(", ")));
                }
                let mut t = format!(
                    "suspicious: a static finding of at least {} severity",
                    self.min_severity.as_str()
                );
                if !also.is_empty() {
                    t.push_str(", or ");
                    t.push_str(&also.join(" or "));
                }
                t
            }
            SandboxSelect::Containers => {
                "containers: archives, compressed files and PDFs".to_string()
            }
            SandboxSelect::InScope => {
                "in-scope: every archive, PDF and media file inspected by content, not fully inspected and flagged ones first".to_string()
            }
            SandboxSelect::All => "all files".to_string(),
        }
    }
}

/// `[serve]`: the live progress page of `filia scan --serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Serve {
    /// Serve the live progress page during every scan (as `--serve`).
    pub enabled: bool,
    /// Loopback address to listen on (`127.0.0.1` or `::1`).
    pub bind: std::net::IpAddr,
    /// Port; 0 = any free port.
    pub port: u16,
    /// Open the browser at the start.
    pub open: bool,
    /// Work folder of the single-file check (`filia scan FILE`, the upload of
    /// `filia serve`): uploaded files and their results. Empty: a
    /// `filia-check` folder in the system's temporary folder. Never inside a
    /// scanned folder.
    pub check_dir: PathBuf,
    /// Keep the uploaded file and its result after the check and after the
    /// server stops (default: deleted; the page offers the result as a download).
    pub check_keep: bool,
    /// Free space an upload must leave in the work folder: an upload that
    /// would leave less is stopped there, and that is a finding (FM-024).
    #[serde(deserialize_with = "de_check_reserve")]
    pub check_reserve: u64,
}

/// Default of `serve.check_reserve`, in bytes (1 GiB).
pub const DEFAULT_CHECK_RESERVE: u64 = 1 << 30;

impl Default for Serve {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 0,
            open: true,
            check_dir: PathBuf::new(),
            check_keep: false,
            check_reserve: DEFAULT_CHECK_RESERVE,
        }
    }
}

/// `[performance]`: speed only, never results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Performance {
    /// Worker threads; 0 = number of CPUs.
    pub threads: usize,
    /// Also spread the rules of one file over the threads.
    pub split_rules: bool,
    /// VM sandbox: the warm-up of the Linux sample VMs. At the start of every sandbox batch one
    /// VM per memory size is booted and snapshotted (in the batch's work folder, never kept
    /// past it); each run is restored from it instead of booted. `false`: every run boots.
    pub sandbox_warmup: bool,
    /// VM sandbox: a new warm-up after this many runs of one memory size (0 = once per batch).
    pub sandbox_warmup_every: u64,
    /// VM sandbox, Android: `"new"`: a new phone snapshot at every activation (every analyser
    /// start: after a reboot, `filia bundle activate`), never reused across them; `"kept"`: the
    /// snapshot kept on disk is restored after a reboot when it still fits. The baselines stay
    /// either way (they belong to the image and the machine, not to a snapshot).
    pub sandbox_phone_snapshot: String,
    /// VM sandbox: phones (Android runs) at the same time; 0 = as RAM and CPUs allow (half of
    /// each for the phones, 4.5 GiB and 4 CPUs per phone), at most 3.
    pub sandbox_phones: usize,
}

impl Default for Performance {
    fn default() -> Self {
        Performance {
            threads: 0,
            split_rules: false,
            sandbox_warmup: true,
            sandbox_warmup_every: 0,
            sandbox_phone_snapshot: "new".into(),
            sandbox_phones: 0,
        }
    }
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
    "inspect.temp_limit",
    "inspect.models",
    "inspect.models_manifest",
    "inspect.yara",
    "inspect.yara.enabled",
    "inspect.yara.rulesets",
    "inspect.magika",
    "inspect.magika.enabled",
    "inspect.model",
    "inspect.model.enabled",
    "sandbox",
    "sandbox.enabled",
    "sandbox.select",
    "sandbox.min_severity",
    "sandbox.also_rules",
    "sandbox.also_signals",
    "sandbox.max_time",
    "sandbox.android_max_time",
    "sandbox.engine",
    "sandbox.runtime",
    "sandbox.allow_shared_kernel",
    "sandbox.tools",
    "sandbox.timeout",
    "sandbox.memory",
    "sandbox.disk",
    "sandbox.parallel",
    "sandbox.guests",
    "sandbox.watermark",
    "sandbox.analyses",
    "sandbox.vm_version",
    "sandbox.vm_scripts",
    "sandbox.android_quiet",
    "serve",
    "serve.enabled",
    "serve.bind",
    "serve.port",
    "serve.open",
    "serve.check_dir",
    "serve.check_keep",
    "serve.check_reserve",
    "performance",
    "performance.threads",
    "performance.split_rules",
    "performance.sandbox_warmup",
    "performance.sandbox_warmup_every",
    "performance.sandbox_phone_snapshot",
    "performance.sandbox_phones",
    "bundle",
    "bundle.models",
    "bundle.manifests",
    "bundle.builtin",
    "bundle.manifest",
];

const TABLES: &[&str] = &[
    "scan",
    "output",
    "inspect",
    "inspect.yara",
    "inspect.magika",
    "inspect.model",
    "sandbox",
    "serve",
    "performance",
    "bundle",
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

fn de_sandbox_timeout<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(
        parse_duration,
        "a duration: seconds or \"5m\"",
    ))
}

fn de_max_time<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(
        parse_duration,
        "a duration: seconds or \"8h\"; 0 = no limit",
    ))
}

fn de_disk<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(parse_size, "a size: bytes or \"20GiB\""))
}

fn de_check_reserve<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(parse_size, "a size: bytes or \"1GiB\""))
}

fn de_temp_limit<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_any(NumberOrText(
        parse_size,
        "a size: bytes or \"64GiB\"; 0 = no limit",
    ))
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
    // a key of another table, e.g. `paths` above `[scan]`
    let others: Vec<&str> = KEYS
        .iter()
        .filter_map(|k| k.rsplit_once('.'))
        .filter(|(t, f)| *f == field && *t != table)
        .map(|(t, _)| t)
        .collect();
    if let [other] = others[..] {
        return Some(format!(
            "unknown key `{}`: `{field}` belongs in [{other}] (put it below the line [{other}])",
            full(field)
        ));
    }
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

/// serde's wording, for people who do not program.
fn plain(msg: &str) -> String {
    // unknown variant `everything`, expected `media` or `all`
    if let Some(rest) = msg.strip_prefix("unknown variant `")
        && let Some((v, choices)) = rest.split_once("`, expected ")
    {
        return format!(
            "\"{v}\" is not one of the choices: use {}",
            choices.replace('`', "\"")
        );
    }
    let mut m = msg.replace("invalid type: ", "wrong kind of value: ");
    for (from, to) in [
        (
            "expected a sequence",
            "expected a list, e.g. [\"a\", \"b\"]",
        ),
        ("expected a boolean", "expected true or false"),
        ("expected u16", "expected a whole number from 0 to 65535"),
        ("expected u32", "expected a whole number"),
        ("expected u64", "expected a whole number"),
        ("expected usize", "expected a whole number"),
        ("expected a string", "expected text in quotes"),
        ("expected struct ", "expected a table "),
    ] {
        m = m.replace(from, to);
    }
    m
}

fn describe(e: &toml::de::Error, text: &str, name: &str) -> Error {
    let msg = plain(e.message().trim_end());
    let msg = msg.as_str();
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
                "{name}: `version = {FORMAT_VERSION}` is missing: add it as the first line (the format version of the file, required)"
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

/// The home folder (`HOME`, else `USERPROFILE`), as `~/` expands it.
pub fn home_dir() -> Option<PathBuf> {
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

/// A memory limit as container engines take it: digits with an optional
/// b/k/m/g unit, or "none".
fn valid_memory(s: &str) -> bool {
    if s == "none" {
        return true;
    }
    let digits = s.trim_end_matches(|c: char| "bkmgBKMG".contains(c));
    s.len() - digits.len() <= 1
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|n| n > 0)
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
        if !self.serve.bind.is_loopback() {
            return Err(format!(
                "serve.bind: {} is not a loopback address; the live page of a scan is local only (127.0.0.1 or ::1)",
                self.serve.bind
            ));
        }
        let t = self.inspect.temp_limit;
        if t != 0 && t < MIN_TEMP_LIMIT {
            return Err(format!(
                "inspect.temp_limit: {t} bytes is too small (at least 1MiB, or 0 = no limit; a number is bytes, use e.g. \"64GiB\")"
            ));
        }
        for id in &self.bundle.models {
            if id.is_empty()
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            {
                return Err(format!(
                    "bundle.models: {id:?} is not a model id (see `filia bundle list`)"
                ));
            }
        }
        for id in &self.inspect.yara.rulesets {
            if id.is_empty()
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            {
                return Err(format!(
                    "inspect.yara.rulesets: {id:?} is not a rule set id (see `filia bundle list`)"
                ));
            }
        }
        if !matches!(
            self.performance.sandbox_phone_snapshot.as_str(),
            "new" | "kept"
        ) {
            return Err(format!(
                "performance.sandbox_phone_snapshot: {:?} (use \"new\" or \"kept\")",
                self.performance.sandbox_phone_snapshot
            ));
        }
        let sb = &self.sandbox;
        if !matches!(sb.android_quiet.as_str(), "standard" | "short") {
            return Err(format!(
                "sandbox.android_quiet: {:?} (use \"standard\" or \"short\")",
                sb.android_quiet
            ));
        }
        if !matches!(sb.engine.as_str(), "vm" | "auto" | "podman" | "docker") {
            return Err(format!(
                "sandbox.engine: {:?} is not an engine (use \"vm\", \"auto\", \"podman\" or \"docker\")",
                sb.engine
            ));
        }
        if !sb.vm_version.is_empty()
            && !sb
                .vm_version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            return Err(format!(
                "sandbox.vm_version: {:?} is not a version (letters, digits, \".\", \"_\", \"-\"; \"\" = the newest installed)",
                sb.vm_version
            ));
        }
        let name = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        };
        if !name(&sb.runtime) {
            return Err(format!(
                "sandbox.runtime: {:?} is not a runtime name (\"auto\", \"kata\", \"runsc\", \"runc\", …)",
                sb.runtime
            ));
        }
        for a in &sb.analyses {
            if !SANDBOX_ANALYSES.contains(&a.as_str()) {
                return Err(format!(
                    "sandbox.analyses: unknown analysis {a:?} (use {})",
                    SANDBOX_ANALYSES
                        .iter()
                        .map(|x| format!("\"{x}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        for t in &sb.tools {
            if !SANDBOX_TOOLS.contains(&t.as_str()) {
                return Err(format!(
                    "sandbox.tools: unknown program {t:?} (use {})",
                    SANDBOX_TOOLS.join(", ")
                ));
            }
        }
        for r in &sb.also_rules {
            let id = r.replacen('*', "", 1);
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(format!(
                    "sandbox.also_rules: {r:?} is not a rule id (e.g. \"FM-063\", or \"FM-06*\" for every id that starts so)"
                ));
            }
        }
        for r in &sb.also_signals {
            let sig = r.replacen('*', "", 1);
            if sig.is_empty()
                || !sig
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_:.".contains(c))
            {
                return Err(format!(
                    "sandbox.also_signals: {r:?} is not a signal (e.g. \"unpack:closed\", or \"unpack:*\"; one * at most)"
                ));
            }
        }
        if sb.timeout == 0 {
            return Err("sandbox.timeout: must be at least 1 second".into());
        }
        if !valid_memory(&sb.memory) {
            return Err(format!(
                "sandbox.memory: {:?} is not a memory limit (e.g. \"2g\", \"512m\", or \"none\")",
                sb.memory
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
        for p in [&mut self.inspect.models, &mut self.inspect.models_manifest]
            .into_iter()
            .flatten()
        {
            *p = resolve_path(p, base);
        }
        if self.output.file.as_os_str() != "-" {
            self.output.file = resolve_path(&self.output.file, base);
        }
        if !self.serve.check_dir.as_os_str().is_empty() {
            self.serve.check_dir = resolve_path(&self.serve.check_dir, base);
        }
        if !self.sandbox.vm_scripts.as_os_str().is_empty() {
            self.sandbox.vm_scripts = resolve_path(&self.sandbox.vm_scripts, base);
        }
        if !self.bundle.manifest.as_os_str().is_empty() {
            self.bundle.manifest = resolve_path(&self.bundle.manifest, base);
        }
        for p in &mut self.bundle.manifests {
            *p = resolve_path(p, base);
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
                None => format!("unknown key `{key}` (every key: `filia config init --full -o -`)"),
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
    /// without `[output]`, `[serve]` and `[performance]`.
    pub fn sha256(&self) -> String {
        #[derive(Serialize)]
        struct Results<'a> {
            version: u32,
            scan: &'a Scan,
            inspect: &'a Inspect,
            sandbox: &'a Sandbox,
        }
        let t = toml::to_string(&Results {
            version: self.version,
            scan: &self.scan,
            inspect: &self.inspect,
            sandbox: &self.sandbox,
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
    /// patterns compile, the sandbox selection has what it needs, the
    /// reserved tables are at their defaults. Returns all problems, not only
    /// the first.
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
                v.push(format!(
                    "scan.paths: the folder {} does not exist",
                    p.display()
                ));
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
        v.extend(self.models_problems());
        v.extend(self.check_dir_problem());
        if self.sandbox.enabled
            && self.sandbox.select == SandboxSelect::Suspicious
            && !self.inspect.enabled
        {
            v.push(
                "sandbox.select = \"suspicious\" needs the static findings: set inspect.enabled = true, or select \"containers\", \"in-scope\" or \"all\""
                    .to_string(),
            );
        }
        v.extend(self.sandbox.guest_problems());
        v.extend(self.sandbox.analysis_problems());
        v.extend(self.reserved());
        v
    }

    /// `serve.check_dir` inside one of `scan.paths`: FILia never writes into
    /// a scanned tree.
    pub fn check_dir_problem(&self) -> Option<String> {
        let w = &self.serve.check_dir;
        if w.as_os_str().is_empty() {
            return None;
        }
        let w = std::path::absolute(w).unwrap_or_else(|_| w.clone());
        self.scan
            .paths
            .iter()
            .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()))
            .find(|p| w.starts_with(p))
            .map(|p| {
                format!(
                    "serve.check_dir: {} is inside the scanned folder {}; FILia never writes into a scanned tree",
                    w.display(),
                    p.display()
                )
            })
    }

    /// Problems of `inspect.models` / `inspect.models_manifest` that can be
    /// seen without opening them.
    pub fn models_problems(&self) -> Vec<String> {
        let i = &self.inspect;
        let mut v = Vec::new();
        if let Some(p) = &i.models
            && !p.exists()
        {
            v.push(format!("inspect.models: {} does not exist", p.display()));
        }
        match (&i.models, &i.models_manifest) {
            (None, Some(_)) => v.push(
                "inspect.models_manifest: only used with inspect.models (a bundle); set inspect.models or remove it"
                    .to_string(),
            ),
            (Some(m), Some(f)) => {
                if !f.is_file() {
                    v.push(format!(
                        "inspect.models_manifest: {} is not a file",
                        f.display()
                    ));
                } else if m.is_dir() {
                    v.push(
                        "inspect.models_manifest: inspect.models is a model folder, whose files were checked when they were installed; the manifest is only for a bundle"
                            .to_string(),
                    );
                }
            }
            _ => {}
        }
        v
    }

    /// Reserved keys set to anything but their defaults.
    pub fn reserved(&self) -> Vec<String> {
        let later = "is not available in this version of FILia";
        let mut v = Vec::new();
        let i = &self.inspect;
        if i.magika.enabled {
            v.push(format!(
                "inspect.magika.enabled {later} (the model comes with `filia bundle`, planned)"
            ));
        }
        if i.model.enabled {
            v.push(format!("inspect.model.enabled {later} (stage 4, planned)"));
        }
        v
    }
}

/// The profiles of `filia config init`: a profile defines the layers `filia scan` runs (owner,
/// 26 Dec 2026: what a scan analyses comes from the setup, not from the command).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preset {
    /// For a dedicated analysis machine (the default of `filia config
    /// init`): every file identified by content, archives unpacked, YARA,
    /// then phase 5: every archive, PDF and media file in scope opened in
    /// the VM sandbox (`engine = "vm"`: FILia's own KVM VMs, a fresh VM per
    /// run), within 8 hours.
    #[default]
    Analysis,
    /// Checksums and duplicates only, no content analysis (what `filia index` does): the
    /// desktop duplicate finder.
    Duplicates,
    /// The built-in profile (as without a file): duplicates and every static check of
    /// photos, videos, audio, PDFs and archives (archives not unpacked), YARA if installed,
    /// no sandbox. Called `inspect` before 26 Dec 2026; that name is still accepted.
    Static,
    /// Every file checked by content, archives unpacked.
    Thorough,
}

/// The keys a preset sets; every other key keeps its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetSettings {
    /// `inspect.enabled`, `inspect.scope`, `inspect.open_archives`.
    pub inspect: bool,
    pub scope: &'static str,
    pub open_archives: bool,
    /// `sandbox.enabled`, `select`, `max_time` (seconds), `engine`, `runtime`.
    pub sandbox: bool,
    pub select: &'static str,
    pub max_time: u64,
    pub engine: &'static str,
    pub runtime: &'static str,
    /// `sandbox.analyses` (TOML), `sandbox.watermark`.
    pub analyses: &'static str,
    pub watermark: &'static str,
}

impl Preset {
    /// Every preset, the default first.
    pub const ALL: [Preset; 4] = [
        Preset::Analysis,
        Preset::Duplicates,
        Preset::Static,
        Preset::Thorough,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Preset::Analysis => "analysis",
            Preset::Duplicates => "duplicates",
            Preset::Static => "static",
            Preset::Thorough => "thorough",
        }
    }

    pub fn settings(self) -> PresetSettings {
        let off = PresetSettings {
            inspect: false,
            scope: "media",
            open_archives: false,
            sandbox: false,
            select: "suspicious",
            max_time: 0,
            engine: "auto",
            runtime: "auto",
            analyses: "[]",
            watermark: "off",
        };
        match self {
            Preset::Duplicates => off,
            Preset::Static => PresetSettings {
                inspect: true,
                ..off
            },
            Preset::Thorough => PresetSettings {
                inspect: true,
                scope: "all",
                open_archives: true,
                ..off
            },
            Preset::Analysis => PresetSettings {
                inspect: true,
                scope: "content",
                open_archives: true,
                sandbox: true,
                select: "in-scope",
                max_time: 8 * 3600,
                engine: "vm",
                runtime: "auto",
                analyses: "[\"auto\"]",
                watermark: "onnx",
            },
        }
    }
}

/// A duration as written in a file: `"8h"`, `"90m"`, `"45s"`, or `0`.
fn duration_value(s: u64) -> String {
    if s == 0 {
        "0".into()
    } else if s.is_multiple_of(3600) {
        format!("\"{}h\"", s / 3600)
    } else if s.is_multiple_of(60) {
        format!("\"{}m\"", s / 60)
    } else {
        format!("\"{s}s\"")
    }
}

/// The answers of `filia config init`, for [`starter`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Starter {
    /// `scan.paths`, as they are written (e.g. `~/Pictures`).
    pub paths: Vec<String>,
    pub preset: Preset,
    /// `output.file`; empty: [`DEFAULT_OUTPUT`].
    pub output: String,
    /// `serve.enabled`.
    pub serve: bool,
    /// An Android sub-bundle is installed on this machine: the analysis profile selects the
    /// phone too (`guests = ["linux", "android"]`; owner, 2 Jan 2027: on every file, by default).
    pub android: bool,
}

/// A TOML string: a literal one ('…') where possible, so Windows paths stay
/// readable.
fn toml_str(s: &str) -> String {
    if !s.contains(['\'', '\n', '\r']) && s.contains('\\') {
        format!("'{s}'")
    } else {
        toml::Value::String(s.to_string()).to_string()
    }
}

/// The short configuration file of `filia config init`: the answers, with a
/// line of explanation each. Every other key keeps its default
/// (`filia config show` lists them, `filia config init --full` explains them).
pub fn starter(s: &Starter) -> String {
    let p = s.preset.settings();
    let mut t = format!(
        "# FILia scan configuration, written by `filia config init` (profile {}).\n\
         # `filia scan` in this folder uses it automatically; elsewhere: filia scan -c FILE.\n\
         # Check it after a change:  filia config check\n\
         # Every setting in effect:  filia config show\n\
         # Every setting explained:  filia config init --full -o -\n\
         version = 1\n\n[scan]\n\
         # The folders to scan; duplicates are found across all of them.\n",
        s.preset.as_str()
    );
    if s.paths.is_empty() {
        t.push_str("# e.g. paths = [\"~/Pictures\", \"/mnt/backup/Pictures\"]\n");
    }
    let paths: Vec<String> = s.paths.iter().map(|p| toml_str(p)).collect();
    t.push_str(&format!("paths = [{}]\n", paths.join(", ")));
    t.push_str(
        "# Skip matching files and folders, e.g. [\"*.tmp\", \"node_modules\", \"Photos/cache\"]\n\
         exclude = []\n\n[output]\n",
    );
    let output = if s.output.is_empty() {
        DEFAULT_OUTPUT
    } else {
        &s.output
    };
    // `key = value` and its comment, aligned as in the full template
    let kv =
        |k: &str, v: &str, comment: &str| format!("{:<31} # {comment}\n", format!("{k} = {v}"));
    t.push_str(&kv(
        "file",
        &toml_str(output),
        "the result; look at it with `filia serve FILE`",
    ));
    t.push_str("\n[inspect]                       # check files for hidden content\n");
    t.push_str(&kv(
        "enabled",
        &p.inspect.to_string(),
        "false: checksums and duplicates only (as `filia index`)",
    ));
    t.push_str(&kv(
        "scope",
        &format!("\"{}\"", p.scope),
        "\"media\": photos, videos, PDFs, archives; \"content\": every file identified by content, whatever its extension; \"all\": every file",
    ));
    t.push_str(&kv(
        "open_archives",
        &p.open_archives.to_string(),
        "unpack archives and PDF attachments and check what is inside",
    ));
    if s.preset == Preset::Analysis {
        t.push_str(&kv(
            "time_limit",
            "\"5m\"",
            "per file, with everything inside it",
        ));
        t.push_str(&kv(
            "temp_limit",
            "\"64GiB\"",
            "temporary disk space per file while unpacking",
        ));
        t.push_str(
            "\n[inspect.yara]                  # YARA rule sets installed with `filia bundle install`\n",
        );
        t.push_str(&kv(
            "enabled",
            "true",
            "without installed rule sets nothing changes",
        ));
    }
    t.push_str(
        "\n[sandbox]                       # phase 5: open files with the real programs in throw-away VMs\n",
    );
    t.push_str(&kv(
        "enabled",
        &p.sandbox.to_string(),
        "needs the installed bundle: filia bundle check",
    ));
    if p.sandbox {
        t.push_str(&kv(
            "select",
            &format!("\"{}\"", p.select),
            "every archive, PDF and media file in scope; not fully inspected and flagged first",
        ));
        t.push_str(&kv(
            "max_time",
            &duration_value(p.max_time),
            "time budget; files not reached are listed in the result",
        ));
        t.push_str(&kv(
            "engine",
            &format!("\"{}\"", p.engine),
            "FILia's own KVM VMs (no Docker); or \"docker\"/\"podman\"",
        ));
        if s.android {
            t.push_str(&kv(
                "guests",
                "[\"linux\", \"android\"]",
                "the phone opens every file in scope, in the background after the rest",
            ));
            t.push_str(&kv(
                "android_max_time",
                "0",
                "the phone's own time budget; 0 = no limit",
            ));
        } else {
            t.push_str(&kv(
                "guests",
                "[\"linux\"]",
                "+ \"android\" (x86-64-v3 CPU); install: filia bundle install",
            ));
        }
        t.push_str(&kv(
            "parallel",
            "0",
            "VMs at the same time; 0 = as RAM and CPUs allow",
        ));
        t.push_str(&kv(
            "watermark",
            &format!("\"{}\"", p.watermark),
            "the detectors' runtime in the image (needed by watermark and steganalysis)",
        ));
        t.push_str(&kv(
            "analyses",
            p.analyses,
            "watermark, steganalysis, audio in the VM; \"auto\": each one installed",
        ));
    }
    t.push_str("\n[serve]\n");
    t.push_str(&kv(
        "enabled",
        &s.serve.to_string(),
        "true: every scan shows its live page (as --serve); not for scheduled scans",
    ));
    t
}

/// Settings of a configuration file whose meaning changed with the new command line (owner,
/// 26 Dec 2026), one line each for `filia config check`. `text` is the file as written.
pub fn changed_meaning(text: &str) -> Vec<String> {
    let Ok(t) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    let mut v = Vec::new();
    if t.get("bundle")
        .and_then(toml::Value::as_table)
        .is_some_and(|b| b.contains_key("manifest"))
    {
        v.push(
            "bundle.manifest is the old single manifest: it used to replace the built-in list; now it is read as bundle.manifests = [it], which adds to the built-in list (set bundle.builtin = false for the old behaviour). Rename it to bundle.manifests = [\"…\"]"
                .to_string(),
        );
    }
    let inspect = t.get("inspect").and_then(toml::Value::as_table);
    if inspect.and_then(|i| i.get("enabled")).is_none() {
        v.push(
            "inspect.enabled is not set: until 26 Dec 2026 that meant duplicates only; now `filia scan` runs the static checks (the \"static\" profile). Set inspect.enabled = false to keep duplicates only, or use `filia index` for checksums and duplicates"
                .to_string(),
        );
    }
    v
}

const TEMPLATE: &str = include_str!("template.toml");

/// The full commented configuration file of `filia config init --full`:
/// every key with its explanation and default, and the preset's settings.
pub fn template(preset: Preset) -> String {
    let p = preset.settings();
    TEMPLATE
        .replace("{{preset}}", preset.as_str())
        .replace("{{enabled}}", &p.inspect.to_string())
        .replace("{{scope}}", p.scope)
        .replace("{{open_archives}}", &p.open_archives.to_string())
        .replace("{{sandbox}}", &p.sandbox.to_string())
        .replace("{{select}}", p.select)
        .replace(
            "{{max_time}}",
            &format!("{:<21}", duration_value(p.max_time)),
        )
        .replace("{{engine}}", &format!("{:<22}", format!("{}\"", p.engine)))
        .replace("{{runtime}}", p.runtime)
        .replace("{{watermark}}", p.watermark)
        .replace("{{analyses}}", p.analyses)
}

#[cfg(test)]
mod tests;
