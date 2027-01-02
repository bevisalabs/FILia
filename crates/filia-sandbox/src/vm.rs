//! The VM sandbox as a back end of `filia` (`[sandbox] engine = "vm"`): FILia's own KVM VMs, a
//! fresh jailed QEMU per program run, from the installed sub-bundles (docs/ANALYSIS-HOST.md).
//!
//! This first version drives the reviewed scripts of `vm/` and `android-spike/` as programs
//! (ARCHITECTURE 6.7; their Rust port is open, ANALYSIS-HOST section 9, B1–B13):
//!
//! * a Linux run is `vm/run-one.sh SAMPLE TOOL TYPE` with `RESULT_DIR`, one host uid slot of
//!   its own (`UIDSLOT`, 3000–31999, `vmlib.sh`), against the shared sink (`vm/sink-pool.sh`,
//!   started here when none runs and stopped again at the end);
//! * an Android run is `android-spike/android-run.sh SAMPLE OUT` on the activated sub-bundle,
//!   against a sink of its own (uid slot 65001), up to `phones` at a time: phone n of the batch
//!   has uid slot 40 + n, sink slot n and its own run folder;
//! * every argument is passed as its own argument (no shell sees a file name), every path is
//!   absolute, the environment is cleared down to what the scripts need (a `LIMITS=0`, `NET=0`
//!   or `HARDEN=` in the caller's shell cannot weaken a run), and each script gets TERM when
//!   FILia ends (`setpriv --pdeathsig`), so no VM outlives it;
//! * the scripts' result files (the items after the baseline, the run's status) become sandbox
//!   findings (FM-100 … FM-114, [`linux_class`], [`android_class`]); they come from the guest
//!   and are read size-capped and treated as text an attacker chose.
//!
//! Runs are scheduled by RAM and CPUs ([`Budget`]): a Linux run counts its guest memory plus
//! 512 MiB (1.5 GiB, 3 GiB for `open`) and one CPU, an Android run 6 GiB and 4 CPUs.

use crate::bundles::Installed;
use crate::pool::Outcome;
use crate::{Finding, Kind, Report, Run, tools};
use filia_core::Severity;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What `filia` needs to run files in the VM sandbox.
#[derive(Debug, Clone)]
pub struct VmOptions {
    /// The scripts folder (`vm/`, `android-spike/`): [`crate::scripts::installed`] or a
    /// configured source tree.
    pub scripts: PathBuf,
    /// FILia's data folder (`~/.local/share/filia`).
    pub data: PathBuf,
    /// The Linux sub-bundle (sample image and sink).
    pub linux: Installed,
    /// The activated Android sub-bundle, when `android` is selected.
    pub android: Option<Installed>,
    /// The Android RAM folder (`FILIA_ANDROID_VB`, default `/run/filia-vb`).
    pub ram: PathBuf,
    /// Per program run (the guest's `TIMEOUT`).
    pub timeout: Duration,
    /// VM program names to run (`bsdtar`, `7z`, `unzip`, `unrar`, `open`); empty = per type.
    pub tools: Vec<String>,
    /// Runs at a time at most; 0 = as RAM and CPUs allow.
    pub parallel: usize,
    /// RAM for VMs in MiB; `None` = MemAvailable − 3 GiB at the start of a batch.
    pub mem_mib: Option<u64>,
    /// The Linux baseline folder; `None` = the image's (`VERSION.baseline`).
    pub baseline: Option<PathBuf>,
    /// Android is selected but cannot run (not installed, not activated): why. Every file the
    /// phone would open gets an FM-108 finding with it.
    pub android_problem: Option<String>,
    /// The analyses of the setup that run besides the programs (`[sandbox] analyses`, resolved:
    /// only those the image and the installed models can run): `watermark`, `steganalysis`,
    /// `audio` ([`ANALYSES`]).
    pub analyses: Vec<String>,
    /// The installed models folder, for `watermark` and `steganalysis` (run-one.sh `MODELS`).
    pub models: Option<PathBuf>,
    /// `[sandbox] android_quiet = "short"`: each phase of the phone's analysis ends after 0.75 s
    /// without reads of the file instead of 2 s (android-analyze.sh SETTLE_STEP, SETTLE_SAME).
    pub android_short_quiet: bool,
    /// The warm-up of the Linux sample VMs (`[performance] sandbox_warmup`, `_every`).
    pub warmup: Warmup,
    /// Phones at a time (`[performance] sandbox_phones`); 0 = as RAM and CPUs allow, at most 3.
    pub phones: usize,
    /// Only the phone's runs (the background Android phase of a scan, after the rest has
    /// written its result): no Linux program or analysis runs, no Linux sink is started.
    pub android_only: bool,
}

/// The warm-up (vm/warmup.sh): at the start of every batch ("analyser start": each call of
/// [`run_until`], i.e. each phase 5 of a scan, each scan of `filia scan --serve`, each
/// `filia sandbox`), one Linux sample VM per guest memory size is booted and snapshotted in the
/// batch's own work folder; each run is then restored from it instead of booted. The snapshots
/// are never kept past the batch, shipped, or shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Warmup {
    pub enabled: bool,
    /// A new warm-up after this many runs of one memory size (0: once per batch).
    pub every: u64,
}

impl Default for Warmup {
    fn default() -> Self {
        Warmup {
            enabled: true,
            every: 0,
        }
    }
}

/// Runs of one guest memory size a batch needs before it warms up for them: a warm-up delays the
/// batch by ~5 s and saves ~0.6 s per run (nested test host, 2 Jan 2027).
pub const WARM_MIN_RUNS: usize = 10;

/// The guest RAM run-one.sh gives a Linux run of `tool` (its MEM defaults).
pub fn guest_mem_mib(tool: &str) -> u64 {
    match tool {
        "open" | "watermark" | "steganalysis" => 2560,
        "audio" => 2048,
        _ => 1024,
    }
}

/// Whether run-one.sh can restore a run of `tool` from a warm-up (not with the models disk).
pub fn warm_capable(tool: &str) -> bool {
    !matches!(tool, "watermark" | "steganalysis")
}

/// The warm-ups of one batch: per guest memory size the folder whose `m<MEM>-c1` run-one.sh
/// restores from (`FILIA_WARM_DIR`), and how many runs used it.
#[derive(Debug, Default)]
struct WarmState {
    current: std::collections::HashMap<u64, PathBuf>,
    runs: std::collections::HashMap<u64, u64>,
    warming: std::collections::HashSet<u64>,
    generation: u64,
}

/// One warm-up of `mem` MiB into `root/g<generation>/m<mem>-c1` (vm/warmup.sh). Returns the
/// generation folder for `FILIA_WARM_DIR`.
fn warm_up(
    opts: &VmOptions,
    root: &Path,
    generation: u64,
    mem: u64,
    slot: u32,
) -> Result<PathBuf, String> {
    let g = root.join(format!("g{generation}"));
    fs::create_dir_all(&g).map_err(|e| format!("cannot make {}: {e}", g.display()))?;
    fs::set_permissions(&g, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let mut c = script_cmd(&opts.script("vm/warmup.sh"));
    c.arg(g.join(format!("m{mem}-c1")))
        .arg(mem.to_string())
        .arg("1");
    c.env("IMG", &opts.linux.dir)
        .env("VERSION", &opts.linux.version)
        .env("UIDSLOT", slot.to_string());
    let log = root.join(format!("g{generation}-m{mem}.log"));
    match run_logged(c, &log, Duration::from_secs(400)) {
        Ok(s) if s.success() => Ok(g),
        Ok(s) => Err(format!(
            "warmup.sh ({mem} MiB) ended with {}: {}",
            s.code()
                .map_or("a signal".to_string(), |c| format!("exit {c}")),
            tail(&log)
        )),
        Err(e) => Err(format!("cannot run warmup.sh: {e}")),
    }
}

impl VmOptions {
    /// A short description, e.g. "linux 0.1, android 1".
    pub fn describe(&self) -> String {
        let mut s = format!("linux {}", self.linux.version);
        if let Some(a) = &self.android {
            s.push_str(&format!(", android {}", a.version));
        }
        s
    }

    fn script(&self, rel: &str) -> PathBuf {
        self.scripts.join(rel)
    }
}

/// The guest a job runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guest {
    Linux,
    Android,
}

/// One program run of one file in one fresh VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub file: usize,
    pub guest: Guest,
    /// `bsdtar`, `7z`, `unzip`, `unrar`, `open`, or `android`.
    pub tool: String,
    /// run-one.sh's TYPE (`zip`, `jpg`, …; `[a-z0-9]`, at most 16).
    pub typ: String,
}

impl Job {
    /// RAM in MiB the scheduler reserves for the job on the host. `open`, `watermark` and
    /// `steganalysis` guests have 2560 MiB (their scope caps them at 3072), but the guest only
    /// touches what it uses: peak QEMU RSS of `open` runs 1.4–1.6 GiB (2 Jan 2027). They are
    /// reserved at 2048 MiB; before each start the scheduler also checks that the host really
    /// has the job's cap free ([`Job::cap_mib`], MemAvailable).
    pub fn mem_mib(&self) -> u64 {
        match self.guest {
            Guest::Android => ANDROID_MEM_MIB,
            Guest::Linux
                if self.tool == "open"
                    || self.tool == "watermark"
                    || self.tool == "steganalysis" =>
            {
                2048
            }
            Guest::Linux if self.tool == "audio" => 2048 + 512,
            Guest::Linux => 1024 + 512,
        }
    }

    /// The most the job can take on the host: its scope's memory cap (run-one.sh: guest + 512;
    /// own-qemu.sh: guest + 768 and the helpers).
    pub fn cap_mib(&self) -> u64 {
        match self.guest {
            Guest::Android => 4096 + 768 + 256,
            Guest::Linux
                if self.tool == "open"
                    || self.tool == "watermark"
                    || self.tool == "steganalysis" =>
            {
                2560 + 512
            }
            Guest::Linux if self.tool == "audio" => 2048 + 512,
            Guest::Linux => 1024 + 512,
        }
    }

    pub fn cpus(&self) -> u64 {
        match self.guest {
            Guest::Android => 4,
            Guest::Linux => 1,
        }
    }
}

/// An Android run: 4 GiB guest plus QEMU and the jailed helpers. Measured peak on
/// hp-dl380-g9: 3.3 GiB (the guest touches only part of its RAM); reserved 4.5 GiB (was 6).
pub const ANDROID_MEM_MIB: u64 = 4608;
/// Phones at a time at most when `phones` is 0 (auto).
pub const MAX_PHONES: usize = 3;
/// The shared sink of Linux runs with `slots` slots (`sink-pool.sh`: 256 + 64 per slot, and
/// the scope's 512).
pub fn sink_mem_mib(slots: u64) -> u64 {
    256 + 64 * slots + 512
}
/// The first uid slot of Linux sample VMs (vmlib.sh: 3000–31999).
pub const LINUX_SLOT_BASE: u32 = 3000;
/// The uid slots of the warm-up VMs (vmlib.sh: 31990–31999, the end of the Linux range).
pub const WARM_SLOT_BASE: u32 = LINUX_SLOT_END - 9;
const LINUX_SLOT_END: u32 = 31999;
/// The first phone's uid slot (own-qemu.sh SLOT; its helpers get SLOT + 1000). Phone n of a
/// batch (0, 1, 2) gets slot 40 + n, sink slot n and run folder `run` (n = 0) or `run<n>`.
pub const ANDROID_SLOT: u32 = 40;
/// The uid slot of the Android runs' sink (vmlib.sh).
pub const ANDROID_SINK_SLOT: u32 = 65001;

// ---------------------------------------------------------------------------------------------
// what runs on a file

/// The extension of `path` as run-one.sh takes a TYPE: `[a-z0-9]`, at most 16, aliases of the
/// baseline's names folded (`jpeg` = `jpg`, `tif` = `tiff`).
pub fn extension(path: &Path) -> Option<String> {
    let e = path.extension()?.to_str()?.to_ascii_lowercase();
    if e.is_empty() || e.len() > 16 || !e.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(
        match e.as_str() {
            "jpeg" | "jpe" | "jfif" => "jpg",
            "tif" => "tiff",
            "tgz" => "gz",
            other => other,
        }
        .to_string(),
    )
}

/// The TYPE of a file for run-one.sh: archives and PDFs by their content (a zip named
/// `photo.jpg` is opened as the zip it is), everything else by its extension, else `bin`
/// (the guest's `open` then goes by the content type).
pub fn linux_type(path: &Path, kind: Kind) -> String {
    match kind {
        Kind::Zip => "zip".into(),
        Kind::SevenZ => "7z".into(),
        Kind::Rar => "rar".into(),
        Kind::Tar => "tar".into(),
        Kind::Gzip => "gz".into(),
        Kind::Bzip2 => "bz2".into(),
        Kind::Xz => "xz".into(),
        Kind::Zstd => "zst".into(),
        Kind::Pdf => "pdf".into(),
        Kind::Jpeg => "jpg".into(),
        _ => extension(path).unwrap_or_else(|| "bin".into()),
    }
}

/// The programs run on a TYPE, as `vm/baseline.sh` learns them: archives with their
/// extractors, everything else with `open` (every viewer of the type).
pub fn linux_tools(typ: &str) -> Vec<&'static str> {
    match typ {
        "zip" => vec!["unzip", "7z", "bsdtar"],
        "tar" | "gz" | "bz2" | "xz" | "zst" => vec!["bsdtar", "7z"],
        "7z" => vec!["7z", "bsdtar"],
        "rar" => vec!["unrar", "bsdtar"],
        _ => vec!["open"],
    }
}

/// `[sandbox] tools` (the container programs) as VM programs.
pub fn vm_tool_names(configured: &[String]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for t in configured {
        let n = match t.as_str() {
            "unzip" | "7z" | "bsdtar" | "unrar" => t.as_str(),
            // the PDF tools are among the viewers `open` runs on a PDF
            _ => "open",
        };
        if !v.iter().any(|x| x == n) {
            v.push(n.to_string());
        }
    }
    v
}

/// The analyses that run besides the programs, each a VM tool of run-one.sh (`[sandbox]
/// analyses`; owner, 26 Dec 2026: the setup decides, `filia scan` runs them).
pub const ANALYSES: &[&str] = &["watermark", "steganalysis", "audio"];

/// Photos the watermark decoders read (wm-detect decodes them with Pillow).
const WATERMARK_IMAGES: &[&str] = &["jpg", "png", "webp", "bmp", "tiff", "gif"];
/// Videos the watermark decoders sample frames of (ffmpeg).
const WATERMARK_VIDEOS: &[&str] = &["mp4", "mov", "m4v", "mkv", "webm", "avi", "3gp"];
/// Videos whose audio streams the audio analysis takes out (ffmpeg in the VM) and decodes: every
/// container the inspection knows as a video, and what ffmpeg reads besides.
const AUDIO_VIDEOS: &[&str] = &[
    "mp4", "mov", "m4v", "3gp", "3g2", "mkv", "webm", "avi", "ts", "mts", "m2ts", "mpg", "mpeg",
    "flv", "wmv", "asf", "ogv", "insv", "lrv",
];
/// Audio the audio analysis decodes (symphonia).
const AUDIO_TYPES: &[&str] = &[
    "wav", "rf64", "aif", "aiff", "aifc", "mp3", "mp2", "flac", "ogg", "oga", "opus", "m4a", "aac",
];

/// Whether `tool` is one of [`ANALYSES`].
pub fn is_analysis(tool: &str) -> bool {
    ANALYSES.contains(&tool)
}

/// The analyses of `analyses` that apply to a file of run-one.sh TYPE `typ`: the watermark
/// decoders on photos and videos, the steganalysis model on JPEGs, the audio analysis on audio.
pub fn analysis_tools(typ: &str, analyses: &[String]) -> Vec<&'static str> {
    let on = |a: &str| analyses.iter().any(|x| x == a);
    let mut v = Vec::new();
    if on("watermark") && (WATERMARK_IMAGES.contains(&typ) || WATERMARK_VIDEOS.contains(&typ)) {
        v.push("watermark");
    }
    if on("steganalysis") && typ == "jpg" {
        v.push("steganalysis");
    }
    if on("audio") && (AUDIO_TYPES.contains(&typ) || AUDIO_VIDEOS.contains(&typ)) {
        v.push("audio");
    }
    v
}

/// The time limit of a run of `tool` with the configured limit `base`: the analyses keep at
/// least run-one.sh's own (watermark 900 s: PyTorch on one vCPU; steganalysis 1800 s: every
/// tile of a photo; audio 900 s: every audio stream of a video).
pub fn tool_timeout(tool: &str, base: Duration) -> Duration {
    let floor = match tool {
        "watermark" => 900,
        "steganalysis" => 1800,
        "audio" => 900,
        _ => 0,
    };
    base.max(Duration::from_secs(floor))
}

/// The types the phone's analysis knows (android-spike/android-relearn.sh).
pub const ANDROID_TYPES: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "heic", "heif", "avif", "gif", "mp4", "m4v", "mkv", "webm",
    "3gp", "mp3", "flac", "ogg", "opus", "wav", "m4a", "pdf", "zip",
];

/// Whether the phone opens a file of this name (by its extension, as the phone does).
pub fn android_opens(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| ANDROID_TYPES.contains(&e.to_ascii_lowercase().as_str()))
}

/// The jobs for the files, in order: per file its Linux programs, then Android (only Android
/// with [`VmOptions::android_only`]; no Android without [`VmOptions::android`]).
pub fn plan(paths: &[PathBuf], opts: &VmOptions) -> Vec<(Vec<Job>, Kind)> {
    paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let kind = tools::sniff_file(p).unwrap_or(Kind::Other);
            let typ = linux_type(p, kind);
            let names: Vec<String> = if opts.android_only {
                Vec::new()
            } else if opts.tools.is_empty() {
                linux_tools(&typ).iter().map(|s| s.to_string()).collect()
            } else {
                opts.tools.clone()
            };
            let mut names = names;
            let analyses: &[String] = if opts.android_only {
                &[]
            } else {
                &opts.analyses
            };
            for a in analysis_tools(&typ, analyses) {
                if !names.iter().any(|n| n == a) {
                    names.push(a.to_string());
                }
            }
            let mut jobs: Vec<Job> = names
                .into_iter()
                .map(|tool| Job {
                    file: i,
                    guest: Guest::Linux,
                    tool,
                    typ: typ.clone(),
                })
                .collect();
            if opts.android.is_some() && android_opens(p) {
                jobs.push(Job {
                    file: i,
                    guest: Guest::Android,
                    tool: "android".into(),
                    typ: extension(p).unwrap_or_default(),
                });
            }
            (jobs, kind)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// items -> findings

/// One class of items: the rule, the signal and the severity of the finding they make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Class {
    pub rule: &'static str,
    pub signal: &'static str,
    pub severity: Severity,
}

const fn class(rule: &'static str, signal: &'static str, severity: Severity) -> Class {
    Class {
        rule,
        signal,
        severity,
    }
}

/// The items no baseline removes (run-one.sh `NEVER`; a test keeps the two equal).
pub const NEVER: &[&str] = &[
    "run-incomplete",
    "program-not-run",
    "guest-kernel-fault",
    "trace-incomplete",
    "scratch-unreadable",
    "net-unreadable",
    "privilege",
    "fs-canary",
    "fs-setid",
    "fs-root-owned",
    "fs-odd-name",
    "open-sensitive",
    "crash ",
    "setid ",
    "call bpf",
    "call init_module",
    "call finit_module",
    "call delete_module",
    "call kexec_load",
    "call kexec_file_load",
    "exec /tmp/",
    "exec /sandbox/",
    "exec /home/",
    "exec /dev/shm/",
];

/// Whether no baseline may remove `item`.
pub fn never(item: &str) -> bool {
    NEVER.iter().any(|p| item.starts_with(p))
}

/// A path in the guest's `/tmp` (`/tmp/…` from the sensor, `tmp/…` from the scratch disk),
/// without `..`.
fn in_tmp(p: &str) -> bool {
    (p.starts_with("/tmp/") || p.starts_with("tmp/")) && !p.split('/').any(|c| c == "..")
}

/// Whether an item is a program's own temporary file: written, renamed, removed or linked in
/// the guest's `/tmp` (a scratch overlay, thrown away with the VM), a link only to a name in
/// `/tmp` or a plain name (Chromium's `SingletonLock -> host-pid`). As the container
/// sandbox's temp files: a note, not a write outside the extraction folder.
fn temp_item(word: &str, rest: &str) -> bool {
    match word {
        // an extractor's writes relative to its working folder (the extraction folder): the
        // sensor cannot resolve them, the scratch disk shows where they landed (fs-write,
        // fs-canary); with ".." they stay attempts to leave the folder
        "open-write" if rest.starts_with("rel:") => {
            !rest.split('/').any(|c| c == ".." || c == "rel:..")
        }
        "open-write" | "truncate" | "rename" | "unlink" => in_tmp(
            rest.trim_end_matches(" (refused)")
                .trim_end_matches(" (no return)"),
        ),
        "link" | "fs-link" => {
            let Some((p, t)) = rest.split_once(" -> ") else {
                return false;
            };
            let t = t
                .trim_end_matches(" (refused)")
                .trim_end_matches(" (no return)");
            // GLib's and KDE's safe save: a file made with O_TMPFILE, linked into place through
            // /proc/self/fd/N, in the program's own state folders (recent files, thumbnails)
            let own_state = [
                "/tmp/",
                "/home/sandbox/.local/share/",
                "/home/sandbox/.cache/",
            ]
            .iter()
            .any(|d| p.starts_with(d))
                && !p.starts_with("/home/sandbox/.local/share/applications/")
                && !p.split('/').any(|c| c == "..");
            let fd = t.strip_prefix("/proc/self/fd/").is_some_and(|n| {
                n == "#" || (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            });
            (own_state && fd)
                || (in_tmp(p)
                    && !t.split('/').any(|c| c == "..")
                    && (t.starts_with("/tmp/") || !t.contains('/')))
        }
        _ => false,
    }
}

/// The finding class of a Linux run's item (vm/trace-report.sh, scratch-report.sh,
/// net-report.sh, run-one.sh; docs/ANALYSIS-HOST.md 6.1).
pub fn linux_class(item: &str) -> Class {
    use Severity::*;
    let (word, rest) = item.split_once(' ').unwrap_or((item, ""));
    if temp_item(word, rest) {
        return class("FM-109", "sandbox:temp-files", Info);
    }
    match word {
        "run-incomplete" => class("FM-108", "sandbox:run-incomplete", Medium),
        "program-not-run" => class("FM-108", "sandbox:not-run", Medium),
        "trace-incomplete" => class("FM-108", "sandbox:no-trace", Medium),
        "scratch-unreadable" | "net-unreadable" | "items-unreadable" => {
            class("FM-108", "sandbox:unreadable", Medium)
        }
        "guest-kernel-fault" => class("FM-111", "sandbox:guest-fault", High),
        "privilege" => class("FM-110", "sandbox:privilege", High),
        "call" => class("FM-110", "sandbox:escape-call", High),
        "exec-memory" => class("FM-110", "sandbox:exec-memory", Medium),
        "open-sensitive" => class("FM-112", "sandbox:sensitive-read", High),
        "exec" | "exec-failed" => class("FM-104", "sandbox:exec", High),
        "survivors" => class("FM-104", "sandbox:survivors", Medium),
        "crash" => class("FM-106", "sandbox:crash", Medium),
        "link" | "fs-link" => class("FM-103", "sandbox:link-out", High),
        "open-write" | "truncate" | "rename" | "unlink" => {
            class("FM-102", "sandbox:write-attempt", High)
        }
        "fs-canary" => class("FM-100", "sandbox:canary", High),
        "fs-home" => class("FM-100", "sandbox:home", Medium),
        "fs-write" | "fs-delete" | "fs-opaque" | "fs-setid" | "fs-root-owned" | "fs-odd-name"
        | "setid" => class("FM-101", "sandbox:write-outside", High),
        "fs-tmp" => class("FM-109", "sandbox:temp-files", Info),
        w if w.starts_with("net-") => class("FM-105", "sandbox:net", High),
        w if w.starts_with("signal-handled-") => class("FM-109", "sandbox:signal", Info),
        "open-procself" | "path-unreadable" | "path-truncated" | "kill" => {
            class("FM-109", "sandbox:note", Info)
        }
        w if w.starts_with("watermark-") => class("FM-109", "sandbox:watermark", Info),
        _ => class("FM-113", "sandbox:deviation", Low),
    }
}

/// The finding class of an item an Android run added (android-spike/tools/android-items.py),
/// `missing`: an item benign files of the type always produce and this one did not.
pub fn android_class(item: &str, missing: bool) -> Class {
    use Severity::*;
    if missing {
        return class("FM-114", "sandbox:android-missing", Low);
    }
    match item.split(' ').next().unwrap_or("") {
        "dns" | "tcp" | "http" => class("FM-105", "sandbox:net", High),
        "crash" | "tombstone" => class("FM-106", "sandbox:crash", Medium),
        "avc" => class("FM-110", "sandbox:selinux-denial", Medium),
        "proc" => class("FM-104", "sandbox:exec", Medium),
        "items-unreadable" => class("FM-108", "sandbox:unreadable", Medium),
        _ => class("FM-114", "sandbox:android-deviation", Low),
    }
}

/// Items that make a finding even without a baseline on Android: crashes and an unreadable
/// result (everything else is only compared with benign files).
fn android_never(item: &str) -> bool {
    ["crash ", "tombstone ", "items-unreadable"]
        .iter()
        .any(|p| item.starts_with(p))
}

fn what(c: &Class) -> &'static str {
    match c.rule {
        "FM-100" => "changed the home folder",
        "FM-101" => "changed files outside the extraction folder",
        "FM-102" => "tried to write outside the extraction folder",
        "FM-103" => "left or made a link pointing out of the extraction folder",
        "FM-104" => "started other programs",
        "FM-105" => "used the network (every name and address answers in the sink VM)",
        "FM-106" => "crashed",
        "FM-108" => "could not be checked completely",
        "FM-109" => "left notes",
        "FM-110" => "made calls only an escape attempt needs",
        "FM-111" => "made the guest kernel fault",
        "FM-112" => "opened sensitive files",
        "FM-113" => "did what it never does on harmless files of this type",
        "FM-114" if c.signal == "sandbox:android-missing" => {
            "was not handled as harmless files of its type always are"
        }
        "FM-114" => "was handled unlike harmless files of its type",
        _ => "did something",
    }
}

/// Findings from items: one per class, evidence the items (20 at most).
pub fn findings_of(
    tool: &str,
    subject: &str,
    items: &[String],
    classify: &dyn Fn(&str) -> Class,
    prefix: &str,
) -> Vec<Finding> {
    let mut by: BTreeMap<Class, Vec<String>> = BTreeMap::new();
    for i in items {
        by.entry(classify(i)).or_default().push(i.clone());
    }
    by.into_iter()
        .map(|(c, v)| Finding {
            signal: c.signal.into(),
            rule: c.rule.into(),
            severity: c.severity,
            tool: tool.into(),
            detail: format!(
                "{prefix}{subject} {}: {} item(s), e.g. {}",
                what(&c),
                v.len(),
                crate::safe(&v[0])
            ),
            evidence: v.into_iter().take(20).collect(),
        })
        .collect()
}

fn note(tool: &str, rule: &str, signal: &str, severity: Severity, detail: String) -> Finding {
    Finding {
        signal: signal.into(),
        rule: rule.into(),
        severity,
        tool: tool.into(),
        detail,
        evidence: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// the scripts' result files

/// At most `limit` bytes of a file the guest's data went into, as lines of printable ASCII.
pub fn read_lines(path: &Path, limit: u64) -> io::Result<Vec<String>> {
    let mut b = Vec::new();
    fs::File::open(path)?.take(limit).read_to_end(&mut b)?;
    Ok(String::from_utf8_lossy(&b)
        .lines()
        .map(|l| {
            l.chars()
                .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
                .collect::<String>()
        })
        .filter(|l| !l.is_empty())
        .take(100_000)
        .collect())
}

/// A status file: `key value` per line.
pub fn read_status(path: &Path) -> io::Result<BTreeMap<String, String>> {
    Ok(read_lines(path, 64 << 10)?
        .into_iter()
        .filter_map(|l| {
            let (k, v) = l.split_once(' ')?;
            Some((k.to_string(), v.trim().to_string()))
        })
        .collect())
}

const ITEMS_LIMIT: u64 = 4 << 20;

/// A Linux run's result (run-one.sh `RESULT_DIR`) as its program run and findings.
pub fn linux_result(
    dir: &Path,
    tool: &str,
    typ: &str,
    baselines: &Path,
) -> io::Result<(Run, Vec<Finding>)> {
    let st = read_status(&dir.join("status"))?;
    // what an analysis found is not behaviour: its items become findings of their own, with
    // the checked report (analysis.json) as their evidence
    let (analysis, new): (Vec<String>, Vec<String>) = read_lines(&dir.join("new"), ITEMS_LIMIT)?
        .into_iter()
        .partition(|i| is_analysis(tool) && analysis_item(i));
    let all = read_lines(&dir.join("items"), ITEMS_LIMIT)?;
    let num = |k: &str| st.get(k).and_then(|v| v.parse::<f64>().ok());
    let baseline = st.get("baseline").is_some_and(|v| v == "yes");
    let exit = st.get("program_exit").and_then(|v| v.parse::<i64>().ok());
    let other = if baseline {
        Default::default()
    } else {
        tool_baseline(baselines, tool)
    };
    let mut findings = if baseline {
        findings_of(tool, tool, &new, &linux_class, "in the VM, ")
    } else if !other.is_empty() {
        // no baseline for this type: what the program does on harmless files of any type
        let rest: Vec<String> = new
            .iter()
            .filter(|i| never(i) || !other.contains(*i))
            .cloned()
            .collect();
        let mut f = findings_of(tool, tool, &rest, &linux_class, "in the VM, ");
        // the analyses read the file with their own decoders; baseline.sh learns the viewers,
        // so only the items no baseline removes count for them, without a note
        if !is_analysis(tool) {
            f.push(note(
            tool,
            "FM-113",
            "sandbox:no-baseline",
            Severity::Info,
            format!(
                "no baseline for {tool} on {} files: compared with what {tool} does on harmless files of every other type ({} of {} item(s) explained; filia sandbox baseline with such files in its samples/ makes it exact)",
                crate::safe(typ),
                new.len() - rest.len(),
                new.len()
            ),
        ));
        }
        f
    } else {
        // without any baseline of the program every item is shown, also what it always does:
        // only the items no baseline removes make findings, the rest is a note
        let hard: Vec<String> = new.iter().filter(|i| never(i)).cloned().collect();
        let mut f = findings_of(tool, tool, &hard, &linux_class, "in the VM, ");
        // the analyses read the file with their own decoders; baseline.sh learns the viewers,
        // so only the items no baseline removes count for them, without a note
        if !is_analysis(tool) {
            f.push(note(
            tool,
            "FM-113",
            "sandbox:no-baseline",
            Severity::Info,
            format!(
                "no baseline for {tool} on {typ} files: {} item(s) not compared with harmless files (filia sandbox baseline)",
                new.len() - hard.len()
            ),
        ));
        }
        f
    };
    if is_analysis(tool) {
        findings.extend(analysis_findings(dir, tool, &analysis));
    }
    if exit == Some(137) {
        findings.push(note(
            tool,
            "FM-107",
            "sandbox:timeout",
            Severity::Medium,
            format!("{tool} was stopped at the time limit in the VM"),
        ));
    }
    let run = Run {
        tool: tool.into(),
        command: vec!["run-one.sh".into(), tool.into(), typ.into()],
        exit_code: exit,
        timed_out: exit == Some(137),
        disk_limit: false,
        out_of_memory: false,
        seconds: num("wall").unwrap_or(0.0),
        extracted: 0,
        syscalls: 0,
        output: format!(
            "{} item(s), {} new{} (sink {})",
            all.len(),
            new.len(),
            if baseline {
                format!(
                    ", {} explained by the baseline",
                    num("known").unwrap_or(0.0)
                )
            } else {
                ", no baseline".into()
            },
            st.get("sink").map_or("?", String::as_str)
        ),
    };
    let mut run = run;
    if tool == "audio" {
        let r = analysis_report(dir);
        match r.get("stream_count").and_then(serde_json::Value::as_f64) {
            Some(n) if n < 0.5 => run.output.push_str("; no audio stream in the video"),
            Some(n) => run
                .output
                .push_str(&format!("; {n} audio stream(s) analysed")),
            None => {}
        }
    }
    Ok((run, findings))
}

/// An item the analyses' report scripts add (wm-report.py, stego-report.py, audio-report.py).
fn analysis_item(item: &str) -> bool {
    ["watermark-", "steganalysis-", "audio-"]
        .iter()
        .any(|p| item.starts_with(p))
}

/// The checked report of an analysis (`analysis.json`), or null.
fn analysis_report(dir: &Path) -> serde_json::Value {
    let mut b = Vec::new();
    if fs::File::open(dir.join("analysis.json"))
        .and_then(|f| f.take(4 << 20).read_to_end(&mut b))
        .is_err()
    {
        return serde_json::Value::Null;
    }
    serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null)
}

/// A field of a report as escaped text, at most `n` characters.
fn text(v: &serde_json::Value, key: &str, n: usize) -> String {
    let s = match v.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(x)) => x.to_string(),
        _ => String::new(),
    };
    crate::safe(&s.chars().take(n).collect::<String>())
}

fn number(v: &serde_json::Value, key: &str) -> Option<f64> {
    v.get(key)
        .and_then(serde_json::Value::as_f64)
        .filter(|x| x.is_finite())
}

fn yes(v: &serde_json::Value, key: &str) -> bool {
    v.get(key).and_then(serde_json::Value::as_bool) == Some(true)
}

fn evidence_of(v: &serde_json::Value) -> Vec<String> {
    vec![crate::safe(&v.to_string())]
}

fn analysis_finding(
    tool: &str,
    rule: &str,
    signal: &str,
    severity: Severity,
    detail: String,
    evidence: Vec<String>,
) -> Finding {
    Finding {
        signal: signal.into(),
        rule: rule.into(),
        severity,
        tool: tool.into(),
        detail,
        evidence,
    }
}

/// LSB replacement estimated on at least this share of the samples (RS analysis), or the
/// chi-square attack this sure on the first tenth (sequential embedding): an LSB finding.
/// Provisional, like the analyser's own thresholds; published detectors reach about 1e-2 false
/// alarms on music, so never above low.
pub const LSB_RS_RATE: f64 = 0.3;
pub const LSB_CHI_P: f64 = 0.99;

/// The findings of an analysis run (`watermark`, `steganalysis`, `audio`) from its items and
/// its checked report: FM-115 watermark (info: presence is neutral information, the payload is
/// in the detail), FM-116 steganalysis (experimental, uncalibrated: at most low), FM-117
/// hidden data in the decoded audio, FM-118 tracking signals in the audio (privacy). A tool
/// that gave nothing usable back is FM-108; a detector's error a note.
pub fn analysis_findings(dir: &Path, tool: &str, items: &[String]) -> Vec<Finding> {
    use Severity::*;
    let r = analysis_report(dir);
    let mut f = Vec::new();
    if items.iter().any(|i| i.ends_with("-no-output")) {
        f.push(analysis_finding(
            tool,
            "FM-108",
            "sandbox:not-run",
            Medium,
            format!(
                "the {tool} analysis gave no output in the VM: the file was not analysed by it"
            ),
            Vec::new(),
        ));
    }
    let errors: Vec<String> = items
        .iter()
        .filter(|i| i.contains("-error") || i.contains("-unsupported"))
        .cloned()
        .collect();
    if !errors.is_empty() {
        f.push(analysis_finding(
            tool,
            "FM-109",
            "sandbox:analysis-error",
            Info,
            format!(
                "the {tool} analysis could not use every part on this file: {}",
                crate::safe(&errors.join(", "))
            ),
            errors.iter().take(20).map(|e| crate::safe(e)).collect(),
        ));
    }
    match tool {
        "watermark" => watermark_findings(tool, &r, &mut f),
        "steganalysis" => steganalysis_findings(tool, &r, &mut f),
        "audio" => audio_findings(tool, &r, &mut f),
        _ => {}
    }
    f
}

fn watermark_findings(tool: &str, r: &serde_json::Value, f: &mut Vec<Finding>) {
    for d in r
        .get("detectors")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(64)
        .filter(|d| text(d, "status", 16) == "detected")
    {
        let bits = text(d, "bits", 1100);
        let payload: Vec<String> = d
            .get("payload")
            .and_then(serde_json::Value::as_object)
            .map(|m| {
                m.iter()
                    .take(4)
                    .map(|(k, v)| {
                        crate::safe(&format!(
                            "{}: {}",
                            k.chars().take(24).collect::<String>(),
                            v.as_str()
                                .unwrap_or("")
                                .chars()
                                .take(200)
                                .collect::<String>()
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        f.push(analysis_finding(
            tool,
            "FM-115",
            "sandbox:watermark",
            Severity::Info,
            format!(
                "watermark detected by {} ({}): {}{}{}",
                text(d, "id", 64),
                text(d, "tool", 64),
                text(d, "rating", 160),
                if bits.is_empty() {
                    String::new()
                } else {
                    format!("; payload bits ({}): {bits}", bits.len())
                },
                if payload.is_empty() {
                    String::new()
                } else {
                    format!("; {}", payload.join("; "))
                }
            ),
            evidence_of(d),
        ));
    }
}

fn steganalysis_findings(tool: &str, r: &serde_json::Value, f: &mut Vec<Finding>) {
    let shown = |x: Option<f64>| x.map_or("-".to_string(), |x| format!("{x:.3}"));
    for m in r
        .get("models")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(16)
        .filter(|m| text(m, "status", 16) == "scored")
    {
        let local = number(m, "s_local");
        let guess = text(m, "method", 32);
        f.push(analysis_finding(
            tool,
            "FM-116",
            "sandbox:steganalysis",
            // uncalibrated: a score is never more than low (opt-in model, AGENTS rule 3)
            if local.is_some_and(|x| x > 0.0) {
                Severity::Low
            } else {
                Severity::Info
            },
            format!(
                "steganalysis model {} (experimental, uncalibrated; raw scores, no threshold): S_spread {}, S_local {}, max p_stego {}, method guess {}; statistical traces typical of steganography if high, never proof of a hidden message",
                text(m, "id", 64),
                shown(number(m, "s_spread")),
                shown(local),
                shown(number(m, "p_stego_max")),
                if guess.is_empty() { "-" } else { guess.as_str() }
            ),
            evidence_of(m),
        ));
    }
}

fn audio_findings(tool: &str, r: &serde_json::Value, f: &mut Vec<Finding>) {
    // the checked report: one entry per audio file or audio stream of a video
    let streams: Vec<&serde_json::Value> =
        match r.get("streams").and_then(serde_json::Value::as_array) {
            Some(v) => v.iter().take(16).collect(),
            None if r.is_object() => vec![r],
            None => Vec::new(),
        };
    for s in streams {
        audio_stream_findings(tool, s, f);
    }
}

/// "audio stream 1 (aac, eng, SoundHandler): " for a stream of a video, "" for an audio file.
fn stream_label(s: &serde_json::Value) -> String {
    let Some(st) = s.get("stream").filter(|v| v.is_object()) else {
        return String::new();
    };
    let mut parts = vec![{
        let c = text(st, "codec", 32);
        if c.is_empty() { "?".to_string() } else { c }
    }];
    for k in ["language", "handler"] {
        let v = text(st, k, 60);
        if !v.is_empty() {
            parts.push(v);
        }
    }
    let d = text(st, "duration", 16);
    if !d.is_empty() && d != "N/A" {
        parts.push(format!("{d} s"));
    }
    format!(
        "audio stream {} ({}): ",
        text(st, "index", 8),
        parts.join(", ")
    )
}

fn audio_stream_findings(tool: &str, r: &serde_json::Value, f: &mut Vec<Finding>) {
    use Severity::*;
    let ev = evidence_of(r);
    let at = stream_label(r);
    if let Some(d) = r.get("deepsound").filter(|d| d.is_object()) {
        f.push(analysis_finding(
            tool,
            "FM-117",
            "sandbox:audio-deepsound",
            Medium,
            format!(
                "{at}a DeepSound-format payload in the decoded samples: {}, {} file(s){}",
                if yes(d, "encrypted") {
                    "encrypted"
                } else {
                    "not encrypted"
                },
                number(d, "file_count").unwrap_or(0.0),
                if yes(d, "damaged") { ", damaged" } else { "" }
            ),
            ev.clone(),
        ));
    }
    for (k, ch) in r
        .get("lsb")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .take(8)
        .enumerate()
    {
        let rs = number(ch, "rs_rate").unwrap_or(0.0);
        let chi = number(ch, "chi_p_head").unwrap_or(0.0);
        if yes(ch, "informative") && (rs >= LSB_RS_RATE || chi >= LSB_CHI_P) {
            f.push(analysis_finding(
                tool,
                "FM-117",
                "sandbox:audio-lsb",
                Low,
                format!(
                    "{at}the lowest bit of channel {k} looks replaced: RS estimate {rs:.2} of the samples, chi-square {chi:.3} on the first tenth (provisional thresholds; music gives about 1 in 100 false alarms)"
                ),
                ev.clone(),
            ));
        }
    }
    if let Some(e) = r.get("echo").filter(|e| yes(e, "echo_like")) {
        f.push(analysis_finding(
            tool,
            "FM-117",
            "sandbox:audio-echo",
            Info,
            format!(
                "{at}a cepstral peak at {:.2} ms (z {:.1}) as echo hiding adds; reverberant music does too",
                number(e, "peak_ms").unwrap_or(0.0),
                number(e, "z").unwrap_or(0.0)
            ),
            ev.clone(),
        ));
    }
    if let Some(b) = r.get("beacons").filter(|b| b.is_object()) {
        let carriers = b
            .get("carriers")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        if carriers > 0 || yes(b, "fsk") {
            f.push(analysis_finding(
                tool,
                "FM-118",
                "sandbox:audio-beacon",
                Low,
                format!(
                    "{at}near-ultrasonic signal (17.5-22 kHz): {carriers} carrier(s){}; such beacons can identify the device or the receiver of the file (privacy)",
                    if yes(b, "fsk") { ", an FSK pattern" } else { "" }
                ),
                ev.clone(),
            ));
        }
        if yes(b, "infrasonic") {
            f.push(analysis_finding(
                tool,
                "FM-118",
                "sandbox:audio-infrasonic",
                Info,
                format!(
                    "{at}{:.1} % of the energy below 20 Hz (an infrasonic marker, or rumble)",
                    number(b, "infrasonic_share").unwrap_or(0.0) * 100.0
                ),
                ev,
            ));
        }
    }
}

/// The spectrograms of an audio run (`spectrogram-N.lvl` in its result folder: `FSPG`, width,
/// height, one level byte per pixel, as `filia-audio-analyze --levels` writes them in the VM),
/// drawn here as PNG: only raw numbers leave the guest, never an image file (PIXEL-STAGE: what
/// crosses back is checked numbers). A file of the wrong size or dimensions is left out. Each
/// picture is labelled from the checked report (`analysis.json`: the stream whose
/// `"spectrogram"` is N, its description and sample rate; an audio file: "audio").
pub fn spectrograms(dir: &Path) -> Vec<filia_core::SandboxArtifact> {
    let report = analysis_report(dir);
    let streams: Vec<&serde_json::Value> =
        match report.get("streams").and_then(serde_json::Value::as_array) {
            Some(v) => v.iter().take(16).collect(),
            None if report.is_object() => vec![&report],
            None => Vec::new(),
        };
    let mut out = Vec::new();
    for n in 0..16u64 {
        let p = dir.join(format!("spectrogram-{n}.lvl"));
        let mut b = Vec::new();
        if fs::File::open(&p)
            .and_then(|f| f.take(1 << 20).read_to_end(&mut b))
            .is_err()
        {
            continue;
        }
        let Some(png) = spectrogram_png(&b) else {
            continue;
        };
        // the stream that names this picture; an audio file (no stream list): the one report
        let s = streams
            .iter()
            .find(|s| number(s, "spectrogram") == Some(n as f64))
            .or_else(|| {
                (streams.len() == 1 && report.get("streams").is_none()).then(|| &streams[0])
            })
            .copied();
        let (label, rate, ms) = match s {
            Some(s) => {
                let l = stream_label(s);
                let l = l.trim_end_matches(": ");
                (
                    if l.is_empty() {
                        "audio".to_string()
                    } else {
                        l.to_string()
                    },
                    number(s, "rate")
                        .filter(|r| *r > 0.0 && *r <= 10_000_000.0)
                        .map_or(0, |r| r as u64),
                    number(s, "seconds")
                        .filter(|x| *x > 0.0 && *x <= 1e9)
                        .map_or(0, |x| (x * 1000.0) as u64),
                )
            }
            None => (format!("audio stream #{n}"), 0, 0),
        };
        out.push(filia_core::SandboxArtifact::png(
            format!("audio-spectrogram-{n}.png"),
            label,
            rate,
            ms,
            png,
        ));
    }
    out
}

/// A levels file as PNG (black → blue → red → yellow → white, as filia-audio draws it), at
/// most 1600 × 1024 pixels.
pub fn spectrogram_png(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 12 || &b[..4] != b"FSPG" {
        return None;
    }
    let w = u32::from_le_bytes(b[4..8].try_into().ok()?) as usize;
    let h = u32::from_le_bytes(b[8..12].try_into().ok()?) as usize;
    if w == 0 || h == 0 || w > 1600 || h > 1024 || b.len() != 12 + w * h {
        return None;
    }
    let stops: [(f32, [f32; 3]); 5] = [
        (0.0, [0.0, 0.0, 0.0]),
        (0.25, [0.0, 0.0, 0.6]),
        (0.5, [0.8, 0.0, 0.2]),
        (0.75, [1.0, 0.8, 0.0]),
        (1.0, [1.0, 1.0, 1.0]),
    ];
    let colour = |v: u8| -> [u8; 3] {
        let v = f32::from(v) / 255.0;
        for s in stops.windows(2) {
            let ((a, ca), (z, cz)) = (s[0], s[1]);
            if v <= z {
                let t = (v - a) / (z - a);
                return [0, 1, 2].map(|i| ((ca[i] + t * (cz[i] - ca[i])) * 255.0) as u8);
            }
        }
        [255, 255, 255]
    };
    // an indexed PNG: the 256 levels are the palette, one byte per pixel (the same picture as
    // RGB, a third of the size)
    let palette: Vec<u8> = (0..=255u8).flat_map(colour).collect();
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w as u32, h as u32);
        enc.set_color(png::ColorType::Indexed);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_palette(palette);
        enc.set_compression(png::Compression::High);
        let mut wr = enc.write_header().ok()?;
        wr.write_image_data(&b[12..]).ok()?;
    }
    Some(out)
}

/// The union of a program's baselines over every type (`TOOL-*.items` in the baseline folder):
/// the fallback for a type without one of its own.
pub fn tool_baseline(baselines: &Path, tool: &str) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    let prefix = format!("{tool}-");
    for e in fs::read_dir(baselines).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(&prefix) && name.ends_with(".items") {
            set.extend(read_lines(&e.path(), ITEMS_LIMIT).unwrap_or_default());
        }
    }
    set
}

/// The Linux baseline folder the runs use: `[sandbox]`'s, else `IMAGE.baseline`.
pub fn baseline_dir(opts: &VmOptions) -> PathBuf {
    opts.baseline
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.baseline", opts.linux.dir.display())))
}

/// An Android run's result (android-run.sh OUT) as its program run and findings.
pub fn android_result(dir: &Path, seconds: f64, deviated: bool) -> io::Result<(Run, Vec<Finding>)> {
    let st = read_status(&dir.join("status"))?;
    let new = read_lines(&dir.join("new"), ITEMS_LIMIT)?;
    let missing = read_lines(&dir.join("missing"), ITEMS_LIMIT)?;
    let typ = st.get("type").cloned().unwrap_or_default();
    let baseline = st.get("baseline").is_some_and(|v| v == "yes");
    let tool = "android";
    let mut findings = Vec::new();
    if baseline {
        findings.extend(findings_of(
            tool,
            "the file",
            &new,
            &|i| android_class(i, false),
            "on the phone, ",
        ));
        findings.extend(findings_of(
            tool,
            "the file",
            &missing,
            &|i| android_class(i, true),
            "on the phone, ",
        ));
    } else {
        let hard: Vec<String> = new.iter().filter(|i| android_never(i)).cloned().collect();
        findings.extend(findings_of(
            tool,
            "the file",
            &hard,
            &|i| android_class(i, false),
            "on the phone, ",
        ));
        findings.push(note(
            tool,
            "FM-113",
            "sandbox:no-baseline",
            Severity::Info,
            format!(
                "no Android baseline for {} files on this snapshot: {} item(s) not compared (filia sandbox baseline --android)",
                crate::safe(&typ),
                new.len() - hard.len()
            ),
        ));
    }
    let run = Run {
        tool: tool.into(),
        command: vec!["android-run.sh".into(), typ.clone()],
        exit_code: Some(if deviated { 3 } else { 0 }),
        timed_out: false,
        disk_limit: false,
        out_of_memory: false,
        seconds,
        extracted: 0,
        syscalls: 0,
        output: format!(
            "{} item(s), {} new, {} missing, {} background; snapshot {}",
            st.get("items").map_or("?", String::as_str),
            new.len(),
            missing.len(),
            st.get("background").map_or("?", String::as_str),
            crate::safe(st.get("snapshot").map_or("?", String::as_str))
        ),
    };
    Ok((run, findings))
}

// ---------------------------------------------------------------------------------------------
// running the scripts

/// The scripts' child processes alive now, and the sinks this process started, for
/// [`stop_live`].
static LIVE: Mutex<Vec<u32>> = Mutex::new(Vec::new());
static SINKS: Mutex<Vec<SinkSpec>> = Mutex::new(Vec::new());
/// The work folders of batches in progress (removed by [`stop_live`]: an interrupt handler
/// ends the process without running destructors).
static WORK: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// Set by [`stop_live`]: no batch starts another run.
static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn stopping() -> bool {
    STOPPING.load(std::sync::atomic::Ordering::SeqCst)
}

/// The environment a script gets: only what it needs from the caller (no `LIMITS`, `NET`,
/// `HARDEN`, `KEEP`, `IMG` … from the caller's shell), a fixed PATH.
pub fn clean_env(cmd: &mut Command) {
    cmd.env_clear();
    for k in [
        "HOME",
        "USER",
        "LOGNAME",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "TMPDIR",
    ] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin");
    cmd.env("LC_ALL", "C");
}

/// A script run in the background of a batch: TERM when this process ends.
fn script_cmd(script: &Path) -> Command {
    let mut c = Command::new("setpriv");
    c.args(["--pdeathsig", "TERM", "--"]).arg(script);
    clean_env(&mut c);
    c
}

/// Sends TERM to every script this process runs (the scripts stop their VMs and remove their
/// folders), and stops the sinks it started. For an interrupt handler.
pub fn stop_live() -> usize {
    STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
    let pids: Vec<u32> = LIVE.lock().map(|l| l.clone()).unwrap_or_default();
    for p in &pids {
        term(*p);
    }
    // the scripts' traps stop their VMs and remove their folders; then their sink is idle
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(30) && LIVE.lock().is_ok_and(|l| !l.is_empty()) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let work: Vec<PathBuf> = WORK
        .lock()
        .map(|mut w| std::mem::take(&mut *w))
        .unwrap_or_default();
    for w in &work {
        // a job thread may be removing its own run folder in it at the same moment
        for _ in 0..20 {
            if fs::remove_dir_all(w).is_ok() || !w.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let sinks: Vec<SinkSpec> = SINKS
        .lock()
        .map(|mut s| std::mem::take(&mut *s))
        .unwrap_or_default();
    for s in &sinks {
        s.stop();
    }
    pids.len()
}

/// SIGTERM to a process (the shell's built-in `kill`: no `unsafe`, no procps needed).
fn term(pid: u32) {
    let _ = Command::new("/bin/sh")
        .args(["-c", "kill -TERM \"$1\"", "filia-term", &pid.to_string()])
        .stderr(Stdio::null())
        .status();
}

/// Runs `cmd` with its output in `log`, ended (TERM) after `limit`; the exit status.
fn run_logged(mut cmd: Command, log: &Path, limit: Duration) -> io::Result<ExitStatus> {
    let out = fs::File::create(log)?;
    cmd.stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out);
    if stopping() {
        return Err(io::Error::other("interrupted"));
    }
    let mut child = cmd.spawn()?;
    let pid = child.id();
    if let Ok(mut l) = LIVE.lock() {
        l.push(pid);
    }
    let t = Instant::now();
    let mut termed = false;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if !termed && t.elapsed() > limit {
            // the script's own limits failed: TERM, its trap stops the VM
            term(pid);
            termed = true;
        } else if termed && t.elapsed() > limit + Duration::from_secs(60) {
            // and its trap did not end it: KILL (its VMs get TERM from their pdeathsig)
            let _ = child.kill();
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    if let Ok(mut l) = LIVE.lock() {
        l.retain(|p| *p != pid);
    }
    Ok(status)
}

/// The last lines of a script's log, for a message (escaped).
fn tail(log: &Path) -> String {
    let lines = read_lines(log, 1 << 20).unwrap_or_default();
    let n = lines.len();
    crate::safe(&lines[n.saturating_sub(3)..].join(" | "))
}

/// A sink VM pool (vm/sink-pool.sh) started by this process.
#[derive(Debug, Clone)]
struct SinkSpec {
    script: PathBuf,
    env: Vec<(String, String)>,
}

impl SinkSpec {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.script);
        clean_env(&mut c);
        c.args(args).envs(self.env.iter().map(|(k, v)| (k, v)));
        c.stdin(Stdio::null());
        c
    }

    fn alive(&self) -> bool {
        self.cmd(&["status"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Starts it unless it runs; `Ok(true)` if this process started it.
    fn ensure(&self, slots: u64) -> Result<bool, String> {
        if self.alive() {
            return Ok(false);
        }
        let o = self
            .cmd(&["start", &slots.to_string()])
            .output()
            .map_err(|e| format!("cannot start the sink VM: {e}"))?;
        if !o.status.success() {
            let text = String::from_utf8_lossy(&o.stderr);
            return Err(format!(
                "the sink VM did not start: {}",
                crate::safe(text.lines().last().unwrap_or(""))
            ));
        }
        if let Ok(mut s) = SINKS.lock() {
            s.push(self.clone());
        }
        Ok(true)
    }

    /// Stops it unless a run of another process uses it now (`stop-idle`).
    fn stop(&self) {
        let _ = self
            .cmd(&["stop-idle"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn linux_sink(opts: &VmOptions) -> SinkSpec {
    SinkSpec {
        script: opts.script("vm/sink-pool.sh"),
        env: vec![
            ("IMG".into(), opts.linux.dir.display().to_string()),
            ("VERSION".into(), opts.linux.version.clone()),
        ],
    }
}

fn android_sink(opts: &VmOptions) -> SinkSpec {
    let tmp = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/tmp".into());
    let uid = crate::scripts::my_uid().unwrap_or(0);
    SinkSpec {
        script: opts.script("vm/sink-pool.sh"),
        env: vec![
            ("IMG".into(), opts.linux.dir.display().to_string()),
            ("VERSION".into(), opts.linux.version.clone()),
            (
                "FILIA_SINK_DIR".into(),
                tmp.join(format!("filia-sink-android-{uid}"))
                    .display()
                    .to_string(),
            ),
            ("SINK_UIDSLOT".into(), ANDROID_SINK_SLOT.to_string()),
            ("SINK_SAMPLE_IPS".into(), "192.168.144.2".into()),
        ],
    }
}

fn env_of<'a>(s: &'a SinkSpec, k: &str) -> &'a str {
    s.env
        .iter()
        .find(|(a, _)| a == k)
        .map_or("", |(_, v)| v.as_str())
}

/// The result of one job: its run, findings and pictures.
enum JobResult {
    Done(Run, Vec<Finding>, Vec<filia_core::SandboxArtifact>),
    Failed(String),
}

fn run_linux(
    job: &Job,
    path: &Path,
    slot: u32,
    dir: &Path,
    opts: &VmOptions,
    warm: Option<&Path>,
) -> JobResult {
    let mut c = script_cmd(&opts.script("vm/run-one.sh"));
    c.arg(path).arg(&job.tool).arg(&job.typ);
    if let Some(w) = warm {
        c.env("FILIA_WARM_DIR", w);
    }
    c.env("IMG", &opts.linux.dir)
        .env("VERSION", &opts.linux.version)
        .env("UIDSLOT", slot.to_string())
        .env(
            "TIMEOUT",
            tool_timeout(&job.tool, opts.timeout)
                .as_secs()
                .max(1)
                .to_string(),
        )
        .env("RESULT_DIR", dir)
        .env("BASELINE", baseline_dir(opts));
    if matches!(job.tool.as_str(), "watermark" | "steganalysis")
        && let Some(m) = &opts.models
    {
        c.env("MODELS", m);
    }
    let log = dir.join("log");
    // the guest's own limit + 60 s for QEMU, the sink and the reports
    let limit = tool_timeout(&job.tool, opts.timeout) + Duration::from_secs(600);
    match run_logged(c, &log, limit) {
        Err(e) => JobResult::Failed(format!("cannot run run-one.sh: {e}")),
        Ok(s) if !s.success() => JobResult::Failed(format!(
            "run-one.sh ended with {}: {}",
            s.code()
                .map_or("a signal".to_string(), |c| format!("exit {c}")),
            tail(&log)
        )),
        Ok(_) => match linux_result(dir, &job.tool, &job.typ, &baseline_dir(opts)) {
            Ok((run, f)) => JobResult::Done(
                run,
                f,
                if job.tool == "audio" {
                    spectrograms(dir)
                } else {
                    Vec::new()
                },
            ),
            Err(e) => JobResult::Failed(format!("run-one.sh left no result: {e}")),
        },
    }
}

fn run_android(path: &Path, dir: &Path, opts: &VmOptions, sink: &SinkSpec, lane: u32) -> JobResult {
    let Some(a) = &opts.android else {
        return JobResult::Failed("no Android sub-bundle".into());
    };
    let out = dir.join("out");
    let mut c = script_cmd(&opts.script("android-spike/android-run.sh"));
    c.arg(path).arg(&out);
    let pool = env_of(sink, "FILIA_SINK_DIR");
    c.env("FILIA_ANDROID", &a.dir)
        .env("FILIA_ANDROID_VB", &opts.ram)
        .env("ANDROID_BASELINE", opts.data.join("android-baseline"))
        .env("NET", "sink")
        .env("MOBILE", "1")
        .env("FILIA_SINK_DIR", pool)
        .env(
            "SINK_SOCK",
            Path::new(pool).join(format!("sock/slot{lane}.sock")),
        )
        .env("SINK_SLOT", lane.to_string())
        .env("SLOT", (ANDROID_SLOT + lane).to_string())
        .envs(
            opts.android_short_quiet
                .then_some([("SETTLE_STEP", "0.25"), ("SETTLE_SAME", "3")])
                .into_iter()
                .flatten(),
        )
        .env("RUN_LIMIT", (opts.timeout.as_secs() + 600).to_string());
    // the first phone keeps own-qemu.sh's run folder ($VB/run); the others one of their own
    // beside it in the RAM folder (android-env.sh: VB = RAM/android-VERSION)
    if lane > 0 {
        c.env(
            "RUN",
            opts.ram
                .join(format!("android-{}", a.version))
                .join(format!("run{lane}")),
        );
    }
    let log = dir.join("log");
    let t = Instant::now();
    match run_logged(c, &log, opts.timeout + Duration::from_secs(1200)) {
        Err(e) => JobResult::Failed(format!("cannot run android-run.sh: {e}")),
        Ok(s) if s.code() == Some(0) || s.code() == Some(3) => {
            match android_result(&out, t.elapsed().as_secs_f64(), s.code() == Some(3)) {
                Ok((run, f)) => JobResult::Done(run, f, Vec::new()),
                Err(e) => JobResult::Failed(format!("android-run.sh left no result: {e}")),
            }
        }
        Ok(s) => JobResult::Failed(format!(
            "android-run.sh ended with {}: {}",
            s.code()
                .map_or("a signal".to_string(), |c| format!("exit {c}")),
            tail(&log)
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// the batch

/// What the host gives the VMs of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub mem_mib: u64,
    pub cpus: u64,
    /// Runs at a time at most (0: no cap besides RAM and CPUs).
    pub runs: usize,
    /// Phones at a time at most (at least 1).
    pub phones: usize,
}

/// MemAvailable in MiB.
pub fn mem_available_mib() -> Option<u64> {
    let t = fs::read_to_string("/proc/meminfo").ok()?;
    let kib: u64 = t
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    Some(kib / 1024)
}

impl Budget {
    /// RAM: `mem_mib` or MemAvailable − 3 GiB; CPUs: all but one.
    pub fn of_host(mem_mib: Option<u64>, runs: usize) -> Self {
        let cpus = std::thread::available_parallelism().map_or(2, |n| n.get()) as u64;
        Budget {
            mem_mib: mem_mib
                .unwrap_or_else(|| mem_available_mib().unwrap_or(4096).saturating_sub(3072)),
            cpus: cpus.saturating_sub(1).max(1),
            runs,
            phones: 1,
        }
    }

    /// Phones at a time: `want`, or with 0 as many as fit in half the RAM and half the CPUs
    /// (the other half stays for the Linux runs), at most [`MAX_PHONES`], at least 1.
    /// hp-dl380-g9 (19 CPUs, ~18 GiB for VMs): 2.
    pub fn with_phones(mut self, want: usize) -> Self {
        self.phones = if want > 0 {
            want
        } else {
            ((self.mem_mib / 2 / ANDROID_MEM_MIB) as usize)
                .min((self.cpus / 2 / 4) as usize)
                .min(MAX_PHONES)
        }
        .max(1);
        self
    }
}

/// The scheduler's state: what runs, and whether one more job fits.
#[derive(Debug, Default)]
pub struct Load {
    pub mem: u64,
    pub cpus: u64,
    pub runs: usize,
    pub android: usize,
}

impl Load {
    /// Whether `job` may start now: RAM, CPUs and the run cap; one Android run at a time.
    /// With nothing running a job always starts (a budget smaller than one job runs one at a
    /// time).
    pub fn fits(&self, job: &Job, b: &Budget) -> bool {
        if self.runs == 0 {
            return true;
        }
        if self.phone_limited(job, b) {
            return false;
        }
        self.mem + job.mem_mib() <= b.mem_mib
            && self.cpus + job.cpus() <= b.cpus
            && (b.runs == 0 || self.runs < b.runs)
    }

    /// Whether `job` is a phone run that waits only because `b.phones` phones already run.
    pub fn phone_limited(&self, job: &Job, b: &Budget) -> bool {
        job.guest == Guest::Android && self.android >= b.phones
    }

    fn add(&mut self, job: &Job, sign: bool) {
        if sign {
            self.mem += job.mem_mib();
            self.cpus += job.cpus();
            self.runs += 1;
            self.android += usize::from(job.guest == Guest::Android);
        } else {
            self.mem -= job.mem_mib();
            self.cpus -= job.cpus();
            self.runs -= 1;
            self.android -= usize::from(job.guest == Guest::Android);
        }
    }
}

/// The order jobs start in: the queue's order, the first that fits (no head-of-line
/// blocking), unless the head was passed over `AGING` times: then it waits for room.
pub const AGING: u32 = 8;

/// Picks the next job to start from `queue` (indices into `jobs`), or `None`.
pub fn pick(
    queue: &VecDeque<usize>,
    jobs: &[Job],
    load: &Load,
    b: &Budget,
    head_skips: u32,
) -> Option<usize> {
    let head = *queue.front()?;
    if load.fits(&jobs[head], b) {
        return Some(0);
    }
    // a phone run that waits only for a phone to end gains nothing from holding back the rest
    // (the aging is for jobs that need RAM or CPUs to become free)
    if head_skips >= AGING && !load.phone_limited(&jobs[head], b) {
        return None;
    }
    queue.iter().position(|&j| load.fits(&jobs[j], b))
}

/// Opens every file in `paths` in the VM sandbox; `done` is called once per file as its last
/// run ends. No job is started after `deadline`; files of which no job started get no
/// [`Outcome`].
pub fn run_until(
    paths: &[PathBuf],
    opts: &VmOptions,
    deadline: Option<Instant>,
    done: &(dyn Fn(&Outcome) + Sync),
) -> Vec<Outcome> {
    let planned = plan(paths, opts);
    let jobs: Vec<Job> = planned.iter().flat_map(|(j, _)| j.clone()).collect();
    let mut outcomes = Vec::new();
    if jobs.is_empty() {
        return outcomes;
    }
    let mut budget = Budget::of_host(opts.mem_mib, opts.parallel).with_phones(opts.phones);
    let linux_runs = jobs.iter().filter(|j| j.guest == Guest::Linux).count() as u64;
    let any_android = jobs.iter().any(|j| j.guest == Guest::Android);
    let slots = linux_runs
        .min(budget.cpus)
        .min(if budget.runs > 0 {
            budget.runs as u64
        } else {
            20
        })
        .clamp(1, 20);
    // the sinks: the Linux runs' shared one (started unless one runs) and the Android runs'
    let lsink = linux_sink(opts);
    let asink = android_sink(opts);
    let mut errors_all: Vec<String> = Vec::new();
    let mut started: Vec<&SinkSpec> = Vec::new();
    if linux_runs > 0 {
        match lsink.ensure(slots) {
            Ok(true) => started.push(&lsink),
            Ok(false) => {}
            // run-one.sh then gives every run a sink VM of its own
            Err(e) => errors_all.push(e),
        }
        budget.mem_mib = budget.mem_mib.saturating_sub(sink_mem_mib(slots));
    }
    let mut android_ok = true;
    if any_android {
        match asink.ensure(budget.phones as u64) {
            Ok(true) => started.push(&asink),
            Ok(false) => {}
            Err(e) => {
                errors_all.push(format!("Android: {e}"));
                android_ok = false;
            }
        }
        budget.mem_mib = budget
            .mem_mib
            .saturating_sub(sink_mem_mib(budget.phones as u64));
    }
    // (run-one.sh's own folders are "filia-vm.*")
    let work = match tempfile::Builder::new()
        .prefix("filia-batch.")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
    {
        Ok(w) => {
            if let Ok(mut l) = WORK.lock() {
                l.push(w.path().to_path_buf());
            }
            w
        }
        Err(e) => {
            for s in &started {
                s.stop();
            }
            return paths
                .iter()
                .enumerate()
                .map(|(i, p)| Outcome {
                    index: i,
                    path: p.clone(),
                    report: None,
                    errors: vec![format!("cannot make a work folder: {e}")],
                })
                .collect();
        }
    };

    // per file: jobs left, results so far (and what the phone could not do)
    struct FileState {
        left: usize,
        started: usize,
        runs: Vec<Run>,
        artifacts: Vec<filia_core::SandboxArtifact>,
        findings: Vec<Finding>,
        errors: Vec<String>,
        emitted: bool,
    }
    let mut files: Vec<FileState> = planned
        .iter()
        .map(|(j, _)| FileState {
            left: j.len(),
            started: 0,
            runs: Vec::new(),
            artifacts: Vec::new(),
            findings: Vec::new(),
            errors: Vec::new(),
            emitted: false,
        })
        .collect();
    if let Some(why) = &opts.android_problem {
        for (i, p) in paths.iter().enumerate() {
            if android_opens(p) {
                files[i].findings.push(note(
                    "android",
                    "FM-108",
                    "sandbox:not-run",
                    Severity::Medium,
                    format!(
                        "not opened on the phone (Android is selected): {}",
                        crate::safe(why)
                    ),
                ));
            }
        }
    }
    let report_of = |i: usize, st: &FileState| -> Outcome {
        let report = (!st.runs.is_empty()).then(|| Report {
            file: paths[i].clone(),
            kind: planned[i].1.name().into(),
            engine: "vm".into(),
            runtime: Some("KVM, jailed QEMU".into()),
            image: opts.describe(),
            runs: st.runs.clone(),
            findings: st.findings.clone(),
            artifacts: st.artifacts.clone(),
        });
        Outcome {
            index: i,
            path: paths[i].clone(),
            report,
            errors: st.errors.clone(),
        }
    };

    // the warm-up: one snapshot per guest memory size the batch's Linux runs need, taken now,
    // in parallel, in the batch's own work folder (a failed one: those runs boot as before)
    let warm: Option<Mutex<WarmState>> = opts.warmup.enabled.then(|| {
        let root = work.path().join("warm");
        let mut per_mem: BTreeMap<u64, usize> = BTreeMap::new();
        for j in jobs
            .iter()
            .filter(|j| j.guest == Guest::Linux && warm_capable(&j.tool))
        {
            *per_mem.entry(guest_mem_mib(&j.tool)).or_default() += 1;
        }
        // a warm-up costs ~5 s before the first run and saves ~0.6 s per run (measured): only
        // for memory sizes with enough runs in the batch
        let mems: Vec<u64> = per_mem
            .into_iter()
            .filter(|&(_, n)| n >= WARM_MIN_RUNS)
            .map(|(m, _)| m)
            .collect();
        let mut st = WarmState::default();
        if mems.is_empty() || fs::create_dir(&root).is_err() {
            return Mutex::new(st);
        }
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        let done: Vec<(u64, Result<PathBuf, String>)> = std::thread::scope(|ws| {
            let hs: Vec<_> = mems
                .iter()
                .enumerate()
                .map(|(i, &m)| {
                    let root = &root;
                    (m, ws.spawn(move || warm_up(opts, root, 0, m, WARM_SLOT_BASE + i as u32)))
                })
                .collect();
            hs.into_iter()
                .map(|(m, h)| (m, h.join().unwrap_or_else(|_| Err("warm-up panicked".into()))))
                .collect()
        });
        for (m, r) in done {
            match r {
                Ok(g) => {
                    st.current.insert(m, g);
                }
                Err(e) => eprintln!("filia: warm-up of the Linux VMs ({m} MiB) failed, those runs boot as before: {}", crate::safe(&e)),
            }
        }
        st.generation = 1;
        Mutex::new(st)
    });
    let warm_root = work.path().join("warm");
    let mut queue: VecDeque<usize> = (0..jobs.len()).collect();
    let mut free_slots: Vec<u32> = (LINUX_SLOT_BASE..WARM_SLOT_BASE).rev().collect();
    // the phones' lanes: uid slot 40 + n, sink slot n, run folder run/run<n>
    let mut free_lanes: Vec<u32> = (0..budget.phones as u32).rev().collect();
    let mut load = Load::default();
    let (tx, rx) = std::sync::mpsc::channel::<(usize, u32, JobResult)>();
    let mut head_skips = 0u32;
    let mut n = 0usize;
    std::thread::scope(|s| {
        loop {
            while !stopping() && deadline.is_none_or(|d| Instant::now() < d) {
                let Some(k) = pick(&queue, &jobs, &load, &budget, head_skips) else {
                    break;
                };
                // the reservation is below the cap: the host must really have the cap free now
                // (plus 1 GiB), unless nothing runs (then the job always starts)
                if load.runs > 0
                    && opts.mem_mib.is_none()
                    && mem_available_mib().is_some_and(|a| a < jobs[queue[k]].cap_mib() + 1024)
                {
                    break;
                }
                let head_waits_for_a_phone = queue
                    .front()
                    .is_some_and(|&h| load.phone_limited(&jobs[h], &budget));
                head_skips = if k == 0 {
                    0
                } else if head_waits_for_a_phone {
                    head_skips
                } else {
                    head_skips + 1
                };
                let j = queue.remove(k).expect("picked from the queue");
                let job = &jobs[j];
                load.add(job, true);
                files[job.file].started += 1;
                n += 1;
                let dir = work.path().join(format!("j{n}"));
                let slot = if job.guest == Guest::Linux {
                    free_slots.pop().unwrap_or(LINUX_SLOT_BASE)
                } else {
                    free_lanes.pop().unwrap_or(0)
                };
                // this run's warm-up (and a new one after `every` runs of its memory size)
                let mut warm_dir = None;
                if job.guest == Guest::Linux
                    && warm_capable(&job.tool)
                    && let Some(w) = &warm
                    && let Ok(mut st) = w.lock()
                {
                    let mem = guest_mem_mib(&job.tool);
                    warm_dir = st.current.get(&mem).cloned();
                    let every = opts.warmup.every;
                    let runs = {
                        let r = st.runs.entry(mem).or_default();
                        *r += 1;
                        *r
                    };
                    if warm_dir.is_some()
                        && every > 0
                        && runs >= every
                        && !st.warming.contains(&mem)
                    {
                        st.runs.insert(mem, 0);
                        st.warming.insert(mem);
                        let generation = st.generation;
                        st.generation += 1;
                        let (warm, root) = (&warm, &warm_root);
                        s.spawn(move || {
                            let slot = WARM_SLOT_BASE + 5 + (generation % 5) as u32;
                            let r = warm_up(opts, root, generation, mem, slot);
                            if let Some(w) = warm
                                && let Ok(mut st) = w.lock()
                            {
                                match r {
                                    Ok(g) => {
                                        st.current.insert(mem, g);
                                    }
                                    Err(e) => eprintln!("filia: new warm-up ({mem} MiB) failed, the last one stays: {}", crate::safe(&e)),
                                }
                                st.warming.remove(&mem);
                            }
                        });
                    }
                }
                let tx = tx.clone();
                let path = std::path::absolute(&paths[job.file]).unwrap_or(paths[job.file].clone());
                let asink = &asink;
                s.spawn(move || {
                    let r = match fs::create_dir(&dir) {
                        Err(e) => JobResult::Failed(format!("cannot make the run folder: {e}")),
                        Ok(()) if job.guest == Guest::Android && !android_ok => {
                            JobResult::Failed("the Android runs' sink did not start".into())
                        }
                        Ok(()) if job.guest == Guest::Android => {
                            run_android(&path, &dir, opts, asink, slot)
                        }
                        Ok(()) => run_linux(job, &path, slot, &dir, opts, warm_dir.as_deref()),
                    };
                    let _ = fs::remove_dir_all(&dir);
                    let _ = tx.send((j, slot, r));
                });
            }
            if load.runs == 0 {
                break;
            }
            let Ok((j, slot, r)) = rx.recv() else { break };
            let job = &jobs[j];
            load.add(job, false);
            if job.guest == Guest::Linux {
                free_slots.push(slot);
            } else {
                free_lanes.push(slot);
            }
            let st = &mut files[job.file];
            st.left -= 1;
            match r {
                JobResult::Done(run, f, pics) => {
                    st.runs.push(run);
                    st.findings.extend(f);
                    st.artifacts.extend(pics);
                }
                JobResult::Failed(e) => {
                    st.findings.push(note(
                        &job.tool,
                        "FM-108",
                        "sandbox:not-run",
                        Severity::Medium,
                        format!(
                            "{} could not run in the VM sandbox: {}",
                            job.tool,
                            crate::safe(&e)
                        ),
                    ));
                    st.errors.push(format!("{}: {e}", job.tool));
                }
            }
            if st.left == 0 {
                st.emitted = true;
                let o = report_of(job.file, st);
                done(&o);
                outcomes.push(o);
            }
        }
    });
    // files the time budget cut: some programs ran, others did not
    for (i, st) in files.iter_mut().enumerate() {
        if !st.emitted && st.started > 0 {
            st.findings.push(note(
                "vm",
                "FM-108",
                "sandbox:not-run",
                Severity::Medium,
                format!(
                    "{} of the file's program runs did not start before the sandbox's time budget ran out",
                    st.left
                ),
            ));
            let o = report_of(i, st);
            done(&o);
            outcomes.push(o);
        }
    }
    // removed before it is forgotten: an interrupt in between removes it again
    let wp = work.path().to_path_buf();
    let _ = work.close();
    if let Ok(mut l) = WORK.lock() {
        l.retain(|p| *p != wp);
    }
    for s in &started {
        s.stop();
        if let Ok(mut l) = SINKS.lock() {
            l.retain(|x| {
                env_of(x, "FILIA_SINK_DIR") != env_of(s, "FILIA_SINK_DIR") || x.env != s.env
            });
        }
    }
    if !errors_all.is_empty() {
        for o in &mut outcomes {
            o.errors.extend(errors_all.iter().cloned());
        }
    }
    outcomes
}

/// Opens one file (every program of its type, and the phone when selected).
pub fn open(path: &Path, opts: &VmOptions) -> io::Result<Report> {
    let mut o = run_until(&[path.to_path_buf()], opts, None, &|_| {});
    let o = o.pop().ok_or_else(|| io::Error::other("nothing ran"))?;
    match o.report {
        Some(r) => Ok(r),
        None => Err(io::Error::other(o.errors.join("; "))),
    }
}

// ---------------------------------------------------------------------------------------------
// check, install, activate, baseline

/// One line of `vm/host-check.sh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLine {
    /// `OK`, `WARN` or `FAIL`.
    pub level: String,
    pub text: String,
}

/// Runs `vm/host-check.sh` (with `--android` for the Android checks).
pub fn host_check(scripts: &Path, android: bool, ram: &Path) -> io::Result<Vec<HostLine>> {
    let mut c = Command::new(scripts.join("vm/host-check.sh"));
    clean_env(&mut c);
    if android {
        c.arg("--android");
    }
    c.env("FILIA_ANDROID_VB", ram).stdin(Stdio::null());
    let o = c.output()?;
    Ok(parse_host_check(&String::from_utf8_lossy(&o.stdout)))
}

/// The lines of host-check.sh's output (`OK    text`, `WARN  text`, `FAIL  text`).
pub fn parse_host_check(out: &str) -> Vec<HostLine> {
    out.lines()
        .filter_map(|l| {
            let (level, text) = l.split_once(' ')?;
            matches!(level, "OK" | "WARN" | "FAIL").then(|| HostLine {
                level: level.to_string(),
                text: crate::safe(text.trim()),
            })
        })
        .collect()
}

/// Whether the shared sink of Linux runs is running (`sink-pool.sh status`).
pub fn sink_status(opts_scripts: &Path, linux: &Installed) -> String {
    let s = SinkSpec {
        script: opts_scripts.join("vm/sink-pool.sh"),
        env: vec![
            ("IMG".into(), linux.dir.display().to_string()),
            ("VERSION".into(), linux.version.clone()),
        ],
    };
    match s.cmd(&["status"]).output() {
        Ok(o) => crate::safe(String::from_utf8_lossy(&o.stdout).trim()),
        Err(e) => format!("unknown ({e})"),
    }
}

/// The Linux baseline of an installed image (`VERSION.baseline`): its INFO's first lines and
/// how many program/type pairs it holds; `None` without one.
pub fn linux_baseline(linux: &Installed) -> Option<(String, usize)> {
    let dir = PathBuf::from(format!("{}.baseline", linux.dir.display()));
    let info = read_lines(&dir.join("INFO"), 4096).ok()?;
    let n = fs::read_dir(&dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".items"))
        .count();
    Some((info.into_iter().take(2).collect::<Vec<_>>().join(", "), n))
}

/// The Android baselines of the activated phone: their id and the learned types. The id is the one
/// the runs use (`baseline_id` in android-snapshot.sh): `BASEID`, which belongs to the image and the
/// machine, or, activated by an older FILia without it, the snapshot's.
pub fn android_baseline(
    data: &Path,
    ram: &Path,
    android: &Installed,
) -> Option<(String, Vec<String>)> {
    let vb = ram.join(format!("android-{}", android.version));
    let sums = vb.join("snap/SHA256SUMS");
    if !sums.is_file() {
        return None; // not activated
    }
    let id: String = match fs::read_to_string(vb.join("BASEID")) {
        Ok(s) => s
            .chars()
            .filter(|c| matches!(c, '0'..='9' | 'a'..='f'))
            .take(16)
            .collect(),
        Err(_) => {
            let o = Command::new("sha256sum").arg(&sums).output().ok()?;
            if !o.status.success() {
                return None;
            }
            String::from_utf8_lossy(&o.stdout)
                .chars()
                .take(16)
                .collect()
        }
    };
    if id.len() != 16 {
        return None;
    }
    let mut types: Vec<String> = fs::read_dir(data.join("android-baseline").join(&id))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("always").is_file())
        .map(|e| crate::safe(&e.file_name().to_string_lossy()))
        .collect();
    types.sort();
    Some((id, types))
}

/// Whether the phone's snapshot kept on disk and its baselines fit this host, image and FILia
/// (`install-android.sh --status`): one line each, for `filia bundle check`. Without them (or
/// with a "not current" one) the next activation takes a new snapshot or learns again.
pub fn android_kept(
    scripts: &Path,
    data: &Path,
    ram: &Path,
    android: &Installed,
) -> io::Result<Vec<String>> {
    let mut c = Command::new(scripts.join("android-spike/install-android.sh"));
    clean_env(&mut c);
    let o = c
        .arg("--status")
        .arg(&android.dir)
        .env("FILIA_ANDROID_VB", ram)
        .env("ANDROID_BASELINE", data.join("android-baseline"))
        .output()?;
    if !o.status.success() {
        return Err(io::Error::other(crate::safe(
            String::from_utf8_lossy(&o.stderr).trim(),
        )));
    }
    Ok(String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| {
            let mut w = l.splitn(3, ' ');
            let (what, state, rest) = (w.next()?, w.next()?, w.next().unwrap_or(""));
            Some(match (what, state) {
                ("snapshot", "current") => format!(
                    "snapshot {} current (by default a new one at every activation, performance.sandbox_phone_snapshot); the baselines belong to the image and the machine and stay valid",
                    crate::safe(rest)
                ),
                ("snapshot", _) => format!(
                    "snapshot not current ({}): the next activation takes a new one",
                    crate::safe(rest)
                ),
                ("baselines", "current") => {
                    format!("baselines current (learned {})", crate::safe(rest))
                }
                ("baselines", _) => format!(
                    "baselines not current ({}): filia bundle baseline --android",
                    crate::safe(rest)
                ),
                _ => return None,
            })
        })
        .collect())
}

/// The kind of a bundle file, by its name: `filia-sandbox-vm-V.tar` or
/// `filia-sandbox-android-V.tar`, and its version.
pub fn bundle_name(path: &Path) -> Option<(Guest, String)> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".tar")?;
    let (guest, v) = if let Some(v) = stem.strip_prefix("filia-sandbox-vm-") {
        (Guest::Linux, v)
    } else {
        (Guest::Android, stem.strip_prefix("filia-sandbox-android-")?)
    };
    (!v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
    .then(|| (guest, v.to_string()))
}

/// A script run in the foreground with the terminal (install, activate, baseline): its exit
/// status.
pub fn foreground(
    script: &Path,
    args: &[&std::ffi::OsStr],
    env: &[(&str, &std::ffi::OsStr)],
) -> io::Result<ExitStatus> {
    let mut c = Command::new(script);
    clean_env(&mut c);
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    c.status()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn never_matches_run_one() {
        // run-one.sh's NEVER pattern and this list name the same items
        let text = std::str::from_utf8(
            crate::scripts::files()
                .iter()
                .find(|f| f.0 == "vm/run-one.sh")
                .unwrap()
                .1,
        )
        .unwrap();
        let line = text.lines().find(|l| l.starts_with("NEVER='")).unwrap();
        let inner = line.trim_start_matches("NEVER='^(").trim_end_matches(")'");
        // the post text of a group applies to every choice
        let mut want: Vec<String> = Vec::new();
        let mut i = 0;
        let parts: Vec<&str> = inner.split('|').collect();
        while i < parts.len() {
            let a = parts[i];
            if let Some((pre, first)) = a.split_once('(') {
                let mut choices = vec![first.to_string()];
                let post;
                loop {
                    let last = choices.last().unwrap().clone();
                    if let Some(end) = last.find(')') {
                        *choices.last_mut().unwrap() = last[..end].to_string();
                        post = last[end + 1..].to_string();
                        break;
                    }
                    i += 1;
                    choices.push(parts[i].to_string());
                }
                for c in choices {
                    want.push(format!("{pre}{c}{post}"));
                }
            } else {
                want.push(a.to_string());
            }
            i += 1;
        }
        let mut have: Vec<String> = NEVER.iter().map(|s| s.to_string()).collect();
        want.sort();
        have.sort();
        assert_eq!(want, have);
    }

    #[test]
    fn items_become_findings() {
        let f = findings_of(
            "bsdtar",
            "bsdtar",
            &lines(&[
                "link up -> ../../../etc/passwd",
                "net-dns example.com",
                "net-tcp 10.0.2.1:443",
                "fs-canary home/sandbox/.bashrc",
                "something-new x",
                "fs-tmp tmp/x",
            ]),
            &linux_class,
            "in the VM, ",
        );
        let rules: Vec<(&str, Severity)> =
            f.iter().map(|x| (x.rule.as_str(), x.severity)).collect();
        assert!(rules.contains(&("FM-103", Severity::High)), "{rules:?}");
        assert!(rules.contains(&("FM-100", Severity::High)));
        assert!(rules.contains(&("FM-113", Severity::Low)));
        assert!(rules.contains(&("FM-109", Severity::Info)));
        let net = f.iter().find(|x| x.rule == "FM-105").unwrap();
        assert_eq!(net.evidence.len(), 2);
        assert!(net.detail.contains("2 item(s)"), "{}", net.detail);
        // every class names a rule of the sandbox's list
        for i in [
            "run-incomplete qemu=1",
            "guest-kernel-fault",
            "open-sensitive /etc/shadow",
            "call bpf",
            "crash signal-11 7z",
            "exec /tmp/x",
            "privilege uid-0 sh",
        ] {
            assert!(crate::is_rule(linux_class(i).rule), "{i}");
        }
        for (i, m) in [
            ("dns evil.example", false),
            ("crash mediaserver", false),
            ("avc read u:r:x u:object_r:y file", false),
            ("result thumbnail ok", true),
            ("reader view com.android.x", false),
        ] {
            assert!(crate::is_rule(android_class(i, m).rule), "{i}");
        }
        assert!(
            never("crash signal-11 bsdtar") && never("exec /tmp/a") && !never("exec /usr/bin/x")
        );
        // a viewer's own temporary files are notes; a link out of /tmp, a write elsewhere, a
        // program started from /tmp are not
        for (i, rule) in [
            (
                "open-write /tmp/chromium-X/component_crx_cache/.org-X-X-X.json-X",
                "FM-109",
            ),
            ("rename /tmp/chromium-X/x.json-X", "FM-109"),
            ("link /tmp/chromium-X/SX -> archlinux-259", "FM-109"),
            (
                "fs-link tmp/chromium-X/SX -> /tmp/org.chromium.Chromium.ZsAyxb/SingletonSocket",
                "FM-109",
            ),
            ("link /tmp/x -> /etc/shadow", "FM-103"),
            (
                "link /home/sandbox/.local/share/user-X.xbel -> /proc/self/fd/12",
                "FM-109",
            ),
            (
                "link /home/sandbox/.local/share/gwenview/recentfolders/X -> /proc/self/fd/23 (refused)",
                "FM-109",
            ),
            // the number normalised (trace-report.sh)
            (
                "link /home/sandbox/.local/share/user-X.xbel -> /proc/self/fd/#",
                "FM-109",
            ),
            ("link up -> /proc/self/fd/#", "FM-103"),
            ("link up -> /proc/self/fd/3", "FM-103"),
            (
                "link /home/sandbox/.local/share/applications/x.desktop -> /proc/self/fd/3",
                "FM-103",
            ),
            ("link /home/sandbox/.bashrc -> /proc/self/fd/3", "FM-103"),
            ("link /tmp/x -> ../../etc/passwd", "FM-103"),
            ("link /tmp/x -> a/b", "FM-103"),
            ("open-write /tmp/../etc/cron.d/x", "FM-102"),
            ("open-write /etc/cron.d/x (refused)", "FM-102"),
            ("link up -> ../../../etc/passwd", "FM-103"),
            ("exec /tmp/x", "FM-104"),
            ("open-write rel:photos/a.txt", "FM-109"),
            ("open-write rel:./cfg/.bashrc (refused)", "FM-109"),
            ("open-write rel:../x", "FM-102"),
            ("open-write rel:a/../../x", "FM-102"),
        ] {
            assert_eq!(linux_class(i).rule, rule, "{i}");
        }
    }

    fn write(dir: &Path, name: &str, text: &str) {
        fs::write(dir.join(name), text).unwrap();
    }

    #[test]
    fn linux_result_files() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        write(
            d,
            "status",
            "complete 1\nqemu_rc 0\nprogram_exit 0\nwall 7.31\nbaseline yes\nknown 4\nsink shared\ntool bsdtar\ntype tar\nmem 1024\ntimeout 300\n",
        );
        write(d, "items", "a\nb\nlink up -> ../../../etc/passwd\n");
        write(d, "new", "link up -> ../../../etc/passwd\n");
        let none = d.join("no-baselines");
        let (run, f) = linux_result(d, "bsdtar", "tar", &none).unwrap();
        assert_eq!(run.exit_code, Some(0));
        assert!((run.seconds - 7.31).abs() < 1e-9);
        assert!(
            run.output.contains("explained by the baseline"),
            "{}",
            run.output
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "FM-103");

        // without a baseline: only the items no baseline removes, the rest a note
        write(
            d,
            "status",
            "complete 0\nqemu_rc 0\nprogram_exit 137\nwall 300\nbaseline no\nknown 0\nsink own\n",
        );
        write(
            d,
            "new",
            "exec /usr/bin/convert\nrun-incomplete qemu=0 control=ready,start\nnet-dns a.example\x1b[2J\n",
        );
        let (run, f) = linux_result(d, "open", "jpg", &none).unwrap();
        assert!(run.timed_out);
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert!(
            rules.contains(&"FM-108") && rules.contains(&"FM-107") && rules.contains(&"FM-113"),
            "{rules:?}"
        );
        assert!(
            !rules.contains(&"FM-104") && !rules.contains(&"FM-105"),
            "{rules:?}"
        );
        // the guest's bytes never reach a finding unescaped
        assert!(f.iter().all(|x| !x.detail.contains('\x1b')));
        // with baselines of the program on other types: those items are explained, the rest
        // classified as usual
        let bl = t.path().join("bl");
        fs::create_dir(&bl).unwrap();
        write(&bl, "open-png.items", "exec /usr/bin/convert\n");
        write(&bl, "bsdtar-zip.items", "net-dns a.example\n");
        let (_, f) = linux_result(d, "open", "jpg", &bl).unwrap();
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert!(
            rules.contains(&"FM-105") && !rules.contains(&"FM-104"),
            "{rules:?}"
        );
        assert!(f.iter().any(|x| x.detail.contains("every other type")));
        // no result: an error, never a quiet run
        fs::remove_file(d.join("status")).unwrap();
        assert!(linux_result(d, "open", "jpg", &none).is_err());
    }

    #[test]
    fn android_result_files() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        write(
            d,
            "status",
            "baseline yes\ntype jpg\nsnapshot 0123456789abcdef\nrun r1\nitems 40\nnew 2\nmissing 1\nbackground 1\nruns 6\n",
        );
        write(d, "new", "dns evil.example\nproc com.x\n");
        write(d, "missing", "result thumbnail ok\n");
        let (run, f) = android_result(d, 38.0, true).unwrap();
        assert_eq!(run.exit_code, Some(3));
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert!(
            rules.contains(&"FM-105") && rules.contains(&"FM-104") && rules.contains(&"FM-114"),
            "{rules:?}"
        );
        // the file is the subject on the phone (not the tool name "android"), and a missing item
        // says what did not happen (seen in the first end-to-end run, 22 Dec 2026)
        let miss = f
            .iter()
            .find(|x| x.signal == "sandbox:android-missing")
            .unwrap();
        assert!(
            miss.detail
                .starts_with("on the phone, the file was not handled as harmless files"),
            "{}",
            miss.detail
        );
        assert!(f.iter().all(|x| !x.detail.contains("android was")), "{f:?}");
        write(d, "status", "baseline no\ntype heic\n");
        write(d, "new", "dns a\ncrash mediaserver\n");
        let (_, f) = android_result(d, 30.0, true).unwrap();
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert_eq!(rules, ["FM-106", "FM-113"], "{rules:?}");
    }

    /// The phone's own item vocabulary (android-items.py, on recorded-style input) lands in the
    /// classes above; the truncated JPEG recorded on 21 Dec 2026 (android-spike/README.md) as
    /// android-run.sh leaves it.
    #[test]
    fn android_items_and_a_recorded_run() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let py = std::process::Command::new("python3")
            .arg("-c")
            .arg("1")
            .status();
        if py.is_ok_and(|s| s.success()) {
            write(
                d,
                "a.txt",
                "PHASE scan | Result: ok | readers: com.android.providers.media.module(12) exited:x(1)\nPHASE thumbnail | rc=0 bytes=0 | readers: media.codec(3)\nPHASE view | unable to resolve | readers: \nmedia id: none\n",
            );
            write(
                d,
                "g.txt",
                "proc com.evil.N\ncrash /system/bin/mediaserver\ntombstone new\navc read u:r:mediacodec:s0 u:object_r:x:s0 file\nproc [kworker]\n",
            );
            write(d, "dns.log", "s0 r9 query[A] evil.example from 10.0.2.15\n");
            write(
                d,
                "tcp.log",
                "FILIA-TCP s0 r9 x y to=10.0.2.1:80 len=40 first=474554202f6120485454502f312e310d0a486f73743a206576696c2e6578616d706c650d0a\n",
            );
            let script =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("android-spike/tools/android-items.py");
            let st = std::process::Command::new("python3")
                .arg("-I")
                .arg(&script)
                .args(["a.txt", "g.txt", "dns.log", "tcp.log", "r9", "items"])
                .current_dir(d)
                .status()
                .unwrap();
            assert!(st.success());
            let items = read_lines(&d.join("items"), 1 << 20).unwrap();
            let want = [
                ("result thumbnail empty", "FM-114"),
                ("result view nohandler", "FM-114"),
                ("mediaid none", "FM-114"),
                ("proc com.evil.N", "FM-104"),
                ("crash /system/bin/mediaserver", "FM-106"),
                ("tombstone new", "FM-106"),
                ("dns evil.example", "FM-105"),
                ("tcp 80 evil.example", "FM-105"),
                ("http GET evil.example /a", "FM-105"),
            ];
            for (i, rule) in want {
                assert!(items.iter().any(|x| x == i), "{i} not in {items:?}");
                assert_eq!(android_class(i, false).rule, rule, "{i}");
            }
            assert!(items.iter().any(|x| x.starts_with("avc read")), "{items:?}");
            assert!(!items.iter().any(|x| x.contains("kworker")));
        }
        // the recorded truncated JPEG: a thumbnail the phone could not make
        let r = d.join("recorded");
        fs::create_dir(&r).unwrap();
        write(
            &r,
            "status",
            "baseline yes\ntype jpg\nsnapshot 3f2a9c0d11e4b5a6\nrun r1734790000\nitems 41\nnew 1\nmissing 2\nbackground 1\nruns 6\n",
        );
        write(&r, "new", "result thumbnail empty\n");
        write(
            &r,
            "missing",
            "file /data/media/N/Pictures/.thumbnails/N.jpg\nresult thumbnail ok\n",
        );
        write(&r, "background", "dns connectivitycheck.gstatic.com\n");
        let (run, f) = android_result(&r, 38.0, true).unwrap();
        assert_eq!(run.tool, "android");
        assert!(run.output.contains("1 background"), "{}", run.output);
        let got: Vec<(&str, &str, Severity)> = f
            .iter()
            .map(|x| (x.rule.as_str(), x.signal.as_str(), x.severity))
            .collect();
        assert_eq!(
            got,
            [
                ("FM-114", "sandbox:android-deviation", Severity::Low),
                ("FM-114", "sandbox:android-missing", Severity::Low)
            ]
        );
        assert_eq!(f[1].evidence.len(), 2);
    }

    #[test]
    fn types_and_tools() {
        assert_eq!(linux_type(Path::new("a/B.JPEG"), Kind::Other), "jpg");
        assert_eq!(linux_type(Path::new("photo.jpg"), Kind::Zip), "zip");
        assert_eq!(linux_type(Path::new("x.tar.gz"), Kind::Gzip), "gz");
        assert_eq!(linux_type(Path::new("noext"), Kind::Other), "bin");
        assert_eq!(linux_type(Path::new("odd.ex-t"), Kind::Other), "bin");
        assert_eq!(linux_tools("zip"), ["unzip", "7z", "bsdtar"]);
        assert_eq!(linux_tools("jpg"), ["open"]);
        assert_eq!(
            vm_tool_names(&lines(&["pdftotext", "7z", "pdfdetach"])),
            ["open", "7z"]
        );
        assert!(android_opens(Path::new("x.HEIC")) && !android_opens(Path::new("x.tar")));
        assert_eq!(
            bundle_name(Path::new("/b/filia-sandbox-vm-0.1.tar")),
            Some((Guest::Linux, "0.1".into()))
        );
        assert_eq!(
            bundle_name(Path::new("filia-sandbox-android-1.tar")),
            Some((Guest::Android, "1".into()))
        );
        assert_eq!(bundle_name(Path::new("filia-sandbox-vm-a b.tar")), None);
        assert_eq!(bundle_name(Path::new("other.tar")), None);
    }

    /// `bundle check` said "no baselines" right after they were learned: it looked under the
    /// snapshot's id, the runs under BASEID (2 Jan 2027).
    #[test]
    fn the_phones_baselines_are_found_under_the_id_the_runs_use() {
        let d = tempfile::tempdir().unwrap();
        let (data, ram) = (d.path().join("data"), d.path().join("ram"));
        let a = Installed {
            guest: "android",
            version: "1".into(),
            dir: data.join("android/1"),
            watermark: None,
            active: true,
        };
        let learned = |id: &str| {
            let t = data.join("android-baseline").join(id).join("png");
            fs::create_dir_all(&t).unwrap();
            fs::write(t.join("always"), "x\n").unwrap();
        };
        learned("0123456789abcdef");
        assert_eq!(android_baseline(&data, &ram, &a), None);
        fs::create_dir_all(ram.join("android-1/snap")).unwrap();
        fs::write(ram.join("android-1/snap/SHA256SUMS"), "a snapshot\n").unwrap();
        // an older activation: the snapshot's id
        let (id, types) = android_baseline(&data, &ram, &a).unwrap();
        assert!(types.is_empty());
        learned(&id);
        assert_eq!(android_baseline(&data, &ram, &a).unwrap().1, ["png"]);
        fs::write(ram.join("android-1/BASEID"), "0123456789abcdef\n").unwrap();
        assert_eq!(
            android_baseline(&data, &ram, &a),
            Some(("0123456789abcdef".into(), vec!["png".into()]))
        );
    }

    #[test]
    fn phones_in_parallel_and_no_aging_on_the_phone_limit() {
        let j = |guest, tool: &str| Job {
            file: 0,
            guest,
            tool: tool.into(),
            typ: "x".into(),
        };
        // hp-dl380-g9: 19 CPUs, ~18 GiB for VMs: 2 phones; a small host: 1; a big one: 3
        let b = |mem_mib, cpus| Budget {
            mem_mib,
            cpus,
            runs: 0,
            phones: 1,
        };
        assert_eq!(b(18688, 19).with_phones(0).phones, 2);
        assert_eq!(b(8192, 7).with_phones(0).phones, 1);
        assert_eq!(b(120_000, 63).with_phones(0).phones, MAX_PHONES);
        assert_eq!(b(8192, 7).with_phones(2).phones, 2);
        // two phones run at once, the third waits; Linux jobs behind it keep starting even after
        // AGING skips (the phone waits only for a phone, not for RAM)
        let jobs = vec![
            j(Guest::Android, "android"),
            j(Guest::Android, "android"),
            j(Guest::Android, "android"),
            j(Guest::Linux, "bsdtar"),
            j(Guest::Linux, "bsdtar"),
        ];
        let budget = b(18688, 19).with_phones(0);
        let mut load = Load::default();
        let mut q: VecDeque<usize> = (0..jobs.len()).collect();
        let mut started = Vec::new();
        while let Some(k) = pick(&q, &jobs, &load, &budget, AGING) {
            let x = q.remove(k).unwrap();
            load.add(&jobs[x], true);
            started.push(x);
        }
        assert_eq!(started, [0, 1, 3, 4]);
        assert_eq!(load.android, 2);
        assert!(load.phone_limited(&jobs[2], &budget));
    }

    #[test]
    fn scheduling_by_ram_and_cpus() {
        let j = |guest, tool: &str| Job {
            file: 0,
            guest,
            tool: tool.into(),
            typ: "x".into(),
        };
        let jobs = vec![
            j(Guest::Android, "android"),
            j(Guest::Linux, "open"),
            j(Guest::Linux, "bsdtar"),
            j(Guest::Android, "android"),
            j(Guest::Linux, "7z"),
        ];
        // 6.25 GiB, 8 CPUs, one phone: the phone (4.5 GiB, 4 CPUs) and one archive run (1.5 GiB)
        // fit; "open" (2 GiB) does not; a second phone never runs beside the first
        let b = Budget {
            mem_mib: 6400,
            cpus: 8,
            runs: 0,
            phones: 1,
        };
        let mut load = Load::default();
        let mut q: VecDeque<usize> = (0..jobs.len()).collect();
        let mut started = Vec::new();
        let mut skips = 0;
        while let Some(k) = pick(&q, &jobs, &load, &b, skips) {
            skips = if k == 0 { 0 } else { skips + 1 };
            let x = q.remove(k).unwrap();
            load.add(&jobs[x], true);
            started.push(x);
        }
        assert_eq!(started, [0, 2]);
        assert_eq!((load.mem, load.cpus, load.android), (4608 + 1536, 5, 1));
        // the head ("open", short of RAM) waits after AGING passes
        assert_eq!(pick(&q, &jobs, &load, &b, AGING), None);
        // nothing running: the biggest job starts even over budget
        let small = Budget {
            mem_mib: 1000,
            cpus: 1,
            runs: 1,
            phones: 1,
        };
        assert!(Load::default().fits(&jobs[0], &small));
        // the run cap
        let mut l = Load::default();
        l.add(&jobs[2], true);
        assert!(!l.fits(&jobs[4], &small));
    }

    #[test]
    fn host_check_lines() {
        let out = "OK    Linux 7.3\nWARN  this host is itself a VM\nFAIL  /dev/kvm missing\x1b[31m\nnoise\n";
        let l = parse_host_check(out);
        assert_eq!(l.len(), 3);
        assert_eq!(l[2].level, "FAIL");
        assert!(!l[2].text.contains('\x1b'));
    }

    #[test]
    fn analyses_run_on_the_types_they_read() {
        let all: Vec<String> = ANALYSES.iter().map(|s| s.to_string()).collect();
        assert_eq!(analysis_tools("jpg", &all), ["watermark", "steganalysis"]);
        assert_eq!(analysis_tools("png", &all), ["watermark"]);
        assert_eq!(analysis_tools("mp4", &all), ["watermark", "audio"]);
        assert_eq!(analysis_tools("mkv", &all), ["watermark", "audio"]);
        assert_eq!(analysis_tools("ts", &all), ["audio"]);
        assert_eq!(analysis_tools("flac", &all), ["audio"]);
        assert!(analysis_tools("zip", &all).is_empty());
        assert!(analysis_tools("jpg", &[]).is_empty());
        assert_eq!(
            analysis_tools("jpg", &lines(&["steganalysis"])),
            ["steganalysis"]
        );
        let base = Duration::from_secs(300);
        assert_eq!(tool_timeout("steganalysis", base).as_secs(), 1800);
        assert_eq!(tool_timeout("audio", base).as_secs(), 900);
        assert_eq!(tool_timeout("open", base).as_secs(), 300);
        assert_eq!(
            tool_timeout("watermark", Duration::from_secs(2000)).as_secs(),
            2000
        );
    }

    fn result_dir(tool: &str, new: &str, analysis: &str) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        fs::write(
            t.path().join("status"),
            format!("complete 1\nprogram_exit 0\nwall 3.0\nbaseline no\nknown 0\ntool {tool}\n"),
        )
        .unwrap();
        fs::write(t.path().join("new"), new).unwrap();
        fs::write(t.path().join("items"), new).unwrap();
        fs::write(t.path().join("analysis.json"), analysis).unwrap();
        t
    }

    #[test]
    fn analysis_reports_become_findings() {
        let none = Path::new("/nonexistent");
        // watermark: a detection with its bits; an undetected one makes nothing
        let t = result_dir(
            "watermark",
            "watermark-detected trustmark-q\nfs-tmp /tmp/x\n",
            r#"{"detectors": [{"id": "trustmark-q", "tool": "trustmark", "status": "detected", "rating": "creator id", "bits": "0101", "payload": {"text": "hi\u001b[2J"}},
                              {"id": "ivw", "tool": "invisible-watermark", "status": "not-detected"}]}"#,
        );
        let (_, f) = linux_result(t.path(), "watermark", "jpg", none).unwrap();
        let wm: Vec<&Finding> = f.iter().filter(|x| x.rule == "FM-115").collect();
        assert_eq!(wm.len(), 1, "{f:?}");
        assert_eq!(wm[0].severity, Severity::Info);
        assert!(
            wm[0].detail.contains("trustmark-q") && wm[0].detail.contains("payload bits (4): 0101")
        );
        assert!(!wm[0].detail.contains('\x1b'), "escaped: {}", wm[0].detail);
        assert!(
            !f.iter()
                .any(|x| x.rule == "FM-113"
                    && x.evidence.iter().any(|e| e.starts_with("watermark-")))
        );
        // steganalysis: at most low, raw scores kept
        let t = result_dir(
            "steganalysis",
            "",
            r#"{"models": [{"id": "m6-v2", "status": "scored", "s_spread": -1.2, "s_local": 0.8, "p_stego_max": 0.91, "method": "J-UNIWARD"}], "summary": null}"#,
        );
        let (_, f) = linux_result(t.path(), "steganalysis", "jpg", none).unwrap();
        let s: Vec<&Finding> = f.iter().filter(|x| x.rule == "FM-116").collect();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].severity, Severity::Low);
        assert!(s[0].detail.contains("uncalibrated") && s[0].detail.contains("S_local 0.800"));
        assert!(s[0].evidence[0].contains("p_stego_max"));
        // audio: DeepSound, LSB, a beacon, infrasound; and a tool without output
        let t = result_dir(
            "audio",
            "",
            r#"{"codec": "pcm", "lsb": [{"informative": true, "rs_rate": 0.9, "chi_p_head": 0.2}, {"informative": false, "rs_rate": 0.9}],
                "deepsound": {"encrypted": true, "file_count": 2, "damaged": false},
                "beacons": {"possible": true, "carriers": [{"hz": 18500}], "fsk": true, "infrasonic": true, "infrasonic_share": 0.5},
                "echo": {"echo_like": false}}"#,
        );
        let (_, f) = linux_result(t.path(), "audio", "wav", none).unwrap();
        let rules: Vec<(&str, Severity)> = f
            .iter()
            .filter(|x| x.rule.as_str() >= "FM-115")
            .map(|x| (x.rule.as_str(), x.severity))
            .collect();
        assert_eq!(
            rules,
            [
                ("FM-117", Severity::Medium),
                ("FM-117", Severity::Low),
                ("FM-118", Severity::Low),
                ("FM-118", Severity::Info)
            ],
            "{f:?}"
        );
        let t = result_dir("audio", "audio-no-output\n", "{}");
        let (_, f) = linux_result(t.path(), "audio", "wav", none).unwrap();
        assert!(f.iter().any(|x| x.rule == "FM-108"), "{f:?}");
        // a video: per audio stream, the findings name the stream; no stream: a note in the run
        let t = result_dir(
            "audio",
            "",
            r#"{"stream_count": 2, "failed": [], "errors": [], "streams": [
                {"stream": {"index": "1", "codec": "aac", "language": "eng"}, "lsb": [], "beacons": {"carriers": [{"hz": 19000}], "fsk": false}},
                {"stream": {"index": "2", "codec": "pcm_s16le", "handler": "Commentary\u001b[2J"}, "lsb": [], "deepsound": {"encrypted": false, "file_count": 1}}]}"#,
        );
        let (run, f) = linux_result(t.path(), "audio", "mkv", none).unwrap();
        let a: Vec<&Finding> = f.iter().filter(|x| x.rule.as_str() >= "FM-117").collect();
        assert_eq!(a.len(), 2, "{f:?}");
        assert!(
            a.iter().any(|x| x.rule == "FM-118"
                && x.detail
                    .starts_with("audio stream 1 (aac, eng): near-ultrasonic")),
            "{a:?}"
        );
        assert!(
            a.iter().any(|x| x.rule == "FM-117"
                && x.detail
                    .starts_with("audio stream 2 (pcm_s16le, Commentary")
                && x.detail.contains("a DeepSound")
                && !x.detail.contains('\x1b')),
            "{a:?}"
        );
        assert!(
            run.output.contains("2 audio stream(s) analysed"),
            "{}",
            run.output
        );
        let t = result_dir(
            "audio",
            "",
            r#"{"stream_count": 0, "streams": [], "failed": [], "errors": []}"#,
        );
        let (run, f) = linux_result(t.path(), "audio", "mp4", none).unwrap();
        assert!(!f.iter().any(|x| x.rule.as_str() >= "FM-115"), "{f:?}");
        assert!(
            run.output.contains("no audio stream in the video"),
            "{}",
            run.output
        );
        // ffmpeg could not take a stream out: a note
        let t = result_dir(
            "audio",
            "audio-extract-error 1\n",
            r#"{"stream_count": 1, "streams": [], "failed": [{"stream": 0, "rc": 1}]}"#,
        );
        let (_, f) = linux_result(t.path(), "audio", "avi", none).unwrap();
        assert!(
            f.iter()
                .any(|x| x.rule == "FM-109" && x.detail.contains("audio-extract-error")),
            "{f:?}"
        );
        // the rules exist
        for r in ["FM-115", "FM-116", "FM-117", "FM-118"] {
            assert!(crate::is_rule(r));
        }
    }

    #[test]
    fn spectrogram_levels_become_a_png_drawn_here() {
        let (w, h) = (3usize, 2usize);
        let mut b = b"FSPG".to_vec();
        b.extend_from_slice(&(w as u32).to_le_bytes());
        b.extend_from_slice(&(h as u32).to_le_bytes());
        b.extend_from_slice(&[0, 64, 128, 192, 255, 10]);
        let png = spectrogram_png(&b).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        // wrong magic, size or dimensions: left out
        assert!(spectrogram_png(&b[..17]).is_none());
        let mut bad = b.clone();
        bad[0] = b'X';
        assert!(spectrogram_png(&bad).is_none());
        let mut huge = b"FSPG".to_vec();
        huge.extend_from_slice(&100_000u32.to_le_bytes());
        huge.extend_from_slice(&1u32.to_le_bytes());
        assert!(spectrogram_png(&huge).is_none());
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("spectrogram-1.lvl"), &b).unwrap();
        fs::write(t.path().join("spectrogram-2.lvl"), b"junk").unwrap();
        let pics = spectrograms(t.path());
        assert_eq!(pics.len(), 1);
        assert_eq!(pics[0].name, "audio-spectrogram-1.png");
        assert_eq!(pics[0].size, pics[0].bytes.len() as u64);
        // no report: labelled by its number, axes unknown
        assert_eq!(pics[0].label, "audio stream #1");
        assert_eq!(pics[0].rate, 0);
        // a video's report: the stream that names the picture, its rate and length
        fs::write(
            t.path().join("analysis.json"),
            r#"{"streams": [{"spectrogram": 0, "rate": 44100, "seconds": 1.0, "stream": {"index": "1", "codec": "aac"}},
                            {"spectrogram": 1, "rate": 48000, "seconds": 2.5, "stream": {"index": "2", "codec": "opus", "language": "eng\u001b[2J"}}]}"#,
        )
        .unwrap();
        let pics = spectrograms(t.path());
        assert_eq!(pics[0].label, "audio stream 2 (opus, eng\\u{1b}[2J)");
        assert_eq!((pics[0].rate, pics[0].ms), (48000, 2500));
        // an audio file: its one report
        fs::write(
            t.path().join("analysis.json"),
            r#"{"rate": 96000, "seconds": 0.5}"#,
        )
        .unwrap();
        let pics = spectrograms(t.path());
        assert_eq!(
            (pics[0].label.as_str(), pics[0].rate, pics[0].ms),
            ("audio", 96000, 500)
        );
    }
}
