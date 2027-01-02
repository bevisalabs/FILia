//! `filia sandbox`: the detonation-chamber add-on on the command line, and
//! the runner of phase 5 of a scan ([`runner`]). Every option comes from the
//! `[sandbox]` table of the configuration (`-c FILE`, ./filia.toml,
//! `--set sandbox.…=…`), so a one-off command and a scan run the same way.
//!
//! Two back ends: `engine = "vm"`, FILia's own KVM VMs on the analysis host
//! ([`filia_sandbox::vm`]: the installed sub-bundles, the scripts this binary
//! carries; `install`, `activate`, `baseline` set it up offline), and the
//! container engines (podman/docker, Kata Containers, gVisor).

use crate::config::ConfigArgs;
use crate::phase5::{self, Opened};
use anyhow::{Context, Result, bail};
use filia_core::{FileId, Severity};
use filia_sandbox::{Engine, Options, Tool};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(clap::Args)]
pub struct SandboxArgs {
    #[command(subcommand)]
    command: SandboxCommand,
}

#[derive(clap::Subcommand)]
enum SandboxCommand {
    /// Show what this system offers (engine, rootless or not, runtimes, the
    /// image) and whether phase 5 can run with the `[sandbox]` settings.
    Check(Cfg),
    /// Online, once: engine "vm": build the sub-bundles selected in `[sandbox] guests` and
    /// `watermark` from FILia's source (`bundle.sh`; `--source DIR`, or run it in a checkout),
    /// else print the command. Container engines: build the image.
    Build(BuildArgs),
    /// Offline, on the analysis host: install a sub-bundle (`filia-sandbox-vm-V.tar` or
    /// `filia-sandbox-android-V.tar`): checked, read-only; Android is activated too.
    Install(InstallArgs),
    /// Android, after every reboot: copy the templates into the RAM folder and take the
    /// snapshot runs restore (`install-android.sh --activate`).
    Activate(ActivateArgs),
    /// Learn what each program always does on harmless files (the baseline): Linux
    /// (`baseline.sh`), or with `--android` the phone's (`android-relearn.sh`).
    Baseline(BaselineArgs),
    /// Print the folder of the sandbox scripts this binary carries (written read-only and
    /// checked on first use), e.g. for `sudo "$(filia sandbox scripts)/vm/setup-analysis-host.sh"`.
    Scripts(Cfg),
    /// Open files with the real programs in throw-away containers and report
    /// what they tried to change, start or connect to.
    Open(OpenArgs),
    /// Phase 5 on an earlier result: open its files selected by `[sandbox]`
    /// (`select`, `min_severity`, `also_signals`, `max_time`) and add the
    /// findings to it.
    Run(RunArgs),
    /// Remove containers left behind by an interrupted run (Ctrl-C); engine "vm": stop the
    /// sink VMs.
    Clean(Cfg),
}

#[derive(clap::Args)]
struct BuildArgs {
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Engine "vm": FILia's source tree (a clone with `crates/filia-sandbox/bundle.sh`);
    /// default: the current folder if it is one.
    #[arg(long, value_name = "DIR")]
    source: Option<PathBuf>,
    /// Engine "vm": where the bundles go.
    #[arg(long, value_name = "DIR", default_value = ".")]
    out: PathBuf,
    /// Engine "vm": the bundles' version (default: FILia's).
    #[arg(long)]
    version: Option<String>,
}

#[derive(clap::Args)]
struct InstallArgs {
    /// `filia-sandbox-vm-V.tar` or `filia-sandbox-android-V.tar` (from `filia sandbox build`).
    bundle: PathBuf,
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Android: install only; activate later (`filia sandbox activate`).
    #[arg(long)]
    no_activate: bool,
}

#[derive(clap::Args)]
struct ActivateArgs {
    /// The Android sub-bundle's version (default: the newest installed).
    version: Option<String>,
    #[command(flatten)]
    cfg: ConfigArgs,
}

#[derive(clap::Args)]
struct BaselineArgs {
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Runs per program and file (Linux, default 2) or per file (Android, default 2).
    #[arg(long, default_value_t = 2)]
    repeat: u32,
    /// The phone's baselines, from the benign files in DIR (default
    /// ~/.local/share/filia/android-samples), for the activated snapshot.
    /// (`--android` alone: the default folder; an empty default_missing_value was refused by
    /// the path parser, "a value is required", 22 Dec 2026.)
    #[arg(long, value_name = "DIR", num_args = 0..=1)]
    android: Option<Option<PathBuf>>,
}

#[derive(clap::Args)]
struct Cfg {
    /// The `[sandbox]` table applies (engine, runtime, limits).
    #[command(flatten)]
    cfg: ConfigArgs,
}

#[derive(clap::Args)]
pub struct OpenArgs {
    /// Archives or PDFs to open.
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// The `[sandbox]` table applies (engine, runtime, programs, limits).
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Print the reports as JSON (one object per file and line).
    #[arg(long)]
    json: bool,
    /// Exit with status 1 if a finding of at least this severity is found.
    #[arg(long, value_parser = severity)]
    fail_on: Option<Severity>,
    /// Run this command instead (after --), `{in}` = the file, e.g.
    /// `-- sh -c 'cat {in} | wc -c'`.
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<String>,
}

#[derive(clap::Args)]
struct RunArgs {
    /// A result of `filia scan` (.filia). Its stored configuration applies
    /// unless a configuration file is given or found.
    result: PathBuf,
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Write the result here instead of updating RESULT in place.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Only list the selected files, run nothing.
    #[arg(long)]
    dry_run: bool,
    /// Exit with status 1 if a sandbox finding of at least this severity is found.
    #[arg(long, value_parser = severity)]
    fail_on: Option<Severity>,
}

fn severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("{s:?}: use info, low, medium or high"))
}

/// `sandbox.engine` and `sandbox.runtime` as [`filia_sandbox::choose`]
/// takes them: `"kata"` is any Kata Containers runtime, chosen like `"auto"`
/// and then required.
fn choose(s: &filia_config::Sandbox) -> Result<(Engine, filia_sandbox::Status), String> {
    let runtime = (s.runtime != "kata").then_some(s.runtime.as_str());
    let (e, status) = filia_sandbox::choose(Some(s.engine.as_str()), runtime)?;
    if s.runtime == "kata" && !e.runtime.as_deref().is_some_and(filia_sandbox::is_kata) {
        return Err(format!(
            "sandbox.runtime = \"kata\", but {} has no Kata Containers runtime here: install Kata Containers, or set sandbox.runtime = \"auto\" and sandbox.allow_shared_kernel = true",
            e.program
        ));
    }
    Ok((e, status))
}

/// The engine of `[sandbox]` (for `build` and `clean`).
fn find_engine(s: &filia_config::Sandbox) -> Result<Engine, String> {
    choose(s).map(|(e, _)| e)
}

/// Total memory in bytes, where the system tells it simply.
fn total_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kib: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    Some(kib * 1024)
}

/// `sandbox.parallel`, with 0 = min(CPUs / 2, memory / 3 GiB), at least 1.
pub fn parallel(s: &filia_config::Sandbox) -> usize {
    if s.parallel > 0 {
        return s.parallel;
    }
    let cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
    let by_cpu = cpus / 2;
    let by_mem = total_memory().map_or(usize::MAX, |m| {
        usize::try_from(m / (3 << 30)).unwrap_or(usize::MAX)
    });
    by_cpu.min(by_mem).max(1)
}

/// The options of a sandbox run from `[sandbox]`, or why it cannot run:
/// no engine, the engine does not work, no VM runtime (unless
/// `allow_shared_kernel`), no image. `command`: a custom program (`open --`).
pub fn options(s: &filia_config::Sandbox, command: &[String]) -> Result<Options, String> {
    let (e, status) = choose(s)?;
    if let Some(p) = status.problem {
        return Err(format!(
            "the container engine {} does not work: {p}",
            e.program
        ));
    }
    let vm = e.runtime.as_deref().is_some_and(filia_sandbox::is_kata);
    if !vm && !s.allow_shared_kernel {
        return Err(format!(
            "no VM per run available: install Kata Containers on this analysis machine, or set sandbox.allow_shared_kernel = true to run on {} anyway",
            e.runtime
                .as_deref()
                .map_or("the host kernel".to_string(), |r| format!(
                    "the {r} runtime"
                ))
        ));
    }
    if !status.image_present {
        return Err(format!(
            "the sandbox image {} is missing: run `filia bundle prepare` once",
            status.image
        ));
    }
    if status.rootless == Some(false) {
        eprintln!(
            "Warning: {} runs as root here: a program that escaped its container would be root on this machine. Prefer rootless podman or rootless Docker.",
            e.program
        );
    }
    if e.runtime.is_none() {
        eprintln!(
            "Note: the sandbox runs on the host kernel (no Kata VM, no gVisor); a container is a weaker boundary than a VM."
        );
    }
    let mut opts = Options::new(e);
    opts.timeout = Duration::from_secs(s.timeout.max(1));
    opts.memory = (s.memory != "none").then(|| s.memory.clone());
    opts.disk = (s.disk > 0).then_some(s.disk);
    if !command.is_empty() {
        opts.tools.push(Tool::custom(command));
    }
    let all = filia_sandbox::tools::all();
    for name in &s.tools {
        // the configuration checks the names
        if let Some(t) = all.iter().find(|t| &t.name == name) {
            opts.tools.push(t.clone());
        }
    }
    Ok(opts)
}

/// The sandbox as the runner of phase 5: the VM sandbox or a container engine.
pub struct SandboxRunner {
    inner: Inner,
}

enum Inner {
    Containers { opts: Options, parallel: usize },
    Vm(Box<filia_sandbox::vm::VmOptions>),
}

impl SandboxRunner {
    /// The runner of the rest of phase 5: the same without the phone's runs (they come after
    /// the result is written, [`SandboxRunner::android_only`]). Android's problem, if any, stays:
    /// the files the phone would open get their FM-108 finding in the Linux batch.
    pub fn without_android(&self) -> SandboxRunner {
        let inner = match &self.inner {
            Inner::Containers { opts, parallel } => Inner::Containers {
                opts: opts.clone(),
                parallel: *parallel,
            },
            Inner::Vm(o) => {
                let mut o = o.clone();
                o.android = None;
                o.android_only = false;
                Inner::Vm(o)
            }
        };
        SandboxRunner { inner }
    }

    /// The runner of the Android phase: only the phone's runs; `None` when the phone cannot run.
    pub fn android_only(&self) -> Option<SandboxRunner> {
        match &self.inner {
            Inner::Vm(o) if o.android.is_some() => {
                let mut o = o.clone();
                o.android_only = true;
                o.android_problem = None;
                Some(SandboxRunner {
                    inner: Inner::Vm(o),
                })
            }
            _ => None,
        }
    }
}

/// Whether an Android sub-bundle is installed on this machine (for `filia config init`).
pub fn android_installed() -> bool {
    data_dir().is_ok_and(|d| {
        filia_sandbox::bundles::installed(&d, &ram_folder())
            .iter()
            .any(|i| i.guest == "android")
    })
}

/// The runner of phase 5 for `[sandbox]`, or why the sandbox cannot run.
pub fn runner(s: &filia_config::Sandbox) -> Result<SandboxRunner, String> {
    runner_with(s, &filia_config::Performance::default())
}

/// [`runner`] with the setup's `[performance]` (the warm-up and the phones at a time of the VM
/// sandbox).
pub fn runner_with(
    s: &filia_config::Sandbox,
    p: &filia_config::Performance,
) -> Result<SandboxRunner, String> {
    let inner = if s.engine == "vm" {
        ensure_android_active(s, p);
        let mut o = vm_options(s)?;
        o.warmup = filia_sandbox::vm::Warmup {
            enabled: p.sandbox_warmup,
            every: p.sandbox_warmup_every,
        };
        o.phones = p.sandbox_phones;
        Inner::Vm(Box::new(o))
    } else {
        Inner::Containers {
            opts: options(s, &[])?,
            parallel: parallel(s),
        }
    };
    Ok(SandboxRunner { inner })
}

/// The Android RAM folder (`FILIA_ANDROID_VB`, as the scripts take it).
fn ram_folder() -> PathBuf {
    std::env::var_os("FILIA_ANDROID_VB")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| "/run/filia-vb".into())
}

/// Android after a reboot (owner, 26 Dec 2026): the RAM folder is gone, so the first scan that
/// needs the phone activates the installed sub-bundle again, by the same script and with the
/// same checks as `install-android.sh --activate` (CPU, QEMU display device, a RAM folder of the
/// user's own, both phone links up before a snapshot is saved or a kept one is used). The script
/// restores the snapshot kept on disk, so its baselines stay valid (owner, 2 Jan 2027). Never silent: it says so on
/// stderr, and the script's output goes there too. If it fails, the scan goes on without the
/// phone and says why (as before: "not activated").
fn ensure_android_active(s: &filia_config::Sandbox, p: &filia_config::Performance) {
    if !s.guests.iter().any(|g| g == "android") || !std::path::Path::new("/dev/kvm").exists() {
        return;
    }
    let Ok(data) = data_dir() else { return };
    let inst = filia_sandbox::bundles::installed(&data, &ram_folder());
    let Some(a) = inst.iter().find(|i| i.guest == "android") else {
        return;
    };
    if a.active {
        return;
    }
    eprintln!(
        "Android: the sub-bundle {} is installed but not activated (after a reboot): activating it now (install-android.sh --activate: a new phone snapshot, a few minutes; baselines only if there are none for this image and machine: up to an hour) …",
        filia_sandbox::safe(&a.version)
    );
    match activate_android(s, p, Some(&a.version), true) {
        Ok(()) => eprintln!("Android: activated."),
        Err(e) => eprintln!(
            "Android: activation failed: {}; the phone does not run in this scan (`filia bundle check` shows why)",
            filia_sandbox::safe(&format!("{e:#}"))
        ),
    }
}

/// `install-android.sh --activate` for the installed Android sub-bundle `version` (default: the
/// newest). `to_stderr`: the script's output goes to stderr (a scan may write JSON to stdout).
pub fn activate_android(
    s: &filia_config::Sandbox,
    p: &filia_config::Performance,
    version: Option<&str>,
    to_stderr: bool,
) -> Result<()> {
    use std::ffi::OsStr;
    let (data, scripts) = setup_paths(s)?;
    let android = newest_android(&data, version)?;
    let inst = filia_sandbox::bundles::installed(&data, &ram_folder());
    let linux = linux_bundle(s, &inst).map_err(anyhow::Error::msg)?;
    let ram = ram_folder();
    let bl = data.join("android-baseline");
    let samples = data.join("android-samples");
    let script = scripts.join("android-spike/install-android.sh");
    let args = [OsStr::new("--activate"), android.dir.as_os_str()];
    let env = [
        ("FILIA_ANDROID_VB", ram.as_os_str()),
        ("SINK_VERSION", OsStr::new(&linux.version)),
        ("IMG", linux.dir.as_os_str()),
        ("ANDROID_BASELINE", bl.as_os_str()),
        ("ANDROID_SAMPLES", samples.as_os_str()),
        ("ANDROID_SNAPSHOT", OsStr::new(&p.sandbox_phone_snapshot)),
    ];
    let st = if to_stderr {
        foreground_to_stderr(&script, &args, &env)?
    } else {
        filia_sandbox::vm::foreground(&script, &args, &env)?
    };
    finished("install-android.sh --activate", st)
}

/// Like [`filia_sandbox::vm::foreground`], with the script's standard output sent to stderr.
fn foreground_to_stderr(
    script: &std::path::Path,
    args: &[&std::ffi::OsStr],
    env: &[(&str, &std::ffi::OsStr)],
) -> std::io::Result<std::process::ExitStatus> {
    use std::os::fd::AsFd;
    let err = std::io::stderr().as_fd().try_clone_to_owned()?;
    let mut c = std::process::Command::new(script);
    filia_sandbox::vm::clean_env(&mut c);
    c.args(args).stdout(std::process::Stdio::from(err));
    for (k, v) in env {
        c.env(k, v);
    }
    c.status()
}

fn data_dir() -> Result<PathBuf, String> {
    crate::models::data_dir().ok_or_else(|| "no data folder (HOME is not set)".to_string())
}

/// The sandbox scripts: `[sandbox] vm_scripts`, or the ones built into this binary (written
/// read-only to the data folder and checked against the built-in copy).
fn scripts_dir(s: &filia_config::Sandbox, data: &std::path::Path) -> Result<PathBuf, String> {
    if s.vm_scripts.as_os_str().is_empty() {
        return filia_sandbox::scripts::installed(data).map_err(|e| e.to_string());
    }
    let d = std::path::absolute(&s.vm_scripts).map_err(|e| e.to_string())?;
    if !d.join("vm/run-one.sh").is_file() {
        return Err(format!(
            "sandbox.vm_scripts = {:?}: no vm/run-one.sh in it (use FILia's crates/filia-sandbox, or \"\" for the built-in scripts)",
            filia_sandbox::safe(&d.display().to_string())
        ));
    }
    Ok(d)
}

/// The installed Linux sub-bundle `[sandbox] vm_version` names (or the newest).
fn linux_bundle(
    s: &filia_config::Sandbox,
    inst: &[filia_sandbox::bundles::Installed],
) -> Result<filia_sandbox::bundles::Installed, String> {
    let mut linux = inst.iter().filter(|i| i.guest == "linux");
    let found = if s.vm_version.is_empty() {
        linux.next()
    } else {
        linux.find(|i| i.version == s.vm_version)
    };
    found.cloned().ok_or_else(|| {
        format!(
            "no Linux sub-bundle{} is installed: prepare the bundle online (`filia bundle prepare`), then `filia bundle install filia-bundle-VERSION.tar`",
            if s.vm_version.is_empty() {
                String::new()
            } else {
                format!(" {}", s.vm_version)
            }
        )
    })
}

/// The options of the VM sandbox from `[sandbox]`, or why it cannot run.
pub fn vm_options(s: &filia_config::Sandbox) -> Result<filia_sandbox::vm::VmOptions, String> {
    use filia_sandbox::bundles;
    if !std::path::Path::new("/dev/kvm").exists() {
        return Err(
            "no /dev/kvm: the VM sandbox needs KVM (VT-x or AMD-V on, the kvm module loaded)"
                .into(),
        );
    }
    let data = data_dir()?;
    let scripts = scripts_dir(s, &data)?;
    let ram = ram_folder();
    let inst = bundles::installed(&data, &ram);
    let linux = linux_bundle(s, &inst)?;
    let mut android = None;
    let mut android_problem = None;
    if s.guests.iter().any(|g| g == "android") {
        match inst.iter().find(|i| i.guest == "android") {
            Some(a) if a.active => android = Some(a.clone()),
            Some(a) => {
                android_problem = Some(format!(
                    "the Android sub-bundle {} is not activated (after a reboot the scan activates it; that failed or did not run: see above and `filia bundle check`)",
                    filia_sandbox::safe(&a.version)
                ))
            }
            None => {
                android_problem = Some(
                    "no Android sub-bundle is installed (`filia bundle prepare` with guests = [\"linux\", \"android\"], then `filia bundle install`)"
                        .into(),
                )
            }
        }
    }
    if !s.guests.iter().any(|g| g == "linux") {
        // the Linux guest runs anyway: it is the sandbox of every file type, and the
        // Android runs' sink comes from it
        eprintln!(
            "Note: sandbox.guests has no \"linux\": the Linux VM opens the files too (Android alone covers only the types the phone opens)"
        );
    }
    let mut tools = filia_sandbox::vm::vm_tool_names(&s.tools);
    tools.dedup();
    // the analyses: what is asked for and can run; one asked for by name that cannot is said
    let auto = s.analyses.iter().any(|a| a == "auto");
    let mut resolved = Vec::new();
    for (a, why) in analysis_states(s, &linux) {
        match why {
            None => resolved.push(a.to_string()),
            Some(w) if !auto => eprintln!(
                "Warning: sandbox.analyses: {a} does not run: {}",
                filia_sandbox::safe(&w)
            ),
            Some(_) => {}
        }
    }
    let models_root = crate::models::model_dir(None).ok().map(|d| d.root);
    Ok(filia_sandbox::vm::VmOptions {
        scripts,
        data,
        linux,
        android,
        ram,
        timeout: Duration::from_secs(s.timeout.max(1)),
        tools,
        parallel: s.parallel,
        mem_mib: None,
        baseline: None,
        android_problem,
        analyses: resolved,
        models: models_root,
        android_short_quiet: s.android_quiet == "short",
        warmup: filia_sandbox::vm::Warmup::default(),
        phones: 0,
        android_only: false,
    })
}

/// The analyses `[sandbox] analyses` asks for (`"auto"`: all of them), each with why it cannot
/// run with this image and these installed models (`None`: it can).
pub fn analysis_states(
    s: &filia_config::Sandbox,
    linux: &filia_sandbox::bundles::Installed,
) -> Vec<(&'static str, Option<String>)> {
    let auto = s.analyses.iter().any(|a| a == "auto");
    let image = filia_sandbox::bundles::image_analyses(linux);
    let kinds = installed_kinds();
    filia_sandbox::vm::ANALYSES
        .iter()
        .filter(|a| auto || s.analyses.iter().any(|x| x == *a))
        .map(|&a| {
            let why = if !image.contains(&a) {
                Some(format!(
                    "the image linux {} has no {}",
                    filia_sandbox::safe(&linux.version),
                    match a {
                        "audio" => "audio analyser (bundled before 26 Dec 2026): prepare the bundle again",
                        "steganalysis" => {
                            "steganalysis tool (needs sandbox.watermark = \"onnx\" or \"full\"): prepare the bundle again"
                        }
                        _ => "watermark runtime (sandbox.watermark = \"off\"): set it to \"onnx\" and prepare the bundle again",
                    }
                ))
            } else {
                match a {
                    "watermark" if !kinds.iter().any(|k| k == "watermark-decoder") => Some(
                        "no watermark decoder is installed (filia bundle prepare adds them with the watermark runtime)"
                            .to_string(),
                    ),
                    "steganalysis" if !kinds.iter().any(|k| k == "steganalysis") => Some(
                        "no steganalysis model is installed ([bundle] manifest and models, e.g. models/m6/)"
                            .to_string(),
                    ),
                    _ => None,
                }
            };
            (a, why)
        })
        .collect()
}

/// The types (`category`, else `role`) of the models installed and unchanged.
fn installed_kinds() -> Vec<String> {
    let Ok(dir) = crate::models::model_dir(None) else {
        return Vec::new();
    };
    dir.installed()
        .models
        .iter()
        .filter(|e| matches!(dir.state(e), filia_models::State::Installed(_)))
        .map(|e| e.kind().to_string())
        .collect()
}

impl phase5::Runner for SandboxRunner {
    fn android(&self) -> phase5::Android {
        match &self.inner {
            Inner::Vm(o) if o.android.is_some() => phase5::Android::Ready,
            Inner::Vm(o) => match &o.android_problem {
                Some(why) => phase5::Android::Problem(filia_sandbox::safe(why)),
                None => phase5::Android::NotSelected,
            },
            Inner::Containers { .. } => phase5::Android::NotSelected,
        }
    }

    fn name(&self) -> String {
        match &self.inner {
            Inner::Containers { opts, parallel } => {
                let e = &opts.engine;
                format!(
                    "{}{}, {} at a time",
                    e.program,
                    e.runtime
                        .as_deref()
                        .map(|r| format!(" (runtime {r})"))
                        .unwrap_or_default(),
                    parallel
                )
            }
            Inner::Vm(o) => format!(
                "the VM sandbox ({}), {}",
                filia_sandbox::safe(&o.describe()),
                if o.parallel > 0 {
                    format!("up to {} VMs at a time", o.parallel)
                } else {
                    "as many VMs at a time as RAM and CPUs allow".into()
                }
            ),
        }
    }

    fn run(
        &self,
        files: &[(FileId, PathBuf)],
        deadline: Option<Instant>,
        done: &(dyn Fn(&Opened) + Sync),
    ) -> Vec<Opened> {
        let paths: Vec<PathBuf> = files.iter().map(|(_, p)| p.clone()).collect();
        let convert = |o: &filia_sandbox::pool::Outcome| {
            let file = files[o.index].0;
            Opened {
                file,
                findings: o
                    .report
                    .as_ref()
                    .map(|r| filia_sandbox::to_core(r, file))
                    .unwrap_or_default(),
                errors: o.errors.iter().map(|e| filia_sandbox::safe(e)).collect(),
                opened: o.report.is_some(),
                runs: o.report.as_ref().map(runs_of).unwrap_or_default(),
                artifacts: o
                    .report
                    .as_ref()
                    .map(|r| r.artifacts.clone())
                    .unwrap_or_default(),
            }
        };
        let outcomes = match &self.inner {
            Inner::Containers { opts, parallel } => {
                filia_sandbox::pool::run_until(&paths, opts, *parallel, deadline, &|o| {
                    done(&convert(o));
                })
            }
            Inner::Vm(o) => filia_sandbox::vm::run_until(&paths, o, deadline, &|x| {
                done(&convert(x));
            }),
        };
        outcomes.iter().map(convert).collect()
    }
}

/// The program runs of a sandbox report, each with its findings.
pub fn runs_of(r: &filia_sandbox::Report) -> Vec<filia_core::SandboxRun> {
    r.runs
        .iter()
        .map(|run| {
            let mine: Vec<&filia_sandbox::Finding> =
                r.findings.iter().filter(|f| f.tool == run.tool).collect();
            let mut rules: Vec<String> = Vec::new();
            for f in &mine {
                if !rules.contains(&f.rule) {
                    rules.push(f.rule.clone());
                }
            }
            filia_core::SandboxRun {
                tool: filia_sandbox::safe(&run.tool),
                kind: r.kind.clone(),
                exit_code: run.exit_code,
                timed_out: run.timed_out,
                limit: run.disk_limit || run.out_of_memory,
                ms: (run.seconds * 1000.0) as u64,
                rules,
                worst: mine.iter().map(|f| f.severity).max(),
                syscalls: run.syscalls,
                extracted: run.extracted as u64,
            }
        })
        .collect()
}

/// Ctrl-C or SIGTERM: remove this run's containers, stop its VMs and the sinks it started,
/// before leaving.
pub fn remove_containers_on_interrupt() {
    let _ = ctrlc::set_handler(|| {
        if crate::android::GRACEFUL.load(std::sync::atomic::Ordering::SeqCst) {
            // the phone's phase: stop its VM, record where it stopped, then end normally
            crate::android::STOP.store(true, std::sync::atomic::Ordering::SeqCst);
            let v = filia_sandbox::vm::stop_live();
            eprintln!("stopping: ended {v} VM run(s); the file being opened stays pending");
            return;
        }
        let n = filia_sandbox::remove_live();
        let v = filia_sandbox::vm::stop_live();
        eprintln!("interrupted: removed {n} sandbox container(s), stopped {v} VM run(s)");
        std::process::exit(130);
    });
}

fn settings(cfg: &ConfigArgs) -> Result<filia_config::Config> {
    Ok(crate::config::effective(cfg, None, false)?.config)
}

pub fn sandbox(args: SandboxArgs) -> Result<()> {
    remove_containers_on_interrupt();
    let new = match &args.command {
        SandboxCommand::Check(_) => "bundle check",
        SandboxCommand::Build(_) => "bundle prepare",
        SandboxCommand::Install(_) => "bundle install BUNDLE",
        SandboxCommand::Activate(_) => {
            "scan (it activates Android after a reboot by itself; `filia bundle install` does it after installing)"
        }
        SandboxCommand::Baseline(_) => {
            "bundle baseline [--android DIR] (bundle install learns them by itself)"
        }
        SandboxCommand::Scripts(_) => "bundle scripts",
        SandboxCommand::Open(a) if !a.command.is_empty() => "dev sandbox-run FILE… -- COMMAND",
        SandboxCommand::Open(_) => "scan FILE (with [sandbox] enabled = true in the setup)",
        SandboxCommand::Run(r) if r.dry_run => "scan --update RESULT --dry-run",
        SandboxCommand::Run(_) => {
            "scan --update RESULT (with [sandbox] enabled = true in the setup)"
        }
        SandboxCommand::Clean(_) => "bundle clean",
    };
    let old = match &args.command {
        SandboxCommand::Check(_) => "sandbox check",
        SandboxCommand::Build(_) => "sandbox build",
        SandboxCommand::Install(_) => "sandbox install",
        SandboxCommand::Activate(_) => "sandbox activate",
        SandboxCommand::Baseline(_) => "sandbox baseline",
        SandboxCommand::Scripts(_) => "sandbox scripts",
        SandboxCommand::Open(_) => "sandbox open",
        SandboxCommand::Run(_) => "sandbox run",
        SandboxCommand::Clean(_) => "sandbox clean",
    };
    crate::deprecated(old, new);
    match args.command {
        SandboxCommand::Check(a) => {
            let s = settings(&a.cfg)?.sandbox;
            let ready = if s.engine == "vm" {
                check_vm(&s)?
            } else {
                check(&s)?
            };
            if !ready {
                std::process::exit(1);
            }
            Ok(())
        }
        SandboxCommand::Build(a) => build(a),
        SandboxCommand::Install(a) => install(a),
        SandboxCommand::Activate(a) => activate(a),
        SandboxCommand::Baseline(a) => baseline(a),
        SandboxCommand::Scripts(a) => {
            let s = settings(&a.cfg)?.sandbox;
            println!("{}", scripts_folder(&s)?.display());
            Ok(())
        }
        SandboxCommand::Open(a) => open(a),
        SandboxCommand::Run(a) => run(a),
        SandboxCommand::Clean(a) => clean(&settings(&a.cfg)?.sandbox),
    }
}

/// The folder of the sandbox scripts (written read-only from this binary and checked).
pub fn scripts_folder(s: &filia_config::Sandbox) -> Result<PathBuf> {
    Ok(setup_paths(s)?.1)
}

/// Removes containers left behind by an interrupted run; engine "vm": stops the sink VMs.
pub fn clean(s: &filia_config::Sandbox) -> Result<()> {
    if s.engine == "vm" {
        let n = filia_sandbox::vm::stop_live();
        let o = vm_options(s).map_err(anyhow::Error::msg)?;
        for dir in [None, Some("android")] {
            let mut c = std::process::Command::new(o.scripts.join("vm/sink-pool.sh"));
            filia_sandbox::vm::clean_env(&mut c);
            c.arg("stop").env("IMG", &o.linux.dir);
            if let Some(d) = dir {
                let tmp = std::env::var_os("TMPDIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| "/tmp".into());
                c.env(
                    "FILIA_SINK_DIR",
                    tmp.join(format!(
                        "filia-sink-{d}-{}",
                        filia_sandbox::scripts::my_uid().unwrap_or(0)
                    )),
                );
            }
            let _ = c.status();
        }
        eprintln!("Stopped the sink VMs ({n} VM run(s) of this process).");
        return Ok(());
    }
    let e = find_engine(s).map_err(anyhow::Error::msg)?;
    let n = filia_sandbox::clean(&e).context("cannot list the sandbox containers")?;
    eprintln!("Removed {n} sandbox container(s).");
    Ok(())
}

fn build(a: BuildArgs) -> Result<()> {
    let s = settings(&a.cfg)?.sandbox;
    let version = a
        .version
        .clone()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        || version.is_empty()
    {
        bail!("--version: letters, digits, \".\", \"_\", \"-\" only");
    }
    let cmd = filia_sandbox::bundles::bundle_command(&s.guests, s.watermark.as_str(), &version);
    if s.engine != "vm" {
        let e = find_engine(&s).map_err(anyhow::Error::msg)?;
        let tag = filia_sandbox::build_image(&e).context("cannot build the sandbox image")?;
        eprintln!("Built {tag}.");
        eprintln!(
            "Selected for analysis: guests {}; watermark runtime \"{}\". Its VM sub-bundles ({}), for engine = \"vm\": on an online machine, from FILia's source:\n  {cmd}",
            filia_sandbox::safe(&s.guests.join(", ")),
            s.watermark.as_str(),
            filia_sandbox::bundles::needed(&s.guests).join(", "),
        );
        return Ok(());
    }
    // the recipes need FILia's source tree (the sensor is built from it): a clone
    let source = a.source.clone().or_else(|| {
        std::env::current_dir()
            .ok()
            .filter(|d| d.join("crates/filia-sandbox/bundle.sh").is_file())
    });
    let Some(source) = source else {
        eprintln!(
            "The VM sub-bundles are built from FILia's source on an online machine (Docker or Podman, KVM and an x86-64-v3 CPU for Android; docs/ANALYSIS-HOST.md section 2). In a clone of FILia (git clone --recurse-submodules https://github.com/bevisalabs/FILia.git), run\n  filia sandbox build --source . --out DIR\nor directly:\n  {cmd}\nthen, on the analysis host: filia sandbox install DIR/filia-sandbox-vm-{version}.tar{}",
            if filia_sandbox::bundles::needed(&s.guests).contains(&"android") {
                format!(" and DIR/filia-sandbox-android-{version}.tar")
            } else {
                String::new()
            }
        );
        return Ok(());
    };
    let script = source.join("crates/filia-sandbox/bundle.sh");
    if !script.is_file() {
        bail!(
            "{} is not FILia's source tree (no crates/filia-sandbox/bundle.sh)",
            filia_sandbox::safe(&source.display().to_string())
        );
    }
    std::fs::create_dir_all(&a.out).with_context(|| format!("cannot make {}", a.out.display()))?;
    let out = std::path::absolute(&a.out)?;
    eprintln!("Online bundle step: {cmd} (out: {})", out.display());
    // the user's own online step: the environment stays (Docker, proxies, FILIA_ANDROID_WORK)
    let st = std::process::Command::new(&script)
        .args([
            "--guests",
            &filia_sandbox::bundles::needed(&s.guests).join(","),
        ])
        .args(["--watermark", s.watermark.as_str(), "--version", &version])
        .arg("--out")
        .arg(&out)
        .status()
        .context("cannot run bundle.sh")?;
    if !st.success() {
        bail!("bundle.sh failed ({st})");
    }
    eprintln!(
        "Move the tar file(s) to the analysis host, compare the sha256 printed above, then: filia sandbox install FILE.tar"
    );
    Ok(())
}

/// `filia bundle prepare`, the sandbox part: engine "vm" builds the sub-bundles of `[sandbox]
/// guests` and `watermark` with FILia's source tree (`bundle.sh`, online) into `out` and
/// returns their files; a container engine builds its image on this machine (not part of a
/// bundle) and returns none.
pub fn prepare_sub_bundles(
    s: &filia_config::Sandbox,
    source: Option<&std::path::Path>,
    out: &std::path::Path,
    version: &str,
) -> Result<Vec<PathBuf>> {
    let needed = filia_sandbox::bundles::needed(&s.guests);
    if s.engine != "vm" {
        let e = find_engine(s).map_err(anyhow::Error::msg)?;
        let tag = filia_sandbox::build_image(&e).context("cannot build the sandbox image")?;
        eprintln!(
            "Built the container image {tag} on this machine (engine {}; it stays in the engine, not in the bundle).",
            e.program
        );
        return Ok(Vec::new());
    }
    let source = source.map(std::path::Path::to_path_buf).or_else(|| {
        std::env::current_dir()
            .ok()
            .filter(|d| d.join("crates/filia-sandbox/bundle.sh").is_file())
    });
    let Some(source) = source else {
        bail!(
            "the sandbox sub-bundles ({}) are built from FILia's source on an online machine (Docker or Podman, KVM, and an x86-64-v3 CPU for Android; docs/ANALYSIS-HOST.md section 2): run this in a clone of FILia (git clone --recurse-submodules https://github.com/bevisalabs/FILia.git), or give it with --source DIR; sub-bundles built before: --sub-bundles DIR",
            needed.join(", ")
        );
    };
    let script = source.join("crates/filia-sandbox/bundle.sh");
    if !script.is_file() {
        bail!(
            "{} is not FILia's source tree (no crates/filia-sandbox/bundle.sh)",
            filia_sandbox::safe(&source.display().to_string())
        );
    }
    eprintln!(
        "Sandbox: {} (out: {})",
        filia_sandbox::bundles::bundle_command(&s.guests, s.watermark.as_str(), version),
        out.display()
    );
    // the user's own online step: the environment stays (Docker, proxies, FILIA_ANDROID_WORK)
    let st = std::process::Command::new(&script)
        .args(["--guests", &needed.join(",")])
        .args(["--watermark", s.watermark.as_str(), "--version", version])
        .arg("--out")
        .arg(out)
        .status()
        .context("cannot run bundle.sh")?;
    if !st.success() {
        bail!("bundle.sh failed ({st})");
    }
    needed
        .iter()
        .map(|g| {
            let p = out.join(sub_bundle_name(g, version));
            if p.is_file() {
                Ok(p)
            } else {
                bail!("bundle.sh did not write {}", p.display())
            }
        })
        .collect()
}

/// `filia bundle check`, the sandbox part: prints the state; whether phase 5 can run.
pub fn check_ready(s: &filia_config::Sandbox) -> Result<bool> {
    if s.engine == "vm" {
        check_vm(s)
    } else {
        check(s)
    }
}

/// The file name of a sub-bundle: `filia-sandbox-vm-V.tar`, `filia-sandbox-android-V.tar`.
pub fn sub_bundle_name(guest: &str, version: &str) -> String {
    let head = if guest == "android" { "android" } else { "vm" };
    format!("filia-sandbox-{head}-{version}.tar")
}

/// The scripts and the data folder for `install`, `activate`, `baseline`.
fn setup_paths(s: &filia_config::Sandbox) -> Result<(PathBuf, PathBuf)> {
    let data = data_dir().map_err(anyhow::Error::msg)?;
    let scripts = scripts_dir(s, &data).map_err(anyhow::Error::msg)?;
    Ok((data, scripts))
}

fn finished(what: &str, st: std::process::ExitStatus) -> Result<()> {
    if st.success() {
        Ok(())
    } else {
        bail!("{what} failed ({st})")
    }
}

fn install(a: InstallArgs) -> Result<()> {
    let s = settings(&a.cfg)?.sandbox;
    install_sub_bundle(&s, &a.bundle, a.no_activate, true)
}

/// Installs one sub-bundle (`filia-sandbox-vm-V.tar` or `filia-sandbox-android-V.tar`) with
/// the scripts' own checks (expected members only, every file against its SHA256SUMS,
/// read-only). Android is activated too (and its baselines learned from the samples folder)
/// unless `no_activate`. `hint`: say what comes next.
pub fn install_sub_bundle(
    s: &filia_config::Sandbox,
    bundle: &std::path::Path,
    no_activate: bool,
    hint: bool,
) -> Result<()> {
    use filia_sandbox::vm::{Guest, bundle_name, foreground};
    use std::ffi::OsStr;
    let Some((guest, version)) = bundle_name(bundle) else {
        bail!(
            "{}: not a sub-bundle's name (filia-sandbox-vm-VERSION.tar or filia-sandbox-android-VERSION.tar)",
            filia_sandbox::safe(&bundle.display().to_string())
        );
    };
    let (data, scripts) = setup_paths(s)?;
    let tar = std::path::absolute(bundle)?;
    match guest {
        Guest::Linux => {
            let dest = data.join("vm").join(&version);
            finished(
                "install-image.sh",
                foreground(
                    &scripts.join("vm/install-image.sh"),
                    &[tar.as_os_str(), dest.as_os_str()],
                    &[],
                )?,
            )?;
            if hint {
                eprintln!(
                    "Next: `filia sandbox baseline` (once per image: what each program always does on harmless files), then `filia sandbox check`."
                );
            }
        }
        Guest::Android => {
            let dest = data.join("android").join(&version);
            let ram = ram_folder();
            let inst = filia_sandbox::bundles::installed(&data, &ram);
            let linux = linux_bundle(s, &inst).map_err(|e| {
                anyhow::anyhow!("{e} (the Android runs' sink comes from it: install it first)")
            })?;
            let mut env: Vec<(&str, &OsStr)> = vec![
                ("FILIA_ANDROID_VB", ram.as_os_str()),
                ("SINK_VERSION", OsStr::new(&linux.version)),
                ("IMG", linux.dir.as_os_str()),
            ];
            let bl = data.join("android-baseline");
            let samples = data.join("android-samples");
            env.push(("ANDROID_BASELINE", bl.as_os_str()));
            env.push(("ANDROID_SAMPLES", samples.as_os_str()));
            if no_activate {
                env.push(("NO_ACTIVATE", OsStr::new("1")));
            }
            finished(
                "install-android.sh",
                foreground(
                    &scripts.join("android-spike/install-android.sh"),
                    &[tar.as_os_str(), dest.as_os_str()],
                    &env,
                )?,
            )?;
        }
    }
    Ok(())
}

fn newest_android(
    data: &std::path::Path,
    version: Option<&str>,
) -> Result<filia_sandbox::bundles::Installed> {
    let inst = filia_sandbox::bundles::installed(data, &ram_folder());
    inst.into_iter()
        .filter(|i| i.guest == "android")
        .find(|i| version.is_none_or(|v| i.version == v))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no Android sub-bundle{} is installed (`filia bundle install` of a bundle with it)",
                version.map(|v| format!(" {v}")).unwrap_or_default()
            )
        })
}

fn activate(a: ActivateArgs) -> Result<()> {
    let c = settings(&a.cfg)?;
    activate_android(&c.sandbox, &c.performance, a.version.as_deref(), false)
}

fn baseline(a: BaselineArgs) -> Result<()> {
    let s = settings(&a.cfg)?.sandbox;
    match &a.android {
        Some(dir) => learn_android_baseline(&s, dir.as_deref(), a.repeat),
        None => learn_baseline(&s, a.repeat),
    }
}

/// The phone's baselines (`android-relearn.sh`) from the benign files in `samples` (default
/// `android-samples` in the data folder), for the activated snapshot.
pub fn learn_android_baseline(
    s: &filia_config::Sandbox,
    samples: Option<&std::path::Path>,
    repeat: u32,
) -> Result<()> {
    use std::ffi::OsStr;
    let (data, scripts) = setup_paths(s)?;
    let inst = filia_sandbox::bundles::installed(&data, &ram_folder());
    let linux = linux_bundle(s, &inst).map_err(anyhow::Error::msg)?;
    let android = newest_android(&data, None)?;
    let samples = match samples {
        None => data.join("android-samples"),
        Some(d) => std::path::absolute(d)?,
    };
    let repeat = repeat.max(1).to_string();
    let ram = ram_folder();
    let bl = data.join("android-baseline");
    finished(
        "android-relearn.sh",
        filia_sandbox::vm::foreground(
            &scripts.join("android-spike/android-relearn.sh"),
            &[samples.as_os_str(), OsStr::new(&repeat)],
            &[
                ("FILIA_ANDROID", android.dir.as_os_str()),
                ("FILIA_ANDROID_VB", ram.as_os_str()),
                ("SINK_VERSION", OsStr::new(&linux.version)),
                ("IMG", linux.dir.as_os_str()),
                ("ANDROID_BASELINE", bl.as_os_str()),
            ],
        )?,
    )
}

/// The Linux baseline (`vm/baseline.sh`): what each program always does on harmless files, for
/// the installed Linux sub-bundle `[sandbox] vm_version` names (or the newest).
pub fn learn_baseline(s: &filia_config::Sandbox, repeat: u32) -> Result<()> {
    use std::ffi::OsStr;
    let (data, scripts) = setup_paths(s)?;
    let inst = filia_sandbox::bundles::installed(&data, &ram_folder());
    let linux = linux_bundle(s, &inst).map_err(anyhow::Error::msg)?;
    let repeat = repeat.max(1).to_string();
    let par = (if s.parallel > 0 { s.parallel } else { 4 }).to_string();
    finished(
        "baseline.sh",
        filia_sandbox::vm::foreground(
            &scripts.join("vm/baseline.sh"),
            &[OsStr::new(&repeat)],
            &[
                ("IMG", linux.dir.as_os_str()),
                ("VERSION", OsStr::new(&linux.version)),
                ("PARALLEL", OsStr::new(&par)),
            ],
        )?,
    )
}

/// `filia sandbox check` for engine "vm": the host (host-check.sh), the scripts, the
/// sub-bundles, the baselines, the sink and Android's activation.
pub fn check_vm(s: &filia_config::Sandbox) -> Result<bool> {
    use filia_sandbox::{safe, vm};
    let shown = |p: &std::path::Path| safe(&p.display().to_string());
    println!(
        "Engine:   vm (FILia's own KVM VMs, a fresh jailed QEMU per program run; no container engine)"
    );
    let data = data_dir().map_err(anyhow::Error::msg)?;
    let mut ready = true;
    let scripts = match scripts_dir(s, &data) {
        Ok(d) => {
            println!(
                "Scripts:  {} ({})",
                shown(&d),
                if s.vm_scripts.as_os_str().is_empty() {
                    "built into this binary, checked"
                } else {
                    "sandbox.vm_scripts"
                }
            );
            Some(d)
        }
        Err(e) => {
            println!("Scripts:  {}", safe(&e));
            ready = false;
            None
        }
    };
    let ram = ram_folder();
    let android = s.guests.iter().any(|g| g == "android");
    let mut android_host_ok = true;
    if let Some(d) = &scripts {
        match vm::host_check(d, android, &ram) {
            Ok(lines) => {
                let fails = lines.iter().filter(|l| l.level == "FAIL").count();
                let warns = lines.iter().filter(|l| l.level == "WARN").count();
                println!(
                    "Host:     {} checks, {warns} warning(s), {fails} failure(s) (vm/host-check.sh{})",
                    lines.len(),
                    if android { " --android" } else { "" }
                );
                for l in &lines {
                    if l.level != "OK" {
                        println!("  {:<5} {}", l.level, l.text);
                    }
                }
                // the Android checks' failures keep only the phone from running
                ready &= !lines
                    .iter()
                    .any(|l| l.level == "FAIL" && !l.text.starts_with("Android:"));
                if lines
                    .iter()
                    .any(|l| l.level == "FAIL" && l.text.starts_with("Android:"))
                {
                    android_host_ok = false;
                }
            }
            Err(e) => {
                println!("Host:     host-check.sh did not run: {e}");
                ready = false;
            }
        }
    }
    sub_bundles(s);
    let inst = filia_sandbox::bundles::installed(&data, &ram);
    match linux_bundle(s, &inst) {
        Ok(l) => {
            println!("Image:    linux {} in {}", safe(&l.version), shown(&l.dir));
            match vm::linux_baseline(&l) {
                Some((info, n)) => {
                    println!("Baseline: linux: {n} program/type pairs ({})", safe(&info))
                }
                None => println!(
                    "Baseline: linux: none: `filia bundle install` learns it (or `filia sandbox baseline`; without it only the items no baseline removes make findings)"
                ),
            }
            if let Some(d) = &scripts {
                println!("Sink:     {}", vm::sink_status(d, &l));
            }
            let auto = s.analyses.iter().any(|a| a == "auto");
            for (a, why) in analysis_states(s, &l) {
                match why {
                    None => println!("Analysis: {a}: ready"),
                    Some(w) => {
                        // one named in the setup must run; "auto" runs what is there
                        ready &= auto;
                        println!(
                            "Analysis: {a}: {}{}",
                            if auto {
                                "not run (auto): "
                            } else {
                                "NOT READY: "
                            },
                            safe(&w)
                        );
                    }
                }
            }
        }
        Err(e) => {
            println!("Image:    {e}");
            ready = false;
        }
    }
    if android {
        match inst.iter().find(|i| i.guest == "android") {
            Some(a) if a.active => {
                let bl = vm::android_baseline(&data, &ram, a);
                println!(
                    "Android:  {} activated in {}{}",
                    safe(&a.version),
                    shown(&ram),
                    match bl {
                        Some((id, t)) if !t.is_empty() =>
                            format!("; baselines of snapshot {id}: {}", t.join(", ")),
                        Some((id, _)) => format!(
                            "; no baselines for snapshot {id} yet: filia sandbox baseline --android"
                        ),
                        None => String::new(),
                    }
                );
            }
            Some(a) => println!(
                "Android:  {} installed, not activated (after a reboot): the next scan that needs it activates it",
                safe(&a.version)
            ),
            None => println!(
                "Android:  selected, not installed: filia bundle prepare (online), then filia bundle install BUNDLE"
            ),
        }
        // the kept snapshot and its baselines: notes, they never keep a scan from running
        if let (Some(d), Some(a)) = (&scripts, inst.iter().find(|i| i.guest == "android")) {
            match vm::android_kept(d, &data, &ram, a) {
                Ok(lines) => lines.iter().for_each(|l| println!("  {l}")),
                Err(e) => println!("  the kept snapshot was not checked: {e}"),
            }
        }
    }
    match vm_options(s) {
        Ok(o) if ready => {
            let android_not = o.android_problem.clone().or_else(|| {
                (android && !android_host_ok)
                    .then(|| "the host fails the Android checks above".to_string())
            });
            println!(
                "Phase 5:  ready (the VM sandbox: {}{})",
                safe(&o.describe()),
                android_not
                    .map(|p| format!("; Android not: {}", safe(&p)))
                    .unwrap_or_default()
            );
            Ok(true)
        }
        Ok(_) => {
            println!("Phase 5:  not ready: see the failures above");
            Ok(false)
        }
        Err(why) => {
            println!("Phase 5:  not ready: {}", safe(&why));
            Ok(false)
        }
    }
}

pub fn check(s: &filia_config::Sandbox) -> Result<bool> {
    // the engine phase 5 would use; else the configured one, to say what is wrong
    let e = find_engine(s)
        .ok()
        .or_else(|| Engine::find((s.engine != "auto").then_some(s.engine.as_str())));
    let st = filia_sandbox::check(e.as_ref());
    println!("Engine:   {}", st.engine.as_deref().unwrap_or("none"));
    if let Some(v) = &st.version {
        println!("Version:  {v}");
    }
    if let Some(r) = st.rootless {
        println!(
            "Rootless: {}",
            if r {
                "yes"
            } else {
                "no (the engine runs as root)"
            }
        );
    }
    if !st.runtimes.is_empty() {
        println!("Runtimes: {}", st.runtimes.join(", "));
    }
    println!(
        "Image:    {} {}",
        st.image,
        if st.image_present {
            "present"
        } else {
            "missing: run `filia bundle prepare` once"
        }
    );
    if let Some(p) = &st.problem {
        println!("Problem:  {p}");
    }
    sub_bundles(s);
    match options(s, &[]) {
        Ok(o) => {
            println!(
                "Phase 5:  ready ({}{}, {} at a time)",
                o.engine.program,
                o.engine
                    .runtime
                    .as_deref()
                    .map(|r| format!(", runtime {r}"))
                    .unwrap_or_else(|| ", host kernel".into()),
                parallel(s)
            );
            Ok(true)
        }
        Err(why) => {
            println!("Phase 5:  not ready: {why}");
            Ok(false)
        }
    }
}

/// The sub-bundles: selected, installed, fitting (`[sandbox] guests`, `watermark`).
fn sub_bundles(s: &filia_config::Sandbox) {
    use filia_sandbox::bundles;
    let data = crate::models::data_dir().unwrap_or_default();
    let ram = std::env::var_os("FILIA_ANDROID_VB")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/run/filia-vb".into());
    let inst = bundles::installed(&data, &ram);
    let safe = |p: &std::path::Path| filia_sandbox::safe(&p.display().to_string());
    println!(
        "Selected: guests {}; watermark runtime \"{}\" (sub-bundles: {})",
        filia_sandbox::safe(&s.guests.join(", ")),
        s.watermark.as_str(),
        bundles::needed(&s.guests).join(", ")
    );
    for i in &inst {
        println!(
            "Bundle:   {} {} in {}{}{}",
            i.guest,
            filia_sandbox::safe(&i.version),
            safe(&i.dir),
            i.watermark
                .map(|w| format!(", watermark runtime \"{w}\""))
                .unwrap_or_default(),
            if i.active { "" } else { ", not activated" }
        );
    }
    let mut p = s.guest_problems();
    p.extend(bundles::problems(&s.guests, s.watermark.as_str(), &inst));
    for l in &p {
        println!("Bundles:  {}", filia_sandbox::safe(l));
    }
    if !p.is_empty() {
        println!(
            "          build: {}",
            bundles::bundle_command(&s.guests, s.watermark.as_str(), env!("CARGO_PKG_VERSION"))
        );
    }
}

/// `filia dev sandbox-run FILE… [-- COMMAND]` (and the old `sandbox open`): the files opened
/// with the setup's sandbox, or with a program of your own in the container image.
pub fn open(a: OpenArgs) -> Result<()> {
    let s = settings(&a.cfg)?.sandbox;
    let outcomes = if s.engine == "vm" {
        if !a.command.is_empty() {
            bail!(
                "a command of your own (-- COMMAND) runs only with a container engine; engine \"vm\" runs the programs of each file type"
            );
        }
        let o = vm_options(&s).map_err(anyhow::Error::msg)?;
        filia_sandbox::vm::run_until(&a.files, &o, None, &|_| {})
    } else {
        let opts = options(&s, &a.command).map_err(anyhow::Error::msg)?;
        filia_sandbox::pool::run_all(&a.files, &opts, parallel(&s), &|_| {})
    };
    let mut worst: Option<Severity> = None;
    let mut failed = false;
    for o in outcomes {
        for e in &o.errors {
            eprintln!(
                "{}: {}",
                filia_sandbox::safe(&o.path.display().to_string()),
                filia_sandbox::safe(e)
            );
            failed = true;
        }
        let Some(report) = o.report else { continue };
        worst = worst.max(report.worst());
        if a.json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            filia_sandbox::print(&report, &mut std::io::stdout())?;
        }
    }
    if failed {
        bail!("some files could not be opened in the sandbox");
    }
    if let (Some(limit), Some(w)) = (a.fail_on, worst)
        && w >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}

fn run(a: RunArgs) -> Result<()> {
    let store = filia_store::Store::open(&a.result)
        .with_context(|| format!("cannot open {}", a.result.display()))?;
    let mut report = store.load_report().context("cannot read the result")?;
    drop(store);
    let e = crate::config::effective(
        &a.cfg,
        report.config.as_ref().map(|r| (a.result.as_path(), r)),
        false,
    )?;
    let c = &e.config;
    if report.inspection.is_none() && c.sandbox.select == filia_config::SandboxSelect::Suspicious {
        eprintln!(
            "Note: the result has no static findings (scanned without inspect.enabled): \"suspicious\" selects nothing; try --set sandbox.select=in-scope"
        );
    }
    // the signals of the rules, for also_signals and "not fully inspected"
    let rules = filia_inspect::Ruleset::load(&c.inspect.rules)
        .context("cannot load the inspection rules")?;
    let ctx = phase5::Context::new(crate::config::scope(c), Some(&rules));
    if a.dry_run {
        let (_, files) = phase5::select(&report, &c.sandbox, &ctx);
        eprintln!(
            "Selected {} file(s) ({}).",
            files.len(),
            c.sandbox.describe_selection()
        );
        for f in &files {
            println!(
                "{}\t{}",
                filia_sandbox::safe(&report.files[f.file].path.display().to_string()),
                f.reason
            );
        }
        return Ok(());
    }
    let bar = crate::progress::SandboxBar::new(false);
    let r = runner(&c.sandbox);
    let runner_ref = r
        .as_ref()
        .map(|r| r as &dyn phase5::Runner)
        .map_err(Clone::clone);
    phase5::run(
        &mut report,
        &c.sandbox,
        &ctx,
        runner_ref,
        &|_, _| {},
        &|done, total| bar.set(done, total),
    );
    bar.finish();
    let out = a.output.clone().unwrap_or_else(|| a.result.clone());
    filia_store::write_report(&report, &out)
        .with_context(|| format!("cannot write {}", out.display()))?;
    phase5::print(&report);
    let p = report.sandbox.as_ref().expect("phase 5 ran");
    if !p.ran() {
        bail!(
            "the sandbox did not run; {} is unchanged but for the phase record",
            out.display()
        );
    }
    let worst = report
        .inspection
        .iter()
        .flat_map(|i| &i.findings)
        .filter(|f| filia_sandbox::is_rule(&f.rule))
        .map(|f| f.severity)
        .max();
    if let (Some(limit), Some(w)) = (a.fail_on, worst)
        && w >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}
