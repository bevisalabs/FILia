//! `filia sandbox`: the detonation-chamber add-on on the command line.
//! Nothing else in FILia uses it, so it stays off unless called.

use anyhow::{Context, Result, bail};
use filia_core::Severity;
use filia_sandbox::{Engine, Options, Tool};
use std::path::PathBuf;
use std::time::Duration;

#[derive(clap::Args)]
pub struct SandboxArgs {
    #[command(subcommand)]
    command: SandboxCommand,
}

#[derive(clap::Args)]
struct EngineArgs {
    /// Container engine: docker or podman. Default: docker when Kata
    /// Containers is installed (Kata does not support Podman), else podman if
    /// it answers, else docker; or $FILIA_SANDBOX_ENGINE.
    #[arg(long, value_name = "PROGRAM")]
    engine: Option<String>,
}

#[derive(clap::Subcommand)]
enum SandboxCommand {
    /// Show what this system offers: the engine, rootless or not, gVisor, the image.
    Check(EngineArgs),
    /// Build the sandbox image (needs the network once; every run after that is offline).
    Build(EngineArgs),
    /// Open files with the real programs in throw-away containers and report
    /// what they tried to change, start or connect to.
    Open(OpenArgs),
    /// After a scan: open the suspicious files (or all archives and PDFs, or
    /// all files) of a result in the sandbox and add the findings to it.
    Run(RunArgs),
    /// Remove containers left behind by an interrupted `open` or `run` (Ctrl-C).
    Clean(EngineArgs),
}

#[derive(clap::Args)]
struct RunOpts {
    #[command(flatten)]
    engine: EngineArgs,
    /// OCI runtime. Default, when the engine has one: Kata Containers (each
    /// run in its own lightweight VM), else runsc (gVisor, a user-space kernel
    /// between the programs and the host), else the engine's default;
    /// `--runtime runc` to choose that explicitly.
    #[arg(long, value_name = "NAME")]
    runtime: Option<String>,
    /// Program to open the files with (repeatable): unzip, 7z, bsdtar, unrar,
    /// pdfdetach, pdftotext. Default: the usual ones for each file's type.
    #[arg(long = "tool", value_name = "NAME")]
    tools: Vec<String>,
    /// Program runs at the same time; as many more are prepared ahead
    /// (container created, file copied in). Default: half the CPUs, at most 8.
    #[arg(long, value_name = "N")]
    parallel: Option<usize>,
    /// Time limit per program run, in seconds.
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    /// Memory limit per run (e.g. 2g); "none" for the engine's default.
    #[arg(long, default_value = "2g")]
    memory: String,
    /// Stop a run that writes more than this many GiB into its container
    /// (checked from outside every 2 s; reported, never silent); 0 = no limit.
    #[arg(long, value_name = "GIB", default_value_t = 20)]
    disk: u64,
    /// Run even without a VM per run (no Kata Containers): on gVisor, or on
    /// the host kernel. Without this flag, the sandbox refuses then.
    #[arg(long)]
    allow_shared_kernel: bool,
}

impl RunOpts {
    fn parallel(&self) -> usize {
        self.parallel.unwrap_or_else(|| {
            let cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
            (cpus / 2).clamp(1, 8)
        })
    }
}

#[derive(clap::Args)]
struct OpenArgs {
    /// Archives or PDFs to open.
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[command(flatten)]
    run: RunOpts,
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

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Select {
    /// Files with a static finding of at least --min.
    Suspicious,
    /// Those, and every archive, compressed file and PDF (by content).
    Containers,
    /// Every file of the scan.
    All,
}

#[derive(clap::Args)]
struct RunArgs {
    /// A result of `filia scan` (with --inspect for "suspicious").
    result: PathBuf,
    /// Which files to open in the sandbox.
    #[arg(long, value_enum, default_value = "suspicious")]
    select: Select,
    /// With --select suspicious or containers: the lowest static finding
    /// severity that makes a file suspicious.
    #[arg(long, default_value = "medium", value_parser = severity)]
    min: Severity,
    /// Write the result here instead of updating RESULT in place.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Only list the selected files, run nothing.
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    run: RunOpts,
    /// Exit with status 1 if a sandbox finding of at least this severity is found.
    #[arg(long, value_parser = severity)]
    fail_on: Option<Severity>,
}

fn severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| format!("{s:?}: use info, low, medium or high"))
}

fn engine(args: &EngineArgs) -> Result<Engine> {
    match Engine::find(args.engine.as_deref()) {
        Some(e) => Ok(e),
        None => bail!(
            "no container engine found{}: install podman (rootless) or docker",
            args.engine
                .as_deref()
                .map(|e| format!(" ({e} does not run)"))
                .unwrap_or_default()
        ),
    }
}

pub fn sandbox(args: SandboxArgs) -> Result<()> {
    // Ctrl-C or SIGTERM: remove this run's containers before leaving
    let _ = ctrlc::set_handler(|| {
        let n = filia_sandbox::remove_live();
        eprintln!("interrupted: removed {n} sandbox container(s)");
        std::process::exit(130);
    });
    match args.command {
        SandboxCommand::Check(a) => {
            let e = Engine::find(a.engine.as_deref());
            let s = filia_sandbox::check(e.as_ref());
            println!("Engine:   {}", s.engine.as_deref().unwrap_or("none"));
            if let Some(v) = &s.version {
                println!("Version:  {v}");
            }
            if let Some(r) = s.rootless {
                println!(
                    "Rootless: {}",
                    if r {
                        "yes"
                    } else {
                        "no (the engine runs as root)"
                    }
                );
            }
            if !s.runtimes.is_empty() {
                let gvisor = s.runtimes.iter().any(|r| r == "runsc");
                println!(
                    "Runtimes: {}{}",
                    s.runtimes.join(", "),
                    if gvisor {
                        " (gVisor available: --runtime runsc)"
                    } else {
                        ""
                    }
                );
            }
            println!(
                "Image:    {} {}",
                s.image,
                if s.image_present {
                    "present"
                } else {
                    "missing: run `filia sandbox build` once"
                }
            );
            if let Some(p) = &s.problem {
                println!("Problem:  {p}");
            }
            println!(
                "Status:   {}",
                if s.ready() { "ready" } else { "not ready" }
            );
            if !s.ready() {
                std::process::exit(1);
            }
            Ok(())
        }
        SandboxCommand::Build(a) => {
            let e = engine(&a)?;
            let tag = filia_sandbox::build_image(&e).context("cannot build the sandbox image")?;
            eprintln!("Built {tag}.");
            Ok(())
        }
        SandboxCommand::Open(a) => open(a),
        SandboxCommand::Run(a) => run(a),
        SandboxCommand::Clean(a) => {
            let e = engine(&a)?;
            let n = filia_sandbox::clean(&e).context("cannot list the sandbox containers")?;
            eprintln!("Removed {n} sandbox container(s).");
            Ok(())
        }
    }
}

/// The settings of a sandbox run, from the command line or `[sandbox]`.
pub struct Settings<'a> {
    pub engine: Option<&'a str>,
    pub runtime: Option<&'a str>,
    pub allow_shared_kernel: bool,
    pub tools: &'a [String],
    pub timeout: u64,
    pub memory: &'a str,
    /// Bytes; 0 = no limit.
    pub disk: u64,
}

fn options(o: &RunOpts, command: &[String]) -> Result<Options> {
    let mut opts = build(&Settings {
        engine: o.engine.engine.as_deref(),
        runtime: o.runtime.as_deref(),
        allow_shared_kernel: o.allow_shared_kernel,
        tools: &o.tools,
        timeout: o.timeout,
        memory: &o.memory,
        disk: o.disk << 30,
    })?;
    if !command.is_empty() {
        opts.tools.insert(0, Tool::custom(command));
    }
    Ok(opts)
}

/// Checks the engine, runtime and image, and says what is weaker than a VM
/// per run (on stderr).
pub fn build(s: &Settings) -> Result<Options> {
    let (e, status) = filia_sandbox::choose(s.engine, s.runtime).map_err(anyhow::Error::msg)?;
    if status.rootless == Some(false) {
        eprintln!(
            "Warning: {} runs as root here: a program that escaped its container would be root on this machine. Prefer rootless podman or rootless Docker.",
            e.program
        );
    }
    let vm = e.runtime.as_deref().is_some_and(filia_sandbox::is_kata);
    if !vm && !s.allow_shared_kernel {
        bail!(
            "no VM per run available: install Kata Containers on this analysis machine, \
             or allow the shared kernel (--allow-shared-kernel, sandbox.allow_shared_kernel) to run on {} anyway",
            e.runtime
                .as_deref()
                .map_or("the host kernel".to_string(), |r| format!(
                    "the {r} runtime"
                ))
        );
    }
    if e.runtime.is_none() {
        eprintln!(
            "Note: running on the host kernel (no Kata VM, no gVisor); a container is a weaker boundary than a VM."
        );
    }
    if let Some(p) = status.problem {
        bail!("the container engine does not work: {p}");
    }
    if !status.image_present {
        bail!(
            "the sandbox image {} is missing: run `filia sandbox build` once",
            status.image
        );
    }
    let mut opts = Options::new(e);
    opts.timeout = Duration::from_secs(s.timeout.max(1));
    opts.memory = (s.memory != "none").then(|| s.memory.to_string());
    opts.disk = (s.disk > 0).then_some(s.disk);
    let all = filia_sandbox::tools::all();
    for name in s.tools {
        match all.iter().find(|t| &t.name == name) {
            Some(t) => opts.tools.push(t.clone()),
            None => bail!(
                "unknown program {name:?}: use {}",
                all.iter()
                    .map(|t| t.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
    Ok(opts)
}

/// The sandbox add-on as phase 5 of a scan.
pub struct AddOn {
    pub opts: Options,
    pub parallel: usize,
}

impl AddOn {
    /// From `[sandbox]`; fails when no engine, runtime or image is usable.
    pub fn from_config(c: &filia_config::Sandbox) -> Result<Self> {
        let opts = build(&Settings {
            engine: Some(c.engine.as_str()),
            runtime: Some(c.runtime.as_str()),
            allow_shared_kernel: c.allow_shared_kernel,
            tools: &c.tools,
            timeout: c.timeout,
            memory: &c.memory,
            disk: c.disk,
        })?;
        let parallel = if c.parallel == 0 {
            std::thread::available_parallelism().map_or(2, |n| n.get())
        } else {
            c.parallel
        };
        Ok(Self { opts, parallel })
    }
}

impl crate::phase5::Runner for AddOn {
    fn name(&self) -> String {
        match &self.opts.engine.runtime {
            Some(r) => format!("{} ({r})", self.opts.engine.program),
            None => self.opts.engine.program.clone(),
        }
    }

    fn ruleset(&self) -> Option<(String, String)> {
        Some((filia_sandbox::RULESET.to_string(), filia_sandbox::ruleset()))
    }

    fn rules(&self, found: &[filia_core::Finding]) -> Vec<filia_core::RuleInfo> {
        filia_sandbox::rule_infos(found)
    }

    fn run(
        &self,
        report: &filia_core::ScanReport,
        files: &[filia_core::SandboxFile],
    ) -> Result<Vec<filia_core::Finding>> {
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|f| report.files[f.file].path.clone())
            .collect();
        let total = paths.len();
        let count = std::sync::atomic::AtomicUsize::new(0);
        let outcomes = filia_sandbox::pool::run_all(&paths, &self.opts, self.parallel, &|o| {
            let n = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let worst = o
                .report
                .as_ref()
                .and_then(|r| r.worst())
                .map_or("nothing remarkable", |s| s.as_str());
            eprintln!(
                "  sandbox [{n}/{total}] {}: {worst}",
                filia_sandbox::safe(&o.path.display().to_string()),
            );
            for e in &o.errors {
                eprintln!("    {}", filia_sandbox::safe(e));
            }
        });
        let mut found = Vec::new();
        let mut opened = 0usize;
        for o in &outcomes {
            if let Some(r) = &o.report {
                opened += 1;
                found.extend(filia_sandbox::to_core(r, files[o.index].file));
            }
        }
        if opened == 0 && total > 0 {
            bail!(
                "no file could be opened: {}",
                outcomes
                    .iter()
                    .flat_map(|o| o.errors.first())
                    .next()
                    .map_or("unknown error".to_string(), |e| filia_sandbox::safe(e))
            );
        }
        Ok(found)
    }
}

fn open(a: OpenArgs) -> Result<()> {
    let opts = options(&a.run, &a.command)?;
    let outcomes = filia_sandbox::pool::run_all(&a.files, &opts, a.run.parallel(), &|_| {});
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
    if report.inspection.is_none() && a.select == Select::Suspicious {
        eprintln!("Note: the result has no static findings (scan without inspection).");
    }
    // the same phase as `[sandbox]` in a scan, with the settings given here
    let settings = filia_config::Sandbox {
        enabled: true,
        select: match a.select {
            Select::Suspicious => filia_config::SandboxSelect::Suspicious,
            Select::Containers => filia_config::SandboxSelect::Containers,
            Select::All => filia_config::SandboxSelect::All,
        },
        min_severity: match a.min {
            Severity::Info => filia_config::MinSeverity::Info,
            Severity::Low => filia_config::MinSeverity::Low,
            Severity::Medium => filia_config::MinSeverity::Medium,
            Severity::High => filia_config::MinSeverity::High,
        },
        engine: a.run.engine.engine.clone().unwrap_or_else(|| "auto".into()),
        runtime: a.run.runtime.clone().unwrap_or_else(|| "auto".into()),
        allow_shared_kernel: a.run.allow_shared_kernel,
        tools: a.run.tools.clone(),
        timeout: a.run.timeout,
        memory: a.run.memory.clone(),
        disk: a.run.disk << 30,
        parallel: a.run.parallel(),
        ..filia_config::Sandbox::default()
    };
    if a.dry_run {
        let (matched, files) = crate::phase5::select(&report, &settings);
        eprintln!("Selected {matched} file(s).");
        for f in files {
            println!(
                "{}\t{}",
                filia_sandbox::safe(&report.files[f.file].path.display().to_string()),
                f.reason
            );
        }
        return Ok(());
    }
    let runner = AddOn::from_config(&settings)?;
    let started = std::time::Instant::now();
    crate::phase5::run(&mut report, &settings, Some(&runner));
    let out = a.output.clone().unwrap_or_else(|| a.result.clone());
    filia_store::write_report(&report, &out)
        .with_context(|| format!("cannot write {}", out.display()))?;
    let p = report.sandbox.as_ref();
    eprintln!(
        "{} ({:.0} s). Result: {}.",
        p.map_or("", |p| p.message.as_str()),
        started.elapsed().as_secs_f64(),
        out.display()
    );
    if p.is_some_and(|p| p.status == "failed") {
        bail!("the sandbox failed");
    }
    let opened: std::collections::HashSet<filia_core::FileId> =
        p.iter().flat_map(|p| &p.files).map(|f| f.file).collect();
    let worst = report
        .inspection
        .iter()
        .flat_map(|i| &i.findings)
        .filter(|f| {
            opened.contains(&f.file) && filia_sandbox::RULES.iter().any(|(id, _, _)| *id == f.rule)
        })
        .map(|f| f.severity)
        .max();
    if let (Some(limit), Some(w)) = (a.fail_on, worst)
        && w >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}
