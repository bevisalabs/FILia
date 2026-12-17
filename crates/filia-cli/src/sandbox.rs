//! `filia sandbox`: the detonation-chamber add-on on the command line, and
//! the runner of phase 5 of a scan ([`runner`]). Every option comes from the
//! `[sandbox]` table of the configuration (`-c FILE`, ./filia.toml,
//! `--set sandbox.…=…`), so a one-off command and a scan run the same way.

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
    /// Build the sandbox image (needs the network once; every run after that is offline).
    Build(Cfg),
    /// Open files with the real programs in throw-away containers and report
    /// what they tried to change, start or connect to.
    Open(OpenArgs),
    /// Phase 5 on an earlier result: open its files selected by `[sandbox]`
    /// (`select`, `min_severity`, `also_signals`, `max_time`) and add the
    /// findings to it.
    Run(RunArgs),
    /// Remove containers left behind by an interrupted run (Ctrl-C).
    Clean(Cfg),
}

#[derive(clap::Args)]
struct Cfg {
    /// The `[sandbox]` table applies (engine, runtime, limits).
    #[command(flatten)]
    cfg: ConfigArgs,
}

#[derive(clap::Args)]
struct OpenArgs {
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

/// A program on PATH (the engine runs on this machine, so its shims are here too).
fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

/// A Kata Containers runtime: registered by one of its usual names, or its
/// containerd shim on PATH (which Docker accepts without registration).
fn kata_runtime(registered: &[String]) -> Option<String> {
    let has = |n: &str| registered.iter().any(|r| r == n);
    for n in ["kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc"] {
        if has(n) {
            return Some(n.to_string());
        }
    }
    on_path("containerd-shim-kata-v2").then(|| "io.containerd.kata.v2".into())
}

/// The strongest runtime available: a VM per run (Kata Containers), then
/// gVisor.
fn default_runtime(registered: &[String]) -> Option<String> {
    if let Some(k) = kata_runtime(registered) {
        return Some(k);
    }
    let has = |n: &str| registered.iter().any(|r| r == n);
    for n in ["runsc", "gvisor"] {
        if has(n) {
            return Some(n.to_string());
        }
    }
    on_path("containerd-shim-runsc-v1").then(|| "io.containerd.runsc.v1".into())
}

/// `sandbox.engine` as a program name (`None`: podman, else docker).
fn engine_name(s: &filia_config::Sandbox) -> Option<&str> {
    (s.engine != "auto").then_some(s.engine.as_str())
}

fn find_engine(s: &filia_config::Sandbox) -> Result<Engine, String> {
    Engine::find(engine_name(s)).ok_or_else(|| match engine_name(s) {
        Some(e) => {
            format!("the container engine {e} (sandbox.engine) is not installed or does not run")
        }
        None => "no container engine found: install podman (rootless) or docker".to_string(),
    })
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
    let mut e = find_engine(s)?;
    let status = filia_sandbox::check(Some(&e));
    if let Some(p) = status.problem {
        return Err(format!(
            "the container engine {} does not work: {p}",
            e.program
        ));
    }
    e.runtime = match s.runtime.as_str() {
        // strongest available first: a VM per container (Kata Containers),
        // then gVisor's user-space kernel
        "auto" => default_runtime(&status.runtimes),
        "kata" => Some(kata_runtime(&status.runtimes).ok_or_else(|| {
            format!(
                "sandbox.runtime = \"kata\", but {} has no Kata Containers runtime here: install Kata Containers, or set sandbox.runtime = \"auto\" and sandbox.allow_shared_kernel = true",
                e.program
            )
        })?),
        "default" => None,
        r => Some(r.to_string()),
    };
    let vm = e.runtime.as_deref().is_some_and(|r| r.contains("kata"));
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
            "the sandbox image {} is missing: run `filia sandbox build` once",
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

/// The sandbox as the runner of phase 5.
pub struct SandboxRunner {
    opts: Options,
    parallel: usize,
}

/// The runner of phase 5 for `[sandbox]`, or why the sandbox cannot run.
pub fn runner(s: &filia_config::Sandbox) -> Result<SandboxRunner, String> {
    Ok(SandboxRunner {
        opts: options(s, &[])?,
        parallel: parallel(s),
    })
}

impl phase5::Runner for SandboxRunner {
    fn name(&self) -> String {
        let e = &self.opts.engine;
        format!(
            "{}{}, {} at a time",
            e.program,
            e.runtime
                .as_deref()
                .map(|r| format!(" (runtime {r})"))
                .unwrap_or_default(),
            self.parallel
        )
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
            }
        };
        filia_sandbox::pool::run_until(&paths, &self.opts, self.parallel, deadline, &|o| {
            done(&convert(o));
        })
        .iter()
        .map(convert)
        .collect()
    }
}

/// Ctrl-C or SIGTERM: remove this run's containers before leaving.
pub fn remove_containers_on_interrupt() {
    let _ = ctrlc::set_handler(|| {
        let n = filia_sandbox::remove_live();
        eprintln!("interrupted: removed {n} sandbox container(s)");
        std::process::exit(130);
    });
}

fn settings(cfg: &ConfigArgs) -> Result<filia_config::Config> {
    Ok(crate::config::effective(cfg, None, false)?.config)
}

pub fn sandbox(args: SandboxArgs) -> Result<()> {
    remove_containers_on_interrupt();
    match args.command {
        SandboxCommand::Check(a) => check(&settings(&a.cfg)?.sandbox),
        SandboxCommand::Build(a) => {
            let s = settings(&a.cfg)?.sandbox;
            let e = find_engine(&s).map_err(anyhow::Error::msg)?;
            let tag = filia_sandbox::build_image(&e).context("cannot build the sandbox image")?;
            eprintln!("Built {tag}.");
            Ok(())
        }
        SandboxCommand::Open(a) => open(a),
        SandboxCommand::Run(a) => run(a),
        SandboxCommand::Clean(a) => {
            let s = settings(&a.cfg)?.sandbox;
            let e = find_engine(&s).map_err(anyhow::Error::msg)?;
            let n = filia_sandbox::clean(&e).context("cannot list the sandbox containers")?;
            eprintln!("Removed {n} sandbox container(s).");
            Ok(())
        }
    }
}

fn check(s: &filia_config::Sandbox) -> Result<()> {
    let e = Engine::find(engine_name(s));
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
            "missing: run `filia sandbox build` once"
        }
    );
    if let Some(p) = &st.problem {
        println!("Problem:  {p}");
    }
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
            Ok(())
        }
        Err(why) => {
            println!("Phase 5:  not ready: {why}");
            std::process::exit(1);
        }
    }
}

fn open(a: OpenArgs) -> Result<()> {
    let s = settings(&a.cfg)?.sandbox;
    let opts = options(&s, &a.command).map_err(anyhow::Error::msg)?;
    let outcomes = filia_sandbox::pool::run_all(&a.files, &opts, parallel(&s), &|_| {});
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
