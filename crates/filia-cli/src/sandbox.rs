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
    /// Build the sandbox image (needs the network once; every run after that is offline), and
    /// say how to build the sub-bundles selected in `[sandbox] guests` and `watermark`.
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
                runs: o.report.as_ref().map(runs_of).unwrap_or_default(),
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
            // the VM sub-bundles are built from FILia's source (the recipes need the source
            // tree; the VM back-end is not part of this build yet)
            eprintln!(
                "Selected for analysis: guests {}; watermark runtime \"{}\". Its sub-bundles ({}): on an online machine, from FILia's source:\n  {}\nthen install them on the analysis host as that command prints; `filia sandbox check` shows what is installed.",
                filia_sandbox::safe(&s.guests.join(", ")),
                s.watermark.as_str(),
                filia_sandbox::bundles::needed(&s.guests).join(", "),
                filia_sandbox::bundles::bundle_command(
                    &s.guests,
                    s.watermark.as_str(),
                    env!("CARGO_PKG_VERSION")
                )
            );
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
            "missing: run `filia sandbox build` once"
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
            Ok(())
        }
        Err(why) => {
            println!("Phase 5:  not ready: {why}");
            std::process::exit(1);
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
