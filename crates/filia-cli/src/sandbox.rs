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
    /// Container engine: podman or docker (default: podman if installed, else
    /// docker; or $FILIA_SANDBOX_ENGINE).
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

/// A program on PATH (the engine runs on this machine, so its shims are here too).
fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

/// The strongest runtime available: a VM per run (Kata Containers), then
/// gVisor; registered runtimes by name, shims found on PATH by their
/// containerd runtime type (which Docker accepts without registration).
fn default_runtime(registered: &[String]) -> Option<String> {
    let has = |n: &str| registered.iter().any(|r| r == n);
    for n in ["kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc"] {
        if has(n) {
            return Some(n.to_string());
        }
    }
    if on_path("containerd-shim-kata-v2") {
        return Some("io.containerd.kata.v2".into());
    }
    for n in ["runsc", "gvisor"] {
        if has(n) {
            return Some(n.to_string());
        }
    }
    on_path("containerd-shim-runsc-v1").then(|| "io.containerd.runsc.v1".into())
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

fn options(o: &RunOpts, command: &[String]) -> Result<Options> {
    let mut e = engine(&o.engine)?;
    let status = filia_sandbox::check(Some(&e));
    e.runtime = match o.runtime.as_deref() {
        Some("default") => None,
        Some(r) => Some(r.to_string()),
        // strongest available first: a VM per container (Kata Containers),
        // then gVisor's user-space kernel
        None => default_runtime(&status.runtimes),
    };
    if status.rootless == Some(false) {
        eprintln!(
            "Warning: {} runs as root here: a program that escaped its container would be root on this machine. Prefer rootless podman or rootless Docker.",
            e.program
        );
    }
    let vm = e.runtime.as_deref().is_some_and(|r| r.contains("kata"));
    if !vm && !o.allow_shared_kernel {
        bail!(
            "no VM per run available: install Kata Containers on this analysis machine, \
             or pass --allow-shared-kernel to run on {} anyway",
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
    opts.timeout = Duration::from_secs(o.timeout.max(1));
    opts.memory = (o.memory != "none").then(|| o.memory.clone());
    opts.disk = (o.disk > 0).then_some(o.disk << 30);
    if !command.is_empty() {
        opts.tools.push(Tool::custom(command));
    }
    let all = filia_sandbox::tools::all();
    for name in &o.tools {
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
    let ruleset = filia_sandbox::RULESET;
    let from_sandbox = |f: &filia_core::Finding, r: &filia_core::ScanReport| {
        r.inspection.as_ref().is_some_and(|i| {
            i.rules
                .iter()
                .any(|x| x.id == f.rule && x.ruleset.starts_with(ruleset))
        })
    };
    // the selection, by static findings and by content
    let mut suspicious = vec![false; report.files.len()];
    if let Some(i) = &report.inspection {
        for f in &i.findings {
            if f.severity >= a.min && !from_sandbox(f, &report) && f.file < suspicious.len() {
                suspicious[f.file] = true;
            }
        }
    } else if a.select != Select::All {
        eprintln!("Note: the result has no static findings (scan without --inspect).");
    }
    let mut chosen: Vec<usize> = Vec::new();
    let mut missing = 0u64;
    for (id, file) in report.files.iter().enumerate() {
        if file.size == 0 {
            continue;
        }
        let pick = match a.select {
            Select::All => true,
            Select::Suspicious => suspicious[id],
            Select::Containers => {
                suspicious[id]
                    || filia_sandbox::tools::sniff_file(&file.path)
                        .is_ok_and(|k| k != filia_sandbox::Kind::Other)
            }
        };
        if !pick {
            continue;
        }
        if file.path.is_file() {
            chosen.push(id);
        } else {
            missing += 1;
        }
    }
    eprintln!(
        "Selected {} file(s){}.",
        chosen.len(),
        if missing > 0 {
            format!(" ({missing} more are no longer where the scan found them)")
        } else {
            String::new()
        }
    );
    if a.dry_run {
        for id in &chosen {
            println!(
                "{}",
                filia_sandbox::safe(&report.files[*id].path.display().to_string())
            );
        }
        return Ok(());
    }
    if chosen.is_empty() {
        return Ok(());
    }
    let opts = options(&a.run, &[])?;
    let paths: Vec<PathBuf> = chosen
        .iter()
        .map(|&id| report.files[id].path.clone())
        .collect();
    let total = paths.len();
    let count = std::sync::atomic::AtomicUsize::new(0);
    let started = std::time::Instant::now();
    let outcomes = filia_sandbox::pool::run_all(&paths, &opts, a.run.parallel(), &|o| {
        let n = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let worst = o
            .report
            .as_ref()
            .and_then(|r| r.worst())
            .map_or("nothing remarkable", |s| s.as_str());
        eprintln!(
            "[{n}/{total}] {}: {}{}",
            filia_sandbox::safe(&o.path.display().to_string()),
            worst,
            if o.errors.is_empty() {
                ""
            } else {
                " (some programs could not run)"
            }
        );
    });
    // replace earlier sandbox findings of these files with the new ones
    let mut new: Vec<filia_core::Finding> = Vec::new();
    let mut errors = 0usize;
    for o in &outcomes {
        let id = chosen[o.index];
        if let Some(r) = &o.report {
            new.extend(filia_sandbox::to_core(r, id));
        }
        errors += o.errors.len();
        for e in &o.errors {
            eprintln!("  {}", filia_sandbox::safe(e));
        }
    }
    let redone: std::collections::HashSet<usize> = chosen.iter().copied().collect();
    let worst = new.iter().map(|f| f.severity).max();
    let inspection = report.inspection.get_or_insert_with(Default::default);
    let sandbox_rule = |id: &str, rules: &[filia_core::RuleInfo]| {
        rules
            .iter()
            .any(|x| x.id == id && x.ruleset.starts_with(ruleset))
    };
    let rules_before = inspection.rules.clone();
    inspection
        .findings
        .retain(|f| !(redone.contains(&f.file) && sandbox_rule(&f.rule, &rules_before)));
    inspection.findings.extend(new);
    inspection
        .findings
        .sort_by(|x, y| y.severity.cmp(&x.severity).then(x.file.cmp(&y.file)));
    // the sandbox rules: those that still have findings
    let all_sandbox: Vec<filia_core::Finding> = inspection
        .findings
        .iter()
        .filter(|f| {
            sandbox_rule(&f.rule, &rules_before)
                || filia_sandbox::RULES.iter().any(|(id, _, _)| *id == f.rule)
        })
        .cloned()
        .collect();
    inspection.rules.retain(|x| !x.ruleset.starts_with(ruleset));
    inspection
        .rules
        .extend(filia_sandbox::rule_infos(&all_sandbox));
    let name = filia_sandbox::ruleset();
    inspection.rulesets.retain(|r| !r.starts_with(ruleset));
    inspection.rulesets.push(name);
    let out = a.output.clone().unwrap_or_else(|| a.result.clone());
    filia_store::write_report(&report, &out)
        .with_context(|| format!("cannot write {}", out.display()))?;
    eprintln!(
        "Opened {total} file(s) in {:.0} s; {} program run(s) failed. Findings added to {}.",
        started.elapsed().as_secs_f64(),
        errors,
        out.display()
    );
    if let (Some(limit), Some(w)) = (a.fail_on, worst)
        && w >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}
