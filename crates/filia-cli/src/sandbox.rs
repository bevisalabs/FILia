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
    /// Remove containers left behind by an interrupted `open` (Ctrl-C).
    Clean(EngineArgs),
}

#[derive(clap::Args)]
struct OpenArgs {
    /// Archives or PDFs to open.
    #[arg(required = true)]
    files: Vec<PathBuf>,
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
    /// the host kernel. Without this flag, `open` refuses then.
    #[arg(long)]
    allow_shared_kernel: bool,
    /// Print the reports as JSON (one object per file and line).
    #[arg(long)]
    json: bool,
    /// Exit with status 1 if a finding of at least this severity is found.
    #[arg(long, value_parser = |s: &str| Severity::parse(s).ok_or("use info, low, medium or high"))]
    fail_on: Option<Severity>,
    /// Run this command instead (after --), `{in}` = the file, e.g.
    /// `-- sh -c 'cat {in} | wc -c'`.
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<String>,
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
        SandboxCommand::Clean(a) => {
            let e = engine(&a)?;
            let n = filia_sandbox::clean(&e).context("cannot list the sandbox containers")?;
            eprintln!("Removed {n} sandbox container(s).");
            Ok(())
        }
    }
}

fn open(a: OpenArgs) -> Result<()> {
    let mut e = engine(&a.engine)?;
    let status = filia_sandbox::check(Some(&e));
    e.runtime = match a.runtime.as_deref() {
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
    if !vm && !a.allow_shared_kernel {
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
    opts.timeout = Duration::from_secs(a.timeout.max(1));
    opts.memory = (a.memory != "none").then(|| a.memory.clone());
    opts.disk = (a.disk > 0).then_some(a.disk << 30);
    if !a.command.is_empty() {
        opts.tools.push(Tool::custom(&a.command));
    }
    let all = filia_sandbox::tools::all();
    for name in &a.tools {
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
    let mut worst: Option<Severity> = None;
    for f in &a.files {
        let report = filia_sandbox::open(f, &opts)
            .with_context(|| format!("cannot open {} in the sandbox", f.display()))?;
        worst = worst.max(report.worst());
        if a.json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            filia_sandbox::print(&report, &mut std::io::stdout())?;
        }
    }
    if let (Some(limit), Some(w)) = (a.fail_on, worst)
        && w >= limit
    {
        std::process::exit(1);
    }
    Ok(())
}
