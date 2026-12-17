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
}

#[derive(clap::Args)]
struct OpenArgs {
    /// Archives or PDFs to open.
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[command(flatten)]
    engine: EngineArgs,
    /// OCI runtime, e.g. runsc to run the programs on gVisor instead of the host kernel.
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
    }
}

fn open(a: OpenArgs) -> Result<()> {
    let mut e = engine(&a.engine)?;
    e.runtime = a.runtime.clone();
    let status = filia_sandbox::check(Some(&e));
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
