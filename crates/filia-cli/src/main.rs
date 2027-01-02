//! `filia` command line interface.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use filia_core::{ScanOptions, ScanReport};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

mod android;
mod bench;
mod bundle;
mod check;
mod config;
mod features;
mod inspect;
mod kit;
mod models;
mod phase5;
mod progress;
mod rescan;
#[cfg(target_os = "linux")]
mod sandbox;
#[cfg(not(target_os = "linux"))]
#[path = "sandbox_other.rs"]
mod sandbox;
mod setup;

#[derive(Parser)]
#[command(
    name = "filia",
    version = filia_core::VERSION,
    about = "Find duplicate files and files with hidden content (read-only: nothing is ever modified)",
    after_help = "Three jobs, three commands: checksums -> `filia index`; analysis -> `filia scan` \
(what it analyses comes from the setup, `filia config init`; ./filia.toml is used automatically); \
preparing and installing a machine -> `filia bundle`. Recurring scans: `filia scan -c FILE --rescan` \
from a systemd timer, cron, launchd or the Task Scheduler."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

/// The release that removes the old command names (they work, with a hint, until then).
pub(crate) const ALIASES_REMOVED_IN: &str = "0.3.0";

/// An old command name (deprecated 26 Dec 2026): says what to use instead, then does it.
pub(crate) fn deprecated(old: &str, new: &str) {
    eprintln!(
        "Note: `filia {old}` is deprecated and goes away in FILia {ALIASES_REMOVED_IN}; use `filia {new}`. Running it as before."
    );
}

#[derive(Subcommand)]
enum Command {
    /// Checksums: every file's path, size, time and hashes, and the duplicates, into a result
    /// file (no content analysis; fast). Rescans and duplicate views are built on it.
    Index(IndexArgs),
    /// Analyse files and folders and write a result file with the index and the findings.
    /// What is analysed comes from the setup (filia.toml: the profile, [inspect], [sandbox]),
    /// not from the command; without a setup: every static check, no sandbox. One file: a
    /// table with one row per engine.
    Scan(ScanArgs),
    /// Set up a machine for what the setup selects: `prepare` the installation bundle
    /// (online), `install` it (offline), `check` whether everything can run.
    Bundle(bundle::BundleArgs),
    /// Write, check or show the setup (a configuration file).
    Config(config::ConfigCmd),
    /// Browse a result file in the web browser (local, read-only server).
    Serve(ServeArgs),
    /// Convert a result file to a self-contained HTML page or to JSON.
    Export(ExportArgs),
    /// List the rules of the static checks, or test them.
    Rules(inspect::RulesArgs),
    /// Developer tools: `bench` (thread settings), `features` (training data).
    #[command(hide = true)]
    Dev(DevArgs),
    // ---- the old names (deprecated 26 Dec 2026, hidden; removed in ALIASES_REMOVED_IN)
    /// Deprecated: `filia scan FILE`.
    #[command(hide = true)]
    Check(check::CheckArgs),
    /// Deprecated: `filia scan` (the static checks come from the setup).
    #[command(hide = true)]
    Inspect(inspect::InspectArgs),
    /// Deprecated: `filia dev bench`.
    #[command(hide = true)]
    Bench(inspect::BenchArgs),
    /// Deprecated: `filia bundle prepare|install|list`.
    #[command(hide = true)]
    Models(models::ModelsArgs),
    /// Deprecated: `filia dev features`.
    #[command(hide = true)]
    Features(features::FeaturesArgs),
    /// Deprecated: `filia bundle …` (build, install, activate, baseline, check) and `filia scan`
    /// (open, run).
    #[command(hide = true)]
    Sandbox(sandbox::SandboxArgs),
}

#[derive(clap::Args)]
struct DevArgs {
    #[command(subcommand)]
    command: DevCommand,
}

#[derive(Subcommand)]
enum DevCommand {
    /// Time the static checks with several thread settings and recommend the fastest.
    Bench(inspect::BenchArgs),
    /// For training FILia's models: the facts the checks find, as numbers, one JSON line per file.
    Features(features::FeaturesArgs),
    /// Open files in the sandbox directly, with its programs or a program of your own in the
    /// container image (`-- COMMAND`, `{in}` = the file); the old `sandbox open`.
    SandboxRun(sandbox::OpenArgs),
}

fn severity(s: &str) -> Result<filia_core::Severity, String> {
    filia_core::Severity::parse(s).ok_or_else(|| format!("{s:?}: use info, low, medium or high"))
}

#[derive(clap::Args)]
struct ScanArgs {
    #[command(flatten)]
    run: RunArgs,
    /// Print the result as JSON on standard output (a tree: as `-o -`, the summary stays on
    /// stderr; one file: the whole result with the engine overview in "check", instead of the
    /// table).
    #[arg(long)]
    json: bool,
    /// Exit with status 1 if a finding of at least this severity is found
    /// (info, low, medium, high).
    #[arg(long, value_parser = severity, value_name = "SEVERITY")]
    fail_on: Option<filia_core::Severity>,
    /// The summary lists the findings of at least this severity (info, low, medium, high).
    #[arg(long, value_parser = severity, value_name = "SEVERITY", default_value = "medium")]
    min_severity: filia_core::Severity,
    /// Print one JSON line per file with findings (or checked only in part) on standard output,
    /// as `filia inspect --json` did (path as given, findings with rule, severity, title, detail,
    /// offset, coverage), for one file as for folders; no result file is written unless -o
    /// names one.
    #[arg(long, conflicts_with = "json")]
    json_lines: bool,
    /// With --update RESULT (or --rescan): only list what phase 5 would open in that result,
    /// with the sandbox settings of the setup; nothing is scanned or opened.
    #[arg(long)]
    dry_run: bool,
    /// With the phone selected (sandbox.guests has "android"): stay until the phone has opened
    /// every file, and let the exit status (--fail-on) cover its findings too. Without it the
    /// result and summary come as soon as the rest is done, the phone goes on in the background
    /// and adds its findings to the result file (see --status, --wait, --stop, --resume).
    #[arg(long)]
    wait_android: bool,
    /// Show how far the phone's background phase of RESULT is ("Android: N of M files done,
    /// running/paused/done").
    #[arg(long, value_name = "RESULT", conflicts_with_all = ["wait", "stop", "resume"])]
    status: Option<PathBuf>,
    /// Wait until the phone's background phase of RESULT ends; then the exit status
    /// (--fail-on) over every finding, and 1 if the phase did not finish.
    #[arg(long, value_name = "RESULT", conflicts_with_all = ["stop", "resume"])]
    wait: Option<PathBuf>,
    /// Stop the phone's background phase of RESULT (the file being opened stays pending).
    #[arg(long, value_name = "RESULT", conflicts_with = "resume")]
    stop: Option<PathBuf>,
    /// Continue the phone's phase of RESULT where it stopped (in the foreground): after --stop,
    /// its time budget sandbox.android_max_time, a reboot. A rescan continues it too.
    #[arg(long, value_name = "RESULT")]
    resume: Option<PathBuf>,
    /// The background worker of the phone's phase (started by `filia scan`).
    #[arg(long = "android-worker", hide = true, requires = "resume")]
    android_worker: bool,
}

#[derive(clap::Args)]
struct IndexArgs {
    #[command(flatten)]
    run: RunArgs,
}

/// What `index` and `scan` share: where, the setup, the result file, rescans, the live page.
#[derive(clap::Args)]
struct RunArgs {
    /// Folders (or, for `scan`, one file) to scan; they replace `scan.paths` of the setup.
    paths: Vec<PathBuf>,
    #[command(flatten)]
    cfg: config::ConfigArgs,
    /// Result file: `.filia` (SQLite, for `serve`/`export`), `.json`, or `-` for
    /// JSON on stdout. Replaces `output.file` of the configuration.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Rescan after changes on disk: reuse the results of this earlier .filia file for
    /// unchanged and moved files, read only new and changed ones, and report what changed.
    /// Without a configuration file, the configuration stored in it is repeated.
    #[arg(long, value_name = "PREVIOUS.filia", conflicts_with = "rescan")]
    update: Option<PathBuf>,
    /// Rescan the result file (`output.file`) in place: like --update with it,
    /// then replace it (older copies kept up to `output.keep`). A lock keeps two
    /// runs apart. For scheduled scans.
    #[arg(long)]
    rescan: bool,
    /// With --update or --rescan: still classify changes, but read every file again.
    #[arg(long)]
    rehash: bool,
    /// Also show the scan in the browser while it runs: a local, read-only
    /// page with the progress and what was found so far, then the result.
    /// The URL (with its session token) is printed at the start. After the
    /// scan, FILia keeps serving the result until Ctrl+C. Listens on
    /// `serve.bind`/`serve.port` (127.0.0.1, any free port); `serve.enabled =
    /// true` in the configuration does the same. Needs a .filia result file.
    #[arg(long)]
    serve: bool,
    /// Overwrite an existing result file.
    #[arg(long)]
    force: bool,
    /// No progress and no summary on stderr.
    #[arg(short, long)]
    quiet: bool,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Result file written by `filia scan` (.filia).
    report: PathBuf,
    /// Port to listen on (0 = any free port).
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Address to listen on. Anything but loopback exposes the report to the network.
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,
    /// Do not open the browser automatically.
    #[arg(long)]
    no_open: bool,
    /// The configuration of the single-file check of the page (`[inspect]`,
    /// `[sandbox]`, `serve.check_*`).
    #[command(flatten)]
    cfg: config::ConfigArgs,
}

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("format").required(true).multiple(true).args(["html", "json"])))]
struct ExportArgs {
    /// Result file written by `filia scan` (.filia).
    report: PathBuf,
    /// Write a single self-contained HTML page (opens offline, no server).
    #[arg(long)]
    html: Option<PathBuf>,
    /// Write the complete report as JSON.
    #[arg(long)]
    json: Option<PathBuf>,
    /// Pretty-print JSON.
    #[arg(long)]
    pretty: bool,
    /// Overwrite existing output files.
    #[arg(long)]
    force: bool,
}

/// `filia` without a command: how to start.
fn getting_started() {
    let found = Path::new(filia_config::DEFAULT_FILE).is_file();
    println!(
        "FILia {} finds duplicate files and folders, and files with hidden content.\n\
         It only reads: nothing is ever changed, moved or deleted.\n",
        filia_core::VERSION
    );
    if found {
        println!(
            "There is a ./{} here: `filia scan` runs it.\n",
            filia_config::DEFAULT_FILE
        );
    }
    println!(
        "Get started:\n  \
         filia index ~/Pictures           checksums and duplicates only (fast, no analysis)\n  \
         filia scan ~/Pictures            analyse a folder (without a setup: every static check)\n  \
         filia scan photo.jpg             one file: a table with one row per engine\n  \
         filia scan ~/Pictures --serve    follow a scan live in the browser\n  \
         filia config init                the setup: what `filia scan` analyses (4 questions)\n  \
         filia bundle prepare / install   set up a machine for the sandbox, models and rule sets\n  \
         filia serve filia-report.filia   look at a result in the browser\n\n\
         All commands: filia help    One command: filia help scan"
    );
}

fn main() -> Result<()> {
    let Some(command) = Cli::parse().command else {
        getting_started();
        return Ok(());
    };
    match command {
        Command::Index(args) => scan(args.run, Mode::Index, &Reporting::default()),
        Command::Scan(args) => scan_command(args),
        Command::Bundle(args) => bundle::run(args),
        Command::Serve(args) => serve(args),
        Command::Export(args) => export(args),
        Command::Config(args) => config::run(args),
        Command::Rules(args) => inspect::rules(args),
        Command::Dev(d) => match d.command {
            DevCommand::Bench(args) => inspect::bench(args),
            DevCommand::Features(args) => features::run(args),
            DevCommand::SandboxRun(args) => {
                sandbox::remove_containers_on_interrupt();
                sandbox::open(args)
            }
        },
        Command::Check(args) => {
            deprecated("check FILE", "scan FILE");
            check::check(args)
        }
        Command::Inspect(args) => {
            deprecated(
                "inspect",
                if args.json {
                    "scan --json-lines (the same lines)"
                } else {
                    "scan (the static checks are on by default; with a setup: its [inspect] table)"
                },
            );
            inspect::inspect(args)
        }
        Command::Bench(args) => {
            deprecated("bench", "dev bench");
            inspect::bench(args)
        }
        Command::Features(args) => {
            deprecated("features", "dev features");
            features::run(args)
        }
        Command::Models(args) => models::run(args),
        Command::Sandbox(args) => sandbox::sandbox(args),
    }
}

/// `index` writes only the checksums; `scan` runs what the setup selects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Index,
    Scan,
}

/// The output options of `scan` that are about the report, not what is analysed.
struct Reporting {
    fail_on: Option<filia_core::Severity>,
    min_severity: filia_core::Severity,
    /// `--json-lines`: the per-file lines on stdout.
    json_lines: bool,
    /// Write the result file (not with `--json-lines` alone).
    write: bool,
    /// `--wait-android`: the phone's phase in this process, the exit status over all findings.
    wait_android: bool,
}

impl Default for Reporting {
    fn default() -> Self {
        Self {
            fail_on: None,
            min_severity: filia_core::Severity::Medium,
            json_lines: false,
            write: true,
            wait_android: false,
        }
    }
}

/// `filia scan`: one file gets the per-engine table, anything else the scan of the tree.
fn scan_command(a: ScanArgs) -> Result<()> {
    let r = &a.run;
    // the phone's background phase of an earlier result
    if let Some(p) = &a.status {
        return android::status(p);
    }
    if let Some(p) = &a.wait {
        return android::wait(p, a.fail_on, r.quiet);
    }
    if let Some(p) = &a.stop {
        return android::stop(p);
    }
    if let Some(p) = &a.resume {
        let report = android::resume(p, a.android_worker, r.quiet && !a.android_worker)?;
        if a.android_worker {
            return Ok(());
        }
        return android::finish(p, &report, a.fail_on, r.quiet);
    }
    if a.dry_run {
        let prev = match (&r.update, r.rescan) {
            (Some(p), _) => p.clone(),
            (None, true) => match &r.output {
                Some(o) => o.clone(),
                None => config::effective(&r.cfg, None, true)?.config.output.file,
            },
            (None, false) => bail!(
                "--dry-run lists what phase 5 would open in an earlier result: give it with --update RESULT.filia (or --rescan)"
            ),
        };
        return phase5_dry_run(&prev, &r.cfg);
    }
    if let [one] = r.paths.as_slice()
        && one.is_file()
        && r.update.is_none()
        && !r.rescan
    {
        if r.rehash {
            bail!("--rehash needs --update PREVIOUS.filia or --rescan");
        }
        return check::scan_file(check::FileRun {
            file: one.clone(),
            cfg: r.cfg.clone(),
            serve: r.serve,
            json: a.json,
            json_lines: a.json_lines,
            output: r.output.clone(),
            force: r.force,
            sandbox: None,
            fail_on: a.fail_on,
        });
    }
    let reporting = Reporting {
        fail_on: a.fail_on,
        min_severity: a.min_severity,
        json_lines: a.json_lines,
        write: !(a.json_lines && r.output.is_none() && !r.rescan),
        wait_android: a.wait_android,
    };
    let mut run = a.run;
    if a.json {
        if run.output.as_ref().is_some_and(|o| o.as_os_str() != "-") {
            bail!(
                "--json prints the result of a scan of folders on standard output; write it to a file with -o FILE.json instead (one file: --json and -o go together)"
            );
        }
        run.output = Some(PathBuf::from("-"));
    }
    scan(run, Mode::Scan, &reporting)
}

fn is_json(p: &Path) -> bool {
    p.as_os_str() == "-"
        || p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

/// Writes via a temp file next to `path` and renames it: never a half-written file.
pub(crate) fn write_atomic(
    path: &Path,
    force: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    refuse_overwrite(path, force)?;
    let mut tmp_name = path
        .file_name()
        .context("output path has no file name")?
        .to_os_string();
    tmp_name.push(".partial");
    let tmp = path.with_file_name(tmp_name);
    {
        let file = std::fs::File::create(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        let mut w = std::io::BufWriter::new(file);
        write(&mut w)?;
        w.flush()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
}

fn refuse_overwrite(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    Ok(())
}

fn now_ns() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
}

/// The pictures phase 5 made (the audio analysis' spectrograms, drawn on the host) next to a
/// JSON result: `RESULT.json.d/<file id>-<name>.png`, each recorded with its path in the
/// result's sandbox record (the JSON itself holds no images). A `.filia` result keeps them in
/// its own `artifacts` table instead (filia-store), so nothing is written here for it. Never
/// into a scanned tree: the folder is the result's own.
pub(crate) fn write_artifacts(report: &mut ScanReport, output: &Path) -> Result<()> {
    if !is_json(output) {
        return Ok(());
    }
    let Some(phase) = report.sandbox.as_mut() else {
        return Ok(());
    };
    if phase.files.iter().all(|f| f.artifacts.is_empty()) {
        return Ok(());
    }
    let name = output
        .file_name()
        .context("output path has no file name")?
        .to_string_lossy()
        .into_owned();
    let dir = output.with_file_name(format!("{name}.d"));
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot make {}", dir.display()))?;
    for f in &mut phase.files {
        for a in &mut f.artifacts {
            if a.bytes.is_empty() {
                continue;
            }
            let safe: String = a
                .name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
                .take(64)
                .collect();
            let file = format!("{}-{safe}", f.file);
            let p = dir.join(&file);
            std::fs::write(&p, &a.bytes)
                .with_context(|| format!("cannot write {}", p.display()))?;
            a.path = format!("{name}.d/{file}");
        }
    }
    Ok(())
}

/// `scan --update RESULT --dry-run` (the old `sandbox run --dry-run`): the files phase 5 would
/// open in an earlier result, with the setup's `[sandbox]` (or the one stored in it).
fn phase5_dry_run(prev: &Path, cfg: &config::ConfigArgs) -> Result<()> {
    let report = open_store(prev)?
        .load_report()
        .with_context(|| format!("cannot read {}", prev.display()))?;
    let e = config::effective(cfg, report.config.as_ref().map(|r| (prev, r)), false)?;
    let c = &e.config;
    let rules = filia_inspect::Ruleset::load(&c.inspect.rules)
        .context("cannot load the inspection rules")?;
    let ctx = phase5::Context::new(config::scope(c), Some(&rules));
    let (_, files) = phase5::select(&report, &c.sandbox, &ctx);
    eprintln!(
        "Phase 5 would open {} file(s) of {} ({}){}.",
        files.len(),
        prev.display(),
        c.sandbox.describe_selection(),
        if c.sandbox.enabled {
            ""
        } else {
            "; the sandbox is off in the setup, so a scan would open none"
        }
    );
    for f in &files {
        println!(
            "{}\t{}",
            filia_inspect::visible(&report.files[f.file].path.to_string_lossy()),
            f.reason
        );
    }
    Ok(())
}

/// The progress of a scan goes to the terminal and, with --serve, to the page.
struct Tee<'a> {
    bars: &'a progress::Bars,
    live: Option<&'a filia_web::Live>,
}

impl filia_core::Progress for Tee<'_> {
    fn event(&self, e: filia_core::Event) {
        self.bars.event(e);
        if let Some(l) = self.live {
            l.event(e);
        }
    }
    fn finding(&self, path: &Path, f: &filia_core::Finding) {
        if let Some(l) = self.live {
            l.finding(path, f);
        }
    }
}

/// The web server of `scan --serve`, running on its own threads while the
/// scan runs on this one.
struct LiveServer {
    rt: tokio::runtime::Runtime,
    live: filia_web::Live,
    url: String,
    stop: tokio::sync::oneshot::Sender<()>,
    done: tokio::task::JoinHandle<Result<(), filia_web::server::Error>>,
}

impl LiveServer {
    fn start(eff: &config::Effective, info: filia_web::LiveInfo) -> Result<Self> {
        let c = &eff.config;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let live = filia_web::Live::new(info);
        let opts = filia_web::ServeOptions {
            bind: c.serve.bind,
            port: c.serve.port,
            token: None,
            check: check::setup_for(eff),
        };
        let server = rt
            .block_on(filia_web::Server::bind_live(live.clone(), &opts))
            .context("cannot start the live page (serve.bind, serve.port)")?;
        let url = server.login_url();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let done = rt.spawn(server.run(async {
            let _ = stopped.await;
        }));
        // with -q too: the URL is what --serve is for
        eprintln!("Live scan page (local, read-only); the result follows when the scan is done:");
        eprintln!("Open: {url}");
        if c.serve.open {
            open_browser(&url);
        }
        Ok(Self {
            rt,
            live,
            url,
            stop,
            done,
        })
    }

    /// Serves the result until Ctrl+C.
    fn serve_until_interrupted(self) -> Result<()> {
        eprintln!(
            "Scan done. Serving the result at {} (read-only). Press Ctrl+C to stop.",
            self.url
        );
        self.rt.block_on(async {
            tokio::signal::ctrl_c().await.ok();
        });
        let _ = self.stop.send(());
        self.rt.block_on(self.done)??;
        eprintln!("Stopped.");
        Ok(())
    }
}

fn scan(a: RunArgs, mode: Mode, reporting: &Reporting) -> Result<()> {
    let cwd = std::env::current_dir().context("cannot read the current folder")?;
    let resolve = |p: &Path| {
        if p.as_os_str() == "-" {
            p.to_path_buf()
        } else {
            filia_config::resolve_path(p, &cwd)
        }
    };
    let cli_output = a.output.as_deref().map(resolve);
    if a.rehash && a.update.is_none() && !a.rescan {
        bail!("--rehash needs --update PREVIOUS.filia or --rescan");
    }

    // --rescan: the result file is the previous result; it is known from -o,
    // or from the configuration file / the defaults
    let mut lock = None;
    let mut rescan_output = None;
    let previous_path = if a.rescan {
        let output = match &cli_output {
            Some(o) => o.clone(),
            // the file of -c / ./filia.toml / the defaults, with --set
            None => config::effective(&a.cfg, None, true)?.config.output.file,
        };
        if output.as_os_str() == "-" || is_json(&output) {
            bail!(
                "--rescan needs a .filia result file, not {}",
                output.display()
            );
        }
        lock = Some(rescan::lock(&output)?);
        rescan_output = Some(output.clone());
        output.exists().then_some(output)
    } else {
        a.update.clone()
    };
    let previous = match &previous_path {
        Some(p) => Some(
            open_store(p)?
                .load_report()
                .with_context(|| format!("cannot read {}", p.display()))?,
        ),
        None => None,
    };

    let stored = previous
        .as_ref()
        .zip(previous_path.as_deref())
        .and_then(|(r, p)| r.config.as_ref().map(|c| (p, c)));
    let mut eff = config::effective(&a.cfg, stored, a.quiet)?;
    if mode == Mode::Index {
        // checksums only, whatever the setup analyses; recorded like --set, so a rescan of
        // the result repeats an index
        for (key, on) in [
            ("inspect.enabled", eff.config.inspect.enabled),
            ("sandbox.enabled", eff.config.sandbox.enabled),
        ] {
            if on {
                config::apply_sets(&mut eff, &[format!("{key}=false")])?;
            }
        }
    }
    if !a.paths.is_empty() {
        eff.config.scan.paths = a.paths.iter().map(|p| resolve(p)).collect();
    }
    // repeating a stored configuration writes a new result, not over the old
    // one: the default output file, as without a configuration
    if eff.source.kind == "result"
        && !a
            .cfg
            .set
            .iter()
            .any(|s| s.trim_start().starts_with("output.file"))
    {
        eff.config.output.file = resolve(Path::new(filia_config::DEFAULT_OUTPUT));
    }
    if let Some(o) = rescan_output.or(cli_output) {
        eff.config.output.file = o;
    }
    // no folders anywhere: those of the previous scan
    if let Some(prev) = &previous
        && eff.config.scan.paths.is_empty()
    {
        eff.config.scan.paths = prev.roots.clone();
        // a result of FILia 0.1 has no stored configuration: its excludes too
        if prev.config.is_none()
            && eff.config.scan.exclude.is_empty()
            && eff.config.scan.exclude_from.is_empty()
        {
            eff.config.scan.exclude = prev.exclude.clone();
        }
    }
    // and its prefix size, unless one is configured
    if let Some(prev) = previous.as_ref().filter(|p| p.config.is_none())
        && eff.source.kind == "defaults"
        && !a
            .cfg
            .set
            .iter()
            .any(|s| s.trim_start().starts_with("scan.prefix_size"))
    {
        eff.config.scan.prefix_size = prev.prefix_size;
    }
    if eff.config.scan.paths.is_empty() {
        bail!(match eff.source.kind.as_str() {
            "file" => format!(
                "no folders to scan: {} has none in scan.paths.\n\
                 Name them (`filia scan FOLDER …`) or add them to scan.paths in that file.",
                eff.describe()
            ),
            _ =>
                "no folders to scan. Name one, e.g. `filia scan ~/Pictures`, or set up a scan once \
                  with `filia config init` (then `filia scan` is enough)."
                    .to_string(),
        });
    }
    let c = &eff.config;
    let mut problems = c.validate();
    if c.inspect.enabled {
        problems.extend(inspect::yara_problems(c));
    }
    config::fail_on(&problems, &eff)?;
    if !a.quiet
        && let Some(old) = previous.as_ref().and_then(|p| p.config.as_ref())
        && old.sha256 != c.sha256()
    {
        eprintln!(
            "Note: settings changed since {}; changes are classified, results are reused only where they do not depend on the changed settings.",
            previous_path
                .as_deref()
                .unwrap_or(Path::new("the previous scan"))
                .display()
        );
    }

    let output = c.output.file.clone();
    let to_stdout = output.as_os_str() == "-";
    if reporting.write && !to_stdout && !a.rescan && output.exists() && rescan::held(&output) {
        bail!(
            "{} is being written by the phone's phase in the background (or a rescan): `filia scan --status {}`; `--wait` or `--stop` it first",
            output.display(),
            output.display()
        );
    }
    if reporting.write && !to_stdout && !a.rescan && output.exists() && !a.force {
        bail!(
            "{} is there from an earlier scan. To replace it: --force; to keep it: \
             -o OTHER.filia; to update it with what changed since: --rescan",
            output.display()
        );
    }
    let opts = ScanOptions {
        prefix_size: c.scan.prefix_size,
        follow_symlinks: c.scan.follow_symlinks,
        min_size: c.scan.min_size,
        threads: (c.performance.threads > 0).then_some(c.performance.threads),
        exclude: c.exclude_patterns()?,
        ignore_files: c.scan.ignore_files,
        rehash: a.rehash,
    };
    // invalid rules stop the scan before it starts
    let rules = c
        .inspect
        .enabled
        .then(|| inspect::load_rules(&c.inspect))
        .transpose()?;
    let serve = a.serve || c.serve.enabled;
    if serve && (to_stdout || is_json(&output)) {
        bail!(
            "--serve needs a .filia result file to show at the end, not {}",
            output.display()
        );
    }
    let server = serve
        .then(|| {
            LiveServer::start(
                &eff,
                filia_web::LiveInfo {
                    output: output.clone(),
                    roots: c.scan.paths.clone(),
                    inspect: c.inspect.enabled,
                    sandbox: c.sandbox.enabled,
                    config: eff.describe(),
                },
            )
        })
        .transpose()?;
    // phase 5 is checked before the scan, so a missing engine is known early;
    // the static scan runs either way
    let sandbox_runner = if c.sandbox.enabled {
        let r = sandbox::runner_with(&c.sandbox, &c.performance);
        if let Err(why) = &r {
            eprintln!(
                "Warning: the sandbox (phase 5) will not run: {why}. The static scan runs; the exit status will be 1."
            );
        }
        r
    } else {
        Err(String::new())
    };
    let live = server.as_ref().map(|s| &s.live);
    let bars = progress::Bars::new(a.quiet, c.inspect.enabled);
    let tee = Tee { bars: &bars, live };
    let run = || -> Result<ScanReport> {
        let (hasher, scorer) = (filia_core::Md5Hasher, filia_core::DefaultScorer::default());
        let mut report = match &previous {
            Some(prev) => {
                filia_core::rescan_with(&c.scan.paths, &opts, prev, &hasher, &scorer, &tee)
            }
            None => filia_core::scan_with(&c.scan.paths, &opts, &hasher, &scorer, &tee),
        }
        .context("scan failed")?;
        if let Some(l) = live {
            l.duplicates(&report);
        }
        if let Some(rules) = &rules {
            config::apply_inspect_settings(c);
            filia_inspect::inspect_report_scoped(
                &mut report,
                rules,
                previous.as_ref(),
                &tee,
                config::parallelism(c),
                config::scope(c),
            )
            .context("cannot start the inspection threads")?;
        }
        // phase 5: the sandbox, after the static scan
        if c.sandbox.enabled {
            if let Some(l) = live {
                l.sandbox_started();
            }
            let ctx = phase5::Context::new(config::scope(c), rules.as_ref());
            // the phone's runs come after the result is written (owner, 2 Jan 2027)
            let rest = sandbox_runner
                .as_ref()
                .map(|r| r.without_android())
                .map_err(Clone::clone);
            let android = sandbox_runner
                .as_ref()
                .map_or(phase5::Android::NotSelected, phase5::Runner::android);
            let runner = rest
                .as_ref()
                .map(|r| r as &dyn phase5::Runner)
                .map_err(Clone::clone);
            if server.is_none() {
                sandbox::remove_containers_on_interrupt();
            }
            bars.finish();
            let sb_bar = progress::SandboxBar::new(a.quiet);
            phase5::run(
                &mut report,
                &c.sandbox,
                &ctx,
                runner,
                &|p, f| filia_core::Progress::finding(&tee, p, f),
                &|done, total| {
                    sb_bar.set(done, total);
                    if let Some(l) = live {
                        l.sandbox_progress(done, total);
                    }
                },
            );
            sb_bar.finish();
            phase5::mark_android(&mut report, &ctx, &android, previous.as_ref());
            // a JSON result is written once: the phone runs before it
            let once = to_stdout || is_json(&output) || !reporting.write;
            if once && report.sandbox.as_ref().is_some_and(|p| p.android_open()) {
                let phone = sandbox_runner.as_ref().ok().and_then(|r| r.android_only());
                if let Some(phone) = phone {
                    android::GRACEFUL.store(true, std::sync::atomic::Ordering::SeqCst);
                    let deadline = (c.sandbox.android_max_time > 0).then(|| {
                        std::time::Instant::now()
                            + std::time::Duration::from_secs(c.sandbox.android_max_time)
                    });
                    phase5::run_android(
                        &mut report,
                        Ok(&phone as &dyn phase5::Runner),
                        deadline,
                        &android::STOP,
                        &mut |st| {
                            for f in st.findings {
                                filia_core::Progress::finding(&tee, st.path, f);
                            }
                        },
                    );
                }
            }
            if let (Some(l), Some(p)) = (live, &report.sandbox) {
                l.sandbox_finished(&p.status, &p.message, p.files.len() as u64);
            }
        }
        Ok(report)
    };
    let mut report = match run() {
        Ok(r) => r,
        Err(e) => {
            if let Some(l) = live {
                l.fail(&format!("{e:#}"));
            }
            return Err(e);
        }
    };
    let previous_started = previous.as_ref().and_then(|p| p.started_ns);
    drop(previous);
    bars.finish();
    report.finished_ns = now_ns();
    let rulesets = rules.as_ref().map(|r| r.names.clone()).unwrap_or_default();
    report.config = Some(eff.record(&rulesets));
    if let Some(l) = live {
        l.writing();
    }

    let pretty = c.output.json_pretty;
    if reporting.write && !to_stdout {
        write_artifacts(&mut report, &output)?;
    }
    if !reporting.write {
        // --json-lines alone: the lines are the output
    } else if to_stdout {
        let mut out = std::io::stdout().lock();
        write_json(&mut out, &report, pretty)?;
    } else if a.rescan {
        rescan::replace(&report, &output, c.output.keep, previous_started)?;
    } else if is_json(&output) {
        write_atomic(&output, a.force, |w| write_json(w, &report, pretty))?;
    } else {
        refuse_overwrite(&output, a.force)?;
        filia_store::write_report(&report, &output)
            .with_context(|| format!("cannot write {}", output.display()))?;
    }
    drop(lock);
    if !a.quiet {
        print_summary(
            &report,
            (!to_stdout && reporting.write).then_some(&output),
            reporting.min_severity,
        );
    }
    if reporting.json_lines {
        // the paths as given on the command line, as `inspect --json` printed them
        let given: Vec<(PathBuf, PathBuf)> = a
            .paths
            .iter()
            .filter_map(|g| {
                let canon = filia_core::walk::normalize_roots(&[resolve(g)]).ok()?;
                Some((canon.into_iter().next()?, g.clone()))
            })
            .collect();
        inspect::print_json_lines(&report, &given)?;
    }
    if let Some(s) = &server {
        s.live
            .finish(&output)
            .with_context(|| format!("cannot open {} for the page", output.display()))?;
    }
    // the phone's phase: after the result is there (owner, 2 Jan 2027)
    let phone_left = reporting.write
        && !to_stdout
        && !is_json(&output)
        && report.sandbox.as_ref().is_some_and(|p| p.android_open());
    if phone_left && reporting.wait_android {
        let done = android::resume(&output, false, a.quiet)?;
        if let Some(s) = server {
            s.serve_until_interrupted()?;
        }
        if let Some(p) = report.sandbox.as_ref().filter(|p| !p.ran()) {
            bail!("the sandbox (phase 5) did not run ({})", p.status);
        }
        return android::finish(&output, &done, reporting.fail_on, a.quiet);
    }
    if phone_left {
        let pending = report.sandbox.as_ref().map_or(0, |p| p.android_pending());
        match android::spawn(&output) {
            Ok(pid) => eprintln!(
                "Android: the phone opens {} in the background (pid {pid}) and adds its findings to {} as each one finishes.\n  filia scan --status {o}   how far it is\n  filia scan --wait {o}     wait for it (the exit status then covers its findings)\n  filia scan --stop {o}     stop it (filia scan --resume {o} goes on)\n  log: {}",
                if pending == 1 {
                    "1 file".to_string()
                } else {
                    format!("{pending} files")
                },
                output.display(),
                android::log_file(&output).display(),
                o = output.display(),
            ),
            Err(e) => eprintln!(
                "Warning: the phone's phase did not start in the background: {e:#}; `filia scan --resume {}` runs it",
                output.display()
            ),
        }
    }
    if let Some(s) = server {
        s.serve_until_interrupted()?;
    }
    if let Some(p) = report.sandbox.as_ref().filter(|p| !p.ran()) {
        bail!(
            "the sandbox (phase 5) did not run ({}); the result of the static scan was written{}",
            p.status,
            if to_stdout {
                String::new()
            } else {
                format!(" to {}", output.display())
            }
        );
    }
    if let Some(limit) = reporting.fail_on
        && report
            .inspection
            .iter()
            .flat_map(|i| &i.findings)
            .any(|f| f.severity >= limit)
    {
        std::process::exit(1);
    }
    Ok(())
}

fn write_json(w: &mut dyn Write, r: &impl serde::Serialize, pretty: bool) -> Result<()> {
    if pretty {
        serde_json::to_writer_pretty(&mut *w, r)?;
    } else {
        serde_json::to_writer(&mut *w, r)?;
    }
    writeln!(w)?;
    Ok(())
}

pub(crate) fn open_store(p: &Path) -> Result<filia_store::Store> {
    if is_json(p) {
        bail!(
            "{} is a JSON report; scan with `-o <name>.filia` to browse or export it",
            p.display()
        );
    }
    filia_store::Store::open(p).with_context(|| format!("cannot open {}", p.display()))
}

fn export(a: ExportArgs) -> Result<()> {
    let store = open_store(&a.report)?;
    if let Some(out) = &a.html {
        let html = filia_web::export_html(&store.snapshot()?);
        write_atomic(out, a.force, |w| Ok(w.write_all(html.as_bytes())?))?;
        eprintln!(
            "Wrote {} – open it in any browser, no server needed",
            out.display()
        );
    }
    if let Some(out) = &a.json {
        let report = store.load_report()?;
        write_atomic(out, a.force, |w| write_json(w, &report, a.pretty))?;
        eprintln!("Wrote {}", out.display());
    }
    Ok(())
}

fn serve(a: ServeArgs) -> Result<()> {
    open_store(&a.report)?; // early, clear error message
    let eff = config::effective(&a.cfg, None, false)?;
    // the single-file check needs a loopback address
    let check = if a.bind.is_loopback() {
        check::setup_for(&eff)
    } else {
        None
    };
    if !a.bind.is_loopback() {
        eprintln!(
            "WARNING: listening on {} makes the report (all scanned paths) reachable from the network.",
            a.bind
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let opts = filia_web::ServeOptions {
            bind: a.bind,
            port: a.port,
            token: None,
            check,
        };
        let server = filia_web::Server::bind(&a.report, &opts).await?;
        let url = server.login_url();
        eprintln!("Serving {} (read-only)", a.report.display());
        eprintln!("Open: {url}");
        eprintln!("Press Ctrl+C to stop.");
        if !a.no_open {
            open_browser(&url);
        }
        server
            .run(async {
                tokio::signal::ctrl_c().await.ok();
            })
            .await?;
        eprintln!("Stopped.");
        Ok(())
    })
}

/// Best effort; the URL is printed anyway. The URL only contains [a-z0-9:/.?=].
pub(crate) fn open_browser(url: &str) {
    let cmd = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        std::process::Command::new("explorer").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if cmd.is_err() {
        eprintln!("(could not open a browser automatically)");
    }
}

pub(crate) fn human(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn print_summary(r: &ScanReport, out: Option<&PathBuf>, min: filia_core::Severity) {
    let s = &r.stats;
    eprintln!(
        "Scanned {} files in {} folders ({})",
        s.files,
        s.folders,
        human(s.bytes_total)
    );
    if s.excluded > 0 || !r.ignore_files.is_empty() {
        eprintln!(
            "Excluded {} files/folders by {} pattern(s){}",
            s.excluded,
            r.exclude.len(),
            if r.ignore_files.is_empty() {
                String::new()
            } else {
                format!(" and {} .filiaignore file(s)", r.ignore_files.len())
            }
        );
    }
    if let Some(c) = &r.changes {
        eprintln!(
            "Changes since the previous scan: {} unchanged, {} modified, {} new, {} moved, {} removed",
            c.unchanged,
            c.modified,
            c.new,
            c.moved.len(),
            c.removed.len()
        );
        match &c.fallback {
            Some(why) => eprintln!("  Nothing reused: {why}; every file was read again."),
            None => eprintln!(
                "  Results of {} files reused without reading them",
                s.reused_files
            ),
        }
    }
    eprintln!("Read {} for hashing", human(s.bytes_hashed));
    eprintln!(
        "Full duplicates: {} groups, {} reclaimable | partial matches: {} groups | hardlinks: {}",
        s.full_groups,
        human(s.reclaimable_bytes),
        s.partial_groups,
        s.hardlink_groups
    );
    eprintln!(
        "Folder pairs: {} | empty files: {} | errors: {}",
        s.folder_pairs, s.empty_files, s.errors
    );
    for p in r.folder_pairs.iter().take(10) {
        eprintln!("  • {}", p.reason);
    }
    if r.folder_pairs.len() > 10 {
        eprintln!("  … {} more in the report", r.folder_pairs.len() - 10);
    }
    if let Some(o) = out {
        eprintln!("Report written to {}", o.display());
        if !is_json(o) {
            eprintln!("Browse it with: filia serve {}", o.display());
        }
    }
    inspect::print_findings(r, out, min);
    phase5::print(r);
    print_issues(r, out);
}

/// Read problems, last and highlighted, so they are not missed: those files
/// and folders are not part of the result.
pub(crate) fn print_issues(r: &ScanReport, out: Option<&PathBuf>) {
    use std::io::IsTerminal;
    if r.errors.is_empty() {
        return;
    }
    let (on, off) = if std::io::stderr().is_terminal() {
        ("\x1b[1;33m", "\x1b[0m")
    } else {
        ("", "")
    };
    let n = r.errors.len();
    eprintln!();
    eprintln!(
        "{on}!! {n} {} could not be read; {} NOT in the result:{off}",
        if n == 1 {
            "file or folder"
        } else {
            "files or folders"
        },
        if n == 1 { "it is" } else { "they are" }
    );
    for e in r.errors.iter().take(5) {
        eprintln!(
            "   {}: {}",
            filia_inspect::visible(&e.path.to_string_lossy()),
            e.message
        );
    }
    if n > 5 {
        eprintln!("   … and {} more", n - 5);
    }
    match out.filter(|o| !is_json(o)) {
        Some(o) => eprintln!(
            "   All of them: the Issues page of `filia serve {}`",
            o.display()
        ),
        None => eprintln!("   All of them: \"errors\" in the report"),
    }
}
