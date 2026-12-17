//! `filia watch …` (manage watched folder sets) and `filia manager`
//! (recurring scans + read-only web server).

use crate::{human, open_browser, progress, size_bytes};
use anyhow::{Context, Result, bail};
use filia_manager::{Home, Interval, Manager, Watch, WatchStatus, now_unix, utc_display};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(clap::Args)]
pub struct HomeArg {
    /// FILia home folder with the watches and their results. Default: $FILIA_HOME,
    /// else ~/.local/share/filia (Linux), ~/Library/Application Support/filia (macOS),
    /// %APPDATA%\filia (Windows).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
}

impl HomeArg {
    fn home(&self) -> Result<Home> {
        match self.home.clone().or_else(Home::default_root) {
            Some(p) => Ok(Home::new(p)),
            None => bail!("no home folder found: pass --home DIR or set FILIA_HOME"),
        }
    }
}

#[derive(clap::Args)]
pub struct WatchArgs {
    #[command(subcommand)]
    cmd: WatchCmd,
    #[command(flatten)]
    home: HomeArg,
}

#[derive(clap::Subcommand)]
enum WatchCmd {
    /// Add (or with --force replace) a watched folder set.
    Add(AddArgs),
    /// Show all watches with their last and next scan.
    List,
    /// Scan watches now, in the foreground (the manager need not run).
    Run {
        /// Watches to scan.
        #[arg(required_unless_present = "all")]
        names: Vec<String>,
        /// Scan all watches.
        #[arg(long, conflicts_with = "names")]
        all: bool,
        /// No progress bars.
        #[arg(short, long)]
        quiet: bool,
    },
    /// Remove a watch (its results are kept unless --delete-results).
    Remove {
        name: String,
        #[arg(long)]
        delete_results: bool,
    },
}

#[derive(clap::Args)]
struct AddArgs {
    /// Name of the watch (letters, digits, '-', '_', '.').
    name: String,
    /// Folders to scan together.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Time between scans: 30m, 6h, 1d, 1w.
    #[arg(long, default_value = "1d")]
    every: String,
    /// Exclude pattern (repeatable), as for `filia scan`.
    #[arg(short = 'x', long, value_name = "PATTERN")]
    exclude: Vec<String>,
    /// Read exclude patterns from FILE (repeatable).
    #[arg(long, value_name = "FILE")]
    exclude_from: Vec<PathBuf>,
    /// Do not apply `.filiaignore` files.
    #[arg(long)]
    no_ignore_file: bool,
    #[arg(long, default_value = "50KiB", value_parser = size_bytes)]
    prefix_size: u64,
    #[arg(long, default_value = "0", value_parser = size_bytes)]
    min_size: u64,
    #[arg(long)]
    follow_symlinks: bool,
    /// Number of result files kept.
    #[arg(long, default_value_t = 10)]
    keep: usize,
    /// Replace an existing watch of the same name.
    #[arg(long)]
    force: bool,
    /// Add-on: check file names, and photos, videos, PDFs and archives by content, for anomalies on every scan.
    #[arg(long)]
    inspect: bool,
    /// With --inspect: more rules (repeatable): a checkout of FILia-detect, a ruleset folder, a folder of .toml files, or one file.
    #[arg(long, value_name = "PATH", requires = "inspect")]
    rules: Vec<PathBuf>,
}

#[derive(clap::Args)]
pub struct ManagerArgs {
    #[command(flatten)]
    home: HomeArg,
    /// Port of the web server (0 = any free port).
    #[arg(long, default_value_t = 7676)]
    port: u16,
    /// Address to listen on. Anything but loopback exposes the results to the network.
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,
    /// Do not open the browser.
    #[arg(long)]
    no_open: bool,
    /// How often the watches are checked for due scans and changed settings.
    #[arg(long, default_value = "30s", value_parser = poll_interval, hide = true)]
    poll: Duration,
}

fn poll_interval(s: &str) -> Result<Duration, String> {
    let secs: u64 = s
        .trim_end_matches('s')
        .parse()
        .map_err(|_| format!("invalid poll interval {s:?}"))?;
    Ok(Duration::from_secs(secs.max(1)))
}

pub fn watch(a: WatchArgs) -> Result<()> {
    let home = a.home.home()?;
    match a.cmd {
        WatchCmd::Add(x) => add(&home, x),
        WatchCmd::List => list(&home),
        WatchCmd::Run { names, all, quiet } => run(&home, names, all, quiet),
        WatchCmd::Remove {
            name,
            delete_results,
        } => {
            Watch::remove(&home, &name, delete_results)?;
            eprintln!(
                "Removed watch {name:?}{}",
                if delete_results {
                    " and its results"
                } else {
                    "; its results are kept"
                }
            );
            Ok(())
        }
    }
}

fn add(home: &Home, a: AddArgs) -> Result<()> {
    let paths = filia_core::walk::normalize_roots(&a.paths)?;
    let mut exclude = a.exclude;
    for f in &a.exclude_from {
        let text =
            std::fs::read_to_string(f).with_context(|| format!("cannot read {}", f.display()))?;
        exclude.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string),
        );
    }
    let every: Interval = a.every.parse()?;
    let w = Watch {
        name: a.name,
        paths,
        every,
        exclude,
        ignore_files: !a.no_ignore_file,
        prefix_size: a.prefix_size,
        min_size: a.min_size,
        follow_symlinks: a.follow_symlinks,
        keep: a.keep,
        inspect: a.inspect,
        rules: a.rules,
    };
    if w.inspect {
        crate::inspect::load_rules(&w.rules)?;
    }
    let path = w.save(home, a.force)?;
    eprintln!("Saved watch {:?} to {}", w.name, path.display());
    eprintln!(
        "It is scanned every {} while `filia manager` runs; scan it now with `filia watch run {}`.",
        w.every, w.name
    );
    Ok(())
}

fn ago(now: i64, t: i64) -> String {
    let d = now - t;
    let (n, future) = if d >= 0 { (d, false) } else { (-d, true) };
    let s = if n < 90 {
        format!("{n}s")
    } else if n < 90 * 60 {
        format!("{}m", n / 60)
    } else if n < 36 * 3600 {
        format!("{}h {}m", n / 3600, n % 3600 / 60)
    } else {
        format!("{}d {}h", n / 86_400, n % 86_400 / 3600)
    };
    if future {
        format!("in {s}")
    } else {
        format!("{s} ago")
    }
}

fn print_watch(home: &Home, w: &WatchStatus, now: i64) {
    println!("{}  (every {})", w.name, w.every.as_deref().unwrap_or("?"));
    for p in &w.paths {
        println!("    {p}");
    }
    if !w.exclude.is_empty() {
        println!("    excluding: {}", w.exclude.join(", "));
    }
    if let Some(e) = &w.config_error {
        println!("    configuration error: {e}");
    }
    match w.history.first() {
        Some(r) if r.ok => println!(
            "    last scan: {} ({}), {} files, {} identical groups, {} reclaimable",
            utc_display(r.started_unix),
            ago(now, r.started_unix),
            r.files,
            r.full_groups,
            human(r.reclaimable_bytes)
        ),
        Some(r) => println!(
            "    last scan: {} FAILED: {}",
            utc_display(r.started_unix),
            r.error.as_deref().unwrap_or("?")
        ),
        None => println!("    not scanned yet"),
    }
    if let Some(t) = w.next_run_unix {
        let when = if t <= now {
            "due now".into()
        } else {
            ago(now, t)
        };
        println!("    next scan: {when} (while `filia manager` runs)");
    }
    if let Some(f) = &w.report_file {
        println!(
            "    result: {}",
            home.results_dir(&w.name).join(f).display()
        );
    }
}

fn list(home: &Home) -> Result<()> {
    let status = Manager::new(home.clone()).status();
    if status.watches.is_empty() {
        println!(
            "No watches in {}. Add one with: filia watch add NAME FOLDER...",
            home.root().display()
        );
        return Ok(());
    }
    for w in &status.watches {
        print_watch(home, w, status.now_unix);
    }
    Ok(())
}

fn run(home: &Home, names: Vec<String>, all: bool, quiet: bool) -> Result<()> {
    let names = if all { Watch::names(home)? } else { names };
    let mut failed = 0;
    for name in names {
        let w = Watch::load(home, &name)?;
        if !quiet {
            eprintln!("Scanning {name} …");
        }
        let bars = progress::Bars::new(quiet, w.inspect);
        let r = filia_manager::run_watch(home, &w, &bars)?;
        bars.finish();
        if r.ok {
            if r.errors > 0 {
                eprintln!(
                    "{name}: !! {} files or folders could not be read and are not in the result (see the Issues page)",
                    r.errors
                );
            }
            eprintln!(
                "{name}: {} files, read {}, {} reused, {} identical groups, {} reclaimable{}",
                r.files,
                human(r.bytes_read),
                r.reused_files,
                r.full_groups,
                human(r.reclaimable_bytes),
                r.changes
                    .as_ref()
                    .map(|c| format!(
                        " | changes: {} new, {} modified, {} moved, {} removed",
                        c.new, c.modified, c.moved, c.removed
                    ))
                    .unwrap_or_default()
            );
        } else {
            failed += 1;
            eprintln!("{name}: scan FAILED: {}", r.error.unwrap_or_default());
        }
    }
    if failed > 0 {
        bail!("{failed} scan(s) failed");
    }
    Ok(())
}

pub fn manager(a: ManagerArgs) -> Result<()> {
    let home = a.home.home()?;
    std::fs::create_dir_all(home.root())
        .with_context(|| format!("cannot create {}", home.root().display()))?;
    if !a.bind.is_loopback() {
        eprintln!(
            "WARNING: listening on {} makes the results (all scanned paths) reachable from the network.",
            a.bind
        );
    }
    let token = home.manager_token()?;
    let manager = Manager::new(home.clone()).with_log(|m| {
        eprintln!("[{}] {m}", utc_display(now_unix()));
    });
    if Watch::names(&home)?.is_empty() {
        eprintln!(
            "No watches yet. Add one in another terminal, e.g.: filia watch add photos ~/Pictures --every 1d"
        );
    }

    let stop = Arc::new(AtomicBool::new(false));
    let scheduler = {
        let (m, stop, poll) = (manager.clone(), Arc::clone(&stop), a.poll);
        std::thread::Builder::new()
            .name("filia-scheduler".into())
            .spawn(move || m.run_loop(&stop, poll))?
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res: Result<()> = rt.block_on(async {
        let opts = filia_web::ServeOptions {
            bind: a.bind,
            port: a.port,
            token: Some(token),
        };
        let server = filia_web::Server::bind_reports(Arc::new(manager.clone()), &opts).await?;
        let url = server.login_url();
        eprintln!("FILia manager, home {}", home.root().display());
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
        Ok(())
    });
    stop.store(true, Ordering::Relaxed);
    if manager.status().watches.iter().any(|w| w.running.is_some()) {
        // a scan can take hours; its unfinished result is discarded next time
        eprintln!("Stopped; the running scan was abandoned.");
    } else {
        let _ = scheduler.join();
        eprintln!("Stopped.");
    }
    res
}
