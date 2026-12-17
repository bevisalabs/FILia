//! `filia` command line interface.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use filia_core::{ScanOptions, ScanReport};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

mod bench;
mod features;
mod inspect;
mod models;
mod progress;
mod watch;

#[derive(Parser)]
#[command(
    name = "filia",
    version = filia_core::VERSION,
    about = "Find duplicate files and folders (read-only: nothing is ever modified)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan folders for duplicates and write a result file.
    Scan(ScanArgs),
    /// Browse a result file in the web browser (local, read-only server).
    Serve(ServeArgs),
    /// Convert a result file to a self-contained HTML page or to JSON.
    Export(ExportArgs),
    /// Manage watched folder sets that `filia manager` rescans on a schedule.
    Watch(watch::WatchArgs),
    /// Rescan the watched folder sets on schedule and serve their results (runs in the foreground).
    Manager(watch::ManagerArgs),
    /// Add-on: check file names, and photos, videos, PDFs and archives by content, for anomalies, without a scan.
    Inspect(inspect::InspectArgs),
    /// Add-on: list the rules of the anomaly checks.
    Rules(inspect::RulesArgs),
    /// Optional third-party models and rule sets: list, bundle (online), install (offline).
    Models(models::ModelsArgs),
    /// For training FILia's models: the facts the checks find, as numbers, one JSON line per file.
    #[command(hide = true)]
    Features(features::FeaturesArgs),
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Folders to scan. With --update and no paths, the folders of the previous scan.
    #[arg(required_unless_present = "update")]
    paths: Vec<PathBuf>,
    /// Rescan after changes on disk: reuse the results of this earlier .filia file for
    /// unchanged and moved files, read only new and changed ones, and report what changed.
    #[arg(long, value_name = "PREVIOUS.filia")]
    update: Option<PathBuf>,
    /// With --update: still classify changes, but read every file again.
    #[arg(long, requires = "update")]
    rehash: bool,
    /// Add-on: also check for anomalies: tricks in file names (shell commands,
    /// Unicode, fake extensions) in every file; disguised formats, appended
    /// data, broken structures and code in metadata of photos and videos;
    /// active content in PDFs; and the same in every file inside archives.
    #[arg(long)]
    inspect: bool,
    /// With --inspect: most seconds one file may take, with everything inside
    /// it (0: no limit). A file that takes longer gets a finding.
    #[arg(long, value_name = "SECS", requires = "inspect", default_value_t = inspect::DEFAULT_TIME_LIMIT)]
    time_limit: u64,
    /// With --inspect --open-archives: most temporary disk space, in GiB, that
    /// what is unpacked from one file may use (0: no limit).
    #[arg(long, value_name = "GIB", requires = "inspect", default_value_t = inspect::DEFAULT_TEMP_LIMIT_GIB)]
    temp_limit: u64,
    /// With --inspect: models and YARA rule sets to use instead of the installed ones: a
    /// bundle from `filia models bundle` (used directly, nothing is
    /// installed; every file is checked against FILia's manifest) or a model
    /// folder.
    #[arg(long, value_name = "TAR|DIR", requires = "inspect")]
    models: Option<PathBuf>,
    /// With --models: check the bundle against this manifest instead of the
    /// one built into FILia (as for `filia models install --manifest`).
    #[arg(long, value_name = "FILE", requires = "models")]
    models_manifest: Option<PathBuf>,
    /// With --inspect: open archives, compressed files and PDF attachments and
    /// check the files inside. Off by default: unpackers are a favourite target
    /// of exploits, and opening does not run in a sandbox yet.
    #[arg(long, requires = "inspect")]
    open_archives: bool,
    /// With --inspect: load more rules (repeatable): a checkout of FILia-detect, a ruleset folder, a folder of .toml files, or one file. A ruleset with the name of a bundled one replaces it.
    #[arg(long, value_name = "PATH", requires = "inspect")]
    rules: Vec<PathBuf>,
    /// With --inspect: also spread the rules of one file over the threads
    /// (see `filia inspect --benchmark` for whether it helps here).
    #[arg(long, requires = "inspect")]
    split_rules: bool,
    /// Skip files and folders matching PATTERN (repeatable). Without `/` it matches a
    /// name at any depth (`node_modules`, `*.tmp`); with `/` a path relative to the
    /// scan root (`Photos/cache`, `backup/**/*.bak`).
    #[arg(short = 'x', long, value_name = "PATTERN")]
    exclude: Vec<String>,
    /// Read exclude patterns from FILE, one per line, `#` for comments (repeatable).
    #[arg(long, value_name = "FILE")]
    exclude_from: Vec<PathBuf>,
    /// Do not apply the `.filiaignore` file at the top of each scan root.
    #[arg(long)]
    no_ignore_file: bool,
    /// Result file: `.filia` (SQLite, for `serve`/`export`), `.json`, or `-` for JSON on stdout.
    #[arg(short, long, default_value = "filia-report.filia")]
    output: PathBuf,
    /// Overwrite an existing result file.
    #[arg(long)]
    force: bool,
    /// Bytes hashed in the prefix stage (suffixes: K, KiB, M, MiB). Default 50KiB,
    /// or that of the previous scan with --update.
    #[arg(long, value_parser = size_bytes)]
    prefix_size: Option<u64>,
    /// Follow symbolic links (off by default).
    #[arg(long)]
    follow_symlinks: bool,
    /// Ignore files smaller than this many bytes (suffixes allowed).
    #[arg(long, default_value = "0", value_parser = size_bytes)]
    min_size: u64,
    /// Number of worker threads for hashing and for --inspect (default: number of CPUs).
    #[arg(long)]
    threads: Option<usize>,
    /// Pretty-print JSON output.
    #[arg(long)]
    pretty: bool,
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

/// Accepts `51200`, `50K`, `50KiB`, `1M`, `1MiB` (binary units).
pub(crate) fn size_bytes(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().map_err(|_| format!("invalid size: {s:?}"))?;
    let mult = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        u => return Err(format!("unknown size unit {u:?}")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size too large: {s:?}"))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Scan(args) => scan(args),
        Command::Serve(args) => serve(args),
        Command::Export(args) => export(args),
        Command::Watch(args) => watch::watch(args),
        Command::Manager(args) => watch::manager(args),
        Command::Inspect(args) => inspect::inspect(args),
        Command::Rules(args) => inspect::rules(args),
        Command::Features(args) => features::run(args),
        Command::Models(args) => models::run(args),
    }
}

fn is_json(p: &Path) -> bool {
    p.as_os_str() == "-"
        || p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

/// Writes via a temp file next to `path` and renames it: never a half-written file.
fn write_atomic(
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

fn scan(a: ScanArgs) -> Result<()> {
    let to_stdout = a.output.as_os_str() == "-";
    if !to_stdout {
        refuse_overwrite(&a.output, a.force)?;
    }
    let previous = match &a.update {
        Some(p) => Some(
            open_store(p)?
                .load_report()
                .with_context(|| format!("cannot read {}", p.display()))?,
        ),
        None => None,
    };
    let mut exclude = a.exclude.clone();
    for f in &a.exclude_from {
        let text =
            std::fs::read_to_string(f).with_context(|| format!("cannot read {}", f.display()))?;
        exclude.extend(text.lines().map(str::to_string));
    }
    // a rescan without paths repeats the previous scan: same folders, same excludes
    let paths = match (&previous, a.paths.is_empty()) {
        (Some(prev), true) => {
            if exclude.is_empty() {
                exclude = prev.exclude.clone();
            }
            prev.roots.clone()
        }
        _ => a.paths.clone(),
    };
    let opts = ScanOptions {
        prefix_size: a
            .prefix_size
            .or(previous.as_ref().map(|p| p.prefix_size))
            .unwrap_or(filia_core::DEFAULT_PREFIX_SIZE),
        follow_symlinks: a.follow_symlinks,
        min_size: a.min_size,
        threads: a.threads,
        exclude,
        ignore_files: !a.no_ignore_file,
        rehash: a.rehash,
    };
    // invalid rules stop the scan before it starts
    inspect::set_models(a.models.clone(), a.models_manifest.clone());
    let rules = a
        .inspect
        .then(|| inspect::load_rules(&a.rules))
        .transpose()?;
    let bars = progress::Bars::new(a.quiet, a.inspect);
    let (hasher, scorer) = (filia_core::Md5Hasher, filia_core::DefaultScorer::default());
    let mut report = match &previous {
        Some(prev) => filia_core::rescan_with(&paths, &opts, prev, &hasher, &scorer, &bars),
        None => filia_core::scan_with(&paths, &opts, &hasher, &scorer, &bars),
    }
    .context("scan failed")?;
    if let Some(rules) = &rules {
        inspect::set_time_limit(a.time_limit);
        inspect::set_temp_limit(a.temp_limit);
        filia_inspect::containers::set_open(a.open_archives);
        let par = filia_inspect::Parallelism {
            threads: a.threads,
            split_rules: a.split_rules,
        };
        filia_inspect::inspect_report_with(&mut report, rules, previous.as_ref(), &bars, par)
            .context("cannot start the inspection threads")?;
    }
    drop(previous);
    bars.finish();

    if to_stdout {
        let mut out = std::io::stdout().lock();
        write_json(&mut out, &report, a.pretty)?;
    } else if is_json(&a.output) {
        write_atomic(&a.output, a.force, |w| write_json(w, &report, a.pretty))?;
    } else {
        refuse_overwrite(&a.output, a.force)?;
        filia_store::write_report(&report, &a.output)
            .with_context(|| format!("cannot write {}", a.output.display()))?;
    }
    if !a.quiet {
        print_summary(&report, (!to_stdout).then_some(&a.output));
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

fn open_store(p: &Path) -> Result<filia_store::Store> {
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

fn print_summary(r: &ScanReport, out: Option<&PathBuf>) {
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
    inspect::print_findings(r, out);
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

#[cfg(test)]
mod tests {
    use super::size_bytes;

    #[test]
    fn sizes() {
        assert_eq!(size_bytes("51200"), Ok(51_200));
        assert_eq!(size_bytes("50K"), Ok(51_200));
        assert_eq!(size_bytes("50KiB"), Ok(51_200));
        assert_eq!(size_bytes("1 MiB"), Ok(1_048_576));
        assert!(size_bytes("12 parsecs").is_err());
        assert!(size_bytes("-1").is_err());
        assert!(size_bytes("99999999999999G").is_err());
    }
}
