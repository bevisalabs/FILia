//! `filia` command line interface.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use filia_core::{ScanOptions, ScanReport};
use std::io::Write;
use std::path::PathBuf;

mod progress;

#[derive(Parser)]
#[command(name = "filia", version, about = "Find duplicate files and folders")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan folders for duplicates and write a JSON report.
    Scan(ScanArgs),
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Folders (or files) to scan.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Report file; `-` writes to stdout.
    #[arg(short, long, default_value = "filia-report.json")]
    output: PathBuf,
    /// Overwrite an existing report file.
    #[arg(long)]
    force: bool,
    /// Bytes hashed in the prefix stage (suffixes: K, KiB, M, MiB).
    #[arg(long, default_value = "50KiB", value_parser = size_bytes)]
    prefix_size: u64,
    /// Follow symbolic links (off by default).
    #[arg(long)]
    follow_symlinks: bool,
    /// Ignore files smaller than this many bytes (suffixes allowed).
    #[arg(long, default_value = "0", value_parser = size_bytes)]
    min_size: u64,
    /// Number of worker threads (default: number of CPUs).
    #[arg(long)]
    threads: Option<usize>,
    /// Pretty-print the JSON report.
    #[arg(long)]
    pretty: bool,
    /// No progress and no summary on stderr.
    #[arg(short, long)]
    quiet: bool,
}

/// Accepts `51200`, `50K`, `50KiB`, `1M`, `1MiB` (binary units).
fn size_bytes(s: &str) -> Result<u64, String> {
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
    }
}

fn scan(a: ScanArgs) -> Result<()> {
    let to_stdout = a.output.as_os_str() == "-";
    if !to_stdout && a.output.exists() && !a.force {
        bail!(
            "{} already exists (use --force to overwrite)",
            a.output.display()
        );
    }
    let opts = ScanOptions {
        prefix_size: a.prefix_size,
        follow_symlinks: a.follow_symlinks,
        min_size: a.min_size,
        threads: a.threads,
    };
    let bars = progress::Bars::new(a.quiet);
    let report = filia_core::scan_with(
        &a.paths,
        &opts,
        &filia_core::Md5Hasher,
        &filia_core::DefaultScorer::default(),
        &bars,
    )
    .context("scan failed")?;
    bars.finish();

    if to_stdout {
        let mut out = std::io::stdout().lock();
        write_json(&mut out, &report, a.pretty)?;
    } else {
        // write to a temp file next to the target, then rename: no half-written reports
        let tmp = a.output.with_extension("json.partial");
        {
            let mut f = std::io::BufWriter::new(
                std::fs::File::create(&tmp)
                    .with_context(|| format!("cannot create {}", tmp.display()))?,
            );
            write_json(&mut f, &report, a.pretty)?;
            f.flush()?;
        }
        std::fs::rename(&tmp, &a.output)
            .with_context(|| format!("cannot write {}", a.output.display()))?;
    }
    if !a.quiet {
        print_summary(&report, (!to_stdout).then_some(&a.output));
    }
    Ok(())
}

fn write_json(w: &mut impl Write, r: &ScanReport, pretty: bool) -> Result<()> {
    if pretty {
        serde_json::to_writer_pretty(&mut *w, r)?;
    } else {
        serde_json::to_writer(&mut *w, r)?;
    }
    writeln!(w)?;
    Ok(())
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
