//! The scan configuration on the command line: `-c FILE`, `--no-config`,
//! `--set KEY=VALUE` (shared by `scan`, `inspect`, `rules`, `bench` and
//! `features`), and `filia config init|check|show`.

use anyhow::{Context, Result, bail};
use filia_config::{Config, Preset};
use filia_core::{ConfigRecord, ConfigSource};
use std::path::{Path, PathBuf};

#[derive(clap::Args, Clone, Default)]
pub struct ConfigArgs {
    /// Scan configuration file (TOML, see `filia config init`). Without it,
    /// ./filia.toml is used if there is one, otherwise the built-in defaults.
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Do not use ./filia.toml: built-in defaults (and --set) only.
    #[arg(long, conflicts_with = "config")]
    pub no_config: bool,
    /// Override one configuration key for this run (repeatable). The value is
    /// TOML: --set inspect.enabled=true --set 'scan.exclude=["*.tmp"]'.
    #[arg(long = "set", value_name = "KEY=VALUE")]
    pub set: Vec<String>,
}

/// The configuration of a run and where it came from.
pub struct Effective {
    pub config: Config,
    pub source: ConfigSource,
}

impl Effective {
    /// How the source is shown to people.
    pub fn describe(&self) -> String {
        describe(&self.source)
    }

    /// What is stored with a result.
    pub fn record(&self, rulesets: &[String]) -> ConfigRecord {
        ConfigRecord {
            toml: self.config.to_toml(),
            sha256: self.config.sha256(),
            inspect_sha256: self.config.inspect_sha256(rulesets),
            source: self.source.clone(),
        }
    }
}

pub fn describe(s: &ConfigSource) -> String {
    let mut d = match (s.kind.as_str(), &s.path) {
        ("file", Some(p)) => p.clone(),
        ("result", Some(p)) => format!("the configuration stored in {p}"),
        ("defaults", _) => "built-in defaults (no configuration file)".to_string(),
        (k, p) => format!("{k} {}", p.as_deref().unwrap_or("")),
    };
    if !s.overrides.is_empty() {
        d.push_str(&format!(", with --set {}", s.overrides.join(" --set ")));
    }
    d
}

fn cwd() -> Result<PathBuf> {
    std::env::current_dir().context("cannot read the current folder")
}

/// The configuration file of this run: `-c FILE`, else ./filia.toml (unless
/// `--no-config`). `None`: no file.
pub fn file_of(a: &ConfigArgs) -> Result<Option<PathBuf>> {
    if let Some(f) = &a.config {
        return Ok(Some(f.clone()));
    }
    if a.no_config {
        return Ok(None);
    }
    Ok(filia_config::discover(&cwd()?))
}

fn from_file(path: &Path) -> Result<Effective> {
    let (config, sha) = filia_config::load_file(path)?;
    Ok(Effective {
        config,
        source: ConfigSource {
            kind: "file".into(),
            path: Some(
                std::path::absolute(path)
                    .unwrap_or_else(|_| path.to_path_buf())
                    .display()
                    .to_string(),
            ),
            sha256: Some(sha),
            overrides: Vec::new(),
        },
    })
}

/// The configuration stored in a result, as it was (absolute paths).
pub fn from_record(result: &Path, r: &ConfigRecord) -> Result<Effective> {
    let name = format!("the configuration stored in {}", result.display());
    let config = filia_config::parse(&r.toml, &name)?;
    Ok(Effective {
        config,
        source: ConfigSource {
            kind: "result".into(),
            path: Some(
                std::path::absolute(result)
                    .unwrap_or_else(|_| result.to_path_buf())
                    .display()
                    .to_string(),
            ),
            sha256: None,
            overrides: Vec::new(),
        },
    })
}

fn defaults() -> Result<Effective> {
    let mut config = Config::default();
    config.resolve_paths(&cwd()?);
    Ok(Effective {
        config,
        source: ConfigSource {
            kind: "defaults".into(),
            path: None,
            sha256: None,
            overrides: Vec::new(),
        },
    })
}

/// The effective configuration: the file (`-c` or ./filia.toml), else the
/// one stored in `stored` (a previous result), else the defaults; then the
/// `--set` overrides. Says on stderr which file is used, unless `quiet`.
pub fn effective(
    a: &ConfigArgs,
    stored: Option<(&Path, &ConfigRecord)>,
    quiet: bool,
) -> Result<Effective> {
    let mut e = match (file_of(a)?, stored) {
        (Some(f), _) => from_file(&f)?,
        (None, Some((p, r))) => from_record(p, r)?,
        (None, None) => defaults()?,
    };
    apply_sets(&mut e, &a.set)?;
    if !quiet && e.source.kind != "defaults" {
        eprintln!("Configuration: {}", e.describe());
    }
    Ok(e)
}

pub fn apply_sets(e: &mut Effective, sets: &[String]) -> Result<()> {
    let base = cwd()?;
    for s in sets {
        e.config.apply_set(s, &base)?;
        e.source.overrides.push(s.clone());
    }
    Ok(())
}

/// Fails with every problem of `problems`, naming the source.
pub fn fail_on(problems: &[String], e: &Effective) -> Result<()> {
    if problems.is_empty() {
        return Ok(());
    }
    let mut msg = format!("invalid configuration ({}):", e.describe());
    for p in problems {
        msg.push_str("\n  ");
        msg.push_str(p);
    }
    bail!(msg)
}

/// The checks for commands that only inspect (`inspect`, `rules`, `bench`,
/// `features`): the rules exist and the reserved keys are unset.
pub fn check_inspect(e: &Effective) -> Result<()> {
    let mut v: Vec<String> = e
        .config
        .inspect
        .rules
        .iter()
        .filter(|p| !p.exists())
        .map(|p| format!("inspect.rules: {} does not exist", p.display()))
        .collect();
    v.extend(e.config.reserved());
    v.extend(crate::inspect::yara_problems(&e.config));
    fail_on(&v, e)
}

pub fn scope(c: &Config) -> filia_inspect::Scope {
    match c.inspect.scope {
        filia_config::Scope::Media => filia_inspect::Scope::Media,
        filia_config::Scope::All => filia_inspect::Scope::All,
    }
}

pub fn parallelism(c: &Config) -> filia_inspect::Parallelism {
    filia_inspect::Parallelism {
        threads: (c.performance.threads > 0).then_some(c.performance.threads),
        split_rules: c.performance.split_rules,
    }
}

/// Applies the inspection settings that are still process-wide.
pub fn apply_inspect_settings(c: &Config) {
    let t = c.inspect.time_limit;
    filia_inspect::source::set_time_limit((t > 0).then(|| std::time::Duration::from_secs(t)));
    filia_inspect::containers::set_open(c.inspect.open_archives);
    let b = c.inspect.temp_limit;
    filia_inspect::source::set_temp_limit((b > 0).then_some(b));
}

// ---------------------------------------------------------------------------
// filia config …

#[derive(clap::Args)]
pub struct ConfigCmd {
    #[command(subcommand)]
    cmd: Sub,
}

#[derive(clap::Subcommand)]
enum Sub {
    /// Write a commented configuration file with every key and its default.
    Init(InitArgs),
    /// Check a configuration file without scanning; exit status 1 on a problem.
    Check(CheckArgs),
    /// Print the effective configuration (all keys, absolute paths) and where it comes from.
    Show(ShowArgs),
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum PresetArg {
    /// Duplicates only.
    Duplicates,
    /// Duplicates and anomaly checks of photos, videos, PDFs and archives.
    Inspect,
    /// Every file checked by content, archives opened.
    Thorough,
}

#[derive(clap::Args)]
struct InitArgs {
    /// Starting point.
    #[arg(long, value_enum, default_value = "duplicates")]
    preset: PresetArg,
    /// File to write (`-`: standard output).
    #[arg(short, long, default_value = filia_config::DEFAULT_FILE)]
    output: PathBuf,
    /// Overwrite an existing file.
    #[arg(long)]
    force: bool,
}

#[derive(clap::Args)]
struct CheckArgs {
    /// The file to check (default: ./filia.toml).
    file: Option<PathBuf>,
    /// Check with these overrides applied, as `filia scan --set` would.
    #[arg(long = "set", value_name = "KEY=VALUE")]
    set: Vec<String>,
}

#[derive(clap::Args)]
struct ShowArgs {
    /// A configuration file (default: ./filia.toml if there is one, else the built-in defaults).
    #[arg(conflicts_with = "from")]
    file: Option<PathBuf>,
    /// The configuration stored in a result file instead (to repeat a scan:
    /// `filia config show --from r.filia > again.toml`).
    #[arg(long, value_name = "RESULT.filia")]
    from: Option<PathBuf>,
    /// Do not use ./filia.toml.
    #[arg(long, conflicts_with_all = ["file", "from"])]
    no_config: bool,
    /// Apply these overrides, as `filia scan --set` would.
    #[arg(long = "set", value_name = "KEY=VALUE")]
    set: Vec<String>,
}

pub fn run(c: ConfigCmd) -> Result<()> {
    match c.cmd {
        Sub::Init(a) => init(a),
        Sub::Check(a) => check(a),
        Sub::Show(a) => show(a),
    }
}

fn init(a: InitArgs) -> Result<()> {
    let text = filia_config::template(match a.preset {
        PresetArg::Duplicates => Preset::Duplicates,
        PresetArg::Inspect => Preset::Inspect,
        PresetArg::Thorough => Preset::Thorough,
    });
    if a.output.as_os_str() == "-" {
        print!("{text}");
        return Ok(());
    }
    crate::write_atomic(&a.output, a.force, |w| Ok(w.write_all(text.as_bytes())?))?;
    eprintln!(
        "Wrote {}. Set scan.paths in it (or give PATHS), then: filia scan -c {}",
        a.output.display(),
        a.output.display()
    );
    Ok(())
}

fn check(a: CheckArgs) -> Result<()> {
    let file = match a.file {
        Some(f) => f,
        None => match filia_config::discover(&cwd()?) {
            Some(f) => f,
            None => bail!(
                "no ./{} here: name the file (`filia config check FILE`) or create one with `filia config init`",
                filia_config::DEFAULT_FILE
            ),
        },
    };
    let mut e = from_file(&file)?;
    apply_sets(&mut e, &a.set)?;
    let mut problems = e.config.validate();
    let no_paths = e.config.scan.paths.is_empty();
    // a file without folders is fine when they are given on the command line
    problems.retain(|p| !(no_paths && p.starts_with("scan.paths: no folders")));
    let c = &e.config;
    if (c.inspect.enabled || !c.inspect.rules.is_empty())
        && let Err(err) = filia_inspect::Ruleset::load(&c.inspect.rules)
    {
        problems.push(format!("inspect.rules: {err}"));
    }
    if c.inspect.enabled || !c.inspect.yara.rulesets.is_empty() {
        problems.extend(crate::inspect::yara_problems(c));
    }
    fail_on(&problems, &e)?;
    println!("{}: OK", file.display());
    if no_paths {
        println!("note: scan.paths is empty: give the folders to `filia scan` as PATHS");
    }
    Ok(())
}

fn show(a: ShowArgs) -> Result<()> {
    let mut e = if let Some(r) = &a.from {
        let store = crate::open_store(r)?;
        match store.config_record()? {
            Some(rec) => from_record(r, &rec)?,
            None => bail!(
                "{} has no stored configuration (written by FILia 0.1, before configurations were recorded)",
                r.display()
            ),
        }
    } else {
        let args = ConfigArgs {
            config: a.file.clone(),
            no_config: a.no_config,
            set: Vec::new(),
        };
        match file_of(&args)? {
            Some(f) => from_file(&f)?,
            None => defaults()?,
        }
    };
    apply_sets(&mut e, &a.set)?;
    println!("# Effective FILia scan configuration");
    println!("# Source: {}", e.describe());
    if let Some(sha) = &e.source.sha256 {
        println!("# File SHA-256: {sha}");
    }
    println!(
        "# SHA-256 of the settings that change results: {}",
        e.config.sha256()
    );
    println!();
    print!("{}", e.config.to_toml());
    Ok(())
}
