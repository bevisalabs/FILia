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
#[derive(Clone)]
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
    let mut msg = match problems.len() {
        1 => "a problem".to_string(),
        n => format!("{n} problems"),
    };
    if e.source.kind != "defaults" {
        msg.push_str(&format!(" in the configuration ({})", e.describe()));
    }
    msg.push(':');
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
    v.extend(e.config.models_problems());
    v.extend(e.config.reserved());
    v.extend(crate::inspect::yara_problems(&e.config));
    fail_on(&v, e)
}

pub fn scope(c: &Config) -> filia_inspect::Scope {
    match c.inspect.scope {
        filia_config::Scope::Media => filia_inspect::Scope::Media,
        filia_config::Scope::Content => filia_inspect::Scope::Content,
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
    /// Set up a scan: a few questions (Enter accepts the suggestions), then a short ./filia.toml.
    Init(InitArgs),
    /// Check a configuration file without scanning; exit status 1 on a problem.
    Check(CheckArgs),
    /// Print the effective configuration (all keys, absolute paths) and where it comes from.
    Show(ShowArgs),
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum PresetArg {
    /// A dedicated analysis machine: every file identified by content, archives unpacked, YARA,
    /// then archives, PDFs and media opened in the VM sandbox (single-use KVM VMs), 8 h at most.
    Analysis,
    /// Checksums and duplicates only, no content analysis (the desktop duplicate finder).
    Duplicates,
    /// Duplicates, and every static check of photos, videos, audio, PDFs and archives (archives
    /// not unpacked), YARA if installed; what `filia scan` does without a setup.
    #[value(alias = "inspect")]
    Static,
    /// Every file checked by content, archives unpacked.
    Thorough,
}

impl From<PresetArg> for Preset {
    fn from(p: PresetArg) -> Self {
        match p {
            PresetArg::Analysis => Preset::Analysis,
            PresetArg::Duplicates => Preset::Duplicates,
            PresetArg::Static => Preset::Static,
            PresetArg::Thorough => Preset::Thorough,
        }
    }
}

#[derive(clap::Args)]
#[command(
    after_help = "In a terminal, without PATHS, --preset, --full or --yes, FILia asks \
which folders to scan, what to look for, where the result goes and whether to show scans in \
the browser; Enter accepts each suggestion. Otherwise it writes the file without asking."
)]
struct InitArgs {
    /// Folders to scan (`scan.paths`); relative ones are taken from the current folder.
    paths: Vec<PathBuf>,
    /// The profile: what `filia scan` analyses [default: analysis].
    #[arg(long, value_enum)]
    preset: Option<PresetArg>,
    /// File to write (`-`: standard output).
    #[arg(short, long, default_value = filia_config::DEFAULT_FILE)]
    output: PathBuf,
    /// Overwrite an existing file.
    #[arg(long)]
    force: bool,
    /// Do not ask; use the suggestions (and PATHS, --preset).
    #[arg(short, long)]
    yes: bool,
    /// Write every key with its explanation and default: a reference to edit.
    #[arg(long, conflicts_with = "paths")]
    full: bool,
    /// Ask even when standard input is not a terminal (answers come from it).
    #[arg(long, hide = true, conflicts_with_all = ["yes", "full", "preset", "paths"])]
    interactive: bool,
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
    use std::io::IsTerminal;
    let to_stdout = a.output.as_os_str() == "-";
    let ask = a.interactive
        || (std::io::stdin().is_terminal()
            && !(a.yes || a.full || to_stdout || a.preset.is_some() || !a.paths.is_empty()));
    let cwd = cwd()?;
    let home = filia_config::home_dir();
    let mut force = a.force;
    let starter = if ask {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut out = std::io::stderr();
        if !to_stdout && a.output.exists() && !force {
            let q = format!("{} already exists. Replace it?", a.output.display());
            if !crate::setup::yes_no(&mut input, &mut out, &q, false)? {
                eprintln!(
                    "Kept {} as it is. Check it: filia config check",
                    a.output.display()
                );
                return Ok(());
            }
            force = true;
        }
        crate::setup::ask(&mut input, &mut out, &cwd, home.as_deref())?
    } else {
        let paths: Vec<PathBuf> = a
            .paths
            .iter()
            .map(|p| filia_config::resolve_path(p, &cwd))
            .collect();
        for p in paths.iter().filter(|p| !p.is_dir()) {
            eprintln!("Note: {} is not a folder (yet).", p.display());
        }
        filia_config::Starter {
            paths: paths
                .iter()
                .map(|p| crate::setup::shown(p, home.as_deref()))
                .collect(),
            preset: a.preset.map(Preset::from).unwrap_or_default(),
            output: String::new(),
            serve: false,
            android: crate::sandbox::android_installed(),
        }
    };
    let text = if a.full {
        filia_config::template(starter.preset)
    } else {
        filia_config::starter(&starter)
    };
    if to_stdout {
        print!("{text}");
        return Ok(());
    }
    crate::write_atomic(&a.output, force, |w| Ok(w.write_all(text.as_bytes())?))?;
    eprintln!("Wrote {}.", a.output.display());
    // `filia scan` finds ./filia.toml by itself; any other file is named
    let here = a.output.parent().is_none_or(|p| p.as_os_str().is_empty())
        && a.output.file_name() == Some(std::ffi::OsStr::new(filia_config::DEFAULT_FILE));
    let scan = if here {
        "filia scan".to_string()
    } else {
        format!("filia scan -c {}", a.output.display())
    };
    if starter.preset.settings().sandbox {
        eprintln!(
            "The sandbox (phase 5) is on, engine \"vm\": prepare the installation bundle once on an online \
             machine (`filia bundle prepare`) and install it here (`filia bundle install BUNDLE`: checked, \
             read-only, baselines learned); `filia bundle check` shows whether everything can run. Without it \
             the scan still writes the static result, says that the dynamic check did not run, and exits \
             with status 1."
        );
    }
    if starter.paths.is_empty() {
        eprintln!(
            "Next: {scan} FOLDER   (or put the folders into scan.paths in {}, then: {scan})",
            a.output.display()
        );
    } else if starter.serve {
        eprintln!("Next: {scan}");
    } else {
        eprintln!("Next: {scan}   (or {scan} --serve to follow it in the browser)");
    }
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
    fail_on(&problems, &e).map_err(|err| {
        anyhow::anyhow!(
            "{err}\nFix this in {}, then run `filia config check` again.",
            file.display()
        )
    })?;
    println!("{}: OK", file.display());
    // settings whose meaning changed with the new command line (26 Dec 2026)
    if let Ok(text) = std::fs::read_to_string(&file) {
        for w in filia_config::changed_meaning(&text) {
            println!("warning: {w}");
        }
    }
    if !c.bundle.manifest.as_os_str().is_empty() && !c.bundle.manifest.is_file() {
        println!(
            "warning: bundle.manifest: {} is not a file here (needed by `filia bundle prepare` and `filia bundle install`)",
            c.bundle.manifest.display()
        );
    }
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
