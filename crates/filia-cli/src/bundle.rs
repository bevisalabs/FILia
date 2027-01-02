//! `filia bundle`: set up a machine for exactly what the setup selects (owner, 26 Dec 2026).
//!
//! * `prepare` (online, the only command besides the old `models bundle` / `sandbox build`
//!   that may use the network): ONE installation bundle `filia-bundle-V.tar` with the parts
//!   the setup selects: the model and YARA entries (`[inspect.yara]`, the watermark decoders
//!   of `sandbox.watermark`, `[bundle] models`, checked against the manifest, licences
//!   accepted), and the sandbox sub-bundles of `[sandbox] guests` (built by `bundle.sh` from
//!   FILia's source, or taken from `--sub-bundles DIR`). One hash list (`SHA256SUMS`) covers
//!   every part; the SHA-256 of the whole file is printed (and written next to it) to compare
//!   on the other machine.
//!   With `--kit` that bundle comes inside ONE file with everything else the other machine needs
//!   (`kit.rs`).
//! * `install` (offline): every part checked against the hash list before anything is
//!   installed (nothing unlisted, nothing missing, plain names only); then the models (each
//!   file again against the manifest), the Linux sub-bundle (with its own checks, read-only)
//!   and its baseline, the Android sub-bundle (activated, its baselines learned).
//! * `check`: whether this machine can run what the setup selects.

use crate::config::{self, ConfigArgs, Effective};
use crate::kit;
use crate::models::{self, Where};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The folder every member of a bundle lies in.
const ROOT: &str = "filia-bundle";
/// The first line of `BUNDLE.txt`: the format.
const FORMAT: &str = "filia-bundle 1";
/// The models part.
const MODELS_TAR: &str = "filia-models.tar";
/// The entries of your own the models part was checked against (with their origins).
const EXTRA: &str = "manifest-extra.toml";

#[derive(clap::Args)]
pub struct BundleArgs {
    #[command(subcommand)]
    command: BundleCommand,
}

#[derive(clap::Subcommand)]
enum BundleCommand {
    /// Online, once: build ONE installation bundle with exactly what the setup selects (the
    /// YARA rule sets and models, the watermark decoders, the sandbox sub-bundles).
    Prepare(Box<PrepareArgs>),
    /// Offline, on the machine that scans: check every hash of a bundle, then install
    /// everything in it (read-only), learn the baselines and activate Android.
    Install(InstallArgs),
    /// Whether this machine can run what the setup selects: models and rule sets, the
    /// sandbox (host, sub-bundles, baselines, Android's activation).
    Check(Cfg),
    /// List the models and rule sets the setup can use (the built-in list and the manifests of
    /// the setup), which are installed, and where each comes from.
    List(ListArgs),
    /// Fill in `sha256` and `bytes` of the local entries (`url = "file:NAME"`) of a manifest of
    /// your own from the files next to it, e.g. your own model.onnx; other lines stay.
    Fill {
        /// The manifest file (TOML, `[[model]]` entries).
        manifest: PathBuf,
    },
    /// Print the folder of the sandbox scripts this binary carries (written read-only and
    /// checked on first use), e.g. for `sudo "$(filia bundle scripts)/vm/setup-analysis-host.sh"`.
    Scripts(Cfg),
    /// Learn the baselines again: Linux (what each program always does on harmless files),
    /// or with `--android [DIR]` the phone's, from the benign files in DIR. `bundle install`
    /// does both by itself.
    Baseline(BaselineArgs),
    /// Remove sandbox containers left behind by an interrupted scan; engine "vm": stop the
    /// sink VMs. With `--models [IDS]`: remove installed models and rule sets instead (all, or
    /// those ids).
    Clean(CleanArgs),
}

#[derive(clap::Args)]
struct ListArgs {
    #[command(flatten)]
    cfg: ConfigArgs,
    /// The model folder (default: `models` in FILia's data folder, or $FILIA_MODELS).
    #[arg(long, value_name = "DIR")]
    models: Option<PathBuf>,
    /// Also the entries of this manifest of your own (repeatable).
    #[arg(long, value_name = "FILE")]
    manifest: Vec<PathBuf>,
    /// Without the list built into FILia.
    #[arg(long)]
    no_builtin: bool,
}

#[derive(clap::Args)]
struct BaselineArgs {
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Runs per program and file (Linux) or per file (Android).
    #[arg(long, default_value_t = 2)]
    repeat: u32,
    /// The phone's baselines from the benign files in DIR (default
    /// ~/.local/share/filia/android-samples), for the activated snapshot.
    #[arg(long, value_name = "DIR", num_args = 0..=1)]
    android: Option<Option<PathBuf>>,
}

#[derive(clap::Args)]
struct CleanArgs {
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Remove installed models and rule sets: all (`--models`), or these ids
    /// (`--models a,b`); from the model folder and its installed list.
    #[arg(long, value_name = "IDS", value_delimiter = ',', num_args = 0..)]
    models: Option<Vec<String>>,
    /// The model folder (default: `models` in FILia's data folder, or $FILIA_MODELS).
    #[arg(long, value_name = "DIR")]
    model_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
struct Cfg {
    #[command(flatten)]
    cfg: ConfigArgs,
}

#[derive(clap::Args)]
struct PrepareArgs {
    #[command(flatten)]
    cfg: ConfigArgs,
    /// Where the bundle goes.
    #[arg(long, value_name = "DIR", default_value = ".")]
    out: PathBuf,
    /// The bundle's version (default: FILia's).
    #[arg(long)]
    version: Option<String>,
    /// Only print what the bundle would hold.
    #[arg(long)]
    dry_run: bool,
    /// Sandbox: FILia's source tree (a clone with `crates/filia-sandbox/bundle.sh`), to build
    /// the sub-bundles; default: the current folder if it is one.
    #[arg(long, value_name = "DIR")]
    source: Option<PathBuf>,
    /// Sandbox: leave the sub-bundles (and a container image) out, e.g. for a bundle with new
    /// models only.
    #[arg(long, conflicts_with_all = ["source", "sub_bundles"])]
    skip_sandbox: bool,
    /// Sandbox: take sub-bundles built before (`filia-sandbox-vm-V.tar`,
    /// `filia-sandbox-android-V.tar`, V = --version) from DIR instead of building them.
    #[arg(long, value_name = "DIR")]
    sub_bundles: Option<PathBuf>,
    /// Models: also these entries of the manifest (comma-separated or repeated).
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    only: Vec<String>,
    /// Models: also every entry of these types, e.g. `steganalysis` (`filia bundle list`).
    #[arg(long, value_name = "TYPES", value_delimiter = ',')]
    types: Vec<String>,
    /// Models: also the entries of this manifest of your own (repeatable; added to the
    /// built-in list and `[bundle] manifests`).
    #[arg(long, value_name = "FILE")]
    manifest: Vec<PathBuf>,
    /// Models: without the list built into FILia (only the manifests of your own).
    #[arg(long)]
    no_builtin: bool,
    /// Accept the licences of these ids without asking (comma-separated, or `all`), for
    /// scripts. You still accept each licence; this only records it.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    accept_licences: Vec<String>,
    /// Use a file you downloaded yourself instead of downloading it: ID=PATH, repeatable. Its
    /// SHA-256 is checked the same way.
    #[arg(long, value_name = "ID=PATH")]
    from_file: Vec<String>,
    /// Trust these root certificates (PEM) instead of Mozilla's (a company proxy).
    #[arg(long, value_name = "FILE")]
    ca_cert: Option<PathBuf>,
    /// Write ONE file `filia-kit-V.tar` to carry to the machine that scans, instead of the bare
    /// bundle: the bundle, this filia, the setup and a run script (`./run.sh`). Linux only.
    #[arg(long)]
    kit: bool,
    /// Android: the benign files the phone's baselines are learned from on the machine that
    /// scans; they go into the bundle (default ~/.local/share/filia/android-samples).
    #[arg(long, value_name = "DIR")]
    android_samples: Option<PathBuf>,
    /// Overwrite an existing bundle (or kit).
    #[arg(long)]
    force: bool,
}

#[derive(clap::Args)]
struct InstallArgs {
    /// A bundle written by `filia bundle prepare` (`filia-bundle-V.tar`).
    bundle: PathBuf,
    #[command(flatten)]
    cfg: ConfigArgs,
    /// The model folder (default: `models` in FILia's data folder, or $FILIA_MODELS).
    #[arg(long, value_name = "DIR")]
    models: Option<PathBuf>,
    /// Strict: the bundle's entries of your own (its `manifest-extra.toml`) must be in these
    /// manifests (repeatable; also `[bundle] manifests` of the setup here). Without any, the
    /// entries are taken from the verified bundle and their licences confirmed.
    #[arg(long, value_name = "FILE")]
    manifest: Vec<PathBuf>,
    /// Confirm the licences of the bundle's entries of your own without asking (for scripts).
    #[arg(long)]
    accept_extra: bool,
    /// Do not learn the Linux baseline now (later: `filia bundle install` again, or
    /// `filia sandbox baseline`).
    #[arg(long)]
    no_baseline: bool,
    /// Android: install only; it is activated by the first scan that needs it.
    #[arg(long)]
    no_activate: bool,
    /// Runs per program and file for the Linux baseline.
    #[arg(long, default_value_t = 2)]
    repeat: u32,
}

pub fn run(a: BundleArgs) -> Result<()> {
    match a.command {
        BundleCommand::Prepare(p) => prepare(*p),
        BundleCommand::Install(i) => install(i),
        BundleCommand::Check(c) => check(&c.cfg),
        BundleCommand::List(l) => {
            let c = config::effective(&l.cfg, None, true)?.config;
            let m = merged_manifest(&l.manifest, l.no_builtin, &c)?;
            models::list_with(&m, &models::model_dir(l.models.as_deref())?)
        }
        BundleCommand::Baseline(b) => {
            let s = config::effective(&b.cfg, None, false)?.config.sandbox;
            match &b.android {
                Some(dir) => crate::sandbox::learn_android_baseline(&s, dir.as_deref(), b.repeat),
                None => crate::sandbox::learn_baseline(&s, b.repeat),
            }
        }
        BundleCommand::Fill { manifest } => models::fill(&manifest),
        BundleCommand::Scripts(c) => {
            let s = config::effective(&c.cfg, None, true)?.config.sandbox;
            println!("{}", crate::sandbox::scripts_folder(&s)?.display());
            Ok(())
        }
        BundleCommand::Clean(c) => match &c.models {
            Some(ids) => {
                let dir = models::model_dir(c.model_dir.as_deref())?;
                let gone = dir.remove(ids).context("cannot remove the models")?;
                for id in &gone {
                    println!("removed {id}");
                }
                println!("{} removed from {}.", gone.len(), dir.root.display());
                Ok(())
            }
            None => crate::sandbox::clean(&config::effective(&c.cfg, None, false)?.config.sandbox),
        },
    }
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// The manifest files of a run: `--manifest` (in order), then `[bundle] manifests` (and the old
/// `manifest`), each once.
fn manifest_files(given: &[PathBuf], c: &filia_config::Config) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    for f in given.iter().cloned().chain(c.bundle.manifest_files()) {
        let f = std::path::absolute(&f).unwrap_or(f);
        if !v.contains(&f) {
            v.push(f);
        }
    }
    v
}

/// The list of a run (owner decision, 1 Jan 2027): the built-in entries (unless `--no-builtin`
/// or `[bundle] builtin = false`), then those of every manifest file, each with its origin.
fn merged_manifest(
    given: &[PathBuf],
    no_builtin: bool,
    c: &filia_config::Config,
) -> Result<filia_models::Manifest> {
    let files = manifest_files(given, c);
    Ok(filia_models::Manifest::merged(
        c.bundle.builtin && !no_builtin,
        &files,
    )?)
}

/// The list `bundle install` checks a bundle against: the built-in list compiled into this
/// FILia, and the bundle's own `manifest-extra.toml` (already checked against its SHA256SUMS).
fn install_manifest(extra: Option<&Path>) -> Result<filia_models::Manifest> {
    let mut m = filia_models::Manifest::pinned();
    if let Some(p) = extra {
        let x = filia_models::Manifest::load(p)
            .map_err(|e| anyhow::anyhow!("the bundle's manifest-extra.toml: {e}"))?;
        if let Some(e) = x.models.iter().find(|e| e.is_builtin()) {
            bail!(
                "the bundle's manifest-extra.toml lists {} without the manifest it came from (origin): not a list `filia bundle prepare` wrote; nothing was installed",
                filia_inspect::visible(&e.id)
            );
        }
        m.absorb(x.models)?;
        m.origin = "the built-in list + the bundle's manifest-extra.toml".into();
    }
    Ok(m)
}

/// What a bundle for the setup holds.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Model and rule set ids, each with why it is in.
    pub models: Vec<(String, String)>,
    /// The sandbox sub-bundles (`"linux"`, `"android"`), engine "vm".
    pub guests: Vec<&'static str>,
    /// The watermark runtime of the Linux sub-bundle.
    pub watermark: &'static str,
    /// A container engine's image is built (on this machine, not in the bundle).
    pub image: bool,
}

/// The parts the setup selects: the YARA rule sets of `[inspect.yara]` (named ones, else every
/// `yara-rules` entry of the manifest), the watermark decoders of `sandbox.watermark`, the
/// entries of `[bundle] models`, `extra` ids and the entries of `types`; the sandbox
/// sub-bundles of `[sandbox] guests` when the sandbox is on with engine "vm".
pub fn plan(
    c: &filia_config::Config,
    m: &filia_models::Manifest,
    extra: &[String],
    types: &[String],
) -> Result<Plan> {
    let mut p = Plan {
        watermark: c.sandbox.watermark.as_str(),
        ..Plan::default()
    };
    let mut add = |id: &str, why: &str| {
        if !p.models.iter().any(|(i, _)| i == id) {
            p.models.push((id.to_string(), why.to_string()));
        }
    };
    let y = &c.inspect.yara;
    if c.inspect.enabled && y.enabled {
        if y.rulesets.is_empty() {
            for e in m.models.iter().filter(|e| e.role == "yara-rules") {
                add(&e.id, "inspect.yara (every rule set of the manifest)");
            }
        } else {
            for id in &y.rulesets {
                add(id, "inspect.yara.rulesets");
            }
        }
    }
    let vm = c.sandbox.enabled && c.sandbox.engine == "vm";
    if vm && c.sandbox.watermark != filia_config::SandboxWatermark::Off {
        // the runtime without PyTorch cannot load TorchScript weights: leave them out
        let onnx = c.sandbox.watermark == filia_config::SandboxWatermark::Onnx;
        for e in m
            .models
            .iter()
            .filter(|e| e.kind() == "watermark-decoder" && !(onnx && torchscript(e)))
        {
            add(&e.id, "sandbox.watermark");
        }
    }
    let asks = |x: &str| c.sandbox.analyses.iter().any(|a| a == x || a == "auto");
    if vm && asks("steganalysis") {
        for e in m.models.iter().filter(|e| e.kind() == "steganalysis") {
            add(&e.id, "sandbox.analyses");
        }
    }
    for id in &c.bundle.models {
        add(id, "bundle.models");
    }
    for id in extra {
        add(id, "--only");
    }
    for e in m.select_by(&[], types)? {
        if !types.is_empty() {
            add(&e.id, "--types");
        }
    }
    // every id must be in the manifest
    let ids: Vec<String> = p.models.iter().map(|(i, _)| i.clone()).collect();
    m.select(&ids)
        .with_context(|| format!("the setup names a model that is not in {}", m.origin))?;
    if vm {
        p.guests = filia_sandbox_needed(&c.sandbox.guests);
    } else if c.sandbox.enabled {
        p.image = true;
    }
    Ok(p)
}

/// Weights only PyTorch loads (TorchScript): not for the `onnx` watermark runtime.
fn torchscript(e: &filia_models::Entry) -> bool {
    let f = e.file_name();
    [".jit", ".pt", ".pth"].iter().any(|x| f.ends_with(x))
}

/// The sub-bundles `guests` needs (Android brings Linux, its sink).
fn filia_sandbox_needed(guests: &[String]) -> Vec<&'static str> {
    let android = guests.iter().any(|g| g == "android");
    let linux = android || guests.iter().any(|g| g == "linux");
    let mut v = Vec::new();
    if linux {
        v.push("linux");
    }
    if android {
        v.push("android");
    }
    v
}

fn print_plan(p: &Plan, eff: &Effective, origin: &str) {
    println!("Setup:    {}", eff.describe());
    if p.models.is_empty() {
        println!("Models:   none selected");
    } else {
        println!(
            "Models:   {} entr{} of {origin}",
            p.models.len(),
            if p.models.len() == 1 { "y" } else { "ies" }
        );
        for (id, why) in &p.models {
            println!("  {id:<30} ({why})");
        }
    }
    if p.guests.is_empty() {
        println!(
            "Sandbox:  {}",
            if p.image {
                "a container engine: its image is built on this machine (not in the bundle)"
            } else {
                "off in the setup (no sub-bundle)"
            }
        );
    } else {
        println!(
            "Sandbox:  sub-bundles {} (watermark runtime \"{}\")",
            p.guests.join(", "),
            p.watermark
        );
    }
}

fn hash_file(p: &Path) -> Result<String> {
    let (h, _) =
        filia_models::sha256_file(p).with_context(|| format!("cannot read {}", p.display()))?;
    Ok(h)
}

fn put(
    tar: &mut tar::Builder<impl Write>,
    name: &str,
    data: &mut dyn Read,
    size: u64,
) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_size(size);
    h.set_mode(0o644);
    h.set_mtime(0);
    h.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut h, format!("{ROOT}/{name}"), data)?;
    Ok(())
}

fn prepare(a: PrepareArgs) -> Result<()> {
    let eff = config::effective(&a.cfg, None, false)?;
    let c = &eff.config;
    let version = a
        .version
        .clone()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    if !valid_version(&version) {
        bail!("--version: letters, digits, \".\", \"_\", \"-\" only");
    }
    let m = merged_manifest(&a.manifest, a.no_builtin, c)?;
    let at = Where {
        models: None,
        manifest: None,
    };
    let mut p = plan(c, &m, &a.only, &a.types)?;
    if a.skip_sandbox {
        p.guests.clear();
        p.image = false;
    }
    print_plan(&p, &eff, &m.origin);
    if p.models.is_empty() && p.guests.is_empty() && !p.image {
        bail!(
            "the setup selects nothing to install: no YARA rule set or model ([inspect.yara], [bundle] models), and the sandbox is off ([sandbox] enabled = false); the static checks need no bundle"
        );
    }
    if a.kit && !cfg!(target_os = "linux") {
        bail!("--kit: the run script and the filia in it are for Linux; make the kit there");
    }
    if a.dry_run {
        return Ok(());
    }
    let out_dir = &a.out;
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("cannot make {}", out_dir.display()))?;
    let out_dir = std::path::absolute(out_dir)?;
    let file_name = if a.kit {
        format!("filia-kit-{version}.tar")
    } else {
        format!("filia-bundle-{version}.tar")
    };
    let target = out_dir.join(&file_name);
    crate::refuse_overwrite(&target, a.force)?;
    let work = tempfile::Builder::new()
        .prefix(".filia-bundle-")
        .tempdir_in(&out_dir)
        .context("cannot make a work folder")?;
    // (name in the bundle, file)
    let mut parts: Vec<(String, PathBuf)> = Vec::new();

    if !p.models.is_empty() {
        let tar = work.path().join(MODELS_TAR);
        models::bundle(models::BundleArgs {
            out: tar.clone(),
            only: p.models.iter().map(|(i, _)| i.clone()).collect(),
            types: Vec::new(),
            accept_licences: a.accept_licences.clone(),
            from_file: a.from_file.clone(),
            ca_cert: a.ca_cert.clone(),
            install: false,
            at: at.clone(),
            part: true,
            merged: Some(Box::new(m.clone())),
        })?;
        parts.push((MODELS_TAR.to_string(), tar));
        // the entries of your own: their list goes along, so install needs no manifest
        let mine: Vec<&filia_models::Entry> = p
            .models
            .iter()
            .filter_map(|(id, _)| m.get(id))
            .filter(|e| !e.is_builtin())
            .collect();
        if !mine.is_empty() {
            let f = work.path().join(EXTRA);
            std::fs::write(
                &f,
                filia_models::Manifest::extra_toml(&mine, filia_core::VERSION),
            )
            .with_context(|| format!("cannot write {}", f.display()))?;
            parts.push((EXTRA.to_string(), f));
        }
    }
    if !p.guests.is_empty() || p.image {
        let subs = match &a.sub_bundles {
            Some(dir) => p
                .guests
                .iter()
                .map(|g| {
                    let f = dir.join(crate::sandbox::sub_bundle_name(g, &version));
                    if f.is_file() {
                        Ok(f)
                    } else {
                        bail!(
                            "--sub-bundles: {} is missing (the setup selects the {g} sub-bundle, version {version})",
                            f.display()
                        )
                    }
                })
                .collect::<Result<Vec<_>>>()?,
            None => crate::sandbox::prepare_sub_bundles(
                &c.sandbox,
                a.source.as_deref(),
                work.path(),
                &version,
            )?,
        };
        for f in subs {
            let name = f
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            parts.push((name, f));
        }
    }
    let android = p.guests.contains(&"android");
    if android {
        let dir = match &a.android_samples {
            Some(d) => d.clone(),
            None => models::data_dir()
                .context("no data folder (HOME is not set)")?
                .join("android-samples"),
        };
        let tar = work.path().join(kit::SAMPLES_TAR);
        match kit::pack_samples(&dir, &tar)? {
            Some(n) => {
                println!("Android:  {n} sample file(s) of {} go along", dir.display());
                parts.push((kit::SAMPLES_TAR.to_string(), tar));
            }
            None if a.android_samples.is_some() => {
                bail!("--android-samples: no file in {}", dir.display())
            }
            None => eprintln!(
                "WARNING: no sample file in {}: the bundle has none, so the phone's baselines cannot be learned from it (--android-samples DIR: benign files of the types you scan)",
                dir.display()
            ),
        }
    }
    // the description and the hash list, then the parts
    let mut sums = String::new();
    let mut desc = format!(
        "{FORMAT}\nversion {version}\nfilia {}\n",
        filia_core::VERSION
    );
    for (name, f) in &parts {
        eprintln!("Hashing {name} …");
        sums.push_str(&format!("{}  {name}\n", hash_file(f)?));
        desc.push_str(&format!("part {name}\n"));
    }
    sums.insert_str(
        0,
        &format!("{}  BUNDLE.txt\n", hex(&Sha256::digest(desc.as_bytes()))),
    );
    let partial = work.path().join("bundle.tar.partial");
    {
        let file = std::fs::File::create(&partial)
            .with_context(|| format!("cannot create {}", partial.display()))?;
        let mut tar = tar::Builder::new(std::io::BufWriter::new(file));
        put(
            &mut tar,
            "BUNDLE.txt",
            &mut desc.as_bytes(),
            desc.len() as u64,
        )?;
        put(
            &mut tar,
            "SHA256SUMS",
            &mut sums.as_bytes(),
            sums.len() as u64,
        )?;
        for (name, f) in &parts {
            let size = std::fs::metadata(f)?.len();
            let mut r = std::fs::File::open(f)?;
            put(&mut tar, name, &mut r, size)?;
        }
        tar.into_inner()?.flush()?;
    }
    let mut h = hash_file(&partial)?;
    if a.kit {
        // the parts are in the bundle now: make room for the second copy
        for (_, f) in parts.iter().filter(|(_, f)| f.starts_with(work.path())) {
            std::fs::remove_file(f).with_context(|| format!("cannot remove {}", f.display()))?;
        }
        eprintln!("Writing the kit …");
        let k = work.path().join("kit.tar.partial");
        kit::write(c, &version, &partial, &h, android, &k)?;
        std::fs::remove_file(&partial)?;
        h = hash_file(&k)?;
        std::fs::rename(&k, &target)
    } else {
        std::fs::rename(&partial, &target)
    }
    .with_context(|| format!("cannot write {}", target.display()))?;
    let sha_file = out_dir.join(format!("{file_name}.sha256"));
    std::fs::write(&sha_file, format!("{h}  {file_name}\n"))
        .with_context(|| format!("cannot write {}", sha_file.display()))?;
    println!();
    println!(
        "Wrote {} ({})",
        target.display(),
        crate::human(std::fs::metadata(&target)?.len())
    );
    println!("SHA-256: {h}   (also in {})", sha_file.display());
    if a.kit {
        println!(
            "Move this one file to the machine that scans, compare the SHA-256 there, then:\n  tar -xf {file_name} && cd filia-kit-{version} && ./run.sh\n  ./run.sh /path/to/files"
        );
    } else {
        println!(
            "Move it to the machine that scans, compare the SHA-256 there, then: filia bundle install {file_name}"
        );
    }
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A reader that hashes what passes through it.
struct Hashing<R> {
    inner: R,
    sha: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.sha.update(&buf[..n]);
        Ok(n)
    }
}

/// Which part a member name is: fixed names, and sub-bundles with a plain version.
fn member_kind(name: &str) -> Option<&'static str> {
    match name {
        "BUNDLE.txt" => return Some("description"),
        "SHA256SUMS" => return Some("sums"),
        EXTRA => return Some("extra"),
        MODELS_TAR => return Some("models"),
        kit::SAMPLES_TAR => return Some("samples"),
        _ => {}
    }
    for (head, kind) in [
        ("filia-sandbox-vm-", "linux"),
        ("filia-sandbox-android-", "android"),
    ] {
        if let Some(v) = name.strip_prefix(head).and_then(|r| r.strip_suffix(".tar"))
            && valid_version(v)
        {
            return Some(kind);
        }
    }
    None
}

/// The parts of a bundle, unpacked into `dir` and checked against its hash list: every member
/// a known name and a regular file, every one listed with its hash, every listed one there.
/// Returns (kind, file) per part and the SHA-256 of the whole bundle.
pub fn unpack_checked(bundle: &Path, dir: &Path) -> Result<(Vec<(&'static str, PathBuf)>, String)> {
    unpack_checked_keeping(bundle, dir, &|_| true)
}

/// Like [`unpack_checked`], but only the parts whose kind `keep` accepts are written to `dir`;
/// the others are read and checked against the hash list all the same, and left out of the
/// returned parts.
fn unpack_checked_keeping(
    bundle: &Path,
    dir: &Path,
    keep: &dyn Fn(&str) -> bool,
) -> Result<(Vec<(&'static str, PathBuf)>, String)> {
    let f =
        std::fs::File::open(bundle).with_context(|| format!("cannot open {}", bundle.display()))?;
    let mut hashing = Hashing {
        inner: std::io::BufReader::new(f),
        sha: Sha256::new(),
    };
    let mut got: Vec<(String, &'static str, PathBuf, String)> = Vec::new();
    {
        let mut ar = tar::Archive::new(&mut hashing);
        for entry in ar.entries().context("not a bundle (tar)")? {
            let mut e = entry.context("not a bundle (tar)")?;
            let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let shown = filia_inspect::visible(&path);
            let Some(name) = path.strip_prefix(&format!("{ROOT}/")) else {
                bail!("{shown}: not part of a FILia bundle; nothing was installed");
            };
            let Some(kind) = member_kind(name) else {
                bail!("{shown}: unknown member of a FILia bundle; nothing was installed");
            };
            if e.header().entry_type() != tar::EntryType::Regular {
                bail!("{shown}: not a regular file; nothing was installed");
            }
            if got.iter().any(|(n, ..)| n == name) {
                bail!("{shown}: twice in the bundle; nothing was installed");
            }
            let to = dir.join(name);
            let kept = keep(kind) || matches!(kind, "sums" | "description");
            // a part not kept is only hashed
            let mut w = if kept {
                Some(
                    std::fs::File::create(&to)
                        .with_context(|| format!("cannot write {}", to.display()))?,
                )
            } else {
                None
            };
            let mut sha = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = e.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                sha.update(&buf[..n]);
                if let Some(w) = &mut w {
                    w.write_all(&buf[..n])?;
                }
            }
            if let Some(w) = w {
                w.sync_all()?;
            }
            got.push((name.to_string(), kind, to, hex(&sha.finalize())));
        }
    }
    // the rest of the file (tar padding) counts for its hash too
    std::io::copy(&mut hashing, &mut std::io::sink())?;
    let whole = hex(&hashing.sha.finalize());
    let sums = got
        .iter()
        .find(|(n, ..)| n == "SHA256SUMS")
        .map(|(_, _, p, _)| std::fs::read_to_string(p))
        .transpose()?
        .context("the bundle has no SHA256SUMS; nothing was installed")?;
    let desc = got
        .iter()
        .find(|(n, ..)| n == "BUNDLE.txt")
        .map(|(_, _, p, _)| std::fs::read_to_string(p))
        .transpose()?
        .context("the bundle has no BUNDLE.txt; nothing was installed")?;
    if desc.lines().next() != Some(FORMAT) {
        bail!(
            "not a bundle this FILia reads (BUNDLE.txt: expected \"{FORMAT}\"); nothing was installed"
        );
    }
    let mut listed: Vec<(&str, &str)> = Vec::new();
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let Some((h, name)) = line.split_once("  ") else {
            bail!("SHA256SUMS: a line is not \"HASH  NAME\"; nothing was installed");
        };
        if member_kind(name).is_none() || name == "SHA256SUMS" {
            bail!("SHA256SUMS lists an unknown name; nothing was installed");
        }
        listed.push((h, name));
    }
    for (name, _, _, h) in got.iter().filter(|(n, ..)| n != "SHA256SUMS") {
        match listed.iter().find(|(_, n)| n == name) {
            None => bail!("{name} is not in SHA256SUMS; nothing was installed"),
            Some((want, _)) if want != h => bail!(
                "{name}: SHA-256 {h} differs from {want} in SHA256SUMS (damaged or altered); nothing was installed"
            ),
            Some(_) => {}
        }
    }
    for (_, name) in &listed {
        if !got.iter().any(|(n, ..)| n == name) {
            bail!("{name} is listed in SHA256SUMS but missing; nothing was installed");
        }
    }
    let parts = got
        .into_iter()
        .filter(|(_, k, ..)| !matches!(*k, "sums" | "description") && keep(k))
        .map(|(_, k, p, _)| (k, p))
        .collect();
    Ok((parts, whole))
}

/// Whether `p` is an installation bundle of `filia bundle prepare` (every member under
/// `filia-bundle/`), not a models part (`filia-models.tar`) or anything else.
pub fn is_installation_bundle(p: &Path) -> bool {
    let Ok(f) = std::fs::File::open(p) else {
        return false;
    };
    let mut ar = tar::Archive::new(std::io::BufReader::new(f));
    let Ok(mut entries) = ar.entries() else {
        return false;
    };
    entries
        .next()
        .is_some_and(|e| e.is_ok_and(|e| e.path_bytes().starts_with(format!("{ROOT}/").as_bytes())))
}

/// `inspect.models = "filia-bundle-V.tar"`: the models part of an installation bundle, unpacked
/// into `dir` after every part was checked against the bundle's SHA256SUMS, and the list to check
/// its files against: the built-in list and the bundle's own `manifest-extra.toml` (as `bundle
/// install` does). With `strict` (`inspect.models_manifest`), each entry of your own must be in
/// that manifest as the bundle lists it. The sandbox sub-bundles are checked, not unpacked.
pub fn models_part(
    bundle: &Path,
    dir: &Path,
    strict: Option<&Path>,
) -> Result<(PathBuf, filia_models::Manifest)> {
    let (parts, _) = unpack_checked_keeping(bundle, dir, &|k| matches!(k, "models" | "extra"))?;
    let Some((_, models)) = parts.iter().find(|(k, _)| *k == "models") else {
        bail!("the bundle has no models part ({MODELS_TAR}): it holds no models or rule sets");
    };
    let extra = parts
        .iter()
        .find(|(k, _)| *k == "extra")
        .map(|(_, f)| f.as_path());
    let m = install_manifest(extra)?;
    let mine: Vec<&filia_models::Entry> = m.models.iter().filter(|e| !e.is_builtin()).collect();
    if let Some(f) = strict {
        let want =
            filia_models::Manifest::load(f).context("cannot read inspect.models_manifest")?;
        for e in &mine {
            match want.get(&e.id) {
                Some(w) if w.sha256.eq_ignore_ascii_case(&e.sha256) && w.url == e.url => {}
                _ => bail!(
                    "{} is not in inspect.models_manifest ({}) as the bundle lists it",
                    filia_inspect::visible(&e.id),
                    f.display()
                ),
            }
        }
    }
    for e in &mine {
        eprintln!(
            "Models: {} ({}, {}) is an entry of your own, listed in {} (the bundle's manifest-extra.toml)",
            filia_inspect::visible(&e.id),
            filia_inspect::visible(&e.licence),
            e.licence_class.as_str(),
            filia_inspect::visible(&e.origin)
        );
    }
    Ok((models.clone(), m))
}

fn install(a: InstallArgs) -> Result<()> {
    let eff = config::effective(&a.cfg, None, false)?;
    let c = &eff.config;
    let data = models::data_dir().context("no data folder (HOME is not set)")?;
    std::fs::create_dir_all(&data).with_context(|| format!("cannot make {}", data.display()))?;
    let work = tempfile::Builder::new()
        .prefix(".bundle-install-")
        .tempdir_in(&data)
        .context("cannot make a work folder")?;
    eprintln!("Checking {} …", a.bundle.display());
    let (parts, whole) = unpack_checked(&a.bundle, work.path())?;
    println!("Bundle SHA-256: {whole}   (compare it with the one `filia bundle prepare` printed)");
    println!("Every part matches the bundle's hash list.");

    // the entries of your own come with the bundle (manifest-extra.toml, verified above)
    let extra = parts
        .iter()
        .find(|(k, _)| *k == "extra")
        .map(|(_, f)| f.as_path());
    let m = install_manifest(extra)?;
    let mine: Vec<&filia_models::Entry> = m.models.iter().filter(|e| !e.is_builtin()).collect();
    if !mine.is_empty() {
        println!("Entries of your own in this bundle (not in FILia's built-in list):");
        for e in &mine {
            println!(
                "  {:<28} {:<18} {} ({}), listed in {}",
                filia_inspect::visible(&e.id),
                filia_inspect::visible(e.kind()),
                filia_inspect::visible(&e.licence),
                e.licence_class.as_str(),
                filia_inspect::visible(&e.origin)
            );
        }
        // on the machine that scans, manifests of the setup make it strict
        let host = manifest_files(&a.manifest, c);
        if !host.is_empty() {
            let want = filia_models::Manifest::merged(false, &host)?;
            for e in &mine {
                match want.get(&e.id) {
                    Some(w) if w.sha256.eq_ignore_ascii_case(&e.sha256) && w.url == e.url => {}
                    _ => bail!(
                        "{} is not in the manifests of this machine ({}) as the bundle lists it: nothing was installed",
                        filia_inspect::visible(&e.id),
                        want.origin
                    ),
                }
            }
            println!(
                "  all of them match the manifests of this machine ({}).",
                want.origin
            );
        } else if !a.accept_extra {
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() {
                bail!(
                    "the bundle carries entries of your own (above): confirm their licences with --accept-extra, or name their manifests ([bundle] manifests, --manifest) to check them; nothing was installed"
                );
            }
            print!("Install them, under the licences shown? [y/N] ");
            std::io::Write::flush(&mut std::io::stdout())?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            if !matches!(line.trim(), "y" | "Y" | "yes" | "Yes") {
                bail!("not confirmed: nothing was installed");
            }
        }
    }
    let dir = models::model_dir(a.models.as_deref())?;
    for (kind, f) in &parts {
        if *kind == "models" {
            println!("Models and rule sets:");
            models::install_with(f, &m, &dir)?;
        }
    }
    let linux = parts.iter().find(|(k, _)| *k == "linux");
    let android = parts.iter().find(|(k, _)| *k == "android");
    if let Some((_, f)) = linux {
        println!("Sandbox, Linux sub-bundle:");
        crate::sandbox::install_sub_bundle(&c.sandbox, f, false, false)?;
        if a.no_baseline {
            println!("Linux baseline: not learned now (--no-baseline).");
        } else {
            println!("Linux baseline: what each program always does on harmless files …");
            crate::sandbox::learn_baseline(&c.sandbox, a.repeat)?;
        }
    }
    if let Some((_, f)) = parts.iter().find(|(k, _)| *k == "samples") {
        let dir = data.join("android-samples");
        let (added, kept) = kit::unpack_samples(f, &dir)?;
        println!(
            "Android samples: {added} added to {}, {kept} already there (kept as they are)",
            dir.display()
        );
    }
    if let Some((_, f)) = android {
        println!("Sandbox, Android sub-bundle:");
        crate::sandbox::install_sub_bundle(&c.sandbox, f, a.no_activate, false)?;
    }
    drop(work);
    println!("Installed. `filia bundle check` shows whether this machine can run the setup.");
    Ok(())
}

fn check(cfg: &ConfigArgs) -> Result<()> {
    let eff = config::effective(cfg, None, false)?;
    let c = &eff.config;
    let mut ready = true;
    println!("Setup:    {}", eff.describe());
    println!(
        "Static:   {}",
        if c.inspect.enabled {
            format!(
                "on (scope \"{}\", archives {})",
                match c.inspect.scope {
                    filia_config::Scope::Media => "media",
                    filia_config::Scope::Content => "content",
                    filia_config::Scope::All => "all",
                },
                if c.inspect.open_archives {
                    "unpacked"
                } else {
                    "not unpacked"
                }
            )
        } else {
            "off: `filia scan` writes checksums and duplicates only".to_string()
        }
    );
    // the models the setup selects, against the model folder
    let dir = models::model_dir(None)?;
    match merged_manifest(&[], false, c) {
        Ok(m) => match plan(c, &m, &[], &[]) {
            Ok(p) => {
                println!(
                    "Models:   {} (folder {})",
                    if p.models.is_empty() {
                        "none selected".to_string()
                    } else {
                        format!("{} selected", p.models.len())
                    },
                    dir.root.display()
                );
                for (id, why) in &p.models {
                    let state = match m.get(id).map(|e| dir.state(e)) {
                        Some(filia_models::State::Installed(_)) => "installed",
                        Some(filia_models::State::Changed(_)) => {
                            ready = false;
                            "CHANGED since it was installed, not used"
                        }
                        _ => {
                            ready = false;
                            "not installed"
                        }
                    };
                    println!(
                        "  {id:<30} {state} ({why}; {})",
                        m.get(id).map_or("?", |e| e.origin_or_builtin())
                    );
                }
            }
            Err(e) => {
                ready = false;
                println!("Models:   {e:#}");
            }
        },
        Err(e) => {
            ready = false;
            println!("Models:   {e:#}");
        }
    }
    if c.inspect.enabled && c.inspect.yara.enabled {
        let p = crate::inspect::yara_problems(c);
        if p.is_empty() {
            println!(
                "YARA:     {}",
                if filia_inspect::yara::AVAILABLE {
                    "engine built in"
                } else {
                    "not in this build (no rule set named)"
                }
            );
        }
        for l in &p {
            ready = false;
            println!("YARA:     {l}");
        }
    }
    if c.sandbox.enabled {
        ready &= crate::sandbox::check_ready(&c.sandbox)?;
    } else {
        println!("Sandbox:  off in the setup (phase 5 does not run)");
    }
    if !ready {
        println!(
            "Not everything the setup selects can run here: `filia bundle prepare` (online), then `filia bundle install BUNDLE`."
        );
        std::process::exit(1);
    }
    println!("Ready: this machine can run what the setup selects.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> filia_models::Manifest {
        filia_models::Manifest::parse(
            r#"
[[model]]
id = "rules-a"
role = "yara-rules"
url = "https://example.org/a.yar"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
bytes = 1
licence = "MIT"
licence_url = "https://example.org/LICENSE"

[[model]]
id = "wm-1"
role = "trustmark"
category = "watermark-decoder"
url = "https://example.org/wm.onnx"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
bytes = 1
licence = "MIT"
licence_url = "https://example.org/LICENSE"

[[model]]
id = "stego"
role = "m6-jpeg-stego"
category = "steganalysis"
url = "https://example.org/m6.onnx"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
bytes = 1
licence = "MIT"
licence_url = "https://example.org/LICENSE"
"#,
            "test",
        )
        .unwrap()
    }

    fn ids(p: &Plan) -> Vec<&str> {
        p.models.iter().map(|(i, _)| i.as_str()).collect()
    }

    #[test]
    fn the_setup_selects_the_parts() {
        let m = manifest();
        // the static profile: every YARA rule set, no sandbox
        let c = filia_config::Config::default();
        let p = plan(&c, &m, &[], &[]).unwrap();
        assert_eq!(ids(&p), ["rules-a"]);
        assert!(p.guests.is_empty() && !p.image);
        // duplicates only: nothing
        let mut c = filia_config::Config::default();
        c.inspect.enabled = false;
        assert_eq!(
            plan(&c, &m, &[], &[]).unwrap(),
            Plan {
                watermark: "off",
                ..Plan::default()
            }
        );
        // the VM sandbox with Android and a watermark runtime, and a model of [bundle]
        let mut c = filia_config::Config::default();
        c.sandbox.enabled = true;
        c.sandbox.engine = "vm".into();
        c.sandbox.guests = vec!["android".into()];
        c.sandbox.watermark = filia_config::SandboxWatermark::Full;
        c.bundle.models = vec!["stego".into()];
        c.inspect.yara.rulesets = vec!["rules-a".into()];
        let p = plan(&c, &m, &[], &[]).unwrap();
        assert_eq!(ids(&p), ["rules-a", "wm-1", "stego"]);
        // the steganalysis analysis brings the manifest's steganalysis entries by itself
        c.bundle.models.clear();
        c.sandbox.analyses = vec!["auto".into()];
        let p = plan(&c, &m, &[], &[]).unwrap();
        assert_eq!(ids(&p), ["rules-a", "wm-1", "stego"]);
        c.sandbox.analyses.clear();
        c.bundle.models = vec!["stego".into()];
        assert_eq!(p.guests, ["linux", "android"]);
        // a container engine: its image
        c.sandbox.engine = "auto".into();
        let p = plan(&c, &m, &[], &["steganalysis".into()]).unwrap();
        assert!(p.image && p.guests.is_empty());
        assert_eq!(ids(&p), ["rules-a", "stego"]);
        // an unknown id is an error
        c.bundle.models = vec!["nope".into()];
        assert!(plan(&c, &m, &[], &[]).is_err());
    }

    #[test]
    fn member_names_are_plain() {
        assert_eq!(member_kind("filia-sandbox-vm-0.2.0.tar"), Some("linux"));
        assert_eq!(
            member_kind("filia-sandbox-android-dev.tar"),
            Some("android")
        );
        assert_eq!(member_kind("filia-models.tar"), Some("models"));
        assert_eq!(member_kind("android-samples.tar"), Some("samples"));
        assert_eq!(member_kind("../x.tar"), None);
        assert_eq!(member_kind("filia-sandbox-vm-../../x.tar"), None);
        assert_eq!(member_kind("filia-sandbox-vm-.tar"), None);
        assert_eq!(member_kind("other"), None);
    }
}
