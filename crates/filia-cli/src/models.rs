//! `filia models`: optional third-party models and rule sets.
//!
//! `bundle` runs on a machine with internet access: it shows each licence,
//! asks to accept it, downloads from the original source only and writes a
//! tar. `install` runs on the scanning machine, offline, and checks every file
//! against the manifest compiled into FILia. Scans never download anything.

use anyhow::{Context, Result, bail};
use filia_models::{Bundle, Entry, Manifest, ModelDir, State};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct ModelsArgs {
    #[command(subcommand)]
    command: ModelsCommand,
}

#[derive(clap::Args, Clone)]
pub struct Where {
    /// The model folder (default: `models` in FILia's data folder, or $FILIA_MODELS).
    #[arg(long, value_name = "DIR")]
    pub models: Option<PathBuf>,
    /// Use this manifest instead of the one compiled into FILia (same TOML format).
    #[arg(long, value_name = "FILE")]
    pub manifest: Option<PathBuf>,
}

impl Where {
    pub fn dir(&self) -> Result<ModelDir> {
        model_dir(self.models.as_deref())
    }
    pub fn manifest(&self) -> Result<Manifest> {
        match &self.manifest {
            Some(p) => Manifest::load(p).context("cannot read the manifest"),
            None => Ok(Manifest::pinned()),
        }
    }
}

/// `--models DIR`, `$FILIA_MODELS`, or `<FILia home>/models`.
pub fn model_dir(given: Option<&Path>) -> Result<ModelDir> {
    if let Some(d) = given {
        return Ok(ModelDir::new(d));
    }
    if let Some(d) = std::env::var_os("FILIA_MODELS").filter(|v| !v.is_empty()) {
        return Ok(ModelDir::new(PathBuf::from(d)));
    }
    let home = data_dir().context("no home folder found: use --models DIR or set FILIA_MODELS")?;
    Ok(ModelDir::new(home.join("models")))
}

/// FILia's per-user data folder: `$FILIA_HOME`, else Linux
/// `$XDG_DATA_HOME/filia` (`~/.local/share/filia`), macOS
/// `~/Library/Application Support/filia`, Windows `%APPDATA%\filia`.
pub fn data_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(h) = env("FILIA_HOME") {
        return Some(h);
    }
    if cfg!(windows) {
        return env("APPDATA").map(|a| a.join("filia"));
    }
    let home = env("HOME");
    if cfg!(target_os = "macos") {
        return home.map(|h| h.join("Library/Application Support/filia"));
    }
    env("XDG_DATA_HOME")
        .or_else(|| home.map(|h| h.join(".local/share")))
        .map(|d| d.join("filia"))
}

#[derive(clap::Subcommand)]
enum ModelsCommand {
    /// List the models and rule sets FILia can use, and which are installed.
    List(Where),
    /// On a machine with internet access: download models and rule sets from their
    /// original sources into a bundle file, after you accept each licence.
    Bundle(BundleArgs),
    /// On the scanning machine (offline): install a bundle after checking every file.
    Install(InstallArgs),
    /// Fill in `sha256` and `bytes` of the local entries (`url = "file:NAME"`) of a
    /// manifest from the files next to it, e.g. your own model.onnx; other lines stay.
    Fill(FillArgs),
}

#[derive(clap::Args)]
struct FillArgs {
    /// The manifest file (TOML, `[[model]]` entries).
    manifest: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct BundleArgs {
    /// The bundle file to write (a tar).
    #[arg(long, value_name = "FILE", default_value = "filia-models.tar")]
    pub(crate) out: PathBuf,
    /// Only these ids (comma-separated or repeated); default: all.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub(crate) only: Vec<String>,
    /// Only entries of these types (comma-separated or repeated), e.g.
    /// `watermark-decoder,steganalysis`; `filia models list` shows them.
    /// Without it (and without --only) a terminal asks which types to include;
    /// otherwise all types are bundled.
    #[arg(long, value_name = "TYPES", value_delimiter = ',')]
    pub(crate) types: Vec<String>,
    /// Accept the licences of these ids without asking (comma-separated, or `all`),
    /// for scripts. You still accept each licence; this only records it.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub(crate) accept_licences: Vec<String>,
    /// Use a file you downloaded yourself (e.g. from a source that needs a sign-in)
    /// instead of downloading it: ID=PATH, repeatable. Its SHA-256 is checked the same way.
    #[arg(long, value_name = "ID=PATH")]
    pub(crate) from_file: Vec<String>,
    /// Trust these root certificates (PEM) instead of Mozilla's, e.g. the one of a
    /// company proxy that inspects TLS.
    #[arg(long, value_name = "FILE")]
    pub(crate) ca_cert: Option<PathBuf>,
    /// Also install the bundle on this machine.
    #[arg(long)]
    pub(crate) install: bool,
    #[command(flatten)]
    pub(crate) at: Where,
    /// Made as the models part of `filia bundle prepare` (which says what comes next).
    #[arg(skip)]
    pub(crate) part: bool,
    /// The list to bundle from, already merged (`filia bundle prepare`: the built-in list and
    /// the manifests of the setup); `None`: `--manifest` or the built-in list.
    #[arg(skip)]
    pub(crate) merged: Option<Box<Manifest>>,
}

#[derive(clap::Args)]
struct InstallArgs {
    /// A bundle written by `filia models bundle`.
    bundle: PathBuf,
    #[command(flatten)]
    at: Where,
}

pub fn run(a: ModelsArgs) -> Result<()> {
    let (old, new) = match &a.command {
        ModelsCommand::List(_) => ("models list", "bundle list"),
        ModelsCommand::Bundle(_) => (
            "models bundle",
            "bundle prepare (the models of the setup, or --only IDS)",
        ),
        ModelsCommand::Install(_) => ("models install", "bundle install BUNDLE"),
        ModelsCommand::Fill(_) => ("models fill", "bundle fill MANIFEST"),
    };
    crate::deprecated(old, new);
    match a.command {
        ModelsCommand::List(w) => list(&w),
        ModelsCommand::Bundle(b) => bundle(b),
        ModelsCommand::Install(i) => install(&i.bundle, &i.at),
        ModelsCommand::Fill(f) => fill(&f.manifest),
    }
}

pub(crate) fn fill(p: &Path) -> Result<()> {
    let done =
        filia_models::fill_local(p).with_context(|| format!("cannot fill in {}", p.display()))?;
    if done.is_empty() {
        println!(
            "{} has no local entry (url = \"file:NAME\"): nothing filled in.",
            p.display()
        );
    }
    for f in &done {
        println!("{:<28} sha256 {}  {} bytes", f.id, f.sha256, f.bytes);
    }
    if !done.is_empty() {
        println!(
            "Filled in {} entr{} of {}. Next: filia bundle prepare --manifest {} (or [bundle] manifest)",
            done.len(),
            if done.len() == 1 { "y" } else { "ies" },
            p.display(),
            p.display()
        );
    }
    Ok(())
}

pub(crate) fn list(w: &Where) -> Result<()> {
    list_with(&w.manifest()?, &w.dir()?)
}

/// The entries of `m` and those installed in `dir` besides, with type, licence, size, state
/// and origin (the built-in list or the manifest file).
pub(crate) fn list_with(m: &Manifest, dir: &ModelDir) -> Result<()> {
    println!("Model folder: {}", dir.root.display());
    println!("Manifest: {}", m.origin);
    if m.models.is_empty() {
        println!(
            "No models or rule sets are listed yet. Use your own list with --manifest FILE (see `filia models bundle --help`)."
        );
    }
    let installed = dir.installed();
    let extra: Vec<&Entry> = installed
        .models
        .iter()
        .filter(|e| m.get(&e.id).is_none())
        .collect();
    for e in m.models.iter().chain(extra) {
        let state = match dir.state(e) {
            State::Missing => "not installed",
            State::Installed(_) => "installed",
            State::Changed(_) => "CHANGED, not used",
        };
        println!(
            "{:<28} {:<18} {:<16} {:<15} {:>10}  {:<18} {}",
            e.id,
            e.kind(),
            e.licence,
            e.licence_class.as_str(),
            human(e.bytes),
            state,
            e.origin_or_builtin()
        );
    }
    Ok(())
}

fn human(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.1} KiB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

pub(crate) fn install(bundle: &Path, w: &Where) -> Result<()> {
    install_with(bundle, &w.manifest()?, &w.dir()?)
}

/// Installs a model bundle into `dir`, every file checked against `m`.
pub(crate) fn install_with(bundle: &Path, m: &Manifest, dir: &ModelDir) -> Result<()> {
    let mut f =
        std::fs::File::open(bundle).with_context(|| format!("cannot open {}", bundle.display()))?;
    let r = filia_models::install(&mut f, m, dir).context("cannot install the bundle")?;
    for id in &r.installed {
        println!("installed {id}");
    }
    for (p, why) in &r.refused {
        eprintln!("not installed: {p}: {why}");
    }
    println!(
        "{} installed into {}, {} refused.",
        r.installed.len(),
        dir.root.display(),
        r.refused.len()
    );
    if !r.refused.is_empty() {
        bail!(
            "{} file(s) of {} were refused",
            r.refused.len(),
            bundle.display()
        );
    }
    Ok(())
}

/// Asks to accept the licence of `e`; `None` if it is declined.
fn accept(e: &Entry, licence_text: &str, flags: &[String]) -> Result<Option<&'static str>> {
    println!();
    println!("{}  ({}, {})", e.id, e.kind(), e.role);
    println!("  listed in: {}", e.origin_or_builtin());
    println!("  source:  {}", e.url);
    println!(
        "  licence: {} ({})  {}",
        e.licence, e.licence_class, e.licence_url
    );
    if e.licence_class.restricted() {
        println!("  WARNING: {}", e.licence_class.warning());
    }
    if !e.notes.is_empty() {
        println!("  notes:   {}", e.notes);
    }
    if flags.iter().any(|f| f == "all" || f == &e.id) {
        println!("  licence accepted with --accept-licences");
        return Ok(Some("--accept-licences"));
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "the licence of {} needs your acceptance: run in a terminal, or pass --accept-licences {}",
            e.id,
            e.id
        );
    }
    let preview: String = licence_text
        .lines()
        .take(12)
        .collect::<Vec<_>>()
        .join("\n    ");
    if !preview.is_empty() {
        println!("    {preview}");
        println!("    … (full text: {})", e.licence_url);
    }
    print!("Accept the {} licence for {}? [y/N] ", e.licence, e.id);
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "Yes").then_some("prompt"))
}

/// The type menu: which types of entries to include.
fn ask_types(m: &Manifest) -> Result<Vec<String>> {
    let types = m.types();
    println!("Which types should the bundle include? ({})", m.origin);
    for (i, g) in types.iter().enumerate() {
        let warn = if g.classes().iter().any(|c| c.restricted()) {
            "  (!)"
        } else {
            ""
        };
        println!(
            "  {:>2}. {:<20} {:>2} entr{:<3} {:>10}   {}{warn}",
            i + 1,
            g.name,
            g.entries.len(),
            if g.entries.len() == 1 { "y" } else { "ies" },
            human(g.bytes()),
            g.class_summary()
        );
    }
    if types
        .iter()
        .any(|g| g.classes().iter().any(|c| c.restricted()))
    {
        println!(
            "  (!) has non-commercial or unlicensed entries: each is shown with a warning, and you accept each licence on its own."
        );
    }
    loop {
        print!("Types to include (numbers or names, comma-separated; all; none) [all]: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            return Ok(Vec::new());
        }
        match filia_models::parse_type_choice(&line, &types) {
            Ok(t) => {
                if !t.is_empty() {
                    println!("Including: {}", t.join(", "));
                }
                return Ok(t);
            }
            Err(e) => println!("  {e}"),
        }
    }
}

/// The network side of `bundle`: only with the cargo feature `download`, and
/// only created when an entry needs it (local entries need none).
struct Fetch {
    ca: Option<PathBuf>,
    #[cfg(feature = "download")]
    net: Option<download::Net>,
}

impl Fetch {
    #[cfg(feature = "download")]
    fn net(&mut self) -> Result<&download::Net> {
        if self.net.is_none() {
            self.net = Some(download::Net::new(self.ca.as_deref())?);
        }
        Ok(self.net.as_ref().expect("just set"))
    }

    fn text(&mut self, url: &str) -> Result<String> {
        #[cfg(feature = "download")]
        return self.net()?.text(url);
        #[cfg(not(feature = "download"))]
        {
            let _ = (url, &self.ca);
            bail!(NO_DOWNLOAD)
        }
    }

    fn download(&mut self, url: &str, to: &Path) -> Result<()> {
        #[cfg(feature = "download")]
        return self.net()?.download(url, to);
        #[cfg(not(feature = "download"))]
        {
            let _ = (url, to);
            bail!(NO_DOWNLOAD)
        }
    }
}

#[cfg(not(feature = "download"))]
const NO_DOWNLOAD: &str = "this FILia was built without the download client (feature `download`); make the bundle with another FILia build on a machine with internet access (entries with a local file, url = \"file:NAME\", need none)";

pub(crate) fn bundle(mut a: BundleArgs) -> Result<()> {
    let m = match a.merged.take() {
        Some(m) => *m,
        None => a.at.manifest()?,
    };
    if m.models.is_empty() {
        bail!(
            "{} lists no models or rule sets; use your own list with --manifest FILE",
            m.origin
        );
    }
    let types = if !a.types.is_empty() || !a.only.is_empty() || !std::io::stdin().is_terminal() {
        a.types.clone()
    } else {
        let t = ask_types(&m)?;
        if t.is_empty() {
            println!("No type chosen: nothing to bundle.");
            return Ok(());
        }
        t
    };
    let chosen = m
        .select_by(&a.only, &types)
        .context("unknown id in --only or type in --types")?;
    if chosen.is_empty() {
        bail!("no entry of {} matches --only and --types", m.origin);
    }
    let restricted: Vec<&&Entry> = chosen
        .iter()
        .filter(|e| e.licence_class.restricted())
        .collect();
    if !restricted.is_empty() {
        println!();
        println!(
            "Note: {} of the {} chosen entries {} not under a permissive licence ({}).",
            restricted.len(),
            chosen.len(),
            if restricted.len() == 1 { "is" } else { "are" },
            restricted
                .iter()
                .map(|e| format!("{}: {}", e.id, e.licence_class))
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!(
            "      Use them only for your own investigation, never in a paid or hosted service."
        );
    }
    let local: Vec<(String, PathBuf)> = a
        .from_file
        .iter()
        .map(|s| {
            s.split_once('=')
                .map(|(i, p)| (i.to_string(), PathBuf::from(p)))
                .with_context(|| format!("--from-file {s:?}: use ID=PATH"))
        })
        .collect::<Result<_>>()?;
    let mut net = Fetch {
        ca: a.ca_cert.clone(),
        #[cfg(feature = "download")]
        net: None,
    };
    let work = tempfile_dir(&a.out)?;
    let out = std::fs::File::create(&a.out)
        .with_context(|| format!("cannot create {}", a.out.display()))?;
    let mut b = Bundle::new(std::io::BufWriter::new(out));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let stamp = crate::rescan::utc_display(now);
    let mut added = 0;
    for e in chosen {
        let licence_text = match e.local_licence() {
            // a licence text next to the manifest (the user's own model)
            Some(rel) => {
                let p = m.local_file_of(e, rel)?;
                std::fs::read_to_string(&p)
                    .with_context(|| format!("{}: cannot read {}", e.id, p.display()))?
            }
            None if e.licence_url.is_empty() => String::new(),
            None => net.text(&e.licence_url).unwrap_or_else(|err| {
                eprintln!("  (could not fetch the licence text: {err})");
                String::new()
            }),
        };
        let Some(how) = accept(e, &licence_text, &a.accept_licences)? else {
            println!("  skipped: licence not accepted");
            continue;
        };
        let file = match local.iter().find(|(i, _)| i == &e.id) {
            Some((_, p)) => p.clone(),
            // a file next to the manifest: no download, the same hash check
            None if e.local_path().is_some() => {
                let p = m.local_file_of(e, e.local_path().unwrap_or_default())?;
                println!("  local file {}", p.display());
                p
            }
            None if e.gated => {
                println!(
                    "  {} needs a sign-in at its source. Download {} yourself, then add it with --from-file {}=PATH",
                    e.id, e.url, e.id
                );
                continue;
            }
            None => {
                let p = work.join(e.file_name());
                println!("  downloading {} …", human(e.bytes));
                net.download(&e.url, &p)
                    .with_context(|| format!("cannot download {}", e.url))?;
                p
            }
        };
        let (h, n) = filia_models::sha256_file(&file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        if !filia_models::matches(e, &h) {
            if e.local_path().is_some() {
                bail!(
                    "{}: SHA-256 {h} ({n} bytes) of {} differs from {} in {}; if this is the file you mean, run `filia bundle fill {}` first",
                    e.id,
                    file.display(),
                    e.sha256,
                    m.origin,
                    m.origin
                );
            }
            bail!(
                "{}: SHA-256 {h} ({n} bytes) differs from {} in {}; the source changed or the download was altered, nothing was added",
                e.id,
                e.sha256,
                m.origin
            );
        }
        b.add(e, &file, &licence_text, how, &stamp, filia_core::VERSION)?;
        println!("  added (SHA-256 checked)");
        added += 1;
    }
    b.finish()?.flush()?;
    let _ = std::fs::remove_dir_all(&work);
    println!();
    if a.part {
        println!("{added} model(s) and rule set(s) for the bundle.");
        if added == 0 {
            bail!("no model or rule set was added");
        }
        return Ok(());
    }
    println!(
        "{added} item(s) in {}. Copy it to the scanning machine and run `filia models install {}{}`.",
        a.out.display(),
        a.out.display(),
        // install checks against the same list: a manifest of your own goes along
        a.at.manifest
            .as_ref()
            .map(|p| format!(" --manifest {}", p.display()))
            .unwrap_or_default()
    );
    if a.install && added > 0 {
        install(&a.out, &a.at)?;
    }
    Ok(())
}

/// A work folder next to the output, for the downloads.
fn tempfile_dir(out: &Path) -> Result<PathBuf> {
    let base = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let d = base.join(format!(".filia-models-{}", std::process::id()));
    std::fs::create_dir_all(&d).with_context(|| format!("cannot create {}", d.display()))?;
    Ok(d)
}

#[cfg(feature = "download")]
mod download {
    use anyhow::{Context, Result, bail};
    use std::path::Path;
    use std::sync::Arc;
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

    pub struct Net {
        agent: ureq::Agent,
    }

    impl Net {
        pub fn new(ca: Option<&Path>) -> Result<Self> {
            // ring: pure Rust and assembly, builds for every release target without
            // a C toolchain (aws-lc-rs would add one and post-quantum key exchange)
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut tls = TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(provider);
            if let Some(ca) = ca {
                let pem =
                    std::fs::read(ca).with_context(|| format!("cannot read {}", ca.display()))?;
                let mut certs: Vec<ureq::tls::Certificate<'static>> = Vec::new();
                for item in ureq::tls::parse_pem(&pem) {
                    if let Ok(ureq::tls::PemItem::Certificate(c)) = item {
                        certs.push(c);
                    }
                }
                if certs.is_empty() {
                    bail!("{} holds no PEM certificate", ca.display());
                }
                tls = tls.root_certs(RootCerts::new_with_certs(&certs));
            }
            let agent = ureq::Agent::config_builder()
                .tls_config(tls.build())
                .user_agent(format!("filia/{} (models bundle)", filia_core::VERSION))
                .build()
                .new_agent();
            Ok(Self { agent })
        }

        pub fn text(&self, url: &str) -> Result<String> {
            Ok(self
                .agent
                .get(url)
                .call()?
                .body_mut()
                .with_config()
                .limit(1 << 20)
                .read_to_string()?)
        }

        pub fn download(&self, url: &str, to: &Path) -> Result<()> {
            let mut resp = self.agent.get(url).call()?;
            if !resp.status().is_success() {
                bail!("HTTP {}", resp.status());
            }
            let mut r = resp.body_mut().with_config().limit(u64::MAX).reader();
            let mut f = std::fs::File::create(to)?;
            std::io::copy(&mut r, &mut f)?;
            Ok(())
        }
    }
}
