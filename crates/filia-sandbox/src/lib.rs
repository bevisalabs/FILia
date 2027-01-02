//! Optional add-on for FILia: the detonation chamber. Opens an archive or PDF
//! with the real programs (unzip, 7-Zip, bsdtar, unrar, poppler) inside a
//! throw-away container, fully offline, and reports what opening it tried to
//! change.
//!
//! How a run works, one container per program:
//!
//! 1. `create` from the local image with `--network=none`, all capabilities
//!    dropped, `no-new-privileges`, limits on memory and processes, as an
//!    unprivileged user. `--pull=never`: nothing is ever downloaded.
//! 2. The file is streamed in as a tar (`cp -`); the original is never mounted.
//! 3. `start -a`: the program runs under strace; the log of its file,
//!    process and network calls comes back on stderr.
//! 4. `diff`: the engine lists every file added, changed or deleted in the
//!    container. A home folder full of canary files (`.bashrc`,
//!    `.ssh/authorized_keys`, autostart and Windows Startup folders) is
//!    writable on purpose, so an attempt lands there and shows up.
//! 5. `rm -f`: the container and everything in it are gone.
//!
//! Nothing here is used unless asked for (`filia sandbox open`), and only
//! Linux containers are supported. With `--runtime runsc` the programs run on
//! gVisor's user-space kernel instead of the host kernel.
//!
//! The analysis host's back end is [`vm`] (`[sandbox] engine = "vm"`): FILia's own KVM VMs,
//! one fresh jailed QEMU per program run, from the installed sub-bundles; it drives the
//! scripts of `vm/` and `android-spike/`, which the binary carries ([`scripts`]).
#![cfg(target_os = "linux")]

pub mod bundles;
pub mod diff;
pub mod links;
pub mod pool;
pub mod scripts;
pub mod tar;
pub mod tools;
pub mod trace;
pub mod vm;

use filia_core::Severity;
use serde::Serialize;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
pub use tools::{Kind, Tool};

const DOCKERFILE: &str = include_str!("image/Dockerfile");
const RUN: &str = include_str!("image/run");
const LAUNCH: &str = include_str!("image/launch");
const CONTENTS: &str = include_str!("image/contents");
const OPEN_ONE: &str = include_str!("image/open-one");

/// The uid of the sandbox user in the image.
const SANDBOX_UID: u64 = 1000;

/// The image this FILia version uses.
pub fn image_tag() -> String {
    let v: String = filia_core::VERSION
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("filia-sandbox:{v}")
}

/// A container engine with the Docker command line: `docker` or `podman`.
#[derive(Debug, Clone)]
pub struct Engine {
    pub program: String,
    /// An OCI runtime other than the default, e.g. `runsc` (gVisor).
    pub runtime: Option<String>,
}

/// How long an engine command (create, copy start, diff, inspect, kill,
/// rm) may take before it counts as hanging and is stopped.
pub const ENGINE_WAIT: Duration = Duration::from_secs(120);

fn installed(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Installed, and its service answers.
fn serving(program: &str) -> bool {
    let e = Engine {
        program: program.to_string(),
        runtime: None,
    };
    e.run(
        &["info", "--format", "{{.ID}}"],
        Duration::from_secs(30),
        &mut |_| {},
    )
    .is_ok()
}

impl Engine {
    /// `program`, or the first of podman (rootless by default) and docker
    /// whose service answers (else the first installed, so that `check`
    /// can say what is wrong); `FILIA_SANDBOX_ENGINE` overrides the order.
    pub fn find(program: Option<&str>) -> Option<Self> {
        let env = std::env::var("FILIA_SANDBOX_ENGINE").ok();
        let choice = program.map(str::to_string).or(env);
        let program = match choice {
            Some(p) => installed(&p).then_some(p)?,
            None => {
                let found: Vec<&str> = ["podman", "docker"]
                    .into_iter()
                    .filter(|p| installed(p))
                    .collect();
                found
                    .iter()
                    .find(|p| serving(p))
                    .or(found.first())?
                    .to_string()
            }
        };
        Some(Self {
            program,
            runtime: None,
        })
    }

    fn cmd(&self) -> Command {
        Command::new(&self.program)
    }

    /// Runs an engine command, hands each line of its stdout to `line`, and
    /// stops it after `limit`; an error carries its stderr.
    fn run(&self, args: &[&str], limit: Duration, line: &mut dyn FnMut(&str)) -> io::Result<()> {
        let what = format!("{} {}", self.program, args.first().unwrap_or(&""));
        let mut child = self
            .cmd()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let child = std::sync::Arc::new(std::sync::Mutex::new(child));
        let watch = {
            let child = child.clone();
            std::thread::spawn(move || -> io::Result<Option<std::process::ExitStatus>> {
                let start = Instant::now();
                loop {
                    {
                        let mut c = child.lock().map_err(|_| io::Error::other("lock"))?;
                        if let Some(st) = c.try_wait()? {
                            return Ok(Some(st));
                        }
                        if start.elapsed() > limit {
                            let _ = c.kill();
                            let _ = c.wait();
                            return Ok(None);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
        };
        let err_reader = std::thread::spawn(move || {
            let mut keep = Vec::new();
            if let Some(e) = stderr {
                let _ = e.take(OUTPUT_KEEP as u64).read_to_end(&mut keep);
            }
            String::from_utf8_lossy(&keep).trim().to_string()
        });
        if let Some(out) = stdout {
            let mut r = BufReader::new(out);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match r.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => line(String::from_utf8_lossy(&buf).trim_end_matches(['\n', '\r'])),
                }
            }
        }
        let status = watch
            .join()
            .map_err(|_| io::Error::other(format!("{what}: waiting failed")))??;
        let err = err_reader.join().unwrap_or_default();
        match status {
            None => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "{what} did not answer within {} s and was stopped",
                    limit.as_secs()
                ),
            )),
            Some(st) if st.success() => Ok(()),
            Some(_) => Err(io::Error::other(format!("{what}: {err}"))),
        }
    }

    /// Runs a command, returns its stdout; an error carries its stderr.
    fn output(&self, args: &[&str]) -> io::Result<String> {
        let mut text = String::new();
        self.run(args, ENGINE_WAIT, &mut |l| {
            if text.len() < OUTPUT_KEEP {
                text.push_str(l);
                text.push('\n');
            }
        })?;
        Ok(text.trim().to_string())
    }

    /// Removes a container; `rm -f` stops it first.
    fn remove(&self, id: &str) -> io::Result<()> {
        self.output(&["rm", "-f", id]).map(|_| ())
    }

    pub fn podman(&self) -> bool {
        Path::new(&self.program)
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains("podman"))
    }
}

/// A program on PATH (the engine runs on this machine, so its shims are here too).
fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

/// Whether the containerd shim of Kata Containers is installed.
pub fn kata_installed() -> bool {
    on_path("containerd-shim-kata-v2")
}

/// Whether a runtime name means Kata Containers (a VM per run).
pub fn is_kata(runtime: &str) -> bool {
    runtime.contains("kata")
}

/// The strongest runtime available: a VM per run (Kata Containers), then
/// gVisor; registered runtimes by name, shims found on PATH by their
/// containerd runtime type (which Docker accepts without registration).
/// Kata is only offered with Docker: it does not support Podman.
pub fn default_runtime(engine: &Engine, registered: &[String]) -> Option<String> {
    let has = |n: &str| registered.iter().any(|r| r == n);
    if !engine.podman() {
        for n in ["kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc"] {
            if has(n) {
                return Some(n.to_string());
            }
        }
        if kata_installed() {
            return Some("io.containerd.kata.v2".into());
        }
    }
    for n in ["runsc", "gvisor"] {
        if has(n) {
            return Some(n.to_string());
        }
    }
    if on_path("runsc") && engine.podman() {
        return Some("runsc".into());
    }
    on_path("containerd-shim-runsc-v1").then(|| "io.containerd.runsc.v1".into())
}

/// The engine and runtime to use, from the settings (`None` or `"auto"` =
/// choose). With Kata Containers installed, `auto` picks Docker, since Kata
/// does not support Podman; a Kata runtime with Podman is refused.
pub fn choose(engine: Option<&str>, runtime: Option<&str>) -> Result<(Engine, Status), String> {
    let engine = engine.filter(|e| *e != "auto");
    let runtime = runtime.filter(|r| *r != "auto");
    let wants_kata = runtime.is_some_and(is_kata) || (runtime.is_none() && kata_installed());
    let mut e = match engine {
        Some(p) => Engine::find(Some(p)),
        None if wants_kata && installed("docker") => Engine::find(Some("docker")),
        None => Engine::find(None),
    }
    .ok_or_else(|| match engine {
        Some(p) => {
            format!("no container engine found ({p} does not run): install docker or podman")
        }
        None => "no container engine found: install docker (with Kata Containers) or podman".into(),
    })?;
    let status = check(Some(&e));
    e.runtime = match runtime {
        Some("default") => None,
        Some(r) => Some(r.to_string()),
        None => default_runtime(&e, &status.runtimes),
    };
    if e.podman() && e.runtime.as_deref().is_some_and(is_kata) {
        return Err(
            "Kata Containers does not support Podman: use engine docker (or nerdctl)".into(),
        );
    }
    Ok((e, status))
}

/// What this system offers, for `filia sandbox check`.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub engine: Option<String>,
    pub version: Option<String>,
    /// Whether the engine runs without root (podman by default, rootless Docker).
    pub rootless: Option<bool>,
    /// OCI runtimes the engine knows (Docker only).
    pub runtimes: Vec<String>,
    pub image: String,
    pub image_present: bool,
    pub problem: Option<String>,
}

impl Status {
    pub fn ready(&self) -> bool {
        self.problem.is_none() && self.image_present
    }
}

pub fn check(engine: Option<&Engine>) -> Status {
    let image = image_tag();
    let Some(e) = engine else {
        return Status {
            engine: None,
            version: None,
            rootless: None,
            runtimes: Vec::new(),
            image,
            image_present: false,
            problem: Some("no container engine found: install podman or docker".into()),
        };
    };
    let format = if e.podman() {
        "{{.Version.Version}}|{{.Host.Security.Rootless}}|"
    } else {
        "{{.ServerVersion}}|{{.SecurityOptions}}|{{range $k, $v := .Runtimes}}{{$k}} {{end}}"
    };
    let (version, rootless, runtimes, problem) = match e.output(&["info", "--format", format]) {
        Ok(s) => {
            let mut p = s.splitn(3, '|');
            let version = p.next().map(str::to_string);
            let sec = p.next().unwrap_or("");
            let rootless = Some(sec == "true" || sec.contains("rootless"));
            let runtimes = p
                .next()
                .unwrap_or("")
                .split_whitespace()
                .map(str::to_string)
                .collect();
            (version, rootless, runtimes, None)
        }
        Err(err) => (None, None, Vec::new(), Some(err.to_string())),
    };
    let (image_present, problem) = match problem {
        Some(p) => (false, Some(p)),
        None => match e.output(&["image", "inspect", "--format", "{{.Id}}", &image]) {
            Ok(_) => (true, None),
            // "No such image" (docker), "image not known" (podman)
            Err(err) if absent(&err.to_string()) => (false, None),
            Err(err) => (false, Some(format!("could not look for the image: {err}"))),
        },
    };
    Status {
        engine: Some(e.program.clone()),
        version,
        rootless,
        runtimes,
        image,
        image_present,
        problem,
    }
}

fn absent(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    e.contains("no such image")
        || e.contains("no such object")
        || e.contains("not known")
        || e.contains("not found")
}

/// Builds the image (the only step that needs the network, for the
/// Ubuntu packages); its output goes to the terminal.
pub fn build_image(engine: &Engine) -> io::Result<String> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("Dockerfile"), DOCKERFILE)?;
    std::fs::write(dir.path().join("run"), RUN)?;
    std::fs::write(dir.path().join("launch"), LAUNCH)?;
    std::fs::write(dir.path().join("contents"), CONTENTS)?;
    std::fs::write(dir.path().join("open-one"), OPEN_ONE)?;
    let tag = image_tag();
    let status = engine
        .cmd()
        .args(["build", "-t", &tag])
        .arg(dir.path())
        .status()?;
    if status.success() {
        Ok(tag)
    } else {
        Err(io::Error::other(format!("{} build failed", engine.program)))
    }
}

/// Removes every container this add-on made (label `filia-sandbox=1`),
/// e.g. after an `open` was interrupted; returns how many.
pub fn clean(engine: &Engine) -> io::Result<usize> {
    let ids = engine.output(&["ps", "-aq", "--filter", "label=filia-sandbox=1"])?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if !ids.is_empty() {
        let mut args = vec!["rm", "-f"];
        args.extend(&ids);
        engine.output(&args)?;
    }
    Ok(ids.len())
}

/// Settings of one `open`.
#[derive(Debug, Clone)]
pub struct Options {
    pub engine: Engine,
    pub image: String,
    /// Programs to run; empty = those for the file's kind.
    pub tools: Vec<Tool>,
    /// Per program run.
    pub timeout: Duration,
    /// Memory limit, e.g. `2g`; `None` leaves it to the engine.
    pub memory: Option<String>,
    pub pids: u32,
    /// Bytes the run may write into the container before it is stopped
    /// (checked every 2 s, from outside); `None` = no limit.
    pub disk: Option<u64>,
    /// Open the files extracted from an archive or PDF too, with the
    /// programs for their types, archives inside them again (3 levels).
    pub contents: bool,
}

impl Options {
    pub fn new(engine: Engine) -> Self {
        Self {
            engine,
            image: image_tag(),
            tools: Vec::new(),
            timeout: Duration::from_secs(300),
            memory: Some("2g".into()),
            pids: 256,
            disk: Some(20 << 30),
            contents: true,
        }
    }
}

/// One observation, ready to become a FILia finding.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Signal name, e.g. `sandbox:canary`.
    pub signal: String,
    /// Proposed rule ID (FM-100 to FM-110; to be added to FILia-detect).
    pub rule: String,
    pub severity: Severity,
    /// The program that was running.
    pub tool: String,
    pub detail: String,
    /// The calls or changes behind it, at most 20.
    pub evidence: Vec<String>,
}

/// One program run in one container.
#[derive(Debug, Clone, Serialize)]
pub struct Run {
    pub tool: String,
    pub command: Vec<String>,
    pub exit_code: Option<i64>,
    pub timed_out: bool,
    /// Stopped because it wrote more than [`Options::disk`].
    pub disk_limit: bool,
    pub out_of_memory: bool,
    pub seconds: f64,
    /// Files and folders it created in the extraction folder.
    pub extracted: usize,
    /// Lines of system-call log.
    pub syscalls: u64,
    /// The start of what the program printed.
    pub output: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub file: PathBuf,
    pub kind: String,
    pub engine: String,
    pub runtime: Option<String>,
    pub image: String,
    pub runs: Vec<Run>,
    pub findings: Vec<Finding>,
    /// Pictures made of the file, drawn on the host from the guest's raw numbers (PNG), with
    /// what they show: the audio analysis' spectrograms.
    #[serde(skip)]
    pub artifacts: Vec<filia_core::SandboxArtifact>,
}

impl Report {
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// Containers of this process that exist right now, for [`remove_live`].
static LIVE: std::sync::Mutex<Vec<(Engine, String)>> = std::sync::Mutex::new(Vec::new());

/// Removes every container this process has made and not yet removed; for
/// an interrupt (Ctrl-C, SIGTERM) handler. After an uncatchable stop
/// (SIGKILL, power loss) `filia sandbox clean` removes them, and none
/// outlives its time limit, which is also enforced inside the container.
pub fn remove_live() -> usize {
    let live: Vec<(Engine, String)> = match LIVE.lock() {
        Ok(mut l) => std::mem::take(&mut *l),
        Err(_) => return 0,
    };
    for (e, id) in &live {
        let _ = e.remove(id);
    }
    live.len()
}

/// Removes the container when dropped, whatever happened.
struct Container {
    engine: Engine,
    id: String,
}

impl Container {
    fn new(engine: Engine, id: String) -> Self {
        if let Ok(mut l) = LIVE.lock() {
            l.push((engine.clone(), id.clone()));
        }
        Self { engine, id }
    }

    /// Removes it now, and says when that failed.
    fn remove(self) -> io::Result<()> {
        let r = self.engine.remove(&self.id);
        if r.is_ok() {
            self.forget();
        }
        r
    }

    fn forget(&self) {
        if let Ok(mut l) = LIVE.lock() {
            l.retain(|(_, id)| id != &self.id);
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let removed = LIVE
            .lock()
            .map(|l| !l.iter().any(|(_, id)| id == &self.id))
            .unwrap_or(false);
        if !removed && self.engine.remove(&self.id).is_ok() {
            self.forget();
        }
    }
}

const OUTPUT_KEEP: usize = 16 << 10;

/// Counts the bytes written through it.
struct Counting<W> {
    inner: W,
    moved: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.moved
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Counts the bytes read through it.
struct CountingRead<R> {
    inner: R,
    moved: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<R: Read> Read for CountingRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.moved
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

/// Opens `path` if it is a regular file. A FIFO or device is refused before
/// it is opened, since opening one can block for ever.
pub fn regular_file(path: &Path) -> io::Result<std::fs::File> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Opens `path` with each program and reports what they did.
pub fn open(path: &Path, opts: &Options) -> io::Result<Report> {
    let kind = tools::sniff_file(path)?;
    let tools = if opts.tools.is_empty() {
        tools::for_kind(kind)
    } else {
        opts.tools.clone()
    };
    let mut report = Report {
        file: path.to_path_buf(),
        kind: kind.name().into(),
        engine: opts.engine.program.clone(),
        runtime: opts.engine.runtime.clone(),
        image: opts.image.clone(),
        runs: Vec::new(),
        findings: Vec::new(),
        artifacts: Vec::new(),
    };
    let first = first_extractor(&tools);
    for (i, tool) in tools.iter().enumerate() {
        let mut p = prepare(path, kind, tool, opts)?;
        if opts.contents && Some(i) == first {
            p = p.with_contents();
        }
        let done = execute(p, opts)?;
        report.runs.extend(done.runs);
        report.findings.extend(done.findings);
        if let Some(e) = done.errors.first() {
            return Err(io::Error::other(e.clone()));
        }
    }
    Ok(report)
}

/// The program run whose extracted files are opened again: the first one
/// that extracts (the others extract the same files).
pub fn first_extractor(tools: &[Tool]) -> Option<usize> {
    const EXTRACTORS: [&str; 5] = ["unzip", "7z", "unrar", "bsdtar", "pdfdetach"];
    tools
        .iter()
        .position(|t| EXTRACTORS.contains(&t.name.as_str()))
}

/// A container that is created and holds the file, ready to start: the
/// part of a run that can be done ahead (see [`pool`]).
pub struct Prepared {
    container: Container,
    command: Vec<String>,
    tool: Tool,
    before: Vec<diff::Change>,
    /// After the run, open what it extracted ([`tools::contents`]).
    contents: bool,
}

impl Prepared {
    /// Also open the files this run extracts, in a container of their own.
    pub fn with_contents(mut self) -> Self {
        self.contents = true;
        self
    }
}

/// Creates the container for one program run and copies the file in.
pub fn prepare(path: &Path, kind: Kind, tool: &Tool, opts: &Options) -> io::Result<Prepared> {
    let input = format!("/sandbox/in/{}", kind.file_name());
    let command = tool.command(&input);
    let container = create(&command, opts)?;
    // 2. copy the file in, as a tar stream owned by the sandbox user; one
    // open handle, so that its size and content belong together
    let file = regular_file(path)?;
    let size = file.metadata()?.len();
    let name = kind.file_name();
    copy_in(&container, false, move |out| {
        let mut file = file;
        tar::write_one(out, name, size, SANDBOX_UID, &mut file)
    })?;
    let before = diff::parse(&opts.engine.output(&["diff", &container.id])?);
    Ok(Prepared {
        container,
        command,
        tool: tool.clone(),
        before,
        contents: false,
    })
}

/// A run of [`tools::contents`] on what the run in `from` extracted: its
/// extraction folder is streamed from one container into a new one (as
/// tar, through this process, never onto the host's disk).
fn prepare_contents(from: &Container, opts: &Options) -> io::Result<Prepared> {
    let tool = tools::contents();
    let command = tool.command("/sandbox/in/out");
    let container = create(&command, opts)?;
    let mut src = opts
        .engine
        .cmd()
        .args(["cp", &format!("{}:{}", from.id, trace::OUT), "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = src
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no stdout"))?;
    let copied = copy_in(&container, true, move |out| {
        io::copy(&mut stdout, out).map(|_| ())
    });
    if copied.is_err() {
        let _ = src.kill();
    }
    let st = src.wait()?;
    copied?;
    if !st.success() {
        return Err(io::Error::other("copying the extracted files out failed"));
    }
    let before = diff::parse(&opts.engine.output(&["diff", &container.id])?);
    Ok(Prepared {
        container,
        command,
        tool,
        before,
        contents: false,
    })
}

/// Creates a container that will run `command` under `/opt/filia/run`.
fn create(command: &[String], opts: &Options) -> io::Result<Container> {
    let e = &opts.engine;
    // 1. create
    let mut args: Vec<String> = [
        "create",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pull=never",
        "--label=filia-sandbox=1",
        // the trace must not also pile up in the engine's log files
        "--log-driver=none",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(format!("--pids-limit={}", opts.pids));
    if let Some(m) = &opts.memory {
        args.push(format!("--memory={m}"));
        args.push(format!("--memory-swap={m}"));
    }
    if let Some(r) = &e.runtime {
        args.push(format!("--runtime={r}"));
    }
    // enforced inside as well, for when FILIA itself is gone
    args.push(format!(
        "--env=FILIA_TIME_LIMIT={}",
        opts.timeout.as_secs() + 60
    ));
    args.push(opts.image.clone());
    args.push("/opt/filia/run".into());
    args.extend(command.iter().cloned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let id = e.output(&arg_refs)?;
    let id = id.lines().last().unwrap_or("").trim().to_string();
    if id.is_empty() {
        return Err(io::Error::other("the engine returned no container id"));
    }
    Ok(Container::new(e.clone(), id))
}

/// Streams a tar archive, written by `produce`, into `/sandbox/in` of the
/// container; `archive` keeps the owners in it (files extracted by the
/// sandbox user stay readable for it). No size limit: a copy only counts as
/// hanging when it stops moving.
fn copy_in<F>(container: &Container, archive: bool, produce: F) -> io::Result<()>
where
    F: FnOnce(&mut dyn Write) -> io::Result<()> + Send + 'static,
{
    let mut args = vec!["cp"];
    if archive {
        args.push("-a");
    }
    let dest = format!("{}:/sandbox/in", container.id);
    args.extend(["-", &dest]);
    let mut cp = container
        .engine
        .cmd()
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin = cp
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no stdin"))?;
    let stderr = cp.stderr.take();
    let err_reader = std::thread::spawn(move || {
        let mut keep = Vec::new();
        if let Some(e) = stderr {
            let _ = e.take(OUTPUT_KEEP as u64).read_to_end(&mut keep);
        }
        String::from_utf8_lossy(&keep).trim().to_string()
    });
    let moved = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let writer = {
        let moved = moved.clone();
        std::thread::spawn(move || -> io::Result<()> {
            let mut out = Counting {
                inner: stdin,
                moved,
            };
            produce(&mut out)
        })
    };
    let mut last = (0u64, Instant::now());
    let status = loop {
        if let Some(st) = cp.try_wait()? {
            break Some(st);
        }
        let now = moved.load(std::sync::atomic::Ordering::Relaxed);
        if now != last.0 {
            last = (now, Instant::now());
        } else if last.1.elapsed() > ENGINE_WAIT {
            let _ = cp.kill();
            let _ = cp.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let written = writer
        .join()
        .map_err(|_| io::Error::other("copying into the container failed"))?;
    let err = err_reader.join().unwrap_or_default();
    match status {
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "copying into the container stalled for {} s",
                ENGINE_WAIT.as_secs()
            ),
        )),
        Some(st) if !st.success() => Err(io::Error::other(format!(
            "copying into the container failed: {err}"
        ))),
        Some(_) => written,
    }
}

/// Starts a prepared run, waits for it under the limits, and judges it.
/// Returns its run, and with [`Prepared::with_contents`] also the run that
/// opened what it extracted.
pub fn execute(p: Prepared, opts: &Options) -> io::Result<Executed> {
    let (run, mut findings, next) = execute_one(p, opts)?;
    let mut done = Executed {
        runs: vec![run],
        findings: Vec::new(),
        errors: Vec::new(),
    };
    done.findings.append(&mut findings);
    match next.map(|p| p.and_then(|p| execute_one(p, opts))) {
        Some(Ok((run, mut f, _))) => {
            done.runs.push(run);
            done.findings.append(&mut f);
        }
        Some(Err(e)) => done
            .errors
            .push(format!("opening the extracted files: {e}")),
        None => {}
    }
    Ok(done)
}

/// What [`execute`] saw.
#[derive(Debug, Default)]
pub struct Executed {
    pub runs: Vec<Run>,
    pub findings: Vec<Finding>,
    /// A later stage (opening the extracted files) that could not run.
    pub errors: Vec<String>,
}

type One = (Run, Vec<Finding>, Option<io::Result<Prepared>>);

fn execute_one(p: Prepared, opts: &Options) -> io::Result<One> {
    let Prepared {
        container,
        command,
        tool,
        before,
        contents,
    } = p;
    let tool = &tool;
    let e = &opts.engine;

    // 3. run, with the time limit
    let started = Instant::now();
    let mut child = e
        .cmd()
        .args(["start", "-a", &container.id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("no stderr"))?;
    let out_reader = std::thread::spawn(move || {
        let mut keep = Vec::new();
        let mut buf = [0u8; 8192];
        let mut r = stdout;
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = OUTPUT_KEEP.saturating_sub(keep.len());
            keep.extend_from_slice(&buf[..n.min(room)]);
        }
        String::from_utf8_lossy(&keep).into_owned()
    });
    let helpers: Vec<String> = tool.helpers.clone();
    let trace_reader = std::thread::spawn(move || {
        let h: Vec<&str> = helpers.iter().map(String::as_str).collect();
        let mut p = trace::Parser::new(&h);
        let mut r = BufReader::new(stderr);
        let mut line = Vec::new();
        loop {
            line.clear();
            // at most 64 KiB of a line is kept; the rest of it is skipped
            let n = (&mut r).take(64 << 10).read_until(b'\n', &mut line);
            match n {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if !line.ends_with(b"\n") {
                let mut rest = Vec::new();
                loop {
                    rest.clear();
                    match (&mut r).take(64 << 10).read_until(b'\n', &mut rest) {
                        Ok(0) | Err(_) => break,
                        Ok(_) if rest.ends_with(b"\n") => break,
                        Ok(_) => {}
                    }
                }
            }
            p.line(&String::from_utf8_lossy(&line));
        }
        p.finish()
    });
    let mut timed_out = false;
    let mut disk_limit = false;
    let mut last_size_check = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if let Some(limit) = opts.disk
            && last_size_check.elapsed() > Duration::from_secs(2)
        {
            last_size_check = Instant::now();
            let used = e
                .output(&[
                    "inspect",
                    "--size",
                    "--format",
                    "{{.SizeRw}}",
                    &container.id,
                ])
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            if used.is_some_and(|u| u > limit) {
                disk_limit = true;
            }
        }
        if disk_limit || started.elapsed() > opts.timeout {
            timed_out = !disk_limit;
            // bounded; if the engine does not answer, the client is ended below
            let _ = e.output(&["kill", &container.id]);
            // the client should end with the container; if it hangs, end it
            let stop = Instant::now();
            while child.try_wait()?.is_none() {
                if stop.elapsed() > Duration::from_secs(10) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let seconds = started.elapsed().as_secs_f64();
    let output = out_reader.join().unwrap_or_default();
    let trace = trace_reader
        .join()
        .map_err(|_| io::Error::other("reading the system-call log failed"))?;

    // 4. state and changes, as the engine saw them
    let state = e.output(&[
        "inspect",
        "--format",
        "{{.State.ExitCode}} {{.State.OOMKilled}}",
        &container.id,
    ])?;
    let mut st = state.split_whitespace();
    let exit_code = st.next().and_then(|s| s.parse::<i64>().ok());
    let out_of_memory = st.next() == Some("true");
    // read as it comes: the extraction folder is only counted, the rest is
    // bounded, so a run that leaves millions of files cannot fill memory
    let (mut after, mut extracted, mut dropped) = (Vec::new(), 0usize, 0u64);
    e.run(&["diff", &container.id], ENGINE_WAIT, &mut |l| {
        let Some(c) = diff::parse_line(l) else { return };
        if trace::under(&c.path, trace::OUT) && c.path != trace::OUT {
            extracted += usize::from(c.kind == 'A');
        } else if after.len() < diff::KEEP + before.len() {
            after.push(c);
        } else {
            dropped += 1;
        }
    })?;
    let mut changes = diff::classify(after, &before);
    changes.extracted += extracted;
    changes.dropped += dropped;
    // links left behind, followed from outside (`cp` streams the folder as tar)
    let escapes = {
        let mut cp = e
            .cmd()
            .args(["cp", &format!("{}:/sandbox/out", container.id), "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = cp
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no stdout"))?;
        let stderr = cp.stderr.take();
        let err_reader = std::thread::spawn(move || {
            let mut keep = Vec::new();
            if let Some(e) = stderr {
                let _ = e.take(OUTPUT_KEEP as u64).read_to_end(&mut keep);
            }
            String::from_utf8_lossy(&keep).trim().to_string()
        });
        let moved = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let walker = {
            let moved = moved.clone();
            std::thread::spawn(move || {
                let mut r = CountingRead {
                    inner: stdout,
                    moved,
                };
                let found = links::escapes(&mut r);
                // read to the end, so that cp is not stopped halfway
                let _ = io::copy(&mut r, &mut io::sink());
                found
            })
        };
        // no size limit: only a walk that stops moving counts as hanging
        let mut last = (0u64, Instant::now());
        let mut stalled = false;
        while !walker.is_finished() {
            let now = moved.load(std::sync::atomic::Ordering::Relaxed);
            if now != last.0 {
                last = (now, Instant::now());
            } else if last.1.elapsed() > ENGINE_WAIT {
                stalled = true;
                let _ = cp.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let found = walker
            .join()
            .map_err(|_| io::Error::other("walking the links failed"))?;
        let st = cp.wait()?;
        let err = err_reader.join().unwrap_or_default();
        if stalled {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "copying the results out stalled for {} s",
                    ENGINE_WAIT.as_secs()
                ),
            ));
        }
        if !st.success() {
            return Err(io::Error::other(format!(
                "copying the results out failed: {err}"
            )));
        }
        found?
    };
    // the extracted files go on to a container of their own
    let next = (contents && changes.extracted > 0).then(|| prepare_contents(&container, opts));
    container.remove()?;

    let mut findings = judge(
        &tool.name,
        &trace,
        &changes,
        exit_code,
        timed_out,
        out_of_memory,
        opts,
    );
    findings.extend(judge_links(&tool.name, &escapes, &trace));
    if disk_limit {
        findings.push(finding(
            "FM-107",
            "sandbox:disk-limit",
            Severity::Medium,
            &tool.name,
            format!(
                "{} was stopped after writing more than {} bytes",
                tool.name,
                opts.disk.unwrap_or(0)
            ),
            Vec::new(),
        ));
    }
    let run = Run {
        tool: tool.name.clone(),
        command,
        exit_code,
        timed_out,
        disk_limit,
        out_of_memory,
        seconds,
        extracted: changes.extracted,
        syscalls: trace.lines,
        output,
    };
    Ok((run, findings, next))
}

fn finding(
    rule: &str,
    signal: &str,
    severity: Severity,
    tool: &str,
    detail: String,
    evidence: Vec<String>,
) -> Finding {
    Finding {
        signal: signal.into(),
        rule: rule.into(),
        severity,
        tool: tool.into(),
        detail,
        evidence: evidence.into_iter().take(20).collect(),
    }
}

/// The signal behind a shell-style exit status (128 + n) that means a crash.
fn crash_signal(code: i64) -> Option<&'static str> {
    match code {
        132 => Some("SIGILL"),
        133 => Some("SIGTRAP"),
        134 => Some("SIGABRT"),
        135 => Some("SIGBUS"),
        136 => Some("SIGFPE"),
        139 => Some("SIGSEGV"),
        159 => Some("SIGSYS"),
        _ => None,
    }
}

/// Turns what was seen into findings.
pub fn judge(
    tool: &str,
    trace: &trace::Trace,
    changes: &diff::Changes,
    exit_code: Option<i64>,
    timed_out: bool,
    out_of_memory: bool,
    opts: &Options,
) -> Vec<Finding> {
    let mut f = Vec::new();
    let show = |c: &diff::Change| format!("{} {}", c.verb(), c.path);
    if !changes.home.is_empty() {
        f.push(finding(
            "FM-100",
            "sandbox:canary",
            Severity::High,
            tool,
            format!(
                "opening the file with {tool} changed the home folder: {}",
                changes.home.iter().map(show).collect::<Vec<_>>().join(", ")
            ),
            changes.home.iter().map(show).collect(),
        ));
    }
    if !changes.outside.is_empty() {
        f.push(finding(
            "FM-101",
            "sandbox:write-outside",
            Severity::High,
            tool,
            format!(
                "{tool} changed {} place(s) outside the target folder, e.g. {}",
                changes.outside.len() as u64 + changes.dropped,
                show(&changes.outside[0])
            ),
            changes.outside.iter().map(show).collect(),
        ));
    }
    // attempts the diff cannot show: refused writes, and files removed again
    let seen = |p: &str| {
        changes
            .home
            .iter()
            .chain(&changes.outside)
            .any(|c| c.path == p)
    };
    let attempts: Vec<&trace::Access> = trace
        .writes_outside
        .iter()
        .filter(|a| !seen(&a.path))
        .collect();
    if !attempts.is_empty() {
        let a = attempts[0];
        f.push(finding(
            "FM-102",
            "sandbox:write-attempt",
            Severity::High,
            tool,
            format!(
                "{tool} tried to write outside the target folder {} time(s), e.g. {} {} ({})",
                attempts.len(),
                a.syscall,
                a.path,
                a.result
            ),
            attempts
                .iter()
                .map(|a| format!("{} {} → {}", a.syscall, a.path, a.result))
                .collect(),
        ));
    }
    if !trace.execs.is_empty() {
        let mut paths: Vec<String> = Vec::new();
        for x in &trace.execs {
            let p = if x.result == "ok" {
                x.path.clone()
            } else {
                format!("{} ({})", x.path, x.result)
            };
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        f.push(finding(
            "FM-104",
            "sandbox:exec",
            Severity::High,
            tool,
            format!(
                "opening the file with {tool} started or tried to start other programs: {}",
                paths.join(", ")
            ),
            trace
                .execs
                .iter()
                .map(|x| format!("{} {} → {}", x.path, x.argv, x.result))
                .collect(),
        ));
    }
    if !trace.odd.is_empty() {
        let mut names: Vec<&str> = Vec::new();
        for o in &trace.odd {
            if !names.contains(&o.syscall.as_str()) {
                names.push(&o.syscall);
            }
        }
        f.push(finding(
            "FM-110",
            "sandbox:escape-call",
            Severity::High,
            tool,
            format!(
                "{tool} made system calls that only an escape attempt needs: {}",
                names.join(", ")
            ),
            trace
                .odd
                .iter()
                .map(|o| format!("{}({}) → {}", o.syscall, o.args, o.result))
                .collect(),
        ));
    }
    if !trace.net.is_empty() {
        let mut targets: Vec<&str> = Vec::new();
        for n in trace.net.iter().filter(|n| n.syscall != "socket") {
            if !targets.contains(&n.detail.as_str()) {
                targets.push(n.detail.as_str());
            }
        }
        f.push(finding(
            "FM-105",
            "sandbox:net",
            Severity::High,
            tool,
            if targets.is_empty() {
                format!(
                    "{tool} opened network sockets ({}); the sandbox has no network",
                    trace.net[0].detail
                )
            } else {
                format!(
                    "{tool} tried to connect to {}; the sandbox has no network",
                    targets.join(", ")
                )
            },
            trace
                .net
                .iter()
                .map(|n| format!("{} {} → {}", n.syscall, n.detail, n.result))
                .collect(),
        ));
    }
    let mut crashes: Vec<(u32, String)> = trace
        .killed
        .iter()
        .filter(|(_, s)| s != "SIGKILL" && s != "SIGTERM" && s != "SIGPIPE")
        .cloned()
        .collect();
    // the program itself: strace ends with the signal that killed it
    let main_signal = exit_code.and_then(crash_signal);
    if let Some(sig) = main_signal.filter(|_| crashes.is_empty() && !timed_out && !out_of_memory) {
        crashes.push((0, sig.to_string()));
    }
    if !crashes.is_empty() {
        f.push(finding(
            "FM-106",
            "sandbox:crash",
            Severity::Medium,
            tool,
            format!(
                "{tool} crashed on the file ({}): a sign of data made to break it",
                crashes[0].1
            ),
            crashes
                .iter()
                .map(|(p, s)| match p {
                    0 => format!("the program was killed by {s}"),
                    p => format!("process {p} killed by {s}"),
                })
                .collect(),
        ));
    }
    if timed_out {
        f.push(finding(
            "FM-107",
            "sandbox:timeout",
            Severity::Medium,
            tool,
            format!(
                "{tool} was stopped after {} s, the time limit",
                opts.timeout.as_secs()
            ),
            Vec::new(),
        ));
    }
    if out_of_memory {
        f.push(finding(
            "FM-107",
            "sandbox:oom",
            Severity::Medium,
            tool,
            format!(
                "{tool} was stopped at the memory limit ({})",
                opts.memory.as_deref().unwrap_or("engine default")
            ),
            Vec::new(),
        ));
    }
    if let Some(code @ (126 | 127)) = exit_code {
        f.push(finding(
            "FM-108",
            "sandbox:not-run",
            Severity::Medium,
            tool,
            format!("{tool} could not be started in the sandbox (exit status {code}): the file was not checked with it"),
            Vec::new(),
        ));
    } else if trace.lines == 0 && !timed_out {
        f.push(finding(
            "FM-108",
            "sandbox:no-trace",
            Severity::Medium,
            tool,
            format!("no system-call log came back from the {tool} run: the monitor did not work, only the file changes were checked"),
            Vec::new(),
        ));
    }
    if !changes.temp.is_empty() {
        f.push(finding(
            "FM-109",
            "sandbox:temp-files",
            Severity::Info,
            tool,
            format!(
                "{tool} left {} file(s) in temporary folders",
                changes.temp.len()
            ),
            changes.temp.iter().map(show).collect(),
        ));
    }
    if let Some(code) = exit_code.filter(|c| {
        *c != 0 && *c != 126 && *c != 127 && !timed_out && !out_of_memory && main_signal.is_none()
    }) {
        f.push(finding(
            "FM-109",
            "sandbox:tool-error",
            Severity::Info,
            tool,
            format!("{tool} ended with exit status {code} (warnings, a damaged file, or a refused entry)"),
            Vec::new(),
        ));
    }
    f
}

/// Links that leave the extraction folder: as followed from outside after
/// the run, plus those the trace saw being made that are no longer there.
pub fn judge_links(
    tool: &str,
    escapes: &(Vec<links::Escape>, u64),
    trace: &trace::Trace,
) -> Vec<Finding> {
    let (esc, more) = escapes;
    let mut evidence: Vec<String> = esc
        .iter()
        .map(|x| match &x.ends {
            Some(end) => format!("{} → {} (ends at {end})", x.link, x.target),
            None => format!("{} → {} (a loop)", x.link, x.target),
        })
        .collect();
    // made (and removed again before the end), or only tried: a link call
    // that failed made nothing, which is worth less than one that worked
    let mut tried = Vec::new();
    for l in &trace.links_out {
        if esc.iter().any(|x| x.link == l.path) {
            continue;
        }
        let line = format!("{} {} → {} ({})", l.syscall, l.path, l.target, l.result);
        if l.result == "ok" {
            evidence.push(line);
        } else {
            tried.push(line);
        }
    }
    let mut f = Vec::new();
    if !evidence.is_empty() {
        let count = evidence.len() as u64 + more;
        let first = evidence[0].clone();
        f.push(finding(
            "FM-103",
            "sandbox:link-out",
            Severity::High,
            tool,
            format!("{tool} made {count} link(s) pointing out of the target folder, e.g. {first}"),
            evidence,
        ));
    }
    if !tried.is_empty() {
        let first = tried[0].clone();
        f.push(finding(
            "FM-103",
            "sandbox:link-out-attempt",
            Severity::Medium,
            tool,
            format!(
                "{tool} tried {} time(s) to make a link pointing out of the target folder, which failed, e.g. {first}",
                tried.len()
            ),
            tried,
        ));
    }
    f
}

/// Text from the file or the sandbox, made safe for a terminal: control
/// characters and bidirectional overrides are shown as escapes, so a file
/// name cannot move the cursor, hide text or reorder what is shown.
pub fn safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let bidi = matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}');
        if c.is_control() || bidi {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// The name under which sandbox findings appear in a FILia result.
pub const RULESET: &str = "filia-sandbox";

pub fn ruleset() -> String {
    format!("{RULESET}@{}", filia_core::VERSION)
}

/// Title and description of each sandbox rule (IDs proposed for FILia-detect).
pub const RULES: &[(&str, &str, &str)] = &[
    (
        "FM-100",
        "Opening the file changed the home folder",
        "A canary file in the sandbox's home folder (shell profiles, SSH keys, autostart and Startup folders) was added, changed or deleted while a program opened the file.",
    ),
    (
        "FM-101",
        "Opening the file changed files outside the target folder",
        "The container's file system, seen from outside, changed outside the extraction folder: path traversal or a planted file.",
    ),
    (
        "FM-102",
        "Opening the file tried to write outside the target folder",
        "A program tried to create, change or delete files outside the extraction folder, also when the attempt was refused.",
    ),
    (
        "FM-103",
        "A link pointing out of the target folder",
        "A symbolic or hard link left in, or made in, the extraction folder ends outside it (or loops): the next step that writes through it lands elsewhere.",
    ),
    (
        "FM-104",
        "Opening the file started other programs",
        "An archive or document program started, or tried to start, another program.",
    ),
    (
        "FM-105",
        "Opening the file used the network",
        "A program opened network sockets or tried to connect: in a container without a network, or in the VM sandbox, where every name and address answers in a sink VM and both ends of the wire are recorded (DNS names, TCP and UDP targets, ARP, ICMP, IPv6; on the phone: DNS, TCP and HTTP).",
    ),
    (
        "FM-106",
        "A program crashed on the file",
        "A program was killed by a signal such as SIGSEGV or SIGABRT: data made to break it, or an exploit that failed here.",
    ),
    (
        "FM-107",
        "A program was stopped at a limit",
        "The time, memory or disk limit of the sandbox stopped a program: a bomb, or an endless loop.",
    ),
    (
        "FM-108",
        "The sandbox could not check the file",
        "A program could not be started, or no system-call log came back: the file was not checked by it.",
    ),
    (
        "FM-109",
        "Notes from the sandbox",
        "Files left in temporary folders, or a program ended with an error status.",
    ),
    (
        "FM-110",
        "A system call that only an escape attempt needs",
        "ptrace, unshare, mount, bpf, memfd_create, io_uring_setup and similar calls, which no unpacker needs; in the VM sandbox also privileges gained, anonymous executable memory, and SELinux denials on the phone.",
    ),
    (
        "FM-111",
        "The guest kernel faulted",
        "The VM's kernel oopsed, warned or panicked while the program opened the file (oops=panic ends the run): a failed kernel exploit, or data that reaches a kernel bug.",
    ),
    (
        "FM-112",
        "Opening the file read sensitive files",
        "A program opened /etc/shadow, SSH keys, another process's memory or the VM sandbox's own sensor files: what malware reads, never a viewer.",
    ),
    (
        "FM-113",
        "Behaviour harmless files of the type never show",
        "In the VM sandbox, the program did something that it never did on harmless files of the same type (the baseline), and that no other rule covers. As info: the run could not be compared, because no baseline was learned for the program and type.",
    ),
    (
        "FM-114",
        "The phone handled the file unlike harmless files of its type",
        "In the Android guest, the file was read, scanned, thumbnailed, viewed or written differently from harmless files of its type (new readers, results or files), or what opening them always does did not happen (a parser that gave up).",
    ),
    (
        "FM-115",
        "An invisible watermark was found",
        "An installed watermark decoder (TrustMark, invisible-watermark, Video Seal, …) found its mark in the decoded pixels in the VM, its check passed; the payload bits are in the detail. Neutral information while only the presence is known; a payload can point to the creator, the generator or a recipient.",
    ),
    (
        "FM-116",
        "Statistical traces typical of steganography (experimental)",
        "An opt-in steganalysis model (FILia's own M6 JPEG model) scored the photo in the VM. Experimental and uncalibrated: raw scores without a threshold, at most low, never proof of a hidden message; the scores, method guess and heatmap are kept for calibration.",
    ),
    (
        "FM-117",
        "Hidden data in the decoded audio",
        "The audio analysis of the decoded samples in the VM found a DeepSound-format payload, a lowest bit plane that looks replaced (LSB embedding), or a cepstral peak as echo hiding adds. Thresholds provisional.",
    ),
    (
        "FM-118",
        "A tracking signal in the audio",
        "Near-ultrasonic carriers or an FSK pattern (17.5–22 kHz), as cross-device tracking beacons use, or energy below 20 Hz: such signals can identify the device or the receiver of a file (privacy).",
    ),
];

/// Whether `id` is a sandbox rule.
pub fn is_rule(id: &str) -> bool {
    RULES.iter().any(|(r, _, _)| *r == id)
}

/// The sandbox findings of `report` as FILia findings of file `file`.
pub fn to_core(report: &Report, file: filia_core::FileId) -> Vec<filia_core::Finding> {
    report
        .findings
        .iter()
        .map(|f| {
            let text = f.evidence.join("\n");
            let mut bytes = text.into_bytes();
            bytes.truncate(filia_core::Evidence::MAX);
            filia_core::Finding {
                file,
                rule: f.rule.clone(),
                severity: f.severity,
                detail: format!("sandbox ({}): {}", f.tool, f.detail),
                offset: None,
                evidence: (!bytes.is_empty()).then(|| filia_core::Evidence {
                    location: format!("sandbox: {} in {}", f.tool, report.engine),
                    offset: None,
                    bytes,
                    start: 0,
                    len: 0,
                }),
            }
        })
        .collect()
}

/// The rule descriptions for the rules in `findings`, at the highest
/// severity each was reported with.
pub fn rule_infos(findings: &[filia_core::Finding]) -> Vec<filia_core::RuleInfo> {
    let mut out: Vec<filia_core::RuleInfo> = Vec::new();
    for (id, title, description) in RULES {
        let Some(severity) = findings
            .iter()
            .filter(|f| f.rule == *id)
            .map(|f| f.severity)
            .max()
        else {
            continue;
        };
        out.push(filia_core::RuleInfo {
            id: id.to_string(),
            severity,
            title: title.to_string(),
            description: description.to_string(),
            references: vec!["docs/SANDBOX.md".into()],
            ruleset: ruleset(),
        });
    }
    out
}

/// Writes a short human-readable report; everything that comes from the
/// file or the sandbox passes [`safe`].
pub fn print(report: &Report, out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "{} ({}), opened with {} in {}{}:",
        safe(&report.file.display().to_string()),
        report.kind,
        report
            .runs
            .iter()
            .map(|r| r.tool.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        report.engine,
        report
            .runtime
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default()
    )?;
    for r in &report.runs {
        writeln!(
            out,
            "  {:<10} exit {:<4} {:>6.2} s  {} extracted, {} calls logged{}",
            r.tool,
            r.exit_code.map_or("-".to_string(), |c| c.to_string()),
            r.seconds,
            r.extracted,
            r.syscalls,
            if r.timed_out {
                ", stopped at the time limit"
            } else if r.disk_limit {
                ", stopped at the disk limit"
            } else {
                ""
            }
        )?;
    }
    if report.findings.is_empty() {
        writeln!(
            out,
            "  nothing remarkable: no changes outside the target folder, no programs started, no network use"
        )?;
        writeln!(
            out,
            "  (no proof that the file is safe: an exploit for another program or version would not show here)"
        )?;
    }
    for f in &report.findings {
        writeln!(
            out,
            "  [{}] {} {}: {}",
            f.severity.as_str(),
            f.rule,
            f.signal,
            safe(&f.detail)
        )?;
        for e in f.evidence.iter().take(5) {
            writeln!(out, "        {}", safe(e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn failed_links_are_only_attempts() {
        let link = |path: &str, result: &str| crate::trace::Link {
            syscall: "symlink".into(),
            target: "/etc/passwd".into(),
            path: path.into(),
            result: result.into(),
        };
        let mut t = crate::trace::Trace::default();
        t.links_out.push(link("/sandbox/out/a", "EACCES"));
        let f = super::judge_links("x", &(Vec::new(), 0), &t);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].signal, "sandbox:link-out-attempt");
        assert_eq!(f[0].severity, filia_core::Severity::Medium);
        t.links_out.push(link("/sandbox/out/b", "ok"));
        let f = super::judge_links("x", &(Vec::new(), 0), &t);
        assert_eq!(f[0].signal, "sandbox:link-out");
        assert_eq!(f[0].severity, filia_core::Severity::High);
        assert_eq!(f.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pipe");
        let ok = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return;
        }
        let e = super::regular_file(&p).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        assert!(super::tools::sniff_file(&p).is_err());
    }

    #[test]
    fn safe_text() {
        assert_eq!(super::safe("a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(super::safe("x\u{202e}gpj.exe"), "x\\u{202e}gpj.exe");
        assert_eq!(super::safe("ä ok"), "ä ok");
    }
}
