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

pub mod diff;
pub mod links;
pub mod pool;
pub mod tar;
pub mod tools;
pub mod trace;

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

    fn podman(&self) -> bool {
        Path::new(&self.program)
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains("podman"))
    }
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
        }
    }
}

/// One observation, ready to become a FILia finding.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Signal name, e.g. `sandbox:canary`.
    pub signal: String,
    /// Rule id, FM-100 to FM-119 (category `sandbox`, see [`RULES`]).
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
    };
    for tool in &tools {
        let (run, findings) = execute(prepare(path, kind, tool, opts)?, opts)?;
        report.runs.push(run);
        report.findings.extend(findings);
    }
    Ok(report)
}

/// A container that is created and holds the file, ready to start: the
/// part of a run that can be done ahead (see [`pool`]).
pub struct Prepared {
    container: Container,
    command: Vec<String>,
    tool: Tool,
    before: Vec<diff::Change>,
}

/// Creates the container for one program run and copies the file in.
pub fn prepare(path: &Path, kind: Kind, tool: &Tool, opts: &Options) -> io::Result<Prepared> {
    let e = &opts.engine;
    let input = format!("/sandbox/in/{}", kind.file_name());
    let command = tool.command(&input);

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
    let container = Container::new(e.clone(), id);

    // 2. copy the file in, as a tar stream owned by the sandbox user; one
    // open handle, so that its size and content belong together
    let file = regular_file(path)?;
    let size = file.metadata()?.len();
    let mut cp = e
        .cmd()
        .args(["cp", "-", &format!("{}:/sandbox/in", container.id)])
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
    // no size limit: a copy only counts as hanging when it stops moving
    let moved = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let name = kind.file_name();
    let writer = {
        let moved = moved.clone();
        std::thread::spawn(move || -> io::Result<()> {
            let mut out = Counting {
                inner: stdin,
                moved,
            };
            let mut file = file;
            tar::write_one(&mut out, name, size, SANDBOX_UID, &mut file)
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
        .map_err(|_| io::Error::other("copying the file failed"))?;
    let err = err_reader.join().unwrap_or_default();
    match status {
        None => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "copying the file into the container stalled for {} s",
                    ENGINE_WAIT.as_secs()
                ),
            ));
        }
        Some(st) if !st.success() => {
            return Err(io::Error::other(format!(
                "copying the file into the container failed: {err}"
            )));
        }
        Some(_) => written?,
    }
    let before = diff::parse(&e.output(&["diff", &container.id])?);
    Ok(Prepared {
        container,
        command,
        tool: tool.clone(),
        before,
    })
}

/// Starts a prepared run, waits for it under the limits, and judges it.
pub fn execute(p: Prepared, opts: &Options) -> io::Result<(Run, Vec<Finding>)> {
    let Prepared {
        container,
        command,
        tool,
        before,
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
            "sandbox:disk-limit",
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
    Ok((run, findings))
}

/// A finding of `signal`; its rule and severity come from [`RULES`].
fn finding(signal: &str, tool: &str, detail: String, evidence: Vec<String>) -> Finding {
    let rule = rule_of(signal).expect("every signal has a rule in RULES");
    Finding {
        signal: signal.into(),
        rule: rule.id.into(),
        severity: rule.severity,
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
            "sandbox:canary",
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
            "sandbox:write-outside",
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
            "sandbox:write-attempt",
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
            "sandbox:exec",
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
            "sandbox:escape-call",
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
            "sandbox:net",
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
            "sandbox:crash",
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
            "sandbox:timeout",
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
            "sandbox:oom",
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
            "sandbox:not-run",
            tool,
            format!("{tool} could not be started in the sandbox (exit status {code}): the file was not checked with it"),
            Vec::new(),
        ));
    } else if trace.lines == 0 && !timed_out {
        f.push(finding(
            "sandbox:no-trace",
            tool,
            format!("no system-call log came back from the {tool} run: the monitor did not work, only the file changes were checked"),
            Vec::new(),
        ));
    }
    if !changes.temp.is_empty() {
        f.push(finding(
            "sandbox:temp-files",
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
            "sandbox:tool-error",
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
            "sandbox:link-out",
            tool,
            format!("{tool} made {count} link(s) pointing out of the target folder, e.g. {first}"),
            evidence,
        ));
    }
    if !tried.is_empty() {
        let first = tried[0].clone();
        f.push(finding(
            "sandbox:link-out-attempt",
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

/// The rule category of the sandbox findings (FILia's own rules, not a
/// FILia-detect ruleset).
pub const CATEGORY: &str = "sandbox";
/// The ids reserved for [`CATEGORY`]; the bundled rules use FM-001…FM-099.
pub const IDS: (u32, u32) = (100, 119);

/// One sandbox rule: one id, one severity, the signals that raise it.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    /// Signal names without the `sandbox:` prefix.
    pub signals: &'static [&'static str],
    pub title: &'static str,
    pub description: &'static str,
}

/// Every sandbox rule (category [`CATEGORY`], ids [`IDS`]).
pub const RULES: &[Rule] = &[
    Rule {
        id: "FM-100",
        severity: Severity::High,
        signals: &["canary"],
        title: "Opening the file changed the home folder",
        description: "A canary file in the sandbox's home folder (shell profiles, SSH keys, autostart and Startup folders) was added, changed or deleted while a program opened the file.",
    },
    Rule {
        id: "FM-101",
        severity: Severity::High,
        signals: &["write-outside"],
        title: "Opening the file changed files outside the target folder",
        description: "The container's file system, seen from outside, changed outside the extraction folder: path traversal or a planted file.",
    },
    Rule {
        id: "FM-102",
        severity: Severity::High,
        signals: &["write-attempt"],
        title: "Opening the file tried to write outside the target folder",
        description: "A program tried to create, change or delete files outside the extraction folder, also when the attempt was refused.",
    },
    Rule {
        id: "FM-103",
        severity: Severity::High,
        signals: &["link-out"],
        title: "A link pointing out of the target folder",
        description: "A symbolic or hard link left in, or made in, the extraction folder ends outside it (or loops): the next step that writes through it lands elsewhere.",
    },
    Rule {
        id: "FM-104",
        severity: Severity::Medium,
        signals: &["link-out-attempt"],
        title: "An attempt to make a link pointing out of the target folder",
        description: "A program tried to make a symbolic or hard link that ends outside the extraction folder, and the call failed: nothing was left behind, but the file asked for it.",
    },
    Rule {
        id: "FM-105",
        severity: Severity::High,
        signals: &["exec"],
        title: "Opening the file started other programs",
        description: "An archive or document program started, or tried to start, another program.",
    },
    Rule {
        id: "FM-106",
        severity: Severity::High,
        signals: &["net"],
        title: "Opening the file used the network",
        description: "A program opened network sockets or tried to connect, although the sandbox has no network.",
    },
    Rule {
        id: "FM-107",
        severity: Severity::Medium,
        signals: &["crash"],
        title: "A program crashed on the file",
        description: "A program was killed by a signal such as SIGSEGV or SIGABRT: data made to break it, or an exploit that failed here.",
    },
    Rule {
        id: "FM-108",
        severity: Severity::Medium,
        signals: &["timeout", "oom", "disk-limit"],
        title: "A program was stopped at a limit",
        description: "The time, memory or disk limit of the sandbox stopped a program: a bomb, or an endless loop.",
    },
    Rule {
        id: "FM-109",
        severity: Severity::Medium,
        signals: &["not-run", "no-trace"],
        title: "The sandbox could not check the file",
        description: "A program could not be started, or no system-call log came back: the file was not checked by it.",
    },
    Rule {
        id: "FM-110",
        severity: Severity::Info,
        signals: &["temp-files", "tool-error"],
        title: "Notes from the sandbox",
        description: "Files left in temporary folders, or a program ended with an error status.",
    },
    Rule {
        id: "FM-111",
        severity: Severity::High,
        signals: &["escape-call"],
        title: "A system call that only an escape attempt needs",
        description: "ptrace, unshare, mount, bpf, memfd_create, io_uring_setup and similar calls, which no unpacker needs.",
    },
];

/// The rule of a signal (`sandbox:canary` or `canary`).
pub fn rule_of(signal: &str) -> Option<&'static Rule> {
    let name = signal.strip_prefix("sandbox:").unwrap_or(signal);
    RULES.iter().find(|r| r.signals.contains(&name))
}

/// Whether `id` is a sandbox rule.
pub fn is_rule(id: &str) -> bool {
    RULES.iter().any(|r| r.id == id)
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

/// The rule descriptions for the rules in `findings`.
pub fn rule_infos(findings: &[filia_core::Finding]) -> Vec<filia_core::RuleInfo> {
    let mut out: Vec<filia_core::RuleInfo> = Vec::new();
    for r in RULES {
        if !findings.iter().any(|f| f.rule == r.id) {
            continue;
        }
        out.push(filia_core::RuleInfo {
            id: r.id.to_string(),
            severity: r.severity,
            title: r.title.to_string(),
            description: r.description.to_string(),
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

    #[test]
    fn rules_have_one_severity_each_and_their_own_ids() {
        use super::{IDS, RULES, rule_of};
        let mut ids = std::collections::HashSet::new();
        for r in RULES {
            assert!(ids.insert(r.id), "{} twice", r.id);
            let n: u32 = r.id.strip_prefix("FM-").unwrap().parse().unwrap();
            assert!(
                (IDS.0..=IDS.1).contains(&n),
                "{} outside the sandbox ids",
                r.id
            );
            for s in r.signals {
                assert_eq!(rule_of(s).unwrap().id, r.id, "{s} belongs to one rule");
            }
        }
        // every signal the code raises has its rule
        let src = include_str!("lib.rs");
        for part in src.split("\"sandbox:").skip(1) {
            let name: String = part
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                .collect();
            if !name.is_empty() && part[name.len()..].starts_with('"') {
                assert!(rule_of(&name).is_some(), "sandbox:{name} has no rule");
            }
        }
    }
}
