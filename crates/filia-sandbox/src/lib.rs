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

fn works(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Engine {
    /// `program`, or the first of podman (rootless by default) and docker
    /// that is installed; `FILIA_SANDBOX_ENGINE` overrides the order.
    pub fn find(program: Option<&str>) -> Option<Self> {
        let env = std::env::var("FILIA_SANDBOX_ENGINE").ok();
        let choice = program.map(str::to_string).or(env);
        let program = match choice {
            Some(p) => works(&p).then_some(p)?,
            None => ["podman", "docker"]
                .into_iter()
                .find(|p| works(p))?
                .to_string(),
        };
        Some(Self {
            program,
            runtime: None,
        })
    }

    fn cmd(&self) -> Command {
        Command::new(&self.program)
    }

    /// Runs a command, returns its stdout; an error carries its stderr.
    fn output(&self, args: &[&str]) -> io::Result<String> {
        let out = self.cmd().args(args).stdin(Stdio::null()).output()?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(io::Error::other(format!(
                "{} {}: {}",
                self.program,
                args.first().unwrap_or(&""),
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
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
    let image_present = problem.is_none() && e.output(&["image", "inspect", &image]).is_ok();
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
        }
    }
}

/// One observation, ready to become a FILia finding.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Signal name, e.g. `sandbox:canary`.
    pub signal: String,
    /// Proposed rule ID (FM-080 to FM-089; to be added to FILia-detect).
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

/// Removes the container when dropped, whatever happened.
struct Container<'a> {
    engine: &'a Engine,
    id: String,
}

impl Drop for Container<'_> {
    fn drop(&mut self) {
        let _ = self
            .engine
            .cmd()
            .args(["rm", "-f", &self.id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

const OUTPUT_KEEP: usize = 16 << 10;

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
        let (run, findings) = run_one(path, kind, tool, opts)?;
        report.runs.push(run);
        report.findings.extend(findings);
    }
    Ok(report)
}

fn run_one(
    path: &Path,
    kind: Kind,
    tool: &Tool,
    opts: &Options,
) -> io::Result<(Run, Vec<Finding>)> {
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
    args.push(opts.image.clone());
    args.push("/opt/filia/run".into());
    args.extend(command.iter().cloned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let id = e.output(&arg_refs)?;
    let id = id.lines().last().unwrap_or("").trim().to_string();
    if id.is_empty() {
        return Err(io::Error::other("the engine returned no container id"));
    }
    let container = Container { engine: e, id };

    // 2. copy the file in, as a tar stream owned by the sandbox user
    let size = std::fs::metadata(path)?.len();
    let mut cp = e
        .cmd()
        .args(["cp", "-", &format!("{}:/sandbox/in", container.id)])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = cp
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("no stdin"))?;
        let mut file = std::fs::File::open(path)?;
        tar::write_one(&mut stdin, kind.file_name(), size, SANDBOX_UID, &mut file)?;
    }
    let cp = cp.wait_with_output()?;
    if !cp.status.success() {
        return Err(io::Error::other(format!(
            "copying the file into the container failed: {}",
            String::from_utf8_lossy(&cp.stderr).trim()
        )));
    }
    let before = diff::parse(&e.output(&["diff", &container.id]).unwrap_or_default());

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
        while r.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            p.line(&String::from_utf8_lossy(&line));
            line.clear();
        }
        p.finish()
    });
    let mut timed_out = false;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if started.elapsed() > opts.timeout {
            timed_out = true;
            let _ = e
                .cmd()
                .args(["kill", &container.id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = child.wait();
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
    let state = e
        .output(&[
            "inspect",
            "--format",
            "{{.State.ExitCode}} {{.State.OOMKilled}}",
            &container.id,
        ])
        .unwrap_or_default();
    let mut st = state.split_whitespace();
    let exit_code = st.next().and_then(|s| s.parse::<i64>().ok());
    let out_of_memory = st.next() == Some("true");
    let after = diff::parse(&e.output(&["diff", &container.id])?);
    let changes = diff::classify(&after, &before);
    drop(container);

    let findings = judge(
        &tool.name,
        &trace,
        &changes,
        exit_code,
        timed_out,
        out_of_memory,
        opts,
    );
    let run = Run {
        tool: tool.name.clone(),
        command,
        exit_code,
        timed_out,
        out_of_memory,
        seconds,
        extracted: changes.extracted.len(),
        syscalls: trace.lines,
        output,
    };
    Ok((run, findings))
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
            "FM-080",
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
            "FM-081",
            "sandbox:write-outside",
            Severity::High,
            tool,
            format!(
                "{tool} changed {} place(s) outside the target folder, e.g. {}",
                changes.outside.len(),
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
            "FM-082",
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
    if !trace.links_out.is_empty() {
        let l = &trace.links_out[0];
        f.push(finding(
            "FM-083",
            "sandbox:link-out",
            Severity::High,
            tool,
            format!(
                "{tool} made {} link(s) pointing out of the target folder, e.g. {} → {}",
                trace.links_out.len(),
                l.path,
                l.target
            ),
            trace
                .links_out
                .iter()
                .map(|l| format!("{} {} → {} ({})", l.syscall, l.path, l.target, l.result))
                .collect(),
        ));
    }
    if !trace.execs.is_empty() {
        f.push(finding(
            "FM-084",
            "sandbox:exec",
            Severity::High,
            tool,
            format!(
                "opening the file with {tool} started other programs: {}",
                trace
                    .execs
                    .iter()
                    .map(|x| x.path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            trace
                .execs
                .iter()
                .map(|x| format!("{} {}", x.path, x.argv))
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
            "FM-085",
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
            "FM-086",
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
            "FM-087",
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
            "FM-087",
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
    if trace.lines == 0 && !timed_out {
        f.push(finding(
            "FM-088",
            "sandbox:no-trace",
            Severity::Low,
            tool,
            format!("no system-call log came back from the {tool} run: the monitor did not work, only the file changes were checked"),
            Vec::new(),
        ));
    }
    if !changes.temp.is_empty() {
        f.push(finding(
            "FM-089",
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
    if let Some(code) =
        exit_code.filter(|c| *c != 0 && !timed_out && !out_of_memory && main_signal.is_none())
    {
        f.push(finding(
            "FM-089",
            "sandbox:tool-error",
            Severity::Info,
            tool,
            format!("{tool} ended with exit status {code} (warnings, a damaged file, or a refused entry)"),
            Vec::new(),
        ));
    }
    f
}

/// Writes a short human-readable report.
pub fn print(report: &Report, out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "{} ({}), opened with {} in {}{}:",
        report.file.display(),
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
    }
    for f in &report.findings {
        writeln!(
            out,
            "  [{}] {} {}: {}",
            f.severity.as_str(),
            f.rule,
            f.signal,
            f.detail
        )?;
        for e in f.evidence.iter().take(5) {
            writeln!(out, "        {e}")?;
        }
    }
    Ok(())
}
