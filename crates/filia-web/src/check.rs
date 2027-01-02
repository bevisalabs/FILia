//! The single-file check on the page: one uploaded file (or the file of
//! `filia check FILE --serve`) runs through the whole investigation tree,
//! and the page follows each engine live, then shows the result like a file
//! of a mass scan.
//!
//! The upload is the **only** endpoint that writes (AGENTS rule 10,
//! ARCHITECTURE section 8): `POST /api/check`
//!
//! * only on a loopback address (the `Host` names one),
//! * with the session cookie **and** the upload token in the
//!   `X-Filia-Token` header (compared in constant time; the page reads the
//!   token from `GET /api/check`, which another web site cannot read, and a
//!   cross-site request cannot set the header without CORS, which the server
//!   never allows),
//! * with an `Origin` equal to the page's own,
//! * one file per request, the raw bytes as the body (no forms, no
//!   multipart), streamed into FILia's own work folder (`serve.check_dir`),
//!   never into a scanned tree; no size limit, but the free space of the work
//!   folder is guarded (`serve.check_reserve`) and a stop is a finding,
//! * one check at a time.
//!
//! The file is opened only by FILia's parsers and, if asked for, inside the
//! sandbox, and deleted after the check unless `serve.check_keep`. The
//! result is a normal `.filia` file with one file; the page reads it through
//! `/api/check/{id}/r/…` with the same queries as a scan, and can download it.
//!
//! What runs the check is given by the caller ([`Checker`]): the CLI with its
//! configuration, rules and sandbox.

use crate::live::SeverityCounts;
use crate::server::{Error, SingleReport};
use axum::Router;
use filia_core::{EngineRow, EngineState, Severity, Upload};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// One engine as the start screen shows it: available on this host or not.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostEngine {
    pub state: EngineState,
    pub note: String,
}

/// What this analysis host offers, for the start screen.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckHost {
    /// The container sandbox (phase 5, `filia-sandbox`).
    pub sandbox: HostEngine,
    /// The VM sandbox (one Linux VM per program): not in this build yet.
    pub sandbox_vm: HostEngine,
    /// YARA rule sets installed with `filia models`.
    pub yara: HostEngine,
    /// `name@version` of the rule sets of the static checks.
    pub rulesets: Vec<String>,
}

/// One check to run.
#[derive(Debug, Clone)]
pub struct CheckJob {
    pub id: String,
    /// The file to check: the stored upload, or a file where it lies.
    pub file: PathBuf,
    /// Its name as given (shown escaped).
    pub name: String,
    /// Where to write the result (`.filia`).
    pub result: PathBuf,
    /// Open it in the sandbox too.
    pub sandbox: bool,
    /// SHA-256 of the content, when it is known (computed while uploading).
    pub sha256: Option<String>,
    pub upload: Option<Upload>,
}

/// Runs the investigation tree on one file (given by the CLI).
pub trait Checker: Send + Sync {
    fn host(&self) -> CheckHost;
    /// Checks `job.file`, tells `live` how each engine is doing, and writes
    /// the result to `job.result`. An `Err` is shown as the check's error.
    fn run(&self, job: &CheckJob, live: &CheckLive) -> Result<(), String>;
}

/// The single-file check of a server: what runs it and where its files go.
#[derive(Clone)]
pub struct CheckSetup {
    pub checker: Arc<dyn Checker>,
    /// The work folder (uploads and results go into a folder per check).
    pub dir: PathBuf,
    /// Free space an upload must leave in the work folder.
    pub reserve: u64,
    /// Keep uploads and results after the check and after the server stops.
    pub keep: bool,
}

impl std::fmt::Debug for CheckSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckSetup")
            .field("dir", &self.dir)
            .field("reserve", &self.reserve)
            .field("keep", &self.keep)
            .finish_non_exhaustive()
    }
}

/// The default work folder: `filia-check` in the system's temporary folder.
pub fn default_dir() -> PathBuf {
    std::env::temp_dir().join("filia-check")
}

/// One engine on the live page.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LiveEngine {
    pub key: String,
    /// `static`, `sandbox`, `observer` or `planned`.
    pub group: String,
    pub label: String,
    /// `queued`, `running` or `done`.
    pub phase: &'static str,
    /// Its result, once done.
    pub state: Option<EngineState>,
    pub note: String,
    pub rules: Vec<String>,
    pub worst: Option<Severity>,
}

/// The answer of `GET /api/check/{id}`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckStatus {
    pub id: String,
    /// The name as given; the page escapes it.
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
    /// `running`, `writing`, `done` or `failed`.
    pub state: &'static str,
    /// What runs now, for people.
    pub step: String,
    pub error: Option<String>,
    pub started_unix_ms: i64,
    pub elapsed_ms: u64,
    pub sandbox: bool,
    pub engines: Vec<LiveEngine>,
    pub findings: SeverityCounts,
    pub upload: Option<Upload>,
}

struct LiveState {
    status: CheckStatus,
    started: Instant,
    finished: Option<Instant>,
}

/// A check while it runs: shared by the checker and the server.
#[derive(Clone)]
pub struct CheckLive(Arc<Mutex<LiveState>>);

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl CheckLive {
    pub fn new(id: &str, name: &str, size: u64, sandbox: bool) -> Self {
        Self(Arc::new(Mutex::new(LiveState {
            status: CheckStatus {
                id: id.to_string(),
                name: name.to_string(),
                size,
                sha256: None,
                state: "running",
                step: "Starting".into(),
                error: None,
                started_unix_ms: unix_ms(),
                elapsed_ms: 0,
                sandbox,
                engines: Vec::new(),
                findings: SeverityCounts::default(),
                upload: None,
            },
            started: Instant::now(),
            finished: None,
        })))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LiveState> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The engines that will run (or not), in the order shown.
    pub fn plan(&self, rows: &[(&str, &str, &str)]) {
        self.lock().status.engines = rows
            .iter()
            .map(|(key, group, label)| LiveEngine {
                key: key.to_string(),
                group: group.to_string(),
                label: label.to_string(),
                phase: "queued",
                state: None,
                note: String::new(),
                rules: Vec::new(),
                worst: None,
            })
            .collect();
    }

    /// An engine starts.
    pub fn running(&self, key: &str, note: &str) {
        let mut st = self.lock();
        if let Some(e) = st.status.engines.iter_mut().find(|e| e.key == key) {
            e.phase = "running";
            e.note = note.to_string();
        }
    }

    /// An engine is done (a row not planned is added).
    pub fn done(&self, row: &EngineRow) {
        let mut st = self.lock();
        let e = LiveEngine {
            key: row.key.clone(),
            group: row.group.clone(),
            label: row.label.clone(),
            phase: "done",
            state: Some(row.state),
            note: row.note.clone(),
            rules: row.rules.clone(),
            worst: row.worst,
        };
        match st.status.engines.iter_mut().find(|x| x.key == row.key) {
            Some(x) => *x = e,
            None => {
                // per-program rows of the sandbox replace its placeholder
                let at = st
                    .status
                    .engines
                    .iter()
                    .position(|x| x.group == row.group && x.phase != "done")
                    .unwrap_or(st.status.engines.len());
                st.status.engines.insert(at, e);
            }
        }
    }

    /// A row whose engine runs now but after the others (the phone): added after the rows of
    /// its group if it was not planned, shown as running with `note` until [`CheckLive::done`].
    pub fn pending(&self, key: &str, group: &str, label: &str, note: &str) {
        let mut st = self.lock();
        let e = LiveEngine {
            key: key.to_string(),
            group: group.to_string(),
            label: label.to_string(),
            phase: "running",
            state: None,
            note: note.to_string(),
            rules: Vec::new(),
            worst: None,
        };
        match st.status.engines.iter_mut().find(|x| x.key == key) {
            Some(x) => *x = e,
            None => {
                let at = st
                    .status
                    .engines
                    .iter()
                    .rposition(|x| x.group == group)
                    .map_or(st.status.engines.len(), |i| i + 1);
                st.status.engines.insert(at, e);
            }
        }
    }

    /// Removes a placeholder row (e.g. the sandbox's, once its programs are known).
    pub fn remove(&self, key: &str) {
        self.lock().status.engines.retain(|e| e.key != key);
    }

    /// What runs now.
    pub fn step(&self, step: &str) {
        self.lock().status.step = step.to_string();
    }

    pub fn sha256(&self, hex: &str) {
        self.lock().status.sha256 = Some(hex.to_string());
    }

    pub fn upload(&self, u: Upload) {
        self.lock().status.upload = Some(u);
    }

    /// A finding, as soon as an engine reports it.
    pub fn finding(&self, s: Severity) {
        let mut st = self.lock();
        let c = &mut st.status.findings;
        match s {
            Severity::High => c.high += 1,
            Severity::Medium => c.medium += 1,
            Severity::Low => c.low += 1,
            Severity::Info => c.info += 1,
        }
    }

    /// The final counts (replacing the live ones).
    pub fn findings(&self, c: SeverityCounts) {
        self.lock().status.findings = c;
    }

    pub fn writing(&self) {
        let mut st = self.lock();
        st.status.state = "writing";
        st.status.step = "Writing the result".into();
    }

    fn finish(&self) {
        let mut st = self.lock();
        st.status.state = "done";
        st.status.step = "Done".into();
        st.finished = Some(Instant::now());
    }

    pub fn fail(&self, error: &str) {
        let mut st = self.lock();
        st.status.state = "failed";
        st.status.error = Some(error.to_string());
        st.finished = Some(Instant::now());
    }

    pub fn status(&self) -> CheckStatus {
        let st = self.lock();
        let mut s = st.status.clone();
        let end = st.finished.unwrap_or_else(Instant::now);
        s.elapsed_ms = u64::try_from((end - st.started).as_millis()).unwrap_or(u64::MAX);
        s
    }

    fn is_done(&self) -> bool {
        self.lock().status.state == "done"
    }
}

/// One check of the server.
struct Entry {
    id: String,
    live: CheckLive,
    /// Its folder in the work folder (`None`: a file checked where it lies,
    /// with the result elsewhere).
    dir: Option<PathBuf>,
    result: PathBuf,
    /// The result's own API, once the result is written.
    router: OnceLock<Router>,
}

/// The single-file checks of one server.
pub struct Checks {
    setup: CheckSetup,
    /// The token of the `X-Filia-Token` header.
    upload_token: String,
    /// The session token and hosts, for the API of each result.
    token: String,
    hosts: Vec<String>,
    entries: Mutex<Vec<Arc<Entry>>>,
    /// The check the page opens first (`filia check FILE --serve`).
    focus: Mutex<Option<String>>,
    /// A check is being received or runs: one at a time.
    busy: Arc<AtomicBool>,
}

/// The answer of `GET /api/check`.
#[derive(Debug, Clone, Serialize)]
pub struct CheckInfo {
    /// Uploads are possible here (a checker, a loopback address).
    pub upload: bool,
    /// The token for the `X-Filia-Token` header of `POST /api/check`.
    pub token: Option<String>,
    pub host: Option<CheckHost>,
    /// Whether the server also shows a result of its own (`/api/overview`).
    pub main: bool,
    /// The check to open first.
    pub focus: Option<String>,
    /// A check is being received or runs.
    pub busy: bool,
    pub checks: Vec<CheckStatus>,
    /// Where uploads are stored, and how much free space they must leave.
    pub dir: String,
    pub reserve: u64,
    pub keep: bool,
}

/// A new random id for a check (128 bit, hex).
fn new_id() -> Result<String, Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| Error::Random(e.to_string()))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Creates a folder that only this user can read.
fn private_dir(p: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p)
}

/// The name of an uploaded file as it is stored: the name as given, with
/// path separators and NUL replaced, at most 255 bytes. The name checks see
/// this name; the result keeps the name as given.
pub fn stored_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | '\0') {
                '_'
            } else {
                c
            }
        })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        s = "upload".into();
    }
    while s.len() > 255 {
        s.pop();
    }
    s
}

impl Checks {
    pub(crate) fn new(setup: CheckSetup, token: String, hosts: Vec<String>) -> Result<Self, Error> {
        Ok(Self {
            setup,
            upload_token: crate::server::random_token()?,
            token,
            hosts,
            entries: Mutex::new(Vec::new()),
            focus: Mutex::new(None),
            busy: Arc::new(AtomicBool::new(false)),
        })
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Entry>>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn entry(&self, id: &str) -> Option<Arc<Entry>> {
        self.entries().iter().find(|e| e.id == id).cloned()
    }

    pub(crate) fn upload_token(&self) -> &str {
        &self.upload_token
    }

    pub(crate) fn info(&self, upload: bool, main: bool) -> CheckInfo {
        CheckInfo {
            upload,
            token: upload.then(|| self.upload_token.clone()),
            host: Some(self.setup.checker.host()),
            main,
            focus: self.focus.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            busy: self.busy.load(Ordering::SeqCst),
            checks: self.entries().iter().map(|e| e.live.status()).collect(),
            dir: self.setup.dir.display().to_string(),
            reserve: self.setup.reserve,
            keep: self.setup.keep,
        }
    }

    pub(crate) fn status(&self, id: &str) -> Option<CheckStatus> {
        self.entry(id).map(|e| e.live.status())
    }

    /// Claims the one check slot.
    pub(crate) fn claim(&self) -> Option<Busy> {
        self.busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Busy(Arc::clone(&self.busy)))
    }

    /// A new folder for an upload: `(id, folder, file path)`.
    pub(crate) fn prepare_upload(&self, name: &str) -> std::io::Result<(String, PathBuf, PathBuf)> {
        let id = new_id().map_err(std::io::Error::other)?;
        let dir = self.setup.dir.join(&id);
        private_dir(&dir.join("file"))?;
        let file = dir.join("file").join(stored_name(name));
        Ok((id, dir, file))
    }

    pub(crate) fn reserve(&self) -> u64 {
        self.setup.reserve
    }

    pub(crate) fn work_dir(&self) -> &Path {
        &self.setup.dir
    }

    /// Starts the check of an uploaded file, on its own thread.
    pub(crate) fn start_upload(&self, job: CheckJob, dir: PathBuf, size: u64, busy: Busy) {
        let live = CheckLive::new(&job.id, &job.name, size, job.sandbox);
        if let Some(h) = &job.sha256 {
            live.sha256(h);
        }
        if let Some(u) = &job.upload {
            live.upload(u.clone());
        }
        self.start(job, live, Some(dir), busy);
    }

    /// Checks a file where it lies (`filia check FILE --serve`); the page
    /// opens it first. Returns the check's id.
    pub fn start_local(
        &self,
        file: &Path,
        name: &str,
        result: &Path,
        sandbox: bool,
    ) -> Result<String, Error> {
        let id = new_id()?;
        let size = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        let job = CheckJob {
            id: id.clone(),
            file: file.to_path_buf(),
            name: name.to_string(),
            result: result.to_path_buf(),
            sandbox,
            sha256: None,
            upload: None,
        };
        let live = CheckLive::new(&id, name, size, sandbox);
        let busy = self.claim();
        *self.focus.lock().unwrap_or_else(|p| p.into_inner()) = Some(id.clone());
        self.start(
            job,
            live,
            None,
            busy.unwrap_or(Busy(Arc::new(AtomicBool::new(true)))),
        );
        Ok(id)
    }

    fn start(&self, job: CheckJob, live: CheckLive, dir: Option<PathBuf>, busy: Busy) {
        let entry = Arc::new(Entry {
            id: job.id.clone(),
            live: live.clone(),
            dir: dir.clone(),
            result: job.result.clone(),
            router: OnceLock::new(),
        });
        self.entries().push(entry);
        let checker = Arc::clone(&self.setup.checker);
        let keep = self.setup.keep;
        std::thread::spawn(move || {
            let _busy = busy;
            let res = checker.run(&job, &live);
            // the uploaded file goes as soon as it is checked
            if let Some(d) = &dir
                && !keep
            {
                let _ = std::fs::remove_dir_all(d.join("file"));
            }
            match res {
                Ok(()) => match SingleReport::open(&job.result) {
                    Ok(_) => live.finish(),
                    Err(e) => live.fail(&format!("cannot open the result: {e}")),
                },
                Err(e) => live.fail(&e),
            }
        });
    }

    /// The API of a check's result (the same queries as a scan), once written.
    pub(crate) fn result_router(&self, id: &str) -> Option<Result<Router, ()>> {
        let e = self.entry(id)?;
        if !e.live.is_done() {
            return Some(Err(()));
        }
        if let Some(r) = e.router.get() {
            return Some(Ok(r.clone()));
        }
        let report = SingleReport::open(&e.result).ok()?;
        let r = crate::server::report_app(report, self.token.clone(), self.hosts.clone());
        Some(Ok(e.router.get_or_init(|| r).clone()))
    }

    /// The result file of a finished check.
    pub(crate) fn result_file(&self, id: &str) -> Option<PathBuf> {
        let e = self.entry(id)?;
        e.live.is_done().then(|| e.result.clone())
    }
}

impl Drop for Checks {
    fn drop(&mut self) {
        if self.setup.keep {
            return;
        }
        for e in self.entries().iter() {
            if let Some(d) = &e.dir {
                let _ = std::fs::remove_dir_all(d);
            }
        }
        // the work folder itself, if nothing else is in it
        let _ = std::fs::remove_dir(&self.setup.dir);
    }
}

/// The one check slot, released when dropped.
pub(crate) struct Busy(Arc<AtomicBool>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Whether a `Host` header names a loopback address (`localhost`,
/// `127.0.0.1`, `[::1]`, with or without a port).
pub fn loopback_host(host: &str) -> bool {
    let h = host.trim();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').map_or(h, |(n, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                n
            } else {
                h
            }
        })
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Free space at `p`, if the system tells it.
pub(crate) fn free_space(p: &Path) -> Option<u64> {
    fs4::available_space(p).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The phone's row of a single-file check: pending (running, after the other programs of
    /// its group) while the phone opens the file, then done in the same place.
    #[test]
    fn the_phones_row_is_pending_then_done() {
        let live = CheckLive::new("c1", "photo.jpg", 3, true);
        live.plan(&[
            ("names", "static", "Names"),
            ("sandbox", "sandbox", "Sandbox"),
        ]);
        live.done(&EngineRow::new(
            "sandbox:open",
            "sandbox",
            "open",
            EngineState::Clean,
        ));
        live.remove("sandbox");
        live.pending(
            "sandbox:android",
            "sandbox",
            "android",
            "pending: the phone opens it now",
        );
        let st = live.status();
        let keys: Vec<&str> = st.engines.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["names", "sandbox:open", "sandbox:android"]);
        let a = &st.engines[2];
        assert_eq!((a.phase, a.state), ("running", None));
        assert!(a.note.starts_with("pending"));
        live.done(&EngineRow::new(
            "sandbox:android",
            "sandbox",
            "android",
            EngineState::Findings,
        ));
        let st = live.status();
        assert_eq!(st.engines.len(), 3);
        assert_eq!(st.engines[2].phase, "done");
        assert_eq!(st.engines[2].state, Some(EngineState::Findings));
    }

    #[test]
    fn loopback_hosts() {
        for h in [
            "127.0.0.1:8080",
            "localhost:1",
            "[::1]:80",
            "LOCALHOST:9",
            "127.0.0.1",
        ] {
            assert!(loopback_host(h), "{h}");
        }
        for h in [
            "192.168.1.5:8080",
            "example.com:80",
            "[2001:db8::1]:80",
            "0.0.0.0:1",
            "",
        ] {
            assert!(!loopback_host(h), "{h}");
        }
    }

    #[test]
    fn stored_names_never_leave_the_folder() {
        assert_eq!(stored_name("../../etc/passwd"), ".._.._etc_passwd");
        assert_eq!(stored_name(".."), "upload");
        assert_eq!(stored_name(""), "upload");
        assert_eq!(stored_name("a\\b\0c"), "a_b_c");
        assert_eq!(stored_name("photo\u{202e}gpj.exe"), "photo\u{202e}gpj.exe");
        assert!(stored_name(&"ä".repeat(300)).len() <= 255);
    }
}
