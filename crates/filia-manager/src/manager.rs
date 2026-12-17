//! The scheduler behind `filia manager`: reads the watches, scans the ones
//! that are due (one at a time, at full speed), keeps the newest result of
//! every watch open for the web server, and reports its status.

use crate::error::Error;
use crate::history::{self, Run};
use crate::home::Home;
use crate::run::{latest_report, run_watch};
use crate::time::now_unix;
use crate::watch::Watch;
use filia_core::{Event, Phase, Progress};
use filia_web::{Reports, SharedStore};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// Runs kept in memory (and shown) per watch.
const HISTORY: usize = 20;

/// Progress of the scan that is running now.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RunningInfo {
    pub started_unix: i64,
    /// `walk`, `prefix`, `full` or `folders`.
    pub phase: &'static str,
    pub done: u64,
    pub total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchStatus {
    pub name: String,
    pub paths: Vec<String>,
    pub every: Option<String>,
    pub exclude: Vec<String>,
    /// The configuration file cannot be read.
    pub config_error: Option<String>,
    /// The last attempt to start a scan failed (e.g. one was already running).
    pub start_error: Option<String>,
    pub running: Option<RunningInfo>,
    /// When the next scan is due (`None` while running or misconfigured).
    pub next_run_unix: Option<i64>,
    /// A result is available for browsing.
    pub has_report: bool,
    pub report_file: Option<String>,
    /// Newest first.
    pub history: Vec<Run>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub now_unix: i64,
    pub home: String,
    pub watches: Vec<WatchStatus>,
}

#[derive(Default)]
struct Entry {
    watch: Option<Watch>,
    config_error: Option<String>,
    start_error: Option<String>,
    history: Vec<Run>,
    store: Option<SharedStore>,
    store_file: Option<PathBuf>,
    running: Option<Arc<Mutex<RunningInfo>>>,
}

impl Entry {
    fn next_run(&self) -> Option<i64> {
        let w = self.watch.as_ref()?;
        if self.running.is_some() {
            return None;
        }
        Some(match self.history.last() {
            Some(r) => r.started_unix + w.every.secs() as i64,
            None => i64::MIN, // never scanned: due now
        })
    }
}

type Log = Arc<dyn Fn(String) + Send + Sync>;

/// Shared between the scheduler thread and the web server.
#[derive(Clone)]
pub struct Manager {
    home: Home,
    state: Arc<RwLock<BTreeMap<String, Entry>>>,
    log: Option<Log>,
}

struct RunProgress(Arc<Mutex<RunningInfo>>);

impl Progress for RunProgress {
    fn event(&self, e: Event) {
        let mut r = self.0.lock().unwrap_or_else(|p| p.into_inner());
        match e {
            Event::PhaseStarted {
                phase,
                total,
                total_bytes,
            } => {
                r.phase = match phase {
                    Phase::Walk => "walk",
                    Phase::Prefix => "prefix",
                    Phase::Full => "full",
                    Phase::FolderAnalysis => "folders",
                    Phase::Inspect => "inspect",
                };
                (r.done, r.total, r.bytes_done, r.bytes_total) = (0, total, 0, total_bytes);
            }
            Event::Advanced { bytes, .. } => {
                r.done += 1;
                r.bytes_done += bytes;
            }
            Event::PhaseFinished { .. } => {}
        }
    }
}

impl Manager {
    pub fn new(home: Home) -> Self {
        let m = Self {
            home,
            state: Arc::default(),
            log: None,
        };
        m.refresh();
        m
    }

    /// Reports the start and end of every scan, e.g. to the terminal.
    pub fn with_log(mut self, log: impl Fn(String) + Send + Sync + 'static) -> Self {
        self.log = Some(Arc::new(log));
        self
    }

    fn log(&self, msg: String) {
        if let Some(l) = &self.log {
            l(msg);
        }
    }

    pub fn home(&self) -> &Home {
        &self.home
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, Entry>> {
        self.state.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, Entry>> {
        self.state.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Reads the watch configurations, histories and newest results again, so
    /// changes made with `filia watch …` (also scans run there) show up.
    pub fn refresh(&self) {
        let names = Watch::names(&self.home).unwrap_or_default();
        // load outside the lock: opening result files can take a moment
        let mut loaded = Vec::with_capacity(names.len());
        for name in &names {
            let (watch, config_error) = match Watch::load(&self.home, name) {
                Ok(w) => (Some(w), None),
                Err(e) => (None, Some(e.to_string())),
            };
            let history = history::last(&self.home.results_dir(name), HISTORY);
            let latest = latest_report(&self.home, name);
            loaded.push((name.clone(), watch, config_error, history, latest));
        }
        let current: BTreeMap<String, Option<PathBuf>> = self
            .read()
            .iter()
            .map(|(k, e)| (k.clone(), e.store_file.clone()))
            .collect();
        let mut opened = BTreeMap::new();
        for (name, .., latest) in &loaded {
            if let Some(p) = latest
                && current.get(name).cloned().flatten().as_ref() != Some(p)
                && let Ok(s) = filia_store::Store::open(p)
            {
                opened.insert(name.clone(), (p.clone(), Arc::new(Mutex::new(s))));
            }
        }
        let mut st = self.write();
        st.retain(|k, _| names.contains(k));
        for (name, watch, config_error, history, latest) in loaded {
            let e = st.entry(name.clone()).or_default();
            e.watch = watch;
            e.config_error = config_error;
            e.history = history;
            if let Some((p, s)) = opened.remove(&name) {
                e.store_file = Some(p);
                e.store = Some(s);
            } else if latest.is_none() {
                e.store_file = None;
                e.store = None;
            }
        }
    }

    /// The watch that is due first at `now`, if any.
    pub fn due(&self, now: i64) -> Option<String> {
        self.read()
            .iter()
            .filter_map(|(k, e)| Some((e.next_run()?, k)))
            .filter(|(t, _)| *t <= now)
            .min()
            .map(|(_, k)| k.clone())
    }

    /// Refreshes, then runs the scan that is due first (blocking).
    pub fn tick(&self, now: i64) -> Option<Run> {
        self.refresh();
        let name = self.due(now)?;
        self.run_now(&name).ok()
    }

    /// Scans one watch now (blocking) and makes its result available.
    pub fn run_now(&self, name: &str) -> Result<Run, Error> {
        let watch = Watch::load(&self.home, name)?;
        let info = Arc::new(Mutex::new(RunningInfo {
            started_unix: now_unix(),
            phase: "walk",
            ..RunningInfo::default()
        }));
        if let Some(e) = self.write().get_mut(name) {
            e.running = Some(Arc::clone(&info));
        }
        self.log(format!("{name}: scan started"));
        let res = run_watch(&self.home, &watch, &RunProgress(info));
        self.log(match &res {
            Ok(r) if r.ok => format!(
                "{name}: scan finished in {}s: {} files, {} read, {} reused{}{}",
                r.finished_unix - r.started_unix,
                r.files,
                human(r.bytes_read),
                r.reused_files,
                if r.errors > 0 {
                    format!("; !! {} could not be read", r.errors)
                } else {
                    String::new()
                },
                r.changes
                    .as_ref()
                    .map(|c| format!(
                        "; {} new, {} modified, {} moved, {} removed",
                        c.new, c.modified, c.moved, c.removed
                    ))
                    .unwrap_or_default()
            ),
            Ok(r) => format!("{name}: scan failed: {}", r.error.as_deref().unwrap_or("?")),
            Err(e) => format!("{name}: scan not started: {e}"),
        });
        if let Some(e) = self.write().get_mut(name) {
            e.running = None;
            e.start_error = res.as_ref().err().map(|e| e.to_string());
        }
        self.refresh();
        res
    }

    /// Runs due scans until `stop` is set; checks the configuration every `poll`.
    pub fn run_loop(&self, stop: &AtomicBool, poll: Duration) {
        while !stop.load(Ordering::Relaxed) {
            self.tick(now_unix());
            let mut waited = Duration::ZERO;
            while waited < poll && !stop.load(Ordering::Relaxed) {
                let step = Duration::from_millis(200).min(poll - waited);
                std::thread::sleep(step);
                waited += step;
            }
        }
    }

    pub fn status(&self) -> Status {
        let st = self.read();
        let watches = st
            .iter()
            .map(|(name, e)| WatchStatus {
                name: name.clone(),
                paths: e
                    .watch
                    .iter()
                    .flat_map(|w| &w.paths)
                    .map(|p| p.display().to_string())
                    .collect(),
                every: e.watch.as_ref().map(|w| w.every.to_string()),
                exclude: e
                    .watch
                    .as_ref()
                    .map(|w| w.exclude.clone())
                    .unwrap_or_default(),
                config_error: e.config_error.clone(),
                start_error: e.start_error.clone(),
                running: e
                    .running
                    .as_ref()
                    .map(|r| r.lock().unwrap_or_else(|p| p.into_inner()).clone()),
                next_run_unix: e.next_run().map(|t| t.max(0)),
                has_report: e.store.is_some(),
                report_file: e
                    .store_file
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned()),
                history: e.history.iter().rev().cloned().collect(),
            })
            .collect();
        Status {
            now_unix: now_unix(),
            home: self.home.root().display().to_string(),
            watches,
        }
    }
}

impl Reports for Manager {
    fn store(&self, name: Option<&str>) -> Option<SharedStore> {
        self.read().get(name?)?.store.clone()
    }

    fn status(&self) -> Option<serde_json::Value> {
        serde_json::to_value(Manager::status(self)).ok()
    }
}

fn human(b: u64) -> String {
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
