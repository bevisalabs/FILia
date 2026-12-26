//! The live progress page of `filia scan --serve`: the state of the running
//! scan (phases, counts, throughput, ETA) and what it found so far
//! (duplicates once the comparison is done, findings as they are found),
//! answered at `/api/live`. When the result file is written, the server
//! shows it like `filia serve` does.

use crate::server::{Error, SingleReport};
use filia_core::{Event, Finding, MatchKind, Phase, Progress, ScanReport, Severity};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Findings kept for the page (the most severe are kept when there are more).
const MAX_FINDINGS: usize = 500;
/// Duplicate groups shown while the scan runs.
const TOP_GROUPS: usize = 10;

const PHASES: [Phase; 5] = [
    Phase::Walk,
    Phase::Prefix,
    Phase::Full,
    Phase::FolderAnalysis,
    Phase::Inspect,
];

fn index(p: Phase) -> usize {
    match p {
        Phase::Walk => 0,
        Phase::Prefix => 1,
        Phase::Full => 2,
        Phase::FolderAnalysis => 3,
        Phase::Inspect => 4,
    }
}

fn key(p: Phase) -> &'static str {
    match p {
        Phase::Walk => "walk",
        Phase::Prefix => "prefix",
        Phase::Full => "full",
        Phase::FolderAnalysis => "folders",
        Phase::Inspect => "inspect",
    }
}

fn label(p: Phase) -> &'static str {
    match p {
        Phase::Walk => "Listing files",
        Phase::Prefix => "Hashing first bytes",
        Phase::Full => "Comparing candidates",
        Phase::FolderAnalysis => "Analyzing folders",
        Phase::Inspect => "Inspecting files",
    }
}

/// What the page knows about a scan before it starts.
#[derive(Debug, Clone, Default)]
pub struct LiveInfo {
    /// The result file that will be written.
    pub output: PathBuf,
    pub roots: Vec<PathBuf>,
    /// The inspection add-on runs (its phase is shown from the start).
    pub inspect: bool,
    /// Phase 5, the sandbox, runs after the static scan.
    pub sandbox: bool,
    /// Where the configuration comes from, for people.
    pub config: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct Step {
    started: Option<Instant>,
    finished: Option<Instant>,
    total: u64,
    total_bytes: u64,
    done: u64,
    bytes: u64,
}

impl Step {
    fn fraction(&self) -> Option<f64> {
        if self.finished.is_some() {
            Some(1.0)
        } else if self.total_bytes > 0 {
            Some((self.bytes as f64 / self.total_bytes as f64).min(1.0))
        } else if self.total > 0 {
            Some((self.done as f64 / self.total as f64).min(1.0))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Scanning,
    Sandbox,
    Writing,
    Done,
    Failed,
}

struct State {
    info: LiveInfo,
    started: Instant,
    started_unix_ms: i64,
    finished: Option<Instant>,
    steps: [Step; 5],
    stage: Stage,
    error: Option<String>,
    duplicates: Option<LiveDuplicates>,
    findings: Vec<LiveFinding>,
    findings_total: u64,
    /// high, medium, low, info
    by_severity: [u64; 4],
    sandbox: Option<LiveSandbox>,
    /// Phase 5 under way: files done, files selected.
    sandbox_progress: (u64, u64),
}

struct Inner {
    state: Mutex<State>,
    result: OnceLock<SingleReport>,
}

/// The running scan, shared by the scan (as its [`Progress`]) and the server.
#[derive(Clone)]
pub struct Live(Arc<Inner>);

/// One phase on the page.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LivePhase {
    /// `walk`, `prefix`, `full`, `folders`, `inspect`, `sandbox`.
    pub key: &'static str,
    pub label: &'static str,
    /// `pending`, `running`, `done`, `skipped`.
    pub state: &'static str,
    pub done: u64,
    pub total: u64,
    pub bytes: u64,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    /// From 0 to 1, when known.
    pub fraction: Option<f64>,
    /// Bytes per second when the phase reads data, else files per second.
    pub rate: Option<f64>,
    /// `B/s` or `files/s`.
    pub rate_unit: &'static str,
    pub eta_secs: Option<u64>,
    /// A note, e.g. why the sandbox did not run.
    pub note: Option<String>,
}

/// Duplicates found, known once the comparison is done.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LiveDuplicates {
    pub full_groups: u64,
    pub partial_groups: u64,
    pub hardlink_groups: u64,
    pub reclaimable_bytes: u64,
    pub folder_pairs: u64,
    /// The largest wins.
    pub top: Vec<LiveGroup>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LiveGroup {
    pub size: u64,
    pub copies: u64,
    pub reclaimable_bytes: u64,
    /// The first paths of the group.
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LiveFinding {
    pub path: String,
    pub rule: String,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct LiveFindings {
    pub total: u64,
    pub by_severity: SeverityCounts,
    /// The most severe first (at most 500).
    pub items: Vec<LiveFinding>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct SeverityCounts {
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub info: u64,
}

/// Phase 5 on the page.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LiveSandbox {
    /// `done`, `partial`, `not-run` or `failed` (as in the result).
    pub status: String,
    pub message: String,
    pub selected: u64,
}

/// The answer of `/api/live`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LiveStatus {
    /// `scanning`, `sandbox`, `writing`, `done` or `failed`.
    pub state: &'static str,
    pub error: Option<String>,
    pub started_unix_ms: i64,
    pub elapsed_ms: u64,
    pub output: String,
    pub roots: Vec<String>,
    pub config: String,
    /// The current step, from 1, of `steps`.
    pub step: usize,
    pub steps: usize,
    /// The whole scan, from 0 to 1.
    pub overall: f64,
    pub phases: Vec<LivePhase>,
    pub found_files: u64,
    pub found_bytes: u64,
    pub read_bytes: u64,
    pub inspected_files: u64,
    pub duplicates: Option<LiveDuplicates>,
    pub findings: LiveFindings,
    pub sandbox: Option<LiveSandbox>,
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn per_second(amount: u64, d: Duration) -> Option<f64> {
    let s = d.as_secs_f64();
    (s >= 0.5 && amount > 0).then_some(amount as f64 / s)
}

fn sev_rank(s: Severity) -> usize {
    match s {
        Severity::High => 0,
        Severity::Medium => 1,
        Severity::Low => 2,
        Severity::Info => 3,
    }
}

impl Live {
    pub fn new(info: LiveInfo) -> Self {
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Self(Arc::new(Inner {
            state: Mutex::new(State {
                info,
                started: Instant::now(),
                started_unix_ms,
                finished: None,
                steps: [Step::default(); 5],
                stage: Stage::Scanning,
                error: None,
                duplicates: None,
                findings: Vec::new(),
                findings_total: 0,
                by_severity: [0; 4],
                sandbox: None,
                sandbox_progress: (0, 0),
            }),
            result: OnceLock::new(),
        }))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The duplicates of the scan, once the comparison is done (before the
    /// inspection, if any).
    pub fn duplicates(&self, r: &ScanReport) {
        let mut full: Vec<_> = r.groups_of(MatchKind::Full).collect();
        full.sort_by(|a, b| {
            b.reclaimable_bytes
                .cmp(&a.reclaimable_bytes)
                .then(b.size.cmp(&a.size))
        });
        let top = full
            .iter()
            .take(TOP_GROUPS)
            .map(|g| LiveGroup {
                size: g.size.unwrap_or(0),
                copies: g.members.len() as u64,
                reclaimable_bytes: g.reclaimable_bytes,
                paths: g
                    .members
                    .iter()
                    .take(3)
                    .map(|&m| r.files[m].path.display().to_string())
                    .collect(),
            })
            .collect();
        let s = &r.stats;
        self.state().duplicates = Some(LiveDuplicates {
            full_groups: s.full_groups,
            partial_groups: s.partial_groups,
            hardlink_groups: s.hardlink_groups,
            reclaimable_bytes: s.reclaimable_bytes,
            folder_pairs: s.folder_pairs,
            top,
        });
    }

    /// Phase 5 starts.
    pub fn sandbox_started(&self) {
        self.state().stage = Stage::Sandbox;
    }

    /// Phase 5: `done` of `total` selected files are through the sandbox.
    pub fn sandbox_progress(&self, done: u64, total: u64) {
        self.state().sandbox_progress = (done, total);
    }

    /// Phase 5 is over.
    pub fn sandbox_finished(&self, status: &str, message: &str, selected: u64) {
        self.state().sandbox = Some(LiveSandbox {
            status: status.to_string(),
            message: message.to_string(),
            selected,
        });
    }

    /// The result file is being written.
    pub fn writing(&self) {
        self.state().stage = Stage::Writing;
    }

    /// The result is written: from now on the server shows it.
    pub fn finish(&self, result: &Path) -> Result<(), Error> {
        let report = SingleReport::open(result)?;
        let _ = self.0.result.set(report);
        let mut st = self.state();
        st.stage = Stage::Done;
        st.finished = Some(Instant::now());
        Ok(())
    }

    /// The scan failed.
    pub fn fail(&self, error: &str) {
        let mut st = self.state();
        st.stage = Stage::Failed;
        st.error = Some(error.to_string());
        st.finished = Some(Instant::now());
    }

    /// The written result, once there is one.
    pub fn result(&self) -> Option<&SingleReport> {
        self.0.result.get()
    }

    /// The state for the page.
    pub fn status(&self) -> LiveStatus {
        self.status_at(Instant::now())
    }

    fn status_at(&self, now: Instant) -> LiveStatus {
        let st = self.state();
        let now = st.finished.unwrap_or(now);
        let shown: Vec<Phase> = PHASES
            .into_iter()
            .filter(|&p| p != Phase::Inspect || st.info.inspect || st.steps[4].started.is_some())
            .collect();
        let current = shown
            .iter()
            .rposition(|&p| st.steps[index(p)].started.is_some());
        let mut phases: Vec<LivePhase> = shown
            .iter()
            .enumerate()
            .map(|(i, &p)| {
                let s = &st.steps[index(p)];
                let state = match (s.started, s.finished) {
                    (_, Some(_)) => "done",
                    (Some(_), None) if st.stage == Stage::Scanning => "running",
                    // the scan went on (or failed) without finishing it
                    (Some(_), None) => "done",
                    (None, _) if current.is_some_and(|c| c > i) || st.stage != Stage::Scanning => {
                        "skipped"
                    }
                    (None, _) => "pending",
                };
                let elapsed = s
                    .started
                    .map_or(Duration::ZERO, |t| s.finished.unwrap_or(now) - t);
                let (rate, unit, eta) = if s.total_bytes > 0
                    || matches!(p, Phase::Prefix | Phase::Full)
                {
                    let r = per_second(s.bytes, elapsed);
                    let eta = r
                        .filter(|_| s.total_bytes > 0 && state == "running")
                        .map(|r| (s.total_bytes.saturating_sub(s.bytes) as f64 / r).ceil() as u64);
                    (r, "B/s", eta)
                } else {
                    let r = per_second(s.done, elapsed);
                    let eta = r
                        .filter(|_| s.total > 0 && state == "running")
                        .map(|r| (s.total.saturating_sub(s.done) as f64 / r).ceil() as u64);
                    (r, "files/s", eta)
                };
                LivePhase {
                    key: key(p),
                    label: label(p),
                    state,
                    done: s.done,
                    total: s.total,
                    bytes: s.bytes,
                    total_bytes: s.total_bytes,
                    elapsed_ms: ms(elapsed),
                    fraction: if state == "done" {
                        Some(1.0)
                    } else {
                        s.fraction()
                    },
                    rate,
                    rate_unit: unit,
                    eta_secs: eta,
                    note: None,
                }
            })
            .collect();
        if st.info.sandbox {
            let (state, note) = match (&st.sandbox, st.stage) {
                (Some(s), _) => ("done", Some(s.message.clone())),
                (None, Stage::Sandbox) => ("running", None),
                (None, Stage::Writing | Stage::Done | Stage::Failed) => ("skipped", None),
                (None, Stage::Scanning) => ("pending", None),
            };
            phases.push(LivePhase {
                key: "sandbox",
                label: "Sandbox",
                state,
                done: st
                    .sandbox
                    .as_ref()
                    .map_or(st.sandbox_progress.0, |s| s.selected),
                total: if st.sandbox.is_none() {
                    st.sandbox_progress.1
                } else {
                    0
                },
                bytes: 0,
                total_bytes: 0,
                elapsed_ms: 0,
                fraction: match state {
                    "done" => Some(1.0),
                    "running" if st.sandbox_progress.1 > 0 => {
                        Some(st.sandbox_progress.0 as f64 / st.sandbox_progress.1 as f64)
                    }
                    _ => None,
                },
                rate: None,
                rate_unit: "files/s",
                eta_secs: None,
                note,
            });
        }
        let n = phases.len();
        let cur = phases
            .iter()
            .rposition(|p| p.state == "running" || p.state == "done");
        let overall = match st.stage {
            Stage::Done => 1.0,
            _ => cur.map_or(0.0, |c| {
                let p = &phases[c];
                let f = p.fraction.unwrap_or(0.0);
                (c as f64 + if p.state == "done" { 1.0 } else { f }) / n as f64
            }),
        }
        .min(1.0);
        let mut items = st.findings.clone();
        items.sort_by_key(|f| sev_rank(f.severity));
        LiveStatus {
            state: match st.stage {
                Stage::Scanning => "scanning",
                Stage::Sandbox => "sandbox",
                Stage::Writing => "writing",
                Stage::Done => "done",
                Stage::Failed => "failed",
            },
            error: st.error.clone(),
            started_unix_ms: st.started_unix_ms,
            elapsed_ms: ms(now - st.started),
            output: st.info.output.display().to_string(),
            roots: st
                .info
                .roots
                .iter()
                .map(|r| r.display().to_string())
                .collect(),
            config: st.info.config.clone(),
            step: cur.map_or(1, |c| (c + 1).min(n)),
            steps: n,
            overall,
            phases,
            found_files: st.steps[0].done,
            found_bytes: st.steps[0].bytes,
            read_bytes: st.steps[1].bytes + st.steps[2].bytes,
            inspected_files: st.steps[4].done,
            duplicates: st.duplicates.clone(),
            findings: LiveFindings {
                total: st.findings_total,
                by_severity: SeverityCounts {
                    high: st.by_severity[0],
                    medium: st.by_severity[1],
                    low: st.by_severity[2],
                    info: st.by_severity[3],
                },
                items,
            },
            sandbox: st.sandbox.clone(),
        }
    }
}

impl Progress for Live {
    fn event(&self, e: Event) {
        let now = Instant::now();
        let mut st = self.state();
        match e {
            Event::PhaseStarted {
                phase,
                total,
                total_bytes,
            } => {
                st.steps[index(phase)] = Step {
                    started: Some(now),
                    total,
                    total_bytes,
                    ..Step::default()
                };
            }
            Event::Advanced { phase, bytes } => {
                let s = &mut st.steps[index(phase)];
                s.done += 1;
                s.bytes += bytes;
            }
            Event::Read { phase, bytes } => st.steps[index(phase)].bytes += bytes,
            Event::PhaseFinished { phase } => st.steps[index(phase)].finished = Some(now),
        }
    }

    fn finding(&self, path: &Path, f: &Finding) {
        let mut st = self.state();
        st.findings_total += 1;
        st.by_severity[sev_rank(f.severity)] += 1;
        let item = LiveFinding {
            path: path.display().to_string(),
            rule: f.rule.clone(),
            severity: f.severity,
            detail: f.detail.clone(),
        };
        if st.findings.len() < MAX_FINDINGS {
            st.findings.push(item);
        } else if let Some(i) = st
            .findings
            .iter()
            .rposition(|x| sev_rank(x.severity) > sev_rank(f.severity))
        {
            // full: a more severe finding replaces a less severe one
            st.findings[i] = item;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    #[test]
    fn phases_rates_and_eta() {
        let live = Live::new(LiveInfo {
            inspect: true,
            ..LiveInfo::default()
        });
        let t0 = live.state().started;
        {
            let mut st = live.state();
            st.steps[0] = Step {
                started: Some(t0),
                finished: Some(at(t0, 1000)),
                done: 4,
                bytes: 4000,
                ..Step::default()
            };
            st.steps[1] = Step {
                started: Some(at(t0, 1000)),
                total: 4,
                total_bytes: 4000,
                done: 1,
                bytes: 1000,
                ..Step::default()
            };
        }
        let s = live.status_at(at(t0, 3000));
        assert_eq!(s.state, "scanning");
        assert_eq!((s.step, s.steps), (2, 5));
        let keys: Vec<_> = s.phases.iter().map(|p| (p.key, p.state)).collect();
        assert_eq!(
            keys,
            [
                ("walk", "done"),
                ("prefix", "running"),
                ("full", "pending"),
                ("folders", "pending"),
                ("inspect", "pending")
            ]
        );
        let p = &s.phases[1];
        assert_eq!(p.fraction, Some(0.25));
        assert_eq!(p.rate, Some(500.0));
        assert_eq!(p.rate_unit, "B/s");
        assert_eq!(p.eta_secs, Some(6));
        assert!((s.overall - 0.25).abs() < 1e-9, "{}", s.overall);
        assert_eq!(
            (s.found_files, s.found_bytes, s.read_bytes),
            (4, 4000, 1000)
        );
    }

    #[test]
    fn findings_are_counted_and_the_most_severe_kept() {
        let live = Live::new(LiveInfo::default());
        let f = |sev| Finding {
            file: 0,
            rule: "FM-001".into(),
            severity: sev,
            detail: "d".into(),
            offset: None,
            evidence: None,
        };
        for _ in 0..MAX_FINDINGS {
            live.finding(Path::new("/x/low"), &f(Severity::Low));
        }
        live.finding(Path::new("/x/high"), &f(Severity::High));
        live.finding(Path::new("/x/info"), &f(Severity::Info));
        let s = live.status();
        assert_eq!(s.findings.total, MAX_FINDINGS as u64 + 2);
        assert_eq!(s.findings.by_severity.high, 1);
        assert_eq!(s.findings.by_severity.info, 1);
        assert_eq!(s.findings.items.len(), MAX_FINDINGS);
        assert_eq!(s.findings.items[0].path, "/x/high");
    }

    #[test]
    fn sandbox_and_end_states() {
        let live = Live::new(LiveInfo {
            sandbox: true,
            ..LiveInfo::default()
        });
        let s = live.status();
        assert_eq!(s.phases.last().unwrap().key, "sandbox");
        assert_eq!(s.phases.last().unwrap().state, "pending");
        live.sandbox_started();
        assert_eq!(live.status().state, "sandbox");
        live.sandbox_finished("not-available", "nothing was opened", 3);
        live.writing();
        let s = live.status();
        assert_eq!(s.state, "writing");
        let sb = s.phases.last().unwrap();
        assert_eq!((sb.state, sb.done), ("done", 3));
        assert_eq!(sb.note.as_deref(), Some("nothing was opened"));
        live.fail("disk full");
        let s = live.status();
        assert_eq!(s.state, "failed");
        assert_eq!(s.error.as_deref(), Some("disk full"));
        assert!(live.result().is_none());
    }
}
