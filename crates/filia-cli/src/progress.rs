//! The scan's progress in the terminal: one status block that stays in place
//! for the whole scan, with a line per step, the running totals and the
//! overall progress. It is drawn on stderr, and only when stderr is a terminal.
//!
//! ```text
//!  Scan · step 2 of 4 ███████████▍░░░░░░░░░░░░░░░░░░   38%               0:05
//!  ✔ Listing files           85,692 files · 4.9 GiB                      0:00
//!  ⠦ Hashing first bytes     ███████████████▋░░░░░░░░░░░░░░   52%        0:04
//!                            56,290 / 85,184 files · ETA 0:05 · 362.4 / 697.6 MiB · 76.6 MiB/s
//!  · Comparing candidates
//!  · Analyzing folders
//!    Found 85,692 files (4.9 GiB) · read 362.4 MiB
//! ```

use filia_core::{Event, Phase, Progress};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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

fn label(p: Phase) -> &'static str {
    match p {
        Phase::Walk => "Listing files",
        Phase::Prefix => "Hashing first bytes",
        Phase::Full => "Comparing candidates",
        Phase::FolderAnalysis => "Analyzing folders",
        Phase::Inspect => "Inspecting media",
    }
}

const LABEL_WIDTH: usize = 22;
/// Bars are this wide, or narrower on a narrow terminal.
const BAR_WIDTH: usize = 30;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// What is known about one step.
#[derive(Debug, Clone, Copy, Default)]
struct Step {
    started: Option<Instant>,
    finished: Option<Instant>,
    /// Items and bytes expected (0 if unknown).
    total: u64,
    total_bytes: u64,
    /// Items done and bytes read (while listing: the size of the files found).
    done: u64,
    bytes: u64,
}

impl Step {
    /// How far the step is, from 0 to 1, if that is known.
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

#[derive(Debug, Clone)]
struct State {
    started: Instant,
    steps: [Step; 5],
    /// Whether the inspection add-on runs, so its step is shown from the start.
    inspect: bool,
}

impl State {
    fn new(inspect: bool, now: Instant) -> Self {
        Self {
            started: now,
            steps: [Step::default(); 5],
            inspect,
        }
    }

    fn shown(&self) -> impl Iterator<Item = Phase> + '_ {
        PHASES
            .into_iter()
            .filter(|&p| p != Phase::Inspect || self.inspect || self.steps[4].started.is_some())
    }

    fn event(&mut self, e: Event, now: Instant) {
        match e {
            Event::PhaseStarted {
                phase,
                total,
                total_bytes,
            } => {
                self.steps[index(phase)] = Step {
                    started: Some(now),
                    total,
                    total_bytes,
                    ..Step::default()
                };
            }
            Event::Advanced { phase, bytes } => {
                let s = &mut self.steps[index(phase)];
                s.done += 1;
                s.bytes += bytes;
            }
            Event::Read { phase, bytes } => self.steps[index(phase)].bytes += bytes,
            Event::PhaseFinished { phase } => self.steps[index(phase)].finished = Some(now),
        }
    }
}

/// Colors for a terminal; empty when colors are off.
#[derive(Clone, Copy)]
struct Paint(bool);

impl Paint {
    fn wrap(self, code: &str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn dim(self, t: &str) -> String {
        self.wrap("2", t)
    }
    fn bold(self, t: &str) -> String {
        self.wrap("1", t)
    }
    fn green(self, t: &str) -> String {
        self.wrap("32", t)
    }
    fn cyan(self, t: &str) -> String {
        self.wrap("36", t)
    }
}

fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn clock(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

/// A bar of `width` cells, with eighth blocks for a smooth edge.
fn bar(fraction: f64, width: usize, paint: Paint) -> String {
    const PARTS: [char; 8] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉'];
    let eighths = (fraction.clamp(0.0, 1.0) * (width * 8) as f64).round() as usize;
    let (full, part) = (eighths / 8, eighths % 8);
    let mut done = "█".repeat(full);
    let mut rest = width - full;
    if part > 0 && rest > 0 {
        done.push(PARTS[part]);
        rest -= 1;
    }
    format!("{}{}", paint.cyan(&done), paint.dim(&"░".repeat(rest)))
}

/// Joins the parts with " · ", leaving out the last ones that do not fit.
fn fit(lead: &str, parts: &[String], width: usize) -> String {
    let mut line = lead.to_string();
    for (i, p) in parts.iter().enumerate() {
        let sep = if i == 0 { "" } else { " · " };
        if console::measure_text_width(&line) + sep.len() + console::measure_text_width(p) > width
            && i > 0
        {
            break;
        }
        line.push_str(sep);
        line.push_str(p);
    }
    console::truncate_str(&line, width, "…").into_owned()
}

/// Puts `right` at the end of a `width` wide line that starts with `left`.
fn right_align(left: &str, right: &str, width: usize) -> String {
    let used = console::measure_text_width(left) + console::measure_text_width(right);
    if used + 1 > width {
        return console::truncate_str(left, width, "…").into_owned();
    }
    format!("{left}{}{right}", " ".repeat(width - used))
}

/// "2.1 / 5.0 GiB", with the unit once when both use the same one.
fn of(done: u64, total: u64) -> String {
    let (a, b) = (crate::human(done), crate::human(total));
    match (a.split_once(' '), b.split_once(' ')) {
        (Some((n, u)), Some((_, v))) if u == v => format!("{n} / {b}"),
        _ => format!("{a} / {b}"),
    }
}

fn per_second(amount: u64, d: Duration) -> Option<f64> {
    let s = d.as_secs_f64();
    (s >= 0.5 && amount > 0).then_some(amount as f64 / s)
}

/// The status block, one string per line.
fn render(st: &State, now: Instant, width: usize, paint: Paint) -> Vec<String> {
    let width = width.clamp(40, 120);
    let bar_width = width.saturating_sub(42).clamp(8, BAR_WIDTH);
    let shown: Vec<Phase> = st.shown().collect();
    let n = shown.len();
    // the step under way: the last one started (a step that never starts is skipped)
    let current = shown
        .iter()
        .rposition(|&p| st.steps[index(p)].started.is_some());
    let all_done =
        current.is_some_and(|c| c == n - 1 && st.steps[index(shown[c])].finished.is_some());
    let mut lines = Vec::with_capacity(n + 3);

    // header: overall progress, as steps done plus the share of the current one
    let overall = match current {
        None => 0.0,
        Some(c) => {
            let s = &st.steps[index(shown[c])];
            (c as f64 + s.fraction().unwrap_or(0.0)) / n as f64
        }
    };
    let step = current.map_or(1, |c| c + 1);
    let title = if all_done {
        format!("Scan · done in {n} steps")
    } else {
        format!("Scan · step {step} of {n}")
    };
    let head = format!(
        " {} {} {:>4.0}%",
        paint.bold(&title),
        bar(overall, bar_width, paint),
        overall * 100.0
    );
    lines.push(right_align(
        &head,
        &format!("{} ", clock(now - st.started)),
        width,
    ));

    let tick = ((now - st.started).as_millis() / 100) as usize;
    let pad = " ".repeat(LABEL_WIDTH + 5);
    for (i, &p) in shown.iter().enumerate() {
        let s = &st.steps[index(p)];
        let name = format!("{:<LABEL_WIDTH$}", label(p));
        let Some(started) = s.started else {
            let mark = if current.is_some_and(|c| c > i) {
                "–"
            } else {
                "·"
            };
            let note = if current.is_some_and(|c| c > i) {
                "skipped"
            } else {
                ""
            };
            lines.push(
                paint
                    .dim(&format!(" {mark} {name}  {note}"))
                    .trim_end()
                    .to_string(),
            );
            continue;
        };
        let elapsed = s.finished.unwrap_or(now) - started;
        if s.finished.is_some() {
            let what = match p {
                Phase::Walk => format!("{} files · {}", count(s.done), crate::human(s.bytes)),
                Phase::Prefix | Phase::Full => {
                    format!("{} files · read {}", count(s.done), crate::human(s.bytes))
                }
                Phase::FolderAnalysis => String::new(),
                Phase::Inspect => format!("{} files checked", count(s.done)),
            };
            let left = format!(" {} {name}  {what}", paint.green("✔"));
            lines.push(right_align(&left, &format!("{} ", clock(elapsed)), width));
            continue;
        }
        let spin = paint.cyan(&SPINNER[tick % SPINNER.len()].to_string());
        match s.fraction() {
            // a step without a known end: a spinner and a running count
            None => {
                let mut parts = Vec::new();
                if p == Phase::Walk {
                    parts.push(format!("{} files", count(s.done)));
                    parts.push(crate::human(s.bytes));
                    if let Some(r) = per_second(s.done, elapsed) {
                        parts.push(format!("{} files/s", count(r as u64)));
                    }
                }
                let left = fit(
                    &format!(" {spin} {}  ", paint.bold(&name)),
                    &parts,
                    width - 8,
                );
                lines.push(right_align(&left, &format!("{} ", clock(elapsed)), width));
            }
            Some(f) => {
                let left = format!(
                    " {spin} {}  {} {:>4.0}%",
                    paint.bold(&name),
                    bar(f, bar_width, paint),
                    f * 100.0
                );
                lines.push(right_align(&left, &format!("{} ", clock(elapsed)), width));
                let mut parts = vec![if s.total > 0 {
                    format!("{} / {} files", count(s.done), count(s.total))
                } else {
                    format!("{} files", count(s.done))
                }];
                // the ETA right after the counts: on a narrow terminal the
                // last parts are left out
                let mut more = Vec::new();
                let eta = if s.total_bytes > 0 {
                    more.push(of(s.bytes, s.total_bytes));
                    per_second(s.bytes, elapsed).map(|r| {
                        more.push(format!("{}/s", crate::human(r as u64)));
                        s.total_bytes.saturating_sub(s.bytes) as f64 / r
                    })
                } else {
                    per_second(s.done, elapsed).map(|r| {
                        more.push(format!("{} files/s", count(r as u64)));
                        s.total.saturating_sub(s.done) as f64 / r
                    })
                };
                if let Some(eta) = eta {
                    parts.push(format!(
                        "ETA {}",
                        clock(Duration::from_secs_f64(eta.ceil()))
                    ));
                }
                parts.extend(more);
                lines.push(paint.dim(&fit(&pad, &parts, width)));
            }
        }
    }

    // running totals
    let walk = &st.steps[0];
    if walk.started.is_some() {
        let mut parts = vec![format!(
            "Found {} files ({})",
            count(walk.done),
            crate::human(walk.bytes)
        )];
        let full = &st.steps[2];
        if full.started.is_some() {
            parts.push(format!("{} to compare in full", count(full.total)));
        }
        let read = st.steps[1].bytes + full.bytes;
        if read > 0 {
            parts.push(format!("read {}", crate::human(read)));
        }
        let inspect = &st.steps[4];
        if inspect.started.is_some() {
            parts.push(format!("{} files checked", count(inspect.done)));
        }
        lines.push(paint.dim(&fit("   ", &parts, width)));
    }
    lines
}

/// Draws the status block while a scan runs.
pub struct Bars {
    state: Arc<Mutex<State>>,
    bar: ProgressBar,
    stop: Arc<AtomicBool>,
    ticker: Mutex<Option<JoinHandle<()>>>,
}

impl Bars {
    /// `inspect`: the inspection add-on runs after the scan.
    pub fn new(quiet: bool, inspect: bool) -> Self {
        let state = Arc::new(Mutex::new(State::new(inspect, Instant::now())));
        // hidden automatically when stderr is not a terminal
        let target = if quiet {
            ProgressDrawTarget::hidden()
        } else {
            ProgressDrawTarget::stderr()
        };
        let bar = ProgressBar::with_draw_target(None, target);
        bar.set_style(ProgressStyle::with_template("{msg}").expect("valid template"));
        let stop = Arc::new(AtomicBool::new(false));
        let ticker = (!bar.is_hidden()).then(|| {
            let (state, bar, stop) = (state.clone(), bar.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    draw(&state, &bar);
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
        });
        Self {
            state,
            bar,
            stop,
            ticker: Mutex::new(ticker),
        }
    }

    fn stop_ticker(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.ticker.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = t.join();
        }
    }

    /// Stops drawing and leaves the last state of the block on the screen.
    pub fn finish(&self) {
        self.stop_ticker();
        if !self.bar.is_finished() {
            draw(&self.state, &self.bar);
            self.bar.finish();
        }
    }
}

impl Drop for Bars {
    fn drop(&mut self) {
        // a scan that failed: the error is printed below, without the block
        self.stop_ticker();
        if !self.bar.is_finished() {
            self.bar.finish_and_clear();
        }
    }
}

fn draw(state: &Mutex<State>, bar: &ProgressBar) {
    let st = state.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let term = console::Term::stderr();
    let width = term.size_checked().map_or(80, |(_, w)| w as usize);
    let paint = Paint(console::colors_enabled_stderr());
    bar.set_message(render(&st, Instant::now(), width, paint).join("\n"));
}

impl Progress for Bars {
    fn event(&self, e: Event) {
        let now = Instant::now();
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .event(e, now);
    }
}

/// The progress of phase 5 (the sandbox), after the block of the static scan.
pub struct SandboxBar(ProgressBar);

impl SandboxBar {
    pub fn new(quiet: bool) -> Self {
        let target = if quiet {
            ProgressDrawTarget::hidden()
        } else {
            ProgressDrawTarget::stderr()
        };
        let bar = ProgressBar::with_draw_target(None, target);
        bar.set_style(
            ProgressStyle::with_template("Sandbox (phase 5): {pos}/{len} files  {elapsed}")
                .expect("valid template"),
        );
        bar.enable_steady_tick(Duration::from_millis(500));
        Self(bar)
    }

    pub fn set(&self, done: u64, total: u64) {
        self.0.set_length(total);
        self.0.set_position(done);
    }

    pub fn finish(&self) {
        self.0.finish_and_clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    fn started(st: &mut State, t0: Instant, ms: u64, phase: Phase, total: u64, bytes: u64) {
        st.event(
            Event::PhaseStarted {
                phase,
                total,
                total_bytes: bytes,
            },
            at(t0, ms),
        );
    }

    fn advance(st: &mut State, t0: Instant, ms: u64, phase: Phase, n: u64, bytes: u64) {
        for _ in 0..n {
            st.event(Event::Advanced { phase, bytes }, at(t0, ms));
        }
    }

    fn finished(st: &mut State, t0: Instant, ms: u64, phase: Phase) {
        st.event(Event::PhaseFinished { phase }, at(t0, ms));
    }

    #[test]
    fn counts_and_clock() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1000), "1,000");
        assert_eq!(count(184_302), "184,302");
        assert_eq!(count(12_345_678), "12,345,678");
        assert_eq!(clock(Duration::from_secs(5)), "0:05");
        assert_eq!(clock(Duration::from_secs(102)), "1:42");
        assert_eq!(clock(Duration::from_secs(3723)), "1:02:03");
        assert_eq!(of(3 << 29, 5 << 30), "1.5 / 5.0 GiB");
        assert_eq!(of(1000, 4000), "1000 B / 3.9 KiB");
    }

    #[test]
    fn listing_shows_running_totals() {
        let t0 = Instant::now();
        let mut st = State::new(false, t0);
        started(&mut st, t0, 0, Phase::Walk, 0, 0);
        advance(&mut st, t0, 500, Phase::Walk, 1200, 1 << 20);
        let lines = render(&st, at(t0, 2000), 80, Paint(false));
        assert!(lines[0].contains("Scan · step 1 of 4"), "{lines:#?}");
        assert!(lines[1].contains("Listing files"), "{lines:#?}");
        assert!(
            lines[1].contains("1,200 files · 1.2 GiB · 600 files/s"),
            "{lines:#?}"
        );
        assert!(lines[2].trim_start().starts_with("· Hashing first bytes"));
        assert!(
            lines[5].contains("Found 1,200 files (1.2 GiB)"),
            "{lines:#?}"
        );
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn hashing_shows_bar_rate_and_eta() {
        let t0 = Instant::now();
        let mut st = State::new(false, t0);
        started(&mut st, t0, 0, Phase::Walk, 0, 0);
        advance(&mut st, t0, 0, Phase::Walk, 4, 1000);
        finished(&mut st, t0, 1000, Phase::Walk);
        started(&mut st, t0, 1000, Phase::Prefix, 4, 4000);
        advance(&mut st, t0, 2000, Phase::Prefix, 1, 1000);
        let lines = render(&st, at(t0, 3000), 100, Paint(false));
        assert!(lines[0].contains("step 2 of 4"), "{lines:#?}");
        // one finished step plus a quarter of the second, of four
        assert!(lines[0].contains(" 31%"), "{lines:#?}");
        assert!(lines[0].ends_with("0:03 "), "{lines:#?}");
        assert!(lines[1].starts_with(" ✔ Listing files"), "{lines:#?}");
        assert!(lines[1].contains("4 files · 3.9 KiB"), "{lines:#?}");
        assert!(lines[2].contains("Hashing first bytes"), "{lines:#?}");
        assert!(lines[2].contains(" 25%"), "{lines:#?}");
        assert!(
            lines[3].contains("1 / 4 files · ETA 0:06 · 1000 B / 3.9 KiB · 500 B/s"),
            "{lines:#?}"
        );
        for l in &lines {
            assert!(console::measure_text_width(l) <= 100, "{l}");
        }
    }

    #[test]
    fn narrow_terminal_drops_details_that_do_not_fit() {
        let t0 = Instant::now();
        let mut st = State::new(true, t0);
        started(&mut st, t0, 0, Phase::Walk, 0, 0);
        finished(&mut st, t0, 0, Phase::Walk);
        started(&mut st, t0, 0, Phase::Prefix, 100_000, 1 << 40);
        advance(&mut st, t0, 1000, Phase::Prefix, 10, 1 << 30);
        let lines = render(&st, at(t0, 4000), 60, Paint(true));
        for l in &lines {
            assert!(console::measure_text_width(l) <= 60, "{l:?}");
        }
        assert!(lines[0].contains("step 2 of 5"), "{lines:#?}");
        // the bars shrink so the times still fit
        assert!(lines[0].ends_with("0:04 "), "{lines:#?}");
        assert!(lines[2].ends_with("0:04 "), "{lines:#?}");
    }

    #[test]
    fn done_and_skipped_steps() {
        let t0 = Instant::now();
        let mut st = State::new(false, t0);
        for (i, p) in [Phase::Walk, Phase::Prefix, Phase::FolderAnalysis]
            .into_iter()
            .enumerate()
        {
            started(&mut st, t0, i as u64 * 1000, p, 0, 0);
            finished(&mut st, t0, i as u64 * 1000 + 500, p);
        }
        let lines = render(&st, at(t0, 9000), 80, Paint(false));
        assert!(lines[0].contains("Scan · done in 4 steps"), "{lines:#?}");
        assert!(lines[0].contains("100%"), "{lines:#?}");
        assert!(
            lines[3].starts_with(" – Comparing candidates"),
            "{lines:#?}"
        );
        assert!(lines[3].ends_with("skipped"), "{lines:#?}");
        assert!(lines[4].starts_with(" ✔ Analyzing folders"), "{lines:#?}");
    }
}
