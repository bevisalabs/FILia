//! Terminal progress bars driven by core progress events.

use filia_core::{Event, Phase, Progress};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use std::sync::Mutex;
use std::time::Duration;

pub struct Bars {
    current: Mutex<Option<ProgressBar>>,
    hidden: bool,
}

impl Bars {
    pub fn new(quiet: bool) -> Self {
        // also hidden automatically when stderr is not a terminal
        Self {
            current: Mutex::new(None),
            hidden: quiet,
        }
    }

    pub fn finish(&self) {
        if let Some(b) = self.current.lock().unwrap().take() {
            b.finish_and_clear();
        }
    }

    fn start(&self, phase: Phase, total: u64, total_bytes: u64) {
        self.finish();
        let label = match phase {
            Phase::Walk => "Listing files",
            Phase::Prefix => "Hashing first bytes",
            Phase::Full => "Comparing candidates",
            Phase::FolderAnalysis => "Analyzing folders",
            Phase::Inspect => "Inspecting photos and videos",
        };
        let bar = if total_bytes > 0 {
            let b = ProgressBar::new(total_bytes);
            b.set_style(
                ProgressStyle::with_template(
                    "{msg:22} [{bar:30}] {bytes}/{total_bytes} {binary_bytes_per_sec} ETA {eta}",
                )
                .unwrap()
                .progress_chars("=> "),
            );
            b.set_message(format!("{label} ({total} files)"));
            b
        } else {
            let b = ProgressBar::new_spinner();
            b.set_style(ProgressStyle::with_template("{spinner} {msg} {pos} files").unwrap());
            b.set_message(label);
            b.enable_steady_tick(Duration::from_millis(120));
            b
        };
        if self.hidden {
            bar.set_draw_target(ProgressDrawTarget::hidden());
        }
        *self.current.lock().unwrap() = Some(bar);
    }
}

impl Progress for Bars {
    fn event(&self, e: Event) {
        match e {
            Event::PhaseStarted {
                phase,
                total,
                total_bytes,
            } => self.start(phase, total, total_bytes),
            Event::Advanced { bytes, .. } => {
                if let Some(b) = self.current.lock().unwrap().as_ref() {
                    b.inc(if b.length().is_some() { bytes } else { 1 });
                }
            }
            Event::PhaseFinished { .. } => {}
        }
    }
}
