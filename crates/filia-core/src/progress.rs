//! Progress reporting, independent of any front-end.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Walk,
    Prefix,
    Full,
    FolderExpansion,
    FolderAnalysis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    PhaseStarted {
        phase: Phase,
        total: u64,
    },
    /// Emitted from worker threads; `done` counts items finished in the phase.
    Advanced {
        phase: Phase,
        done: u64,
    },
    PhaseFinished {
        phase: Phase,
    },
}

pub trait Progress: Sync {
    fn event(&self, _event: Event) {}
}

/// Discards all events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoProgress;
impl Progress for NoProgress {}
