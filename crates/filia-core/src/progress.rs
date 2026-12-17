//! Progress reporting, independent of any front-end.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Listing files and reading metadata.
    Walk,
    /// Hashing the first `prefix_size` bytes of every file.
    Prefix,
    /// Full comparison of files whose prefixes match.
    Full,
    FolderAnalysis,
    /// The optional inspection add-on: looking for anomalies in photos, videos, PDFs and archives.
    Inspect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `total` items / `total_bytes` bytes expected (0 if unknown, e.g. while walking).
    PhaseStarted {
        phase: Phase,
        total: u64,
        total_bytes: u64,
    },
    /// One item finished; `bytes` were read for it. Sent from worker threads.
    /// While walking nothing is read: `bytes` is then the size of the file found.
    Advanced {
        phase: Phase,
        bytes: u64,
    },
    /// Bytes read of an item that is not finished yet (large files, while
    /// they are read). Its `Advanced` then carries only the rest, so the
    /// bytes of all events add up to what was read.
    Read {
        phase: Phase,
        bytes: u64,
    },
    PhaseFinished {
        phase: Phase,
    },
}

/// Receives events from worker threads; implementations must be cheap.
pub trait Progress: Sync {
    fn event(&self, _event: Event) {}
    /// The inspection found something in the file at `path` (sent from worker
    /// threads as it is found, also for findings reused from the previous
    /// scan), for front-ends that show findings while the scan runs.
    fn finding(&self, _path: &std::path::Path, _finding: &crate::model::Finding) {}
}

/// Discards all events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoProgress;
impl Progress for NoProgress {}
