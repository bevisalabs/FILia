//! FILia core: finds duplicate files and compares the folders that contain them.
//!
//! The pipeline (see `docs/ARCHITECTURE.md`):
//! 1. walk the roots and collect metadata (no content reads),
//! 2. hash the first `prefix_size` bytes (default 50 KiB) of every file
//!    (no size pre-filter, so truncated copies are found too),
//! 3. fully compare all files whose prefixes match: one pass per file, continuing
//!    the prefix hash state, with intermediate digests at the sizes of the other
//!    group members, which proves whether a shorter file is a truncated copy,
//! 4. compare folders containing duplicates and suggest which one to keep.
//!
//! The scan is read-only: files are opened for reading and never modified.
//!
//! This crate knows nothing about terminals, databases or HTTP.

pub mod check;
pub mod error;
pub mod exclude;
pub mod folder;
pub mod hash;
pub mod model;
pub mod progress;
mod scan;
mod util;
pub mod walk;

pub use check::{CheckSummary, EngineCounts, EngineRow, EngineState, Upload};
pub use error::{Error, Result};
pub use folder::{DefaultScorer, FolderScorer, Suggestion};
pub use hash::{ContentHasher, Digest, Md5Hasher};
pub use model::*;
pub use progress::{Event, NoProgress, Phase, Progress};
pub use scan::{
    DEFAULT_PREFIX_SIZE, MAX_PREFIX_SIZE, ScanOptions, rescan, rescan_with, scan, scan_with,
};

/// FILia's version: the release pipeline sets `FILIA_VERSION` for pre-releases
/// (e.g. `0.1.2-rc-anomaly-scan`); otherwise the crate version.
pub const VERSION: &str = match option_env!("FILIA_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};
