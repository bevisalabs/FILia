//! FILia core: finds duplicate files and compares the folders that contain them.
//!
//! The pipeline (see `docs/ARCHITECTURE.md`):
//! 1. walk the roots and collect metadata (no content reads),
//! 2. hash the first `prefix_size` bytes (default 50 KiB) of every candidate,
//! 3. hash the full content only for prefix collisions of equal size,
//!    continuing the prefix hash state so no byte is read twice,
//! 4. compare folders containing duplicates and suggest which one to keep.
//!
//! This crate knows nothing about terminals, databases or HTTP.

pub mod error;
pub mod folder;
pub mod hash;
pub mod model;
pub mod progress;
mod scan;
mod util;
pub mod walk;

pub use error::{Error, Result};
pub use folder::{DefaultScorer, FolderScorer, Suggestion};
pub use hash::{ContentHasher, Digest, Md5Hasher};
pub use model::*;
pub use progress::{Event, NoProgress, Phase, Progress};
pub use scan::{DEFAULT_PREFIX_SIZE, ScanOptions, scan, scan_with};
