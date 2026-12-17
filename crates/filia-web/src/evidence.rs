//! The bytes behind a finding of the inspection add-on: what the rule saw
//! (stored in the result at scan time) and, read live and bounded, the file
//! around that place as it is on disk now.

use crate::hexdiff::HexSide;
use filia_core::Evidence;
use filia_store::view::FindingRow;
use serde::{Deserialize, Serialize};

/// Bytes of the file shown around the evidence: default and maximum.
pub const WINDOW: u64 = 512;
pub const MAX_WINDOW: u64 = 4096;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EvidenceQuery {
    /// Show the file from this offset instead of around the evidence.
    pub at: Option<u64>,
    /// Window length in bytes (default 512, at most 4096).
    pub len: Option<u64>,
}

/// The stored evidence, as sent to the UI.
#[derive(Debug, Clone, Serialize)]
pub struct StoredBytes {
    pub location: String,
    /// File offset of the first byte, if the bytes are a copy of the file.
    pub offset: Option<u64>,
    pub hex: String,
    /// The matched part: `start..start + len` of the bytes.
    pub start: u32,
    pub len: u32,
}

impl From<&Evidence> for StoredBytes {
    fn from(e: &Evidence) -> Self {
        Self {
            location: e.location.clone(),
            offset: e.offset,
            hex: e.hex(),
            start: e.start,
            len: e.len,
        }
    }
}

/// Bytes of the file as it is now.
#[derive(Debug, Clone, Serialize)]
pub struct FileWindow {
    pub start: u64,
    pub len: u64,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingEvidence {
    pub finding: FindingRow,
    /// What the rule saw at scan time (`None`: the finding has no bytes, or
    /// the result was written by an older FILia).
    pub evidence: Option<StoredBytes>,
    /// The file now; `None` with `file_error` if it cannot be read.
    pub file: Option<HexSide>,
    pub file_error: Option<String>,
    /// The file around the evidence (or at `at`); `None` if the finding has no
    /// place in the file (e.g. its name) and no `at` was asked for.
    pub window: Option<FileWindow>,
    /// The file range of the match, if known: highlight it in `window`.
    pub mark: Option<(u64, u64)>,
}

/// Where the match is in the file: `(offset, len)`.
pub fn mark(f: &FindingRow, e: Option<&Evidence>) -> Option<(u64, u64)> {
    match e {
        Some(Evidence {
            offset: Some(o),
            start,
            len,
            ..
        }) => Some((o + u64::from(*start), u64::from(*len).max(1))),
        _ => f.offset.map(|o| (o, 1)),
    }
}

/// The window start for a mark at `o`: a few rows before it.
pub fn window_start(o: u64) -> u64 {
    o.saturating_sub(64) / 16 * 16
}
