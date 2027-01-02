//! The `.filia` result file: a single SQLite database.
//!
//! * [`write_report`] stores a [`ScanReport`] atomically (temp file + rename).
//! * [`Store`] opens a result file **read-only** and answers the paged queries
//!   of the web UI ([`view`] types), or loads the complete report back.
//! * [`update_sandbox`] adds the background Android phase's findings to a written result in
//!   place (one transaction per file).
//!
//! Paths are stored twice: as raw bytes (exact, also for non-UTF-8 names) and
//! as display text (lossy UTF-8) for searching and showing.

mod error;
mod paths;
mod read;
mod schema;
pub mod view;
pub(crate) mod write;

pub use error::{Error, Result};
pub use read::Store;
pub use schema::SCHEMA_VERSION;
pub use write::{SandboxUpdate, update_sandbox, write_report};
