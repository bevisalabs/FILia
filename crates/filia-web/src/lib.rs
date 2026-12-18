//! Read-only presentation of a FILia result file.
//!
//! * [`server`]: a local HTTP server (axum) answering the UI's queries from the
//!   SQLite result file. Loopback only, session token, Host check, strict CSP.
//! * [`live`]: the live progress page of `filia scan --serve`, then its result.
//! * [`export`]: a single self-contained HTML file (UI + data), for offline
//!   viewing from `file://` without any server.
//!
//! The UI is built once from `ui/` into one `index.html` (JS and CSS inlined)
//! and embedded into the binary, so nothing is loaded from the network.

pub mod check;
pub mod evidence;
pub mod export;
pub mod hexdiff;
pub mod live;
mod page;
pub mod server;

pub use check::{CheckHost, CheckJob, CheckLive, CheckSetup, Checker, Checks, HostEngine};
pub use export::export_html;
pub use live::{Live, LiveInfo, LiveStatus};
pub use server::{ServeOptions, Server, SharedStore, SingleReport, random_token};
