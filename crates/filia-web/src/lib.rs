//! Read-only presentation of a FILia result file.
//!
//! * [`server`]: a local HTTP server (axum) answering the UI's queries from the
//!   SQLite result file. Loopback only, session token, Host check, strict CSP.
//! * [`export`]: a single self-contained HTML file (UI + data), for offline
//!   viewing from `file://` without any server.
//!
//! The UI is built once from `ui/` into one `index.html` (JS and CSS inlined)
//! and embedded into the binary, so nothing is loaded from the network.

pub mod evidence;
pub mod export;
pub mod hexdiff;
mod page;
pub mod server;

pub use export::export_html;
pub use server::{Reports, ServeOptions, Server, SharedStore, SingleReport, random_token};
