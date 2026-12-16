//! FILia manager: watched folder sets ("watches") that are rescanned on a
//! schedule, with their result history, served read-only by one web server.
//!
//! Everything lives in one FILia home folder (see [`Home`]):
//!
//! ```text
//! <home>/watches/<name>.toml        configuration of a watch (`filia watch add`)
//! <home>/results/<name>/*.filia     result files, newest last (`keep` of them)
//! <home>/results/<name>/history.jsonl  one line per run
//! <home>/results/<name>/lock        held while a scan of the watch runs
//! <home>/manager.token              session token of `filia manager`
//! ```
//!
//! Watches are created and changed on the command line only; the manager reads
//! them again on every tick, so changes take effect without a restart. Every
//! scan after the first is a rescan of the previous result (`scan --update`),
//! so only new and changed files are read.

mod error;
mod history;
mod home;
mod manager;
mod run;
mod time;
mod watch;

pub use error::{Error, Result};
pub use history::{Run, RunChanges};
pub use home::Home;
pub use manager::{Manager, RunningInfo, Status, WatchStatus};
pub use run::{latest_report, run_watch};
pub use time::{now_unix, utc_display, utc_stamp};
pub use watch::{Interval, Watch, validate_name};
