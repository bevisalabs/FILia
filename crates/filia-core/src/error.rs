use std::path::PathBuf;

/// Errors that abort a scan. Per-file problems (permission denied, file
/// vanished, ...) do not abort; they are collected in `ScanReport::errors`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("scan root {path:?} is not accessible: {source}")]
    Root {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid option: {0}")]
    InvalidOption(String),
    #[error("could not build thread pool: {0}")]
    ThreadPool(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
