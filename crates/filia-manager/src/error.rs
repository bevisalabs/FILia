use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Invalid(String),
    #[error("{path}: {message}")]
    Config { path: PathBuf, message: String },
    #[error("watch {0:?} does not exist")]
    NoSuchWatch(String),
    #[error("watch {0:?} already exists (use --force to replace it)")]
    Exists(String),
    #[error("a scan of watch {0:?} is already running")]
    Busy(String),
    #[error(transparent)]
    Scan(#[from] filia_core::Error),
    #[error(transparent)]
    Store(#[from] filia_store::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.into();
    move |source| Error::Io { path, source }
}
