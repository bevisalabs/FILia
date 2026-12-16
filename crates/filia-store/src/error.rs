#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "not a FILia result file, or written by an incompatible version (schema {found:?}, expected {expected})"
    )]
    Schema {
        found: Option<String>,
        expected: u32,
    },
    #[error("corrupt result file: {0}")]
    Corrupt(String),
    #[error("invalid query: {0}")]
    InvalidQuery(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
