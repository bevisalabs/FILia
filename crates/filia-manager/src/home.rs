use crate::error::{Result, io};
use std::path::{Path, PathBuf};

/// The FILia home folder: watch configurations, results, history.
#[derive(Debug, Clone)]
pub struct Home {
    root: PathBuf,
}

impl Home {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `$FILIA_HOME`, else the platform's per-user data folder:
    /// Linux `$XDG_DATA_HOME/filia` (`~/.local/share/filia`), macOS
    /// `~/Library/Application Support/filia`, Windows `%APPDATA%\filia`.
    pub fn default_root() -> Option<PathBuf> {
        let env = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        if let Some(h) = env("FILIA_HOME") {
            return Some(h);
        }
        if cfg!(windows) {
            return env("APPDATA").map(|a| a.join("filia"));
        }
        let home = env("HOME");
        if cfg!(target_os = "macos") {
            return home.map(|h| h.join("Library/Application Support/filia"));
        }
        env("XDG_DATA_HOME")
            .or_else(|| home.map(|h| h.join(".local/share")))
            .map(|d| d.join("filia"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn watches_dir(&self) -> PathBuf {
        self.root.join("watches")
    }

    pub fn watch_file(&self, name: &str) -> PathBuf {
        self.watches_dir().join(format!("{name}.toml"))
    }

    pub fn results_dir(&self, name: &str) -> PathBuf {
        self.root.join("results").join(name)
    }

    /// The manager's session token, created on first use and kept, so the
    /// manager's URL stays the same across restarts. Readable by the owner only.
    pub fn manager_token(&self) -> Result<String> {
        let path = self.root.join("manager.token");
        if let Ok(t) = std::fs::read_to_string(&path) {
            let t = t.trim();
            if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(t.to_string());
            }
        }
        let token = filia_web::random_token().map_err(|e| crate::Error::Invalid(e.to_string()))?;
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        write_private(&path, token.as_bytes())?;
        Ok(token)
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(io(path))?;
    f.write_all(data).map_err(io(path))
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    // %APPDATA% is private to the user by default
    std::fs::write(path, data).map_err(io(path))
}
