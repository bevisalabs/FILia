//! `<home>/results/<name>/history.jsonl`: one JSON line per scan run.

use crate::error::{Result, io};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

/// Change counts of a rescan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunChanges {
    pub new: u64,
    pub modified: u64,
    pub moved: u64,
    pub removed: u64,
    /// Why results could not be reused, if so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

/// One scan run of a watch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub started_unix: i64,
    pub finished_unix: i64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// File name of the result in the watch's results folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    #[serde(default)]
    pub files: u64,
    #[serde(default)]
    pub bytes_total: u64,
    #[serde(default)]
    pub bytes_read: u64,
    #[serde(default)]
    pub reused_files: u64,
    #[serde(default)]
    pub full_groups: u64,
    #[serde(default)]
    pub partial_groups: u64,
    #[serde(default)]
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub errors: u64,
    /// Set for a rescan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<RunChanges>,
    /// With the inspection add-on: findings of medium or high severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<u64>,
}

pub(crate) fn append(dir: &Path, run: &Run) -> Result<()> {
    let path = dir.join("history.jsonl");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(io(&path))?;
    let mut line = serde_json::to_string(run).expect("run serializes");
    line.push('\n');
    f.write_all(line.as_bytes()).map_err(io(&path))
}

/// The last `n` runs, oldest first. Unreadable lines are skipped.
pub(crate) fn last(dir: &Path, n: usize) -> Vec<Run> {
    let Ok(text) = std::fs::read_to_string(dir.join("history.jsonl")) else {
        return Vec::new();
    };
    let mut runs: Vec<Run> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let skip = runs.len().saturating_sub(n);
    runs.drain(..skip);
    runs
}
