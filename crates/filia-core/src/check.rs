//! The engine overview of a single-file check (`filia check FILE`, or a file
//! uploaded to `filia serve`): one row per engine of the investigation tree,
//! and what each of them said. Stored with the result (`ScanReport::check`),
//! so the result stays a normal result with one file and the existing views
//! work on it.
//!
//! The rows are honest about what did not run: an engine that is not
//! installed, not available in this build, switched off, not meant for the
//! file's type, or only planned is never counted as "clean".

use crate::{FileId, Severity};
use serde::{Deserialize, Serialize};

/// What one engine said about the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineState {
    /// Ran completely and found nothing.
    Clean,
    /// Ran and reported at least one finding.
    Findings,
    /// Should have run but did not work (an error, an unreadable file, a
    /// sandbox run that left no trace): shown like a finding, never as clean.
    NotChecked,
    /// Optional and not installed (a YARA rule bundle): normal on a fresh host.
    NotInstalled,
    /// Not in this build or not set up on this host (no container engine,
    /// no sandbox image, no VM backend yet).
    NotAvailable,
    /// Switched off for this check (the sandbox was not asked for).
    Off,
    /// Not meant for this type of file (bitstream checks on a PDF).
    NotApplicable,
    /// Not part of FILia yet; nothing ran, so nothing is claimed.
    Planned,
}

impl EngineState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Findings => "findings",
            Self::NotChecked => "not-checked",
            Self::NotInstalled => "not-installed",
            Self::NotAvailable => "not-available",
            Self::Off => "off",
            Self::NotApplicable => "not-applicable",
            Self::Planned => "planned",
        }
    }

    /// Whether the engine looked at the file (with or without findings).
    pub fn ran(self) -> bool {
        matches!(self, Self::Clean | Self::Findings)
    }

    /// Counted with the engines that reported something: findings, and
    /// checks that should have run but did not work.
    pub fn reported(self) -> bool {
        matches!(self, Self::Findings | Self::NotChecked)
    }
}

/// One engine (or one program in the sandbox, or one observer of the
/// sandbox runs) and its result for the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRow {
    /// Stable key, e.g. `names`, `structure`, `bitstream`, `yara`, `models`,
    /// `clamav`, `sandbox`, `sandbox:7z`, `sandbox-vm`, `network`, `files`,
    /// `sensor`, `android`.
    pub key: String,
    /// `static`, `sandbox` (one row per program), `observer` (what the
    /// sandbox runs left behind, over all runs) or `planned`.
    pub group: String,
    /// For people, e.g. "Name checks".
    pub label: String,
    /// What it covers, e.g. "FN-001 … FN-131" or the program's command.
    #[serde(default)]
    pub detail: String,
    pub state: EngineState,
    /// Why it is in that state, or what it saw (one line).
    #[serde(default)]
    pub note: String,
    /// The rule ids it reported, most severe first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Its most severe finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst: Option<Severity>,
    /// Its findings.
    #[serde(default)]
    pub findings: u64,
    /// How long it ran, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    /// Version of the rules or program, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl EngineRow {
    /// A row without findings.
    pub fn new(key: &str, group: &str, label: &str, state: EngineState) -> Self {
        Self {
            key: key.to_string(),
            group: group.to_string(),
            label: label.to_string(),
            detail: String::new(),
            state,
            note: String::new(),
            rules: Vec::new(),
            worst: None,
            findings: 0,
            ms: None,
            version: None,
        }
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }

    pub fn note(mut self, n: impl Into<String>) -> Self {
        self.note = n.into();
        self
    }
}

/// How the engines of a check are counted on the page: "N of M engines
/// reported findings".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCounts {
    /// Engines with findings, or that should have run and did not work.
    pub findings: u64,
    /// Engines that ran completely and found nothing.
    pub clean: u64,
    /// Not installed, not available, off, not for this type.
    pub not_run: u64,
    /// Every row except the planned ones.
    pub total: u64,
}

impl EngineCounts {
    pub fn of<'a>(rows: impl IntoIterator<Item = &'a EngineRow>) -> Self {
        let mut c = Self::default();
        for r in rows {
            if r.state == EngineState::Planned {
                continue;
            }
            c.total += 1;
            match r.state {
                s if s.reported() => c.findings += 1,
                EngineState::Clean => c.clean += 1,
                _ => c.not_run += 1,
            }
        }
        c
    }
}

/// The upload behind a check, when the file came through `filia serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    /// Bytes the browser sent.
    pub sent: u64,
    /// Bytes stored and checked (less than `sent` when a guard stopped it).
    pub stored: u64,
    /// Why the upload was stopped (the temporary-space guard), if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

/// The engine overview of a single-file check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSummary {
    /// The file's name as given (uploaded, or on the command line). Not
    /// escaped: whoever shows it escapes it.
    pub name: String,
    /// The file in this result.
    pub file: FileId,
    pub size: u64,
    /// SHA-256 of the content, hex.
    pub sha256: String,
    /// The type found from the content (a type id such as `jpeg`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// The extension of the name, lower case, without the dot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// The highest severity any engine found (`None`: nothing found).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Severity>,
    pub engines: Vec<EngineRow>,
    pub counts: EngineCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<Upload>,
    /// How long the whole check took.
    #[serde(default)]
    pub ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(state: EngineState) -> EngineRow {
        EngineRow::new("x", "static", "X", state)
    }

    #[test]
    fn engines_that_did_not_run_are_never_clean() {
        let rows = [
            row(EngineState::Clean),
            row(EngineState::Findings),
            row(EngineState::NotChecked),
            row(EngineState::NotInstalled),
            row(EngineState::NotAvailable),
            row(EngineState::Off),
            row(EngineState::NotApplicable),
            row(EngineState::Planned),
        ];
        let c = EngineCounts::of(&rows);
        assert_eq!(
            c,
            EngineCounts {
                findings: 2,
                clean: 1,
                not_run: 4,
                total: 7
            }
        );
    }

    #[test]
    fn states_serialize_in_kebab_case() {
        let j = serde_json::to_value(row(EngineState::NotInstalled)).unwrap();
        assert_eq!(j["state"], "not-installed");
        let back: EngineRow = serde_json::from_value(j).unwrap();
        assert_eq!(back.state, EngineState::NotInstalled);
    }
}
