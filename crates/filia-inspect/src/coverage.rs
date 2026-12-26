//! How far a file was looked at: one answer per file
//! ([`filia_core::Coverage`]) instead of a few findings that each say "this
//! part was not checked". A file is
//!
//! - **full**: its name and all of its content were checked, with every file
//!   inside it; an archive counts only if it was opened (`unpack:opened`);
//! - **partial**: the content was checked, but part of it was not; the
//!   reasons come from the signals of the checks that stopped (an archive
//!   that was not opened or that FILia cannot open, encrypted members, a PDF
//!   that could not be parsed, a guard such as the time limit), in the file
//!   itself or in any file inside it;
//! - **name only**: by design, its content is not a photo, video, PDF or
//!   archive (default scope);
//! - **none**: its content could not be read.
//!
//! The findings for those signals (e.g. FM-024, FM-066, FM-078) stay as
//! they are; coverage is the same facts counted per file.

use crate::analysis::{Analysis, Member};
use filia_core::{Coverage, CoverageLevel};

/// The stages of a file whose content was checked.
pub const STAGES_CONTENT: &[&str] = &["name", "identify", "walk", "rules"];
/// The stages of a file checked by name, after its type was looked at.
pub const STAGES_NAME_ONLY: &[&str] = &["name", "identify", "rules"];
/// The stages of a file whose content was not read (unreadable, empty).
pub const STAGES_NAME: &[&str] = &["name", "rules"];

/// Signals that mean a part of the file was not checked. Their detail says
/// what and why, and becomes the reason.
const GAPS: &[&str] = &[
    "limit",
    "unpack:closed",
    "unpack:unsupported",
    "unpack:encrypted",
    "unpack:damaged",
    "unpack:depth",
    "pdf:uninspected",
    "pdf:encrypted",
    "pdf:damaged",
];

/// Most reasons kept per file; the rest are counted.
const MAX_REASONS: usize = 10;

/// Collects the coverage of one file while the files inside it are
/// analysed (see [`crate::analysis::analyze_with`]): call [`member`](Self::member)
/// for each, then [`finish`](Self::finish) with the file's own analysis.
#[derive(Debug, Default)]
pub struct Tracker {
    inside: u64,
    reasons: Vec<String>,
    more: u64,
}

impl Tracker {
    /// A file inside the inspected one was analysed.
    pub fn member(&mut self, m: &Member) {
        self.inside += 1;
        self.look(&m.analysis, Some(&m.display()));
    }

    fn reason(&mut self, at: Option<&str>, why: &str) {
        let r = match at {
            Some(p) => format!("{}: {why}", crate::visible(p)),
            None => why.to_string(),
        };
        if self.reasons.contains(&r) {
            return;
        }
        if self.reasons.len() < MAX_REASONS {
            self.reasons.push(r);
        } else {
            self.more += 1;
        }
    }

    /// The gaps in one analysed file (the inspected one, `at` = `None`, or
    /// one inside it).
    fn look(&mut self, a: &Analysis, at: Option<&str>) {
        let mut gap = false;
        for s in a.signals.iter().filter(|s| GAPS.contains(&s.id.as_str())) {
            gap = true;
            self.reason(at, &s.detail);
        }
        // an archive is covered only when it was opened
        if let Some(c) = a.signals.iter().find(|s| s.id.starts_with("container:"))
            && !gap
            && !a.has_signal("unpack:opened")
        {
            self.reason(
                at,
                &format!("{}: the files inside were not checked", c.detail),
            );
        }
        if a.has_signal("pdf:embedded-file") && !crate::containers::open() {
            self.reason(
                at,
                "the PDF has attached files that were not checked: opening attachments is off (turn it on with inspect.open_archives = true)",
            );
        }
        if a.detected.is_none() && a.identified_kind == Some("archive") {
            let name = a.identified.as_deref().unwrap_or("an archive");
            self.reason(
                at,
                &format!(
                    "the content is {name}, an archive or compressed format FILia cannot open: the files inside were not checked"
                ),
            );
        }
    }

    /// The coverage of the inspected file, whose own analysis is `a`.
    pub fn finish(mut self, a: &Analysis) -> Coverage {
        self.look(a, None);
        if a.has_signal("unknown-type") && a.identified_kind != Some("archive") {
            self.reason(
                None,
                "the content is not a format FILia can follow: only its type was checked",
            );
        }
        // audio formats FILia knows by type but does not walk yet
        if let Some(t @ ("amr" | "caf" | "ape" | "au" | "asf")) = a.detected {
            self.reason(
                None,
                &format!(
                    "the content is {t} audio, whose structure FILia does not follow yet: only its type and name were checked"
                ),
            );
        }
        if self.more > 0 {
            let more = self.more;
            self.reasons.push(format!("… and {more} more"));
        }
        Coverage {
            level: if self.reasons.is_empty() {
                CoverageLevel::Full
            } else {
                CoverageLevel::Partial
            },
            stages: stages(STAGES_CONTENT),
            content: content_of(a),
            inside: self.inside,
            reasons: self.reasons,
        }
    }
}

/// What the content of an analysed file is, as far as stage 1 knows.
pub fn content_of(a: &Analysis) -> Option<String> {
    a.detected
        .map(str::to_string)
        .or_else(|| a.identified.clone())
}

pub(crate) fn stages(s: &[&str]) -> Vec<String> {
    s.iter().map(|s| s.to_string()).collect()
}

/// A file of `scope` checked by name only: because of its extension
/// ([`Scope::Media`](crate::Scope::Media), `head` is `None`: its content was
/// not read) or because of what its first bytes `head` are.
pub fn name_only(scope: crate::Scope, head: Option<&[u8]>) -> Coverage {
    let content = head.and_then(|head| {
        crate::detect::detect(head)
            .map(str::to_string)
            .or_else(|| crate::detect::identify(head).map(|(n, _)| n))
    });
    let reason = match (head, &content) {
        (None, _) => format!(
            "the extension is not one of a photo, video, PDF or archive: only the name was checked ({})",
            match scope {
                crate::Scope::Media =>
                    "inspect.scope = \"content\" also checks files by what they are, \"all\" every file",
                _ => "inspect.scope = \"all\" checks every file by content",
            }
        ),
        (Some(_), c) => format!(
            "the content ({}) is not a format FILia checks: only the name was checked (inspect.scope = \"all\" checks every file by content)",
            c.as_deref().unwrap_or("text or data of no known type")
        ),
    };
    Coverage {
        level: CoverageLevel::NameOnly,
        stages: stages(STAGES_NAME_ONLY),
        content,
        inside: 0,
        reasons: vec![reason],
    }
}

/// An empty file: there is nothing but the name to check.
pub fn empty() -> Coverage {
    Coverage {
        level: CoverageLevel::Full,
        stages: stages(STAGES_NAME),
        content: None,
        inside: 0,
        reasons: Vec::new(),
    }
}

/// A file whose content could not be read.
pub fn unreadable(e: &std::io::Error) -> Coverage {
    Coverage {
        level: CoverageLevel::None,
        stages: stages(STAGES_NAME),
        content: None,
        inside: 0,
        reasons: vec![format!("the file could not be read: {e}")],
    }
}
