//! What rules can refer to: the signals, regions and content types that the
//! built-in checks produce. The rules repository keeps the same list in
//! `schema/vocabulary.toml`; a test compares the two.

/// Every signal the format checks can produce.
pub const SIGNALS: &[&str] = &[
    "disguised:djvu",
    "disguised:svg",
    "disguised:mvg",
    "disguised:xml",
    "disguised:html",
    "disguised:pdf",
    "disguised:postscript",
    "disguised:jbig2",
    "disguised:executable",
    "disguised:script",
    "disguised:php",
    "disguised:archive",
    "mismatch",
    "unknown-type",
    "trailing:executable",
    "trailing:script",
    "trailing:archive",
    "trailing:document",
    "trailing:image",
    "trailing:video",
    "trailing:text",
    "trailing:unknown",
    "embedded:executable",
    "embedded:archive",
    "bounds",
    "depth",
    "crc",
    "truncated",
    "limit",
    "motion-photo",
    "samsung-trailer",
    "name:shell-substitution",
    "name:shell-chain",
    "name:shell-pipe",
    "name:shell-background",
    "name:shell-redirect",
    "name:shell-expansion",
    "name:shell-ansi-c",
    "name:hidden-text",
    "name:mixed-script",
    "name:confusable",
    "name:compat-form",
    "name:invalid-utf8",
];

/// Where text rules can search.
pub const REGIONS: &[&str] = &["metadata", "trailing", "content", "name", "shell"];

/// Every content type [`crate::detect::detect`] can report.
pub const TYPES: &[&str] = &[
    "jpeg",
    "png",
    "gif",
    "webp",
    "bmp",
    "tiff",
    "heic",
    "avif",
    "jxl",
    "cr3",
    "mp4",
    "mov",
    "3gp",
    "avi",
    "riff",
    "matroska",
    "mpeg",
    "djvu",
    "svg",
    "mvg",
    "xml",
    "html",
    "pdf",
    "postscript",
    "jbig2",
    "executable",
    "script",
    "php",
    "archive",
];

/// Whether a rule's signal pattern (exact, or a prefix ending in `*`) can match.
pub fn signal_pattern_known(p: &str) -> bool {
    match p.strip_suffix('*') {
        Some(prefix) => SIGNALS.iter().any(|s| s.starts_with(prefix)),
        None => SIGNALS.contains(&p),
    }
}
