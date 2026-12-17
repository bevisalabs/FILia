//! Runs the built-in checks on one file and collects what the rules look at:
//! *signals* (facts found by the format checks) and *regions* (text-bearing
//! parts: metadata, data appended after the end of the image, the file name).

use crate::detect::{self, Class};
use crate::formats;
use crate::source::{self, Bytes};
use std::io;

/// Where a region comes from; rules choose with `regions = [...]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    /// Metadata (EXIF, XMP, IPTC, comments, text chunks, MP4 user data).
    Metadata,
    /// Data after the format's end (polyglots, appended payloads).
    Trailing,
    /// The file name (also in its normalised form, when that differs).
    Name,
    /// The file name read as shell commands: one line per command bash would
    /// run, including those inside `$(…)` and backticks.
    Shell,
    /// The content of a file that is not a photo or video format at all
    /// (a disguised document, script or program): its first MiB.
    Content,
}

impl RegionKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "metadata" => Some(Self::Metadata),
            "trailing" => Some(Self::Trailing),
            "name" => Some(Self::Name),
            "shell" => Some(Self::Shell),
            "content" => Some(Self::Content),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Region {
    pub kind: RegionKind,
    /// E.g. "EXIF ImageDescription", "XMP", "PNG tEXt Comment", "MP4 moov/udta/©cmt".
    pub location: String,
    pub offset: u64,
    pub bytes: Vec<u8>,
    /// `bytes` are a copy of the file from `offset` on. False where they were
    /// decoded (UTF-16 text, GIF sub-blocks joined) or do not come from the
    /// content (file names): `offset` then only says where the region starts.
    pub verbatim: bool,
}

#[derive(Debug, Clone)]
pub struct Signal {
    /// E.g. "disguised:djvu", "trailing:archive", "bounds", "truncated".
    pub id: String,
    pub detail: String,
    pub offset: Option<u64>,
}

/// Most bytes kept of one region.
pub const MAX_REGION: usize = 1 << 20;
/// Most regions and signals kept per file.
const MAX_ITEMS: usize = 2000;

#[derive(Debug, Clone, Default)]
pub struct Analysis {
    /// Detected type id (see [`detect::detect`]).
    pub detected: Option<&'static str>,
    /// Lower-case extension, without the dot.
    pub ext: String,
    pub signals: Vec<Signal>,
    pub regions: Vec<Region>,
}

impl Analysis {
    pub fn signal(
        &mut self,
        id: impl Into<String>,
        detail: impl Into<String>,
        offset: Option<u64>,
    ) {
        let id = id.into();
        debug_assert!(
            crate::vocab::SIGNALS.contains(&id.as_str()),
            "signal {id} is missing in vocab::SIGNALS"
        );
        if self.signals.len() < MAX_ITEMS {
            self.signals.push(Signal {
                id,
                detail: detail.into(),
                offset,
            });
        }
    }

    /// A region whose bytes are a copy of the file at `offset` (names: not).
    pub fn region(
        &mut self,
        kind: RegionKind,
        location: impl Into<String>,
        offset: u64,
        bytes: Vec<u8>,
    ) {
        let verbatim = !matches!(kind, RegionKind::Name | RegionKind::Shell);
        self.push_region(kind, location.into(), offset, bytes, verbatim);
    }

    /// A region whose bytes were decoded from the file, starting at `offset`.
    pub fn region_decoded(
        &mut self,
        kind: RegionKind,
        location: impl Into<String>,
        offset: u64,
        bytes: Vec<u8>,
    ) {
        self.push_region(kind, location.into(), offset, bytes, false);
    }

    fn push_region(
        &mut self,
        kind: RegionKind,
        location: String,
        offset: u64,
        mut bytes: Vec<u8>,
        verbatim: bool,
    ) {
        if self.regions.len() < MAX_ITEMS && !bytes.is_empty() {
            bytes.truncate(MAX_REGION);
            self.regions.push(Region {
                kind,
                location,
                offset,
                bytes,
                verbatim,
            });
        }
    }

    pub fn has_signal(&self, id: &str) -> bool {
        self.signals.iter().any(|s| s.id == id)
    }
}

/// Analyzes the bytes of a file named `name`.
pub fn analyze(src: &mut dyn Bytes, name: &str) -> io::Result<Analysis> {
    analyze_named(src, name, true)
}

/// Like [`analyze`]; `lossless` is false if the real name was not valid UTF-8
/// and `name` is a lossy copy of it.
pub fn analyze_named(src: &mut dyn Bytes, name: &str, lossless: bool) -> io::Result<Analysis> {
    let mut a = analyze_name(name, lossless);
    let head = src.read(0, 4096)?;
    a.detected = detect::detect(&head);
    type_checks(&mut a);
    if a.detected
        .is_some_and(|t| detect::class_of(t) == Class::Risky)
    {
        let content = src.read(0, MAX_REGION)?;
        a.region(
            RegionKind::Content,
            format!("content ({})", a.detected.unwrap_or("?")),
            0,
            content,
        );
    }
    let res = match a.detected {
        Some("jpeg") => formats::jpeg::walk(src, &mut a),
        Some("png") => formats::png::walk(src, &mut a),
        Some("gif") => formats::gif::walk(src, &mut a),
        Some("webp" | "avi" | "riff") => formats::riff::walk(src, &mut a),
        Some("mp4" | "mov" | "3gp" | "heic" | "avif" | "cr3") => formats::bmff::walk(src, &mut a),
        Some("tiff") => formats::tiff::walk_file(src, &mut a),
        _ => Ok(()),
    };
    match res {
        Err(e) if source::is_budget_error(&e) => {
            a.signal(
                "limit",
                "stopped early: the checks would have read more than 8 MiB",
                None,
            );
        }
        other => other?,
    }
    embedded_checks(&mut a);
    Ok(a)
}

/// The facts about a file name alone, without reading the file: for files
/// outside the photo and video scope, whose names are still checked.
pub fn analyze_name(name: &str, lossless: bool) -> Analysis {
    let mut a = Analysis {
        ext: extension(name),
        ..Analysis::default()
    };
    a.region(RegionKind::Name, "file name", 0, name.as_bytes().to_vec());
    crate::names::check(&mut a, name, lossless);
    a
}

fn type_checks(a: &mut Analysis) {
    let ext_class = detect::ext_class(&a.ext);
    let Some(t) = a.detected else {
        if ext_class != Class::Other {
            a.signal(
                "unknown-type",
                format!("not a known photo or video format, despite .{}", a.ext),
                Some(0),
            );
        }
        return;
    };
    let class = detect::class_of(t);
    if class == Class::Risky && ext_class != Class::Other {
        a.signal(
            format!("disguised:{t}"),
            format!("the content is {t}, the name says .{}", a.ext),
            Some(0),
        );
    } else if let Some(want) = detect::expected_types(&a.ext)
        && !want.contains(&t)
    {
        a.signal(
            "mismatch",
            format!("the content is {t}, the name says .{}", a.ext),
            Some(0),
        );
    }
}

/// Programs or archives inside metadata.
fn embedded_checks(a: &mut Analysis) {
    let mut found = Vec::new();
    for r in a.regions.iter().filter(|r| r.kind == RegionKind::Metadata) {
        let b = &r.bytes;
        let exe = source::find(b, b"This program cannot be run in DOS mode").is_some()
            || source::find(b, b"\x7fELF\x01").is_some()
            || source::find(b, b"\x7fELF\x02").is_some();
        if exe {
            found.push((
                "embedded:executable",
                format!("program code in {}", r.location),
                r.offset,
            ));
        }
        if let Some(i) = source::find(b, b"PK\x03\x04") {
            found.push((
                "embedded:archive",
                format!("ZIP archive in {}", r.location),
                r.offset + i as u64,
            ));
        }
    }
    for (id, d, o) in found {
        a.signal(id, d, Some(o));
    }
}

/// The lower-case extension, ignoring trailing spaces and pipes (a name like
/// `photo.jpg |` is still a photo, and its name is what the rules look at).
pub fn extension(name: &str) -> String {
    name.trim_end_matches([' ', '|', '\t'])
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// What appended data is, by its first bytes.
pub fn classify_trailing(b: &[u8]) -> &'static str {
    if b.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0xFF) {
        return "padding";
    }
    match detect::detect(b) {
        Some("mp4" | "mov" | "3gp") => return "video",
        Some("archive") => return "archive",
        Some("executable") => return "executable",
        Some("script" | "php" | "html" | "svg" | "mvg") => return "script",
        Some(t) if detect::class_of(t) == Class::Image => return "image",
        Some(_) => return "document",
        None => {}
    }
    let lower = String::from_utf8_lossy(&b[..b.len().min(4096)]).to_ascii_lowercase();
    if lower.contains("<?php") || lower.contains("<script") || lower.contains("#!/") {
        return "script";
    }
    let printable = b
        .iter()
        .take(4096)
        .filter(|&&c| c == b'\n' || c == b'\r' || c == b'\t' || (0x20..0x7f).contains(&c))
        .count();
    if printable * 10 >= b.len().min(4096) * 9 {
        return "text";
    }
    "unknown"
}

/// Reports data after the format's end at `end` (reads at most 64 KiB of it).
pub fn trailing(src: &mut dyn Bytes, a: &mut Analysis, end: u64, what: &str) -> io::Result<()> {
    let size = src.len();
    if end >= size {
        return Ok(());
    }
    let n = size - end;
    let bytes = src.read(end, n.min(65_536) as usize)?;
    let kind = classify_trailing(&bytes);
    if kind == "padding" && n <= 4096 {
        return Ok(());
    }
    a.signal(
        format!("trailing:{kind}"),
        format!("{n} bytes of {kind} data after the end of the {what}"),
        Some(end),
    );
    a.region(
        RegionKind::Trailing,
        format!("data after the end of the {what}"),
        end,
        bytes,
    );
    Ok(())
}
