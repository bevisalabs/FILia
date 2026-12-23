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
    /// For content FILia's own table doesn't know: the format name from the
    /// `file-format` crate (stage 1 fallback), e.g. "Windows Shortcut".
    pub identified: Option<String>,
    /// The kind of `identified` ("archive", "executable", "document", …).
    pub identified_kind: Option<&'static str>,
    /// Lower-case extension, without the dot.
    pub ext: String,
    /// Size of the content in bytes (0 for names only).
    pub size: u64,
    pub signals: Vec<Signal>,
    pub regions: Vec<Region>,
    /// Files inside this one that are checked on their own: data appended
    /// after the end of an image, set by the format walks and opened after them.
    pub embedded: Vec<Embedded>,
    /// For archives and compressed files: the files unpacked from it, and
    /// their size in all.
    pub members: u64,
    pub unpacked: u64,
    /// Bytes after the format's end (0 if none, or only padding).
    pub trailing: u64,
    /// The counts over the samples of an uncompressed WAV or AIFF file
    /// (FM-140…143; for calibration, see the `audio-stats` example).
    pub pcm: Option<crate::formats::pcm::Stats>,
}

/// A part of a file to be checked as a file of its own.
#[derive(Debug, Clone)]
pub struct Embedded {
    /// Shown in findings, e.g. "data after the end of the JPEG image".
    pub label: String,
    pub start: u64,
    pub len: u64,
}

/// A file inside the inspected one (a member of an archive, an embedded file
/// of a PDF, data appended after an image), analysed on its own.
pub struct Member {
    /// The way in, outermost first: e.g. ["photos.tar.gz", "photos.tar", "a/b.jpg"]
    /// is `a/b.jpg` inside `photos.tar` inside the inspected `photos.tar.gz`
    /// (the inspected file itself is not part of it).
    pub path: Vec<String>,
    /// Its file name (empty for appended data), as its name checks saw it.
    pub name: String,
    /// Offset of the member's first byte in the inspected file, if it is
    /// stored there as it is (appended data); `None` if it was unpacked.
    pub base: Option<u64>,
    pub analysis: Analysis,
    /// The entropy profile of its content, if asked for (`filia features`).
    pub profile: Option<crate::features::Profile>,
}

impl Member {
    /// The path as shown to the user: `photos.tar › a/b.jpg`.
    pub fn display(&self) -> String {
        self.path.join(" › ")
    }
}

/// Where the analysis of a file and the files inside it goes.
pub struct Ctx<'s> {
    path: Vec<String>,
    base: Option<u64>,
    sink: &'s mut dyn FnMut(Member),
    /// Compute the entropy profile of every member (for `filia features`).
    pub profiles: bool,
    /// Set by a compressed stream (gzip, …) for the file it unpacks: if that is
    /// an archive (`.tar.gz`), it reports itself through the stream's finding.
    pub(crate) stream_child: bool,
    /// What that archive found, for the stream's finding.
    pub(crate) child_summary: Option<String>,
    /// YARA rule sets to run on every file (optional add-on).
    pub yara: Option<&'s crate::yara::Yara>,
}

impl<'s> Ctx<'s> {
    pub fn new(sink: &'s mut dyn FnMut(Member)) -> Self {
        Self {
            path: Vec::new(),
            base: Some(0),
            sink,
            profiles: false,
            stream_child: false,
            child_summary: None,
            yara: None,
        }
    }

    /// How many files deep the current one is (0: the inspected file).
    pub fn depth(&self) -> usize {
        self.path.len()
    }

    /// Analyses `src`, a file inside the current one called `label`, and hands
    /// it to the sink. `path`: its own path inside the current file (an archive
    /// member's `a/b.jpg`, an attachment's name; empty for appended data),
    /// whose last part is its file name and whose folders are checked as
    /// names too; `lossless`: whether that path decoded without loss. `at`: its
    /// offset in the current file if stored as it is.
    ///
    /// A panic while checking it is caught here, so the way in is restored and
    /// the caller can go on with the next file; it becomes an error.
    pub fn member(
        &mut self,
        src: &mut dyn Bytes,
        label: String,
        path: &str,
        lossless: bool,
        at: Option<u64>,
    ) -> io::Result<()> {
        let saved = self.base;
        self.base = match (self.base, at) {
            (Some(b), Some(o)) => Some(b + o),
            _ => None,
        };
        self.path.push(label);
        let mut parts: Vec<&str> = path.split(['/', '\\']).collect();
        let name = parts.pop().unwrap_or("");
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut m = analyze_in(src, name, lossless, self)?;
            folder_names(&mut m, &parts, lossless);
            let profile = if self.profiles {
                Some(crate::features::entropy_profile(src)?)
            } else {
                None
            };
            Ok((m, profile))
        }))
        .unwrap_or_else(|_| Err(io::Error::other("the check failed on this file")));
        self.stream_child = false;
        let out = match res {
            Ok((m, profile)) => {
                let member = Member {
                    path: self.path.clone(),
                    name: name.to_string(),
                    base: self.base,
                    analysis: m,
                    profile,
                };
                (self.sink)(member);
                Ok(())
            }
            Err(e) => Err(e),
        };
        self.path.pop();
        self.base = saved;
        out
    }
}

/// The folders on a member's path are names too: their signals and regions
/// are added to the member's, marked with the folder.
fn folder_names(m: &mut Analysis, folders: &[&str], lossless: bool) {
    for f in folders
        .iter()
        .filter(|f| !f.is_empty() && **f != "." && **f != "..")
    {
        let d = analyze_name(f, lossless);
        let shown = crate::visible(f);
        for s in d.signals {
            m.signal(s.id, format!("folder {shown}: {}", s.detail), None);
        }
        for r in d.regions {
            let location = format!("folder name {shown}");
            m.push_region(r.kind, location, 0, r.bytes, r.verbatim);
        }
    }
}

/// Files nested deeper than this (an archive in an archive in …) are not
/// opened; the signal `unpack:depth` says so.
pub const MAX_NESTING: usize = 16;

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
    ) -> bool {
        self.push_region(kind, location.into(), offset, bytes, false)
    }

    fn push_region(
        &mut self,
        kind: RegionKind,
        location: String,
        offset: u64,
        mut bytes: Vec<u8>,
        verbatim: bool,
    ) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if self.regions.len() < MAX_ITEMS {
            bytes.truncate(MAX_REGION);
            self.regions.push(Region {
                kind,
                location,
                offset,
                bytes,
                verbatim,
            });
            return true;
        }
        false
    }

    pub fn has_signal(&self, id: &str) -> bool {
        self.signals.iter().any(|s| s.id == id)
    }
}

/// Analyzes the bytes of a file named `name`. Files inside it (archive
/// members, embedded files, appended data) are analysed too and returned in
/// the second value; use [`analyze_with`] to handle them one at a time.
pub fn analyze(src: &mut dyn Bytes, name: &str) -> io::Result<(Analysis, Vec<Member>)> {
    let mut members = Vec::new();
    let a = analyze_with(src, name, true, &mut |m| members.push(m))?;
    Ok((a, members))
}

/// Like [`analyze`]; `lossless` is false if the real name was not valid UTF-8
/// and `name` is a lossy copy of it. Every file found inside goes to `sink`
/// as soon as it is analysed, so archives of any size need little memory.
pub fn analyze_with(
    src: &mut dyn Bytes,
    name: &str,
    lossless: bool,
    sink: &mut dyn FnMut(Member),
) -> io::Result<Analysis> {
    analyze_with_yara(src, name, lossless, None, sink)
}

/// [`analyze_with`], also running YARA rule sets on the file and every file
/// inside it.
pub fn analyze_with_yara(
    src: &mut dyn Bytes,
    name: &str,
    lossless: bool,
    yara: Option<&crate::yara::Yara>,
    sink: &mut dyn FnMut(Member),
) -> io::Result<Analysis> {
    let _clock = source::start_clock();
    let mut ctx = Ctx::new(sink);
    ctx.yara = yara;
    analyze_in(src, name, lossless, &mut ctx)
}

/// Like [`analyze_with`], for `filia features`: also computes the entropy
/// profile of the file and of every member.
pub fn analyze_for_features(
    src: &mut dyn Bytes,
    name: &str,
    lossless: bool,
    sink: &mut dyn FnMut(Member),
) -> io::Result<(Analysis, crate::features::Profile)> {
    let _clock = source::start_clock();
    let mut ctx = Ctx::new(sink);
    ctx.profiles = true;
    ctx.yara = None;
    let a = analyze_in(src, name, lossless, &mut ctx)?;
    let p = crate::features::entropy_profile(src)?;
    Ok((a, p))
}

/// Analyses one file (the inspected one or one inside it) in `ctx`.
pub fn analyze_in(
    src: &mut dyn Bytes,
    name: &str,
    lossless: bool,
    ctx: &mut Ctx<'_>,
) -> io::Result<Analysis> {
    let mut a = analyze_name(name, lossless);
    a.size = src.len();
    let mut res = walk(src, &mut a, ctx);
    if res.is_ok()
        && let Some(y) = ctx.yara
        && !src.is_empty()
    {
        res = y.scan(src, &mut a);
    }
    if let Err(e) = res {
        match source::guard_reason(&e) {
            Some(why) => a.signal("limit", format!("the check {why}"), None),
            None => return Err(e),
        }
    }
    embedded_checks(&mut a);
    Ok(a)
}

/// Stage 1 (what is it) and 2 (follow its structure, open what is inside).
fn walk(src: &mut dyn Bytes, a: &mut Analysis, ctx: &mut Ctx<'_>) -> io::Result<()> {
    let in_stream = std::mem::take(&mut ctx.stream_child);
    let head = src.read(0, 4096)?;
    a.detected = detect::detect(&head);
    // an ID3 tag in front: MP3, or a FLAC or AAC stream behind it
    if a.detected == Some("mp3") && head.starts_with(b"ID3") {
        a.detected = Some(formats::mpeg_audio::after_id3(src)?);
    }
    if a.detected.is_none()
        && let Some((n, k)) = detect::identify(&head)
    {
        a.identified = Some(n);
        a.identified_kind = Some(k);
    }
    type_checks(a, &head);
    // the content as text for the code rules; not for PDFs (their compressed
    // streams would match by chance; the PDF walk adds the scripts instead)
    // and archives (their files are checked one by one)
    if a.detected.is_some_and(|t| {
        detect::class_of(t) == Class::Risky && !detect::is_container(t) && t != "pdf"
    }) {
        let content = src.read(0, MAX_REGION)?;
        a.region(
            RegionKind::Content,
            format!("content ({})", a.detected.unwrap_or("?")),
            0,
            content,
        );
    }
    match a.detected {
        Some("jpeg") => formats::jpeg::walk(src, a)?,
        Some("png") => formats::png::walk(src, a)?,
        Some("gif") => formats::gif::walk(src, a)?,
        Some("webp" | "avi" | "riff") => formats::riff::walk(src, a)?,
        Some("mp4" | "mov" | "3gp" | "heic" | "avif" | "cr3" | "m4a") => {
            formats::bmff::walk(src, a)?
        }
        Some("tiff") => formats::tiff::walk_file(src, a)?,
        Some("wav") => formats::wav::walk_wave(src, a, false)?,
        Some("rf64") => formats::wav::walk_wave(src, a, true)?,
        Some("aiff") => formats::wav::walk_aiff(src, a)?,
        Some("mp3") => formats::mpeg_audio::walk(src, a, false)?,
        Some("adts") => formats::mpeg_audio::walk(src, a, true)?,
        Some("flac") => formats::flac::walk(src, a)?,
        Some("ogg") => formats::ogg::walk(src, a)?,
        Some("pdf") => formats::pdf::walk(src, a, ctx)?,
        Some(t) if detect::is_container(t) => crate::containers::walk(t, src, a, ctx, in_stream)?,
        _ => {}
    }
    // files found inside by the walks above, e.g. a ZIP appended to a JPEG
    for e in std::mem::take(&mut a.embedded) {
        if ctx.depth() >= MAX_NESTING {
            a.signal(
                "unpack:depth",
                format!(
                    "{} not opened: files nested more than {MAX_NESTING} deep",
                    e.label
                ),
                Some(e.start),
            );
            continue;
        }
        let mut w = source::Window {
            inner: &mut *src,
            start: e.start,
            len: e.len,
        };
        ctx.member(&mut w, e.label, "", true, Some(e.start))?;
    }
    Ok(())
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

fn type_checks(a: &mut Analysis, head: &[u8]) {
    let ext_class = detect::ext_class(&a.ext);
    let Some(t) = a.detected else {
        if ext_class != Class::Other {
            // stage 1 fallback: what the content is, if file-format knows it
            match detect::identify(head) {
                Some((name, kind @ ("executable" | "archive" | "document"))) => {
                    let id = match kind {
                        "executable" => "disguised:executable",
                        "archive" => "disguised:archive",
                        _ => "disguised:document",
                    };
                    a.signal(
                        id,
                        format!("the content is {name}, the name says .{}", a.ext),
                        Some(0),
                    );
                }
                Some((name, _)) => a.signal(
                    "unknown-type",
                    format!(
                        "the content is {name}, not a photo, video or audio format, despite .{}",
                        a.ext
                    ),
                    Some(0),
                ),
                None => a.signal(
                    "unknown-type",
                    format!(
                        "not a known photo, video or audio format, despite .{}",
                        a.ext
                    ),
                    Some(0),
                ),
            }
        }
        return;
    };
    let class = detect::class_of(t);
    if class == Class::Risky && ext_class != Class::Other {
        a.signal(
            format!("disguised:{}", detect::family(t)),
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
        Some(t) if detect::class_of(t) == Class::Audio => return "audio",
        Some(t) if detect::is_container(t) => return "archive",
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
    a.trailing = n;
    let label = format!("data after the end of the {what}");
    // a file of its own (an archive, a document, another image): checked as one
    if matches!(
        kind,
        "archive" | "document" | "image" | "video" | "audio" | "executable"
    ) {
        a.embedded.push(Embedded {
            label: label.clone(),
            start: end,
            len: n,
        });
    }
    a.region(RegionKind::Trailing, label, end, bytes);
    Ok(())
}
