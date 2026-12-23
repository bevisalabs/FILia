//! Shared parts of the audio walks: a buffered window over the file, the tags
//! that MP3, AAC and FLAC files carry at their end (ID3v1, APEv2, Lyrics3,
//! appended ID3v2), filler that should be empty, and data found between the
//! frames of a stream.

use crate::analysis::{Analysis, Embedded, MAX_REGION, RegionKind, classify_trailing};
use crate::source::{Bytes, entropy, le32};
use std::io;

/// Bytes of a file read through a window of at least 1 MiB, for walks that
/// look at many small headers or scan byte by byte.
pub struct Win<'a> {
    pub src: &'a mut dyn Bytes,
    start: u64,
    buf: Vec<u8>,
}

const WINDOW: usize = 1 << 20;

impl<'a> Win<'a> {
    pub fn new(src: &'a mut dyn Bytes) -> Self {
        Self {
            src,
            start: 0,
            buf: Vec::new(),
        }
    }

    pub fn len(&self) -> u64 {
        self.src.len()
    }

    /// Up to `n` bytes from `pos` (fewer at the end of the file).
    pub fn get(&mut self, pos: u64, n: usize) -> io::Result<&[u8]> {
        let end = self.start + self.buf.len() as u64;
        let want_end = (pos + n as u64).min(self.src.len());
        if pos < self.start || want_end > end {
            self.buf = self.src.read(pos, n.max(WINDOW))?;
            self.start = pos;
        }
        let s = (pos - self.start) as usize;
        let e = (s + n).min(self.buf.len());
        Ok(&self.buf[s.min(e)..e])
    }

    /// The byte at `pos`, `None` after the end.
    pub fn byte(&mut self, pos: u64) -> io::Result<Option<u8>> {
        Ok(self.get(pos, 1)?.first().copied())
    }
}

/// Filler that should hold only zero bytes (FLAC PADDING, ID3v2 padding,
/// RIFF `JUNK`, AIFF `FLLR`, OpusTags padding) holds `bytes`: reports
/// `audio:filler-data` for more than 64 bytes of varied content (entropy above
/// 6 bits per byte, as packed or encrypted data has), `audio:filler-bytes`
/// for any other non-zero content. Returns whether it reported.
pub fn filler(a: &mut Analysis, what: &str, offset: u64, bytes: &[u8]) -> bool {
    let nonzero = bytes.iter().filter(|&&b| b != 0).count();
    if nonzero == 0 {
        return false;
    }
    let e = entropy(bytes);
    if bytes.len() > 64 && e > 6.0 {
        a.signal(
            "audio:filler-data",
            format!(
                "{what}: {} bytes of filler hold data ({nonzero} non-zero bytes, entropy {e:.2} bits per byte)",
                bytes.len()
            ),
            Some(offset),
        );
    } else {
        a.signal(
            "audio:filler-bytes",
            format!(
                "{what}: {} bytes of filler are not empty ({nonzero} non-zero bytes)",
                bytes.len()
            ),
            Some(offset),
        );
    }
    let b = bytes[..bytes.len().min(MAX_REGION)].to_vec();
    a.region(RegionKind::Metadata, format!("{what} (filler)"), offset, b);
    true
}

/// Gaps between the frames of a stream (MP3, AAC, FLAC, Ogg): bytes that are
/// no frame, page or tag. Collected during a walk and reported once.
#[derive(Default)]
pub struct Gaps {
    spans: Vec<(u64, u64)>,
    total: u64,
    count: u64,
}

/// Most gaps whose content is looked at.
const MAX_GAPS: usize = 64;

impl Gaps {
    pub fn add(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        self.count += 1;
        self.total += end - start;
        if self.spans.len() < MAX_GAPS {
            self.spans.push((start, end));
        }
    }

    /// Reports `audio:frame-gap` if the gaps hold more than 1 KiB of non-zero
    /// data in all, or any of them starts like a file; such files are also
    /// checked on their own. Zero bytes (padding left by tools) are ignored.
    pub fn report(&self, win: &mut Win<'_>, a: &mut Analysis, what: &str) -> io::Result<()> {
        let mut data = 0u64;
        let mut files = Vec::new();
        let mut first = None;
        for &(s, e) in &self.spans {
            let b = win.get(s, ((e - s) as usize).min(65_536))?.to_vec();
            let kind = classify_trailing(&b);
            if kind == "padding" {
                continue;
            }
            first.get_or_insert(s);
            data += e - s;
            if matches!(
                kind,
                "archive" | "document" | "image" | "video" | "executable" | "audio" | "script"
            ) {
                files.push((s, e, kind));
            }
            let region = win.get(s, ((e - s) as usize).min(MAX_REGION))?.to_vec();
            a.region(
                RegionKind::Trailing,
                format!("data between the {what} frames"),
                s,
                region,
            );
        }
        // spans not looked at count with their full size
        let unseen: u64 = self.total - self.spans.iter().map(|(s, e)| e - s).sum::<u64>();
        data += unseen;
        if data > 1024 || !files.is_empty() {
            let mut d = format!(
                "{data} bytes of data in {} places between the {what} frames",
                self.count
            );
            if let Some((_, _, k)) = files.first() {
                d.push_str(&format!(", starting like a file ({k})"));
            }
            a.signal("audio:frame-gap", d, first);
        }
        for (s, e, kind) in files {
            if kind != "script" {
                a.embedded.push(Embedded {
                    label: format!("data between the {what} frames"),
                    start: s,
                    len: e - s,
                });
            }
        }
        Ok(())
    }
}

/// The tags at the end of an MP3, AAC or FLAC file, walked from the end:
/// ID3v1 (`TAG`, 128 bytes), APEv2 (footer `APETAGEX`), Lyrics3 v1/v2 and an
/// appended ID3v2 tag with a footer (`3DI`). Their text goes into regions,
/// their pictures are checked as files. Returns where the tags start (the end
/// of the audio data), never before `floor`.
pub fn tail_tags(win: &mut Win<'_>, a: &mut Analysis, floor: u64) -> io::Result<u64> {
    let mut end = win.len();
    for _ in 0..16 {
        let before = end;
        if end >= floor + 128 && win.get(end - 128, 3)? == b"TAG" {
            let t = win.get(end - 128, 128)?.to_vec();
            a.region(
                RegionKind::Metadata,
                "ID3v1 tag",
                end - 128 + 3,
                t[3..].to_vec(),
            );
            end -= 128;
        }
        if end >= floor + 32
            && win.get(end - 32, 8)? == b"APETAGEX"
            && let Some(start) = ape(win, a, end, floor)?
        {
            end = start;
        }
        if end >= floor + 15 && win.get(end - 9, 9)? == b"LYRICS200" {
            let digits = win.get(end - 15, 6)?.to_vec();
            if let Some(n) = std::str::from_utf8(&digits)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                && end >= floor + 15 + n
                && win.get(end - 15 - n, 11)? == b"LYRICSBEGIN"
            {
                let start = end - 15 - n;
                let t = win.get(start, n as usize)?.to_vec();
                a.region(RegionKind::Metadata, "Lyrics3v2 tag", start, t);
                end = start;
            }
        }
        if end >= floor + 9 && win.get(end - 9, 9)? == b"LYRICSEND" {
            // Lyrics3 v1: at most 5,100 bytes, starting with LYRICSBEGIN
            let back = (end - floor).min(5100 + 20);
            let t = win.get(end - back, back as usize)?.to_vec();
            if let Some(i) = crate::source::rfind(&t, b"LYRICSBEGIN") {
                let start = end - back + i as u64;
                a.region(
                    RegionKind::Metadata,
                    "Lyrics3 tag",
                    start,
                    t[i..t.len() - 9].to_vec(),
                );
                end = start;
            }
        }
        if end >= floor + 20 && win.get(end - 10, 3)? == b"3DI" {
            let f = win.get(end - 10, 10)?.to_vec();
            if let Some(size) = crate::formats::id3::synchsafe(&f[6..10]) {
                let total = u64::from(size) + 20;
                if end >= floor + total && win.get(end - total, 3)? == b"ID3" {
                    let start = end - total;
                    crate::formats::id3::walk(win, a, start)?;
                    end = start;
                }
            }
        }
        if end == before {
            break;
        }
    }
    Ok(end)
}

/// An APEv2 tag whose footer ends at `end`: its items. Returns its start.
fn ape(win: &mut Win<'_>, a: &mut Analysis, end: u64, floor: u64) -> io::Result<Option<u64>> {
    let f = win.get(end - 32, 32)?.to_vec();
    let size = u64::from(le32(&f, 12).unwrap_or(0));
    let items = le32(&f, 16).unwrap_or(0);
    let flags = le32(&f, 20).unwrap_or(0);
    let header = if flags & (1 << 31) != 0 { 32 } else { 0 };
    if size < 32 || end < floor + size + header {
        a.signal(
            "bounds",
            format!("an APEv2 tag claims {size} bytes, more than there are"),
            Some(end - 32),
        );
        return Ok(None);
    }
    let body = end - size;
    let start = body - header;
    let n = (size - 32) as usize;
    let data = win.src.read(body, n)?;
    ape_items(a, &data, body, items);
    Ok(Some(start))
}

/// Keys of APEv2 binary items that hold a picture (checked as a file).
fn ape_picture(key: &str) -> bool {
    key.to_ascii_lowercase().starts_with("cover art")
}

/// The items of an APEv2 tag: text into regions, pictures as files, large
/// unknown binary items reported.
pub fn ape_items(a: &mut Analysis, data: &[u8], base: u64, count: u32) {
    let mut p = 0usize;
    for _ in 0..count.min(10_000) {
        let (Some(len), Some(fl)) = (le32(data, p), le32(data, p + 4)) else {
            break;
        };
        let key_start = p + 8;
        let Some(z) = data
            .get(key_start..)
            .and_then(|k| k.iter().position(|&c| c == 0))
        else {
            break;
        };
        let key = String::from_utf8_lossy(&data[key_start..key_start + z]).into_owned();
        let v = key_start + z + 1;
        let len = len as usize;
        let Some(value) = data.get(v..v.saturating_add(len)) else {
            a.signal(
                "bounds",
                format!(
                    "APEv2 item {} claims {len} bytes, more than the tag has",
                    crate::visible(&key)
                ),
                Some(base + p as u64),
            );
            break;
        };
        let off = base + v as u64;
        match (fl >> 1) & 3 {
            1 if ape_picture(&key) => {
                // file name, zero, picture
                let skip = value.iter().position(|&c| c == 0).map_or(0, |i| i + 1);
                if value.len() > skip {
                    a.embedded.push(Embedded {
                        label: format!("APEv2 picture {}", crate::visible(&key)),
                        start: off + skip as u64,
                        len: (value.len() - skip) as u64,
                    });
                }
            }
            1 => {
                if value.len() > 65_536 {
                    a.signal(
                        "audio:unknown-block",
                        format!(
                            "APEv2 binary item {} of {} bytes",
                            crate::visible(&key),
                            value.len()
                        ),
                        Some(off),
                    );
                }
                a.region(
                    RegionKind::Metadata,
                    format!("APEv2 {}", crate::visible(&key)),
                    off,
                    value[..value.len().min(MAX_REGION)].to_vec(),
                );
            }
            _ => a.region(
                RegionKind::Metadata,
                format!("APEv2 {}", crate::visible(&key)),
                off,
                value[..value.len().min(MAX_REGION)].to_vec(),
            ),
        }
        p = v + len;
    }
}
