//! WAV (RIFF/WAVE, RF64/BW64) and AIFF/AIFC: the chunk list checked byte by
//! byte against its container, the format chunk against itself, text chunks
//! into regions, ID3 chunks walked, filler chunks that should be empty, chunk
//! ids no known tool writes, a second format or data chunk, and the raw
//! sample bytes counted ([`crate::formats::pcm`]).

use crate::analysis::{Analysis, MAX_REGION, RegionKind, trailing};
use crate::formats::audio::{Win, filler};
use crate::formats::{id3, pcm};
use crate::source::{Bytes, be16, be32, le16, le32};
use std::io;

/// Chunk ids that WAV writers use (EBU, Microsoft, Pro Tools, Logic, Sound
/// Devices, Steinberg, Adobe, Dolby, C2PA and others).
const WAVE_CHUNKS: &[&[u8; 4]] = &[
    b"fmt ", b"data", b"fact", b"LIST", b"bext", b"iXML", b"axml", b"cue ", b"smpl", b"inst",
    b"acid", b"JUNK", b"junk", b"PAD ", b"FLLR", b"id3 ", b"ID3 ", b"DISP", b"cart", b"chna",
    b"ds64", b"minf", b"elm1", b"regn", b"umid", b"ResU", b"_PMX", b"C2PA", b"levl", b"PEAK",
    b"afsp", b"DGDA", b"MD5 ", b"plst", b"cset", b"wavl", b"slnt", b"labl", b"note", b"ltxt",
    b"SMED", b"ovwf", b"dbmd", b"bxml", b"sxml", b"mext", b"tlst", b"olym", b"Olym", b"uuid",
    b"list", b"Fake", b"strc", b"LGWV", b"IDIT", b"ixml", b"aXML", b"guan", b"SyLp", b"trkn",
    b"inf1", b"loop", b"beat", b"ckhd", b"exif", b"XMP ", b"FILT", b"MARK", b"akai", b"DISP",
];

/// Chunk ids of AIFF and AIFC.
const AIFF_CHUNKS: &[&[u8; 4]] = &[
    b"COMM", b"SSND", b"FVER", b"MARK", b"INST", b"COMT", b"NAME", b"AUTH", b"(c) ", b"ANNO",
    b"AESD", b"APPL", b"MIDI", b"ID3 ", b"id3 ", b"CHAN", b"FLLR", b"basc", b"cate", b"trns",
    b"bext", b"iXML", b"PEAK", b"_PMX", b"C2PA", b"FORM", b"wave", b"JUNK", b"LIST", b"umid",
];

/// Filler chunks: their content should be zero.
fn is_filler(id: &[u8]) -> bool {
    matches!(id, b"JUNK" | b"junk" | b"PAD " | b"FLLR")
}

/// What the walk learnt from the chunks.
#[derive(Default)]
struct State {
    fmt: u32,
    data: u32,
    layout: Option<pcm::Layout>,
    /// The sample data, to be counted after the walk (its format chunk may
    /// come after it).
    pcm: Option<(u64, u64)>,
    unknown: Vec<String>,
    big: bool,
    /// The end of a sample-data chunk that runs past a RIFF/FORM size set
    /// too small by its writer (but not past the file).
    overrun: Option<u64>,
}

const MAX_CHUNKS: u32 = 100_000;

/// Walks a RIFF/WAVE (`rf64` false) or RF64/BW64 file.
pub fn walk_wave(src: &mut dyn Bytes, a: &mut Analysis, rf64: bool) -> io::Result<()> {
    let size = src.len();
    let h = src.read(0, 12)?;
    let mut declared = u64::from(le32(&h, 4).unwrap_or(0)) + 8;
    let mut data64 = None;
    let mut win = Win::new(src);
    if rf64 {
        let d = win.get(12, 36)?.to_vec();
        if d.get(0..4) == Some(b"ds64") && d.len() >= 28 {
            let r =
                u64::from(le32(&d, 8).unwrap_or(0)) | u64::from(le32(&d, 12).unwrap_or(0)) << 32;
            let s =
                u64::from(le32(&d, 16).unwrap_or(0)) | u64::from(le32(&d, 20).unwrap_or(0)) << 32;
            if le32(&h, 4) == Some(0xFFFF_FFFF) {
                declared = r.saturating_add(8);
            }
            data64 = Some(s);
        } else {
            a.signal(
                "audio:bad-config",
                "an RF64 file without its ds64 chunk",
                Some(12),
            );
        }
    }
    // writers that stream (pipes, recorders that were stopped) leave the
    // sizes 0 or 0xFFFFFFFF: the data then runs to the end of the file
    let streamed = !rf64 && matches!(le32(&h, 4), Some(0 | 0xFFFF_FFFF));
    if streamed {
        a.signal(
            "truncated",
            "the RIFF size is not set (written as a stream): the data is taken to run to the end of the file",
            Some(4),
        );
        declared = size;
    } else if declared > size {
        a.signal(
            "truncated",
            format!("the RIFF header declares {declared} bytes, the file has {size}"),
            Some(size),
        );
    }
    let end = declared.min(size);
    let mut st = State::default();
    let mut chunks = 0;
    let stop = chunks_in(&mut win, a, 12, end, &mut st, &mut chunks, data64, false)?;
    finish(&mut win, a, &st, "WAV data chunk")?;
    if let Some(p) = stop {
        a.signal(
            "audio:extra-stream",
            format!(
                "{} bytes inside the RIFF file after offset {p} belong to no chunk",
                end - p
            ),
            Some(p),
        );
    }
    let real_end = (declared + (declared & 1)).max(st.overrun.unwrap_or(0));
    if real_end < size {
        trailing(win.src, a, real_end, "WAV audio")?;
    }
    Ok(())
}

/// Walks an AIFF or AIFC file (big endian, `FORM`).
pub fn walk_aiff(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let h = src.read(0, 12)?;
    let declared = u64::from(be32(&h, 4).unwrap_or(0)) + 8;
    if declared > size {
        a.signal(
            "truncated",
            format!("the FORM header declares {declared} bytes, the file has {size}"),
            Some(size),
        );
    }
    let aifc = h.get(8..12) == Some(b"AIFC");
    let mut win = Win::new(src);
    let mut st = State {
        big: true,
        ..State::default()
    };
    let mut chunks = 0;
    let end = declared.min(size);
    let stop = chunks_in(&mut win, a, 12, end, &mut st, &mut chunks, None, aifc)?;
    finish(&mut win, a, &st, "AIFF sound data")?;
    if let Some(p) = stop {
        a.signal(
            "audio:extra-stream",
            format!(
                "{} bytes inside the AIFF file after offset {p} belong to no chunk",
                end - p
            ),
            Some(p),
        );
    }
    let real_end = (declared + (declared & 1)).max(st.overrun.unwrap_or(0));
    if real_end < size {
        trailing(win.src, a, real_end, "AIFF audio")?;
    }
    Ok(())
}

fn finish(win: &mut Win<'_>, a: &mut Analysis, st: &State, what: &str) -> io::Result<()> {
    if !st.unknown.is_empty() {
        a.signal(
            "audio:unknown-block",
            format!(
                "chunks no known tool writes: {}",
                crate::visible(&st.unknown.join(", "))
            ),
            None,
        );
    }
    if let Some((start, len)) = st.pcm {
        let layout = st.layout.unwrap_or(pcm::Layout {
            width: 0,
            channels: 0,
            big_endian: st.big,
            rate: 0,
        });
        let s = pcm::measure(win.src, start, len, layout)?;
        pcm::judge(a, &s, layout, what, start);
        a.pcm = Some(s);
    }
    Ok(())
}

fn id_ok(id: &[u8]) -> bool {
    id.iter().all(|c| (0x20..0x7f).contains(c))
}

/// Walks the chunks in `[start, end)`. Returns where unparsable bytes start,
/// if the list stops before `end`.
#[allow(clippy::too_many_arguments)]
fn chunks_in(
    win: &mut Win<'_>,
    a: &mut Analysis,
    start: u64,
    end: u64,
    st: &mut State,
    chunks: &mut u32,
    data64: Option<u64>,
    aifc: bool,
) -> io::Result<Option<u64>> {
    let big = st.big;
    let mut pos = start;
    while pos + 8 <= end {
        *chunks += 1;
        if *chunks > MAX_CHUNKS {
            a.signal("bounds", "more than 100,000 chunks", Some(pos));
            return Ok(None);
        }
        let mut h = win.get(pos, 8)?.to_vec();
        if !id_ok(&h[..4]) {
            // a writer that forgot the pad byte after an odd chunk
            let back = win.get(pos - 1, 8)?.to_vec();
            if pos > start && id_ok(&back[..4]) && known(&back[..4], big) {
                pos -= 1;
                h = back;
            } else if h.iter().all(|&c| c == 0) {
                // zero padding up to the end of the container
                let rest = win.get(pos, ((end - pos) as usize).min(1 << 16))?.to_vec();
                if rest.iter().all(|&c| c == 0) {
                    return Ok(None);
                }
                return Ok(Some(pos));
            } else {
                return Ok(Some(pos));
            }
        }
        let id: [u8; 4] = [h[0], h[1], h[2], h[3]];
        let raw = if big { be32(&h, 4) } else { le32(&h, 4) }.unwrap_or(0);
        let mut len = u64::from(raw);
        let name = String::from_utf8_lossy(&id).into_owned();
        if &id == b"data" && !big {
            if raw == 0xFFFF_FFFF && data64.is_some() {
                len = data64.unwrap_or(0);
            } else if raw == 0 || raw == 0xFFFF_FFFF {
                len = end - pos - 8;
            }
        }
        if pos + 8 + len > end {
            if matches!(&id, b"data" | b"SSND") && pos + 8 + len <= win.len() {
                // the container's size is too small (a writer bug seen in
                // real files): the samples run to the chunk's end
                st.overrun = Some(pos + 8 + len);
            } else if end == win.len() && matches!(&id, b"data" | b"SSND") {
                a.signal(
                    "truncated",
                    format!(
                        "chunk {name} claims {len} bytes, the file ends after {}",
                        end - pos - 8
                    ),
                    Some(pos),
                );
                len = end - pos - 8;
            } else {
                a.signal(
                    "bounds",
                    format!(
                        "chunk {} at offset {pos} claims {len} bytes, beyond its container",
                        crate::visible(&name)
                    ),
                    Some(pos),
                );
                return Ok(None);
            }
        }
        let body = pos + 8;
        if !known(&id, big) && st.unknown.len() < 8 && !st.unknown.contains(&name) {
            st.unknown.push(name.clone());
        }
        match &id {
            b"fmt " if !big => {
                st.fmt += 1;
                if st.fmt == 2 {
                    a.signal("audio:extra-stream", "a second fmt chunk", Some(pos));
                }
                let d = win.get(body, (len as usize).min(64))?.to_vec();
                if st.fmt == 1 {
                    st.layout = wave_format(a, &d, len, pos);
                }
            }
            b"COMM" if big => {
                st.fmt += 1;
                if st.fmt == 2 {
                    a.signal("audio:extra-stream", "a second COMM chunk", Some(pos));
                }
                let d = win.get(body, (len as usize).min(64))?.to_vec();
                if st.fmt == 1 {
                    st.layout = aiff_format(a, &d, aifc, pos);
                }
            }
            b"data" if !big => {
                st.data += 1;
                if st.data == 2 {
                    a.signal("audio:extra-stream", "a second data chunk", Some(pos));
                } else {
                    st.pcm = Some((body, len));
                }
            }
            b"SSND" if big => {
                st.data += 1;
                if st.data == 2 {
                    a.signal("audio:extra-stream", "a second SSND chunk", Some(pos));
                } else if len >= 8 {
                    let off = u64::from(be32(win.get(body, 4)?, 0).unwrap_or(0));
                    let skip = (8 + off).min(len);
                    st.pcm = Some((body + skip, len - skip));
                }
            }
            b"LIST" if len >= 4 => {
                let kind = win.get(body, 4)?.to_vec();
                if kind == b"INFO" || kind == b"adtl" {
                    let mut sub = State {
                        big,
                        ..State::default()
                    };
                    list_text(win, a, body + 4, body + len, &kind, chunks, &mut sub)?;
                }
            }
            b"id3 " | b"ID3 " => {
                if win.get(body, 3)? == b"ID3" {
                    id3::walk(win, a, body)?;
                }
            }
            b"bext" | b"iXML" | b"axml" | b"_PMX" | b"NAME" | b"AUTH" | b"(c) " | b"ANNO"
            | b"COMT" | b"ixml" | b"aXML" | b"XMP " | b"cart" => {
                let d = win.get(body, (len as usize).min(MAX_REGION))?.to_vec();
                a.region(RegionKind::Metadata, format!("chunk {name}"), body, d);
            }
            _ if is_filler(&id) => {
                let d = win.get(body, (len as usize).min(MAX_REGION))?.to_vec();
                filler(a, &format!("chunk {name}"), body, &d);
            }
            _ => {}
        }
        pos = body + len + (len & 1);
    }
    Ok(None)
}

fn known(id: &[u8], big: bool) -> bool {
    let list = if big { AIFF_CHUNKS } else { WAVE_CHUNKS };
    list.iter().any(|k| &k[..] == id)
}

/// The text sub-chunks of a `LIST` (`INFO`, `adtl`).
fn list_text(
    win: &mut Win<'_>,
    a: &mut Analysis,
    start: u64,
    end: u64,
    kind: &[u8],
    chunks: &mut u32,
    _st: &mut State,
) -> io::Result<()> {
    let mut pos = start;
    while pos + 8 <= end {
        *chunks += 1;
        if *chunks > MAX_CHUNKS {
            return Ok(());
        }
        let h = win.get(pos, 8)?.to_vec();
        let len = u64::from(le32(&h, 4).unwrap_or(0));
        if !id_ok(&h[..4]) || pos + 8 + len > end {
            a.signal(
                "bounds",
                format!(
                    "a LIST {} entry at offset {pos} does not fit its list",
                    String::from_utf8_lossy(kind)
                ),
                Some(pos),
            );
            return Ok(());
        }
        let d = win.get(pos + 8, (len as usize).min(MAX_REGION))?.to_vec();
        let name = String::from_utf8_lossy(&h[..4]).into_owned();
        a.region(
            RegionKind::Metadata,
            format!(
                "RIFF {} {}",
                String::from_utf8_lossy(kind),
                crate::visible(&name)
            ),
            pos + 8,
            d,
        );
        pos += 8 + len + (len & 1);
    }
    Ok(())
}

/// Checks a WAVE `fmt ` chunk; returns the sample layout of integer PCM.
fn wave_format(a: &mut Analysis, d: &[u8], len: u64, at: u64) -> Option<pcm::Layout> {
    if d.len() < 16 {
        a.signal(
            "audio:bad-config",
            format!(
                "the fmt chunk has {} bytes, at least 16 are needed",
                d.len()
            ),
            Some(at),
        );
        return None;
    }
    let mut tag = le16(d, 0)?;
    let channels = le16(d, 2)?;
    let rate = le32(d, 4)?;
    let byte_rate = le32(d, 8)?;
    let align = le16(d, 12)?;
    let bits = le16(d, 14)?;
    if tag == 0xFFFE && d.len() >= 26 {
        tag = le16(d, 24)?;
    }
    if len >= 18 {
        let cb = u64::from(le16(d, 16)?);
        if 18 + cb > len {
            a.signal(
                "audio:bad-config",
                format!(
                    "the fmt chunk's extension claims {cb} bytes, the chunk has {}",
                    len - 18
                ),
                Some(at),
            );
        }
    }
    let mut bad = Vec::new();
    if channels == 0 || channels > 64 {
        bad.push(format!("{channels} channels"));
    }
    if rate == 0 {
        bad.push("a sample rate of 0".to_string());
    }
    let pcm_like = tag == 1 || tag == 3;
    if pcm_like {
        let width = u32::from(bits).div_ceil(8);
        if bits == 0 || u32::from(align) != u32::from(channels) * width {
            bad.push(format!(
                "a block size of {align} bytes for {channels} channels of {bits} bits"
            ));
        }
        if u64::from(byte_rate) != u64::from(rate) * u64::from(align) {
            bad.push(format!(
                "{byte_rate} bytes per second for {rate} frames of {align} bytes"
            ));
        }
    }
    if !bad.is_empty() {
        a.signal(
            "audio:bad-config",
            format!("the fmt chunk says {}", bad.join(", ")),
            Some(at),
        );
        return None;
    }
    (tag == 1 && channels > 0).then(|| pcm::Layout {
        width: usize::from(align / channels),
        channels: usize::from(channels),
        big_endian: false,
        rate,
    })
}

/// Checks an AIFF `COMM` chunk; returns the sample layout of integer PCM.
fn aiff_format(a: &mut Analysis, d: &[u8], aifc: bool, at: u64) -> Option<pcm::Layout> {
    if d.len() < 18 {
        a.signal(
            "audio:bad-config",
            format!(
                "the COMM chunk has {} bytes, at least 18 are needed",
                d.len()
            ),
            Some(at),
        );
        return None;
    }
    let channels = be16(d, 0)?;
    let bits = be16(d, 6)?;
    // 80-bit extended sample rate
    let exp = i32::from(be16(d, 8)? & 0x7FFF) - 16383;
    let mant = u64::from(be32(d, 10)?) << 32 | u64::from(be32(d, 14)?);
    let rate = if (0..64).contains(&exp) {
        (mant >> (63 - exp)) as u32
    } else {
        0
    };
    if channels == 0 || channels > 64 || bits == 0 || bits > 32 || rate == 0 {
        a.signal(
            "audio:bad-config",
            format!("the COMM chunk says {channels} channels of {bits} bits at {rate} Hz"),
            Some(at),
        );
        return None;
    }
    let comp = if aifc {
        d.get(18..22)
    } else {
        Some(&b"NONE"[..])
    };
    let big = match comp {
        Some(b"NONE" | b"twos" | b"in24" | b"in32") => true,
        Some(b"sowt") => false,
        _ => return None,
    };
    Some(pcm::Layout {
        width: usize::from(bits).div_ceil(8),
        channels: usize::from(channels),
        big_endian: big,
        rate,
    })
}
