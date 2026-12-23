//! MPEG audio (MP3, MP2) and ADTS AAC: the tags in front and at the end, and
//! the frame chain in between, walked by the lengths the frame headers give.
//! Bytes that belong to no frame and no tag are gaps (`audio:frame-gap`) or
//! data after the end (`trailing:*`); header bits that change from frame to
//! frame more often than an encoder changes them are `audio:mp3-header-bits`.
//! No frame is decoded.

use crate::analysis::{Analysis, trailing};
use crate::formats::audio::{Gaps, Win, tail_tags};
use crate::formats::id3;
use crate::source::Bytes;
use std::io;

/// One frame header.
#[derive(Debug, Clone, Copy)]
pub struct Frame {
    /// Length of the whole frame in bytes.
    pub len: usize,
    /// What stays the same in every frame of one stream (version, layer,
    /// sample rate; for ADTS also profile and channels).
    key: u32,
    /// MPEG: private, copyright and original bits.
    bits: u8,
    /// MPEG: the emphasis field (2 is reserved).
    emphasis: u8,
}

const BITRATES: [[[u16; 15]; 3]; 2] = [
    // MPEG-1: layer I, II, III
    [
        [
            0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
        ],
        [
            0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
        ],
        [
            0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
        ],
    ],
    // MPEG-2 and 2.5
    [
        [
            0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
        ],
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    ],
];

const RATES: [[u32; 3]; 3] = [
    [11_025, 12_000, 8_000],  // 2.5
    [22_050, 24_000, 16_000], // 2
    [44_100, 48_000, 32_000], // 1
];

/// An MPEG audio frame header at the start of `b`.
pub fn mpeg(b: &[u8]) -> Option<Frame> {
    if b.len() < 4 || b[0] != 0xFF || b[1] & 0xE0 != 0xE0 {
        return None;
    }
    let ver = (b[1] >> 3) & 3; // 0: 2.5, 1: reserved, 2: 2, 3: 1
    let layer = (b[1] >> 1) & 3; // 1: III, 2: II, 3: I
    let br = (b[2] >> 4) as usize;
    let sr = ((b[2] >> 2) & 3) as usize;
    if ver == 1 || layer == 0 || br == 0 || br == 15 || sr == 3 {
        return None;
    }
    let pad = u32::from((b[2] >> 1) & 1);
    let li = (3 - layer) as usize; // 0: I, 1: II, 2: III
    let vi = usize::from(ver != 3);
    let rate = RATES[if ver == 0 { 0 } else { ver as usize - 1 }][sr];
    let kbps = u32::from(BITRATES[vi][li][br]) * 1000;
    let len = match li {
        0 => (12 * kbps / rate + pad) * 4,
        2 if ver != 3 => 72 * kbps / rate + pad,
        _ => 144 * kbps / rate + pad,
    } as usize;
    if len < 4 {
        return None;
    }
    Some(Frame {
        len,
        key: (u32::from((b[1] >> 1) & 0x0F) << 2) | sr as u32,
        bits: (b[2] & 1) | (((b[3] >> 2) & 3) << 1),
        emphasis: b[3] & 3,
    })
}

/// An ADTS (AAC) frame header at the start of `b`.
pub fn adts(b: &[u8]) -> Option<Frame> {
    if b.len() < 7 || b[0] != 0xFF || b[1] & 0xF6 != 0xF0 {
        return None;
    }
    let sf = (b[2] >> 2) & 0x0F;
    if sf > 12 {
        return None;
    }
    let len = (usize::from(b[3] & 3) << 11) | (usize::from(b[4]) << 3) | usize::from(b[5] >> 5);
    let header = if b[1] & 1 == 0 { 9 } else { 7 };
    if len < header {
        return None;
    }
    let chans = ((b[2] & 1) << 2) | (b[3] >> 6);
    Some(Frame {
        len,
        key: (u32::from(b[1]) << 16)
            | (u32::from(b[2] >> 6) << 8)
            | (u32::from(sf) << 4)
            | u32::from(chans),
        bits: 0,
        emphasis: 0,
    })
}

type Parse = fn(&[u8]) -> Option<Frame>;

/// Whether `h` starts a chain of frame headers that agree: three in a row, or
/// two when the third would lie beyond `h`.
fn chain(h: &[u8], parse: Parse) -> bool {
    let Some(f) = parse(h) else {
        return false;
    };
    let mut pos = f.len;
    let mut count = 1;
    while pos + 7 <= h.len() {
        match parse(&h[pos..]) {
            Some(g) if g.key == f.key => {
                count += 1;
                if count >= 3 {
                    return true;
                }
                pos += g.len;
            }
            _ => return false,
        }
    }
    count >= 2
}

/// "mp3" or "adts" if `h` starts with a chain of their frames.
pub fn sync_chain(h: &[u8]) -> Option<&'static str> {
    if chain(h, mpeg) {
        Some("mp3")
    } else if chain(h, adts) {
        Some("adts")
    } else {
        None
    }
}

/// What follows the ID3v2 tags at the start of a file detected as MP3: a FLAC
/// or ADTS stream behind ID3 is that format.
pub fn after_id3(src: &mut dyn Bytes) -> io::Result<&'static str> {
    let mut pos = 0u64;
    for _ in 0..16 {
        let h = src.read(pos, 10)?;
        match id3::tag_size(&h) {
            Some(n) => pos += n,
            None => break,
        }
    }
    let h = src.read(pos, 4096)?;
    let skip = h.iter().take_while(|&&c| c == 0).count();
    let h = &h[skip..];
    Ok(if h.starts_with(b"fLaC") {
        "flac"
    } else if chain(h, adts) && !chain(h, mpeg) {
        "adts"
    } else {
        "mp3"
    })
}

/// Walks an MP3/MP2 (`is_adts` false) or ADTS AAC file.
pub fn walk(src: &mut dyn Bytes, a: &mut Analysis, is_adts: bool) -> io::Result<()> {
    let parse: Parse = if is_adts { adts } else { mpeg };
    let what = if is_adts { "AAC" } else { "MPEG audio" };
    let mut win = Win::new(src);
    let size = win.len();
    let mut pos = 0u64;
    while win.get(pos, 3)? == b"ID3" {
        match id3::walk(&mut win, a, pos)? {
            Some(t) => pos += t,
            None => break,
        }
    }
    let end = tail_tags(&mut win, a, pos.min(size))?;
    let mut gaps = Gaps::default();
    let mut key: Option<u32> = None;
    let mut frames = 0u64;
    let mut prev_bits: Option<u8> = None;
    let mut changes = 0u32;
    let mut emphasis = false;
    let mut bad_config = false;
    // leading zeros before the first frame are padding, not a gap
    while pos < end && win.byte(pos)? == Some(0) {
        pos += 1;
    }
    while pos < end {
        let h = win.get(pos, 10)?.to_vec();
        if let Some(f) = parse(&h).filter(|f| key.is_none_or(|k| k == f.key))
            && (key.is_some() || confirmed(&mut win, pos, f, end, parse)?)
        {
            if pos + f.len as u64 > end {
                if end == size {
                    a.signal(
                        "truncated",
                        format!(
                            "the last {what} frame at offset {pos} needs {} bytes, the file ends after {}",
                            f.len,
                            end - pos
                        ),
                        Some(pos),
                    );
                    pos = end;
                }
                break;
            }
            key = Some(f.key);
            frames += 1;
            if let Some(p) = prev_bits
                && p != f.bits
            {
                changes += 1;
            }
            prev_bits = Some(f.bits);
            emphasis |= !is_adts && f.emphasis == 2;
            pos += f.len as u64;
            continue;
        }
        // tags between the frames, as in files joined from several tracks
        if h.starts_with(b"ID3")
            && let Some(t) = id3::walk(&mut win, a, pos)?
        {
            pos += t;
            continue;
        }
        if h.starts_with(b"TAG") && pos + 128 <= end && frames > 0 {
            let t = win.get(pos + 3, 125)?.to_vec();
            a.region(
                crate::analysis::RegionKind::Metadata,
                "ID3v1 tag",
                pos + 3,
                t,
            );
            pos += 128;
            continue;
        }
        if !is_adts && !bad_config && bad_header(&h, key) {
            bad_config = true;
            a.signal(
                "audio:bad-config",
                format!(
                    "an MPEG audio frame header at offset {pos} uses a reserved bitrate or sample rate"
                ),
                Some(pos),
            );
        }
        match resync(&mut win, pos + 1, end, parse, key)? {
            Some(q) => {
                gaps.add(pos, q);
                pos = q;
            }
            None => break,
        }
    }
    gaps.report(&mut win, a, what)?;
    if changes > 2 {
        a.signal(
            "audio:mp3-header-bits",
            format!(
                "the private, copyright or original bit changes {changes} times between the {frames} frames"
            ),
            None,
        );
    }
    if emphasis {
        a.signal(
            "audio:mp3-header-bits",
            "MPEG audio frames use the reserved emphasis value",
            None,
        );
    }
    if pos < end {
        trailing(
            win.src,
            a,
            pos,
            if is_adts { "AAC stream" } else { "MP3 audio" },
        )?;
    }
    Ok(())
}

/// A sync word with the stream's version and layer, but bitrate index 15 or
/// sample-rate index 3, which no encoder writes.
fn bad_header(h: &[u8], key: Option<u32>) -> bool {
    if h.len() < 4 || h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        return false;
    }
    let same = key.is_none_or(|k| (k >> 2) == u32::from((h[1] >> 1) & 0x0F));
    same && ((h[2] >> 4) == 15 || (h[2] >> 2) & 3 == 3)
        && (h[1] >> 3) & 3 != 1
        && (h[1] >> 1) & 3 != 0
}

/// Whether the frame `f` at `pos` is followed by another of the same stream
/// (or ends exactly at `end`).
fn confirmed(win: &mut Win<'_>, pos: u64, f: Frame, end: u64, parse: Parse) -> io::Result<bool> {
    let next = pos + f.len as u64;
    if next >= end {
        return Ok(next == end);
    }
    let h = win.get(next, 10)?;
    Ok(parse(h).is_some_and(|g| g.key == f.key))
}

/// The next frame of the stream after a gap, at or after `from`: a header
/// whose next frame follows where it says.
fn resync(
    win: &mut Win<'_>,
    from: u64,
    end: u64,
    parse: Parse,
    key: Option<u32>,
) -> io::Result<Option<u64>> {
    let mut p = from;
    while p + 4 <= end {
        let chunk = win.get(p, 65_536)?.to_vec();
        if chunk.is_empty() {
            break;
        }
        for (i, &c) in chunk.iter().enumerate() {
            let q = p + i as u64;
            if q + 4 > end {
                return Ok(None);
            }
            if c != 0xFF {
                continue;
            }
            let h = win.get(q, 10)?.to_vec();
            if let Some(f) = parse(&h).filter(|f| key.is_none_or(|k| k == f.key))
                && confirmed(win, q, f, end, parse)?
            {
                return Ok(Some(q));
            }
        }
        p += chunk.len() as u64;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_lengths() {
        // MPEG-1 layer III, 128 kbit/s, 44.1 kHz, no padding: 417 bytes
        assert_eq!(mpeg(&[0xFF, 0xFB, 0x90, 0x64]).unwrap().len, 417);
        // with padding
        assert_eq!(mpeg(&[0xFF, 0xFB, 0x92, 0x64]).unwrap().len, 418);
        // MPEG-2 layer III, 64 kbit/s, 22.05 kHz: 208 bytes
        assert_eq!(mpeg(&[0xFF, 0xF3, 0x80, 0xC4]).unwrap().len, 208);
        // reserved bitrate and sample rate
        assert!(mpeg(&[0xFF, 0xFB, 0xF0, 0x64]).is_none());
        assert!(mpeg(&[0xFF, 0xFB, 0x9C, 0x64]).is_none());
        // ADTS, AAC-LC 44.1 kHz stereo, 371 bytes
        let h = [0xFF, 0xF1, 0x50, 0x80, 0x2E, 0x7F, 0xFC];
        assert_eq!(adts(&h).unwrap().len, 371);
    }
}
