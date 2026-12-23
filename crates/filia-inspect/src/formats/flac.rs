//! FLAC (RFC 9639): the metadata blocks (STREAMINFO checked, PADDING that
//! must be zero, APPLICATION ids against the IANA registry, reserved block
//! types, Vorbis comments into regions, pictures checked as files), then the
//! frames. FLAC frames carry no length, so each frame is walked to its end:
//! the header (CRC-8), every subframe down to the Rice-coded residual
//! (lengths only; no sample is reconstructed) and the CRC-16 behind it. What
//! follows the last frame is data after the end; bytes between frames are a
//! gap.

use crate::analysis::{Analysis, Embedded, MAX_REGION, RegionKind, trailing};
use crate::formats::audio::{Gaps, Win, filler, tail_tags};
use crate::formats::id3;
use crate::source::{Bytes, be32};
use std::io;

/// APPLICATION ids registered with IANA (RFC 9639 §12.2).
const APP_IDS: &[&[u8; 4]] = &[
    b"ATCH", b"BSOL", b"BUGS", b"Cues", b"Fica", b"Ftol", b"MOTB", b"MPSE", b"MuML", b"RIFF",
    b"SFFL", b"SONY", b"SQEZ", b"TtWv", b"UITS", b"aiff", b"imag", b"peem", b"qfst", b"riff",
    b"tune", b"xbat", b"xmcd",
];

#[derive(Default, Clone, Copy)]
struct Info {
    bps: u32,
}

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let mut win = Win::new(src);
    let size = win.len();
    let mut pos = 0u64;
    while win.get(pos, 3)? == b"ID3" {
        match id3::walk(&mut win, a, pos)? {
            Some(t) => pos += t,
            None => break,
        }
    }
    if win.get(pos, 4)? != b"fLaC" {
        return Ok(());
    }
    pos += 4;
    let mut info = None;
    let mut blocks = 0u32;
    let mut unknown: Vec<String> = Vec::new();
    loop {
        blocks += 1;
        if blocks > 10_000 {
            a.signal("bounds", "more than 10,000 FLAC metadata blocks", Some(pos));
            return Ok(());
        }
        let h = win.get(pos, 4)?.to_vec();
        if h.len() < 4 {
            a.signal(
                "truncated",
                "the file ends inside the FLAC metadata",
                Some(pos),
            );
            return Ok(());
        }
        let last = h[0] & 0x80 != 0;
        let kind = h[0] & 0x7F;
        let len = u64::from(u32::from_be_bytes([0, h[1], h[2], h[3]]));
        let body = pos + 4;
        if body + len > size {
            a.signal(
                "bounds",
                format!(
                    "FLAC metadata block {kind} at offset {pos} claims {len} bytes, beyond the end of the file"
                ),
                Some(pos),
            );
            return Ok(());
        }
        match kind {
            0 => {
                if blocks != 1 || info.is_some() {
                    a.signal(
                        "audio:bad-config",
                        "a FLAC STREAMINFO block that is not the first or not the only one",
                        Some(pos),
                    );
                }
                let d = win.get(body, 34)?.to_vec();
                if len != 34 {
                    a.signal(
                        "audio:bad-config",
                        format!("a FLAC STREAMINFO block of {len} bytes instead of 34"),
                        Some(pos),
                    );
                } else if info.is_none() {
                    info = Some(streaminfo(a, &d, pos));
                }
            }
            1 => {
                let d = win.get(body, (len as usize).min(MAX_REGION))?.to_vec();
                filler(a, "FLAC PADDING block", body, &d);
            }
            2 => {
                let d = win.get(body, (len as usize).min(MAX_REGION))?.to_vec();
                let id = d.get(..4).unwrap_or(&[]).to_vec();
                let shown = crate::visible(&String::from_utf8_lossy(&id));
                if !APP_IDS.iter().any(|k| k[..] == id[..]) && unknown.len() < 8 {
                    unknown.push(format!("APPLICATION {shown}"));
                }
                a.region(
                    RegionKind::Metadata,
                    format!("FLAC APPLICATION {shown}"),
                    body,
                    d,
                );
            }
            4 => {
                let d = win.get(body, (len as usize).min(MAX_REGION))?.to_vec();
                a.region(RegionKind::Metadata, "FLAC Vorbis comment", body, d);
            }
            6 => picture(&mut win, a, body, len)?,
            3 | 5 => {}
            127 => {
                a.signal(
                    "audio:bad-config",
                    "a FLAC metadata block of the forbidden type 127",
                    Some(pos),
                );
                return Ok(());
            }
            k => {
                if unknown.len() < 8 {
                    unknown.push(format!("reserved block type {k}"));
                }
            }
        }
        pos = body + len;
        if last {
            break;
        }
    }
    if !unknown.is_empty() {
        a.signal(
            "audio:unknown-block",
            format!("FLAC metadata no known tool writes: {}", unknown.join(", ")),
            None,
        );
    }
    let end = tail_tags(&mut win, a, pos)?;
    frames(&mut win, a, pos, end, info.unwrap_or_default())
}

fn streaminfo(a: &mut Analysis, d: &[u8], at: u64) -> Info {
    let min = u32::from(u16::from_be_bytes([d[0], d[1]]));
    let max = u32::from(u16::from_be_bytes([d[2], d[3]]));
    let rate = (u32::from(d[10]) << 12) | (u32::from(d[11]) << 4) | u32::from(d[12] >> 4);
    let bps = ((u32::from(d[12] & 1) << 4) | u32::from(d[13] >> 4)) + 1;
    let mut bad = Vec::new();
    if min < 16 || max < min {
        bad.push(format!("block sizes {min} to {max}"));
    }
    if rate == 0 {
        bad.push("a sample rate of 0".into());
    }
    if bps < 4 {
        bad.push(format!("{bps} bits per sample"));
    }
    if !bad.is_empty() {
        a.signal(
            "audio:bad-config",
            format!("the FLAC STREAMINFO says {}", bad.join(", ")),
            Some(at),
        );
    }
    Info { bps }
}

/// A PICTURE block: its type and description into a region, the picture
/// checked as a file.
fn picture(win: &mut Win<'_>, a: &mut Analysis, body: u64, len: u64) -> io::Result<()> {
    let head = win.get(body, (len as usize).min(1 << 16))?.to_vec();
    let field = |p: usize| be32(&head, p).map(|n| n as usize);
    let parse = || -> Option<(Vec<u8>, usize, usize)> {
        let ml = field(4)?;
        let mime = head.get(8..8usize.checked_add(ml)?)?.to_vec();
        let dl = field(8 + ml)?;
        let desc = head.get(12 + ml..(12 + ml).checked_add(dl)?)?;
        let p = 12 + ml + dl + 16;
        let n = field(p)?;
        let mut t = mime;
        t.push(b'\n');
        t.extend_from_slice(desc);
        Some((t, p + 4, n))
    };
    match parse() {
        Some((text, data, n)) if (data as u64).saturating_add(n as u64) <= len => {
            a.region_decoded(RegionKind::Metadata, "FLAC PICTURE", body + 4, text);
            if n > 0 {
                a.embedded.push(Embedded {
                    label: "FLAC PICTURE".into(),
                    start: body + data as u64,
                    len: n as u64,
                });
            }
        }
        _ => a.signal(
            "bounds",
            format!("a FLAC PICTURE block at offset {body} has fields beyond its {len} bytes"),
            Some(body),
        ),
    }
    Ok(())
}

fn crc8(b: &[u8]) -> u8 {
    let mut c = 0u8;
    for &x in b {
        c ^= x;
        for _ in 0..8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ 0x07
            } else {
                c << 1
            };
        }
    }
    c
}

static CRC16: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u16) << 8;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000 != 0 {
                (c << 1) ^ 0x8005
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

fn crc16(b: &[u8]) -> u16 {
    b.iter().fold(0u16, |c, &x| {
        (c << 8) ^ CRC16[usize::from((c >> 8) as u8 ^ x)]
    })
}

/// A frame header.
#[derive(Debug, Clone, Copy)]
struct Header {
    len: usize,
    block: u32,
    bps: u32,
    channels: u32,
    /// Channel assignment (0–7 independent, 8 left/side, 9 side/right, 10 mid/side).
    assign: u8,
}

/// The frame header at the start of `b`, checked with its CRC-8.
fn header(b: &[u8], info: Info) -> Option<Header> {
    if b.len() < 6 || b[0] != 0xFF || b[1] & 0xFE != 0xF8 {
        return None;
    }
    let bs = b[2] >> 4;
    let sr = b[2] & 15;
    let assign = b[3] >> 4;
    let ss = (b[3] >> 1) & 7;
    if bs == 0 || sr == 15 || assign > 10 || ss == 3 || b[3] & 1 != 0 {
        return None;
    }
    // the coded frame or sample number, UTF-8 style
    let lead = b[4].leading_ones() as usize;
    let n = match lead {
        0 => 1,
        2..=7 => lead,
        _ => return None,
    };
    if b.len() < 4 + n || !b[5..4 + n].iter().all(|&c| c & 0xC0 == 0x80) {
        return None;
    }
    let mut p = 4 + n;
    let block = match bs {
        1 => 192,
        2..=5 => 576 << (bs - 2),
        6 => {
            p += 1;
            u32::from(*b.get(p - 1)?) + 1
        }
        7 => {
            p += 2;
            u32::from(u16::from_be_bytes([*b.get(p - 2)?, *b.get(p - 1)?])) + 1
        }
        _ => 256 << (bs - 8),
    };
    p += match sr {
        12 => 1,
        13 | 14 => 2,
        _ => 0,
    };
    let crc = *b.get(p)?;
    if crc8(&b[..p]) != crc {
        return None;
    }
    let bps = match ss {
        0 => info.bps,
        1 => 8,
        2 => 12,
        4 => 16,
        5 => 20,
        6 => 24,
        _ => 32,
    };
    let channels = if assign < 8 { u32::from(assign) + 1 } else { 2 };
    if bps == 0 || bps > 32 {
        return None;
    }
    Some(Header {
        len: p + 1,
        block,
        bps,
        channels,
        assign,
    })
}

/// Reads bits, most significant first.
struct Bits<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Bits<'_> {
    fn total(&self) -> usize {
        self.b.len() * 8
    }

    fn word(&self) -> u64 {
        let i = self.pos / 8;
        let mut w = [0u8; 8];
        let n = self.b.len().saturating_sub(i).min(8);
        w[..n].copy_from_slice(&self.b[i..i + n]);
        u64::from_be_bytes(w) << (self.pos % 8)
    }

    fn read(&mut self, n: u32) -> Option<u64> {
        if n == 0 {
            return Some(0);
        }
        if n > 56 || self.pos + n as usize > self.total() {
            return None;
        }
        let v = self.word() >> (64 - n);
        self.pos += n as usize;
        Some(v)
    }

    fn skip(&mut self, n: u64) -> Option<()> {
        let to = (self.pos as u64).checked_add(n)?;
        if to > self.total() as u64 {
            return None;
        }
        self.pos = to as usize;
        Some(())
    }

    /// Zeros up to and including the next one bit.
    fn unary(&mut self) -> Option<()> {
        loop {
            if self.pos >= self.total() {
                return None;
            }
            let w = self.word();
            let valid = 64 - (self.pos % 8) as u32;
            let lz = w.leading_zeros();
            if lz < valid {
                self.pos += lz as usize + 1;
                return (self.pos <= self.total()).then_some(());
            }
            self.pos += valid as usize;
        }
    }
}

/// Walks one frame in `b` (which starts with header `h`); returns its length
/// with the CRC-16, or `None` if a subframe is not valid or `b` ends first.
fn frame_len(b: &[u8], h: Header) -> Option<usize> {
    let mut r = Bits { b, pos: h.len * 8 };
    for ch in 0..h.channels {
        let side = matches!((h.assign, ch), (8, 1) | (9, 0) | (10, 1));
        let mut bps = h.bps + u32::from(side);
        if r.read(1)? != 0 {
            return None;
        }
        let t = r.read(6)? as u32;
        if r.read(1)? == 1 {
            let before = r.pos;
            r.unary()?;
            let wasted = (r.pos - before) as u32;
            if wasted >= bps {
                return None;
            }
            bps -= wasted;
        }
        let block = u64::from(h.block);
        match t {
            0 => r.skip(u64::from(bps))?,
            1 => r.skip(block * u64::from(bps))?,
            8..=12 => {
                let order = t - 8;
                r.skip(u64::from(order) * u64::from(bps))?;
                residual(&mut r, block, order)?;
            }
            32..=63 => {
                let order = t - 31;
                r.skip(u64::from(order) * u64::from(bps))?;
                let prec = r.read(4)? as u32;
                if prec == 15 {
                    return None;
                }
                r.skip(5)?;
                r.skip(u64::from(order) * u64::from(prec + 1))?;
                residual(&mut r, block, order)?;
            }
            _ => return None,
        }
    }
    let end = r.pos.div_ceil(8) + 2;
    (end <= b.len()).then_some(end)
}

fn residual(r: &mut Bits<'_>, block: u64, order: u32) -> Option<()> {
    let method = r.read(2)?;
    if method > 1 {
        return None;
    }
    let pbits = if method == 0 { 4 } else { 5 };
    let escape = (1u64 << pbits) - 1;
    let po = r.read(4)? as u32;
    let parts = 1u64 << po;
    if !block.is_multiple_of(parts) || block / parts < u64::from(order) {
        return None;
    }
    for i in 0..parts {
        let n = block / parts - if i == 0 { u64::from(order) } else { 0 };
        let k = r.read(pbits)?;
        if k == escape {
            let bits = r.read(5)?;
            r.skip(n * bits)?;
        } else {
            for _ in 0..n {
                r.unary()?;
                r.skip(k)?;
            }
        }
    }
    Some(())
}

/// The frames in `[start, end)`.
fn frames(win: &mut Win<'_>, a: &mut Analysis, start: u64, end: u64, info: Info) -> io::Result<()> {
    let mut pos = start;
    let mut gaps = Gaps::default();
    let mut bad_crc = 0u64;
    let mut damaged = 0u64;
    let mut count = 0u64;
    // whether `pos` is the end of a frame that was walked completely
    let mut clean = true;
    let mut first_bad = None;
    while pos < end {
        crate::source::check_time()?;
        let h = win.get(pos, 32)?.to_vec();
        if let Some(hd) = header(&h, info) {
            let bound = 64
                + hd.channels as usize
                    * ((hd.block as usize * (hd.bps as usize + 2)).div_ceil(8) + 64)
                    * 2;
            let avail = (end - pos) as usize;
            let b = win.get(pos, bound.min(avail))?.to_vec();
            if let Some(n) = frame_len(&b, hd) {
                count += 1;
                if crc16(&b[..n]) != 0 {
                    bad_crc += 1;
                    first_bad.get_or_insert(pos);
                }
                pos += n as u64;
                clean = true;
                continue;
            }
            if bound > avail && end == win.len() {
                a.signal(
                    "truncated",
                    format!("the last FLAC frame at offset {pos} is cut off"),
                    Some(pos),
                );
                return gaps.report(win, a, "FLAC");
            }
            damaged += 1;
            first_bad.get_or_insert(pos);
            clean = false;
        }
        // look for the next frame
        match resync(win, pos + 1, end, info)? {
            Some(q) => {
                if clean {
                    gaps.add(pos, q);
                }
                pos = q;
            }
            None => break,
        }
    }
    gaps.report(win, a, "FLAC")?;
    if bad_crc + damaged > 0 {
        a.signal(
            "crc",
            format!(
                "{bad_crc} of {count} FLAC frames fail their CRC-16, {damaged} frames do not parse"
            ),
            first_bad,
        );
    }
    if pos < end && clean {
        trailing(win.src, a, pos, "FLAC audio")?;
    }
    Ok(())
}

fn resync(win: &mut Win<'_>, from: u64, end: u64, info: Info) -> io::Result<Option<u64>> {
    let mut p = from;
    while p + 6 <= end {
        let chunk = win.get(p, 65_536)?.to_vec();
        if chunk.is_empty() {
            break;
        }
        for i in 0..chunk.len() {
            let q = p + i as u64;
            if q + 6 > end {
                return Ok(None);
            }
            if chunk[i] != 0xFF || chunk.get(i + 1).is_some_and(|&c| c & 0xFE != 0xF8) {
                continue;
            }
            let h = win.get(q, 32)?.to_vec();
            if header(&h, info).is_some() {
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
    fn crcs() {
        // check values of "123456789": CRC-8 (poly 7) and CRC-16/UMTS (poly 0x8005)
        assert_eq!(crc8(b"123456789"), 0xF4);
        assert_eq!(crc16(b"123456789"), 0xFEE8);
    }
}
