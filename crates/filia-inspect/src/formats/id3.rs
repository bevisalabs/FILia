//! ID3v2 tags (2.2, 2.3, 2.4) in front of MP3, AAC and FLAC streams, in the
//! `id3 ` chunk of WAV and AIFF files, and appended at the end: frames walked
//! with their sizes checked, text frames into regions, pictures and objects
//! checked as files of their own, padding that must be zero, frame ids no
//! tagger writes.

use crate::analysis::{Analysis, Embedded, MAX_REGION, RegionKind};
use crate::formats::audio::{Win, filler};
use crate::source::be32;
use std::io;

/// A synchsafe 28-bit integer (four bytes of 7 bits); `None` if a high bit is set.
pub fn synchsafe(b: &[u8]) -> Option<u32> {
    if b.len() < 4 || b[..4].iter().any(|&c| c & 0x80 != 0) {
        return None;
    }
    Some(b[..4].iter().fold(0u32, |v, &c| (v << 7) | u32::from(c)))
}

/// The whole size of the ID3v2 tag at the start of `h` (header, body and
/// footer), if `h` starts with one.
pub fn tag_size(h: &[u8]) -> Option<u64> {
    if !h.starts_with(b"ID3") || h.len() < 10 || !(2..=4).contains(&h[3]) {
        return None;
    }
    let size = u64::from(synchsafe(&h[6..10])?);
    let footer = if h[3] == 4 && h[5] & 0x10 != 0 { 10 } else { 0 };
    Some(10 + size + footer)
}

/// Frame ids of ID3v2.3 and 2.4, plus the iTunes, podcast and chapter frames
/// and the X… frames tag editors write for 2.4 frames in a 2.3 tag.
const FRAMES: &[&str] = &[
    "AENC", "APIC", "ASPI", "COMM", "COMR", "ENCR", "EQU2", "EQUA", "ETCO", "GEOB", "GRID", "IPLS",
    "LINK", "MCDI", "MLLT", "OWNE", "PCNT", "POPM", "POSS", "PRIV", "RBUF", "RVA2", "RVAD", "RVRB",
    "SEEK", "SIGN", "SYLT", "SYTC", "TALB", "TBPM", "TCOM", "TCON", "TCOP", "TDAT", "TDEN", "TDLY",
    "TDOR", "TDRC", "TDRL", "TDTG", "TENC", "TEXT", "TFLT", "TIME", "TIPL", "TIT1", "TIT2", "TIT3",
    "TKEY", "TLAN", "TLEN", "TMCL", "TMED", "TMOO", "TOAL", "TOFN", "TOLY", "TOPE", "TORY", "TOWN",
    "TPE1", "TPE2", "TPE3", "TPE4", "TPOS", "TPRO", "TPUB", "TRCK", "TRDA", "TRSN", "TRSO", "TSIZ",
    "TSOA", "TSOP", "TSOT", "TSRC", "TSSE", "TSST", "TXXX", "TYER", "UFID", "USER", "USLT", "WCOM",
    "WCOP", "WOAF", "WOAR", "WOAS", "WORS", "WPAY", "WPUB", "WXXX", // non-standard but common
    "TCMP", "TSO2", "TSOC", "TCAT", "TDES", "TGID", "TKWD", "WFED", "PCST", "GRP1", "MVNM", "MVIN",
    "CHAP", "CTOC", "RGAD", "NCON", "XRVA", "XSOP", "XDOR", "XSOA", "XSOT", "TSOM",
];

/// Frame ids of ID3v2.2.
const FRAMES_22: &[&str] = &[
    "BUF", "CNT", "COM", "CRA", "CRM", "ETC", "EQU", "GEO", "IPL", "LNK", "MCI", "MLL", "PIC",
    "POP", "REV", "RVA", "SLT", "STC", "TAL", "TBP", "TCM", "TCO", "TCR", "TDA", "TDY", "TEN",
    "TFT", "TIM", "TKE", "TLA", "TLE", "TMT", "TOA", "TOF", "TOL", "TOR", "TOT", "TP1", "TP2",
    "TP3", "TP4", "TPA", "TPB", "TRC", "TRD", "TRK", "TSI", "TSS", "TT1", "TT2", "TT3", "TXT",
    "TXX", "TYE", "UFI", "ULT", "WAF", "WAR", "WAS", "WCM", "WCP", "WPB", "WXX", "TCP", "TS2",
    "TSC", "TSA", "TSP", "TST", "PCS", "TDS", "TID", "TKW", "TCT", "WFD", "GP1", "MVN", "MVI",
];

/// Owners of `PRIV` frames that common software writes.
const PRIV_OWNERS: &[&str] = &[
    "WM/",
    "www.amazon.com",
    "AverageLevel",
    "PeakValue",
    "com.apple.streaming",
    "Google/",
    "XMP",
    "iTunes",
    "PeakValue",
    "ZuneAlbum",
    "ZuneCollection",
    "ZuneMedia",
    "ZuneUser",
];

/// Walks the ID3v2 tag at `at` (which starts with `ID3`). Returns its whole
/// size, or `None` if the header is not one.
pub fn walk(win: &mut Win<'_>, a: &mut Analysis, at: u64) -> io::Result<Option<u64>> {
    let h = win.get(at, 10)?.to_vec();
    let Some(total) = tag_size(&h) else {
        if h.starts_with(b"ID3") && h.len() == 10 {
            a.signal(
                "bounds",
                format!("an ID3v2 tag at offset {at} has an invalid header"),
                Some(at),
            );
        }
        return Ok(None);
    };
    let ver = h[3];
    let flags = h[5];
    let size = (u64::from(synchsafe(&h[6..10]).unwrap_or(0))).min(total - 10);
    if at + 10 + size > win.len() {
        a.signal(
            "bounds",
            format!("the ID3v2 tag at offset {at} claims {size} bytes, beyond the end of the file"),
            Some(at),
        );
        return Ok(Some(total));
    }
    let mut body = win.src.read(at + 10, size as usize)?;
    let unsync = flags & 0x80 != 0 && ver < 4;
    if unsync {
        body = resync(&body);
    }
    let base = at + 10;
    let mut p = 0usize;
    // extended header
    if flags & 0x40 != 0 && ver >= 3 {
        let n = if ver == 3 {
            be32(&body, 0).map(|n| n as usize + 4)
        } else {
            synchsafe(&body).map(|n| n as usize)
        };
        match n {
            Some(n) if n <= body.len() => p = n,
            _ => {
                a.signal(
                    "bounds",
                    format!("the extended header of the ID3v2 tag at offset {at} is too long"),
                    Some(base),
                );
                return Ok(Some(total));
            }
        }
    }
    let (idlen, hlen) = if ver == 2 { (3, 6) } else { (4, 10) };
    let mut frames = 0u32;
    let mut unknown: Vec<String> = Vec::new();
    while p + hlen <= body.len() {
        let id = &body[p..p + idlen];
        if id[0] == 0 {
            break;
        }
        if !id
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            // not a frame: the rest is padding (or junk)
            break;
        }
        frames += 1;
        if frames > 10_000 {
            a.signal(
                "bounds",
                "more than 10,000 ID3v2 frames",
                Some(base + p as u64),
            );
            return Ok(Some(total));
        }
        let fsize = match ver {
            2 => u32::from_be_bytes([0, body[p + 3], body[p + 4], body[p + 5]]) as usize,
            3 => be32(&body, p + 4).unwrap_or(0) as usize,
            _ => frame_size_24(&body, p),
        };
        let name = String::from_utf8_lossy(id).into_owned();
        let start = p + hlen;
        if start + fsize > body.len() {
            a.signal(
                "bounds",
                format!(
                    "ID3v2 frame {name} at offset {} claims {fsize} bytes, beyond its tag",
                    base + p as u64
                ),
                Some(base + p as u64),
            );
            return Ok(Some(total));
        }
        let known = if ver == 2 {
            FRAMES_22.contains(&name.as_str())
        } else {
            FRAMES.contains(&name.as_str())
        };
        if !known && unknown.len() < 8 && !unknown.contains(&name) {
            unknown.push(name.clone());
        }
        // compressed, encrypted or per-frame unsynchronised: not read as it is
        let (f1, f2) = if ver == 2 {
            (0, 0)
        } else {
            (body[p + 8], body[p + 9])
        };
        let opaque = match ver {
            3 => f2 & 0xC0 != 0,
            4 => f2 & 0x0E != 0,
            _ => false,
        };
        let _ = f1;
        let data = &body[start..start + fsize];
        // file offsets are exact only without unsynchronisation
        let off = base + start as u64;
        if !opaque {
            frame(a, ver, &name, data, off, !unsync);
        }
        p = start + fsize;
    }
    if !unknown.is_empty() {
        a.signal(
            "audio:unknown-block",
            format!(
                "ID3v2 frames no tag editor writes: {}",
                crate::visible(&unknown.join(", "))
            ),
            Some(base),
        );
    }
    if p < body.len() {
        filler(a, "ID3v2 padding", base + p as u64, &body[p..]);
    }
    Ok(Some(total))
}

/// A 2.4 frame size: synchsafe, but iTunes wrote plain integers; take the one
/// after which the next frame starts (as mutagen does).
fn frame_size_24(body: &[u8], p: usize) -> usize {
    let plain = be32(body, p + 4).unwrap_or(0) as usize;
    let Some(safe) = synchsafe(&body[p + 4..p + 8]).map(|n| n as usize) else {
        return plain;
    };
    if safe == plain {
        return safe;
    }
    let next_ok = |n: usize| {
        let q = p + 10 + n;
        q == body.len()
            || body.get(q).is_some_and(|&c| c == 0)
            || body.get(q..q + 4).is_some_and(|id| {
                id.iter()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            })
    };
    if !next_ok(safe) && next_ok(plain) {
        plain
    } else {
        safe
    }
}

/// Removes ID3 unsynchronisation (`FF 00` → `FF`).
fn resync(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        out.push(b[i]);
        if b[i] == 0xFF && b.get(i + 1) == Some(&0) {
            i += 1;
        }
        i += 1;
    }
    out
}

/// Text in an ID3 encoding (0 Latin-1, 1 UTF-16 with BOM, 2 UTF-16BE, 3 UTF-8) as UTF-8.
fn text(enc: u8, b: &[u8]) -> Vec<u8> {
    match enc {
        1 | 2 => {
            let mut le = enc == 1;
            let mut s = b;
            if s.starts_with(&[0xFF, 0xFE]) {
                le = true;
                s = &s[2..];
            } else if s.starts_with(&[0xFE, 0xFF]) {
                le = false;
                s = &s[2..];
            } else if enc == 2 {
                le = false;
            }
            let units: Vec<u16> = s
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| {
                    if le {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units).into_bytes()
        }
        0 => b
            .iter()
            .map(|&c| c as char)
            .collect::<String>()
            .into_bytes(),
        _ => b.to_vec(),
    }
}

/// Splits off a string terminated in encoding `enc` (one zero byte, or two
/// aligned ones for UTF-16).
fn cstr(enc: u8, b: &[u8]) -> (&[u8], &[u8]) {
    if enc == 1 || enc == 2 {
        let mut i = 0;
        while i + 1 < b.len() {
            if b[i] == 0 && b[i + 1] == 0 {
                return (&b[..i], &b[i + 2..]);
            }
            i += 2;
        }
        (b, &[])
    } else {
        match b.iter().position(|&c| c == 0) {
            Some(i) => (&b[..i], &b[i + 1..]),
            None => (b, &[]),
        }
    }
}

/// One frame's content.
fn frame(a: &mut Analysis, ver: u8, id: &str, data: &[u8], off: u64, exact: bool) {
    let loc = format!("ID3v2 {}", crate::visible(id));
    let first = id.as_bytes()[0];
    let picture = id == "APIC" || id == "PIC";
    let object = id == "GEOB" || id == "GEO";
    if picture || object {
        let Some((&enc, rest)) = data.split_first() else {
            return;
        };
        let (mime, rest) = if id == "PIC" {
            (rest.get(..3).unwrap_or(rest), rest.get(3..).unwrap_or(&[]))
        } else {
            cstr(0, rest)
        };
        let (name, rest) = if object {
            cstr(enc, rest)
        } else {
            (&[][..], rest)
        };
        let rest = if picture {
            rest.get(1..).unwrap_or(&[])
        } else {
            rest
        };
        let (desc, payload) = cstr(enc, rest);
        let mut t = mime.to_vec();
        for part in [name, desc] {
            if !part.is_empty() {
                t.push(b'\n');
                t.extend(text(enc, part));
            }
        }
        a.region_decoded(RegionKind::Metadata, loc.clone(), off, t);
        if mime == b"-->" {
            // a link instead of a picture
            a.region(
                RegionKind::Metadata,
                format!("{loc} link"),
                off,
                payload.to_vec(),
            );
        } else if !payload.is_empty() {
            let start = off + (data.len() - payload.len()) as u64;
            if exact {
                a.embedded.push(Embedded {
                    label: format!("ID3v2 {} payload", crate::visible(id)),
                    start,
                    len: payload.len() as u64,
                });
            } else {
                a.region_decoded(
                    RegionKind::Metadata,
                    format!("{loc} payload"),
                    start,
                    payload[..payload.len().min(MAX_REGION)].to_vec(),
                );
            }
        }
        return;
    }
    if id == "PRIV" {
        let (owner, payload) = cstr(0, data);
        let owner_s = String::from_utf8_lossy(owner);
        if payload.len() > 4096 && !PRIV_OWNERS.iter().any(|o| owner_s.starts_with(o)) {
            a.signal(
                "audio:unknown-block",
                format!(
                    "ID3v2 PRIV frame of {} bytes from {}",
                    payload.len(),
                    crate::visible(&owner_s)
                ),
                Some(off),
            );
        }
        a.region(
            RegionKind::Metadata,
            loc,
            off,
            data[..data.len().min(MAX_REGION)].to_vec(),
        );
        return;
    }
    let textual = first == b'T'
        || first == b'W'
        || matches!(
            id,
            "COMM" | "COM" | "USLT" | "ULT" | "USER" | "IPLS" | "IPL" | "OWNE" | "SYLT" | "SLT"
        );
    if !textual {
        return;
    }
    let _ = ver;
    // URL frames (W…, not WXXX) are Latin-1 without an encoding byte
    if first == b'W' && id != "WXXX" && id != "WXX" {
        a.region(RegionKind::Metadata, loc, off, data.to_vec());
        return;
    }
    let Some((&enc, rest)) = data.split_first() else {
        return;
    };
    let body = match id {
        // language and short description first
        "COMM" | "COM" | "USLT" | "ULT" => {
            let r = rest.get(3..).unwrap_or(&[]);
            let (d, t) = cstr(enc, r);
            let mut v = text(enc, d);
            v.push(b'\n');
            v.extend(text(enc, t));
            v
        }
        _ => text(enc, rest),
    };
    let body: Vec<u8> = body
        .into_iter()
        .map(|c| if c == 0 { b'\n' } else { c })
        .collect();
    a.region_decoded(RegionKind::Metadata, loc, off + 1, body);
}
