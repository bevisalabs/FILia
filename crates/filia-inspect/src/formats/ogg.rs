//! Ogg (RFC 3533) with Opus, Vorbis, FLAC or Speex: every page (capture
//! pattern, version, CRC-32, segment table), the logical streams and their
//! codecs from their first packet, chained streams, the comment headers
//! (OpusTags, Vorbis comments) into regions and the OpusTags padding, bytes
//! between pages and after the last one.

use crate::analysis::{Analysis, MAX_REGION, RegionKind, trailing};
use crate::formats::audio::{Gaps, Win, filler};
use crate::source::{Bytes, le32};
use std::collections::HashMap;
use std::io;

static CRC: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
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

fn crc(page: &[u8]) -> u32 {
    page.iter().enumerate().fold(0u32, |c, (i, &x)| {
        // the CRC field itself counts as zero
        let x = if (22..26).contains(&i) { 0 } else { x };
        (c << 8) ^ CRC[usize::from((c >> 24) as u8 ^ x)]
    })
}

/// The codec of a logical stream, from its first packet.
fn codec(p: &[u8]) -> &'static str {
    if p.starts_with(b"OpusHead") {
        "Opus"
    } else if p.starts_with(b"\x01vorbis") {
        "Vorbis"
    } else if p.starts_with(b"\x7FFLAC") {
        "FLAC"
    } else if p.starts_with(b"Speex   ") {
        "Speex"
    } else if p.starts_with(b"\x80theora") {
        "Theora"
    } else if p.starts_with(b"fishead\0") || p.starts_with(b"fisbone\0") {
        "Skeleton"
    } else if p.starts_with(b"\x80kate") {
        "Kate"
    } else if p.starts_with(b"OVP80") {
        "VP8"
    } else if p.starts_with(b"\x80daala") {
        "Daala"
    } else {
        "unknown"
    }
}

fn is_audio(c: &str) -> bool {
    matches!(c, "Opus" | "Vorbis" | "FLAC" | "Speex")
}

/// The first packets of one logical stream (the headers).
#[derive(Default)]
struct Stream {
    packets: Vec<(u64, Vec<u8>)>,
    cur: Vec<u8>,
    cur_at: u64,
    codec: &'static str,
    eos: bool,
}

/// Header packets kept per stream, and their largest size.
const HEADERS: usize = 3;
const MAX_PACKET: usize = 16 << 20;
const MAX_STREAMS: usize = 1024;

/// A page header at `b`: its whole length, header length.
fn page_len(b: &[u8]) -> Option<(usize, usize)> {
    if b.len() < 27 || !b.starts_with(b"OggS") || b[4] != 0 {
        return None;
    }
    let n = usize::from(b[26]);
    let seg = b.get(27..27 + n)?;
    let body: usize = seg.iter().map(|&c| usize::from(c)).sum();
    Some((27 + n + body, 27 + n))
}

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let mut win = Win::new(src);
    let size = win.len();
    let mut pos = 0u64;
    let mut streams: HashMap<u32, Stream> = HashMap::new();
    // serials of the current link (chain part)
    let mut link: Vec<u32> = Vec::new();
    let mut links = 0u32;
    let mut extra: Option<String> = None;
    let mut gaps = Gaps::default();
    let mut bad_crc = 0u64;
    let mut pages = 0u64;
    let mut first_bad = None;
    while pos < size {
        crate::source::check_time()?;
        let h = win.get(pos, 27 + 255)?.to_vec();
        let Some((len, hlen)) = page_len(&h) else {
            match resync(&mut win, pos + 1, size)? {
                Some(q) => {
                    gaps.add(pos, q);
                    pos = q;
                    continue;
                }
                None => break,
            }
        };
        if pos + len as u64 > size {
            a.signal(
                "truncated",
                format!("the Ogg page at offset {pos} needs {len} bytes, the file ends first"),
                Some(pos),
            );
            pos = size;
            break;
        }
        let page = win.get(pos, len)?.to_vec();
        pages += 1;
        if crc(&page) != le32(&page, 22).unwrap_or(0) {
            bad_crc += 1;
            first_bad.get_or_insert(pos);
        }
        let flags = page[5];
        let serial = le32(&page, 14).unwrap_or(0);
        if flags & 2 != 0 {
            // a new logical stream: a new link if the streams before have ended
            let ended = link.iter().all(|s| streams.get(s).is_some_and(|st| st.eos));
            if ended && !link.is_empty() {
                links += 1;
                link.clear();
            }
            if streams.len() < MAX_STREAMS {
                streams.insert(serial, Stream::default());
                link.push(serial);
            }
        }
        if let Some(st) = streams.get_mut(&serial) {
            let mut off = pos + hlen as u64;
            for &lace in &page[27..hlen] {
                let n = usize::from(lace);
                if st.packets.len() < HEADERS {
                    let p = (off - pos) as usize;
                    if st.cur.is_empty() {
                        st.cur_at = off;
                    }
                    if st.cur.len() + n <= MAX_PACKET {
                        st.cur.extend_from_slice(&page[p..p + n]);
                    }
                    if lace < 255 {
                        let done = std::mem::take(&mut st.cur);
                        if st.packets.is_empty() {
                            st.codec = codec(&done);
                        }
                        st.packets.push((st.cur_at, done));
                    }
                }
                off += n as u64;
            }
            if flags & 4 != 0 {
                st.eos = true;
            }
        }
        if extra.is_none() {
            let codecs: Vec<&str> = link
                .iter()
                .filter_map(|s| streams.get(s))
                .filter(|s| !s.packets.is_empty())
                .map(|s| s.codec)
                .collect();
            let audio = codecs.iter().filter(|c| is_audio(c)).count();
            let unknown = codecs.iter().filter(|c| **c == "unknown").count();
            if audio > 1 || (audio >= 1 && unknown >= 1) {
                extra = Some(codecs.join(", "));
            }
        }
        pos += len as u64;
    }
    if let Some(c) = &extra {
        a.signal(
            "audio:extra-stream",
            format!("an Ogg file with several streams at once: {c}"),
            None,
        );
    }
    if links > 0 {
        a.signal(
            "audio:chained",
            format!("{} Ogg streams chained one after the other", links + 1),
            None,
        );
    }
    if bad_crc > 0 {
        a.signal(
            "crc",
            format!("{bad_crc} of {pages} Ogg pages fail their CRC-32"),
            first_bad,
        );
    }
    let mut serials: Vec<&u32> = streams.keys().collect();
    serials.sort();
    for s in serials {
        headers(a, &streams[s]);
    }
    gaps.report(&mut win, a, "Ogg")?;
    if pos < size {
        trailing(win.src, a, pos, "Ogg stream")?;
    }
    Ok(())
}

/// The header packets of one stream: configuration checks, comments.
fn headers(a: &mut Analysis, st: &Stream) {
    let Some((at, first)) = st.packets.first() else {
        return;
    };
    if st.codec == "Opus" {
        let bad = first.len() < 19 || first[8] & 0xF0 != 0 || first[9] == 0 || {
            let family = first.get(18).copied().unwrap_or(0);
            family == 0 && first[9] > 2
        };
        if bad {
            a.signal(
                "audio:bad-config",
                "an OpusHead with a version, channel count or mapping no encoder writes",
                Some(*at),
            );
        }
    }
    let Some((at, second)) = st.packets.get(1) else {
        return;
    };
    let (body, what) = match st.codec {
        "Opus" if second.starts_with(b"OpusTags") => (&second[8..], "OpusTags"),
        "Vorbis" if second.starts_with(b"\x03vorbis") => (&second[7..], "Vorbis comment"),
        "FLAC" if !second.is_empty() => (second.get(4..).unwrap_or(&[]), "FLAC Vorbis comment"),
        _ => return,
    };
    a.region_decoded(
        RegionKind::Metadata,
        format!("Ogg {what}"),
        *at,
        body[..body.len().min(MAX_REGION)].to_vec(),
    );
    if st.codec == "Opus" {
        // the end of the comments: padding behind them must be dropped
        // when its first byte is even (RFC 7845 §5.2)
        let mut p = 0usize;
        let Some(v) = le32(body, 0) else { return };
        p += 4 + v as usize;
        let Some(n) = le32(body, p) else { return };
        p += 4;
        for _ in 0..n {
            let Some(l) = le32(body, p) else { return };
            p = p.saturating_add(4 + l as usize);
        }
        if let Some(rest) = body.get(p..)
            && rest.first().is_some_and(|&c| c & 1 == 0)
        {
            filler(a, "OpusTags padding", *at + 8 + p as u64, rest);
        }
    }
}

/// The next valid page (pattern, version 0, CRC right) at or after `from`.
fn resync(win: &mut Win<'_>, from: u64, end: u64) -> io::Result<Option<u64>> {
    let mut p = from;
    while p + 27 <= end {
        let chunk = win.get(p, 65_536)?.to_vec();
        if chunk.len() < 4 {
            break;
        }
        let mut i = 0;
        while let Some(k) = crate::source::find(&chunk[i..], b"OggS") {
            let q = p + (i + k) as u64;
            let h = win.get(q, 27 + 255)?.to_vec();
            if let Some((len, _)) = page_len(&h)
                && q + len as u64 <= end
            {
                let page = win.get(q, len)?.to_vec();
                if crc(&page) == le32(&page, 22).unwrap_or(0) {
                    return Ok(Some(q));
                }
            }
            i += k + 1;
        }
        // keep 3 bytes, a pattern may cross the chunk's end
        p += (chunk.len() - 3) as u64;
    }
    Ok(None)
}
