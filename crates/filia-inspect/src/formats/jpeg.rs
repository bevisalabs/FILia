//! JPEG: the segment chain, its metadata, the entropy-coded scans through the
//! whole file to the real end of the image, and what follows it (motion
//! photos, Samsung trailers and the extra images of the Multi-Picture Format
//! are legitimate).

use crate::analysis::{Analysis, RegionKind, trailing};
use crate::formats::tiff;
use crate::source::{Bytes, be16};
use std::io;

const XMP: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const XMP_EXT: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let mut pos = 2u64;
    let mut steps = 0;
    // end of the extra images an MPF index (APP2) declares
    let mut mpf_end: Option<u64> = None;
    loop {
        steps += 1;
        if steps > 10_000 {
            a.signal("bounds", "more than 10,000 JPEG segments", Some(pos));
            return Ok(());
        }
        let h = src.read(pos, 4)?;
        if h.len() < 2 {
            a.signal(
                "truncated",
                "the file ends inside the JPEG headers",
                Some(pos),
            );
            return Ok(());
        }
        if h[0] != 0xFF {
            a.signal(
                "bounds",
                format!("expected a JPEG marker at offset {pos}"),
                Some(pos),
            );
            return Ok(());
        }
        let m = h[1];
        match m {
            0xFF => {
                pos += 1;
                continue;
            }
            0xD8 | 0x01 | 0xD0..=0xD7 => {
                pos += 2;
                continue;
            }
            0xD9 => return end_of_image(src, a, pos + 2, mpf_end),
            _ => {}
        }
        let Some(len) = be16(&h, 2) else {
            a.signal(
                "truncated",
                "the file ends inside the JPEG headers",
                Some(pos),
            );
            return Ok(());
        };
        let len = u64::from(len);
        if len < 2 || pos + 2 + len > size {
            a.signal(
                "bounds",
                format!("segment FF{m:02X} at offset {pos} claims {len} bytes, beyond the end of the file"),
                Some(pos),
            );
            return Ok(());
        }
        let data_at = pos + 4;
        let dlen = (len - 2) as usize;
        match m {
            0xE1 => {
                let d = src.read(data_at, dlen)?;
                if let Some(t) = d.strip_prefix(b"Exif\0\0") {
                    tiff::walk_buf(t, a, data_at + 6, "EXIF");
                } else if let Some(x) = d.strip_prefix(XMP) {
                    a.region(
                        RegionKind::Metadata,
                        "XMP",
                        data_at + XMP.len() as u64,
                        x.to_vec(),
                    );
                } else if let Some(x) = d.strip_prefix(XMP_EXT) {
                    a.region(
                        RegionKind::Metadata,
                        "XMP (extended)",
                        data_at + XMP_EXT.len() as u64,
                        x.to_vec(),
                    );
                } else {
                    a.region(RegionKind::Metadata, "APP1", data_at, d);
                }
            }
            0xFE => {
                let d = src.read(data_at, dlen)?;
                a.region(RegionKind::Metadata, "JPEG comment", data_at, d);
            }
            0xED => {
                let d = src.read(data_at, dlen)?;
                a.region(RegionKind::Metadata, "IPTC / Photoshop", data_at, d);
            }
            0xE2 => {
                let d = src.read(data_at, dlen)?;
                if let Some(m) = d.strip_prefix(b"MPF\0") {
                    mpf_end = mpf_images_end(m, data_at + 4);
                }
            }
            0xE3..=0xEF => {
                // vendor segments (APP3..APP15): kept for the text rules, ICC (APP2) skipped
                let d = src.read(data_at, dlen.min(65_536))?;
                a.region(RegionKind::Metadata, format!("APP{}", m - 0xE0), data_at, d);
            }
            0xDA => {
                // the scan's entropy-coded data runs to the next marker
                match next_marker(src, pos + 2 + len)? {
                    Some(m) => {
                        pos = m;
                        continue;
                    }
                    None => {
                        return no_end(src, a, mpf_end);
                    }
                }
            }
            _ => {}
        }
        pos += 2 + len;
    }
}

/// The position of the next marker after entropy-coded data from `from`
/// (skipping stuffed `FF 00`, restart markers and fill bytes), `None` at the
/// end of the file. Reads the whole scan, a window at a time.
fn next_marker(src: &mut dyn Bytes, from: u64) -> io::Result<Option<u64>> {
    const W: usize = 1 << 20;
    let size = src.len();
    let mut pos = from;
    while pos < size {
        crate::source::check_time()?;
        let buf = src.read(pos, W + 1)?;
        if buf.is_empty() {
            break;
        }
        let scan = if buf.len() > W { W } else { buf.len() };
        let mut i = 0;
        while i < scan {
            match buf[i..scan].iter().position(|&b| b == 0xFF) {
                None => break,
                Some(k) => {
                    let at = i + k;
                    let Some(&next) = buf.get(at + 1) else {
                        // FF as the very last byte of the file
                        return Ok(None);
                    };
                    match next {
                        0x00 | 0xD0..=0xD7 | 0xFF => i = at + 1,
                        _ => return Ok(Some(pos + at as u64)),
                    }
                }
            }
        }
        pos += scan as u64;
    }
    Ok(None)
}

/// Where the extra images of a Multi-Picture Format index end (phones and
/// cameras store depth maps, gain maps and previews this way). `base`: the
/// file offset of the MPF TIFF header, which the image offsets count from.
fn mpf_images_end(m: &[u8], base: u64) -> Option<u64> {
    let le = match m.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |i: usize| {
        let b = m.get(i..i + 2)?;
        Some(if le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |i: usize| {
        let b: [u8; 4] = m.get(i..i + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let ifd = u32_at(4)? as usize;
    let n = u16_at(ifd)? as usize;
    let mut end = None;
    for k in 0..n.min(64) {
        let e = ifd + 2 + k * 12;
        if u16_at(e)? == 0xB002 {
            let count = u32_at(e + 4)? as usize;
            let at = u32_at(e + 8)? as usize;
            for j in 0..(count / 16).min(64) {
                let size = u64::from(u32_at(at + j * 16 + 4)?);
                let off = u64::from(u32_at(at + j * 16 + 8)?);
                // the first image (offset 0) is this one
                if off > 0 {
                    let stop = base + off + size;
                    end = Some(end.map_or(stop, |x: u64| x.max(stop)));
                }
            }
        }
    }
    end
}

/// The image ends at `end` (after its EOI marker): what follows it?
fn end_of_image(
    src: &mut dyn Bytes,
    a: &mut Analysis,
    end: u64,
    mpf_end: Option<u64>,
) -> io::Result<()> {
    if legitimate_trailer(src, a)? {
        return Ok(());
    }
    let size = src.len();
    // extra images of a Multi-Picture Format file belong to it
    let end = match mpf_end {
        Some(m) if m > end && m <= size => m,
        _ => end,
    };
    trailing(src, a, end, "JPEG image")
}

/// The file ends inside the image data.
fn no_end(src: &mut dyn Bytes, a: &mut Analysis, _mpf_end: Option<u64>) -> io::Result<()> {
    if legitimate_trailer(src, a)? {
        return Ok(());
    }
    a.signal(
        "truncated",
        "no end-of-image marker after the image data: the file is probably cut off",
        Some(src.len()),
    );
    Ok(())
}

/// Motion photos and Samsung trailers: data after the image that phones add.
fn legitimate_trailer(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<bool> {
    let size = src.len();
    // a motion photo (Google, newer Samsung) declares its appended video in XMP
    if let Some(len) = motion_photo_length(a)
        && len > 0
        && len < size
    {
        let start = size - len;
        let h = src.read(start, 12)?;
        let before = src.read(start.saturating_sub(2), 2)?;
        if h.get(4..8) == Some(b"ftyp") && before == [0xFF, 0xD9] {
            a.signal(
                "motion-photo",
                format!("a {len}-byte video appended as declared in XMP"),
                Some(start),
            );
            return Ok(true);
        }
    }
    let tail = src.read(size.saturating_sub(4), 4)?;
    if tail.ends_with(b"SEFT") {
        a.signal(
            "samsung-trailer",
            "Samsung extended data after the image",
            None,
        );
        return Ok(true);
    }
    Ok(false)
}

/// Length of a motion photo's video, from `MicroVideoOffset` or the Container directory.
fn motion_photo_length(a: &Analysis) -> Option<u64> {
    let xmp = a
        .regions
        .iter()
        .filter(|r| r.location.starts_with("XMP"))
        .map(|r| String::from_utf8_lossy(&r.bytes));
    for x in xmp {
        for key in ["MicroVideoOffset=\"", "<GCamera:MicroVideoOffset>"] {
            if let Some(i) = x.find(key) {
                let n: String = x[i + key.len()..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                if let Ok(n) = n.parse() {
                    return Some(n);
                }
            }
        }
        // Container:Directory: the item with Semantic="MotionPhoto" has Length="N"
        if let Some(i) = x.find("Item:Semantic=\"MotionPhoto\"") {
            let item = &x[x[..i].rfind('<').unwrap_or(0)..];
            if let Some(j) = item.find("Item:Length=\"") {
                let n: String = item[j + 13..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                if let Ok(n) = n.parse() {
                    return Some(n);
                }
            }
        }
    }
    None
}
