//! JPEG: the segment chain up to the image data, its metadata, and the end of
//! the image (motion photos and Samsung trailers are legitimate).

use crate::analysis::{Analysis, RegionKind, trailing};
use crate::formats::tiff;
use crate::source::{Bytes, be16, rfind};
use std::io;

const XMP: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const XMP_EXT: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";
const TAIL: u64 = 65_536;

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let mut pos = 2u64;
    let mut steps = 0;
    loop {
        steps += 1;
        if steps > 10_000 {
            a.signal(
                "bounds",
                "more than 10,000 segments before the image data",
                Some(pos),
            );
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
            0xD9 => return trailing(src, a, pos + 2, "JPEG image"),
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
            0xE3..=0xEF => {
                // vendor segments (APP3..APP15): kept for the text rules, ICC (APP2) skipped
                let d = src.read(data_at, dlen.min(65_536))?;
                a.region(RegionKind::Metadata, format!("APP{}", m - 0xE0), data_at, d);
            }
            0xDA => return end_of_image(src, a),
            _ => {}
        }
        pos += 2 + len;
    }
}

/// After the image data: where does the image end, and what follows?
fn end_of_image(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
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
            return Ok(());
        }
    }
    let tail_at = size.saturating_sub(TAIL);
    let tail = src.read(tail_at, TAIL as usize)?;
    if tail.ends_with(b"SEFT") {
        a.signal(
            "samsung-trailer",
            "Samsung extended data after the image",
            None,
        );
        return Ok(());
    }
    match rfind(&tail, &[0xFF, 0xD9]) {
        Some(i) => trailing(src, a, tail_at + i as u64 + 2, "JPEG image"),
        None => {
            a.signal(
                "truncated",
                "no end-of-image marker at the end: the file is probably cut off",
                Some(size),
            );
            Ok(())
        }
    }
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
