//! ISO base media file format (MP4, MOV, 3GP, HEIC, AVIF, CR3): the box tree,
//! sizes against their containers, nesting, user data and XMP.

use crate::analysis::{Analysis, MAX_REGION, RegionKind, trailing};
use crate::formats::video_params;
use crate::source::{Bytes, be32, be64};
use std::io;

const MAX_DEPTH: u32 = 16;
const XMP_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let mut boxes = 0u32;
    let end = boxes_in(src, a, 0, size, 0, "", &mut boxes)?;
    if let Some(stop) = end
        && stop < size
    {
        trailing(src, a, stop, "video/image boxes")?;
    }
    Ok(())
}

/// Boxes that hold text: XML metadata, and user data / iTunes-style tags.
fn text_box(t: &[u8], path: &str) -> bool {
    t == b"xml "
        || (path.contains("udta") || path.contains("ilst"))
            && (t[0] == 0xA9
                || matches!(
                    t,
                    b"desc" | b"cprt" | b"titl" | b"auth" | b"keyw" | b"name" | b"date"
                ))
}

/// Box types found at the top level of MP4, MOV, HEIC and their relatives.
fn top_level(t: &[u8]) -> bool {
    matches!(
        t,
        b"ftyp"
            | b"moov"
            | b"mdat"
            | b"free"
            | b"skip"
            | b"wide"
            | b"uuid"
            | b"meta"
            | b"moof"
            | b"mfra"
            | b"styp"
            | b"sidx"
            | b"ssix"
            | b"pdin"
            | b"prft"
            | b"emsg"
            | b"pnot"
            | b"PICT"
            | b"junk"
            | b"idat"
            | b"iloc"
            | b"jumb"
            | b"mett"
    )
}

fn container(t: &[u8]) -> bool {
    matches!(
        t,
        b"moov"
            | b"trak"
            | b"mdia"
            | b"minf"
            | b"stbl"
            | b"udta"
            | b"edts"
            | b"dinf"
            | b"mvex"
            | b"moof"
            | b"traf"
            | b"mfra"
            | b"ilst"
            | b"iprp"
            | b"ipco"
            | b"meta"
            | b"tref"
            | b"sinf"
            | b"schi"
    )
}

/// Walks the boxes in `[start, end)`. At the top level, returns where the box
/// chain stops if something that is not a box follows (appended data).
fn boxes_in(
    src: &mut dyn Bytes,
    a: &mut Analysis,
    start: u64,
    end: u64,
    depth: u32,
    path: &str,
    boxes: &mut u32,
) -> io::Result<Option<u64>> {
    if depth > MAX_DEPTH {
        a.signal(
            "depth",
            format!("boxes nested more than {MAX_DEPTH} levels deep in {path}"),
            Some(start),
        );
        return Ok(None);
    }
    let mut pos = start;
    while pos + 8 <= end {
        *boxes += 1;
        if *boxes > 200_000 {
            a.signal("bounds", "more than 200,000 boxes", Some(pos));
            return Ok(None);
        }
        let h = src.read(pos, 16)?;
        let t = &h[4..8];
        let printable = t.iter().all(|&c| (0x20..0x7f).contains(&c) || c == 0xA9);
        if !printable {
            if depth == 0 {
                return Ok(Some(pos));
            }
            a.signal(
                "bounds",
                format!("invalid box type in {path} at offset {pos}"),
                Some(pos),
            );
            return Ok(None);
        }
        let name: String = t
            .iter()
            .map(|&c| if c == 0xA9 { '©' } else { c as char })
            .collect();
        let (size, hl) = match be32(&h, 0).unwrap_or(0) {
            1 => (be64(&h, 8).unwrap_or(0), 16u64),
            0 => (end - pos, 8),
            s => (u64::from(s), 8),
        };
        if size < hl {
            a.signal(
                "bounds",
                format!("box {name} at offset {pos} has an impossible size of {size}"),
                Some(pos),
            );
            return Ok(None);
        }
        if pos + size > end {
            // at the top level, a "box" of a type no file starts with that
            // runs past the end is data appended to the file (e.g. a script
            // whose first bytes read as a size and a printable type)
            if depth == 0 && !top_level(t) {
                return Ok(Some(pos));
            }
            let last_top = depth == 0;
            a.signal(
                if last_top { "truncated" } else { "bounds" },
                format!(
                    "box {name} at offset {pos} claims {size} bytes, beyond {}",
                    if last_top {
                        "the end of the file"
                    } else {
                        "its container"
                    }
                ),
                Some(pos),
            );
            return Ok(None);
        }
        let body = pos + hl;
        let here = format!("{path}/{name}");
        if container(t) {
            // `meta` is a full box (4 bytes version/flags) in MP4 and HEIC, a plain one in QuickTime
            let skip = if t == b"meta" && src.read(body, 4)? == [0, 0, 0, 0] {
                4
            } else {
                0
            };
            boxes_in(src, a, body + skip, pos + size, depth + 1, &here, boxes)?;
        } else if t == b"stsd" {
            video_params::stsd(src, a, body, pos + size)?;
        } else if t == b"uuid" && size >= hl + 16 && src.read(body, 16)? == XMP_UUID {
            let d = src.read(body + 16, ((size - hl - 16) as usize).min(MAX_REGION))?;
            a.region(RegionKind::Metadata, "XMP", body + 16, d);
        } else if text_box(t, path) && size - hl <= 1 << 20 {
            let d = src.read(body, (size - hl) as usize)?;
            a.region(RegionKind::Metadata, format!("box {here}"), body, d);
        }
        pos += size;
    }
    Ok(if depth == 0 && pos < end {
        Some(pos)
    } else {
        None
    })
}
