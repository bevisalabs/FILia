//! RIFF (WebP, AVI): the declared size against the file, the chunk tree,
//! WebP EXIF and XMP chunks.

use crate::analysis::{Analysis, MAX_REGION, RegionKind, trailing};
use crate::formats::tiff;
use crate::source::{Bytes, le32};
use std::io;

const MAX_DEPTH: u32 = 16;
/// EXIF blocks are parsed from memory; real ones are at most 64 KiB.
const MAX_EXIF: usize = 16 << 20;

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let h = src.read(0, 12)?;
    let declared = u64::from(le32(&h, 4).unwrap_or(0)) + 8;
    let end = declared + (declared & 1);
    if declared > size {
        a.signal(
            "truncated",
            format!("the RIFF header declares {declared} bytes, the file has {size}"),
            Some(size),
        );
    }
    let mut chunks = 0u32;
    // a cut-off file: chunks that run past its end are explained by that
    let cut = declared > size;
    list(src, a, 12, declared.min(size), 0, &mut chunks, cut)?;
    if end < size {
        trailing(src, a, end, "RIFF data")?;
    }
    Ok(())
}

fn list(
    src: &mut dyn Bytes,
    a: &mut Analysis,
    start: u64,
    end: u64,
    depth: u32,
    chunks: &mut u32,
    cut: bool,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        a.signal(
            "depth",
            format!("RIFF lists nested more than {MAX_DEPTH} levels deep"),
            Some(start),
        );
        return Ok(());
    }
    let mut pos = start;
    while pos + 8 <= end {
        *chunks += 1;
        if *chunks > 100_000 {
            a.signal("bounds", "more than 100,000 RIFF chunks", Some(pos));
            return Ok(());
        }
        let h = src.read(pos, 12)?;
        let id = &h[0..4];
        let len = u64::from(le32(&h, 4).unwrap_or(0));
        if !id.iter().all(|c| (0x20..0x7f).contains(c)) {
            a.signal(
                "bounds",
                format!("invalid RIFF chunk id at offset {pos}"),
                Some(pos),
            );
            return Ok(());
        }
        let name = String::from_utf8_lossy(id).into_owned();
        if pos + 8 + len > end {
            if !(cut && end == src.len()) {
                a.signal(
                    "bounds",
                    format!(
                        "chunk {name} at offset {pos} claims {len} bytes, beyond its container"
                    ),
                    Some(pos),
                );
            }
            return Ok(());
        }
        match id {
            b"LIST" | b"RIFF" if len >= 4 => {
                list(src, a, pos + 12, pos + 8 + len, depth + 1, chunks, cut)?
            }
            b"EXIF" => {
                let d = src.read(pos + 8, (len as usize).min(MAX_EXIF))?;
                let t = d.strip_prefix(b"Exif\0\0").unwrap_or(&d);
                let skipped = (d.len() - t.len()) as u64;
                tiff::walk_buf(t, a, pos + 8 + skipped, "WebP EXIF");
            }
            b"XMP " => {
                let d = src.read(pos + 8, (len as usize).min(MAX_REGION))?;
                a.region(RegionKind::Metadata, "XMP", pos + 8, d);
            }
            _ => {}
        }
        pos += 8 + len + (len & 1);
    }
    Ok(())
}
