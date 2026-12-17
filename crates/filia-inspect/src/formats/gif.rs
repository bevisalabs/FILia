//! GIF: blocks to the trailer, comment extensions.

use crate::analysis::{Analysis, RegionKind, trailing};
use crate::source::Bytes;
use std::io;

const MAX: u64 = 8 << 20;

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    if size > MAX {
        // large animations: only the end
        let last = src.read(size - 1, 1)?;
        if last != [0x3B] {
            let tail = src.read(size.saturating_sub(65_536), 65_536)?;
            if let Some(i) = tail.iter().rposition(|&c| c == 0x3B) {
                return trailing(
                    src,
                    a,
                    size.saturating_sub(65_536) + i as u64 + 1,
                    "GIF image",
                );
            }
            a.signal("truncated", "no GIF trailer at the end", Some(size));
        }
        return Ok(());
    }
    let b = src.read(0, size as usize)?;
    let mut p = 13usize;
    let flags = *b.get(10).unwrap_or(&0);
    if flags & 0x80 != 0 {
        p += 3 << ((flags & 7) + 1);
    }
    // sub-blocks starting at `p`; returns the position after the terminator
    let blocks = |mut p: usize, out: &mut Vec<u8>| -> Option<usize> {
        loop {
            let n = *b.get(p)? as usize;
            if n == 0 {
                return Some(p + 1);
            }
            out.extend_from_slice(b.get(p + 1..p + 1 + n)?);
            p += 1 + n;
        }
    };
    for _ in 0..1_000_000 {
        let Some(&c) = b.get(p) else {
            a.signal(
                "truncated",
                "the GIF ends before its trailer: the file is probably cut off",
                Some(p as u64),
            );
            return Ok(());
        };
        match c {
            0x3B => return trailing(src, a, p as u64 + 1, "GIF image"),
            0x21 => {
                let label = *b.get(p + 1).unwrap_or(&0);
                let mut data = Vec::new();
                let Some(next) = blocks(p + 2, &mut data) else {
                    a.signal(
                        "truncated",
                        "the GIF ends inside an extension block",
                        Some(p as u64),
                    );
                    return Ok(());
                };
                if label == 0xFE {
                    a.region_decoded(RegionKind::Metadata, "GIF comment", p as u64 + 2, data);
                } else if label == 0xFF {
                    a.region_decoded(
                        RegionKind::Metadata,
                        "GIF application extension",
                        p as u64 + 2,
                        data,
                    );
                }
                p = next;
            }
            0x2C => {
                let f = *b.get(p + 9).unwrap_or(&0);
                let mut q = p + 10;
                if f & 0x80 != 0 {
                    q += 3 << ((f & 7) + 1);
                }
                let mut sink = Vec::new();
                let Some(next) = blocks(q + 1, &mut sink) else {
                    a.signal(
                        "truncated",
                        "the GIF ends inside its image data",
                        Some(p as u64),
                    );
                    return Ok(());
                };
                p = next;
            }
            _ => {
                a.signal(
                    "bounds",
                    format!("unknown GIF block 0x{c:02x} at offset {p}"),
                    Some(p as u64),
                );
                return Ok(());
            }
        }
    }
    a.signal("bounds", "too many GIF blocks", None);
    Ok(())
}
