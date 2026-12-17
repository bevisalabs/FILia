//! GIF: blocks to the trailer through the whole file, comment extensions.

use crate::analysis::MAX_REGION;
use crate::analysis::{Analysis, RegionKind, trailing};
use crate::source::{Bytes, Cursor};
use std::io;

/// GIF blocks are walked through the whole file, a window at a time.
pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let end = {
        let mut c = Cursor::new(&mut *src);
        blocks_to_trailer(&mut c, a)?
    };
    if let Some(end) = end {
        trailing(src, a, end, "GIF image")?;
    }
    Ok(())
}

/// Sub-blocks starting at `p`; appends their data to `out` (up to
/// [`MAX_REGION`] bytes) and returns the position after the terminator.
fn sub_blocks(c: &mut Cursor<'_>, mut p: u64, out: &mut Vec<u8>) -> io::Result<Option<u64>> {
    loop {
        let Some(n) = c.byte(p)? else {
            return Ok(None);
        };
        if n == 0 {
            return Ok(Some(p + 1));
        }
        if out.len() < MAX_REGION {
            let d = c.bytes(p + 1, n as usize)?;
            if d.len() < n as usize {
                return Ok(None);
            }
            out.extend_from_slice(&d);
        } else if p + 1 + u64::from(n) > c.len() {
            return Ok(None);
        }
        p += 1 + u64::from(n);
    }
}

/// Walks the blocks; returns where the trailer ends, if it is found.
fn blocks_to_trailer(c: &mut Cursor<'_>, a: &mut Analysis) -> io::Result<Option<u64>> {
    let mut p = 13u64;
    let flags = c.byte(10)?.unwrap_or(0);
    if flags & 0x80 != 0 {
        p += 3 << ((flags & 7) + 1);
    }
    let mut steps = 0u64;
    loop {
        steps += 1;
        if steps.is_multiple_of(4096) {
            crate::source::check_time()?;
        }
        let Some(b) = c.byte(p)? else {
            a.signal(
                "truncated",
                "the GIF ends before its trailer: the file is probably cut off",
                Some(p),
            );
            return Ok(None);
        };
        match b {
            0x3B => return Ok(Some(p + 1)),
            0x21 => {
                let label = c.byte(p + 1)?.unwrap_or(0);
                let mut data = Vec::new();
                let keep = label == 0xFE || label == 0xFF;
                let mut sink = Vec::new();
                let out = if keep { &mut data } else { &mut sink };
                let Some(next) = sub_blocks(c, p + 2, out)? else {
                    a.signal(
                        "truncated",
                        "the GIF ends inside an extension block",
                        Some(p),
                    );
                    return Ok(None);
                };
                if label == 0xFE {
                    a.region_decoded(RegionKind::Metadata, "GIF comment", p + 2, data);
                } else if label == 0xFF {
                    a.region_decoded(
                        RegionKind::Metadata,
                        "GIF application extension",
                        p + 2,
                        data,
                    );
                }
                p = next;
            }
            0x2C => {
                let f = c.byte(p + 9)?.unwrap_or(0);
                let mut q = p + 10;
                if f & 0x80 != 0 {
                    q += 3 << ((f & 7) + 1);
                }
                // image data: walked, not kept (the stage 3 bitstream checks come later)
                let Some(next) = skip_blocks(c, q + 1)? else {
                    a.signal("truncated", "the GIF ends inside its image data", Some(p));
                    return Ok(None);
                };
                p = next;
            }
            _ => {
                a.signal(
                    "bounds",
                    format!("unknown GIF block 0x{b:02x} at offset {p}"),
                    Some(p),
                );
                return Ok(None);
            }
        }
    }
}

/// Like [`sub_blocks`], keeping nothing.
fn skip_blocks(c: &mut Cursor<'_>, mut p: u64) -> io::Result<Option<u64>> {
    loop {
        let Some(n) = c.byte(p)? else {
            return Ok(None);
        };
        if n == 0 {
            return Ok(Some(p + 1));
        }
        p += 1 + u64::from(n);
        if p > c.len() {
            return Ok(None);
        }
    }
}
