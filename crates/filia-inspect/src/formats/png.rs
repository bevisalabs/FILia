//! PNG: the chunk chain to IEND, text chunks, CRCs of the chunks read.

use crate::analysis::{Analysis, RegionKind, trailing};
use crate::formats::tiff;
use crate::source::{Bytes, be32};
use std::io;

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let mut pos = 8u64;
    for _ in 0..200_000 {
        let h = src.read(pos, 8)?;
        if h.len() < 8 {
            a.signal(
                "truncated",
                "the PNG ends before its IEND chunk: the file is probably cut off",
                Some(pos),
            );
            return Ok(());
        }
        let len = u64::from(be32(&h, 0).unwrap_or(0));
        let typ = &h[4..8];
        if !typ.iter().all(u8::is_ascii_alphabetic) {
            a.signal(
                "bounds",
                format!("invalid PNG chunk type at offset {pos}"),
                Some(pos),
            );
            return Ok(());
        }
        let name = String::from_utf8_lossy(typ).into_owned();
        if len > 0x7FFF_FFFF || pos + 12 + len > size {
            let id = if pos + 12 + len > size && len <= 0x7FFF_FFFF && name == "IDAT" {
                "truncated"
            } else {
                "bounds"
            };
            a.signal(
                id,
                format!(
                    "chunk {name} at offset {pos} claims {len} bytes, beyond the end of the file"
                ),
                Some(pos),
            );
            return Ok(());
        }
        if matches!(typ, b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf") {
            let body = src.read(pos + 4, (len + 8) as usize)?;
            let data = &body[4..4 + len as usize];
            let crc = be32(&body, 4 + len as usize).unwrap_or(0);
            if crc32(&body[..4 + len as usize]) != crc {
                a.signal(
                    "crc",
                    format!("chunk {name} at offset {pos} has a wrong checksum"),
                    Some(pos),
                );
            }
            if typ == b"eXIf" {
                tiff::walk_buf(data, a, pos + 8, "PNG EXIF");
            } else {
                let key: String = data
                    .iter()
                    .take_while(|&&c| c != 0)
                    .take(80)
                    .map(|&c| c as char)
                    .collect();
                a.region(
                    RegionKind::Metadata,
                    format!("PNG {name} {key}"),
                    pos + 8,
                    data.to_vec(),
                );
            }
        }
        if typ == b"IEND" {
            return trailing(src, a, pos + 12 + len, "PNG image");
        }
        pos += 12 + len;
    }
    a.signal("bounds", "more than 200,000 PNG chunks", Some(pos));
    Ok(())
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc() {
        assert_eq!(super::crc32(b"IEND"), 0xAE42_6082);
    }
}
