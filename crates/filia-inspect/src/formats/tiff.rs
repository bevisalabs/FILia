//! TIFF structures: standalone TIFF and RAW files, and the EXIF block inside
//! JPEG, PNG and WebP. Text tags become regions; offsets are checked.

use crate::analysis::{Analysis, MAX_REGION, RegionKind};
use crate::source::{Bytes, SliceBytes};
use std::collections::HashSet;
use std::io;

/// A standalone TIFF or RAW file: its directories are followed wherever they
/// are in the file.
pub fn walk_file(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    parse(src, a, 0, "TIFF")
}

/// A TIFF structure in memory (EXIF), `base` = its offset in the file.
pub fn walk_buf(buf: &[u8], a: &mut Analysis, base: u64, label: &str) {
    // reading from memory fails only on the time guard, which the next read
    // from the file reports
    let _ = parse(&mut SliceBytes(buf), a, base, label);
}

fn tag_name(t: u16) -> Option<&'static str> {
    Some(match t {
        0x010D => "DocumentName",
        0x010E => "ImageDescription",
        0x010F => "Make",
        0x0110 => "Model",
        0x011D => "PageName",
        0x0131 => "Software",
        0x0132 => "DateTime",
        0x013B => "Artist",
        0x013C => "HostComputer",
        0x02BC => "XMP",
        0x8298 => "Copyright",
        0x9286 => "UserComment",
        0x927C => "MakerNote",
        0x9C9B => "XPTitle",
        0x9C9C => "XPComment",
        0x9C9D => "XPAuthor",
        0x9C9E => "XPKeywords",
        0x9C9F => "XPSubject",
        0xA430 => "CameraOwnerName",
        0xA431 => "BodySerialNumber",
        0xA434 => "LensModel",
        _ => return None,
    })
}

/// Offsets beyond the data (`src.len()`) are anomalies.
fn parse(src: &mut dyn Bytes, a: &mut Analysis, base: u64, label: &str) -> io::Result<()> {
    let limit = src.len();
    let head = src.read(0, 8)?;
    let le = match head.get(0..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return Ok(()),
    };
    let u16_of = |b: &[u8], i: usize| {
        b.get(i..i + 2).map(|x| {
            if le {
                u16::from_le_bytes([x[0], x[1]])
            } else {
                u16::from_be_bytes([x[0], x[1]])
            }
        })
    };
    let u32_of = |b: &[u8], i: usize| {
        b.get(i..i + 4).map(|x| {
            let x = [x[0], x[1], x[2], x[3]];
            if le {
                u32::from_le_bytes(x)
            } else {
                u32::from_be_bytes(x)
            }
        })
    };
    let Some(first) = u32_of(&head, 4) else {
        return Ok(());
    };
    let mut queue = vec![u64::from(first)];
    let mut seen = HashSet::new();
    let mut entries_total = 0;
    while let Some(ifd) = queue.pop() {
        if ifd == 0 || !seen.insert(ifd) || seen.len() > 16 {
            continue;
        }
        if ifd >= limit {
            a.signal(
                "bounds",
                format!("{label}: directory offset {ifd} is beyond the data"),
                Some(base + ifd),
            );
            continue;
        }
        let nb = src.read(ifd, 2)?;
        let Some(n) = u16_of(&nb, 0) else { continue };
        if n > 1000 {
            a.signal(
                "bounds",
                format!("{label}: a directory claims {n} entries"),
                Some(base + ifd),
            );
            continue;
        }
        let dir = src.read(ifd + 2, n as usize * 12 + 4)?;
        for k in 0..n as usize {
            entries_total += 1;
            if entries_total > 5000 {
                return Ok(());
            }
            let e = k * 12;
            let (Some(tag), Some(typ), Some(count), Some(val)) = (
                u16_of(&dir, e),
                u16_of(&dir, e + 2),
                u32_of(&dir, e + 4),
                u32_of(&dir, e + 8),
            ) else {
                break;
            };
            let unit: u64 = match typ {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => continue,
            };
            let total = unit * u64::from(count);
            let at = if total <= 4 {
                ifd + 2 + e as u64 + 8
            } else {
                u64::from(val)
            };
            if at + total > limit {
                a.signal(
                    "bounds",
                    format!("{label}: tag 0x{tag:04x} points to {total} bytes at offset {at}, beyond the data"),
                    Some(base + at),
                );
                continue;
            }
            if matches!(tag, 0x8769 | 0xA005) && typ == 4 {
                queue.push(u64::from(val));
            }
            let Some(name) = tag_name(tag) else { continue };
            if !matches!(typ, 1 | 2 | 7) {
                continue;
            }
            let v = src.read(at, (total as usize).min(MAX_REGION))?;
            let utf16 = name.starts_with("XP");
            let v: Vec<u8> = if utf16 {
                // UTF-16LE
                v.chunks(2)
                    .filter_map(|c| {
                        if c.len() == 2 && c[1] == 0 {
                            Some(c[0])
                        } else {
                            None
                        }
                    })
                    .collect()
            } else {
                v
            };
            let location = format!("{label} {name}");
            if utf16 {
                a.region_decoded(RegionKind::Metadata, location, base + at, v);
            } else {
                a.region(RegionKind::Metadata, location, base + at, v);
            }
        }
        if let Some(next) = u32_of(&dir, n as usize * 12) {
            queue.push(u64::from(next));
        }
    }
    Ok(())
}
