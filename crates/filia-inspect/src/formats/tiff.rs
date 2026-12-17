//! TIFF structures: standalone TIFF and RAW files, and the EXIF block inside
//! JPEG, PNG and WebP. Text tags become regions; offsets are checked.

use crate::analysis::{Analysis, RegionKind};
use crate::source::Bytes;
use std::collections::HashSet;
use std::io;

const HEAD: u64 = 1 << 20;

/// A standalone TIFF or RAW file: its first MiB is parsed.
pub fn walk_file(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let size = src.len();
    let buf = src.read(0, HEAD.min(size) as usize)?;
    parse(&buf, a, 0, "TIFF", size);
    Ok(())
}

/// A TIFF structure in memory (EXIF), `base` = its offset in the file.
pub fn walk_buf(buf: &[u8], a: &mut Analysis, base: u64, label: &str) {
    parse(buf, a, base, label, buf.len() as u64);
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

/// `limit` is the size of the whole thing the offsets may point into: an offset
/// beyond it is an anomaly; one within it but outside `b` is just not read.
fn parse(b: &[u8], a: &mut Analysis, base: u64, label: &str, limit: u64) {
    let le = match b.get(0..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return,
    };
    let u16_at = |i: usize| {
        b.get(i..i + 2).map(|x| {
            if le {
                u16::from_le_bytes([x[0], x[1]])
            } else {
                u16::from_be_bytes([x[0], x[1]])
            }
        })
    };
    let u32_at = |i: usize| {
        b.get(i..i + 4).map(|x| {
            let x = [x[0], x[1], x[2], x[3]];
            if le {
                u32::from_le_bytes(x)
            } else {
                u32::from_be_bytes(x)
            }
        })
    };
    let Some(first) = u32_at(4) else { return };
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
        let i = ifd as usize;
        let Some(n) = u16_at(i) else { continue };
        if n > 1000 {
            a.signal(
                "bounds",
                format!("{label}: a directory claims {n} entries"),
                Some(base + ifd),
            );
            continue;
        }
        for k in 0..n as usize {
            entries_total += 1;
            if entries_total > 5000 {
                return;
            }
            let e = i + 2 + k * 12;
            let (Some(tag), Some(typ), Some(count), Some(val)) =
                (u16_at(e), u16_at(e + 2), u32_at(e + 4), u32_at(e + 8))
            else {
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
                e as u64 + 8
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
            let s = at as usize;
            let len = (total as usize).min(1 << 20);
            if let Some(v) = b.get(s..s + len.min(b.len().saturating_sub(s))) {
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
                    v.to_vec()
                };
                let location = format!("{label} {name}");
                if utf16 {
                    a.region_decoded(RegionKind::Metadata, location, base + at, v);
                } else {
                    a.region(RegionKind::Metadata, location, base + at, v);
                }
            }
        }
        if let Some(next) = u32_at(i + 2 + n as usize * 12) {
            queue.push(u64::from(next));
        }
    }
}
