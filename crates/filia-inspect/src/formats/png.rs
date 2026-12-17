//! PNG: the chunk chain to IEND, text chunks, the checksum of every chunk,
//! and the image data at bitstream level: the IDAT chunks are unpacked as
//! one zlib stream (piece by piece, memory stays constant), every row's
//! filter byte is checked, and the unpacked size is compared with what the
//! header says the image holds.
//!
//! Signals besides the structural ones: `png:bad-header` (a header decoders
//! reject), `png:idat-damaged` (image data that does not unpack, or ends
//! early), `png:bad-filter` (a row filter that does not exist) and
//! `png:idat-extra` (data inside the image stream after the last row, or
//! after the stream's end: decoders never show it; cropping tools that left
//! the old image there leaked it, "aCropalypse").

use crate::analysis::{Analysis, RegionKind, trailing};
use crate::formats::tiff;
use crate::source::{self, Bytes, be32};
use flate2::{Decompress, FlushDecompress, Status};
use std::io;

/// Unpacked image data beyond the rows up to this many bytes is tolerated
/// (some encoders flush a few bytes more).
const EXTRA_OK: u64 = 16;

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis) -> io::Result<()> {
    let mut img = Image::default();
    let r = chunks(src, a, &mut img);
    img.report(a);
    r
}

fn chunks(src: &mut dyn Bytes, a: &mut Analysis, img: &mut Image) -> io::Result<()> {
    let size = src.len();
    let mut pos = 8u64;
    let mut first = true;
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
        let typ: [u8; 4] = h[4..8].try_into().expect("4 bytes");
        if !typ.iter().all(u8::is_ascii_alphabetic) {
            a.signal(
                "bounds",
                format!("invalid PNG chunk type at offset {pos}"),
                Some(pos),
            );
            return Ok(());
        }
        let name = String::from_utf8_lossy(&typ).into_owned();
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
        if first && &typ != b"IHDR" {
            img.bad_header(format!("the first chunk is {name}, not IHDR"));
        }
        first = false;
        // the chunk's data, a window at a time: checksum, image data
        let mut crc = flate2::Crc::new();
        crc.update(&typ);
        let mut done = 0u64;
        let mut small: Option<Vec<u8>> = None;
        while done < len || (len == 0 && done == 0) {
            if len == 0 {
                break;
            }
            source::check_time()?;
            let n = (len - done).min(1 << 20) as usize;
            let d = src.read(pos + 8 + done, n)?;
            crc.update(&d);
            match &typ {
                b"IDAT" => img.idat(&d, pos + 8 + done)?,
                b"IHDR" | b"PLTE" | b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf" if len <= 1 << 20 => {
                    small = Some(d);
                }
                _ => {}
            }
            done += n as u64;
        }
        let stored = be32(&src.read(pos + 8 + len, 4)?, 0).unwrap_or(0);
        if crc.sum() != stored {
            img.crc(&name, pos);
        }
        if &typ != b"IDAT" {
            img.after_idat();
        }
        let data = small.unwrap_or_default();
        match &typ {
            b"IHDR" => img.header(&data),
            b"PLTE" => img.palette = true,
            b"eXIf" => tiff::walk_buf(&data, a, pos + 8, "PNG EXIF"),
            b"tEXt" | b"zTXt" | b"iTXt" => {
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
                    data,
                );
            }
            b"IEND" => return trailing(src, a, pos + 12 + len, "PNG image"),
            _ => {}
        }
        pos += 12 + len;
    }
    a.signal("bounds", "more than 200,000 PNG chunks", Some(pos));
    Ok(())
}

/// What the header says, and the image data unpacked so far.
#[derive(Default)]
struct Image {
    bad_header: Vec<String>,
    crc_bad: Option<(String, u64)>,
    crc_count: u64,
    palette: bool,
    color_type: u8,
    /// (rows, bytes per row including the filter byte) of each pass.
    passes: Vec<(u64, u64)>,
    /// Image data bytes the header declares.
    expected: Option<u128>,
    z: Option<Decompress>,
    started: bool,
    /// The IDAT chunks were followed by another chunk.
    closed: bool,
    ended: bool,
    damaged: Option<String>,
    out: u64,
    /// Compressed bytes after the zlib stream ended.
    after_end: u64,
    first_after_end: Option<u64>,
    bad_filter: Option<(u8, u64)>,
    bad_filters: u64,
    /// Where the next filter byte is: (pass, row in pass, offset in row).
    cursor: (usize, u64, u64),
    idat_split: bool,
}

impl Image {
    fn bad_header(&mut self, why: String) {
        if self.bad_header.len() < 5 {
            self.bad_header.push(why);
        }
    }

    fn crc(&mut self, name: &str, pos: u64) {
        self.crc_count += 1;
        if self.crc_bad.is_none() {
            self.crc_bad = Some((name.to_string(), pos));
        }
    }

    fn header(&mut self, d: &[u8]) {
        if d.len() != 13 {
            self.bad_header(format!("IHDR has {} bytes instead of 13", d.len()));
            return;
        }
        let w = u64::from(be32(d, 0).unwrap_or(0));
        let h = u64::from(be32(d, 4).unwrap_or(0));
        let (depth, ct, comp, filter, inter) = (d[8], d[9], d[10], d[11], d[12]);
        self.color_type = ct;
        let channels: u64 = match (ct, depth) {
            (0, 1 | 2 | 4 | 8 | 16) | (3, 1 | 2 | 4 | 8) => 1,
            (2, 8 | 16) => 3,
            (4, 8 | 16) => 2,
            (6, 8 | 16) => 4,
            _ => {
                self.bad_header(format!("color type {ct} with bit depth {depth}"));
                return;
            }
        };
        if w == 0 || h == 0 || w > 0x7FFF_FFFF || h > 0x7FFF_FFFF {
            self.bad_header(format!("an image of {w} x {h} pixels"));
            return;
        }
        if comp != 0 || filter != 0 || inter > 1 {
            self.bad_header(format!(
                "compression method {comp}, filter method {filter}, interlace method {inter}"
            ));
            return;
        }
        let bits = channels * u64::from(depth);
        let row = |pw: u64| 1 + (pw * bits).div_ceil(8);
        self.passes = if inter == 0 {
            vec![(h, row(w))]
        } else {
            const ADAM7: [(u64, u64, u64, u64); 7] = [
                (0, 0, 8, 8),
                (4, 0, 8, 8),
                (0, 4, 4, 8),
                (2, 0, 4, 4),
                (0, 2, 2, 4),
                (1, 0, 2, 2),
                (0, 1, 1, 2),
            ];
            ADAM7
                .iter()
                .filter_map(|&(sx, sy, dx, dy)| {
                    let pw = if w > sx { (w - sx).div_ceil(dx) } else { 0 };
                    let ph = if h > sy { (h - sy).div_ceil(dy) } else { 0 };
                    (pw > 0 && ph > 0).then(|| (ph, row(pw)))
                })
                .collect()
        };
        self.expected = Some(
            self.passes
                .iter()
                .map(|&(r, b)| u128::from(r) * u128::from(b))
                .sum(),
        );
    }

    /// A chunk other than IDAT: IDAT chunks must be consecutive.
    fn after_idat(&mut self) {
        if self.started {
            self.closed = true;
        }
    }

    fn idat(&mut self, d: &[u8], at: u64) -> io::Result<()> {
        if self.closed && !self.idat_split {
            self.idat_split = true;
            self.bad_header("IDAT chunks are not consecutive".into());
        }
        if !self.started {
            self.started = true;
            if self.color_type == 3 && !self.palette {
                self.bad_header("a palette image without a PLTE chunk before its data".into());
            }
            self.z = Some(Decompress::new(true));
        }
        if self.ended {
            self.after_end += d.len() as u64;
            self.first_after_end.get_or_insert(at);
            return Ok(());
        }
        if self.damaged.is_some() {
            return Ok(());
        }
        let mut z = self.z.take().expect("set above");
        let mut input = d;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let before_in = z.total_in();
            let before_out = z.total_out();
            let st = z.decompress(input, &mut buf, FlushDecompress::None);
            let used = (z.total_in() - before_in) as usize;
            let made = (z.total_out() - before_out) as usize;
            input = &input[used..];
            self.rows(&buf[..made], at);
            self.out += made as u64;
            match st {
                Ok(Status::StreamEnd) => {
                    self.ended = true;
                    if !input.is_empty() {
                        self.after_end += input.len() as u64;
                        self.first_after_end
                            .get_or_insert(at + (d.len() - input.len()) as u64);
                    }
                    break;
                }
                Ok(_) => {
                    if input.is_empty() && made < buf.len() {
                        break;
                    }
                    if used == 0 && made == 0 {
                        break;
                    }
                }
                Err(e) => {
                    self.damaged = Some(format!("the image data does not unpack: {e}"));
                    break;
                }
            }
            if self.out % (16 << 20) < made as u64 {
                source::check_time()?;
            }
        }
        self.z = Some(z);
        Ok(())
    }

    /// Checks the filter byte at the start of every row in `out`.
    fn rows(&mut self, out: &[u8], at: u64) {
        let mut i = 0u64;
        let n = out.len() as u64;
        while i < n {
            let (p, r, off) = self.cursor;
            let Some(&(rows, rowlen)) = self.passes.get(p) else {
                return; // past the last row: counted as extra
            };
            if off == 0 {
                let f = out[i as usize];
                if f > 4 {
                    self.bad_filters += 1;
                    self.bad_filter.get_or_insert((f, at));
                }
            }
            let step = (rowlen - off).min(n - i);
            i += step;
            let off = off + step;
            self.cursor = if off == rowlen {
                if r + 1 == rows {
                    (p + 1, 0, 0)
                } else {
                    (p, r + 1, 0)
                }
            } else {
                (p, r, off)
            };
        }
    }

    fn report(&self, a: &mut Analysis) {
        if !self.bad_header.is_empty() {
            a.signal(
                "png:bad-header",
                format!(
                    "PNG headers that decoders reject or misread: {}",
                    self.bad_header.join("; ")
                ),
                Some(8),
            );
        }
        if let Some((name, pos)) = &self.crc_bad {
            a.signal(
                "crc",
                if self.crc_count > 1 {
                    format!(
                        "{} chunks have a wrong checksum, the first is {name} at offset {pos}",
                        self.crc_count
                    )
                } else {
                    format!("chunk {name} at offset {pos} has a wrong checksum")
                },
                Some(*pos),
            );
        }
        if let Some((f, at)) = self.bad_filter {
            a.signal(
                "png:bad-filter",
                format!(
                    "{} image row(s) use a filter that does not exist (the first: {f}; only 0 to 4 do)",
                    self.bad_filters
                ),
                Some(at),
            );
        }
        let Some(expected) = self.expected else {
            return;
        };
        if !self.started {
            return;
        }
        if let Some(why) = &self.damaged {
            a.signal("png:idat-damaged", why.clone(), None);
        } else if u128::from(self.out) < expected {
            a.signal(
                "png:idat-damaged",
                format!(
                    "the image data ends after {} of the {expected} bytes the header declares{}",
                    self.out,
                    if self.ended {
                        ""
                    } else {
                        " (the compressed stream is not finished)"
                    }
                ),
                None,
            );
        }
        let extra_out = u128::from(self.out).saturating_sub(expected) as u64;
        if extra_out > EXTRA_OK || self.after_end > EXTRA_OK {
            let mut parts = Vec::new();
            if extra_out > EXTRA_OK {
                parts.push(format!(
                    "the image data unpacks to {extra_out} bytes more than its {expected} bytes of rows"
                ));
            }
            if self.after_end > EXTRA_OK {
                parts.push(format!(
                    "{} bytes of the IDAT chunks follow the end of the compressed stream",
                    self.after_end
                ));
            }
            a.signal(
                "png:idat-extra",
                format!(
                    "{}: data no decoder shows (cropping tools that left the old image there leaked it)",
                    parts.join(", and ")
                ),
                self.first_after_end,
            );
        }
    }
}

/// CRC-32 as PNG uses it.
#[cfg(test)]
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc() {
        assert_eq!(super::crc32(b"IEND"), 0xAE42_6082);
    }
}
