//! JPEG at bitstream level: the coding tables (DQT, DHT, SOF, SOS) are checked
//! the way decoders read them, and the entropy-coded data of sequential
//! (baseline and extended) Huffman scans is decoded block by block, with the
//! Huffman codes only: no pictures are built, memory stays constant whatever
//! the size.
//!
//! Signals:
//! - `jpeg:bad-table`: a table or header that decoders reject or misread
//!   (over-subscribed Huffman codes, a zero in a quantisation table, a scan
//!   that names an undefined table). Broken tables are how many decoder
//!   exploits start.
//! - `jpeg:bad-scan`: the coded data does not decode (an invalid code, a
//!   coefficient past the end of the block, missing restart markers, data that
//!   ends before the last block).
//! - `jpeg:scan-extra`: data inside a scan after its last block, where
//!   decoders never look: a place to hide a payload.
//!
//! Progressive, lossless and arithmetic-coded scans get the table and header
//! checks only.

use crate::analysis::Analysis;
use crate::source::{self, Bytes};
use std::io;

/// Data after the last block of a scan up to this many bytes is padding.
const EXTRA_OK: u64 = 16;

#[derive(Clone)]
struct Huff {
    /// Largest code of each length (index 1..=16), -1 if none.
    maxcode: [i32; 17],
    /// Index into `vals` of the first code of each length.
    valptr: [i32; 17],
    mincode: [i32; 17],
    vals: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Comp {
    id: u8,
    h: u8,
    v: u8,
    tq: u8,
}

struct Frame {
    marker: u8,
    precision: u8,
    height: u16,
    width: u16,
    comps: Vec<Comp>,
}

/// What the headers so far have defined.
#[derive(Default)]
pub struct State {
    dc: [Option<Huff>; 4],
    ac: [Option<Huff>; 4],
    quant: [bool; 4],
    restart: u16,
    frame: Option<Frame>,
    /// Problems found, reported once each kind at the end.
    bad_table: Vec<String>,
    bad_scan: Vec<String>,
    extra: Vec<(u64, u64)>,
    pub scans: u64,
    pub blocks: u64,
}

impl State {
    fn table(&mut self, at: u64, why: String) {
        if self.bad_table.len() < 5 {
            self.bad_table.push(format!("{why} (offset {at})"));
        }
    }

    /// A marker segment with its data: checks the tables it defines.
    pub fn segment(&mut self, m: u8, d: &[u8], at: u64) {
        let r = match m {
            0xDB => self.dqt(d),
            0xC4 => self.dht(d),
            0xDD => {
                self.restart = d.get(0..2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
                Ok(())
            }
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => self.sof(m, d),
            _ => Ok(()),
        };
        if let Err(why) = r {
            self.table(at, why);
        }
    }

    fn dqt(&mut self, d: &[u8]) -> Result<(), String> {
        let mut i = 0;
        while i < d.len() {
            let pq = d[i] >> 4;
            let tq = (d[i] & 15) as usize;
            if pq > 1 || tq > 3 {
                return Err(format!(
                    "quantisation table with precision {pq} and number {tq}"
                ));
            }
            let n = if pq == 0 { 64 } else { 128 };
            let Some(t) = d.get(i + 1..i + 1 + n) else {
                return Err(format!("quantisation table {tq} is cut short"));
            };
            let zero = if pq == 0 {
                t.contains(&0)
            } else {
                t.chunks(2).any(|c| c == [0, 0])
            };
            if zero {
                return Err(format!("quantisation table {tq} has a zero entry"));
            }
            self.quant[tq] = true;
            i += 1 + n;
        }
        Ok(())
    }

    fn dht(&mut self, d: &[u8]) -> Result<(), String> {
        let mut i = 0;
        while i < d.len() {
            let tc = d[i] >> 4;
            let th = (d[i] & 15) as usize;
            if tc > 1 || th > 3 {
                return Err(format!("Huffman table of class {tc} and number {th}"));
            }
            let what = if tc == 0 { "DC" } else { "AC" };
            let Some(bits) = d.get(i + 1..i + 17) else {
                return Err(format!("{what} Huffman table {th} is cut short"));
            };
            let total: usize = bits.iter().map(|&b| b as usize).sum();
            if total > 256 {
                return Err(format!(
                    "{what} Huffman table {th} declares {total} codes (most: 256)"
                ));
            }
            let Some(vals) = d.get(i + 17..i + 17 + total) else {
                return Err(format!("{what} Huffman table {th} is cut short"));
            };
            if tc == 0 && vals.iter().any(|&v| v > 15) {
                return Err(format!("DC Huffman table {th} has a value above 15"));
            }
            let h = build(bits, vals).ok_or_else(|| {
                format!("{what} Huffman table {th} has more codes than its lengths allow")
            })?;
            if tc == 0 {
                self.dc[th] = Some(h);
            } else {
                self.ac[th] = Some(h);
            }
            i += 17 + total;
        }
        Ok(())
    }

    fn sof(&mut self, m: u8, d: &[u8]) -> Result<(), String> {
        if d.len() < 6 {
            return Err("frame header cut short".into());
        }
        let precision = d[0];
        let height = u16::from_be_bytes([d[1], d[2]]);
        let width = u16::from_be_bytes([d[3], d[4]]);
        let n = d[5] as usize;
        if self.frame.is_some() {
            return Err("a second frame header in one image".into());
        }
        if width == 0 {
            return Err("frame width 0".into());
        }
        if !(1..=4).contains(&n) || d.len() < 6 + 3 * n {
            return Err(format!("frame header with {n} components"));
        }
        let ok_precision = match m {
            0xC0 => precision == 8,
            0xC3 | 0xC7 | 0xCB | 0xCF => (2..=16).contains(&precision),
            _ => precision == 8 || precision == 12,
        };
        if !ok_precision {
            return Err(format!("sample precision {precision}"));
        }
        let mut comps = Vec::new();
        for k in 0..n {
            let c = &d[6 + 3 * k..9 + 3 * k];
            let (h, v, tq) = (c[1] >> 4, c[1] & 15, c[2]);
            if !(1..=4).contains(&h) || !(1..=4).contains(&v) || tq > 3 {
                return Err(format!(
                    "component {} with sampling {h}x{v} and table {tq}",
                    c[0]
                ));
            }
            if comps.iter().any(|x: &Comp| x.id == c[0]) {
                return Err(format!("component {} defined twice", c[0]));
            }
            comps.push(Comp { id: c[0], h, v, tq });
        }
        self.frame = Some(Frame {
            marker: m,
            precision,
            height,
            width,
            comps,
        });
        Ok(())
    }

    /// A scan: `hdr` is the SOS segment data, `data` where the coded data
    /// starts. Returns where the next marker is (`None`: the file ends first).
    pub fn scan(
        &mut self,
        src: &mut dyn Bytes,
        hdr: &[u8],
        hdr_at: u64,
        data: u64,
    ) -> io::Result<Option<u64>> {
        self.scans += 1;
        let plan = match self.plan(hdr) {
            Ok(p) => p,
            Err(why) => {
                self.table(hdr_at, why);
                None
            }
        };
        let mut bits = Bits::new(src, data);
        if let Some(p) = plan {
            let r = self.decode(&mut bits, &p);
            match r {
                Ok(()) => {}
                Err(Stop::Io(e)) => return Err(e),
                Err(Stop::Bad(why)) => {
                    if self.bad_scan.len() < 5 {
                        self.bad_scan.push(format!(
                            "{why} (scan {}, near offset {})",
                            self.scans, bits.pos
                        ));
                    }
                }
            }
            if bits.used > bits.real && bits.marker.is_some() && self.bad_scan.len() < 5 {
                self.bad_scan.push(format!(
                    "the coded data of scan {} ends before its last block (offset {})",
                    self.scans,
                    bits.marker.unwrap_or(0)
                ));
            }
            let used = bits.used;
            bits.drain()?;
            let extra = bits.real.saturating_sub(used) / 8;
            if extra > EXTRA_OK && bits.marker.is_some() {
                self.extra.push((data, extra));
            }
        } else {
            bits.drain()?;
        }
        Ok(bits.marker)
    }

    /// The components and tables of a sequential Huffman scan, or `None` for
    /// scans that are only checked (progressive, lossless, arithmetic).
    fn plan(&self, hdr: &[u8]) -> Result<Option<Plan>, String> {
        let Some(f) = &self.frame else {
            return Ok(None);
        };
        let ns = *hdr.first().ok_or("scan header cut short")? as usize;
        if !(1..=4).contains(&ns) || hdr.len() < 1 + 2 * ns + 3 {
            return Err(format!("scan header with {ns} components"));
        }
        let (ss, se, ah, al) = (
            hdr[1 + 2 * ns],
            hdr[2 + 2 * ns],
            hdr[3 + 2 * ns] >> 4,
            hdr[3 + 2 * ns] & 15,
        );
        let huffman = !matches!(f.marker, 0xC9..=0xCB | 0xCD..=0xCF);
        let sequential = matches!(f.marker, 0xC0 | 0xC1 | 0xC9);
        let progressive = matches!(f.marker, 0xC2 | 0xCA);
        if sequential && (ss != 0 || se != 63 || ah != 0 || al != 0) {
            return Err(format!("sequential scan with spectral range {ss}..{se}"));
        }
        if progressive && (se > 63 || ss > se || (ss == 0 && se != 0) || ah > 13 || al > 13) {
            return Err(format!("progressive scan with spectral range {ss}..{se}"));
        }
        let mut comps = Vec::new();
        for k in 0..ns {
            let id = hdr[1 + 2 * k];
            let (td, ta) = (
                (hdr[2 + 2 * k] >> 4) as usize,
                (hdr[2 + 2 * k] & 15) as usize,
            );
            let Some(c) = f.comps.iter().find(|c| c.id == id) else {
                return Err(format!(
                    "scan names component {id}, which the frame does not have"
                ));
            };
            if !self.quant[c.tq as usize] {
                return Err(format!(
                    "component {id} uses quantisation table {}, which is not defined",
                    c.tq
                ));
            }
            if td > 3 || ta > 3 {
                return Err(format!("component {id} names Huffman tables {td} and {ta}"));
            }
            if huffman && sequential {
                if self.dc[td].is_none() {
                    return Err(format!(
                        "scan uses DC Huffman table {td}, which is not defined"
                    ));
                }
                if self.ac[ta].is_none() {
                    return Err(format!(
                        "scan uses AC Huffman table {ta}, which is not defined"
                    ));
                }
            }
            comps.push((*c, td, ta));
        }
        if !(huffman && sequential) || f.height == 0 {
            return Ok(None);
        }
        let hmax = f.comps.iter().map(|c| c.h).max().unwrap_or(1) as u64;
        let vmax = f.comps.iter().map(|c| c.v).max().unwrap_or(1) as u64;
        let (w, h) = (u64::from(f.width), u64::from(f.height));
        let (mcus, per_mcu): (u64, Vec<(usize, usize, usize, u32)>) = if ns == 1 {
            let (c, td, ta) = comps[0];
            let bw = (w * u64::from(c.h)).div_ceil(hmax * 8);
            let bh = (h * u64::from(c.v)).div_ceil(vmax * 8);
            (bw * bh, vec![(0, td, ta, 1)])
        } else {
            let mw = w.div_ceil(hmax * 8);
            let mh = h.div_ceil(vmax * 8);
            let per = comps
                .iter()
                .enumerate()
                .map(|(i, (c, td, ta))| (i, *td, *ta, u32::from(c.h) * u32::from(c.v)))
                .collect();
            (mw * mh, per)
        };
        Ok(Some(Plan {
            mcus,
            per_mcu,
            ncomp: ns,
            max_dc: if f.precision > 8 { 15 } else { 11 },
        }))
    }

    fn decode(&mut self, b: &mut Bits<'_>, p: &Plan) -> Result<(), Stop> {
        let restart = u64::from(self.restart);
        let mut next_rst = 0u8;
        for mcu in 0..p.mcus {
            if mcu % 4096 == 0 {
                source::check_time().map_err(Stop::Io)?;
            }
            if restart > 0 && mcu > 0 && mcu % restart == 0 {
                b.restart(next_rst)?;
                next_rst = (next_rst + 1) & 7;
            }
            for &(_, td, ta, n) in &p.per_mcu {
                let dc = self.dc[td].as_ref().expect("checked in plan");
                let ac = self.ac[ta].as_ref().expect("checked in plan");
                for _ in 0..n {
                    block(b, dc, ac, p.max_dc)?;
                    self.blocks += 1;
                }
            }
            if b.used > b.real + 64 {
                // decoding on zeros past the data: stop, the caller reports it
                return Ok(());
            }
        }
        let _ = p.ncomp;
        Ok(())
    }

    /// Adds the signals for what was found.
    pub fn report(&self, a: &mut Analysis) {
        if !self.bad_table.is_empty() {
            a.signal(
                "jpeg:bad-table",
                format!(
                    "JPEG tables that decoders reject or misread: {}",
                    self.bad_table.join("; ")
                ),
                None,
            );
        }
        if !self.bad_scan.is_empty() {
            a.signal(
                "jpeg:bad-scan",
                format!(
                    "the coded image data does not decode: {}",
                    self.bad_scan.join("; ")
                ),
                None,
            );
        }
        if let Some(&(at, n)) = self.extra.iter().max_by_key(|e| e.1) {
            a.signal(
                "jpeg:scan-extra",
                format!(
                    "{n} bytes inside the coded image data after its last block, where decoders never look{}",
                    if self.extra.len() > 1 {
                        format!(" ({} scans have such data)", self.extra.len())
                    } else {
                        String::new()
                    }
                ),
                Some(at),
            );
        }
    }
}

struct Plan {
    mcus: u64,
    /// (component, DC table, AC table, blocks per MCU)
    per_mcu: Vec<(usize, usize, usize, u32)>,
    ncomp: usize,
    max_dc: u8,
}

enum Stop {
    Io(io::Error),
    Bad(String),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Stop::Io(e)
    }
}

/// The canonical Huffman code of BITS and HUFFVAL (ITU T.81 Annex C), or
/// `None` when the lengths hold more codes than fit (decoders reject it).
fn build(bits: &[u8], vals: &[u8]) -> Option<Huff> {
    let mut h = Huff {
        maxcode: [-1; 17],
        valptr: [0; 17],
        mincode: [0; 17],
        vals: vals.to_vec(),
    };
    let mut code: i32 = 0;
    let mut k: i32 = 0;
    for l in 1..=16 {
        let n = i32::from(bits[l - 1]);
        if n > 0 {
            h.valptr[l] = k;
            h.mincode[l] = code;
            code += n;
            k += n;
            h.maxcode[l] = code - 1;
        }
        // the code of all ones is reserved
        if code > 0 && code >= 1 << l && (n > 0 || l == 16) {
            return None;
        }
        code <<= 1;
    }
    Some(h)
}

/// One 8x8 block: its DC difference and AC coefficients, decoded and dropped.
fn block(b: &mut Bits<'_>, dc: &Huff, ac: &Huff, max_dc: u8) -> Result<(), Stop> {
    let s = b.symbol(dc)?;
    if s > max_dc {
        return Err(Stop::Bad(format!("a DC difference of {s} bits")));
    }
    b.skip(u32::from(s))?;
    let mut k = 1u32;
    while k < 64 {
        let rs = b.symbol(ac)?;
        let (r, s) = (u32::from(rs >> 4), u32::from(rs & 15));
        if s == 0 {
            if r == 15 {
                k += 16;
                continue;
            }
            break;
        }
        k += r;
        if k > 63 {
            return Err(Stop::Bad("a coefficient past the end of its block".into()));
        }
        b.skip(s)?;
        k += 1;
    }
    if k > 64 {
        return Err(Stop::Bad("a run of zeros past the end of its block".into()));
    }
    Ok(())
}

/// The bits of entropy-coded data: `FF 00` is a data byte `FF`, fill bytes
/// `FF FF` are skipped, any other marker ends the data (zeros follow, as in
/// decoders). Reads a window at a time.
struct Bits<'a> {
    src: &'a mut dyn Bytes,
    win: Vec<u8>,
    win_at: u64,
    /// File position of the next byte to load.
    pos: u64,
    acc: u64,
    n: u32,
    /// Where the marker that ends the data starts, once reached.
    marker: Option<u64>,
    eof: bool,
    /// Bits of real data loaded, and bits used by decoding.
    real: u64,
    used: u64,
}

impl<'a> Bits<'a> {
    fn new(src: &'a mut dyn Bytes, at: u64) -> Self {
        Bits {
            src,
            win: Vec::new(),
            win_at: at,
            pos: at,
            acc: 0,
            n: 0,
            marker: None,
            eof: false,
            real: 0,
            used: 0,
        }
    }

    fn byte_at(&mut self, p: u64) -> io::Result<Option<u8>> {
        if p < self.win_at || p >= self.win_at + self.win.len() as u64 {
            self.win = self.src.read(p, 1 << 20)?;
            self.win_at = p;
        }
        Ok(self.win.get((p - self.win_at) as usize).copied())
    }

    /// The next data byte, `None` at a marker or the end of the file.
    fn next_byte(&mut self) -> io::Result<Option<u8>> {
        if self.marker.is_some() || self.eof {
            return Ok(None);
        }
        loop {
            let Some(b) = self.byte_at(self.pos)? else {
                self.eof = true;
                return Ok(None);
            };
            if b != 0xFF {
                self.pos += 1;
                return Ok(Some(b));
            }
            match self.byte_at(self.pos + 1)? {
                None => {
                    self.eof = true;
                    return Ok(None);
                }
                Some(0x00) => {
                    self.pos += 2;
                    return Ok(Some(0xFF));
                }
                // fill bytes before a marker
                Some(0xFF) => self.pos += 1,
                Some(_) => {
                    self.marker = Some(self.pos);
                    return Ok(None);
                }
            }
        }
    }

    fn fill(&mut self) -> io::Result<()> {
        while self.n <= 56 {
            let b = match self.next_byte()? {
                Some(b) => {
                    self.real += 8;
                    b
                }
                None => 0,
            };
            self.acc |= u64::from(b) << (56 - self.n);
            self.n += 8;
        }
        Ok(())
    }

    fn skip(&mut self, k: u32) -> io::Result<()> {
        if k == 0 {
            return Ok(());
        }
        if self.n < k {
            self.fill()?;
        }
        self.acc <<= k;
        self.n -= k;
        self.used += u64::from(k);
        Ok(())
    }

    fn symbol(&mut self, h: &Huff) -> Result<u8, Stop> {
        if self.n < 16 {
            self.fill()?;
        }
        let top = (self.acc >> 48) as i32;
        for l in 1..=16usize {
            let code = top >> (16 - l);
            if h.maxcode[l] >= 0 && code <= h.maxcode[l] && code >= h.mincode[l] {
                let i = (h.valptr[l] + code - h.mincode[l]) as usize;
                self.skip(l as u32)?;
                return h
                    .vals
                    .get(i)
                    .copied()
                    .ok_or_else(|| Stop::Bad("a Huffman code without a value".into()));
            }
        }
        Err(Stop::Bad(
            "a bit sequence that is no Huffman code of its table".into(),
        ))
    }

    /// At a restart interval: the rest of the byte is padding, then the
    /// marker RSTn must follow.
    fn restart(&mut self, want: u8) -> Result<(), Stop> {
        // data left before the marker counts as data, not as the next interval
        while self.marker.is_none() && !self.eof {
            if self.next_byte()?.is_some() {
                self.real += 8;
            }
        }
        let Some(m) = self.marker else {
            return Err(Stop::Bad(
                "the data ends where a restart marker should be".into(),
            ));
        };
        let code = self.byte_at(m + 1)?.unwrap_or(0);
        if code != 0xD0 + want {
            return Err(Stop::Bad(format!(
                "restart marker {:02X} where RST{want} should be",
                code
            )));
        }
        // skip what was left of the interval's bits: their count is the
        // difference between real and used, kept for `extra`
        self.used = self.real;
        self.acc = 0;
        self.n = 0;
        self.marker = None;
        self.pos = m + 2;
        Ok(())
    }

    /// Reads on to the marker that ends the scan, past stray restart markers,
    /// counting the data bytes.
    fn drain(&mut self) -> io::Result<()> {
        // what `fill` loaded ahead is already counted in `real`
        loop {
            while self.next_byte()?.is_some() {
                self.real += 8;
                if self.real.is_multiple_of(8 << 20) {
                    source::check_time()?;
                }
            }
            let marker = self.marker;
            match marker {
                Some(m) if matches!(self.byte_at(m + 1)?, Some(0xD0..=0xD7)) => {
                    self.marker = None;
                    self.pos = m + 2;
                }
                _ => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_tables_that_do_not_fit_are_rejected() {
        // three codes of length 1
        let mut bits = [0u8; 16];
        bits[0] = 3;
        assert!(build(&bits, &[1, 2, 3]).is_none());
        // two codes of length 1 use the all-ones code
        bits[0] = 2;
        assert!(build(&bits, &[1, 2]).is_none());
        // the standard luminance DC table fits
        let dc = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
        assert!(build(&dc, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]).is_some());
    }
}
