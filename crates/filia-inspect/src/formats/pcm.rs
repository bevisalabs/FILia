//! Byte and bit-plane counts over the uncompressed samples of a WAV or AIFF
//! `data`/`SSND` chunk (owner decision 1, 23 Dec 2026: counting raw PCM bytes
//! is static, like the entropy profile; nothing is decoded). They find:
//!
//! - **FM-140** `audio:data-base64`: text (Base64) written where samples
//!   belong, as the TeamPCP/telnyx loader of March 2026 did;
//! - **FM-141** `audio:deepsound`: DeepSound's `DSCF` header, one nibble in
//!   every second byte;
//! - **FM-142** `audio:data-noise`: high sample bytes as random as encrypted
//!   data (a payload written as "white noise");
//! - **FM-143** `audio:lsb-plane`: only the lowest bit carries content.
//!
//! The thresholds are **provisional** (see [`Thresholds`]): they are to be
//! fixed on a clean corpus (`cargo run -p filia-inspect --example audio-stats`).

use crate::analysis::Analysis;
use crate::source::Bytes;
use std::io;

/// How the samples are stored.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    /// Bytes per sample in the file (1–4; 0 for data that is not integer PCM).
    pub width: usize,
    pub channels: usize,
    pub big_endian: bool,
    pub rate: u32,
}

/// The numbers the checks decide on, also for calibration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stats {
    pub bytes: u64,
    /// Bytes in the Base64 alphabet (with `=`, CR, LF).
    pub base64: u64,
    /// Offset of a DeepSound header in the file, its mode and encryption flag.
    pub deepsound: Option<(u64, u8, u8)>,
    /// Its key check, `SHA-1(password zero-padded to 32 bytes)` as hex (the
    /// 20 bytes after the flags; meaningful when encrypted).
    pub deepsound_key: Option<String>,
    /// Integer PCM of 16 bits or more: samples counted.
    pub samples: u64,
    /// Entropy of the most significant byte of each sample (bits per byte).
    pub high_entropy: f64,
    /// Samples whose bits 1–7 are all zero.
    pub low_quiet: u64,
    /// Of those, samples with bit 0 set.
    pub low_odd: u64,
    /// The longest run of samples that are only 0 and +1, in samples, and
    /// how many +1 it holds.
    pub run01: u64,
    pub run01_ones: u64,
}

/// Provisional thresholds (23 Dec 2026), to be measured on a clean corpus.
pub struct Thresholds;

impl Thresholds {
    /// FM-140: share of Base64 bytes, and least data size.
    pub const BASE64_SHARE: f64 = 0.999;
    pub const BASE64_MIN: u64 = 4096;
    /// FM-142: entropy of the high bytes, and least data size.
    pub const NOISE_ENTROPY: f64 = 7.98;
    pub const NOISE_MIN: u64 = 1 << 20;
    /// FM-143 (a): share of samples with bits 1–7 zero, and the range of the
    /// share of those with bit 0 set; least samples.
    pub const LSB_QUIET_SHARE: f64 = 0.999;
    pub const LSB_ODD_RANGE: (f64, f64) = (0.2, 0.8);
    pub const LSB_MIN_SAMPLES: u64 = 65_536;
    /// FM-143 (b): a run of only 0 and +1 at least this many seconds long,
    /// with this share range of +1.
    pub const RUN01_SECONDS: f64 = 1.0;
    pub const RUN01_ONES: (f64, f64) = (0.2, 0.8);
}

fn base64_table() -> [bool; 256] {
    let mut t = [false; 256];
    for c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n" {
        t[*c as usize] = true;
    }
    t
}

/// A DeepSound header at `b[i..]`: the low nibbles of bytes i, i+2, i+4, …
/// form "DSCF", then a mode (2, 4 or 8) and an encryption flag (0 or 1), as
/// john's `deepsound2john.py` reads it.
fn deepsound_at(b: &[u8], i: usize) -> Option<(u8, u8)> {
    let byte = |k: usize| -> Option<u8> {
        let hi = b.get(i + 4 * k)? & 15;
        let lo = b.get(i + 4 * k + 2)? & 15;
        Some(hi << 4 | lo)
    };
    for (k, &m) in b"DSCF".iter().enumerate() {
        if byte(k)? != m {
            return None;
        }
    }
    let mode = byte(4)?;
    let enc = byte(5)?;
    (matches!(mode, 2 | 4 | 8) && enc <= 1).then_some((mode, enc))
}

/// Counts over the samples of the data at `[start, start + len)` in `src`.
pub fn measure(src: &mut dyn Bytes, start: u64, len: u64, l: Layout) -> io::Result<Stats> {
    let table = base64_table();
    let mut s = Stats::default();
    let mut hist = [0u64; 256];
    let pcm = l.width >= 2 && l.width <= 4 && l.channels > 0;
    let frame = (l.width.max(1) * l.channels.max(1)).max(1);
    // windows of whole frames, overlapping by 104 bytes for DeepSound
    let step = ((1usize << 20) / frame).max(1) * frame;
    let mut run = 0u64;
    let mut ones = 0u64;
    let mut pos = 0u64;
    while pos < len {
        let n = (len - pos).min((step + 104) as u64) as usize;
        let b = src.read(start + pos, n)?;
        if b.is_empty() {
            break;
        }
        let own = b.len().min(step);
        s.bytes += own as u64;
        s.base64 += b[..own].iter().filter(|&&c| table[c as usize]).count() as u64;
        if s.deepsound.is_none() {
            for i in 0..own {
                if b[i] & 15 == 4
                    && let Some((m, e)) = deepsound_at(&b, i)
                {
                    s.deepsound = Some((start + pos + i as u64, m, e));
                    s.deepsound_key = Some(
                        (6..26)
                            .filter_map(|k| {
                                let hi = b.get(i + 4 * k)? & 15;
                                let lo = b.get(i + 4 * k + 2)? & 15;
                                Some(format!("{:02x}", (hi << 4) | lo))
                            })
                            .collect(),
                    );
                    break;
                }
            }
        }
        if pcm {
            for smp in b[..own - own % l.width].chunks_exact(l.width) {
                let (hi, lo) = if l.big_endian {
                    (smp[0], smp[l.width - 1])
                } else {
                    (smp[l.width - 1], smp[0])
                };
                hist[hi as usize] += 1;
                s.samples += 1;
                if lo & 0xFE == 0 {
                    s.low_quiet += 1;
                    s.low_odd += u64::from(lo & 1);
                }
                // the value is 0 or +1: every byte but the lowest is zero
                let zero_rest = if l.big_endian {
                    smp[..l.width - 1].iter().all(|&c| c == 0)
                } else {
                    smp[1..].iter().all(|&c| c == 0)
                };
                if zero_rest && lo <= 1 {
                    run += 1;
                    ones += u64::from(lo);
                } else {
                    if run > s.run01 && ones > 0 {
                        s.run01 = run;
                        s.run01_ones = ones;
                    }
                    run = 0;
                    ones = 0;
                }
            }
        }
        pos += own as u64;
    }
    if run > s.run01 && ones > 0 {
        s.run01 = run;
        s.run01_ones = ones;
    }
    if s.samples > 0 {
        let n = s.samples as f64;
        s.high_entropy = hist
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / n;
                -p * p.log2()
            })
            .sum();
    }
    Ok(s)
}

/// Turns the counts into signals. `what`: e.g. "WAV data chunk".
pub fn judge(a: &mut Analysis, s: &Stats, l: Layout, what: &str, offset: u64) {
    if s.bytes >= Thresholds::BASE64_MIN
        && s.base64 as f64 >= Thresholds::BASE64_SHARE * s.bytes as f64
    {
        a.signal(
            "audio:data-base64",
            format!(
                "the {what} holds text instead of samples: {} of its {} bytes are Base64 characters",
                s.base64, s.bytes
            ),
            Some(offset),
        );
    }
    if let Some((at, mode, enc)) = s.deepsound {
        let mode = match mode {
            2 => "low",
            4 => "normal",
            _ => "high",
        };
        a.signal(
            "audio:deepsound",
            format!(
                "a DeepSound header in the {what} at offset {at} (quality {mode}, {})",
                if enc == 1 {
                    format!(
                        "encrypted; key check SHA-1 {}",
                        s.deepsound_key.as_deref().unwrap_or("?")
                    )
                } else {
                    "not encrypted".to_string()
                }
            ),
            Some(at),
        );
    }
    if s.samples == 0 {
        return;
    }
    if s.bytes >= Thresholds::NOISE_MIN && s.high_entropy >= Thresholds::NOISE_ENTROPY {
        a.signal(
            "audio:data-noise",
            format!(
                "the high bytes of the samples in the {what} are as random as encrypted data ({:.3} bits per byte over {} samples)",
                s.high_entropy, s.samples
            ),
            Some(offset),
        );
    }
    let (lo, hi) = Thresholds::LSB_ODD_RANGE;
    if l.width >= 3
        && s.samples >= Thresholds::LSB_MIN_SAMPLES
        && s.low_quiet as f64 >= Thresholds::LSB_QUIET_SHARE * s.samples as f64
        && (lo..=hi).contains(&(s.low_odd as f64 / s.low_quiet.max(1) as f64))
    {
        a.signal(
            "audio:lsb-plane",
            format!(
                "in the {what}, bits 1–7 of the lowest sample byte are zero in {} of {} samples, while bit 0 is set in {}: only the lowest bit carries content",
                s.low_quiet, s.samples, s.low_odd
            ),
            Some(offset),
        );
    }
    let need = Thresholds::RUN01_SECONDS * f64::from(l.rate) * l.channels as f64;
    let (lo, hi) = Thresholds::RUN01_ONES;
    if l.rate > 0
        && s.run01 as f64 >= need
        && (lo..=hi).contains(&(s.run01_ones as f64 / s.run01.max(1) as f64))
    {
        a.signal(
            "audio:lsb-plane",
            format!(
                "the {what} has {:.1} s of \"silence\" made only of the values 0 and +1 ({} of {} samples are +1, none −1), as when hidden bits replace the lowest bit",
                s.run01 as f64 / (f64::from(l.rate) * l.channels as f64),
                s.run01_ones,
                s.run01
            ),
            Some(offset),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SliceBytes;

    #[test]
    fn deepsound_header_is_found_at_any_offset() {
        // 16-bit samples whose low bytes carry DSCF, mode 4, encrypted
        let mut b = vec![0x55u8; 300];
        let hdr = [b'D', b'S', b'C', b'F', 4, 1];
        for (k, &c) in hdr.iter().enumerate() {
            b[33 + 4 * k] = (b[33 + 4 * k] & 0xF0) | (c >> 4);
            b[33 + 4 * k + 2] = (b[33 + 4 * k + 2] & 0xF0) | (c & 15);
        }
        let l = Layout {
            width: 2,
            channels: 1,
            big_endian: false,
            rate: 8000,
        };
        let s = measure(&mut SliceBytes(&b), 0, b.len() as u64, l).unwrap();
        assert_eq!(s.deepsound, Some((33, 4, 1)));
    }
}
