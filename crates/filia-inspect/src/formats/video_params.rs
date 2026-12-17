//! H.264 and HEVC decoder configurations in MP4/MOV sample descriptions
//! (`stsd` → `avc1`/`hvc1`/… → `avcC`/`hvcC`).
//!
//! Decoders size their buffers from the parameter sets in these boxes before
//! they read a single frame, which makes them a favourite place for crafted
//! values. H.264 sequence and picture parameter sets are parsed with
//! `h264-reader` (MIT/Apache-2.0); for HEVC the configuration record and the
//! NAL unit headers inside it are checked.

use crate::analysis::Analysis;
use crate::source::{Bytes, be32};
use h264_reader::Context;
use h264_reader::nal::pps::PicParameterSet;
use h264_reader::nal::sps::SeqParameterSet;
use h264_reader::rbsp::{BitReader, decode_nal};
use std::io;

const SIGNAL: &str = "video:bad-parameter-set";
/// Sample descriptions are a few hundred bytes; larger ones are read up to this.
const MAX_STSD: u64 = 16 << 20;
/// Bytes of a visual sample entry between its header and its child boxes.
const VISUAL_FIELDS: usize = 78;

/// Checks the sample description box whose body is `[body, end)`.
pub fn stsd(src: &mut dyn Bytes, a: &mut Analysis, body: u64, end: u64) -> io::Result<()> {
    let len = (end - body).min(MAX_STSD) as usize;
    let d = src.read(body, len)?;
    let Some(count) = be32(&d, 4) else {
        return Ok(());
    };
    let mut problems = Vec::new();
    let mut pos = 8usize;
    for _ in 0..count.min(1024) {
        let Some(size) = be32(&d, pos).map(|s| s as usize) else {
            break;
        };
        if size < 8 || pos + size > d.len() {
            break; // a box size problem, reported by the box walk when it is one
        }
        let entry = &d[pos..pos + size];
        let kind = &entry[4..8];
        if matches!(
            kind,
            b"avc1" | b"avc3" | b"hvc1" | b"hev1" | b"dvh1" | b"dvhe" | b"encv"
        ) && size > 8 + VISUAL_FIELDS
        {
            let at = body + pos as u64;
            for (t, cfg, off) in children(&entry[8 + VISUAL_FIELDS..]) {
                let off = at + (8 + VISUAL_FIELDS + off) as u64;
                let r = std::panic::catch_unwind(|| match t {
                    b"avcC" => avc_config(cfg),
                    b"hvcC" => hevc_config(cfg),
                    _ => Ok(()),
                });
                let why = match r {
                    Ok(Ok(())) => continue,
                    Ok(Err(why)) => why,
                    Err(_) => "the parser failed on it".to_string(),
                };
                if problems.len() < 5 {
                    problems.push(format!(
                        "{} in {} at offset {off}: {why}",
                        String::from_utf8_lossy(t),
                        String::from_utf8_lossy(kind)
                    ));
                }
            }
        }
        pos += size;
    }
    if !problems.is_empty() {
        a.signal(SIGNAL, problems.join("; "), None);
    }
    Ok(())
}

/// The boxes directly inside `d`: type, body and offset of the box in `d`.
fn children(d: &[u8]) -> Vec<(&[u8; 4], &[u8], usize)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(size) = be32(d, pos).map(|s| s as usize) {
        if size < 8 || pos + size > d.len() {
            break;
        }
        let t: &[u8; 4] = d[pos + 4..pos + 8].try_into().unwrap_or(&[0; 4]);
        out.push((t, &d[pos + 8..pos + size], pos));
        pos += size;
    }
    out
}

/// Reads `n` NAL units, each with a 16-bit length, from `d[*pos..]`.
fn nal_units<'a>(
    d: &'a [u8],
    pos: &mut usize,
    n: usize,
    what: &str,
) -> Result<Vec<&'a [u8]>, String> {
    let mut out = Vec::with_capacity(n.min(64));
    for i in 0..n {
        let Some(len) = d
            .get(*pos..*pos + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        else {
            return Err(format!("{what} {} is cut off", i + 1));
        };
        *pos += 2;
        let Some(nal) = d.get(*pos..*pos + len) else {
            return Err(format!(
                "{what} {} claims {len} bytes, beyond the box",
                i + 1
            ));
        };
        *pos += len;
        out.push(nal);
    }
    Ok(out)
}

/// AVCDecoderConfigurationRecord (ISO/IEC 14496-15 §5.3.3).
fn avc_config(d: &[u8]) -> Result<(), String> {
    if d.len() < 7 {
        return Err("the record is shorter than its fixed fields".into());
    }
    if d[0] != 1 {
        return Err(format!("unknown configuration version {}", d[0]));
    }
    if d[4] & 3 == 2 {
        return Err("NAL unit length of 3 bytes, which the format does not allow".into());
    }
    let mut pos = 6;
    let sps = nal_units(
        d,
        &mut pos,
        usize::from(d[5] & 0x1F),
        "sequence parameter set",
    )?;
    let Some(&n_pps) = d.get(pos) else {
        return Err("the picture parameter set count is missing".into());
    };
    pos += 1;
    let pps = nal_units(d, &mut pos, usize::from(n_pps), "picture parameter set")?;
    if sps.is_empty() {
        return Ok(()); // avc3: parameter sets travel in the stream
    }
    let mut ctx = Context::new();
    for (i, nal) in sps.iter().enumerate() {
        let rbsp = rbsp(nal, 7, "sequence parameter set", i)?;
        let s = SeqParameterSet::from_bits(BitReader::new(&rbsp[..]))
            .map_err(|e| format!("sequence parameter set {} does not parse ({e:?})", i + 1))?;
        ctx.put_seq_param_set(s);
    }
    for (i, nal) in pps.iter().enumerate() {
        let rbsp = rbsp(nal, 8, "picture parameter set", i)?;
        PicParameterSet::from_bits(&ctx, BitReader::new(&rbsp[..]))
            .map_err(|e| format!("picture parameter set {} does not parse ({e:?})", i + 1))?;
    }
    Ok(())
}

/// Checks an H.264 NAL unit header and removes the emulation prevention bytes.
fn rbsp<'a>(
    nal: &'a [u8],
    kind: u8,
    what: &str,
    i: usize,
) -> Result<std::borrow::Cow<'a, [u8]>, String> {
    let n = i + 1;
    if nal.len() < 2 {
        return Err(format!("{what} {n} is empty"));
    }
    if nal[0] & 0x80 != 0 {
        return Err(format!("{what} {n} has the forbidden bit set"));
    }
    if nal[0] & 0x1F != kind {
        return Err(format!(
            "{what} {n} is a NAL unit of type {}",
            nal[0] & 0x1F
        ));
    }
    decode_nal(nal).map_err(|e| format!("{what} {n} is not a valid NAL unit ({e})"))
}

/// HEVCDecoderConfigurationRecord (ISO/IEC 14496-15 §8.3.3): the fixed fields
/// and the header of every NAL unit in its arrays.
fn hevc_config(d: &[u8]) -> Result<(), String> {
    if d.len() < 23 {
        return Err("the record is shorter than its fixed fields".into());
    }
    if d[0] != 1 {
        return Err(format!("unknown configuration version {}", d[0]));
    }
    if d[21] & 3 == 2 {
        return Err("NAL unit length of 3 bytes, which the format does not allow".into());
    }
    let mut pos = 23;
    for arr in 0..d[22] {
        let Some(&head) = d.get(pos) else {
            return Err(format!("array {} is missing", arr + 1));
        };
        let Some(n) = d
            .get(pos + 1..pos + 3)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        else {
            return Err(format!("array {} is cut off", arr + 1));
        };
        pos += 3;
        let kind = head & 0x3F;
        let what = match kind {
            32 => "video parameter set",
            33 => "sequence parameter set",
            34 => "picture parameter set",
            39 | 40 => "SEI message",
            _ => return Err(format!("array {} holds NAL units of type {kind}", arr + 1)),
        };
        for (i, nal) in nal_units(d, &mut pos, n, what)?.into_iter().enumerate() {
            let n = i + 1;
            if nal.len() < 3 {
                return Err(format!("{what} {n} is empty"));
            }
            if nal[0] & 0x80 != 0 {
                return Err(format!("{what} {n} has the forbidden bit set"));
            }
            if (nal[0] >> 1) & 0x3F != kind {
                return Err(format!(
                    "{what} {n} is a NAL unit of type {}",
                    (nal[0] >> 1) & 0x3F
                ));
            }
            if nal[1] & 7 == 0 {
                return Err(format!("{what} {n} has a temporal id of zero plus one"));
            }
            decode_nal(nal).map_err(|e| format!("{what} {n} is not a valid NAL unit ({e})"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // x264, 64x64, High profile: SPS and PPS from an avcC
    const SPS: &[u8] = &[
        0x67, 0x64, 0x00, 0x0A, 0xAC, 0xD9, 0x44, 0x26, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04,
        0x00, 0x00, 0x03, 0x00, 0x28, 0x3C, 0x48, 0x96, 0x58,
    ];
    const PPS: &[u8] = &[0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0];

    fn avcc(sps: &[u8], pps: &[u8]) -> Vec<u8> {
        let mut v = vec![1, sps[1], sps[2], sps[3], 0xFF, 0xE1];
        v.extend_from_slice(&(sps.len() as u16).to_be_bytes());
        v.extend_from_slice(sps);
        v.push(1);
        v.extend_from_slice(&(pps.len() as u16).to_be_bytes());
        v.extend_from_slice(pps);
        v
    }

    #[test]
    fn real_parameter_sets_pass_and_broken_ones_do_not() {
        assert_eq!(avc_config(&avcc(SPS, PPS)), Ok(()));
        // seq_parameter_set_id far beyond 31
        let mut bad = SPS[..4].to_vec();
        bad.extend_from_slice(&[0x00, 0x00, 0x01, 0xFF, 0xFF]);
        assert!(avc_config(&avcc(&bad, PPS)).is_err());
        // a PPS that refers to an SPS that is not there
        assert!(avc_config(&avcc(SPS, &[0x68, 0x4E, 0x3C, 0x80])).is_err());
        // the forbidden bit
        let mut f = SPS.to_vec();
        f[0] |= 0x80;
        assert!(avc_config(&avcc(&f, PPS)).is_err());
        // a length beyond the record
        let mut cut = avcc(SPS, PPS);
        cut.truncate(cut.len() - 2);
        assert!(avc_config(&cut).is_err());
    }
}
