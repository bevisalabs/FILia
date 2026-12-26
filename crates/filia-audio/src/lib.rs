//! Analysis of decoded audio for FILia's **sandbox** (ARCHITECTURE §0.2: the
//! host never decodes media). The `filia` binary does not link this crate;
//! the sandbox image runs `filia-audio-analyze` on a file and reads its JSON.
//!
//! - [`deepsound`]: an own implementation of the DeepSound format (header
//!   as published; payload layout FILia's own), encoder and detector;
//! - [`lsb`]: chi-square and RS statistics on the lowest bit plane;
//! - [`beacon`]: near-ultrasonic carriers and FSK beacons, infrasound, and
//!   whether the file can carry a beacon at all;
//! - [`echo`]: cepstral peaks of echo hiding;
//! - [`spectrogram`]: a PNG for the report;
//! - [`decode`]: symphonia (and symphonia-opus) to samples.
//!
//! No Windows tool is used anywhere (AGENTS rule 12); `filia-audio-gen`
//! writes every positive test file from FILia's own code.

#![forbid(unsafe_code)]

pub mod beacon;
pub mod decode;
pub mod deepsound;
pub mod echo;
pub mod lsb;
pub mod spectrogram;
pub mod spectrum;
pub mod stream;

use std::path::Path;

/// Everything the analysis found in one file.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub codec: String,
    pub rate: u32,
    pub channels: usize,
    pub seconds: f64,
    pub cut: bool,
    pub decode_errors: u64,
    pub bits: Option<u32>,
    /// Per channel, lossless sources only.
    pub lsb: Vec<lsb::LsbStats>,
    pub deepsound: Option<deepsound::Found>,
    pub beacons: beacon::Beacons,
    pub echo: echo::Echo,
}

/// Decodes `path` (at most `max_seconds`) and runs every analysis.
pub fn analyse(path: &Path, max_seconds: f64) -> Result<(Report, decode::Decoded), String> {
    let d = decode::decode(path, max_seconds)?;
    let mono = d.mono();
    let mut lsb = Vec::new();
    let mut ds = None;
    if let Some((bits, ints)) = &d.int {
        for ch in 0..d.channels.clamp(1, 8) {
            lsb.push(lsb::analyse(ints, d.channels, ch));
        }
        if *bits == 16 {
            let bytes: Vec<u8> = ints
                .iter()
                .flat_map(|&v| (v as i16).to_le_bytes())
                .collect();
            ds = deepsound::decode(&bytes);
        }
    }
    let r = Report {
        tool: concat!("filia-audio ", env!("CARGO_PKG_VERSION")),
        codec: d.codec.clone(),
        rate: d.rate,
        channels: d.channels,
        seconds: d.frames() as f64 / f64::from(d.rate.max(1)),
        cut: d.cut,
        decode_errors: d.errors,
        bits: d.int.as_ref().map(|(b, _)| *b),
        lsb,
        deepsound: ds,
        beacons: beacon::analyse(&mono, d.rate),
        echo: echo::analyse(&mono, d.rate),
    };
    Ok((r, d))
}
