//! Decoding to samples with symphonia (and symphonia-opus for Opus). Runs
//! only in the sandbox: the host never decodes media (ARCHITECTURE §0.2).

use std::fs::File;
use std::path::Path;
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::codecs::audio::well_known::*;
use symphonia::core::codecs::registry::CodecRegistry;
use symphonia::core::common::Tier;
use symphonia::core::errors::Error;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;

/// Decoded audio.
#[derive(Debug, Clone, Default)]
pub struct Decoded {
    pub rate: u32,
    pub channels: usize,
    /// Interleaved samples in -1..1.
    pub samples: Vec<f32>,
    /// For lossless sources (PCM, FLAC): the integer samples as stored,
    /// interleaved, and their bit depth.
    pub int: Option<(u32, Vec<i32>)>,
    pub codec: String,
    /// The decode stopped at `max_seconds`.
    pub cut: bool,
    /// Packets that did not decode.
    pub errors: u64,
}

impl Decoded {
    pub fn frames(&self) -> usize {
        self.samples.len() / self.channels.max(1)
    }

    /// One channel, or the mean of all channels.
    pub fn mono(&self) -> Vec<f32> {
        let c = self.channels.max(1);
        self.samples
            .chunks(c)
            .map(|f| f.iter().sum::<f32>() / c as f32)
            .collect()
    }
}

fn lossless(id: AudioCodecId) -> bool {
    [
        CODEC_ID_FLAC,
        CODEC_ID_PCM_S16LE,
        CODEC_ID_PCM_S16BE,
        CODEC_ID_PCM_S24LE,
        CODEC_ID_PCM_S24BE,
        CODEC_ID_PCM_S32LE,
        CODEC_ID_PCM_S32BE,
        CODEC_ID_PCM_U8,
        CODEC_ID_PCM_S8,
    ]
    .contains(&id)
}

use symphonia::core::codecs::audio::AudioCodecId;

/// Decodes at most `max_seconds` of the default audio track of `path`.
pub fn decode(path: &Path, max_seconds: f64) -> Result<Decoded, String> {
    let mut codecs = CodecRegistry::new();
    symphonia::default::register_enabled_codecs(&mut codecs);
    codecs.register_audio_decoder_at_tier::<symphonia_opus::OpusDecoder>(Tier::Fallback);
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mss = MediaSourceStream::new(Box::new(file), Default::default());
    let mut hint = Hint::new();
    if let Some(e) = path.extension().and_then(|e| e.to_str()) {
        hint.with_extension(e);
    }
    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|e| format!("not a decodable audio file: {e}"))?;
    let track = format
        .default_track(TrackType::Audio)
        .ok_or("no audio track")?;
    let track_id = track.id;
    let params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or("no audio codec parameters")?
        .clone();
    let mut decoder = codecs
        .make_audio_decoder(&params, &AudioDecoderOptions::default())
        .map_err(|e| format!("no decoder: {e}"))?;
    let exact = lossless(params.codec);
    let bits = params.bits_per_sample.unwrap_or(16).clamp(8, 32);
    let mut out = Decoded {
        rate: params.sample_rate.unwrap_or(0),
        channels: params.channels.as_ref().map_or(0, |c| c.count()),
        codec: format!("{:?}", params.codec),
        ..Decoded::default()
    };
    let mut ints: Vec<i32> = Vec::new();
    let mut fbuf: Vec<f32> = Vec::new();
    let mut ibuf: Vec<i32> = Vec::new();
    loop {
        let packet = match format.next_packet() {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(Error::IoError(_)) => break,
            Err(e) => return Err(format!("demuxing failed: {e}")),
        };
        if packet.track_id != track_id {
            continue;
        }
        let buf = match decoder.decode(&packet) {
            Ok(b) => b,
            Err(Error::DecodeError(_)) => {
                out.errors += 1;
                continue;
            }
            Err(e) => return Err(format!("decoding failed: {e}")),
        };
        if out.rate == 0 {
            out.rate = buf.spec().rate();
        }
        if out.channels == 0 {
            out.channels = buf.spec().channels().count();
        }
        fbuf.resize(buf.samples_interleaved(), 0.0);
        buf.copy_to_slice_interleaved(&mut fbuf);
        out.samples.extend_from_slice(&fbuf);
        if exact {
            ibuf.resize(buf.samples_interleaved(), 0);
            buf.copy_to_slice_interleaved(&mut ibuf);
            ints.extend(ibuf.iter().map(|&v| v >> (32 - bits)));
        }
        let limit =
            (max_seconds * f64::from(out.rate.max(1)) * out.channels.max(1) as f64) as usize;
        if out.samples.len() >= limit {
            out.samples.truncate(limit);
            ints.truncate(limit);
            out.cut = true;
            break;
        }
    }
    if exact && !ints.is_empty() {
        out.int = Some((bits, ints));
    }
    if out.samples.is_empty() {
        return Err("no samples decoded".into());
    }
    Ok(out)
}
