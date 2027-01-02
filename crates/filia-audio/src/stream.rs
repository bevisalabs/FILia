//! The audio track of a video, as the sandbox's `audio-one` hands it over: ffprobe's
//! `key=value` lines for one stream (index, codec, channels, rate, duration, language,
//! handler), read as text an attacker chose (bounded, printable, known keys only), and whether
//! its codec keeps the samples' lowest bit (lossless) — on a decoded lossy track the LSB
//! statistics say nothing and are left out.

/// Codecs that keep every sample bit (ffprobe's `codec_name`).
pub fn lossless(codec: &str) -> bool {
    codec.starts_with("pcm_")
        || matches!(
            codec,
            "flac" | "alac" | "wavpack" | "tta" | "truehd" | "mlp" | "ape" | "s302m"
        )
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .take(120)
        .collect()
}

/// The stream's description from ffprobe's `-of default=nw=1` output (at most 4 KiB read).
pub fn meta(text: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    let end = text.len().min(4096);
    let mut cut = end;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    for line in text[..cut].lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = match k.trim() {
            "index" => "index",
            "codec_name" => "codec",
            "channels" => "channels",
            "sample_rate" => "sample_rate",
            "duration" => "duration",
            "bits_per_raw_sample" => "bits",
            "TAG:language" => "language",
            "TAG:handler_name" => "handler",
            _ => continue,
        };
        if !m.contains_key(key) {
            m.insert(key.into(), serde_json::Value::String(clean(v.trim())));
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_keys_only_and_escaped() {
        let m = meta(
            "index=1\ncodec_name=aac\nTAG:language=eng\nTAG:handler_name=Sound\u{1b}[2J\nTAG:evil=x\nchannels=2\n",
        );
        assert_eq!(m["index"], "1");
        assert_eq!(m["codec"], "aac");
        assert_eq!(m["language"], "eng");
        assert_eq!(m["handler"], "Sound?[2J");
        assert!(!m.contains_key("evil"));
        assert!(lossless("pcm_s24le") && lossless("flac") && !lossless("aac"));
    }
}
