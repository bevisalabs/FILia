//! `filia-audio-analyze FILE [--png OUT.png] [--extract-to DIR] [--max-seconds N] [--compact]
//!  [--stream META]`
//!
//! Runs in FILia's sandbox: decodes one audio file and prints the analysis
//! as JSON (LSB statistics, DeepSound header and file table, beacons,
//! infrasound, echo hiding). `--png` writes a spectrogram; `--extract-to`
//! writes the files of an unencrypted DeepSound-format payload (FILia's
//! layout) into DIR. It never guesses passwords. `--compact` prints the JSON on one line;
//! `--stream META` names the audio track of a video it came from (ffprobe's key=value lines,
//! as the sandbox's `audio-one` writes them): the JSON gets a "stream" object, and for a lossy
//! codec the LSB statistics are left out (they say nothing on decoded lossy audio).
//! `--levels OUT` writes the spectrogram as raw levels (`FSPG`, width, height, one byte per
//! pixel): what the sandbox hands back, the host draws the PNG; the JSON then names the file
//! (`"levels"`), so the host knows which stream a picture shows. Exit 0 on success, 2 on
//! usage errors, 1 if the file does not decode.

use std::path::PathBuf;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let mut file = None;
    let mut png = None;
    let mut levels_out: Option<PathBuf> = None;
    let mut extract: Option<PathBuf> = None;
    let mut max = 600.0;
    let mut compact = false;
    let mut stream: Option<serde_json::Map<String, serde_json::Value>> = None;
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("--png") => png = args.next().map(PathBuf::from),
            Some("--levels") => levels_out = args.next().map(PathBuf::from),
            Some("--extract-to") => extract = args.next().map(PathBuf::from),
            Some("--compact") => compact = true,
            Some("--stream") => {
                let text = args
                    .next()
                    .and_then(|p| std::fs::read(p).ok())
                    .map(|b| String::from_utf8_lossy(&b[..b.len().min(4096)]).into_owned())
                    .unwrap_or_default();
                stream = Some(filia_audio::stream::meta(&text));
            }
            Some("--max-seconds") => {
                max = args
                    .next()
                    .and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
                    .unwrap_or(max)
            }
            _ if file.is_none() => file = Some(PathBuf::from(a)),
            _ => {
                eprintln!(
                    "usage: filia-audio-analyze FILE [--png OUT.png] [--extract-to DIR] [--max-seconds N]"
                );
                std::process::exit(2);
            }
        }
    }
    let Some(file) = file else {
        eprintln!(
            "usage: filia-audio-analyze FILE [--png OUT.png] [--extract-to DIR] [--max-seconds N]"
        );
        std::process::exit(2);
    };
    let print = |v: serde_json::Value| {
        println!(
            "{}",
            if compact {
                serde_json::to_string(&v).unwrap_or_default()
            } else {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            }
        );
    };
    let (mut report, decoded) = match filia_audio::analyse(&file, max) {
        Ok(r) => r,
        Err(e) => {
            let mut v = serde_json::json!({ "error": e });
            if let Some(s) = &stream {
                v["stream"] = serde_json::Value::Object(s.clone());
            }
            print(v);
            std::process::exit(1);
        }
    };
    let lossy = stream.as_ref().is_some_and(|s| {
        !s.get("codec")
            .and_then(|c| c.as_str())
            .is_some_and(filia_audio::stream::lossless)
    });
    if lossy {
        report.lsb.clear();
    }
    let mut levels_written = None;
    if let Some(p) = levels_out {
        match filia_audio::spectrogram::levels(&decoded.mono()) {
            Ok((w, h, l)) => {
                match std::fs::write(&p, filia_audio::spectrogram::levels_file(w, h, &l)) {
                    Ok(()) => {
                        levels_written = p.file_name().map(|n| n.to_string_lossy().into_owned())
                    }
                    Err(e) => eprintln!("spectrogram levels not written: {e}"),
                }
            }
            Err(e) => eprintln!("spectrogram not made: {e}"),
        }
    }
    if let Some(p) = png {
        match filia_audio::spectrogram::png(&decoded.mono()) {
            Ok(b) => {
                if let Err(e) = std::fs::write(&p, b) {
                    eprintln!("spectrogram not written: {e}");
                }
            }
            Err(e) => eprintln!("spectrogram not made: {e}"),
        }
    }
    if let (Some(dir), Some(ds)) = (extract, &report.deepsound) {
        for (i, f) in ds.files.iter().enumerate() {
            // never a path from the file: a number and the visible base name
            let base: String = f
                .name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .take(64)
                .collect();
            let out = dir.join(format!("{i:03}-{base}"));
            if let Err(e) = std::fs::write(&out, &f.bytes) {
                eprintln!("{}: {e}", out.display());
            }
        }
    }
    let mut v = serde_json::to_value(&report).unwrap_or_default();
    if let Some(n) = levels_written {
        // which spectrogram belongs to this file or stream (the host labels the picture)
        v["levels"] = n.into();
    }
    if let Some(s) = stream {
        v["stream"] = serde_json::Value::Object(s);
        if lossy {
            v["lsb_skipped"] = "lossy codec: the lowest bit says nothing".into();
        }
    }
    print(v);
}
