//! `filia-audio-analyze FILE [--png OUT.png] [--extract-to DIR] [--max-seconds N]`
//!
//! Runs in FILia's sandbox: decodes one audio file and prints the analysis
//! as JSON (LSB statistics, DeepSound header and file table, beacons,
//! infrasound, echo hiding). `--png` writes a spectrogram; `--extract-to`
//! writes the files of an unencrypted DeepSound-format payload (FILia's
//! layout) into DIR. It never guesses passwords. Exit 0 on success, 2 on
//! usage errors, 1 if the file does not decode.

use std::path::PathBuf;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let mut file = None;
    let mut png = None;
    let mut extract: Option<PathBuf> = None;
    let mut max = 600.0;
    while let Some(a) = args.next() {
        match a.to_str() {
            Some("--png") => png = args.next().map(PathBuf::from),
            Some("--extract-to") => extract = args.next().map(PathBuf::from),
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
    let (report, decoded) = match filia_audio::analyse(&file, max) {
        Ok(r) => r,
        Err(e) => {
            println!("{}", serde_json::json!({ "error": e }));
            std::process::exit(1);
        }
    };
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
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
}
