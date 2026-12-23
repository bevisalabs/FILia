//! `filia-audio-gen OUT_DIR`: writes the positive (and matching clean) test
//! files of FILia's audio checks from FILia's own code, with no Windows tool
//! (AGENTS rule 12), and `manifest.tsv` (file, expected finding, how made).
//! Deterministic: the same files on every run.

use filia_audio::deepsound::{self, Mode};
use filia_testkit::Rng;
use filia_testkit::audio::*;
use std::path::Path;

fn wav16(x: &[i16], ch: u16, rate: u32) -> Vec<u8> {
    wav_with_data(ch, rate, 16, &le16(x))
}

fn main() {
    let Some(out) = std::env::args_os().nth(1) else {
        eprintln!("usage: filia-audio-gen OUT_DIR");
        std::process::exit(2);
    };
    let out = Path::new(&out);
    if let Err(e) = std::fs::create_dir_all(out) {
        eprintln!("{}: {e}", out.display());
        std::process::exit(1);
    }
    let mut manifest = String::from("file\texpected\tmade by\n");
    let mut put = |name: &str, bytes: Vec<u8>, expected: &str, how: &str| {
        std::fs::write(out.join(name), bytes).expect("write");
        manifest.push_str(&format!("{name}\t{expected}\t{how}\n"));
    };
    let rate = 44_100;
    let music16 = to_i16(&music(rate as usize * 6, rate, 11));
    put(
        "clean-music.wav",
        wav16(&music16, 1, rate),
        "-",
        "testkit::music",
    );
    // DeepSound format (own implementation)
    let secret = b"The meeting is at noon. Bring the documents.".repeat(20);
    for (mode, enc) in [
        (Mode::Low, false),
        (Mode::Normal, false),
        (Mode::High, false),
        (Mode::Normal, true),
    ] {
        let mut d = le16(&music16);
        let pw = enc.then_some("correct horse");
        deepsound::encode(&mut d, 4096, &[("notes.txt", &secret)], mode, pw).expect("capacity");
        let name = format!(
            "deepsound-{:?}{}.wav",
            mode,
            if enc { "-encrypted" } else { "" }
        )
        .to_lowercase();
        put(
            &name,
            wav_with_data(1, rate, 16, &d),
            "FM-141; filia-audio-analyze deepsound",
            "filia_audio::deepsound::encode (own DeepSound-format implementation)",
        );
    }
    // LSB replacement, 16-bit, on quiet material (where RS is informative):
    // 100 % and 50 % of the samples
    let quiet: Vec<f32> = music(rate as usize * 6, rate, 13)
        .iter()
        .map(|v| v * 0.003)
        .collect();
    let quiet16 = to_i16(&quiet);
    put(
        "clean-quiet.wav",
        wav16(&quiet16, 1, rate),
        "-",
        "testkit::music at -50 dB",
    );
    let msg = Rng::new(3).bytes(40_000);
    for share in [1.0, 0.5] {
        let mut s = quiet16.clone();
        lsb_embed16(&mut s, &msg, share);
        put(
            &format!("lsb16-{}.wav", (share * 100.0) as u32),
            wav16(&s, 1, rate),
            "filia-audio-analyze lsb (RS rate)",
            "testkit::lsb_embed16 (S-Tools/WavSteg-style)",
        );
    }
    // 16-bit padded to 24, message in bit 0
    let mut r = Rng::new(4);
    let d24: Vec<u8> = music16
        .iter()
        .flat_map(|&v| {
            let b = v.to_le_bytes();
            [r.range(0, 2) as u8, b[0], b[1]]
        })
        .collect();
    put(
        "lsb24-padded.wav",
        wav_with_data(1, rate, 24, &d24),
        "FM-143",
        "padding + bit 0",
    );
    // Base64 and noise payloads
    let payload: Vec<u8> = Rng::new(5).bytes(20_000).iter().map(|b| b ^ 0x5A).collect();
    put(
        "base64-samples.wav",
        wav_with_data(1, rate, 16, &base64(&payload)),
        "FM-140",
        "TeamPCP-style Base64 in data",
    );
    put(
        "noise-samples.wav",
        wav_with_data(2, rate, 16, &Rng::new(6).bytes(1_400_000)),
        "FM-142",
        "Cylance-style random samples",
    );
    // filler and padding payloads
    let blob = Rng::new(7).bytes(600);
    put(
        "junk-filler.wav",
        wav_of(&[
            chunk(b"fmt ", &fmt(1, rate, 16)),
            chunk(b"JUNK", &blob),
            chunk(b"data", &le16(&music16[..20_000])),
        ]),
        "FM-144",
        "JUNK chunk with data",
    );
    put(
        "flac-padding.flac",
        flac_with(3, &[], &blob),
        "FM-144",
        "FLAC PADDING with data",
    );
    let mut m = id3v23(&[(b"TIT2", id3_text("x"))], &blob);
    for _ in 0..20 {
        m.extend(mp3_frame(false, 0x55));
    }
    put("id3-padding.mp3", m, "FM-144", "ID3v2 padding with data");
    let mut pad = blob.clone();
    pad[0] &= 0xFE;
    put(
        "opustags-padding.opus",
        opus_stream(1, 4, &opus_tags("TITLE=x", &pad)).concat(),
        "FM-144",
        "OpusTags padding with data",
    );
    // extra Ogg stream
    let a = opus_stream(1, 4, &opus_tags("TITLE=a", &[]));
    let b = opus_stream(2, 4, &opus_tags("TITLE=b", &[]));
    let mut pages = vec![a[0].clone(), b[0].clone()];
    pages.extend(a[1..].iter().cloned());
    pages.extend(b[1..].iter().cloned());
    put(
        "ogg-two-streams.ogg",
        pages.concat(),
        "FM-146",
        "two Opus streams at once",
    );
    // data between MP3 frames
    let mut m = Vec::new();
    for i in 0..40 {
        if i == 20 {
            m.extend(b"PK\x03\x04".iter().copied().chain(Rng::new(8).bytes(3000)));
        }
        m.extend(mp3_frame(false, 0x55));
    }
    put("mp3-gap.mp3", m, "FM-147", "bytes inserted between frames");
    // tamp3r-style private bit
    put(
        "mp3-private-bit.mp3",
        mp3_private_message(b"hidden message in the private bit"),
        "FM-148",
        "testkit::mp3_private_message (tamp3r-style)",
    );
    // sample-stage signals
    let x = music(rate as usize * 6, rate, 12);
    let mut bx = x.clone();
    add_fsk_beacon(&mut bx, rate, 18_500.0, 19_500.0, 100.0, 0.01, 9);
    put(
        "beacon-fsk.wav",
        wav16(&to_i16(&bx), 1, rate),
        "filia-audio-analyze beacons (fsk)",
        "testkit::add_fsk_beacon (SilverPush/Lisnr-style 18.5/19.5 kHz)",
    );
    let e = echo_hide(&x, 44, 66, 0.5, rate as usize * 6, &[0]);
    put(
        "echo-hiding.wav",
        wav16(&to_i16(&e), 1, rate),
        "filia-audio-analyze echo",
        "testkit::echo_hide (1 ms echo)",
    );
    std::fs::write(out.join("manifest.tsv"), manifest).expect("manifest");
}
