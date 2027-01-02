//! Every positive written by `filia-audio-gen` (own code, no Windows tools)
//! is found by FILia's static rules or by the sample analysis, and the clean
//! files raise nothing.

use filia_inspect::source::FileBytes;
use filia_inspect::{Ruleset, analyze};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn rules(p: &Path) -> BTreeSet<String> {
    let r = Ruleset::bundled();
    let name = p.file_name().unwrap().to_string_lossy().into_owned();
    let (a, members) = analyze(&mut FileBytes::open(p).unwrap(), &name).unwrap();
    let mut hits = r.evaluate(&a);
    for m in &members {
        hits.extend(r.evaluate(&m.analysis));
    }
    hits.iter()
        .map(|h| r.rules[h.rule].info.id.clone())
        .collect()
}

#[test]
fn generated_positives_are_found() {
    let dir = tempfile::tempdir().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_filia-audio-gen"))
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let manifest = std::fs::read_to_string(dir.path().join("manifest.tsv")).unwrap();
    let mut checked = 0;
    for line in manifest.lines().skip(1) {
        let mut f = line.split('\t');
        let (name, expected) = (f.next().unwrap(), f.next().unwrap());
        let p = dir.path().join(name);
        let ids = rules(&p);
        for want in expected.split("; ").filter(|w| w.starts_with("FM-")) {
            assert!(ids.contains(want), "{name}: want {want}, got {ids:?}");
        }
        if expected == "-" {
            assert!(ids.is_empty(), "{name}: {ids:?}");
        }
        checked += 1;
    }
    assert!(checked >= 18, "{checked}");

    let an = |n: &str| filia_audio::analyse(&dir.path().join(n), 60.0).unwrap().0;
    // clean files: nothing in the sample analysis either
    for n in ["clean-music.wav", "clean-quiet.wav"] {
        let r = an(n);
        assert!(
            r.deepsound.is_none() && !r.beacons.fsk && !r.echo.echo_like,
            "{n}: {r:?}"
        );
        assert!(
            r.lsb[0].rs_rate < 0.1 || !r.lsb[0].informative,
            "{n}: {r:?}"
        );
    }
    // the DeepSound format: header and file table read back
    let r = an("deepsound-normal.wav");
    let ds = r.deepsound.expect("header");
    assert_eq!(ds.layout, "filia");
    assert_eq!(ds.files.len(), 1);
    assert_eq!(ds.files[0].name, "notes.txt");
    assert!(ds.files[0].bytes.starts_with(b"The meeting is at noon"));
    for n in ["deepsound-low.wav", "deepsound-high.wav"] {
        assert_eq!(an(n).deepsound.unwrap().files.len(), 1, "{n}");
    }
    let enc = an("deepsound-normal-encrypted.wav").deepsound.unwrap();
    assert!(enc.encrypted && enc.files.is_empty());
    assert_eq!(enc.key_check.len(), 40);
    // LSB rate
    let r = an("lsb16-100.wav");
    assert!(
        r.lsb[0].informative && r.lsb[0].rs_rate > 0.8,
        "{:?}",
        r.lsb
    );
    let r = an("lsb16-50.wav");
    assert!((r.lsb[0].rs_rate - 0.5).abs() < 0.2, "{:?}", r.lsb);
    // beacon and echo
    let r = an("beacon-fsk.wav");
    assert!(r.beacons.possible && r.beacons.fsk, "{:?}", r.beacons);
    let r = an("echo-hiding.wav");
    assert!(r.echo.echo_like, "{:?}", r.echo);
}

#[test]
fn analyse_binary_writes_json_png_and_extracted_files() {
    let dir = tempfile::tempdir().unwrap();
    let st = Command::new(env!("CARGO_BIN_EXE_filia-audio-gen"))
        .arg(dir.path())
        .status()
        .unwrap();
    assert!(st.success());
    let out = dir.path().join("x");
    std::fs::create_dir(&out).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_filia-audio-analyze"))
        .arg(dir.path().join("deepsound-normal.wav"))
        .arg("--png")
        .arg(out.join("s.png"))
        .arg("--extract-to")
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["deepsound"]["mode"], "Normal");
    assert!(
        std::fs::read(out.join("s.png"))
            .unwrap()
            .starts_with(b"\x89PNG")
    );
    assert!(
        std::fs::read(out.join("000-notes.txt"))
            .unwrap()
            .starts_with(b"The meeting")
    );
    // --levels: the raw levels, and the JSON names them (the host labels the picture by them)
    let o = Command::new(env!("CARGO_BIN_EXE_filia-audio-analyze"))
        .arg(dir.path().join("deepsound-normal.wav"))
        .arg("--compact")
        .arg("--levels")
        .arg(out.join("spectrogram-3.lvl"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["levels"], "spectrogram-3.lvl");
    assert!(
        std::fs::read(out.join("spectrogram-3.lvl"))
            .unwrap()
            .starts_with(b"FSPG")
    );
    // not audio: an error, exit 1
    let o = Command::new(env!("CARGO_BIN_EXE_filia-audio-analyze"))
        .arg(dir.path().join("manifest.tsv"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
}
