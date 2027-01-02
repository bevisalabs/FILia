//! The watermark quick start's scripts (vm/wm-detect in the guest,
//! vm/wm-report.py on the host): the parts that need no model and no
//! third-party package. Skipped where `python3` (3.11 or newer) is missing.
//! The detectors themselves are tested with real marks as described in
//! docs/SANDBOX.md ("Quick start: watermark detectors").
//!
//! Linux only, like the sandbox itself (AGENTS rule 9; same as tests/engine.rs).
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;

fn vm(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vm").join(name)
}

fn python() -> Option<&'static str> {
    let ok = Command::new("python3")
        .args(["-I", "-c", "import sys, tomllib; sys.exit(0)"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("python3 >= 3.11 not found: skipped");
    }
    ok.then_some("python3")
}

#[test]
fn wm_report_escapes_and_counts_only_detections() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("output.log");
    let items = dir.path().join("items");
    std::fs::write(
        &log,
        concat!(
            "some program noise\n",
            "{\"tool\": \"trustmark\", \"id\": \"trustmark-decoder-q\", \"licence_class\": \"permissive\", \"status\": \"detected\", \"score\": 11.4, \"bits\": \"0101\", \"payload\": {\"schema_version\": 1}, \"rating\": \"payload decoded: rate by what it reveals\", \"ms\": 900}\n",
            "{\"tool\": \"videoseal\", \"id\": \"videoseal-1.0-jit\", \"status\": \"not-detected\", \"score\": 0.4, \"ms\": 8000}\n",
            "{\"tool\": \"x\", \"id\": \"evil\\u001b[2J\", \"status\": \"detected\\u001b]0;pwn\\u0007\", \"score\": \"\\u001b[31m\", \"ms\": 1}\n",
            "{\"tool\": \"stable-signature\", \"id\": \"stable-signature-dec-48b\", \"licence_class\": \"non-commercial\", \"status\": \"bits-only\", \"bits\": \"110\", \"ms\": 5}\n",
            "{not json\n",
            "{\"tool\": \"wm-detect\", \"status\": \"done\", \"detectors\": 4, \"detected\": 1, \"coverage\": \"1 of 1 frame\", \"ms\": 9999}\n",
        ),
    )
    .unwrap();
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("wm-report.py"))
        .arg(&log)
        .arg(&items)
        .arg(dir.path().join("analysis.json"))
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
    assert!(
        out.contains("trustmark-decoder-q") && out.contains("payload bits (4): 0101"),
        "{out}"
    );
    assert!(out.contains("bits (3, no presence test): 110"), "{out}");
    assert!(out.contains("never in a paid or hosted service"), "{out}");
    assert!(out.contains("an unreadable detector line"), "{out}");
    // an id or status outside the vocabulary is shown as '?', never counted
    assert!(out.contains("  ?  "), "{out}");
    let items = std::fs::read_to_string(&items).unwrap();
    assert_eq!(items, "watermark-detected trustmark-decoder-q\n");
    // the checked records for `filia scan` (FM-115): known keys, escaped, bits only 0/1
    let j: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("analysis.json")).unwrap()).unwrap();
    let d = j["detectors"].as_array().unwrap();
    assert_eq!(d.len(), 4, "{j}");
    assert_eq!(d[0]["id"], "trustmark-decoder-q");
    assert_eq!(d[0]["status"], "detected");
    assert_eq!(d[0]["bits"], "0101");
    assert!(!j.to_string().contains('\u{1b}'), "{j}");
    assert_eq!(d[2]["status"], "?");
}

#[test]
fn audio_report_checks_the_analysers_json() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("output.log");
    std::fs::write(
        &log,
        concat!(
            "warning: something\n",
            "{\"tool\": \"filia-audio-analyze\", \"codec\": \"pcm\\u001b[2J\", \"rate\": 44100,",
            "  \"channels\": 2, \"seconds\": 3.5, \"cut\": false, \"decode_errors\": 0, \"bits\": 16,",
            " \"lsb\": [{\"samples\": 1000, \"chi_p\": 0.99, \"chi_p_head\": 1.0, \"rs_rate\": 0.95, \"mean_step\": 3.0, \"informative\": true}],",
            " \"deepsound\": {\"offset\": 0, \"mode\": \"aes\", \"encrypted\": true, \"layout\": \"filia\", \"damaged\": false, \"files\": [{\"name\": \"../../etc/x\\u0007\", \"size\": 12}]},",
            " \"beacons\": {\"possible\": true, \"reason\": \"\", \"bandwidth_hz\": 22000, \"carriers\": [{\"hz\": 18500, \"start_s\": 0, \"duration_s\": 1, \"peak_db\": 20}], \"fsk_tones\": [18000, 19000], \"fsk_changes\": 9, \"fsk\": true, \"infrasonic_share\": 2.5, \"infrasonic\": \"yes\"},",
            " \"echo\": {\"peak_ms\": 1.0, \"z\": 9.0, \"echo_like\": true}}\n",
        ),
    )
    .unwrap();
    let (items, json) = (dir.path().join("items"), dir.path().join("analysis.json"));
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("audio-report.py"))
        .arg(&log)
        .arg(&items)
        .arg(&json)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
    assert!(
        out.contains("DeepSound-format payload: encrypted, 1 file(s)"),
        "{out}"
    );
    assert_eq!(std::fs::read_to_string(&items).unwrap(), "");
    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    let j = &j["streams"][0];
    assert_eq!(j["lsb"][0]["rs_rate"], 0.95);
    assert_eq!(j["beacons"]["carriers"][0]["hz"], 18500.0);
    // out of range or of the wrong type: dropped, never passed on
    assert!(j["beacons"]["infrasonic_share"].is_null(), "{j}");
    assert_eq!(j["beacons"]["infrasonic"], false);
    assert!(!j.to_string().contains('\u{7}'), "{j}");
    // nothing usable: said so
    std::fs::write(&log, "Segmentation fault\n").unwrap();
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("audio-report.py"))
        .arg(&log)
        .arg(&items)
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(
        std::fs::read_to_string(&items).unwrap(),
        "audio-no-output\n"
    );
    std::fs::write(&log, "{\"error\": \"unsupported codec\"}\n").unwrap();
    Command::new(py)
        .arg("-I")
        .arg(vm("audio-report.py"))
        .arg(&log)
        .arg(&items)
        .output()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&items).unwrap(), "audio-error\n");
}

#[test]
fn wm_report_says_when_there_is_no_output() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("output.log");
    std::fs::write(&log, "Traceback (most recent call last):\n").unwrap();
    let items = dir.path().join("items");
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("wm-report.py"))
        .arg(&log)
        .arg(&items)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("no detector output"));
    assert_eq!(
        std::fs::read_to_string(&items).unwrap(),
        "watermark-no-output\n"
    );
}

#[test]
fn wm_detect_without_detectors_says_so() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.jpg");
    std::fs::write(&input, b"\xFF\xD8\xFF\xD9").unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    let run = |extra: &[&str]| {
        let o = Command::new(py)
            .arg("-I")
            .arg(vm("wm-detect"))
            .arg(&input)
            .arg(&models)
            .args(extra)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let line = String::from_utf8_lossy(&o.stdout).into_owned();
        serde_json::from_str::<serde_json::Value>(line.trim()).unwrap()
    };
    let v = run(&[]);
    assert_eq!(v["status"], "no-detectors");
    // an installed entry of another type is not run
    std::fs::write(
        models.join("installed.toml"),
        "[[model]]\nid = \"rules\"\nrole = \"yara-rules\"\nurl = \"https://e/r.yar\"\nsha256 = \"00\"\n",
    )
    .unwrap();
    let v = run(&["--types=watermark-decoder"]);
    assert_eq!(v["status"], "no-detectors");
    assert!(v["note"].as_str().unwrap().contains("watermark-decoder"));
}

#[test]
fn audio_report_takes_every_stream_of_a_video() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("output.log");
    let (items, json) = (dir.path().join("items"), dir.path().join("analysis.json"));
    let run = |text: &str| {
        std::fs::write(&log, text).unwrap();
        let o = Command::new(py)
            .arg("-I")
            .arg(vm("audio-report.py"))
            .arg(&log)
            .arg(&items)
            .arg(&json)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            j,
            std::fs::read_to_string(&items).unwrap(),
        )
    };
    // two streams, one that ffmpeg could not take out
    let (out, j, it) = run(concat!(
        "{\"tool\": \"audio-streams\", \"streams\": 3}\n",
        "{\"codec\": \"pcm\", \"rate\": 48000, \"channels\": 2, \"seconds\": 2.0, \"lsb_skipped\": \"lossy codec\", \"levels\": \"spectrogram-0.lvl\", \"stream\": {\"index\": \"1\", \"codec\": \"aac\", \"language\": \"eng\", \"evil\": \"x\"}, \"beacons\": {\"carriers\": [{\"hz\": 19000}], \"fsk\": false}}\n",
        "{\"codec\": \"pcm\", \"rate\": 44100, \"channels\": 1, \"seconds\": 1.0, \"levels\": \"../../x/spectrogram-1.lvl\", \"stream\": {\"index\": \"2\", \"codec\": \"pcm_s16le\", \"handler\": \"Sound\\u001b[2J\"}, \"deepsound\": {\"encrypted\": false, \"files\": []}}\n",
        "{\"tool\": \"audio-streams\", \"stream\": 2, \"status\": \"extract-failed\", \"rc\": 1}\n",
    ));
    assert_eq!(j["stream_count"], 3.0);
    assert_eq!(j["streams"].as_array().unwrap().len(), 2);
    assert_eq!(j["streams"][0]["stream"]["language"], "eng");
    assert!(j["streams"][0]["stream"].get("evil").is_none());
    assert!(!j.to_string().contains('\u{1b}'));
    assert_eq!(j["failed"][0]["rc"], 1.0);
    // which spectrogram shows which stream: only a number 0-15, never a path
    assert_eq!(j["streams"][0]["spectrogram"], 0);
    assert!(j["streams"][1]["spectrogram"].is_null(), "{j}");
    assert!(out.contains("audio stream 1 (aac, eng"), "{out}");
    assert_eq!(it, "audio-extract-error 1\n");
    // a video without audio: said, no item
    let (out, j, it) = run("{\"tool\": \"audio-streams\", \"streams\": 0}\n");
    assert_eq!(j["stream_count"], 0.0);
    assert!(out.contains("no audio stream in the video"), "{out}");
    assert_eq!(it, "");
}

/// vm/audio-one, the guest side of the audio analysis, on videos made here with ffmpeg (no
/// third-party media): every audio stream listed, taken out as WAV and handed over with its
/// description; a stand-in analyser records what it got. Skipped without ffmpeg.
#[test]
fn audio_one_takes_out_every_audio_stream_of_a_video() {
    let have = |c: &str| {
        Command::new(c)
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have("ffmpeg") || !have("ffprobe") {
        eprintln!("ffmpeg/ffprobe not found: skipped");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    // the stand-in: one JSON line with the WAV's codec and the stream description it was given
    let fake = d.join("analyze");
    std::fs::write(
        &fake,
        "#!/bin/sh\nc=$(ffprobe -v error -show_entries stream=codec_name -of csv=p=0 \"$1\")\nidx=$(sed -n 's/^index=//p' \"$6\" 2>/dev/null)\nlang=$(sed -n 's/^TAG:language=//p' \"$6\" 2>/dev/null)\necho \"{\\\"wav\\\": \\\"$c\\\", \\\"index\\\": \\\"$idx\\\", \\\"language\\\": \\\"$lang\\\", \\\"args\\\": \\\"$*\\\"}\"\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ff = |args: &[&str]| {
        let o = Command::new("ffmpeg")
            .args(["-nostdin", "-v", "error", "-y"])
            .args(args)
            .current_dir(d)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    let video = ["-f", "lavfi", "-i", "testsrc=size=64x48:rate=5:duration=1"];
    let tone = |hz: &str| format!("sine=frequency={hz}:sample_rate=44100:duration=1");
    // no audio, one AAC track, two tracks (PCM with a language, and FLAC)
    ff(&[&video[..], &["-c:v", "mpeg4", "none.mp4"]].concat());
    ff(&[
        &video[..],
        &[
            "-f",
            "lavfi",
            "-i",
            &tone("440"),
            "-c:v",
            "mpeg4",
            "-c:a",
            "aac",
            "one.mp4",
        ],
    ]
    .concat());
    ff(&[
        &video[..],
        &[
            "-f",
            "lavfi",
            "-i",
            &tone("19000"),
            "-f",
            "lavfi",
            "-i",
            &tone("440"),
            "-map",
            "0:v",
            "-map",
            "1:a",
            "-map",
            "2:a",
            "-c:v",
            "mpeg4",
            "-c:a:0",
            "pcm_s16le",
            "-c:a:1",
            "flac",
            "-metadata:s:a:0",
            "language=deu",
            "two.mkv",
        ],
    ]
    .concat());
    let run = |name: &str, typ: &str| -> Vec<serde_json::Value> {
        let work = d.join(format!("work-{name}"));
        std::fs::create_dir(&work).unwrap();
        let o = Command::new("sh")
            .arg(vm("audio-one"))
            .arg(d.join(name))
            .arg(typ)
            .env("FILIA_AUDIO_ANALYZE", &fake)
            .current_dir(&work)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        // the WAVs and descriptions are gone afterwards
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}")))
            .collect()
    };
    let none = run("none.mp4", "mp4");
    assert_eq!(none.len(), 1);
    assert_eq!(none[0]["streams"], 0);
    let one = run("one.mp4", "mp4");
    assert_eq!(one[0]["streams"], 1);
    assert_eq!(one[1]["wav"], "pcm_s16le", "{one:?}");
    assert!(
        one[1]["args"]
            .as_str()
            .unwrap()
            .contains("--compact --stream")
    );
    let two = run("two.mkv", "mkv");
    assert_eq!(two[0]["streams"], 2, "{two:?}");
    assert_eq!(two[1]["wav"], "pcm_s16le");
    assert_eq!(two[1]["language"], "deu");
    assert_eq!(two[1]["index"], "1");
    assert_eq!(two[2]["index"], "2");
    // an audio file goes to the analyser as it is
    ff(&["-f", "lavfi", "-i", &tone("440"), "tone.wav"]);
    let wav = run("tone.wav", "wav");
    assert_eq!(wav.len(), 1);
    assert!(
        wav[0]["args"]
            .as_str()
            .unwrap()
            .ends_with("--max-seconds 600 --compact --levels spectrogram-0.lvl")
    );
}

/// The recorded output of a real run (wm-detect in the a27 image, 1 Jan 2027) on
/// tests/watermark/trustmark-q-filia.png, marked by make_trustmark.py with TrustMark's own encoder
/// (text "FILia"): wm-report.py checks it, and the VM result becomes FM-115 with the payload.
#[test]
fn a_recorded_trustmark_detection_is_fm_115() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/watermark/wm-detect-trustmark-q.jsonl");
    let (items, json) = (dir.path().join("items"), dir.path().join("analysis.json"));
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("wm-report.py"))
        .arg(&fixture)
        .arg(&items)
        .arg(&json)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let items = std::fs::read_to_string(&items).unwrap();
    assert_eq!(items, "watermark-detected trustmark-decoder-q\n");
    // the result folder as run-one.sh leaves it
    let r = dir.path().join("result");
    std::fs::create_dir(&r).unwrap();
    std::fs::write(r.join("new"), &items).unwrap();
    std::fs::write(r.join("items"), &items).unwrap();
    std::fs::copy(&json, r.join("analysis.json")).unwrap();
    std::fs::write(
        r.join("status"),
        "complete 1\nprogram_exit 0\nwall 21.0\nbaseline no\nknown 0\ntool watermark\n",
    )
    .unwrap();
    let (_, f) =
        filia_sandbox::vm::linux_result(&r, "watermark", "png", Path::new("/nonexistent")).unwrap();
    let wm: Vec<_> = f.iter().filter(|x| x.rule == "FM-115").collect();
    assert_eq!(wm.len(), 1, "{f:?}");
    assert!(
        wm[0].detail.contains("trustmark-decoder-q"),
        "{}",
        wm[0].detail
    );
    assert!(wm[0].detail.contains("text: FILia"), "{}", wm[0].detail);
    // the other four detectors found nothing, and an analysis without a baseline adds no note
    assert_eq!(f.len(), 1, "{f:?}");
}
