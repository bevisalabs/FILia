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
