//! The steganalysis tool's scripts (vm/stego-detect in the guest,
//! vm/stego-report.py and vm/stego-summary.py on the host): the parts that need
//! no model and no third-party package, with `python3` (3.11 or newer; skipped
//! where it is missing). The parity of the model input with the training code
//! needs numpy and jpeglib: it runs with `FILIA_STEGO_PYTHON=/path/to/python`
//! (e.g. the image's `/opt/filia/wm/bin/python`, or filia-detect-train's venv),
//! see TESTING.md.
//!
//! Linux only, like the sandbox itself (AGENTS rule 9).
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

fn json_lines(out: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

const STEGO_ENTRY: &str = "[[model]]\nid = \"m6\"\nrole = \"m6-jpeg-stego\"\ncategory = \"steganalysis\"\nurl = \"file:model.onnx\"\nsha256 = \"00\"\n";

#[test]
fn stego_detect_needs_a_model_and_a_jpeg() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    let png = dir.path().join("input.jpg");
    std::fs::write(&png, b"\x89PNG\r\n\x1a\n").unwrap();
    let run = || {
        let o = Command::new(py)
            .arg("-I")
            .arg(vm("stego-detect"))
            .arg(&png)
            .arg(&models)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        json_lines(&o.stdout)
    };
    assert_eq!(run()[0]["status"], "no-models");
    // a watermark decoder is not a steganalysis model
    std::fs::write(
        models.join("installed.toml"),
        "[[model]]\nid = \"tm\"\nrole = \"trustmark\"\ncategory = \"watermark-decoder\"\nurl = \"https://e/d.onnx\"\nsha256 = \"00\"\n",
    )
    .unwrap();
    assert_eq!(run()[0]["status"], "no-models");
    std::fs::write(models.join("installed.toml"), STEGO_ENTRY).unwrap();
    // the input is checked by its first bytes, not its name
    let v = run();
    assert_eq!(v[0]["status"], "not-jpeg", "{v:?}");
}

#[test]
fn wm_detect_never_runs_steganalysis_models() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    std::fs::write(models.join("installed.toml"), STEGO_ENTRY).unwrap();
    let input = dir.path().join("input.jpg");
    std::fs::write(&input, b"\xFF\xD8\xFF\xD9").unwrap();
    for types in [None, Some("--types=steganalysis")] {
        let o = Command::new(py)
            .arg("-I")
            .arg(vm("wm-detect"))
            .arg(&input)
            .arg(&models)
            .args(types)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(json_lines(&o.stdout)[0]["status"], "no-detectors");
    }
}

/// A scored line as stego-detect writes it, with hostile values mixed in.
const SCORED: &str = r#"{"tool": "steganalysis", "id": "m6", "role": "m6-jpeg-stego", "licence_class": "permissive", "status": "scored", "width": 1024, "height": 768, "qf": 92, "qf_exact": true, "tiles": 40, "tiles_skipped": 2, "s_spread": -1.25, "s_local": 2.5, "p_stego_max": 0.97, "method": "uerd", "mean_probs": {"cover": 0.6, "juniward": 0.1, "nsf5": 0.1, "uerd": 0.2, "evil\u001b[2J": 0.5}, "payload": {"bpnzac": 0.21, "bin": "medium"}, "local_tiles": [{"x": 128, "y": 0, "logit": 3.1}], "heat": {"cell_px": 128, "logit": [[-3.0, 0.0, 3.0], [null, 1.0, "x"]]}, "cpu_s": 12.5, "note": "statistical traces\u0007"}"#;

#[test]
fn stego_report_checks_every_field() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("output.log");
    std::fs::write(
        &log,
        format!(
            "noise\n{SCORED}\n{}\n{{not json\n{}\n",
            r#"{"tool": "steganalysis", "id": "x\u001b]0;pwn\u0007", "status": "detected", "s_local": "1e999"}"#,
            r#"{"tool": "stego-detect", "status": "done", "models": 2, "scored": 1, "ms": 5}"#
        ),
    )
    .unwrap();
    let items = dir.path().join("items");
    let js = dir.path().join("stego.json");
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("stego-report.py"))
        .args([&log, &items, &js])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
    assert!(out.contains("EXPERIMENTAL, UNCALIBRATED"), "{out}");
    assert!(
        out.contains("S_spread -1.250") && out.contains("S_local 2.500"),
        "{out}"
    );
    assert!(out.contains("method guess: uerd") && out.contains("payload: medium"));
    // the heatmap: p(-3) < 0.1 '.', p(0) = 0.5 '+', p(3) >= 0.9 '#'; null and junk blank
    assert!(out.contains("|.+#|") && out.contains("| * |"), "{out}");
    assert!(out.contains("never proof of a hidden message"), "{out}");
    // an id or status outside the vocabulary is '?', never counted
    assert!(out.contains("  ?  "), "{out}");
    assert!(out.contains("an unreadable steganalysis line"));
    assert_eq!(std::fs::read_to_string(&items).unwrap(), "");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&js).unwrap()).unwrap();
    let m = &v["models"][0];
    assert_eq!(m["s_local"], 2.5);
    assert_eq!(m["method"], "uerd");
    assert!(m["mean_probs"].get("evil\u{1b}[2J").is_none());
    assert_eq!(m["heat"]["logit"][1][2], serde_json::Value::Null);
    assert_eq!(v["models"][1]["status"], "?");
    assert_eq!(v["models"][1]["s_local"], serde_json::Value::Null);
}

#[test]
fn stego_summary_sorts_by_score_and_escapes() {
    let Some(py) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let j = dir.path().join("json");
    std::fs::create_dir(&j).unwrap();
    let rec = |s_local: f64| {
        format!(
            r#"{{"models": [{{"id": "m6", "status": "scored", "width": 512.0, "height": 256.0, "qf": 90.0, "tiles": 3.0, "s_spread": 0.1, "s_local": {s_local}, "method": "nsf5", "payload": {{"bin": "small", "bpnzac": 0.1}}, "heat": {{"cell_px": 128.0, "logit": [[1.0, -1.0, null, 2.0], [0.0, 0.0, 0.0, 0.0]]}}}}], "summary": {{"status": "done"}}}}"#
        )
    };
    for (n, name, s) in [
        (1, "low.jpg", Some(-2.0)),
        (2, "a<b>\n\"c\".jpg", Some(4.5)),
        (3, "notes.txt", None),
    ] {
        std::fs::write(j.join(format!("{n}.path")), format!("/photos/{name}")).unwrap();
        std::fs::write(j.join(format!("{n}.size")), "1234\n").unwrap();
        match s {
            Some(s) => std::fs::write(j.join(format!("{n}.json")), rec(s)).unwrap(),
            None => std::fs::write(j.join(format!("{n}.skip")), "not-jpeg\n").unwrap(),
        }
    }
    let o = Command::new(py)
        .arg("-I")
        .arg(vm("stego-summary.py"))
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let csv = std::fs::read_to_string(dir.path().join("summary.csv")).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines[0].starts_with("rank,path,bytes,status"), "{csv}");
    // highest S_local first, the skipped file last; the newline in the name shown, not kept
    assert!(
        lines[1].starts_with("1,\"/photos/a<b>\\x0a\"\"c\"\".jpg\",1234,scored"),
        "{csv}"
    );
    assert!(lines[2].starts_with("2,/photos/low.jpg,"), "{csv}");
    assert!(
        lines[3].starts_with("3,/photos/notes.txt,1234,not-jpeg"),
        "{csv}"
    );
    assert_eq!(lines.len(), 4);
    let page = std::fs::read_to_string(dir.path().join("report.html")).unwrap();
    assert!(page.contains("a&lt;b&gt;") && !page.contains("a<b>"));
    assert!(page.contains("Experimental, uncalibrated model"));
    assert!(page.contains("default-src 'none'"));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("summary.json")).unwrap())
            .unwrap();
    assert_eq!(v["calibrated"], false);
    assert_eq!(v["files"][0]["s_local"], 4.5);
}

/// FILia's model input equals the training code's, tile by tile (see
/// tests/stego/make_fixtures.py and parity.py). Needs a Python with numpy and
/// jpeglib: FILIA_STEGO_PYTHON.
#[test]
fn stego_input_matches_the_training_code() {
    let Some(py) = std::env::var_os("FILIA_STEGO_PYTHON").filter(|v| !v.is_empty()) else {
        eprintln!("FILIA_STEGO_PYTHON not set (a Python with numpy and jpeglib): skipped");
        return;
    };
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/stego");
    let o = Command::new(py)
        .arg("-I")
        .arg(fx.join("parity.py"))
        .arg(vm("stego-detect"))
        .arg(&fx)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("parity ok"),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
}
