//! The VM back end's plumbing without KVM: `filia_sandbox::vm::run_until` against stand-in
//! scripts that record what they were given and answer with result files in the scripts'
//! formats (run-one.sh RESULT_DIR, android-run.sh OUT). Checks the arguments (each its own,
//! no shell), the environment (cleared, the documented names), the uid slots, the sinks
//! (started, stopped), the Android path (one phone at a time, exit 3 = deviation) and the
//! findings. Runs everywhere on Linux (needs `setpriv` from util-linux).
//!
//! The real scripts are tested end to end by tests/vm.rs on an analysis host.
#![cfg(target_os = "linux")]

use filia_sandbox::bundles::Installed;
use filia_sandbox::vm::{self, VmOptions};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn script(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn have(cmd: &str) -> bool {
    std::process::Command::new("sh")
        .args(["-c", &format!("command -v {cmd} >/dev/null")])
        .status()
        .is_ok_and(|s| s.success())
}

/// Stand-ins for vm/run-one.sh, vm/sink-pool.sh and android-spike/android-run.sh; every call
/// appends its arguments and environment to LOG, as one record under a lock (parallel runs
/// interleaved their lines and the checks below failed at random, CI on dev 23 Dec 2026).
fn fake_scripts(root: &Path, log: &Path) {
    let state = log.with_extension("sink");
    let rec = format!(
        r#"{{ printf 'CALL %s' "$(basename "$0")"; for a in "$@"; do printf ' [%s]' "$a"; done; echo
  env | cut -d= -f1 | sort | tr '\n' ' ' | sed 's/^/NAMES /'; echo
  env | grep -E '^(IMG|VERSION|UIDSLOT|TIMEOUT|MODELS|RESULT_DIR|BASELINE|FILIA_ANDROID|FILIA_ANDROID_VB|ANDROID_BASELINE|NET|MOBILE|FILIA_SINK_DIR|SINK_SOCK|SLOT|SINK_UIDSLOT|SINK_SAMPLE_IPS|LIMITS|HARDEN|KEEP|PATH)=' | sort | sed 's/^/ENV /'; }} >"{log}.$$"
flock "{log}.lock" sh -c 'cat "$1" >>"$2"' rec "{log}.$$" "{log}"; rm -f "{log}.$$"
"#,
        log = log.display()
    );
    script(
        &root.join("vm/sink-pool.sh"),
        &format!(
            r#"{rec}
S={state}-${{SINK_UIDSLOT:-65000}}.up
case $1 in
  status) [ -e "$S" ] ;;
  start) : >"$S" ;;
  stop-idle|stop) rm -f "$S" ;;
esac
"#,
            state = state.display()
        ),
    );
    script(
        &root.join("vm/run-one.sh"),
        &format!(
            r#"{rec}
[ -f "$1" ] || exit 2
case $2 in
  bsdtar) printf 'link up -> ../../../etc/passwd\n' >"$RESULT_DIR/new" ;;
  watermark) printf 'watermark-detected tm-q\n' >"$RESULT_DIR/new"
    printf '{{"detectors": [{{"id": "tm-q", "tool": "trustmark", "status": "detected", "rating": "r", "bits": "0110"}}]}}' >"$RESULT_DIR/analysis.json" ;;
  steganalysis) : >"$RESULT_DIR/new"
    printf '{{"models": [{{"id": "m6-v2", "status": "scored", "s_spread": -2.0, "s_local": -0.5}}]}}' >"$RESULT_DIR/analysis.json" ;;
  audio) : >"$RESULT_DIR/new"
    printf 'FSPG\002\000\000\000\001\000\000\000\000\377' >"$RESULT_DIR/spectrogram-0.lvl"
    printf '{{"rate": 44100, "seconds": 2.0, "spectrogram": 0, "beacons": {{"carriers": [{{"hz": 19500}}], "fsk": false}}, "lsb": [], "echo": {{}}}}' >"$RESULT_DIR/analysis.json" ;;
  *) : >"$RESULT_DIR/new" ;;
esac
cp "$RESULT_DIR/new" "$RESULT_DIR/items"
printf 'complete 1\nqemu_rc 0\nprogram_exit 0\nwall 1.50\nbaseline yes\nknown 3\nsink shared\ntool %s\ntype %s\n' "$2" "$3" >"$RESULT_DIR/status"
exit 0
"#
        ),
    );
    script(
        &root.join("android-spike/android-run.sh"),
        &format!(
            r#"{rec}
mkdir -p "$2"
printf 'dns evil.example\n' >"$2/new"
printf 'result thumbnail ok\n' >"$2/missing"
: >"$2/background"; cp "$2/new" "$2/items"
printf 'baseline yes\ntype jpg\nsnapshot 0123456789abcdef\nrun r1\nitems 1\nnew 1\nmissing 1\nbackground 0\nruns 4\n' >"$2/status"
exit 3
"#
        ),
    );
}

#[test]
fn linux_and_android_runs_through_the_scripts() {
    if !have("setpriv") {
        eprintln!("no setpriv: skipped");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("scripts");
    let log = t.path().join("calls.log");
    fake_scripts(&root, &log);
    let files = t.path().join("files");
    fs::create_dir(&files).unwrap();
    // a tar by content (two extractors), a JPEG the phone opens too; hostile names
    let mut tar = vec![0u8; 1024];
    tar[257..262].copy_from_slice(b"ustar");
    let a = files.join("a; $(touch PWNED) `x`.tar");
    fs::write(&a, &tar).unwrap();
    let b = files.join("photo.JPG");
    fs::write(&b, b"\xff\xd8\xff\xe0 not really").unwrap();
    let data = t.path().join("data");
    let opts = VmOptions {
        scripts: root.clone(),
        data: data.clone(),
        linux: Installed {
            guest: "linux",
            version: "t1".into(),
            dir: data.join("vm/t1"),
            watermark: Some("off"),
            active: true,
        },
        android: Some(Installed {
            guest: "android",
            version: "a1".into(),
            dir: data.join("android/a1"),
            watermark: None,
            active: true,
        }),
        ram: t.path().join("ram"),
        timeout: Duration::from_secs(30),
        tools: Vec::new(),
        parallel: 0,
        mem_mib: Some(64 << 10),
        baseline: None,
        android_problem: None,
        analyses: Vec::new(),
        models: None,
    };
    let done = std::sync::Mutex::new(Vec::new());
    let out = vm::run_until(&[a.clone(), b.clone()], &opts, None, &|o| {
        done.lock().unwrap().push(o.index)
    });
    assert_eq!(out.len(), 2);
    assert_eq!(done.lock().unwrap().len(), 2);
    let calls = fs::read_to_string(&log).unwrap();

    // the tar: bsdtar and 7z, each in a slot of its own from 3000 on; the hostile name an
    // argument of its own, no shell ran it
    let ra = out.iter().find(|o| o.index == 0).unwrap();
    let rep = ra.report.as_ref().unwrap();
    let tools: Vec<&str> = rep.runs.iter().map(|r| r.tool.as_str()).collect();
    assert!(
        tools.contains(&"bsdtar") && tools.contains(&"7z"),
        "{tools:?}"
    );
    assert!(
        rep.findings.iter().any(|f| f.rule == "FM-103"),
        "{:#?}",
        rep.findings
    );
    assert!(
        calls.contains(&format!("[{}] [bsdtar] [tar]", a.display())),
        "{calls}"
    );
    assert!(!t.path().join("PWNED").exists() && !files.join("PWNED").exists());
    for l in calls.lines().filter(|l| l.starts_with("ENV UIDSLOT=")) {
        let n: u32 = l["ENV UIDSLOT=".len()..].parse().unwrap();
        assert!((3000..=31999).contains(&n), "{l}");
    }
    assert!(calls.contains(&format!("ENV IMG={}", data.join("vm/t1").display())));
    assert!(calls.contains(&format!(
        "ENV BASELINE={}.baseline",
        data.join("vm/t1").display()
    )));
    assert!(calls.contains("ENV PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"));
    // the environment is cleared: cargo's own variables (CARGO_*, RUST_*) never reach a script
    for l in calls.lines().filter(|l| l.starts_with("NAMES ")) {
        assert!(!l.contains("CARGO") && !l.contains("RUST_"), "{l}");
    }

    // the JPEG: open in the Linux VM, and the phone (exit 3: a deviation), its sink in slot
    // 65001 with the phone's mobile address, slot 40, the RAM folder and baselines passed
    let rb = out.iter().find(|o| o.index == 1).unwrap();
    let rep = rb.report.as_ref().unwrap();
    let tools: Vec<&str> = rep.runs.iter().map(|r| r.tool.as_str()).collect();
    assert_eq!(tools.len(), 2, "{tools:?}");
    assert!(tools.contains(&"open") && tools.contains(&"android"));
    let rules: Vec<(&str, &str)> = rep
        .findings
        .iter()
        .map(|f| (f.rule.as_str(), f.tool.as_str()))
        .collect();
    assert!(rules.contains(&("FM-105", "android")), "{rules:?}");
    assert!(rules.contains(&("FM-114", "android")), "{rules:?}");
    assert!(calls.contains("CALL android-run.sh"));
    for want in [
        "ENV NET=sink",
        "ENV MOBILE=1",
        "ENV SLOT=40",
        "ENV SINK_UIDSLOT=65001",
        "ENV SINK_SAMPLE_IPS=192.168.144.2",
    ] {
        assert!(calls.contains(want), "{want}: {calls}");
    }
    assert!(calls.contains(&format!(
        "ENV FILIA_ANDROID={}",
        data.join("android/a1").display()
    )));
    assert!(calls.contains(&format!(
        "ENV FILIA_ANDROID_VB={}",
        t.path().join("ram").display()
    )));
    assert!(
        calls
            .lines()
            .any(|l| l.starts_with("ENV SINK_SOCK=") && l.ends_with("/sock/slot0.sock"))
    );
    // both sinks started for the batch and stopped (when idle) afterwards
    assert_eq!(
        calls.matches("CALL sink-pool.sh [start] [").count(),
        2,
        "{calls}"
    );
    assert_eq!(
        calls.matches("CALL sink-pool.sh [stop-idle]").count(),
        2,
        "{calls}"
    );
    assert!(calls.contains("CALL sink-pool.sh [start] [1]"));
}

#[test]
fn android_not_activated_is_a_finding_not_silence() {
    if !have("setpriv") {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("scripts");
    fake_scripts(&root, &t.path().join("calls.log"));
    let f = t.path().join("clip.mp4");
    fs::write(&f, b"....ftypisom").unwrap();
    let data = t.path().join("data");
    let opts = VmOptions {
        scripts: root,
        data: data.clone(),
        linux: Installed {
            guest: "linux",
            version: "t1".into(),
            dir: data.join("vm/t1"),
            watermark: Some("off"),
            active: true,
        },
        android: None,
        ram: PathBuf::from("/nonexistent"),
        timeout: Duration::from_secs(30),
        tools: Vec::new(),
        parallel: 1,
        mem_mib: Some(8 << 10),
        baseline: None,
        android_problem: Some("not activated".into()),
        analyses: Vec::new(),
        models: None,
    };
    let out = vm::run_until(std::slice::from_ref(&f), &opts, None, &|_| {});
    let rep = out[0].report.as_ref().unwrap();
    let f108 = rep
        .findings
        .iter()
        .find(|x| x.rule == "FM-108" && x.tool == "android")
        .expect("an FM-108 finding for the phone");
    assert!(f108.detail.contains("not activated"));
    assert_eq!(rep.runs.len(), 1, "only the Linux run");
}

#[test]
fn the_analyses_of_the_setup_run_on_the_files_they_read() {
    if !have("setpriv") || !have("flock") {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("scripts");
    let log = t.path().join("calls.log");
    fake_scripts(&root, &log);
    let files = t.path().join("files");
    fs::create_dir_all(&files).unwrap();
    let jpg = files.join("photo.jpg");
    fs::write(&jpg, b"\xFF\xD8\xFF\xE0rest").unwrap();
    let wav = files.join("song.wav");
    fs::write(&wav, b"RIFF....WAVEfmt ").unwrap();
    let zip = files.join("a.zip");
    fs::write(&zip, b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();
    let mp4 = files.join("clip.mp4");
    fs::write(&mp4, b"\0\0\0\x18ftypisom").unwrap();
    let data = t.path().join("data");
    let models = t.path().join("models");
    let opts = VmOptions {
        scripts: root,
        data: data.clone(),
        linux: Installed {
            guest: "linux",
            version: "t1".into(),
            dir: data.join("vm/t1"),
            watermark: Some("onnx"),
            active: true,
        },
        android: None,
        ram: PathBuf::from("/nonexistent"),
        timeout: Duration::from_secs(30),
        tools: Vec::new(),
        parallel: 1,
        mem_mib: Some(16 << 10),
        baseline: None,
        android_problem: None,
        analyses: vec!["watermark".into(), "steganalysis".into(), "audio".into()],
        models: Some(models.clone()),
    };
    let out = vm::run_until(
        &[jpg.clone(), wav.clone(), zip.clone(), mp4.clone()],
        &opts,
        None,
        &|_| {},
    );
    let calls = fs::read_to_string(&log).unwrap();
    let runs = |i: usize| -> Vec<String> {
        let r = out.iter().find(|o| o.index == i).unwrap();
        r.report
            .as_ref()
            .unwrap()
            .runs
            .iter()
            .map(|r| r.tool.clone())
            .collect()
    };
    let findings = |i: usize| -> Vec<(String, filia_core::Severity)> {
        let r = out.iter().find(|o| o.index == i).unwrap();
        r.report
            .as_ref()
            .unwrap()
            .findings
            .iter()
            .map(|f| (f.rule.clone(), f.severity))
            .collect()
    };
    // the photo: its viewers, the watermark decoders and the steganalysis model
    let mut r0 = runs(0);
    r0.sort();
    assert_eq!(r0, ["open", "steganalysis", "watermark"], "{calls}");
    let f0 = findings(0);
    assert!(
        f0.contains(&("FM-115".into(), filia_core::Severity::Info)),
        "{f0:?}"
    );
    assert!(
        f0.contains(&("FM-116".into(), filia_core::Severity::Info)),
        "{f0:?}"
    );
    // the audio: the audio analysis, a beacon is FM-118
    let mut r1 = runs(1);
    r1.sort();
    assert_eq!(r1, ["audio", "open"]);
    assert!(findings(1).contains(&("FM-118".into(), filia_core::Severity::Low)));
    // and its spectrogram, drawn here from the raw levels
    let pics = &out
        .iter()
        .find(|o| o.index == 1)
        .unwrap()
        .report
        .as_ref()
        .unwrap()
        .artifacts;
    assert_eq!(pics.len(), 1, "{pics:?}");
    assert!(pics[0].bytes.starts_with(b"\x89PNG"));
    // labelled from the checked report: an audio file, 44.1 kHz (axis to 22.05 kHz), 2 s
    assert_eq!(
        (pics[0].label.as_str(), pics[0].rate, pics[0].ms),
        ("audio", 44100, 2000)
    );
    // the archive: no analysis reads it
    assert!(!runs(2).iter().any(|t| vm::is_analysis(t)));
    // the models folder reaches the model tools, and their own time limits stay
    assert!(
        calls.contains(&format!("ENV MODELS={}", models.display())),
        "{calls}"
    );
    assert!(calls.contains("ENV TIMEOUT=1800"), "{calls}");
    assert!(calls.contains("ENV TIMEOUT=900"), "{calls}");
    assert!(calls.contains("ENV TIMEOUT=900"), "{calls}");
    // the video: its viewers, the watermark decoders and the audio of its streams
    let mut r3 = runs(3);
    r3.sort();
    assert_eq!(r3, ["audio", "open", "watermark"]);
}
