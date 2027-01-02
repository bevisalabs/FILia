//! The VM back end's plumbing without KVM: `filia_sandbox::vm::run_until` against stand-in
//! scripts that record what they were given and answer with result files in the scripts'
//! formats (run-one.sh RESULT_DIR, android-run.sh OUT). Checks the arguments (each its own,
//! no shell), the environment (cleared, the documented names), the uid slots, the sinks
//! (started, stopped), the Android path (phones in parallel lanes, exit 3 = deviation) and the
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
  env | grep -E '^(IMG|VERSION|UIDSLOT|TIMEOUT|MODELS|RESULT_DIR|BASELINE|FILIA_ANDROID|FILIA_ANDROID_VB|ANDROID_BASELINE|NET|MOBILE|FILIA_SINK_DIR|SINK_SOCK|SLOT|SINK_UIDSLOT|SINK_SAMPLE_IPS|LIMITS|HARDEN|KEEP|PATH|FILIA_WARM_DIR|SINK_SLOT|RUN)=' | sort | sed 's/^/ENV /'; }} >"{log}.$$"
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
    // the warm-up: records, and leaves a ready class folder as warmup.sh does
    script(
        &root.join("vm/warmup.sh"),
        &format!(
            r#"{rec}
mkdir -m 0700 "$1" && : >"$1/READY"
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
        android_short_quiet: false,
        phones: 1,
        warmup: vm::Warmup::default(),
        android_only: false,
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
    // two files: too few runs per memory size for a warm-up (vm::WARM_MIN_RUNS)
    assert!(!calls.contains("CALL warmup.sh"), "{calls}");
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
        android_short_quiet: false,
        phones: 1,
        warmup: vm::Warmup::default(),
        android_only: false,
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
        android_short_quiet: false,
        phones: 1,
        warmup: vm::Warmup::default(),
        android_only: false,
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

/// `install-android.sh --activate` over a reboot, with the real script and stand-ins for the
/// phone (own-qemu.sh), the sink and the learning: the snapshot kept on disk comes back and the
/// baselines are not learned again; it is taken anew, with new baselines, exactly when it is
/// missing, damaged, does not restore, or belongs to another image, machine, QEMU or CPU.
#[test]
fn the_phones_snapshot_outlives_a_reboot() {
    if !have("sha256sum") || !have("xargs") || !Path::new("/proc/cpuinfo").exists() {
        eprintln!("no coreutils or findutils: skipped");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let spike = t.join("s/android-spike");
    fs::create_dir_all(spike.join("tools")).unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("android-spike");
    for f in [
        "install-android.sh",
        "tools/android-snapshot.sh",
        "tools/android-analyze.sh",
        "tools/android-items-guest.sh",
        "tools/android-items.py",
    ] {
        fs::copy(src.join(f), spike.join(f)).unwrap();
    }
    script(&spike.join("cpu-check.sh"), "exit 0\n");
    script(
        &t.join("bin/qemu-system-x86_64"),
        "echo 'name \"virtio-gpu-pci\"'\n",
    );
    script(&t.join("s/vm/sink-pool.sh"), "exit 0\n");
    // the phone: a snapshot has new contents each time; a restore can be made to fail
    script(
        &spike.join("own-qemu.sh"),
        r#"W=$(cd "$(dirname "$0")/../.." && pwd); echo "phone ${SNAP:-0} $1" >>"$W/log"
F="SNAP.txt vm.mig os.qcow2 persistent.qcow2 sdcard.qcow2 pflash.img pstore access-kregistry hwcomposer-pmem"
case $1 in
  machine) cat "$W/machine" ;;
  start) if [ "${SNAP:-0}" = 1 ] && [ -e "$W/once" ]; then mv "$W/once" "$W/was"; echo busy; exit 1; fi
    [ "${SNAP:-0}" = 0 ] || { [ ! -e "$W/no-restore" ] && [ -f "$VB/snap/vm.mig" ]; } || { echo "restore failed"; exit 1; }
    echo "boot completed" ;;
  sh) echo "MOBILE WIFI " ;;
  deliver|wifi) echo ok ;;
  snapshot) mkdir "$VB/snap" && cd "$VB/snap" || exit 1
    echo x >>"$W/taken"
    for f in $F; do echo "$f $(wc -l <"$W/taken")" >$f; done
    sha256sum $F >SHA256SUMS; echo saved ;;
esac
"#,
    );
    script(
        &spike.join("android-relearn.sh"),
        r#"[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"   # it sources a bash file (sh may be dash)
HERE=$(cd "$(dirname "$0")" && pwd); echo learn >>"$HERE/../../log"
. "$HERE/tools/android-snapshot.sh"; d=$ANDROID_BASELINE/$(baseline_id "$VB")
mkdir -p "$d/png/runs"; printf 'learned now\nitems %s\n' "$(items_version)" >"$d/INFO"
"#,
    );
    fs::write(t.join("machine"), "machine devset=2\nqemu q 11.2.0\n").unwrap();
    let data = t.join("data/filia");
    let image = data.join("android/1");
    fs::create_dir_all(image.join("vb")).unwrap();
    for f in ["a.raw", "a.img", "bootloader.qemu", "SHA256SUMS"] {
        fs::write(image.join("vb").join(f), f).unwrap();
    }
    fs::write(image.join("MANIFEST"), "filia-sandbox-android 1\n").unwrap();
    fs::write(image.join("SHA256SUMS"), "first image\n").unwrap();
    fs::create_dir_all(data.join("vm/1")).unwrap();
    fs::write(data.join("vm/1/sink.ext4"), "").unwrap();
    fs::create_dir_all(data.join("android-samples")).unwrap();
    let ram = t.join("ram");
    fs::create_dir_all(&ram).unwrap();

    let snap_mode = std::cell::Cell::new("kept");
    let call = |mode: &str| {
        let path = format!(
            "{}:{}",
            t.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let o = std::process::Command::new(spike.join("install-android.sh"))
            .arg(mode)
            .arg(&image)
            .env("PATH", path)
            .env("XDG_DATA_HOME", t.join("data"))
            .env("FILIA_ANDROID_VB", &ram)
            .env("ANDROID_BASELINE", data.join("android-baseline"))
            .env("TMPDIR", t)
            .env("ANDROID_SNAPSHOT", snap_mode.get())
            .env_remove("RENEW")
            .env_remove("RELEARN")
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            o.status.success(),
            "{out}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        out
    };
    // a reboot: the RAM folder is empty again; then what the activation did
    let reboot = || {
        fs::remove_dir_all(ram.join("android-1")).ok();
        fs::write(t.join("log"), "").unwrap();
        let out = call("--activate");
        let log = fs::read_to_string(t.join("log")).unwrap();
        let id = sha(&ram.join("android-1/snap/SHA256SUMS"));
        (log.contains("snapshot"), log.contains("learn"), id, out)
    };
    let kept = data.join("android/1.snapshot");
    let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();

    let (taken, learned, first, out) = reboot();
    assert!(taken && learned, "{out}");
    assert!(out.contains("no snapshot is kept on disk"), "{out}");
    let status = call("--status");
    assert!(
        status.contains(&format!("snapshot current {first}"))
            && status.contains("baselines current now"),
        "{status}"
    );
    // read-only, and no sub-bundle of its own
    for p in [&kept, &kept.join("KEY"), &kept.join("snap/vm.mig")] {
        let m = fs::metadata(p).unwrap().permissions().mode();
        assert_eq!(m & 0o222, 0, "{p:?}");
    }
    assert_eq!(filia_sandbox::bundles::installed(&data, &ram).len(), 1);

    // the reboot: the same snapshot, nothing learned
    let (taken, learned, id, out) = reboot();
    assert!(!taken && !learned, "{out}");
    assert_eq!(id, first);

    // a restore test that fails once (a busy host) costs nothing
    fs::write(t.join("once"), "").unwrap();
    let (taken, learned, id, out) = reboot();
    assert!(!taken && !learned && t.join("was").exists(), "{out}");
    assert_eq!(id, first);

    // the learning was interrupted: only that again (the baselines' id is the image's and the
    // machine's, VB/BASEID, not the snapshot's)
    let bid = fs::read_to_string(ram.join("android-1/BASEID")).unwrap();
    assert_eq!(bid.trim().len(), 16);
    assert_ne!(bid.trim(), first);
    fs::remove_file(data.join("android-baseline").join(bid.trim()).join("INFO")).unwrap();
    assert!(call("--status").contains("baselines not-current the learning did not finish"));
    let (taken, learned, id, out) = reboot();
    assert!(!taken && learned, "{out}");
    assert_eq!(id, first);

    // everything that needs a new snapshot, one after the other
    let machine = |s: &str| fs::write(t.join("machine"), s).unwrap();
    let edit = |f: &str, change: &dyn Fn(String) -> String| {
        let p = kept.join(f);
        mode(&p, 0o644);
        fs::write(&p, change(fs::read_to_string(&p).unwrap())).unwrap();
        mode(&p, 0o444);
    };
    // (true: the baselines are learned again too: another image, machine, QEMU or CPU)
    let changes: [(&str, bool, &dyn Fn()); 7] = [
        ("hashes do not match", false, &|| {
            edit("snap/vm.mig", &|s| s + "changed")
        }),
        ("alone (os.qcow2)", false, &|| {
            mode(&kept.join("snap/os.qcow2"), 0o666)
        }),
        ("another QEMU (was q 11.2.0, now q 11.3.0)", true, &|| {
            machine("machine devset=2\nqemu q 11.3.0\n")
        }),
        ("another virtual machine", true, &|| {
            machine("machine devset=3\nqemu q 11.3.0\n")
        }),
        ("other CPU flags: -fantasy", false, &|| {
            edit("KEY", &|s| s.replace("cpuflags ", "cpuflags fantasy "))
        }),
        ("another Android image", true, &|| {
            fs::write(image.join("SHA256SUMS"), "second image\n").unwrap()
        }),
        ("the restore test failed: restore failed", false, &|| {
            fs::write(t.join("no-restore"), "").unwrap()
        }),
    ];
    let mut before = first;
    for (why, learn, change) in changes {
        change();
        let (taken, learned, id, out) = reboot();
        assert!(taken && learned == learn, "{why}: {out}");
        assert!(out.contains(why), "{why}: {out}");
        assert_ne!(id, before, "{why}");
        fs::remove_file(t.join("no-restore")).ok();
        // and the new one is kept in turn
        let (taken, learned, again, out) = reboot();
        assert!(!taken && !learned, "after {why}: {out}");
        assert_eq!(again, id);
        before = id;
    }
    // the default since 2 Jan 2027 (the warm-up rule): a new snapshot at every activation,
    // none kept on disk, the baselines stay (the same image, machine, QEMU and CPU)
    snap_mode.set("new");
    let (taken, _, a, out) = reboot();
    assert!(
        taken && out.contains("one at every analyser start"),
        "{out}"
    );
    assert!(!kept.exists(), "{out}");
    let (taken, learned, b, out) = reboot();
    assert!(taken && !learned, "{out}");
    assert_ne!(a, b);
    let status = call("--status");
    assert!(
        status.contains(&format!("snapshot current {b}")) && status.contains("baselines current"),
        "{status}"
    );
}

/// The snapshot id of a SHA256SUMS file (android-run.sh: the first 16 characters of its hash).
fn sha(p: &Path) -> String {
    let o = std::process::Command::new("sha256sum")
        .arg(p)
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout[..16]).into_owned()
}

#[test]
fn warm_up_once_per_memory_size_with_enough_runs() {
    if !have("setpriv") {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("scripts");
    let log = t.path().join("calls.log");
    fake_scripts(&root, &log);
    // 10 tars (bsdtar and 7z: 20 runs of 1024 MiB), 10 JPEGs (open: 10 runs of 2560 MiB), one
    // PDF (1 run of 2560: counted with the JPEGs)
    let mut files = Vec::new();
    let mut tar = vec![0u8; 1024];
    tar[257..262].copy_from_slice(b"ustar");
    for i in 0..10 {
        let a = t.path().join(format!("a{i}.tar"));
        fs::write(&a, &tar).unwrap();
        let b = t.path().join(format!("b{i}.jpg"));
        fs::write(&b, b"\xff\xd8\xff\xe0 not really").unwrap();
        files.push(a);
        files.push(b);
    }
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
        android: None,
        ram: t.path().join("ram"),
        timeout: Duration::from_secs(30),
        tools: Vec::new(),
        parallel: 0,
        mem_mib: Some(64 << 10),
        baseline: None,
        android_problem: None,
        analyses: Vec::new(),
        models: None,
        android_short_quiet: false,
        phones: 1,
        warmup: vm::Warmup {
            enabled: true,
            every: 4,
        },
        android_only: false,
    };
    let out = vm::run_until(&files, &opts, None, &|_| {});
    assert_eq!(out.len(), 20);
    let calls = fs::read_to_string(&log).unwrap();
    let warm: Vec<&str> = calls
        .lines()
        .filter(|l| l.starts_with("CALL warmup.sh"))
        .collect();
    // the first warm-up of each size in the warm-up slots, then new ones every 4 runs
    assert!(
        warm.iter().any(|l| l.ends_with("/g0/m1024-c1] [1024] [1]")),
        "{warm:?}"
    );
    assert!(
        warm.iter().any(|l| l.ends_with("/g0/m2560-c1] [2560] [1]")),
        "{warm:?}"
    );
    assert!(warm.len() > 2, "{warm:?}");
    assert!(calls.contains("ENV UIDSLOT=31990") && calls.contains("ENV UIDSLOT=31991"));
    // every Linux run is pointed at a generation folder of the batch's work folder
    let runs: Vec<&str> = calls
        .split("CALL ")
        .filter(|r| r.starts_with("run-one.sh"))
        .collect();
    assert_eq!(runs.len(), 30);
    for r in runs {
        assert!(
            r.lines()
                .any(|l| l.starts_with("ENV FILIA_WARM_DIR=") && l.contains("/warm/g")),
            "{r}"
        );
    }
    // warm-ups never run as a Linux run's slot
    for l in calls.lines().filter(|l| l.starts_with("ENV UIDSLOT=")) {
        let n: u32 = l["ENV UIDSLOT=".len()..].parse().unwrap();
        assert!((3000..=31999).contains(&n), "{l}");
    }
}

#[test]
fn no_warm_up_when_switched_off() {
    if !have("setpriv") {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("scripts");
    let log = t.path().join("calls.log");
    fake_scripts(&root, &log);
    let mut tar = vec![0u8; 1024];
    tar[257..262].copy_from_slice(b"ustar");
    let files: Vec<PathBuf> = (0..12)
        .map(|i| {
            let a = t.path().join(format!("a{i}.tar"));
            fs::write(&a, &tar).unwrap();
            a
        })
        .collect();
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
        android: None,
        ram: t.path().join("ram"),
        timeout: Duration::from_secs(30),
        tools: Vec::new(),
        parallel: 0,
        mem_mib: Some(64 << 10),
        baseline: None,
        android_problem: None,
        analyses: Vec::new(),
        models: None,
        android_short_quiet: false,
        phones: 1,
        warmup: vm::Warmup {
            enabled: false,
            every: 0,
        },
        android_only: false,
    };
    vm::run_until(&files, &opts, None, &|_| {});
    let calls = fs::read_to_string(&log).unwrap();
    assert!(
        !calls.contains("CALL warmup.sh") && !calls.contains("FILIA_WARM_DIR"),
        "{calls}"
    );
}

#[test]
fn two_phones_each_with_its_own_slot_sink_slot_and_run_folder() {
    if !have("setpriv") {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("scripts");
    let log = t.path().join("calls.log");
    fake_scripts(&root, &log);
    let files: Vec<PathBuf> = (0..4)
        .map(|i| {
            let f = t.path().join(format!("p{i}.pdf"));
            fs::write(&f, b"%PDF-1.7 x").unwrap();
            f
        })
        .collect();
    let data = t.path().join("data");
    let ram = t.path().join("ram");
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
        ram: ram.clone(),
        timeout: Duration::from_secs(30),
        tools: vec!["probe".into()],
        parallel: 0,
        mem_mib: Some(64 << 10),
        baseline: None,
        android_problem: None,
        analyses: Vec::new(),
        models: None,
        android_short_quiet: true,
        warmup: vm::Warmup::default(),
        phones: 2,
        android_only: false,
    };
    let out = vm::run_until(&files, &opts, None, &|_| {});
    assert_eq!(out.len(), 4);
    let calls = fs::read_to_string(&log).unwrap();
    // the phones' sink has a slot per phone
    assert!(calls.contains("CALL sink-pool.sh [start] [2]"), "{calls}");
    // every phone run: lane n = uid slot 40 + n, sink slot n and its socket, and a run folder of
    // its own from lane 1 on; the short quiet period passed on
    let runs: Vec<&str> = calls
        .split("CALL ")
        .filter(|r| r.starts_with("android-run.sh"))
        .collect();
    assert_eq!(runs.len(), 4, "{calls}");
    for r in runs {
        let env = |k: &str| {
            r.lines()
                .find_map(|l| l.strip_prefix(&format!("ENV {k}=")))
                .map(str::to_string)
        };
        let lane: u32 = env("SINK_SLOT").unwrap().parse().unwrap();
        assert!(lane < 2, "{r}");
        assert_eq!(env("SLOT").unwrap(), (40 + lane).to_string(), "{r}");
        assert!(
            env("SINK_SOCK")
                .unwrap()
                .ends_with(&format!("/sock/slot{lane}.sock")),
            "{r}"
        );
        match lane {
            0 => assert_eq!(env("RUN"), None, "{r}"),
            n => assert_eq!(
                env("RUN").unwrap(),
                ram.join("android-a1")
                    .join(format!("run{n}"))
                    .display()
                    .to_string(),
                "{r}"
            ),
        }
        assert!(r.contains("SETTLE_STEP"), "{r}");
    }
}
