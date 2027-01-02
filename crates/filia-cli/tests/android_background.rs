//! The phone's phase of `filia scan` in the background (owner, 2 Jan 2027: "on every file, on
//! by default, running in the background; the other results shall be already available"),
//! end to end through the `filia` binary against stand-in scripts (`sandbox.vm_scripts`) that
//! answer like vm/run-one.sh, vm/sink-pool.sh and android-spike/android-run.sh and log their
//! calls. No KVM, no phone: the real scripts run on an analysis host (TESTING.md part E).
//!
//! Checked: the result and summary come before the phone's runs, the worker adds each file's
//! findings to the result, `--status`, `--wait`, `--stop`, `--resume`, the exit status of
//! `--fail-on` before and after the phone, `--wait-android`, a JSON result (the phone runs
//! before it is written), and a rescan taking over what the phone already opened.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn script(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn have(cmd: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {cmd} >/dev/null")])
        .status()
        .is_ok_and(|s| s.success())
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

struct Host {
    _dir: tempfile::TempDir,
    root: PathBuf,
    files: PathBuf,
    log: PathBuf,
}

impl Host {
    /// Stand-in scripts, an installed Linux and an activated Android sub-bundle, four files for
    /// the phone (two photos, a PDF, a song) and one it does not open.
    fn new() -> Option<Self> {
        if !have("setpriv") || !have("flock") || !Path::new("/dev/kvm").exists() {
            eprintln!("no setpriv, flock or /dev/kvm: skipped");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let log = root.join("calls.log");
        let scripts = root.join("scripts");
        let rec = format!(
            r#"flock "{log}.lock" sh -c 'printf "%s %s\n" "$1" "$2" >>"{log}"' rec "$(basename "$0")" "$(basename "$1")""#,
            log = log.display()
        );
        script(
            &scripts.join("vm/sink-pool.sh"),
            &format!(
                "S={root}/sink-${{SINK_UIDSLOT:-65000}}.up\ncase $1 in status) [ -e \"$S\" ] ;; start) : >\"$S\" ;; stop-idle|stop) rm -f \"$S\" ;; esac\n",
                root = root.display()
            ),
        );
        script(
            &scripts.join("vm/run-one.sh"),
            &format!(
                r#"{rec}
[ -f "$1" ] || exit 2
: >"$RESULT_DIR/new"; : >"$RESULT_DIR/items"
printf 'complete 1\nqemu_rc 0\nprogram_exit 0\nwall 0.10\nbaseline yes\nknown 3\nsink shared\ntool %s\ntype %s\n' "$2" "$3" >"$RESULT_DIR/status"
"#
            ),
        );
        // the phone: a DNS lookup (FM-105, high) in every file; DELAY seconds per file
        script(
            &scripts.join("android-spike/android-run.sh"),
            &format!(
                r#"{rec}
D=$(cat "{root}/delay" 2>/dev/null || echo 0)
[ "$D" = 0 ] || sleep "$D"
mkdir -p "$2"
printf 'dns evil.example\n' >"$2/new"
: >"$2/missing"; : >"$2/background"; cp "$2/new" "$2/items"
printf 'baseline yes\ntype jpg\nsnapshot 0123456789abcdef\nrun r1\nitems 1\nnew 1\nmissing 0\nbackground 0\nruns 4\n' >"$2/status"
exit 3
"#,
                root = root.display()
            ),
        );
        let home = root.join("home");
        for (sub, head, v) in [
            ("vm", "filia-sandbox-vm", "t1"),
            ("android", "filia-sandbox-android", "1"),
        ] {
            let d = home.join(sub).join(v);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("MANIFEST"), format!("{head} {v}\n")).unwrap();
        }
        let snap = root.join("ram/android-1/snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("SNAP.txt"), "0123456789abcdef\n").unwrap();
        let files = root.join("files");
        std::fs::create_dir(&files).unwrap();
        std::fs::write(
            files.join("a-photo.jpg"),
            b"\xff\xd8\xff\xe0 the first photo",
        )
        .unwrap();
        std::fs::write(
            files.join("b-photo.jpg"),
            b"\xff\xd8\xff\xe0 the second photo",
        )
        .unwrap();
        std::fs::write(
            files.join("c-letter.pdf"),
            b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
        )
        .unwrap();
        std::fs::write(
            files.join("d-song.mp3"),
            b"ID3\x04\x00\x00\x00\x00\x00\x00 a song",
        )
        .unwrap();
        std::fs::write(files.join("notes.txt"), b"not for the phone").unwrap();
        std::fs::write(
            root.join("filia.toml"),
            format!(
                "version = 1\n[inspect]\nenabled = true\n[sandbox]\nenabled = true\nengine = \"vm\"\nselect = \"in-scope\"\nguests = [\"linux\", \"android\"]\nvm_scripts = '{}'\n",
                scripts.display()
            ),
        )
        .unwrap();
        Some(Host {
            _dir: dir,
            root,
            files,
            log,
        })
    }

    fn filia(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_filia"));
        c.current_dir(&self.root)
            .env("FILIA_HOME", self.root.join("home"))
            .env("FILIA_MODELS", self.root.join("models"))
            .env("FILIA_ANDROID_VB", self.root.join("ram"));
        c
    }

    fn result(&self) -> PathBuf {
        self.root.join("r.filia")
    }

    fn delay(&self, secs: u32) {
        std::fs::write(self.root.join("delay"), secs.to_string()).unwrap();
    }

    /// The calls of one script, in order: its sample's file names.
    fn calls(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.strip_prefix(&format!("{name} ")).map(str::to_string))
            .collect()
    }

    /// The result as JSON (`filia export --json`).
    fn json(&self) -> serde_json::Value {
        let out = self.root.join("r.json");
        let o = self
            .filia()
            .args(["export"])
            .arg(self.result())
            .arg("--json")
            .arg(&out)
            .arg("--force")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap()
    }

    fn status(&self) -> String {
        let o = self
            .filia()
            .args(["scan", "--status"])
            .arg(self.result())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        text(&o)
    }
}

fn phone_findings(v: &serde_json::Value) -> usize {
    v["inspection"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("sandbox (android)"))
        })
        .count()
}

fn high_but_phone(v: &serde_json::Value) -> usize {
    v["inspection"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["severity"] == "high"
                && !f["detail"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("sandbox (android)"))
        })
        .count()
}

#[test]
fn the_result_comes_first_and_the_phone_adds_its_findings_in_the_background() {
    let Some(h) = Host::new() else { return };
    h.delay(1);
    let t = Instant::now();
    let o = h
        .filia()
        .arg("scan")
        .arg(&h.files)
        .arg("-o")
        .arg(h.result())
        .args(["--fail-on", "high"])
        .output()
        .unwrap();
    let out = text(&o);
    // the summary and the exit status of the findings known when the rest was done
    assert!(out.contains("Report written to"), "{out}");
    assert!(out.contains("in the background (pid"), "{out}");
    assert!(out.contains("filia scan --wait"), "{out}");
    assert!(
        t.elapsed() < Duration::from_secs(4),
        "the scan did not wait for the phone (4 files × 1 s): {:?}",
        t.elapsed()
    );
    // no Linux run after the first phone run: the phone comes after the rest
    let v = h.json();
    let before = high_but_phone(&v);
    assert_eq!(o.status.code(), Some(i32::from(before > 0)), "{out}");
    // wait for it: the exit status then covers the phone's findings (FM-105, high)
    let w = h
        .filia()
        .args(["scan", "--wait"])
        .arg(h.result())
        .args(["--fail-on", "high"])
        .output()
        .unwrap();
    assert_eq!(w.status.code(), Some(1), "{}", text(&w));
    let v = h.json();
    let a = &v["sandbox"]["android"];
    assert_eq!(a["status"], "done", "{a}");
    assert_eq!(
        (a["done"].as_u64(), a["total"].as_u64()),
        (Some(4), Some(4)),
        "{a}"
    );
    assert_eq!(phone_findings(&v), 4);
    let files = v["sandbox"]["files"].as_array().unwrap();
    let phone: Vec<&serde_json::Value> = files.iter().filter(|f| f["android"] == "done").collect();
    assert_eq!(phone.len(), 4, "{files:?}");
    assert!(phone.iter().all(|f| {
        f["runs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["tool"] == "android")
    }));
    // the text file: the Linux VM opened it (in scope by content? no: by its name it is not a
    // photo), the phone never
    let calls = h.calls("android-run.sh");
    assert_eq!(calls.len(), 4, "{calls:?}");
    assert!(!calls.iter().any(|c| c == "notes.txt"));
    let log = std::fs::read_to_string(&h.log).unwrap();
    let first_phone = log.find("android-run.sh").unwrap();
    assert!(
        !log[first_phone..].contains("run-one.sh"),
        "a Linux run after the phone started:\n{log}"
    );
    let s = h.status();
    assert!(s.contains("Android: 4 of 4 files done, done"), "{s}");
    assert!(s.contains("4 findings from the phone"), "{s}");
    // the pid file is gone, the log is there
    assert!(!h.root.join("r.filia.android.pid").exists());
    assert!(h.root.join("r.filia.android.log").is_file());
}

#[test]
fn stop_resume_and_a_rescan_go_on_where_the_phone_stopped() {
    let Some(h) = Host::new() else { return };
    h.delay(2);
    let o = h
        .filia()
        .arg("scan")
        .arg(&h.files)
        .arg("-o")
        .arg(h.result())
        .arg("-q")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    // until the phone has opened one file
    let t = Instant::now();
    loop {
        let s = h.status();
        if s.contains("Android: 1 of 4") || s.contains("Android: 2 of 4") {
            assert!(s.contains("running"), "{s}");
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "{s}");
        std::thread::sleep(Duration::from_millis(200));
    }
    // a second scan into the same file is refused meanwhile
    let busy = h
        .filia()
        .arg("scan")
        .arg(&h.files)
        .arg("-o")
        .arg(h.result())
        .arg("--force")
        .output()
        .unwrap();
    assert!(!busy.status.success());
    assert!(text(&busy).contains("in the background"), "{}", text(&busy));
    let stop = h
        .filia()
        .args(["scan", "--stop"])
        .arg(h.result())
        .output()
        .unwrap();
    let st = text(&stop);
    assert!(stop.status.success(), "{st}");
    assert!(st.contains("paused"), "{st}");
    let v = h.json();
    let a = &v["sandbox"]["android"];
    assert_eq!(a["status"], "paused", "{a}");
    let done = a["done"].as_u64().unwrap();
    assert!((1..4).contains(&done), "{a}");
    let pending = v["sandbox"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["android"] == "pending")
        .count() as u64;
    assert_eq!(done + pending, 4);
    assert_eq!(phone_findings(&v) as u64, done, "a cut run is not a result");
    // --wait on a paused phase: not finished, exit status 1
    let w = h
        .filia()
        .args(["scan", "--wait"])
        .arg(h.result())
        .output()
        .unwrap();
    assert_eq!(w.status.code(), Some(1), "{}", text(&w));
    assert!(text(&w).contains("--resume"), "{}", text(&w));
    // resumed in the foreground: only the pending ones
    h.delay(0);
    let before = h.calls("android-run.sh").len();
    let r = h
        .filia()
        .args(["scan", "--resume"])
        .arg(h.result())
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", text(&r));
    let v = h.json();
    assert_eq!(v["sandbox"]["android"]["status"], "done");
    assert_eq!(v["sandbox"]["android"]["done"], 4);
    assert_eq!(phone_findings(&v), 4, "each file's findings once");
    assert_eq!(h.calls("android-run.sh").len() - before, pending as usize);
    // a rescan of unchanged files: the phone's results are taken over, nothing runs on it
    let before = h.calls("android-run.sh").len();
    let rs = h
        .filia()
        .arg("scan")
        .arg(&h.files)
        .arg("-o")
        .arg(h.result())
        .arg("--rescan")
        .output()
        .unwrap();
    let out = text(&rs);
    assert!(rs.status.success(), "{out}");
    assert!(!out.contains("in the background (pid"), "{out}");
    assert_eq!(h.calls("android-run.sh").len(), before);
    let v = h.json();
    let a = &v["sandbox"]["android"];
    assert_eq!(
        (a["status"].as_str(), a["reused"].as_u64()),
        (Some("done"), Some(4)),
        "{a}"
    );
    assert_eq!(phone_findings(&v), 4);
}

#[test]
fn wait_android_and_a_json_result_include_the_phone() {
    let Some(h) = Host::new() else { return };
    let o = h
        .filia()
        .arg("scan")
        .arg(&h.files)
        .arg("-o")
        .arg(h.result())
        .args(["--wait-android", "--fail-on", "high"])
        .output()
        .unwrap();
    let out = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}");
    // the summary came first, then the phone's lines
    let summary = out.find("Report written to").expect("summary");
    let phone = out
        .rfind("Android: 4 of 4 files done, done")
        .expect("phone's end");
    assert!(summary < phone, "{out}");
    assert!(!out.contains("in the background (pid"), "{out}");
    assert_eq!(phone_findings(&h.json()), 4);
    // JSON is written once: with the phone's findings in it
    let j = h.root.join("out.json");
    let o = h
        .filia()
        .arg("scan")
        .arg(&h.files)
        .arg("-o")
        .arg(&j)
        .arg("-q")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&j).unwrap()).unwrap();
    assert_eq!(v["sandbox"]["android"]["status"], "done");
    assert_eq!(phone_findings(&v), 4);
}
