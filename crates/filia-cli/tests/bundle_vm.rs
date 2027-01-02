//! `filia bundle prepare --sub-bundles` and `filia bundle install` with a sandbox sub-bundle,
//! against stand-in scripts (`sandbox.vm_scripts`) that record how they were called: the
//! Linux sub-bundle is installed by `vm/install-image.sh` into the data folder and its
//! baseline learned by `vm/baseline.sh`. No KVM, no network. The real scripts are tested on an
//! analysis host (TESTING.md part E).
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn script(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn ok(o: &Output) -> String {
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{out}");
    out
}

#[test]
fn a_bundle_with_the_linux_sub_bundle_installs_it_and_learns_the_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let log = d.join("calls.log");
    let scripts = d.join("scripts");
    script(&scripts.join("vm/run-one.sh"), "exit 0\n");
    script(
        &scripts.join("vm/install-image.sh"),
        &format!(
            "echo \"install-image $1 $2\" >>{log}\n[ -f \"$1\" ] || exit 2\nmkdir -p \"$2\"\necho 'filia-sandbox-vm t2' >\"$2/MANIFEST\"\n",
            log = log.display()
        ),
    );
    script(
        &scripts.join("vm/baseline.sh"),
        &format!(
            "echo \"baseline $1 IMG=$IMG VERSION=$VERSION\" >>{}\n",
            log.display()
        ),
    );
    // a sub-bundle built before (its content is the scripts' business)
    let subs = d.join("subs");
    std::fs::create_dir(&subs).unwrap();
    std::fs::write(
        subs.join("filia-sandbox-vm-t2.tar"),
        b"a stand-in sub-bundle",
    )
    .unwrap();
    let setup = d.join("filia.toml");
    std::fs::write(
        &setup,
        format!(
            "version = 1\n[sandbox]\nenabled = true\nengine = \"vm\"\nselect = \"containers\"\nvm_scripts = '{}'\n",
            scripts.display()
        ),
    )
    .unwrap();
    let home = d.join("home");
    let filia = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_filia"));
        c.current_dir(d)
            .env("FILIA_HOME", &home)
            .env("FILIA_MODELS", d.join("models"));
        c
    };
    // the setup selects the Linux sub-bundle; it comes from --sub-bundles
    let out = ok(&filia()
        .args([
            "bundle",
            "prepare",
            "--version",
            "t2",
            "--out",
            "out",
            "--sub-bundles",
        ])
        .arg(&subs)
        .output()
        .unwrap());
    assert!(out.contains("sub-bundles linux"), "{out}");
    let tar = d.join("out/filia-bundle-t2.tar");
    assert!(tar.is_file(), "{out}");
    // a missing sub-bundle is named
    let o = filia()
        .args([
            "bundle",
            "prepare",
            "--version",
            "t3",
            "--out",
            "out",
            "--sub-bundles",
        ])
        .arg(&subs)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("filia-sandbox-vm-t3.tar is missing"));

    let out = ok(&filia()
        .args(["bundle", "install"])
        .arg(&tar)
        .output()
        .unwrap());
    let calls = std::fs::read_to_string(&log).unwrap();
    let dest = home.join("vm/t2");
    assert!(
        calls.contains("install-image ") && calls.contains(&format!(" {}", dest.display())),
        "{calls}"
    );
    assert!(dest.join("MANIFEST").is_file());
    assert!(
        calls.contains(&format!("baseline 2 IMG={} VERSION=t2", dest.display())),
        "{calls}\n{out}"
    );
    // install-image.sh got the sub-bundle as it was prepared (checked against the hash list)
    assert!(out.contains("Every part matches"), "{out}");

    // --no-baseline: installed, the baseline later
    std::fs::remove_file(&log).unwrap();
    ok(&filia()
        .args(["bundle", "install", "--no-baseline"])
        .arg(&tar)
        .output()
        .unwrap());
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(!calls.contains("baseline"), "{calls}");
}

/// `bundle prepare --kit`: one file to carry; unpacked elsewhere, `./run.sh PATH` installs
/// everything in it, the phone's sample files included, and scans.
#[test]
fn a_kit_is_unpacked_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let log = d.join("calls.log");
    let scripts = d.join("scripts");
    let bin = d.join("bin");
    script(&scripts.join("vm/run-one.sh"), "exit 0\n");
    for (path, guest) in [
        ("vm/install-image.sh", "vm"),
        ("android-spike/install-android.sh", "android"),
    ] {
        script(
            &scripts.join(path),
            &format!(
                "echo \"{guest}: ${{1##*/}} $(ls \"${{ANDROID_SAMPLES:-/nonexistent}}\" 2>/dev/null | tr '\\n' ' ')\" >>{}\nmkdir -p \"$2\"\necho 'filia-sandbox-{guest} t2' >\"$2/MANIFEST\"\n",
                log.display()
            ),
        );
    }
    script(&scripts.join("vm/baseline.sh"), "exit 0\n");
    // the machine is ready once the setup was applied
    let ready = d.join("ready");
    script(
        &scripts.join("vm/host-check.sh"),
        &format!(
            "echo \"host-check $*\" >>{}\n[ -e {} ] || {{ echo 'FAIL  no RAM folder'; exit 1; }}\n",
            log.display(),
            ready.display()
        ),
    );
    script(
        &scripts.join("vm/setup-analysis-host.sh"),
        &format!(
            "echo \"setup $*\" >>{}\ncase \"$*\" in *--apply) : >{} ;; esac\n",
            log.display(),
            ready.display()
        ),
    );
    script(&bin.join("sudo"), "exec \"$@\"\n");
    let subs = d.join("subs");
    std::fs::create_dir(&subs).unwrap();
    for g in ["vm", "android"] {
        std::fs::write(subs.join(format!("filia-sandbox-{g}-t2.tar")), g).unwrap();
    }
    let samples = d.join("my-samples");
    std::fs::create_dir(&samples).unwrap();
    std::fs::write(samples.join("tone.mp3"), b"a sample").unwrap();
    let setup = d.join("filia.toml");
    std::fs::write(
        &setup,
        format!(
            "version = 1\n[scan]\npaths = ['/only/on/this/machine']\n[sandbox]\nenabled = true\nengine = \"vm\"\nguests = [\"linux\", \"android\"]\nmax_time = \"1s\"\nvm_scripts = '{}'\n",
            scripts.display()
        ),
    )
    .unwrap();
    let out = ok(&Command::new(env!("CARGO_BIN_EXE_filia"))
        .current_dir(d)
        .env("FILIA_HOME", d.join("online"))
        .args(["bundle", "prepare", "--kit", "--version", "t2"])
        .args(["--out", "out", "--android-samples"])
        .arg(&samples)
        .arg("--sub-bundles")
        .arg(&subs)
        .output()
        .unwrap());
    assert!(out.contains("./run.sh"), "{out}");
    // one file to carry (and its hash)
    let mut names: Vec<_> = std::fs::read_dir(d.join("out"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["filia-kit-t2.tar", "filia-kit-t2.tar.sha256"]);

    // the other machine, in a folder with a space
    let there = d.join("other machine");
    std::fs::create_dir(&there).unwrap();
    ok(&Command::new("tar")
        .arg("-xf")
        .arg(d.join("out/filia-kit-t2.tar"))
        .arg("-C")
        .arg(&there)
        .output()
        .unwrap());
    let kit = there.join("filia-kit-t2");
    let toml = std::fs::read_to_string(kit.join("filia.toml")).unwrap();
    // (the stand-in scripts' folder is named on purpose)
    let other = toml.lines().filter(|l| !l.starts_with("vm_scripts"));
    for l in other {
        assert!(!l.contains(&d.display().to_string()), "{l}");
        assert!(!l.contains("/only/on/this/machine"), "{l}");
    }
    let home = there.join("home");
    let pics = there.join("my files");
    std::fs::create_dir(&pics).unwrap();
    std::fs::write(pics.join("a.txt"), b"hello").unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |answer: &str, args: &[&Path]| {
        use std::io::Write;
        let mut c = Command::new(kit.join("run.sh"))
            .args(args)
            .current_dir(&there)
            .env("FILIA_HOME", &home)
            .env("FILIA_MODELS", home.join("models"))
            .env("PATH", &path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // (it may have ended without reading)
        let _ = c.stdin.take().unwrap().write_all(answer.as_bytes());
        c.wait_with_output().unwrap()
    };
    if is_root() {
        return; // it refuses to run as root
    }
    // not confirmed: shown, nothing applied or installed
    let o = run("n\n", &[]);
    assert!(!o.status.success());
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains("setup --role analysis --android --user "),
        "{calls}"
    );
    assert!(
        !calls.contains("--apply") && !calls.contains("vm:"),
        "{calls}"
    );
    // confirmed: set up, installed with the samples in place before the phone, and scanned
    let o = run("y\n", &[Path::new("my files")]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(calls.contains("--apply"), "{calls}\n{text}");
    assert!(
        calls.contains("android: filia-sandbox-android-t2.tar tone.mp3"),
        "{calls}\n{text}"
    );
    assert!(home.join("android-samples/tone.mp3").is_file(), "{text}");
    let results = || std::fs::read_dir(kit.join("results")).unwrap().count();
    assert_eq!(results(), 1, "{text}");
    // the second time nothing is installed again (a scan may activate the phone: --activate)
    run("", &[&pics]);
    let again = std::fs::read_to_string(&log).unwrap();
    assert_eq!(calls.matches("android: filia-sandbox").count(), 1);
    assert_eq!(
        again.matches("android: filia-sandbox").count(),
        1,
        "{again}\n{text}"
    );

    // a damaged file: nothing is installed
    std::fs::remove_file(kit.join(".installed")).unwrap();
    std::fs::write(kit.join("filia.toml"), b"version = 1\n").unwrap();
    let o = run("y\n", &[]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("damaged"));
    let last = std::fs::read_to_string(&log).unwrap();
    assert_eq!(last.matches("android: filia-sandbox").count(), 1, "{last}");
}

fn is_root() -> bool {
    let o = Command::new("id").arg("-u").output().unwrap();
    o.stdout.trim_ascii() == b"0"
}
