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
