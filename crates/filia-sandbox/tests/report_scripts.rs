//! The reports that turn a VM run into items (`vm/trace-report.sh`, `vm/scratch-report.sh`): names
//! that programs make up at random must come out the same in every run, or they never match the
//! baseline and a harmless file gets a false HIGH (2 Jan 2027: every HEIC photo); what a name
//! rule must not hide has to stay visible. `trace-report.sh` runs here without the parser jail
//! (a stand-in `jail.sh`), so this needs only `sh` and awk; it runs under every awk found here
//! (mawk, the default on Debian, gawk, busybox awk, the one true awk), as analysis hosts differ
//! (2 Jan 2027: mawk got `{8,}` in a pattern wrong). `FILIA_REQUIRE_AWKS="mawk gawk"` makes a
//! missing one a failure (CI). `scratch-report.sh` needs the jail (bubblewrap) and e2fsprogs:
//! skipped where they are missing.
#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn vm(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vm").join(name)
}

fn sh_ok(cmd: &str) -> bool {
    let ok = Command::new("sh")
        .args(["-c", cmd])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("skipped: `{cmd}` fails here");
    }
    ok
}

/// The awks to run the reports under: each one found as a directory with `awk` in it, to put
/// first in PATH. The system's `awk` always; mawk, gawk, busybox awk and the one true awk
/// (`nawk`, Debian: `original-awk`) where installed.
fn awks() -> Vec<(String, tempfile::TempDir)> {
    let required = std::env::var("FILIA_REQUIRE_AWKS").unwrap_or_default();
    let mut out = Vec::new();
    for (name, cmd) in [
        ("awk", "awk"),
        ("mawk", "mawk"),
        ("gawk", "gawk"),
        ("busybox", "busybox awk"),
        ("nawk", "nawk"),
        ("original-awk", "original-awk"),
    ] {
        if !sh_ok(&format!("echo a | {cmd} '{{print}}' >/dev/null")) {
            assert!(
                !required.split_whitespace().any(|r| r == name),
                "{name} is required (FILIA_REQUIRE_AWKS) but missing"
            );
            continue;
        }
        // the program by its full path: the shim is itself "awk", first in PATH
        let (prog, args) = cmd.split_once(' ').unwrap_or((cmd, ""));
        let o = Command::new("sh")
            .args(["-c", "command -v \"$1\"", "which", prog])
            .output()
            .unwrap();
        let full = String::from_utf8(o.stdout).unwrap().trim().to_string();
        assert!(full.starts_with('/'), "{name}: {full:?}");
        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("awk");
        fs::write(&shim, format!("#!/bin/sh\nexec {full} {args} \"$@\"\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        out.push((name.to_string(), dir));
    }
    out
}

/// The items of sensor lines (`PID UID COMM EVENT DETAILS`; number and time are added), with
/// the awk in `awk_dir`.
fn trace_items(awk_dir: &Path, events: &[String]) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    fs::copy(vm("trace-report.sh"), d.join("trace-report.sh")).unwrap();
    fs::write(d.join("jail.sh"), "in_jail() { true; }\n").unwrap();
    let mut log = String::from("FILIA-SENSOR ready\n");
    for (i, e) in events.iter().enumerate() {
        log += &format!("{} {} {e}\n", i + 1, 1000 + i);
    }
    log += "FILIA-SENSOR end received=1 missing=0 lost=0 unreadable=0 untracked=0 write_errors=0\n";
    fs::write(d.join("trace.log"), log).unwrap();
    let path = format!(
        "{}:{}",
        awk_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let o = Command::new("sh")
        .arg(d.join("trace-report.sh"))
        .args([d.join("trace.log"), d.join("items")])
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    fs::read_to_string(d.join("items"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// What one run's programs leave, with the random parts `r` (the viewers' link, Chromium's and
/// Firefox's download names, gwenview's socket, an open file's number, a process id).
fn run(r: [&str; 6]) -> Vec<String> {
    let [link, chromium, firefox, kde, fd, pid] = r;
    let d = "/home/sandbox/Downloads";
    [
        format!("open 0x241 {d}/.org.chromium.Chromium.{chromium} ret=5"),
        format!("rename {d}/filia-open.{link}.heic.crdownload -> x ret=0"),
        format!("open 0x241 {d}/filia-open.{link}.heic ret=5"),
        format!("open 0x241 {d}/{firefox}.heif.part ret=5"),
        format!("unlink {d}/{firefox}.heif ret=0"),
        format!("connect unix /tmp/xdg-run/gwenview{kde} ret=0"),
        format!("open 0x241 /tmp/x.{link} ret=5"),
        format!("symlink /tmp/chromium-profile/SingletonLock -> archlinux-{pid} ret=0"),
        format!("hardlink /home/sandbox/.local/share/recently.xbel -> /proc/self/fd/{fd} ret=0"),
    ]
    .iter()
    .map(|e| format!("300 1000 prog {e}"))
    .chain([format!(
        "300 1000 TaskCon~ller\\x20#{} mmap-anon-exec ret=0",
        &fd[..1]
    )])
    .collect()
}

#[test]
fn random_names_come_out_the_same_in_every_run() {
    let mut first: Option<(String, Vec<String>)> = None;
    for (name, dir) in awks() {
        let items = |r| trace_items(dir.path(), &run(r));
        // names seen on the analysis host, and ones with digits and hex inside
        let a = items(["TmvAV9", "DErj4C", "_8OuFd6h", "hjIPW", "22", "303"]);
        let b = items(["a12345", "c9qIzU", "-BxYcnQQ", "gthpeq", "9", "2441"]);
        let c = items(["abcdef", "012345", "deadbeef", "AAAAA", "104", "7"]);
        assert_eq!(a, b, "{name}");
        assert_eq!(a, c, "{name}");
        for want in [
            "open-write /home/sandbox/Downloads/X.heif.part",
            "open-write /home/sandbox/Downloads/filia-open.X.heic",
            "open-write /home/sandbox/Downloads/.org.chromium.Chromium.X",
            "net-connect unix /tmp/xdg-run/gwenviewX",
            "link /home/sandbox/.local/share/recently.xbel -> /proc/self/fd/#",
            "link /tmp/chromium-X/SX -> archlinux-#",
            "exec-memory TaskCon~ller\\x20#",
        ] {
            assert!(a.iter().any(|i| i == want), "{name}: {want} not in {a:#?}");
        }
        // and every awk gives the same items
        match &first {
            None => first = Some((name, a)),
            Some((n0, a0)) => assert_eq!(a0, &a, "{n0} and {name} differ"),
        }
    }
}

#[test]
fn a_name_rule_hides_no_other_name() {
    for (name, dir) in awks() {
        a_name_rule_hides_no_other_name_in(&name, dir.path());
    }
}

fn a_name_rule_hides_no_other_name_in(name: &str, awk_dir: &Path) {
    let d = "/home/sandbox/Downloads";
    let ev = |e: String| format!("300 1000 prog {e} ret=0");
    let items = trace_items(
        awk_dir,
        &[
            ev(format!("open 0x241 {d}/payload1.desktop")),
            ev(format!("open 0x241 {d}/invoice.heif")),
            ev(format!("open 0x241 {d}/sub/_8OuFd6h.heif")),
            ev("open 0x241 /home/sandbox/Documents/_8OuFd6h.heif".into()),
            ev("open 0x241 /home/sandbox/.ssh/_8OuFd6h.heif".into()),
            ev("open 0x241 /home/sandbox/.bashrc".into()),
            ev("connect unix /tmp/xdg-run/otherhjIPW.sock".into()),
            ev("connect inet 239.255.255.250:1900".into()),
            ev("open 0x241 /tmp/4f1c2a9e-0b7d-4e21-9c3a-5d6e7f809aab/deadbeefcafe.bin".into()),
        ],
    );
    for want in [
        // another kind of file than the one opened stays another item
        "open-write /home/sandbox/Downloads/X.desktop",
        "open-write /home/sandbox/Downloads/invoice.heif",
        "open-write /home/sandbox/Downloads/sub/_8OuFd6h.heif",
        "open-write /home/sandbox/Documents/_8OuFd6h.heif",
        "open-sensitive /home/sandbox/.ssh/_8OuFd6h.heif",
        "open-write /home/sandbox/.bashrc",
        "net-connect 239.255.255.250:1900",
        // uuid and hex (the rules a random name must not cut into pieces)
        "open-write /tmp/#uuid/#hex.bin",
    ] {
        assert!(
            items.iter().any(|i| i == want),
            "{name}: {want} not in {items:#?}"
        );
    }
    assert!(
        !items.iter().any(|i| i.contains("gwenview")),
        "{name}: {items:#?}"
    );
}

#[test]
fn both_reports_know_the_same_random_names() {
    let rules = |f: &str| {
        let s = fs::read_to_string(vm(f)).unwrap();
        let a = s.find("  function made_up(p)").expect("made_up");
        let n = s[a..].find("\n  }\n").unwrap();
        // and the patterns it uses (set in BEGIN, as strings: no intervals, see there)
        let p = s.find("  function rep(s, n").expect("rep");
        let m = s[p..].find("\n  BEGIN { patterns() }\n").expect("patterns");
        format!("{}{}", &s[p..p + m], &s[a..a + n])
    };
    assert_eq!(rules("trace-report.sh"), rules("scratch-report.sh"));
}

#[test]
fn the_scratch_disk_report_names_them_alike() {
    const JAIL: &str = "bwrap --unshare-all --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --symlink usr/bin /sbin --dev /dev --proc /proc --clearenv --setenv PATH /usr/bin";
    if !sh_ok("PATH=$PATH:/usr/sbin:/sbin; command -v mkfs.ext4 && command -v python3")
        || !sh_ok(&format!("{JAIL} /bin/true"))
    {
        return;
    }
    // what the report needs, seen from inside the jail (/usr only: on Debian and Ubuntu awk is a
    // link through /etc and debugfs is in /usr/sbin, so neither is there)
    let tools = sh_ok(&format!(
        "{JAIL} /bin/sh -c 'command -v debugfs && echo a | awk \"/^a/ {{f = 1}} END {{exit !f}}\"'"
    ));
    let items = |link: &str, firefox: &str, fd: &str, pid: &str| {
        let dir = tempfile::tempdir().unwrap();
        let u = dir.path().join("root/upper");
        for p in [
            format!("home/sandbox/Downloads/filia-open.{link}.heic"),
            format!("home/sandbox/Downloads/{firefox}.heif.part"),
            format!("tmp/x.{link}"),
            "sandbox/in/input.heic".into(),
        ] {
            let p = u.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"x").unwrap();
        }
        let ln = |t: String, n: &str| std::os::unix::fs::symlink(t, u.join("tmp").join(n)).unwrap();
        ln(format!("archlinux-{pid}"), "SingletonLock");
        ln(format!("/proc/self/fd/{fd}"), "fd");
        ln(
            format!("/tmp/org.chromium.Chromium.{link}/SingletonSocket"),
            "SingletonSocket",
        );
        let img = dir.path().join("s.ext4");
        let o = Command::new("sh")
            .args([
                "-c",
                "PATH=$PATH:/usr/sbin:/sbin; mkfs.ext4 -q -F -d \"$1\" \"$2\" 8M",
                "mk",
            ])
            .args([dir.path().join("root"), img.clone()])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let out = dir.path().join("items");
        let o = Command::new("sh")
            .arg(vm("scratch-report.sh"))
            .args([img.as_os_str(), out.as_os_str(), "heic".as_ref()])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        fs::read_to_string(out).unwrap()
    };
    let a = items("TmvAV9", "_8OuFd6h", "22", "303");
    if !tools {
        // without them nothing was inspected: that must be said, never an empty list
        assert!(a.contains("scratch-unreadable"), "{a:?}");
        return;
    }
    assert_eq!(a, items("a12345", "deadbeef", "104", "7"));
    assert!(!a.contains("scratch-unreadable"), "{a}");
    assert!(
        a.contains("fs-home home/sandbox/Downloads/X.heif.part\n"),
        "{a}"
    );
}

/// The phone's readers: only trace lines with a file name (a mapping without a file has none).
#[test]
fn a_mapping_without_a_file_is_no_reader() {
    let s = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("android-spike/tools/android-analyze.sh"),
    )
    .unwrap();
    let a = s.find("  awk '/ name=").expect("the readers' awk") + 7;
    let prog = &s[a..a + s[a..].find("' $T/trace").unwrap()];
    let dir = tempfile::tempdir().unwrap();
    let trace = dir.path().join("trace");
    fs::write(
        &trace,
        "  binder:763_2-819     (    763) [002] .....   177.1: rd: (vfs_read+0x4/0x850) name=\"sample.flac\"\n\
         servicemanager-399     (    399) [002] .....   177.3: mm: (do_mmap+0x4/0x850) name=(fault)\n\
         wc-3816     (   3816) [000] .....   177.4: mm: (do_mmap+0x4/0x850) name=(fault)\n",
    )
    .unwrap();
    let o = Command::new("awk").arg(prog).arg(&trace).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), "1 763\n");
}
