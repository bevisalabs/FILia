//! The VM sandbox end to end (`[sandbox] engine = "vm"`): real KVM runs through
//! `filia_sandbox::vm`, with the scripts of this source tree and an installed Linux
//! sub-bundle. Opt-in: `FILIA_VM_TESTS=1` on an analysis host (TESTING.md part C, "VM
//! sandbox through filia"); `FILIA_VM_VERSION` names the installed image (default: the
//! newest). Elsewhere every test returns at once.
//!
//! Linux only, like the sandbox itself (AGENTS rule 9).
#![cfg(target_os = "linux")]

use filia_sandbox::vm::{self, VmOptions};
use filia_sandbox::{Report, bundles};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn options(tools: &[&str], baseline: Option<&Path>) -> Option<VmOptions> {
    if std::env::var("FILIA_VM_TESTS").is_err() {
        eprintln!("FILIA_VM_TESTS not set: skipped");
        return None;
    }
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap()).join(".local/share"))
        .join("filia");
    let inst = bundles::installed(&data, Path::new("/run/filia-vb"));
    let want = std::env::var("FILIA_VM_VERSION").ok();
    let linux = inst
        .into_iter()
        .filter(|i| i.guest == "linux")
        .find(|i| want.as_deref().is_none_or(|v| i.version == v))
        .expect("an installed Linux sub-bundle (FILIA_VM_VERSION)");
    Some(VmOptions {
        scripts: PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        data,
        linux,
        android: None,
        ram: "/run/filia-vb".into(),
        timeout: Duration::from_secs(120),
        tools: tools.iter().map(|t| t.to_string()).collect(),
        parallel: 2,
        mem_mib: None,
        baseline: baseline.map(Path::to_path_buf),
        android_problem: None,
        analyses: Vec::new(),
        models: None,
        android_short_quiet: false,
        warmup: vm::Warmup::default(),
        phones: 0,
        android_only: false,
    })
}

fn sample(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn rules(r: &Report) -> Vec<&str> {
    r.findings.iter().map(|f| f.rule.as_str()).collect()
}

#[test]
fn fsprobe_changes_the_canaries() {
    let t = tempfile::tempdir().unwrap();
    // a baseline that explains nothing: every item of the test program is classified
    let bl = t.path().join("baseline");
    std::fs::create_dir(&bl).unwrap();
    std::fs::write(bl.join("fsprobe-bin.items"), "nothing\n").unwrap();
    let Some(o) = options(&["fsprobe"], Some(&bl)) else {
        return;
    };
    let f = sample(t.path(), "probe.bin", b"fsprobe\n");
    let r = vm::open(&f, &o).unwrap();
    let got = rules(&r);
    // the canary (.bashrc) changed and .profile deleted, a link to /etc/shadow, /etc/shadow
    // opened (seen by the sensor and on the scratch disk)
    for want in ["FM-100", "FM-103", "FM-112"] {
        assert!(got.contains(&want), "{want}: {got:?} {:#?}", r.findings);
    }
    assert_eq!(r.runs.len(), 1);
    assert_eq!(r.engine, "vm");
}

#[test]
fn netprobe_uses_the_network() {
    let t = tempfile::tempdir().unwrap();
    let bl = t.path().join("baseline");
    std::fs::create_dir(&bl).unwrap();
    std::fs::write(bl.join("netprobe-bin.items"), "nothing\n").unwrap();
    let Some(o) = options(&["netprobe"], Some(&bl)) else {
        return;
    };
    let f = sample(t.path(), "probe.bin", b"netprobe\n");
    let r = vm::open(&f, &o).unwrap();
    let net = r.findings.iter().find(|f| f.rule == "FM-105");
    assert!(net.is_some(), "{:#?}", r.findings);
    assert!(
        net.unwrap().evidence.iter().any(|e| e.starts_with("net-")),
        "{:#?}",
        net
    );
}

/// A tar with one harmless member.
fn small_tar() -> Vec<u8> {
    let mut tar = Vec::new();
    let mut h = [0u8; 512];
    h[..5].copy_from_slice(b"a.txt");
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0001750");
    h[116..123].copy_from_slice(b"0001750");
    h[124..135].copy_from_slice(b"00000000004");
    h[136..147].copy_from_slice(b"14724543272");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    tar.extend_from_slice(&h);
    let mut data = [0u8; 512];
    data[..4].copy_from_slice(b"hi!\n");
    tar.extend_from_slice(&data);
    tar.extend_from_slice(&[0u8; 1024]);
    tar
}

#[test]
fn a_read_only_sample_is_opened() {
    use std::os::unix::fs::PermissionsExt;
    let Some(o) = options(&["bsdtar"], None) else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    // evidence is often 0444; the padded copy must be writable for the run's own script
    let f = sample(t.path(), "evidence.tar", &small_tar());
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
    let r = vm::open(&f, &o).unwrap();
    assert_eq!(r.runs.len(), 1, "{r:#?}");
    assert!(!rules(&r).contains(&"FM-108"), "{:#?}", r.findings);
    let mode = std::fs::metadata(&f).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o444, "the sample itself is unchanged");
}

#[test]
fn a_hostile_name_reaches_no_shell() {
    let Some(o) = options(&["bsdtar"], None) else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    // the name would run commands in any shell that saw it
    let tar = small_tar();
    let name = "x; touch PWNED $(touch PWNED2) `touch PWNED3`.tar";
    let f = sample(t.path(), name, &tar);
    let r = vm::open(&f, &o).unwrap();
    assert_eq!(r.runs.len(), 1, "{:#?}", r);
    for p in ["PWNED", "PWNED2", "PWNED3"] {
        assert!(!t.path().join(p).exists());
        assert!(!Path::new(p).exists());
    }
}
