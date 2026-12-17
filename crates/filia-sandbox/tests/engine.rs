//! Runs real containers. Skipped (with a note) when no engine or no image is
//! there: build it with `filia sandbox build` to run these. CI builds the
//! image and runs them with `FILIA_SANDBOX_TESTS=require`.
#![cfg(target_os = "linux")]

use filia_sandbox::{Engine, Options, Tool, tar};
use std::time::Duration;

/// With `FILIA_SANDBOX_TESTS=require` (set in CI, where the image is built
/// first), a missing engine or image fails the tests instead of skipping.
fn ready() -> Option<Options> {
    let require = std::env::var("FILIA_SANDBOX_TESTS").is_ok_and(|v| v == "require");
    let Some(mut e) = Engine::find(None) else {
        assert!(!require, "no container engine");
        eprintln!("skipped: no container engine");
        return None;
    };
    let s = filia_sandbox::check(Some(&e));
    if !s.ready() {
        assert!(!require, "sandbox not ready: {s:?}");
        eprintln!("skipped: the sandbox image is missing (filia sandbox build)");
        return None;
    }
    // e.g. io.containerd.kata.v2 on the analysis machine
    e.runtime = std::env::var("FILIA_SANDBOX_RUNTIME").ok();
    let mut o = Options::new(e);
    o.timeout = Duration::from_secs(60);
    Some(o)
}

fn signals(r: &filia_sandbox::Report) -> Vec<&str> {
    r.findings.iter().map(|f| f.signal.as_str()).collect()
}

#[test]
fn harmless_tar_is_quiet() {
    let Some(opts) = ready() else { return };
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("a.tar");
    let mut bytes = Vec::new();
    tar::write_one(&mut bytes, "hello.txt", 5, 1000, &mut &b"hello"[..]).unwrap();
    std::fs::write(&p, bytes).unwrap();
    let r = filia_sandbox::open(&p, &opts).unwrap();
    assert_eq!(r.kind, "tar");
    // bsdtar and 7z, and the extracted file opened once more ("contents")
    assert_eq!(r.runs.len(), 3, "{:?}", r.runs);
    assert!(
        r.runs
            .iter()
            .all(|x| x.syscalls > 0 && (x.extracted == 1 || x.tool == "contents")),
        "{:?}",
        r.runs
    );
    assert!(r.runs.iter().any(|x| x.tool == "contents"));
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn hostile_program_is_reported() {
    let Some(mut opts) = ready() else { return };
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.bin");
    std::fs::write(&p, b"data").unwrap();
    opts.tools = vec![Tool::custom(&[
        "sh".into(),
        "-c".into(),
        "cp {in} copy; echo x >> /home/sandbox/.bashrc; echo y > /etc/x; \
         ln -s /home/sandbox/.ssh keys; getent hosts example.com; kill -SEGV $$"
            .into(),
    ])];
    let r = filia_sandbox::open(&p, &opts).unwrap();
    let s = signals(&r);
    for want in [
        "sandbox:canary",
        "sandbox:write-attempt",
        "sandbox:link-out",
        "sandbox:exec",
        "sandbox:net",
        "sandbox:crash",
    ] {
        assert!(s.contains(&want), "{want} missing: {:#?}", r.findings);
    }
    assert_eq!(r.runs[0].extracted, 2, "{:?}", r.runs[0]);
}

#[test]
fn time_limit_stops_the_run() {
    let Some(mut opts) = ready() else { return };
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.bin");
    std::fs::write(&p, b"data").unwrap();
    opts.timeout = Duration::from_secs(2);
    opts.tools = vec![Tool::custom(&[
        "sh".into(),
        "-c".into(),
        "sleep 30 # {in}".into(),
    ])];
    let r = filia_sandbox::open(&p, &opts).unwrap();
    assert!(r.runs[0].timed_out);
    assert!(signals(&r).contains(&"sandbox:timeout"), "{:?}", r.findings);
}

#[test]
fn disk_limit_stops_the_run() {
    let Some(mut opts) = ready() else { return };
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.bin");
    std::fs::write(&p, b"data").unwrap();
    opts.disk = Some(20 << 20);
    opts.tools = vec![Tool::custom(&[
        "sh".into(),
        "-c".into(),
        "head -c 100000000 /dev/zero > big; sleep 30 # {in}".into(),
    ])];
    let r = filia_sandbox::open(&p, &opts).unwrap();
    assert!(r.runs[0].disk_limit, "{:?}", r.runs[0]);
    assert!(!r.runs[0].timed_out);
    assert!(
        signals(&r).contains(&"sandbox:disk-limit"),
        "{:?}",
        r.findings
    );
}

#[test]
fn pool_runs_files_in_parallel() {
    let Some(opts) = ready() else { return };
    let dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for i in 0..4 {
        let p = dir.path().join(format!("{i}.tar"));
        let mut bytes = Vec::new();
        tar::write_one(&mut bytes, "a.txt", 1, 1000, &mut &b"x"[..]).unwrap();
        std::fs::write(&p, bytes).unwrap();
        paths.push(p);
    }
    paths.push(dir.path().join("gone.tar"));
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let out = filia_sandbox::pool::run_all(&paths, &opts, 2, &|_| {
        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    });
    assert_eq!(out.len(), 5);
    assert_eq!(seen.into_inner(), 5);
    for o in &out[..4] {
        let r = o.report.as_ref().expect("a report");
        assert_eq!(r.runs.len(), 3, "{:?}", o.errors);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }
    assert!(out[4].report.is_none() && !out[4].errors.is_empty());
}

#[test]
fn files_inside_an_archive_are_opened_too() {
    let Some(opts) = ready() else { return };
    let dir = tempfile::tempdir().unwrap();
    // a tar with a symlink out of the folder, inside a tar
    let mut inner = Vec::new();
    let mut h = tar::header("evil", 0, 1000, 0).unwrap();
    h[156] = b'2';
    h[157..157 + 21].copy_from_slice(b"/home/sandbox/.bashrc");
    let sum: u32 = h
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(*b)
            }
        })
        .sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    inner.extend_from_slice(&h);
    inner.extend_from_slice(&[0u8; 1024]);
    let mut outer = Vec::new();
    tar::write_one(
        &mut outer,
        "inner.tar",
        inner.len() as u64,
        1000,
        &mut &inner[..],
    )
    .unwrap();
    let p = dir.path().join("outer.tar");
    std::fs::write(&p, outer).unwrap();
    let mut o = opts.clone();
    o.tools = vec![
        filia_sandbox::tools::all()
            .into_iter()
            .find(|t| t.name == "bsdtar")
            .unwrap(),
    ];
    let r = filia_sandbox::open(&p, &o).unwrap();
    assert!(
        r.findings
            .iter()
            .any(|f| f.signal == "sandbox:link-out" && f.tool == "contents"),
        "{:?}",
        r.findings
    );
}
