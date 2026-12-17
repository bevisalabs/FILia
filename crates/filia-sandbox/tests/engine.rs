//! Runs real containers. Skipped (with a note) when no engine or no image is
//! there: build it with `filia sandbox build` to run these.

use filia_sandbox::{Engine, Options, Tool, tar};
use std::time::Duration;

fn ready() -> Option<Options> {
    let e = Engine::find(None)?;
    if !filia_sandbox::check(Some(&e)).ready() {
        eprintln!("skipped: the sandbox image is missing (filia sandbox build)");
        return None;
    }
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
    assert_eq!(r.runs.len(), 2, "{:?}", r.runs);
    assert!(
        r.runs.iter().all(|x| x.extracted == 1 && x.syscalls > 0),
        "{:?}",
        r.runs
    );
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
