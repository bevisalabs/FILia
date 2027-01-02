//! A result whose phone phase runs, for the page's test (ui/e2e/android.spec.ts):
//!
//! * `android_fixture make SRC.filia OUT.filia`: SRC's files with phase 5 done for the rest and
//!   the phone `running` on its first three files (all pending);
//! * `android_fixture step OUT.filia`: the phone finishes the next pending file: its FM-114
//!   finding and state are added in place, as the background worker does
//!   ([`filia_store::update_sandbox`]); after the last one the phase is `done`.
#![forbid(unsafe_code)]

use filia_core::{AndroidPhase, Finding, RuleInfo, SandboxFile, SandboxPhase, Severity};
use std::path::Path;

fn phone_finding(rule: &str, detail: &str) -> bool {
    rule.starts_with("FM-1") && detail.starts_with("sandbox (android)")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["make", src, out] => make(Path::new(src), Path::new(out)),
        ["step", out] => step(Path::new(out)),
        _ => {
            eprintln!("usage: android_fixture make SRC.filia OUT.filia | step OUT.filia");
            std::process::exit(2);
        }
    }
}

fn make(src: &Path, out: &Path) {
    let mut r = filia_store::Store::open(src)
        .unwrap()
        .load_report()
        .unwrap();
    let files: Vec<usize> = r
        .files
        .iter()
        .filter(|f| f.size > 0)
        .take(3)
        .map(|f| f.id)
        .collect();
    r.sandbox = Some(SandboxPhase {
        select: "in-scope".into(),
        selection: "in-scope: every archive, PDF and media file".into(),
        status: "done".into(),
        message: "Opened 3 of 3 files with the VM sandbox: 0 findings.".into(),
        matched: files.len() as u64,
        files: files
            .iter()
            .map(|&file| SandboxFile {
                file,
                reason: "in scope".into(),
                outcome: "opened".into(),
                runs: Vec::new(),
                artifacts: Vec::new(),
                android: filia_core::ANDROID_PENDING.into(),
            })
            .collect(),
        android: Some(AndroidPhase {
            status: "running".into(),
            message: "The phone opens 3 files, one at a time, the files with findings first."
                .into(),
            total: files.len() as u64,
            done: 0,
            ..Default::default()
        }),
    });
    let _ = std::fs::remove_file(out);
    filia_store::write_report(&r, out).unwrap();
    println!("{}", out.display());
}

fn step(out: &Path) {
    let r = filia_store::Store::open(out)
        .unwrap()
        .load_report()
        .unwrap();
    let mut p = r.sandbox.unwrap();
    let Some(i) = p
        .files
        .iter()
        .position(|f| f.android == filia_core::ANDROID_PENDING)
    else {
        return;
    };
    let file = p.files[i].file;
    p.files[i].android = filia_core::ANDROID_DONE.into();
    p.recount_android();
    if p.android_pending() == 0 {
        let a = p.android.as_mut().unwrap();
        a.status = "done".into();
        a.message = format!("The phone opened {} files.", a.total);
    }
    let f = vec![Finding {
        file,
        rule: "FM-114".into(),
        severity: Severity::Low,
        detail: "sandbox (android): the phone's viewer behaved unlike with harmless files".into(),
        offset: None,
        evidence: None,
    }];
    let rule = RuleInfo {
        id: "FM-114".into(),
        severity: Severity::Low,
        title: "Android deviation".into(),
        description: "The phone reacted unlike with harmless files of the type.".into(),
        references: Vec::new(),
        ruleset: "filia-sandbox@fixture".into(),
    };
    filia_store::update_sandbox(
        out,
        &filia_store::SandboxUpdate {
            phase: &p,
            files: &[file],
            findings: &f,
            rules: std::slice::from_ref(&rule),
        },
        &phone_finding,
    )
    .unwrap();
}
