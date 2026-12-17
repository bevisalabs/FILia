//! Parallel inspection: every thread setting finds exactly what a single
//! thread finds, in the same order.

use filia_core::{NoProgress, ScanOptions};
use filia_inspect::{Hit, Parallelism, Ruleset, Scope, inspect_files, inspect_report_with};
use filia_testkit::Tree;
use std::path::PathBuf;

const DJVU: &[u8] = b"AT&TFORM\0\0\x01\0DJVUINFO\0\0\0\x0a\0\x01\0\x01\x18\0\x2c\x01\x16\x01ANTa\0\0\0\x20(metadata \"\\c${system('id')};\")";

fn jpeg(seed: u32, tail: &[u8]) -> Vec<u8> {
    let mut v = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x02\x00\x00\x01\x00\x01\x00\x00\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00".to_vec();
    v.extend((0..3000u32).map(|i| ((i * 7 + seed) % 250) as u8));
    v.extend_from_slice(b"\xff\xd9");
    v.extend_from_slice(tail);
    v
}

/// More files than one batch of [`filia_inspect::BATCH`], mixing clean files,
/// disguised formats, appended scripts and tricky names.
fn corpus() -> (Tree, Vec<PathBuf>) {
    let t = Tree::new();
    for i in 0..(filia_inspect::BATCH as u32 * 2 + 37) {
        let _ = match i % 7 {
            0 => t.write(format!("p/{i:04}.jpg"), DJVU),
            1 => t.write(
                format!("p/{i:04}.jpg"),
                &jpeg(i, b"<?php system($_GET['c']); ?>"),
            ),
            2 => t.write(format!("p/{i:04} $(curl x).jpg"), &jpeg(i, b"")),
            3 => t.write(format!("d/{i:04}.pdf\u{202e}gpj.exe"), b"MZ"),
            4 => t.write(format!("d/{i:04}.txt"), b"plain"),
            5 => t.write(format!("p/{i:04}.png"), &jpeg(i, b"#!/bin/sh\nrm -rf /\n")),
            _ => t.write(format!("p/{i:04}.jpg"), &jpeg(i, b"")),
        };
    }
    let mut files: Vec<PathBuf> = walk(t.root());
    files.sort();
    (t, files)
}

fn walk(d: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

type Found = Vec<(PathBuf, Vec<(usize, Option<u64>, String)>)>;

fn run(files: &[PathBuf], rules: &Ruleset, scope: Scope, par: Parallelism) -> Found {
    let mut out = Vec::new();
    inspect_files(files, rules, scope, par, |p, r| {
        assert_ne!(r.coverage.level, filia_core::CoverageLevel::None, "{p:?}");
        let hits: Vec<Hit> = r.hits;
        out.push((
            p.to_path_buf(),
            hits.into_iter()
                .map(|h| (h.rule, h.offset, h.detail))
                .collect(),
        ));
    })
    .unwrap();
    out
}

#[test]
fn every_thread_setting_finds_the_same_in_the_same_order() {
    let (_t, files) = corpus();
    let rules = Ruleset::bundled();
    for scope in [Scope::Media, Scope::Content, Scope::All] {
        // the reference: one file after the other, the rules one after the other
        let reference: Found = files
            .iter()
            .map(|p| {
                let (_, hits) = match scope {
                    Scope::All => filia_inspect::inspect_path(p, &rules).unwrap(),
                    Scope::Media => filia_inspect::inspect_file(p, &rules).unwrap(),
                    Scope::Content if scope.reads(p) => {
                        filia_inspect::inspect_path(p, &rules).unwrap()
                    }
                    Scope::Content => filia_inspect::inspect_name(p, &rules),
                };
                (
                    p.clone(),
                    hits.into_iter()
                        .map(|h| (h.rule, h.offset, h.detail))
                        .collect(),
                )
            })
            .collect();
        assert!(
            reference.iter().filter(|(_, h)| !h.is_empty()).count() > 300,
            "the corpus has findings to compare"
        );
        for threads in [1, 2, 3, 8, 32] {
            for split_rules in [false, true] {
                let par = Parallelism {
                    threads: Some(threads),
                    split_rules,
                };
                assert!(
                    run(&files, &rules, scope, par) == reference,
                    "{scope:?} {par:?} differs from one thread"
                );
            }
        }
    }
}

#[test]
fn a_report_gets_the_same_findings_with_any_thread_setting() {
    let (t, _) = corpus();
    let rules = Ruleset::bundled();
    let scan = filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    let findings = |par| {
        let mut r = scan.clone();
        inspect_report_with(&mut r, &rules, None, &NoProgress, par).unwrap();
        let i = r.inspection.unwrap();
        assert_eq!(i.inspected as usize, r.files.len());
        i.findings
            .into_iter()
            .map(|f| (f.file, f.rule, f.offset, f.detail))
            .collect::<Vec<_>>()
    };
    let one = findings(Parallelism {
        threads: Some(1),
        split_rules: false,
    });
    assert!(!one.is_empty());
    for par in [
        Parallelism::default(),
        Parallelism {
            threads: Some(16),
            split_rules: true,
        },
    ] {
        assert!(findings(par) == one, "{par:?}");
    }
}

#[test]
fn the_ruleset_can_be_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Ruleset>();
    shared::<filia_inspect::Analysis>();
}
