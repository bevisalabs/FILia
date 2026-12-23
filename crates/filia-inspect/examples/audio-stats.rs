//! Calibration of the static audio checks on a folder of clean audio files.
//!
//! ```sh
//! cargo run --release -p filia-inspect --example audio-stats -- ~/clean-audio > stats.tsv
//! ```
//!
//! Prints one line per file (tab-separated): the detected type, the counts
//! the provisional thresholds of FM-140, FM-142 and FM-143 decide on
//! (`formats::pcm::Thresholds`), and the rules that fired. On standard error
//! it prints how many files each rule fired on. The gate (FILia
//! reports, "Hidden audio signatures static checks" §7): 0 hits on ≥ 30,000
//! clean files before a rule goes above info. Read-only; nothing is written.

use filia_inspect::source::FileBytes;
use filia_inspect::{Ruleset, analyze};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => files(&p, out),
            Ok(t) if t.is_file() => out.push(p),
            _ => {}
        }
    }
}

fn main() {
    let Some(root) = std::env::args_os().nth(1) else {
        eprintln!("usage: audio-stats FOLDER");
        std::process::exit(2);
    };
    let rules = Ruleset::bundled();
    let mut all = Vec::new();
    files(Path::new(&root), &mut all);
    all.sort();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut audio = 0u64;
    println!(
        "file\ttype\tbytes\tdata_bytes\tbase64_share\thigh_entropy\tsamples\tlow_quiet_share\tlow_odd_share\trun01_samples\trun01_ones_share\tdeepsound\trules\tsignals"
    );
    for p in all {
        let Ok(mut src) = FileBytes::open(&p) else {
            continue;
        };
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Ok((a, members)) = analyze(&mut src, &name) else {
            continue;
        };
        let Some(t) = a.detected else { continue };
        if filia_inspect::detect::class_of(t) != filia_inspect::detect::Class::Audio {
            continue;
        }
        audio += 1;
        let mut hits = rules.evaluate(&a);
        for m in &members {
            hits.extend(rules.evaluate(&m.analysis));
        }
        let mut ids: Vec<String> = hits
            .iter()
            .map(|h| rules.rules[h.rule].info.id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        for id in &ids {
            *counts.entry(id.clone()).or_default() += 1;
        }
        let sigs: Vec<String> = a.signals.iter().map(|s| s.id.clone()).collect();
        let share = |n: u64, d: u64| if d == 0 { 0.0 } else { n as f64 / d as f64 };
        let s = a.pcm.clone().unwrap_or_default();
        println!(
            "{}\t{t}\t{}\t{}\t{:.5}\t{:.4}\t{}\t{:.5}\t{:.5}\t{}\t{:.3}\t{}\t{}\t{}",
            filia_inspect::visible(&p.display().to_string()),
            a.size,
            s.bytes,
            share(s.base64, s.bytes),
            s.high_entropy,
            s.samples,
            share(s.low_quiet, s.samples),
            share(s.low_odd, s.low_quiet),
            s.run01,
            share(s.run01_ones, s.run01),
            s.deepsound
                .map_or("-".into(), |(o, m, e)| format!("{o}/{m}/{e}")),
            ids.join(","),
            sigs.join(","),
        );
    }
    eprintln!("{audio} audio files");
    for (id, n) in counts {
        eprintln!("{id}\t{n}");
    }
}
