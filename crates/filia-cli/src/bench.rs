//! `filia bench`: times the inspection of the given files with
//! several thread settings, checks that every setting finds the same, and
//! recommends the fastest for this machine.

use anyhow::{Context, Result, bail};
use filia_inspect::{Parallelism, Ruleset, Scope};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// A setting within this share of the fastest counts as just as fast; the
/// recommendation then takes the one with fewer threads.
const SAME_SPEED: f64 = 0.05;

/// Thread counts worth trying: powers of two up to twice the CPUs (more threads
/// than CPUs can hide waiting for the disk), and the CPU count itself.
pub fn thread_counts(cpus: usize) -> Vec<usize> {
    let cpus = cpus.max(1);
    let mut v: Vec<usize> = std::iter::successors(Some(1usize), |n| n.checked_mul(2))
        .take_while(|&n| n <= cpus * 2)
        .collect();
    v.push(cpus);
    v.push(cpus * 2);
    v.sort_unstable();
    v.dedup();
    v
}

struct Measured {
    par: Parallelism,
    threads: usize,
    median: Duration,
}

/// One pass over all files: its time and a fingerprint of every result, in
/// path order.
fn pass(
    files: &[PathBuf],
    rules: &Ruleset,
    scope: Scope,
    par: Parallelism,
) -> Result<(Duration, u64)> {
    let mut h = DefaultHasher::new();
    let t = Instant::now();
    filia_inspect::inspect_files(files, rules, scope, par, |p, r| {
        p.hash(&mut h);
        match r {
            Ok(hits) => {
                for x in hits {
                    (x.rule, x.offset, x.detail).hash(&mut h);
                }
            }
            Err(e) => e.kind().hash(&mut h),
        }
    })
    .context("cannot start the inspection threads")?;
    Ok((t.elapsed(), h.finish()))
}

fn secs(d: Duration) -> String {
    format!("{:.3} s", d.as_secs_f64())
}

fn flags(m: &Measured) -> String {
    format!(
        "threads = {}, split_rules = {}",
        m.threads, m.par.split_rules
    )
}

pub fn run(files: &[PathBuf], rules: &Ruleset, scope: Scope, rounds: u32) -> Result<()> {
    if files.is_empty() {
        bail!("no files to measure");
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let bytes: u64 = files
        .iter()
        .filter_map(|f| std::fs::metadata(f).ok())
        .map(|m| m.len())
        .sum();
    println!(
        "Benchmark: {} files ({}), {} rules, {cpus} CPUs, {rounds} round(s) per setting",
        files.len(),
        crate::human(bytes),
        rules.rules.len()
    );
    // the first pass reads from the disk what is not cached yet; later passes
    // mostly measure the checks themselves
    let (cold, reference) = pass(files, rules, scope, Parallelism::default())?;
    println!(
        "First pass, {cpus} threads (includes reading files not in the cache yet): {}",
        secs(cold)
    );
    println!();
    println!("threads  split rules     median    files/s  speed-up");
    let mut results: Vec<Measured> = Vec::new();
    let mut base: Option<Duration> = None;
    for threads in thread_counts(cpus) {
        for split_rules in [false, true] {
            let par = Parallelism {
                threads: Some(threads),
                split_rules,
            };
            let mut times = Vec::new();
            for _ in 0..rounds {
                let (t, fp) = pass(files, rules, scope, par)?;
                if fp != reference {
                    bail!(
                        "threads = {threads}, split_rules = {split_rules} found something else \
                         than the first pass: the inspection is not safe to run in parallel \
                         (please report this)"
                    );
                }
                times.push(t);
            }
            times.sort_unstable();
            let median = times[times.len() / 2];
            let base = *base.get_or_insert(median);
            println!(
                "{threads:>7}  {:<11} {:>10} {:>10.0} {:>8.2}×",
                if split_rules { "yes" } else { "no" },
                secs(median),
                files.len() as f64 / median.as_secs_f64().max(1e-9),
                base.as_secs_f64() / median.as_secs_f64().max(1e-9)
            );
            results.push(Measured {
                par,
                threads,
                median,
            });
        }
    }
    let best = recommend(&results);
    let fastest = results.iter().min_by_key(|m| m.median).expect("measured");
    println!();
    println!(
        "All {} settings found the same. Fastest: {} ({}).",
        results.len(),
        flags(fastest),
        secs(fastest.median)
    );
    println!(
        "Recommended (fewest threads within {:.0}% of the fastest): {}",
        SAME_SPEED * 100.0,
        flags(best)
    );
    println!("  in the configuration file:");
    println!("    [performance]");
    println!("    threads = {}", best.threads);
    println!("    split_rules = {}", best.par.split_rules);
    println!(
        "  or for one run: --set performance.threads={} --set performance.split_rules={}",
        best.threads, best.par.split_rules
    );
    println!("  (threads also sets the scan's hashing workers)");
    if files.len() < 200 || fastest.median < Duration::from_millis(200) {
        println!(
            "Note: few files or short runs give noisy numbers; measure a folder like the ones you inspect."
        );
    }
    Ok(())
}

/// The setting with the fewest threads (and without splitting rules, if that
/// is as fast) whose time is within [`SAME_SPEED`] of the fastest.
fn recommend(results: &[Measured]) -> &Measured {
    let fastest = results
        .iter()
        .map(|m| m.median.as_secs_f64())
        .fold(f64::INFINITY, f64::min);
    results
        .iter()
        .filter(|m| m.median.as_secs_f64() <= fastest * (1.0 + SAME_SPEED))
        .min_by_key(|m| (m.threads, m.par.split_rules))
        .expect("at least one setting")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_counts_cover_one_to_twice_the_cpus() {
        assert_eq!(thread_counts(1), [1, 2]);
        assert_eq!(thread_counts(4), [1, 2, 4, 8]);
        assert_eq!(thread_counts(6), [1, 2, 4, 6, 8, 12]);
        assert_eq!(thread_counts(0), [1, 2]);
    }

    #[test]
    fn the_recommendation_prefers_fewer_threads_when_as_fast() {
        let m = |threads, split_rules, ms| Measured {
            par: Parallelism {
                threads: Some(threads),
                split_rules,
            },
            threads,
            median: Duration::from_millis(ms),
        };
        let r = [
            m(1, false, 400),
            m(2, false, 210),
            m(2, true, 205),
            m(4, false, 200),
        ];
        let best = recommend(&r);
        assert_eq!((best.threads, best.par.split_rules), (2, false));
        let r = [m(1, false, 400), m(2, false, 300), m(4, true, 200)];
        assert_eq!(recommend(&r).threads, 4);
    }
}
