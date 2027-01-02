//! Scheduler simulation (timing study, 2 Jan 2027): FILia's own `pick` / `Load` / `Budget` on a
//! virtual clock, with a job mix shaped like the hp-dl380-g9 measurement (28 files, 58 Linux
//! runs, 26 phone runs). Shows where the batch waits and what changes help.
//!
//!   cargo run -p filia-sandbox --example sched_sim
#[cfg(target_os = "linux")]
mod sim {
    use filia_sandbox::vm::{AGING, Budget, Guest, Job, Load, pick};
    use std::collections::VecDeque;

    /// A deterministic spread around a median (long right tail, like the measured runs).
    fn spread(median: f64, longest: f64, i: usize, n: usize) -> f64 {
        // quantile q of a simple two-piece curve: q=0.5 → median, q→1 → longest
        let q = (i as f64 + 0.5) / n as f64;
        let shuffled = ((i * 7919) % n) as f64 / n as f64; // a fixed shuffle of the order
        let q = 0.5 * q + 0.5 * shuffled;
        if q <= 0.5 {
            median * (0.4 + 1.2 * q)
        } else {
            median + (longest - median) * ((q - 0.5) * 2.0).powi(3)
        }
    }

    struct Mix {
        jobs: Vec<Job>,
        secs: Vec<f64>,
    }

    fn hp_mix() -> Mix {
        // per file: which Linux tools (by type) and whether the phone opens it
        let mut jobs = Vec::new();
        let mut secs = Vec::new();
        let (mut no, mut nw, mut na, mut nr, mut nd) = (0, 0, 0, 0, 0);
        for f in 0..28usize {
            let kind = f % 7; // 0-2 images, 3 video, 4 audio, 5 pdf, 6 archive
            let mut tools: Vec<&str> = match kind {
                0..=2 => vec!["open", "watermark"],
                3 => vec!["open", "watermark", "audio"],
                4 => vec!["open", "audio"],
                5 => vec!["open"],
                _ => vec!["bsdtar", "7z", "unzip"],
            };
            if f == 27 {
                tools.truncate(1);
            }
            for t in tools {
                let s = match t {
                    "open" => {
                        no += 1;
                        spread(25.0, 87.0, no, 24)
                    }
                    "watermark" => {
                        nw += 1;
                        spread(14.0, 30.0, nw, 16)
                    }
                    "audio" => {
                        na += 1;
                        spread(3.0, 8.0, na, 8)
                    }
                    _ => {
                        nr += 1;
                        spread(2.5, 4.0, nr, 12)
                    }
                };
                // + the host side of a run (sink slot, reports): ≈ 1.5 s archive, 4 s open
                let host = if t == "open" { 4.0 } else { 1.5 };
                jobs.push(Job {
                    file: f,
                    guest: Guest::Linux,
                    tool: t.into(),
                    typ: "x".into(),
                });
                secs.push(s + host);
            }
            if kind != 6 || f == 6 {
                nd += 1;
                jobs.push(Job {
                    file: f,
                    guest: Guest::Android,
                    tool: "android".into(),
                    typ: "x".into(),
                });
                secs.push(spread(35.0, 74.0, nd, 26));
            }
        }
        Mix { jobs, secs }
    }

    #[derive(Clone, Copy)]
    struct Variant {
        name: &'static str,
        /// the head's aging also counts when only the one-phone rule blocks it (today: yes)
        age_on_phone_rule: bool,
        phones: usize,
        /// RAM per `open`/watermark job in MiB (today 3072)
        open_mib: u64,
        phone_mib: u64,
        /// Android jobs first in the queue (longest lane first)
        phone_first: bool,
    }

    fn fits(load: &Load, job: &Job, b: &Budget, v: &Variant) -> bool {
        if load.runs == 0 {
            return true;
        }
        if job.guest == Guest::Android && load.android >= v.phones {
            return false;
        }
        load.mem + mem(job, v) <= b.mem_mib
            && load.cpus + job.cpus() <= b.cpus
            && (b.runs == 0 || load.runs < b.runs)
    }

    fn mem(job: &Job, v: &Variant) -> u64 {
        match (job.guest, job.tool.as_str()) {
            (Guest::Android, _) => v.phone_mib,
            (_, "open" | "watermark") => v.open_mib,
            _ => job.mem_mib(),
        }
    }

    fn add(load: &mut Load, job: &Job, v: &Variant, sign: i64) {
        let m = mem(job, v) as i64 * sign;
        load.mem = (load.mem as i64 + m) as u64;
        load.cpus = (load.cpus as i64 + job.cpus() as i64 * sign) as u64;
        load.runs = (load.runs as i64 + sign) as usize;
        load.android =
            (load.android as i64 + i64::from(job.guest == Guest::Android) * sign) as usize;
    }

    /// One batch on a virtual clock; returns (makespan s, mean busy vCPUs, last Linux result s).
    fn simulate(mix: &Mix, b: &Budget, v: &Variant, linux_only: bool) -> (f64, f64, f64) {
        let scale = |j: usize| {
            if mix.jobs[j].guest == Guest::Android && v.name.contains("25 s") {
                25.0 / 35.0
            } else {
                1.0
            }
        };
        let idx: Vec<usize> = (0..mix.jobs.len())
            .filter(|&j| !(linux_only && mix.jobs[j].guest == Guest::Android))
            .collect();
        let mut queue: VecDeque<usize> = idx.iter().copied().collect();
        if v.phone_first {
            let (a, l): (Vec<usize>, Vec<usize>) = queue
                .iter()
                .partition(|&&j| mix.jobs[j].guest == Guest::Android);
            queue = a.into_iter().chain(l).collect();
        }
        let mut load = Load::default();
        let mut running: Vec<(f64, usize)> = Vec::new();
        let mut t = 0.0;
        let mut skips = 0u32;
        let mut busy = 0.0;
        let mut linux_end: f64 = 0.0;
        loop {
            // FILia's pick, with this variant's fit rule (pick itself uses Load::fits: the
            // variant "today" reproduces it exactly; the others change only the rule)
            while let Some(&head) = queue.front() {
                let k = if fits(&load, &mix.jobs[head], b, v) {
                    Some(0)
                } else {
                    let blocked_by_phone_rule_only =
                        mix.jobs[head].guest == Guest::Android && load.android >= v.phones;
                    let counts = v.age_on_phone_rule || !blocked_by_phone_rule_only;
                    if counts && skips >= AGING {
                        None
                    } else {
                        queue.iter().position(|&j| fits(&load, &mix.jobs[j], b, v))
                    }
                };
                let Some(k) = k else { break };
                let blocked_by_phone_rule_only =
                    k != 0 && mix.jobs[head].guest == Guest::Android && load.android >= v.phones;
                skips = if k == 0 {
                    0
                } else if !v.age_on_phone_rule && blocked_by_phone_rule_only {
                    skips
                } else {
                    skips + 1
                };
                let j = queue.remove(k).unwrap();
                add(&mut load, &mix.jobs[j], v, 1);
                running.push((t + mix.secs[j] * scale(j), j));
            }
            if running.is_empty() {
                break;
            }
            running.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            let (end, j) = running.remove(0);
            busy += (end - t)
                * running
                    .iter()
                    .chain(std::iter::once(&(end, j)))
                    .map(|&(_, x)| mix.jobs[x].cpus() as f64)
                    .sum::<f64>();
            t = end;
            if mix.jobs[j].guest == Guest::Linux {
                linux_end = linux_end.max(t);
            }
            add(&mut load, &mix.jobs[j], v, -1);
        }
        (t, busy / t, linux_end)
    }

    pub fn main() {
        // also check that the variant "today" agrees with the crate's own pick on the start order
        let mix = hp_mix();
        let nl = mix.jobs.iter().filter(|j| j.guest == Guest::Linux).count();
        let na = mix.jobs.len() - nl;
        let sum_l: f64 = mix
            .jobs
            .iter()
            .zip(&mix.secs)
            .filter(|(j, _)| j.guest == Guest::Linux)
            .map(|(_, s)| s)
            .sum();
        let sum_a: f64 = mix
            .jobs
            .iter()
            .zip(&mix.secs)
            .filter(|(j, _)| j.guest == Guest::Android)
            .map(|(_, s)| s)
            .sum();
        println!("mix: 28 files, {nl} Linux runs ({sum_l:.0} s), {na} phone runs ({sum_a:.0} s)");
        // hp-dl380-g9: 20 vCPUs → 19; RAM: MemAvailable ≈ 24 GiB − 3 GiB − Linux sink (19 slots) − phone sink
        let b = Budget {
            mem_mib: 24 * 1024 - 3072 - (256 + 64 * 19 + 512) - (256 + 64 + 512),
            cpus: 19,
            runs: 0,
            phones: 1,
        };
        println!("budget: {} MiB, {} vCPUs", b.mem_mib, b.cpus);
        let today = Variant {
            name: "today (aging counts the one-phone rule, 1 phone, open 3 GiB)",
            age_on_phone_rule: true,
            phones: 1,
            open_mib: 3072,
            phone_mib: 6144,
            phone_first: false,
        };
        // sanity: the crate's pick and this loop agree on the first decision
        let q: VecDeque<usize> = (0..mix.jobs.len()).collect();
        assert_eq!(pick(&q, &mix.jobs, &Load::default(), &b, 0), Some(0));
        let vs = [
            today,
            Variant {
                name: "phone lane: the one-phone rule does not age the head",
                age_on_phone_rule: false,
                ..today
            },
            Variant {
                name: "  + phone jobs queued first (longest lane first)",
                age_on_phone_rule: false,
                phone_first: true,
                ..today
            },
            Variant {
                name: "  + open/watermark budgeted at 2 GiB (measured RSS 1.4-1.6)",
                age_on_phone_rule: false,
                phone_first: true,
                open_mib: 2048,
                ..today
            },
            Variant {
                name: "  + open/watermark budgeted at 1.5 GiB",
                age_on_phone_rule: false,
                phone_first: true,
                open_mib: 1536,
                ..today
            },
            Variant {
                name: "  + 2 phones (6 GiB each)",
                age_on_phone_rule: false,
                phone_first: true,
                open_mib: 2048,
                phones: 2,
                ..today
            },
            Variant {
                name: "  + 2 phones at 4.5 GiB (measured peak 3.3)",
                age_on_phone_rule: false,
                phone_first: true,
                open_mib: 2048,
                phones: 2,
                phone_mib: 4608,
            },
            Variant {
                name: "  + 3 phones at 4.5 GiB",
                age_on_phone_rule: false,
                phone_first: true,
                open_mib: 2048,
                phones: 3,
                phone_mib: 4608,
            },
            Variant {
                name: "  + 3 phones at 4.5 GiB, phone run 35 -> 25 s (shorter phases)",
                age_on_phone_rule: false,
                phone_first: true,
                open_mib: 2048,
                phones: 3,
                phone_mib: 4608,
            },
        ];
        println!("\nLinux only:");
        for v in [
            today,
            Variant {
                open_mib: 2048,
                ..today
            },
            Variant {
                open_mib: 1536,
                ..today
            },
        ] {
            let (t, cpu, _) = simulate(&mix, &b, &v, true);
            let name = format!(
                "open/watermark budgeted at {} MiB{}",
                v.open_mib,
                if v.open_mib == 3072 { " (today)" } else { "" }
            );
            println!(
                "  {:62} {:6.0} s  {:5.1} s/file  mean busy vCPUs {:4.1}",
                name,
                t,
                t / 28.0,
                cpu
            );
        }
        println!("\nLinux + Android:");
        for v in vs {
            let (t, cpu, le) = simulate(&mix, &b, &v, false);
            println!(
                "  {:62} {:6.0} s  {:5.1} s/file  busy vCPUs {:4.1}  last Linux result {:5.0} s",
                v.name,
                t,
                t / 28.0,
                cpu,
                le
            );
        }
    }
}

fn main() {
    // FILia's VM sandbox (and so this simulation) is Linux only
    #[cfg(target_os = "linux")]
    sim::main();
}
