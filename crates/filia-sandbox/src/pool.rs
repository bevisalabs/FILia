//! Runs many files at once, with the next runs prepared ahead.
//!
//! Two stages, each `parallel` threads wide:
//!
//! * preparers create the container for the next program run and copy the
//!   file in ([`crate::prepare`]); at most `parallel` prepared runs wait, so
//!   their creation and copying are hidden behind the runs in progress;
//! * runners start a prepared container, wait for it under the limits and
//!   judge it ([`crate::execute`]).
//!
//! Every run still gets a container of its own, used once and removed: with
//! a VM runtime (Kata Containers) that is a VM of its own, and Kata's VM
//! cache (`vm_cache_number`) keeps VMs booted ahead, so a run never waits
//! for a boot. Reusing one VM for several files is never done here: a file
//! that took over a VM could falsify the verdicts on the files after it.

use crate::{Kind, Options, Prepared, Report, tools};
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::Instant;

/// The result for one file.
#[derive(Debug)]
pub struct Outcome {
    pub index: usize,
    pub path: PathBuf,
    /// `None` when not a single program could be run.
    pub report: Option<Report>,
    /// Program runs that failed to happen (engine errors, unreadable file).
    pub errors: Vec<String>,
}

struct Item {
    job: usize,
    tools: usize,
    kind: Kind,
    prepared: io::Result<Prepared>,
    tool: String,
}

struct Done {
    job: usize,
    tools: usize,
    kind: Kind,
    result: Result<crate::Executed, String>,
}

/// Opens every file in `paths` (each with the programs for its type, or
/// `opts.tools`), `parallel` runs at a time; `done` is called once per file,
/// in the order they finish.
pub fn run_all(
    paths: &[PathBuf],
    opts: &Options,
    parallel: usize,
    done: &(dyn Fn(&Outcome) + Sync),
) -> Vec<Outcome> {
    run_until(paths, opts, parallel, None, done)
}

/// Like [`run_all`], but no file is started after `deadline`: the files
/// in progress finish, the others get no [`Outcome`] (they were not
/// reached).
pub fn run_until(
    paths: &[PathBuf],
    opts: &Options,
    parallel: usize,
    deadline: Option<Instant>,
    done: &(dyn Fn(&Outcome) + Sync),
) -> Vec<Outcome> {
    let parallel = parallel.max(1);
    let next = AtomicUsize::new(0);
    let (prep_tx, prep_rx) = sync_channel::<Item>(parallel);
    let prep_rx = Mutex::new(prep_rx);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Done>();
    let mut outcomes = Vec::new();
    std::thread::scope(|s| {
        for _ in 0..parallel {
            let tx = prep_tx.clone();
            let next = &next;
            s.spawn(move || {
                loop {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        break;
                    }
                    let job = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = paths.get(job) else { break };
                    let kind = match tools::sniff_file(path) {
                        Ok(k) => k,
                        Err(e) => {
                            let item = Item {
                                job,
                                tools: 1,
                                kind: Kind::Other,
                                prepared: Err(e),
                                tool: "-".into(),
                            };
                            if tx.send(item).is_err() {
                                return;
                            }
                            continue;
                        }
                    };
                    let list = if opts.tools.is_empty() {
                        tools::for_kind(kind)
                    } else {
                        opts.tools.clone()
                    };
                    let first = crate::first_extractor(&list);
                    for (i, tool) in list.iter().enumerate() {
                        let mut prepared = crate::prepare(path, kind, tool, opts);
                        if opts.contents && Some(i) == first {
                            prepared = prepared.map(crate::Prepared::with_contents);
                        }
                        let item = Item {
                            job,
                            tools: list.len(),
                            kind,
                            prepared,
                            tool: tool.name.clone(),
                        };
                        if tx.send(item).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        drop(prep_tx);
        for _ in 0..parallel {
            let rx = &prep_rx;
            let tx = done_tx.clone();
            s.spawn(move || {
                loop {
                    let item = {
                        let guard = rx.lock().unwrap_or_else(|p| p.into_inner());
                        recv(&guard)
                    };
                    let Some(item) = item else { break };
                    let result = match item.prepared {
                        Ok(p) => crate::execute(p, opts).map_err(|e| format!("{}: {e}", item.tool)),
                        Err(e) => Err(format!("{}: {e}", item.tool)),
                    };
                    let d = Done {
                        job: item.job,
                        tools: item.tools,
                        kind: item.kind,
                        result,
                    };
                    if tx.send(d).is_err() {
                        return;
                    }
                }
            });
        }
        drop(done_tx);
        // collect: a file is finished when all its program runs are
        let mut partial: BTreeMap<usize, (usize, Outcome)> = BTreeMap::new();
        for d in done_rx {
            let entry = partial.entry(d.job).or_insert_with(|| {
                (
                    0,
                    Outcome {
                        index: d.job,
                        path: paths[d.job].clone(),
                        report: None,
                        errors: Vec::new(),
                    },
                )
            });
            entry.0 += 1;
            match d.result {
                Ok(done) => {
                    let r = entry.1.report.get_or_insert_with(|| Report {
                        file: paths[d.job].clone(),
                        kind: d.kind.name().into(),
                        engine: opts.engine.program.clone(),
                        runtime: opts.engine.runtime.clone(),
                        image: opts.image.clone(),
                        runs: Vec::new(),
                        findings: Vec::new(),
                        artifacts: Vec::new(),
                    });
                    r.runs.extend(done.runs);
                    r.findings.extend(done.findings);
                    entry.1.errors.extend(done.errors);
                }
                Err(e) => entry.1.errors.push(e),
            }
            if entry.0 >= d.tools
                && let Some((_, o)) = partial.remove(&d.job)
            {
                done(&o);
                outcomes.push(o);
            }
        }
    });
    outcomes.sort_by_key(|o| o.index);
    outcomes
}

fn recv(rx: &Receiver<Item>) -> Option<Item> {
    rx.recv().ok()
}
