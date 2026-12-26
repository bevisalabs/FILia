#!/usr/bin/env python3
"""Distributes sandbox VM runs (run-one.sh) over the host's resources (prototype).

    scheduler.py [options] FILE... | @LISTFILE
    scheduler.py --simulate [options] FILE...      the cost model only, no VMs

One job = one fresh single-use VM for one (file, program), as run-one.sh does.
Programs per type as baseline.sh: archives get their extractors, everything else
`open` (every viewer of the type, headless browsers included).

Policies (--policy):
  sched  (default) resource-aware, "fast result first": cheap jobs and small files
         first, expensive viewer jobs fill the remaining capacity, a share of the
         slots is kept for short jobs while short jobs are queued (a long run never
         blocks the small ones), no head-of-line blocking (the first job that fits
         starts), aging so big jobs are not starved.
  fifo   fixed parallelism (--parallel N) in input order: for comparison.
  seq    one at a time (fifo with N=1).

Resource model (per job):
  vCPU   1 for the sample VM (-smp 1, CPUQuota=100%) + SINK_CPU for an own sink VM
  RAM    MEM + 512 MiB (the scope's MemoryMax) + (own sink) 384 + 512 MiB
  disk   in TMPDIR: the padded sample copy + what the guest writes to the scratch
         and results disks (sparse files: only written blocks count)
  slots  a UIDSLOT per running job (and the sink's slot + 32768)
Budgets: --vcpus (default: nproc - 1), --mem-mib (default: MemAvailable - 3 GiB),
TMPDIR free space - 2 GiB, --max-jobs.

Each job gets a time limit from its cost estimate (TIMEOUT for the guest, a host
deadline on top); a failed or incomplete run is retried once (at the end of the
queue of its class). A status line every --interval s on stdout and a JSON status
file (--status) with done/running/queued, ETA and the findings so far ("new this
time" counts per job).

Standard library only.
"""
import argparse, atexit, heapq, json, math, os, re, shutil, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))

def esc(s):
    """A string an attacker may have chosen (a sample's file name) for the terminal
    (AGENTS.md rule 10): everything but printable ASCII escaped."""
    return "".join(c if " " <= c <= "~" else c.encode("unicode_escape", "backslashreplace").decode("ascii")
                   for c in s)

# --- the parser jail (as jail.sh's parse_jail) ------------------------------------
# `file` (libmagic) parses the hostile sample itself: never with the caller's
# rights on the host. It runs in bubblewrap with no network, no capabilities,
# FILia's seccomp filter, /usr read-only and only the sample bound (read-only).
_DENY = None

def _deny_bpf():
    global _DENY
    if _DENY is None:
        d = tempfile.mkdtemp(prefix="filia-sched-")
        atexit.register(shutil.rmtree, d, True)
        p = os.path.join(d, "deny.bpf")
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "seccomp-deny.py"), p],
                       check=True, stdout=subprocess.DEVNULL)
        _DENY = p
    return _DENY

def jailed(binds, cmd, timeout):
    """cmd in the parser jail; binds: (host path, jail path) pairs, read-only."""
    with open(_deny_bpf(), "rb") as bpf:
        fd = bpf.fileno()
        argv = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
                "--clearenv", "--setenv", "LC_ALL", "C", "--setenv", "PATH", "/usr/bin",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                "--symlink", "usr/bin", "/bin", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
        for src, dst in binds:
            argv += ["--ro-bind", src, dst]
        argv += ["--seccomp", str(fd), "--"] + cmd
        return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout,
                              pass_fds=(fd,))

# --- what runs on which type (as baseline.sh) ---------------------------------
ARCHIVE_TOOLS = {"bsdtar", "7z", "unzip", "unrar"}

def tools_for(typ):
    return {"zip": ["unzip", "7z", "bsdtar"], "tar": ["bsdtar", "7z"], "gz": ["bsdtar", "7z"],
            "bz2": ["bsdtar", "7z"], "xz": ["bsdtar", "7z"], "zst": ["bsdtar", "7z"],
            "7z": ["7z", "bsdtar"], "rar": ["unrar", "bsdtar"]}.get(typ, ["open"])

MIME_TYPES = {"application/zip": "zip", "application/x-tar": "tar", "application/gzip": "gz",
              "application/x-bzip2": "bz2", "application/x-xz": "xz", "application/zstd": "zst",
              "application/x-7z-compressed": "7z", "application/vnd.rar": "rar",
              "application/x-rar": "rar", "application/pdf": "pdf"}

def file_type(path):
    """The TYPE argument of run-one.sh: the extension ([a-z0-9], <= 16), else by content."""
    ext = os.path.basename(path).rsplit(".", 1)[-1].lower() if "." in os.path.basename(path) else ""
    if ext and re.fullmatch(r"[a-z0-9]{1,16}", ext):
        return ext
    try:
        mime = jailed([(path, "/sample")], ["/usr/bin/file", "-b", "--mime-type", "--", "/sample"],
                      timeout=10).stdout.strip()
    except Exception:
        mime = ""
    if mime in MIME_TYPES:
        return MIME_TYPES[mime]
    sub = mime.split("/")[-1]
    return sub if re.fullmatch(r"[a-z0-9]{1,16}", sub or "") else "bin"

# --- the cost model (measured on the nested test host, see the report) -----------
# seconds for the whole run-one.sh script on a tiny file, by tool, own sink
BASE_S = {"archive": 7.0, "open": 37.0}
SHARED_SINK_SAVING_S = 2.4        # an own sink VM boots per run (~2.3 s) and is torn down
# seconds per MiB of sample: host copy, guest copy into the overlay, extraction,
# results tar, scratch walk (archives); viewers decode (open, mostly video)
PER_MIB_S = {"archive": 0.06, "open": 0.15}
EXPAND = {"tar": 1.0, "zip": 2.0, "7z": 3.0, "gz": 3.0, "bz2": 4.0, "xz": 4.0, "zst": 3.0, "rar": 2.0}
SHORT_S = 15.0                    # a job estimated below this is "short"

def kind(tool):
    return "archive" if tool in ARCHIVE_TOOLS else "open"

class Model:
    """Static estimate times a learned factor per kind (EWMA of actual/estimate)."""
    def __init__(self, shared_sink=False):
        self.factor = {"archive": 1.0, "open": 1.0}
        self.shared = shared_sink
    def raw(self, job):
        k = kind(job.tool); mib = job.size / 2**20
        s = BASE_S[k] + PER_MIB_S[k] * mib
        if k == "archive":   # extraction writes EXPAND x the size, twice (scratch, results)
            s += 0.02 * mib * EXPAND.get(job.typ, 2.0)
        if self.shared:
            s -= SHARED_SINK_SAVING_S
        return s
    def est(self, job):
        return self.raw(job) * self.factor[kind(job.tool)]
    def learn(self, job, actual):
        k = kind(job.tool); r = actual / max(self.raw(job), 0.1)
        self.factor[k] = 0.7 * self.factor[k] + 0.3 * min(max(r, 0.3), 5.0)

# --- jobs ------------------------------------------------------------------------
class Job:
    __slots__ = ("id", "path", "typ", "tool", "size", "mem", "disk", "est", "attempt", "state",
                 "t_queued", "t_start", "t_end", "proc", "log", "slot", "rc", "result",
                 "first_of_file", "deadline", "timeout", "promoted", "infra_tries")
    def __init__(self, jid, path, typ, tool, size, first):
        self.id, self.path, self.typ, self.tool, self.size = jid, path, typ, tool, size
        self.first_of_file = first
        self.mem = 2560 if tool == "open" else 1024
        exp = EXPAND.get(typ, 2.0) if kind(tool) == "archive" else 0.2
        # sample copy (padded) + guest copy in the overlay + extraction x2 (scratch, results)
        self.disk = int(size * (2 + 2 * exp)) + 64 * 2**20
        self.attempt, self.state, self.result = 0, "queued", {}
        self.t_queued = self.t_start = self.t_end = None
        self.proc = self.log = self.slot = self.rc = self.deadline = self.timeout = None
        self.promoted = False; self.infra_tries = 0
    @property
    def name(self):
        return f"{self.tool}:{esc(os.path.basename(self.path))}"

def make_jobs(paths, policy):
    jobs = []
    for p in paths:
        typ = file_type(p); size = os.stat(p).st_size
        for i, t in enumerate(tools_for(typ)):
            jobs.append(Job(len(jobs), p, typ, t, size, i == 0))
    return jobs

# --- the result of a run (run-one.sh's report) --------------------------------------
def parse_log(text, rc):
    r = {"rc": rc, "complete": rc == 0 and "RUN INCOMPLETE" not in text and "== qemu exit" in text}
    m = re.search(r"== new this time: (\d+)", text)
    if m:
        r["new"] = int(m.group(1))
    m = re.search(r"all (\d+) items are shown above", text)
    if m:
        r["items_no_baseline"] = int(m.group(1))
    m = re.search(r"== qemu exit \d+, wall ([0-9.]+) s", text)
    if m:
        r["vm_wall"] = float(m.group(1))
    if re.search(r"image changed or missing|special device .*vm/.* does not exist|sink VM did not come up", text):
        r["infra"] = "image changed or sink failed (retry later)"
    # the program could not be started at all (126/127: a broken image, not a
    # finding about the file): never a result, retried later
    m = re.search(r"FILIA:exit (\d+)", text)
    if m and m.group(1) in ("126", "127"):
        r["complete"] = False
        r["infra"] = f"program did not start (exit {m.group(1)}): image broken or being replaced"
    r["verdict_net"] = "NETWORK" in text and "verdict:" in text and bool(
        re.search(r"verdict:\n(?:  .*\n)*  (NETWORK|SCAN)", text))
    return r

# --- runners: real VMs or the cost model --------------------------------------------
class RealRunner:
    def __init__(self, a):
        self.a = a
        self.logdir = os.path.join(a.out, "logs"); os.makedirs(self.logdir, exist_ok=True)
    def now(self):
        return time.monotonic()
    def start(self, job):
        env = dict(os.environ)
        env.update(TMPDIR=self.a.tmpdir, FILIA_IMG_CHECKED="1", UIDSLOT=str(job.slot),
                   TIMEOUT=str(job.timeout), MEM=str(job.mem))
        if self.a.sink:
            env["SINK"] = self.a.sink
        job.log = os.path.join(self.logdir, f"{job.id:04d}-{job.attempt}-{job.tool}-"
                               f"{re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(job.path))}.log")
        f = open(job.log, "w")
        job.proc = subprocess.Popen([self.a.run_one, job.path, job.tool, job.typ], stdout=f,
                                    stderr=subprocess.STDOUT, env=env, start_new_session=True)
        f.close()
    def poll(self, job):
        rc = job.proc.poll()
        if rc is None:
            return None
        with open(job.log, errors="replace") as f:
            return parse_log(f.read(), rc)
    def kill(self, job):
        try:
            os.killpg(job.proc.pid, signal.SIGTERM)   # run-one.sh's trap cleans up
            time.sleep(2)
            os.killpg(job.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    def wait(self, dt):
        time.sleep(dt)

class SimRunner:
    """The cost model as the truth (makespan and latencies per host size)."""
    def __init__(self, a, model):
        self.t, self.model, self.ends = 0.0, model, {}
    def now(self):
        return self.t
    def start(self, job):
        self.ends[job.id] = self.t + self.model.raw(job)
    def poll(self, job):
        return {"rc": 0, "complete": True, "new": 0} if self.t >= self.ends[job.id] - 1e-9 else None
    def kill(self, job):
        pass
    def wait(self, dt, running=()):
        nxt = [self.ends[j.id] for j in running]
        self.t = min(nxt) if nxt else self.t + dt

# --- the scheduler ---------------------------------------------------------------------
class Scheduler:
    def __init__(self, a, jobs, runner, model):
        self.a, self.jobs, self.runner, self.model = a, jobs, runner, model
        self.queue = list(jobs); self.running = []; self.done = []
        self.free_slots = list(range(a.slot_base, a.slot_base + 4 * a.max_jobs + 8))
        self.t0 = runner.now(); self.last_status = -1e9
        self.first_result = None; self.events = []; self.held_by = ""
        for j in jobs:
            j.t_queued = self.t0; j.est = model.est(j)
        own = 1 if a.sink == "own" else 0
        self.job_cpu = 1.0 + own * a.sink_cpu
        self.sink_mem = own * (384 + 512)

    # resources in use
    def used(self):
        cpu = sum(self.job_cpu for _ in self.running)
        mem = sum(j.mem + 512 + self.sink_mem for j in self.running)
        disk = sum(j.disk for j in self.running)
        return cpu, mem, disk

    def fits(self, j, reserve_mem=0):
        cpu, mem, disk = self.used()
        if len(self.running) >= self.a.max_jobs:
            return False
        if cpu + self.job_cpu > self.a.vcpus + 1e-9:
            return False
        if mem + j.mem + 512 + self.sink_mem + reserve_mem > self.a.mem_mib:
            return False
        if not self.a.simulate:
            st = os.statvfs(self.a.tmpdir)
            if j.disk > st.f_bavail * st.f_frsize - 2 * 2**30 - disk:
                return False
        return True

    def short(self, j):
        """The lane, from the static estimate (the learned factor scales all jobs of
        a kind alike and must not move cheap jobs into the long lane)."""
        return self.model.raw(j) < SHORT_S

    def order(self):
        """Priority: promoted (aged) first; short before long; the first job of each
        file before its others (a first result per file)."""
        if self.a.policy != "sched":
            return list(self.queue)
        now = self.runner.now()
        for j in self.queue:
            # aging: waited 3x its own estimate (and at least 60 s) -> promoted
            if not j.promoted and now - j.t_queued > max(60.0, 3 * j.est) and j.attempt == 0:
                j.promoted = True
        # short jobs: shortest first (results early); long jobs: longest first (LPT: a
        # big file starts early on the long lane and does not become the tail)
        def key(j):
            if self.short(j):
                return (not j.promoted, 0, j.attempt, not j.first_of_file, j.est, j.size, j.id)
            return (not j.promoted, 1, j.attempt, not j.first_of_file, -j.est, -j.size, j.id)
        return sorted(self.queue, key=key)

    def pressure(self):
        """Backpressure from the kernel's pressure stall information: the host is
        shared (other batches, an image being installed, the reports). Returns a
        reason to hold new starts, or ''."""
        if self.a.simulate or not self.a.psi:
            return ""
        for res, key, limit in (("cpu", "some", self.a.psi_cpu), ("io", "full", self.a.psi_io),
                                ("memory", "full", self.a.psi_mem)):
            try:
                with open(f"/proc/pressure/{res}") as f:
                    for line in f:
                        if line.startswith(key):
                            v = float(re.search(r"avg10=([0-9.]+)", line).group(1))
                            if v > limit:
                                return f"{res} pressure {v:.0f}%"
            except OSError:
                pass
        return ""

    def admit(self):
        # backpressure: hold new starts while the host stalls (one job always runs)
        why = self.pressure() if self.running else ""
        self.held_by = why
        if why:
            return
        if self.a.policy != "sched":
            while self.queue and len(self.running) < self.a.parallel and self.fits(self.queue[0]):
                self.launch(self.queue.pop(0))
            return
        while True:
            cands = self.order()
            if not cands:
                return
            short_q = any(self.short(j) for j in self.queue)
            n_long = sum(1 for j in self.running if not self.short(j))
            cap = min(self.a.max_jobs, int(self.a.vcpus // self.job_cpu))
            keep_short = max(1, math.ceil(cap * self.a.short_share)) if short_q else 0
            reserve = 0
            # a promoted job that does not fit reserves its memory: others only start
            # if the reservation still holds after them, or if they are short
            head = cands[0]
            if head.promoted and not self.fits(head):
                reserve = head.mem + 512 + self.sink_mem
            started = None
            for j in cands:
                is_long = not self.short(j)
                if is_long and n_long >= cap - keep_short:
                    continue                      # the short lane stays free
                if not self.fits(j, 0 if (j is head or not is_long) else reserve):
                    continue                      # backfill: try the next one
                started = j; break
            if not started:
                return
            self.queue.remove(started); self.launch(started)

    def launch(self, j):
        j.slot = self.free_slots.pop(0)
        # guest time limit from the estimate (open: viewers have their own limits inside)
        j.timeout = int(min(max(4 * j.est, 120 if j.tool == "open" else 60), self.a.max_timeout))
        j.attempt += 1; j.state = "running"; j.t_start = self.runner.now()
        j.deadline = j.t_start + j.timeout + 120
        self.runner.start(j); self.running.append(j)
        self.events.append((round(j.t_start - self.t0, 2), "start", j.name, j.attempt))

    def reap(self):
        now = self.runner.now()
        for j in list(self.running):
            r = self.runner.poll(j)
            if r is None and now > j.deadline:
                self.runner.kill(j); r = {"rc": -9, "complete": False, "killed": "host deadline"}
            if r is None:
                continue
            j.t_end = self.runner.now(); self.running.remove(j); self.free_slots.append(j.slot)
            dur = j.t_end - j.t_start
            self.events.append((round(j.t_end - self.t0, 2), "end", j.name, j.attempt, round(dur, 2)))
            if r.get("complete"):
                self.model.learn(j, dur)
            if r.get("infra") and j.infra_tries < self.a.infra_retries:
                # not the file's fault (image swapped or broken, sink failed): does not
                # count as the job's retry; back off 30, 60, 90 ... s
                j.infra_tries += 1; j.attempt -= 1
                j.state = "queued"; j.t_queued = now; j.result = r
                j.deadline = now + 30 * j.infra_tries
                self.queue.append(j)
                self.events.append((round(now - self.t0, 2), "infra", j.name, r["infra"]))
                continue
            if not r.get("complete") and j.attempt < 2:   # one retry of a failed/incomplete run
                j.state = "queued"; j.t_queued = now; j.result = r
                self.queue.append(j)
                continue
            j.state = "done" if r.get("complete") else "failed"; j.result = r; j.result["dur"] = round(dur, 2)
            self.done.append(j)
            if self.first_result is None:
                self.first_result = j.t_end - self.t0
        for j in self.queue:                              # re-estimate with what was learned
            j.est = self.model.est(j)

    def eta(self):
        rem = sum(j.est for j in self.queue) + sum(max(0.0, j.est - (self.runner.now() - j.t_start))
                                                   for j in self.running)
        cap = max(1, min(self.a.max_jobs if self.a.policy == "sched" else self.a.parallel,
                         int(self.a.vcpus // self.job_cpu)))
        longest = max([j.est for j in self.queue] + [0.0])
        return max(rem / cap, longest)

    def status(self, final=False):
        now = self.runner.now(); t = now - self.t0
        fin = [j for j in self.done]
        new_items = sum(j.result.get("new", 0) for j in fin)
        files_with = len({j.path for j in fin if j.result.get("new", 0) > 0})
        failed = sum(1 for j in fin if j.state == "failed")
        retried = sum(1 for j in self.jobs if j.attempt > 1 or j.infra_tries > 0)
        run = ", ".join(f"{j.name} {now - j.t_start:.0f}/{j.est:.0f}s" for j in self.running)
        line = (f"[{t:6.1f}s] done {len(fin)}/{len(self.jobs)} (failed {failed}, retried {retried}) "
                f"running {len(self.running)} queued {len(self.queue)} | ETA {self.eta():.0f}s | "
                f"new this time: {new_items} items in {files_with} files"
                + (f" | HOLD: {self.held_by}" if self.held_by else "") + f" | {run}")
        st = {"t": round(t, 1), "jobs": len(self.jobs), "done": len(fin), "failed": failed,
              "retried": retried, "running": [{"job": j.name, "s": round(now - j.t_start, 1),
                                                "est": round(j.est, 1), "slot": j.slot} for j in self.running],
              "queued": len(self.queue), "eta_s": round(self.eta(), 1), "new_items": new_items,
              "files_with_new": files_with, "first_result_s": self.first_result,
              "model_factor": {k: round(v, 2) for k, v in self.model.factor.items()},
              "results": [{"file": j.path, "tool": j.tool, "state": j.state, "dur": j.result.get("dur"),
                           "new": j.result.get("new"), "complete": j.result.get("complete"),
                           "attempts": j.attempt, "log": j.log} for j in fin],
              "held_by": self.held_by, "final": final}
        if self.a.status:
            tmp = self.a.status + ".tmp"
            with open(tmp, "w") as f:
                json.dump(st, f, indent=1)
            os.replace(tmp, self.a.status)
        if not self.a.quiet or final:
            print(line, flush=True)
        return st

    def run(self):
        while self.queue or self.running:
            self.reap()
            # an infra-failed job waits for its retry time
            ready = [j for j in self.queue if not (j.result.get("infra") and j.deadline
                                                    and self.runner.now() < j.deadline)]
            held = [j for j in self.queue if j not in ready]
            self.queue = ready; self.admit(); self.queue += held
            if self.runner.now() - self.last_status >= self.a.interval:
                self.status(); self.last_status = self.runner.now()
            if self.queue or self.running:
                if isinstance(self.runner, SimRunner):
                    self.runner.wait(0.5, self.running)
                else:
                    self.runner.wait(0.25)
        return self.summary()

    def summary(self):
        st = self.status(final=True)
        T = self.runner.now() - self.t0
        ends = sorted(j.t_end - self.t0 for j in self.done)
        short_end = max([j.t_end - self.t0 for j in self.done if self.short(j)] + [0])
        arch_end = max([j.t_end - self.t0 for j in self.done if kind(j.tool) == "archive"] + [0])
        files_first = {}
        for j in self.done:
            files_first[j.path] = min(files_first.get(j.path, 1e9), j.t_end - self.t0)
        s = {"policy": self.a.policy, "parallel": self.a.parallel if self.a.policy != "sched" else self.a.max_jobs,
             "makespan_s": round(T, 1), "first_result_s": round(self.first_result or 0, 1),
             "all_short_jobs_done_s": round(short_end, 1), "all_archive_jobs_done_s": round(arch_end, 1),
             "mean_job_completion_s": round(sum(ends) / max(len(ends), 1), 1),
             "mean_first_result_per_file_s": round(sum(files_first.values()) / max(len(files_first), 1), 1),
             "jobs": len(self.jobs), "failed": st["failed"], "retried": st["retried"],
             "sum_job_s": round(sum(j.t_end - j.t_start for j in self.done), 1)}
        print("SUMMARY " + json.dumps(s), flush=True)
        if self.a.out:
            with open(os.path.join(self.a.out, f"summary-{self.a.policy}.json"), "w") as f:
                json.dump({"summary": s, "events": self.events, "status": st}, f, indent=1)
        return s

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--policy", choices=["sched", "fifo", "seq"], default="sched")
    ap.add_argument("--parallel", type=int, default=3, help="fifo: jobs at a time")
    ap.add_argument("--max-jobs", type=int, default=0, help="sched: jobs at a time (0: from vCPUs/RAM)")
    ap.add_argument("--vcpus", type=float, default=0, help="vCPUs for VMs (default nproc - 1)")
    ap.add_argument("--mem-mib", type=int, default=0, help="RAM for VMs (default MemAvailable - 3 GiB)")
    ap.add_argument("--short-share", type=float, default=0.34, help="share of slots kept for short jobs")
    ap.add_argument("--sink", default="own", help="SINK for run-one.sh (own|shared|'' = its default)")
    ap.add_argument("--sink-cpu", type=float, default=0.25, help="vCPU charged for an own sink VM")
    ap.add_argument("--slot-base", type=int, default=3000,
                    help="first uid slot (Linux sample VMs: 3000..31999, vmlib.sh)")
    ap.add_argument("--max-timeout", type=int, default=600)
    ap.add_argument("--infra-retries", type=int, default=6, help="retries when the image/sink is at fault")
    ap.add_argument("--tmpdir", default=os.environ.get("TMPDIR", "/tmp"))
    ap.add_argument("--run-one", default=os.path.join(HERE, "run-one.sh"))
    ap.add_argument("--out", default="", help="folder for logs and summary JSON")
    ap.add_argument("--status", default="", help="JSON status file (rewritten continuously)")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--no-psi", dest="psi", action="store_false", help="no PSI backpressure")
    ap.add_argument("--psi-cpu", type=float, default=60.0, help="hold starts above cpu some avg10 %%")
    ap.add_argument("--psi-io", type=float, default=20.0, help="hold starts above io full avg10 %%")
    ap.add_argument("--psi-mem", type=float, default=5.0, help="hold starts above memory full avg10 %%")
    ap.add_argument("--simulate", action="store_true", help="cost model only, no VMs")
    a = ap.parse_args()
    paths = []
    for f in a.files:
        if f.startswith("@"):
            with open(f[1:]) as fh:
                paths += [l.strip() for l in fh if l.strip()]
        else:
            paths.append(f)
    paths = [os.path.abspath(p) for p in paths if os.path.isfile(p)]
    if a.policy == "seq":
        a.policy, a.parallel = "fifo", 1
        a.policy_name = "seq"
    if not a.vcpus:
        a.vcpus = max(1, (os.cpu_count() or 2) - 1)
    if not a.mem_mib:
        with open("/proc/meminfo") as f:
            avail = int(re.search(r"MemAvailable:\s+(\d+)", f.read()).group(1)) // 1024
        a.mem_mib = max(1024, avail - 3072)
    own = 1 if a.sink == "own" else 0
    per_job_cpu = 1 + own * a.sink_cpu
    if not a.max_jobs:
        # vCPUs bound the count; RAM is checked per job when it starts (an archive
        # job needs 1.5 GiB, an "open" job 3 GiB, + 0.9 GiB for an own sink)
        a.max_jobs = max(1, int(a.vcpus // per_job_cpu))
    if a.policy == "fifo":
        a.max_jobs = max(a.max_jobs, a.parallel)
    if a.slot_base < 3000 or a.slot_base + 4 * a.max_jobs + 8 > 32000:
        ap.error("--slot-base: the slots of Linux sample VMs are 3000..31999 (vmlib.sh)")
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    os.makedirs(a.tmpdir, exist_ok=True)
    model = Model(shared_sink=(a.sink == "shared"))
    jobs = make_jobs(paths, a.policy)
    runner = SimRunner(a, model) if a.simulate else RealRunner(a)
    if a.simulate:
        a.quiet = True
    print(f"{len(jobs)} jobs for {len(paths)} files; policy {getattr(a, 'policy_name', a.policy)}; "
          f"vCPUs {a.vcpus}, RAM {a.mem_mib} MiB, max jobs {a.max_jobs if a.policy == 'sched' else a.parallel}; "
          f"TMPDIR {a.tmpdir}", flush=True)
    if hasattr(a, "policy_name"):
        a.policy = "fifo"
    sch = Scheduler(a, jobs, runner, model)
    def stop(sig, frm):          # stop our runs too (run-one.sh's trap cleans up)
        for j in list(sch.running):
            try:
                os.killpg(j.proc.pid, signal.SIGTERM)
            except (ProcessLookupError, AttributeError):
                pass
        sys.exit(130)
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    sch.run()

if __name__ == "__main__":
    main()
