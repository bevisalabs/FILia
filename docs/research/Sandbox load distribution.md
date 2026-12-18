# Sandbox load distribution

How to spread FILia's single-use sandbox VM runs over a host's resources for the fastest
results, where the time of a run goes, and what to change. Measured on 18 Dec 2026 on the test
host (a VM with nested KVM, 10 vCPU, 31 GB RAM, Xeon E5-2630 from 2012). Nested timings are
relative only: bare metal is faster, and the ratios are what matter here.

Prototype: `crates/filia-sandbox/vm/scheduler.py` (Python 3, standard library only). Scripts
under `crates/filia-sandbox/vm/` were not changed; the scheduler only calls `run-one.sh`.

**Measurement conditions.** The main session rebuilt and reinstalled the image three times
while this work ran (03:08, 03:22, 03:25). That cost a lot of measurements:

- an install (4 GB copy plus hashing) slowed every run on the host 5–10×: the load average
  was 8–12 on 10 vCPUs;
- for about 3 minutes `sink.ext4` was missing;
- from 03:22 to 03:29 the installed image had a broken `init`. Every program exits with 127
  (`/sys/fs/cgroup: line 1: exec: into_root: not found`: `into_root` is a shell function and
  is not visible to the `sh -c` that runs it), and run-one.sh still counts such a run as
  complete.

The single-run breakdowns below come from the 03:08 image on a quiet host. See section 4 for
what this means for the batch comparison.

## 1. Where a run's time goes

Method: `run-one.sh` run under `bash -x` with `PS4='+ $EPOCHREALTIME '`. Each traced line is
assigned to a phase. The guest phases come from init's own uptime stamps (`FILIA:boot`,
`ready`, `sensor`, `done`). The viewer phases come from the exec events in the sensor's trace
(the first exec after each `timeout`). All runs: `SINK=own`, own host uid (`UIDSLOT`),
`TMPDIR` on a real disk, image hash check skipped.

### 1.1 Whole script, by phase (seconds)

| Phase | bsdtar, 75 KB zip | open, 2.7 KB PDF | open, 586 B JPEG |
|---|---:|---:|---:|
| source vmlib.sh (sub-id lookups, `ldd` for QEMU's view) | 0.09 | 0.07 | 0.10 |
| check limits (systemd-run probe), work folder, sample copy | 0.06 | 0.06 | 0.10 |
| scratch disk: `truncate` 20G + `mkfs.ext4` | 0.04 | 0.03 | 0.05 |
| seccomp filter generation (`seccomp-deny.py`) | 0.06 | 0.05 | 0.04 |
| `slot_files` / ACLs (chown to the VM uid) | 0.03 | 0.03 | 0.04 |
| **own sink VM: launch and boot until "ready"** | **2.30** | **2.40** | **2.31** |
| **sample VM: launch → exit (QEMU wall)** | **3.08** | **29.89** | **32.94** |
| give back files, stop sink, completeness checks | 0.10 | 0.11 | 0.09 |
| results listing (tar in the parser jail) | 0.06 | 0.06 | 0.08 |
| trace-report.sh (sensor events) | 0.03 | 0.34 | 0.25 |
| **scratch-report.sh** (debugfs walk) | **0.66** | **1.66** | **1.39** |
| **net-report.sh** (jailed tcpdump passes) | **0.39** | **2.58** | **2.22** |
| baseline diff, output | 0.02 | 0.01 | 0.01 |
| **total script** | **6.99** | **37.36** | **39.66** |

Host preparation is negligible: about 0.3 s together. Measured on its own:
`systemd-run --scope true` 0.03 s, `seccomp-deny.py` 0.04 s, `ldd` 0.02–0.03 s,
`truncate` + `mkfs.ext4` of a 20 GB sparse scratch 0.05 s, `unshare --user` 0.006 s.

Once per batch: **checking the image hashes (`sha256sum -c`) takes 45 s**, because the root
image has grown to 4.0 GB. That is more than a whole small batch.

### 1.2 Inside the sample VM (QEMU wall)

| Step | bsdtar zip | open PDF | open JPEG |
|---|---:|---:|---:|
| QEMU and jail start, kernel load and decompression, power-off (wall minus guest uptime) | 1.03 | 1.06 | 1.02 |
| kernel boot to init (`FILIA:boot`), **with `init_on_free=1`** | 1.36 | **4.51** | **3.57** |
| init → sample copied in (`ready`) | 0.20 | 0.35 | 0.21 |
| → sensor running (`sensor`) | 0.11 | 0.11 | 0.11 |
| program(s) → `done` (incl. results tar and sync) | 0.38 | 23.86 | 28.03 |

Viewers inside `open`, in order:

| PDF | s | JPEG | s |
|---|---:|---|---:|
| pdftotext, pdftoppm, mupdf, thumbnailers | 0.43 | djpeg, identify, exiftool, exiv2, ffmpeg | 1.83 |
| chromium | 1.54 (rc=134, aborts) | glycin thumbnailer | 0.20 |
| **firefox** | **19.6** | **gwenview** (always runs to its 10 s limit) | **10.0** |
| | | chromium | 1.5 (rc=134, aborts) |
| | | **firefox** | **14.3** |

**Chromium aborted in about 1.5 s on every file (rc=134) with the 03:08 image.** (The 03:29 image already shows `chromium rc=0`: the main session fixed it in the meantime; re-measure its cost.) The trace shows it starting
`chrome-sandbox`. That is probably its setuid sandbox failing on the `nosuid` overlay or with
no user namespace. So with that image Chromium tested nothing. This was a correctness bug, not a
speed problem: run it with `--no-sandbox` (the VM is the sandbox). It will then cost about as
much as Firefox.

### 1.3 The guest kernel's `init_on_free=1` (the surprise)

The hardening line has `init_on_alloc=1 init_on_free=1`. With `init_on_free=1`, the kernel
zeroes every page as it frees memory at boot, so a VM writes to all of its RAM before init
starts. Measured with a bsdtar run on a 75 KB zip; boot time is the uptime at `FILIA:boot`:

| Guest RAM | default (both) | `init_on_alloc=1` only | neither |
|---|---|---|---|
| 1024 MiB | 1.36 s, 5.16 s | – | 1.06 s |
| 2560 MiB | 3.57, 4.51, 1.77, 3.63, 21.35 s | **1.03, 1.04 s** | 1.12 s |
| 2560 MiB, `init_on_free=1` only | 7.92, 5.73 s | | |
| 4096 MiB | 4.09 s | – | 1.13 s |

Peak resident memory of QEMU on the host:

| Run (2560 MiB guest) | default | `init_on_alloc=1` only |
|---|---:|---:|
| bsdtar on a small zip | 2630 MiB (all of it) | **301 MiB** |
| open on a JPEG (all viewers, Firefox) | 2630 MiB | **1331 MiB** |

So `init_on_free=1`:

- costs 0.5–20 s of boot per run, depending on how busy the host is (zeroing gigabytes through
  nested EPT);
- makes every VM hold its full RAM for its whole life, which halves or worse the number of
  VMs that fit in memory.

`init_on_alloc=1` alone keeps the security property that matters here: no page is handed out
with old contents. The VM is used once and then destroyed, so zeroing at free buys almost
nothing. Its memory goes back to the host and is not reused inside the guest after the run.

## 2. Top 5 costs and what to do about them

Costs are per run on this host. Gains are estimates for the run or batch named.

| # | Cost | Where | Optimisation | Expected gain |
|---|---|---|---|---|
| 1 | **Viewers run one after another** in `open`: Firefox 14–20 s, gwenview's 10 s limit, then the rest (≈ 24–28 s of a 30 s VM) | guest | (a) Split `open` into 2–3 jobs per file: CLI decoders and thumbnailers / GUI viewers / browsers. They run in parallel on the host, each job's trace belongs to one group (helps review item B3), and the scheduler sees real costs. (b) Or inside one VM: `-smp 2–4` and the groups started in parallel, one cgroup each. (c) Stop gwenview when it goes idle (no CPU for 1 s after it has read the file) instead of after 10 s. (d) Ship Firefox and Chromium profiles already created in the image (first-run profile creation is a large part of the 14–20 s; to be measured); `--virtual-time-budget` for Chromium is already there. | open run: 30 s → ≈ 15–20 s wall (the longest browser); ≈ 8 s less CPU per image (gwenview) |
| 2 | **`init_on_free=1`**: boot 1.0 s → 1.4–21 s, and the VM's full RAM resident (2.6 GiB instead of 0.3–1.3 GiB) | guest kernel | Drop `init_on_free=1`, keep `init_on_alloc=1`. Single-use VMs gain nothing from zeroing at free. | 0.5–3 s per run on a quiet host, up to 20 s on a busy one; **2–8× more VMs fit in RAM** |
| 3 | **Own sink VM per run**: 2.3 s boot plus teardown | host | Shared sink pool (sink-pool.sh, already built), one slot per parallel job, sized to the scheduler's job limit. Keep `SINK=own` for files already suspicious, if wanted. | −2.4 s per run (−35 % of an archive run); one VM less per job |
| 4 | **Host reports**: net-report 0.4–2.6 s (about 10 jailed `tcpdump` passes over the same pcap, each with bwrap and filter start), scratch-report 0.7–1.7 s (one jailed `debugfs` per directory; browser profiles make many) | host | net: one `tcpdump -e` pass, classified in awk/Rust; or read the pcap in Rust with a pcap parser (format, not libpcap). scratch: one `debugfs -f cmds` call per tree level (BFS batch), or one `rdump` into a jailed tmpfs, or a Rust ext4 reader. Generate the seccomp filter once per batch (each report script makes its own today). | 3–4 s → ≈ 0.5 s per open run; 1 s → 0.3 s per archive run |
| 5 | **Fixed per-VM start**: QEMU/jail/kernel load and power-off 1.0 s, kernel boot 1.0–1.1 s, init + sensor 0.3 s; **image hash check 45 s per batch** | host + guest | (a) **Warm pool of single-use VMs**: boot ahead to "sensor ready, waiting for the sample". Each VM is fresh and used once (no snapshot, no cloning). The sample is delivered after boot: the disk is attached at launch as an empty, fixed-size file that the host fills, then the host writes "go LEN TYPE TOOL" on a console only the host writes to. Moves ≈ 2.3 s off the critical path. (b) Uncompressed `vmlinux` via PVH (`-kernel vmlinux` with a PVH note) skips decompression (≈ 0.1–0.3 s); a smaller initramfs (15 MB now). (c) Image hash: fs-verity or dm-verity on the image files (verified as they are read), or hash once at install and cache by inode, size and mtime. | (a) latency −2.3 s per job (throughput unchanged); (b) −0.2 s per run; (c) −45 s per batch |

Smaller items:

- `scratch.ext4` and `results.raw` are 20 GB sparse files. They cost nothing until written,
  but the scheduler must count what is actually written (it charges an estimate per job).
- `TMPDIR` on a tmpfs puts every run's disks in RAM. Keep it on disk, as run-one.sh already
  warns.
- run-one.sh counts a run with `FILIA:exit 127` as complete. The scheduler treats 126/127 as
  "program did not start", a fault of the infrastructure, and retries later. run-one.sh and the
  Rust backend should do the same: such a run is never clean.

## 3. Scheduler design (scheduler.py)

```
scheduler.py [--policy sched|fifo|seq] [--max-jobs N] [--vcpus C] [--mem-mib M]
             [--sink own|shared] [--status FILE] [--out DIR] [--interval S] FILE... | @LIST
scheduler.py --simulate ...     same decisions, the cost model as the clock (no VMs)
```

**Jobs.** One job is one (file, program), the same unit as `run-one.sh`. Programs per type
are as in baseline.sh: zip → unzip, 7z, bsdtar; tar/gz/bz2/xz/zst → bsdtar, 7z; 7z → 7z, bsdtar;
rar → unrar, bsdtar; everything else → `open`. The type comes from the extension, or from
`file --mime-type` when there is none.

**Cost model.** The estimate is `base(kind) + per_MiB(kind) × size`, plus for archives
`0.02 s × size × expansion(type)`. Expansion is the extraction written twice, to the scratch
and results disks; tar 1×, zip 2×, 7z/gz 3×, bz2/xz 4×. Starting values on this host: archive
7 s + 0.06 s/MiB, open 37 s + 0.15 s/MiB, −2.4 s with a shared sink. They are corrected while
the batch runs: each kind keeps an EWMA of actual/estimate, applied to every queued job of
that kind. The lane (below) uses the uncorrected estimate, so a slow host does not move cheap
jobs into the long lane.

**Resource model.** A job is admitted only if all of these fit:

| Resource | Per job | Budget |
|---|---|---|
| vCPU | 1 (sample VM, `-smp 1`, `CPUQuota=100%`) + 0.25 for an own sink | `--vcpus` (default nproc − 1: the host keeps one for the reports, QEMU's I/O threads and the scheduler) |
| RAM | MEM + 512 MiB (the scope's `MemoryMax`) + 896 MiB for an own sink. MEM is 1024 for archive tools and 2560 for `open` | `--mem-mib` (default MemAvailable − 3 GiB) |
| disk in TMPDIR | size × (2 + 2 × expansion) + 64 MiB | free space − 2 GiB (checked with `statvfs` at each start) |
| uid slots | one `UIDSLOT` per running job (its sink gets +32768), from `--slot-base` (3000 here) | 4 × max jobs |
| count | | `--max-jobs` (default vCPU budget ÷ vCPU per job) |

**Priorities: fast result first.**

1. **Two lanes.** A job is *short* if its static estimate is below 15 s (archive tools on
   small and medium files), *long* otherwise (`open`, big archives). While short jobs are
   queued, long jobs may use at most `cap − ⌈cap × 0.34⌉` slots. So a long run never blocks
   the small ones, and the owner's "continue with another test while a long one runs" is the
   normal case. When no short job is waiting, long jobs take every slot.
2. **Short lane: shortest first.** The first program of each file goes before its others, so
   every file gets a first verdict early.
3. **Long lane: longest first** (LPT). A 200 MB archive or a long video starts early on the
   long lane instead of becoming the tail of the batch.
4. **No head-of-line blocking.** The first job in priority order that fits starts (backfill).
5. **Aging.** A job that waited more than max(60 s, 3 × its estimate) is promoted. If it does
   not fit, it reserves its RAM: other long jobs start only if the reservation still holds
   after them. Short jobs may still start, because they free their resources quickly.

**Backpressure.** Besides the budgets, new starts are held while the host stalls, measured by
the kernel's PSI (`/proc/pressure`): CPU *some* avg10 above 60 %, I/O *full* above 20 % or
memory *full* above 5 %. The host is shared with other batches, image installs (seen today:
5–10× slower runs during an install) and the reports. One job always runs.

**Time limits.** The guest gets `TIMEOUT = clamp(4 × estimate, 60 s (archive) or 120 s
(open), 600 s)`, and run-one.sh adds its own hard `timeout -s KILL`. The scheduler kills the
job's process group at TIMEOUT + 120 s.

**Retries.**

- A failed or incomplete run (no `== qemu exit`, `RUN INCOMPLETE`, rc ≠ 0) is retried once.
- *Infrastructure* failures do not count against that retry: the image changed or is missing,
  the sink did not come up, the program exited 126/127. They are retried up to 6 times, with a
  back-off of 30, 60, 90 … s. This was exercised for real when the main session swapped the
  image: 8 jobs failed with "sink.ext4 does not exist", and all 32 jobs finished.

**Status.** Every `--interval` seconds a line on stdout:

```
[  91.8s] done 6/32 (failed 0, retried 0) running 3 queued 23 | ETA 294s | new this time: 0 items in 0 files | open:video.avi 27/37s, bsdtar:archive.tar 14/20s, 7z:archive.tar 11/20s
```

plus a JSON status file, replaced atomically: running jobs with elapsed time, estimate and
slot; done, failed, retried and queued counts; ETA; "new this time" items and how many files
have any; time to the first result; the learned factors; one row per finished job (file, tool,
state, duration, new items, attempts, log). With `HOLD: io pressure 34%` when backpressure
holds. ETA = max(remaining estimated work ÷ capacity, longest queued job). A summary JSON with
every start and end is written at the end.

## 4. Results

### 4.1 Simulation (the cost model as the clock)

A synthetic corpus of 300 files, with type and size mixed as on a file share: 30 % images,
15 % PDF, 15 % audio/video, 40 % archives; log-normal sizes from bytes to 800 MB. Same model
for every policy; times in seconds.

| Host | Sink | Policy | Jobs at once | Makespan | First result | All short jobs done | Mean first result per file |
|---|---|---|---:|---:|---:|---:|---:|
| this VM, 9 vCPU / 25 GB for VMs | own | fifo, 4 at a time | 4 | 2291 | 7 | 2259 | 1145 |
| | own | fifo, 7 at a time | 7 | 1404 | 7 | 1374 | 702 |
| | own | **sched** | ≤ 7 (RAM) | 1460 | 7 | **336** | **576** |
| | shared | fifo, 7 | 7 | 1151 | 5 | 1120 | 573 |
| | shared | **sched** | ≤ 9 | **979** | 5 | **184** | **367** |
| bare metal, 16 threads / 32 GB | shared | fifo, 12 | 12 | 818 | 5 | 789 | 406 |
| | shared | **sched** | ≤ 15 | 818 | 5 | **115** | **292** |
| bare metal, 32 threads / 64 GB | shared | fifo, 24 | 24 | 385 | 5 | 355 | 191 |
| | shared | **sched** | ≤ 31 | 400 | 5 | **62** | **145** |

What the simulation shows:

- Against fifo with the same number of jobs at once, `sched` gives about the same makespan
  (−15 % to +4 %; LPT on the long lane keeps the tail short).
- Every short (archive) job is done 4–8× sooner, and the mean time to a file's first result
  is 25–40 % lower.
- The shared sink is worth about 30 % of throughput.
- Going from a fixed 4 at a time to the resource rule is worth 2–5×.

On the small test set (32 jobs, 24 files; simulated, 3 jobs at once, input order shuffled):
fifo makespan 292 s, first result at 37 s, all archive jobs done at 218 s. `sched`: makespan
283 s, first result at 7 s, all archive jobs done at 98 s. Sequential: 811 s.

### 4.2 Real runs on this host

Test set: the image's own harmless files (mkbenign: 4 videos, 4 audio files, 9 images, 1 PDF,
zip/tar/7z/tar.gz) plus a 200 MB tar and a 50 MB zip of random data. That is 32 jobs. At most 3
jobs ran at once, which is 6 VMs with their own sinks, to leave room for the main session.

| Run | Makespan | First result | Notes |
|---|---:|---:|---|
| sched, 3 jobs, own sinks (first try) | 364 s | 33 s | **Not usable as a measurement.** It ran during the main session's image install (load 9–12, so archive jobs took 33 s instead of 7 s); from t ≈ 60 s on it ran against the broken image (viewers exit 127, so "open" took 1–15 s instead of 30 s); 8 jobs failed with "sink.ext4 does not exist" and were retried. All 32 jobs finished: retries and backpressure worked. |
| **fifo, 3 at a time** (image of 03:29, working; input order shuffled) | **419 s** | **38.9 s** | all small archive jobs done at **316 s**; mean first result per file 227 s; sum of job times 1183 s; load 7–11 (the main session ran too, and installed another image at 03:37–03:40) |
| **sched, 3 jobs** (directly after) | **425 s** | **38.0 s** | all small archive jobs done at **56 s** (**5.6× sooner**); mean first result per file 198 s (−13 %); sum of job times 1146 s. It started just as `sink.ext4` was being replaced: all 32 first starts failed at once as infra, were held 30 s and retried, so about 30 s of its makespan and first result is that back-off. PSI held new starts several times ("HOLD: memory pressure 5%"). |
| sched without `init_on_free`, sequential | – | – | stopped at the 2-hour limit; to repeat: `~/.cache/filia-sched/chain.sh` (fifo 3, sched 3, sched with `HARDEN` without `init_on_free`) |

Under the host's load, an `open` run took 55–80 s instead of 30–37 s, and the guest boot alone
took 10 s with `init_on_free` (`FILIA:boot 10.27` on the JPEG probe at 03:32). The same
makespan with 5.6× earlier archive results matches the simulation. A real sequential run was
not made. By the sum of job times measured under the same load (1146–1183 s), sequential would
take about 2.8× as long as 3 jobs at once.

Earlier measurements of parallel scaling on this host, from ANALYSIS-HOST.md §8 (bsdtar on a
small zip, everything on): 4.98 s one at a time → 1.15 s per file at 4 parallel, and 0.27 s
per file at 10 parallel (older image). Parallelism scales almost linearly up to the vCPU count.
This is the assumption the simulation makes.

## 5. How many VMs at once: the rule

Per job (current settings):

- vCPU = 1, + 0.25 with an own sink;
- RAM with `init_on_free=1`: archive 1.5 GiB, open 3.0 GiB, + 0.9 GiB for an own sink, all of
  it resident;
- RAM without `init_on_free`: about 0.3 and 1.3 GiB resident. Keep budgeting by MemoryMax for
  safety, but the host then actually has the headroom.

```
jobs_cpu = floor((threads − 1) / (1 + 0.25·own_sink))
jobs_ram = floor((RAM − 3 GiB − sink_pool) / (f_open·3.0 + (1 − f_open)·1.5 + 0.9·own_sink))   [GiB]
jobs     = min(jobs_cpu, jobs_ram)          (the scheduler checks RAM per job, so a mix packs better)
```

`f_open` is the share of running jobs that are `open`. The sink pool is about 0.5 GiB with a
shared sink.

| Host | Threads − 1 | RAM for VMs | All archive jobs | All `open` jobs | Mixed (½ open) | Recommended `--max-jobs` |
|---|---:|---:|---:|---:|---:|---:|
| this VM, 10 vCPU / 31 GB, shared sink | 9 | ≈ 27 GiB | 9 (CPU) | 9 (RAM 9.0) | 9 | **8–9** |
| same, own sinks | 7 (CPU) | | 7 | 7 (RAM 6.9) | 7 | **6–7** |
| bare metal 32 GB, 8 cores / 16 threads, shared | 15 | ≈ 28 GiB | 15 | 9 (RAM) | 12 | **12** (RAM checked per job) |
| bare metal 64 GB, 16 cores / 32 threads, shared | 31 | ≈ 60 GiB | 31 | 20 (RAM) | 26 | **24–26** |
| 64 GB without `init_on_free` (open ≈ 1.3 GiB resident) | 31 | | 31 | 31 | 31 | CPU-bound: **31** |

On SMT hosts, count threads, but expect only about 1.3× from the second thread of a core. The
VMs are 1 vCPU each and partly wait on I/O, so threads − 1 is still right. Hosts with less than
1 GB/s of disk write become disk-bound for big archives: the extraction is written twice
(scratch, then the results tar). The PSI backpressure catches that.

## 6. Recommendations for the Rust backend

1. **Schedule (file, program) jobs, not files**, with the resource model above (vCPU, RAM by
   MemoryMax, TMPDIR bytes, uid slots, sink slots). Two lanes: short jobs first, long jobs
   longest first. Backfill, aging with a RAM reservation, PSI backpressure. Learn the cost per
   program, type and size bucket, and keep it between batches (per image version).
2. **Split `open` into viewer groups as separate jobs** (CLI decoders / thumbnailers / GUI
   viewers / each browser). This parallelises across the host, gives each viewer a cgroup and
   baseline of its own (B3), and makes costs visible to the scheduler. Then `-smp 1` stays
   right.
3. **Drop `init_on_free=1`** and keep `init_on_alloc=1`: faster, steadier boots, and 2–8× the
   VMs per GB.
4. **Shared sink pool sized to the job limit** by default (about 30 % more throughput);
   `SINK=own` as an escalation for files already suspicious.
5. **A warm pool of single-use VMs:** each booted, sensor ready, waiting for its sample on a
   host-only console. The pool depth is the number of free job slots, so a warm VM never holds
   resources a running job could use. This takes about 2.3 s off the time to a file's first
   result. No snapshots or cloning.
6. **Reports in-process:** a pcap parser and an ext4 directory walker in Rust, jailed as a
   worker with seccomp (read-only input, no network), the filter built once per batch. Report
   steps run on a separate small thread pool, so the next VM starts while the last one's
   reports are written.
7. **Pin the image per batch:** open the image files once (fds) and bind them from the fds, so
   an install in the meantime cannot change or break a batch. Install by renaming into place.
   Verify the image with fs-verity or dm-verity, or a cached hash, instead of 45 s of
   `sha256sum`.
8. **Fail closed on infrastructure errors:** exit 126/127, a missing image, a sink that is not
   ready. Retry these later and never report them as a result (run-one.sh currently counts exit
   127 as complete).
9. **Chromium:** it aborted in 1.5 s on every file (rc=134) with the 03:08 image; the 03:29
   image shows rc=0. Re-measure the cost of `open` with a working Chromium (expect about Firefox's).
10. **Status as a stream:** one JSON line per job start, end, retry or hold, plus a periodic
    summary (done/running/queued, ETA, "new this time"). The UI shows results as they arrive,
    first verdicts per file first.
