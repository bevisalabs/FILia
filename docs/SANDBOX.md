# FILia – Sandbox: opening archives with the real programs

Status: **add-on, off unless used** (`filia sandbox`). Nothing else in FILia calls it.
Linux containers only, run by podman or docker (on macOS and Windows through their Linux VM).

ZIP, 7z and RAR programs are favourite targets: WinRAR CVE-2023-38831, CVE-2025-6218 and
CVE-2025-8088 (exploited), 7-Zip CVE-2025-11001/11002 (symlinks leave the target folder),
libarchive CVE-2025-5914 (RAR reader). FILia's own unpackers are pure Rust; this add-on answers a
different question: *what would happen if a person opened this file with the usual program?*

## How VirusTotal does it, and what FILia takes from it

VirusTotal's in-house sandboxes (Jujubox, Zenbox, CAPE, Zenbox Linux and others) run each
sample in a throw-away virtual machine **without internet**, record API or system calls (Frida
hooks, Sysmon, strace-like tracers), the files written, processes started and network attempts
(a pcap even with no route out), and turn that into signatures. FILia does the same on a
smaller scale, offline and on the user's machine:

| VirusTotal sandbox | FILia sandbox |
|---|---|
| fresh VM per sample, reverted afterwards | fresh container per program run, removed afterwards (`rm -f`) |
| no internet; network attempts still recorded | `--network=none`; `socket`/`connect` calls recorded |
| API/syscall hooks (Frida, Sysmon) | `strace -f` inside the container |
| files dropped | the engine's own `diff` of the container (outside view) + canary files |
| signatures, MITRE mapping | findings FM-080 … FM-089 |

A container shares the host kernel, unlike a VM. `open` therefore picks the strongest runtime the
engine offers: Kata Containers (a registered `kata*` runtime, or the shim
`containerd-shim-kata-v2` on PATH, used as `io.containerd.kata.v2`: each run in its own
lightweight VM, same commands and image), else gVisor (`runsc`/`gvisor`, or its shim) (a user-space kernel between the programs and the
host), else the plain container (`--runtime runc` to choose that explicitly). Without it, `open` says that it runs on the host kernel, and it
warns when the engine runs as root (rootful Docker): prefer rootless podman or rootless Docker.
Neither Kata nor gVisor has been tested with this add-on yet (neither could be installed where
it was built); `filia sandbox check` and the tests show whether the outside diff works with them.

## Where it runs: a dedicated analysis machine

The sandbox runs on a dedicated analysis machine (at least 2 modern multi-core CPUs and 32 GB of
RAM), never on the machine whose files are scanned. That changes the trade-offs:

* **VMs are affordable**, so a VM per run is the target boundary, not a container on the shared
  kernel. 32 GB holds 6–8 analysis VMs of 2–4 GB at once.
* **Linux guests:** Kata Containers ([Docker: alternative runtimes](https://docs.docker.com/engine/daemon/alternative-runtimes/)) as the engine's runtime puts each run in a microVM (Cloud
  Hypervisor, QEMU or Firecracker on KVM) with the same image, the same `filia sandbox` commands
  and the same outside diff. Install Kata on the analysis machine; `open` picks it automatically.
* **Windows guests (later):** a Windows VM on QEMU/KVM with libvirt, started from a clean snapshot
  with a throw-away overlay disk per run and no network device. To reuse existing work, the
  candidate is [CAPEv2](https://github.com/kevoreilly/CAPEv2) (open source, the engine behind
  VirusTotal's CAPE sandboxes), which already does Windows analysis with an in-guest monitor.
  The outside view stays the same idea: after the run, libguestfs (`virt-diff`, `virt-win-reg`)
  compares the overlay disk with the snapshot from the host, files and registry, without trusting
  anything inside the guest. That makes WinRAR and Windows Explorer testable, which the Linux
  programs cannot replace. The Windows image and its licence come from the user.
* **A VM per run is required.** Without Kata Containers, `open` refuses unless
  `--allow-shared-kernel` is given (then gVisor if present, else the host kernel, with a warning;
  also a warning when the engine runs as root).
* **Block outbound traffic on the analysis machine itself** (host firewall), in addition to
  `--network=none`, so that a run which escaped its VM still cannot reach out.
* Everything shown from a run (file names, paths, program output in evidence) is escaped for the
  terminal: control characters and bidirectional overrides appear as `\u{…}`.
* A compromised analysis VM or machine must not reach the scanned data: the file is copied in,
  results come back as text, and the analysis machine has no access to the libraries it checks.

## Cost and run model (300,000 files, 1 TB on HDD)

Measured on the build machine (4 vCPU, Docker with runc, no VM; Kata numbers still to measure):

| Step | Time |
|---|---|
| a container run, nothing in it (`docker run --rm … true`) | 0.18 s |
| one `filia sandbox open` of a small archive with one program (create, copy in, run, diff, link walk, remove) | 0.7 s |
| bsdtar extracting a 500 MB tar of 2,000 files, plain | 0.27 s |
| the same under strace with `--seccomp-bpf` (only traced calls stop) / without it | 1.0 s / 2.9 s |
| the same through `filia sandbox open` end to end (500 MB in, extract, 500 MB out for the link walk) | 5.2 s |
| a Firecracker microVM boot, from its [specification](https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md) | ≤ 125 ms to init, ≤ 5 MiB overhead |

Reading 1 TB from an HDD at 150–250 MB/s takes 1.2–2 hours; the static scan is bound by that.
The sandbox must not add a second pass of that size, so it runs **after** the static scan, on a
selection, from copies on NVMe or RAM:

| Selection | Files (estimate) | Cold VM per run, 2 programs, 8 in parallel | Warm pool (~0.15 s fixed) |
|---|---|---|---|
| suspicious: static findings ≥ medium | a few hundred | 1–3 min | < 1 min |
| all archives, compressed files and PDFs | ~5,000 (2 % of 300k) | ~20 min | ~5 min |
| all files | 300,000 | ~21 h | ~3 h |

Run model:

1. `filia scan --inspect` (static stages, archives opened by FILia's own pure-Rust code) writes
   the result. Archive opening there goes on by default once the sandbox approach is settled.
2. Optionally afterwards: `filia sandbox run result.filia --select suspicious|containers|all`
   (`--min medium` for "suspicious") copies the selected files from the HDD to NVMe/RAM once,
   runs them in parallel VMs, and adds the sandbox findings to the same result. Proposed config
   keys: `sandbox.enabled`, `sandbox.select`, `sandbox.min_severity`, `sandbox.parallel`,
   `sandbox.runtime`, `sandbox.timeout`, `sandbox.disk`. Not built yet: today `filia sandbox open`
   takes files.

Pre-warmed and reused VMs:

| Option | Fixed cost per file | Security |
|---|---|---|
| a new VM per run (Kata today) | ~0.5–1 s (to measure) | each file in a pristine VM: strongest |
| **pool of VMs restored from a snapshot per file** (Firecracker or Cloud Hypervisor snapshots; libvirt snapshots for Windows) | milliseconds to ~0.1 s for Linux; seconds for Windows | as strong as a new VM, if memory and disk are both restored: **recommended target** |
| long-lived VM, new container per file inside it | ~0.2 s | an escape from one container owns the VM and can falsify later results until it is recycled; recycle every N files and at once after any high finding |
| long-lived VM, no reset | ~0 | a file can plant something that changes every later verdict: not acceptable |

A snapshot pool needs FILia to drive the VMM directly instead of through Docker; that is the next
backend after the container one.

## Use

```sh
filia sandbox check            # engine, rootless or not, gVisor, image
filia sandbox build            # once; the only step that needs the network (Ubuntu packages)
filia sandbox open suspicious.zip invoice.rar report.pdf   # needs Kata Containers (a VM per run)
filia sandbox open x.7z --tool 7z --json --fail-on high
filia sandbox open x.zip --allow-shared-kernel             # without Kata: gVisor or the host kernel
filia sandbox open x.bin -- sh -c 'file {in}'              # any program in the image
filia sandbox clean            # remove containers left by an interrupted open (Ctrl-C)
```

To use it without any network, build once and move the image: `docker save filia-sandbox:<version>`
and `docker load` on the offline machine. Every run uses `--pull=never`.

## One run

1. `create` from the local image: `--network=none --cap-drop=ALL --security-opt=no-new-privileges`,
   `--pids-limit=256`, `--memory=2g`, user `sandbox` (uid 1000).
2. The file is streamed in as a one-file tar (`cp -`), as `/sandbox/in/input.<type>`. The
   original is never mounted, so nothing can reach it.
3. `start -a`: `/opt/filia/run` starts the program under `strace -f -y` in `/sandbox/out`; the log
   comes back on stderr, the program's output on stdout. Time limit per run (`--timeout`, 300 s).
   Disk limit per run (`--disk`, 20 GiB of writes in the container, checked from outside every
   2 s): an extraction bomb is stopped and reported, never silently cut. The engine keeps no log
   of the run (`--log-driver=none`), so the trace does not pile up on the host either.
4. `diff`: every file added, changed or deleted anywhere in the container. `/home/sandbox` holds
   canaries (`.bashrc`, `.profile`, `.ssh/authorized_keys`, `.config/autostart`, `.local/bin`,
   `Desktop`, a Windows `Startup` folder), writable on purpose, so an attempt shows up there.
5. `cp <id>:/sandbox/out -`: the extraction folder is streamed out as tar and only its headers
   are read. Every symbolic link is followed through the others the way the kernel would, so a
   chain such as `d/s -> .` plus `t -> d/s/s/s/../../../home/...` is caught although each step
   looks harmless. Nothing extracted is ever written on the host.
6. The container is removed.

Programs by type: ZIP → unzip, 7z, bsdtar · 7z → 7z, bsdtar · RAR → unrar, bsdtar ·
tar/gzip/bzip2/xz/zstd → bsdtar, 7z · PDF → pdfdetach, pdftotext · other → 7z, bsdtar.

## Findings

Rule IDs are proposals until the rules are added to FILia-detect.

| Rule | Signal | Severity | Seen by |
|---|---|---|---|
| FM-080 | `sandbox:canary` – the home folder changed | high | diff |
| FM-081 | `sandbox:write-outside` – files changed outside the target folder | high | diff |
| FM-082 | `sandbox:write-attempt` – a write outside the target folder, also refused ones | high | strace |
| FM-083 | `sandbox:link-out` – a symbolic or hard link pointing out of the target folder (or a loop) | high | links followed from outside, strace |
| FM-084 | `sandbox:exec` – the program started, or tried to start, other programs | high | strace |
| FM-085 | `sandbox:net` – network sockets or connection attempts | high | strace |
| FM-086 | `sandbox:crash` – the program crashed (SIGSEGV, SIGABRT …) | medium | strace, exit status |
| FM-087 | `sandbox:timeout`, `sandbox:oom`, `sandbox:disk-limit` – stopped at a limit | medium | engine |
| FM-088 | `sandbox:not-run`, `sandbox:no-trace` – the program did not run, or the monitor did not work: the file was not checked | medium | exit status |
| FM-089 | `sandbox:temp-files`, `sandbox:tool-error` | info | diff, exit status |
| FM-090 | `sandbox:escape-call` – `ptrace`, `unshare`, `mount`, `bpf`, `memfd_create`, `io_uring_setup` and other calls no unpacker needs | high | strace |

A clean sandbox result is never evidence that a file is safe and never lowers a finding of the
static checks: the programs here are patched Ubuntu builds, and an exploit aimed at another
program or version (WinRAR, an older 7-Zip) does not run here. What the sandbox shows well are
path and link tricks, programs started, network attempts and crashes.

The diff is taken by the engine from outside and cannot be forged from inside. The strace log
comes from inside the container: a program that took over the container could forge or hide
lines in it, which is why it adds detail and refused attempts, while the diff gives the verdict.

## Limits and next steps

* Its benefit over the static checks is not measured yet. Plan: run the archive and media corpus
  of FILia-detect-train through both and count what only the sandbox finds (so far: link chains
  that a name check cannot resolve, and the behaviour of the real programs).
* Trust: the engine's diff, the link walk and the disk watchdog are seen from outside; the strace
  log comes from inside. A monitor outside the container (gVisor's syscall log, seccomp
  user-notify, or eBPF) is the most important next step, with gVisor or a microVM as the default.

* Linux programs only for now; Windows programs (WinRAR, Explorer) come with the Windows VM
  backend described above.
* `strace` can be noticed by malware. A host-side monitor (gVisor's own syscall log, or eBPF with
  Tetragon/Tracee, both need root) is the stronger option.
* Media files (idea under review; the review recommends running every media file, also those the
  static checks found clean, once VMs are in place): the same chamber with ImageMagick, ffmpeg/ffprobe, exiftool,
  gdk-pixbuf, Ghostscript and poppler. Needs recorded reads (file disclosure is the main media
  attack) with read canaries, a baseline of normal reads and programs per tool (measured on files
  the static checks found clean), and licence checks (Ghostscript is AGPL).
* Not yet part of `filia inspect`: a later `--detonate` passes containers flagged by stages 1–3
  to this add-on and adds the findings to the report.
