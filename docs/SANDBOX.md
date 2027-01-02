# FILia – Sandbox: opening archives and media with the real programs

Status: **phase 5 of a scan, off unless `[sandbox] enabled = true`** (the `analysis` profile of
`filia config init` turns it on); `filia scan FILE` opens one file with it, and `filia bundle`
prepares, installs and checks it (owner, 26 Dec 2026: the setup decides what a scan analyses;
the old one-off commands `filia sandbox open|run` are deprecated aliases until 0.3.0).
**Linux hosts only** (the deep analysis): FILia builds the sandbox only on Linux; on macOS and
Windows the sandbox parts of `filia bundle` say so, phase 5 records its selection as `not-run` and opens nothing,
while duplicate finding and the static checks work there as usual. Windows *guests* (a Windows
VM on the Linux analysis machine) stay planned. Every option is a key of the `[sandbox]` table of
the scan configuration (`docs/filia.example.toml`), for the scan and the one-off commands alike.

Two back ends (`[sandbox] engine`):

* **`"vm"`, the analysis host's sandbox** (the `analysis` profile's choice since 22 Dec 2026):
  FILia's own KVM VMs, a fresh single-use VM per program run, QEMU jailed (uid of its own,
  systemd scope, bubblewrap, seccomp), an eBPF sensor in the guest, the network always on
  against a sink VM, a baseline per program and file type, and the Android guest when selected.
  **No container engine and no Docker** on the analysis host. The guest images come as
  sub-bundles built online and installed offline (section "The VM sandbox: engine vm" below;
  host setup in [ANALYSIS-HOST.md](ANALYSIS-HOST.md)).
* **`"auto"`, `"podman"`, `"docker"`: containers** (the first version, described from "The container
  back end" on): one container per program run, with Kata Containers (a VM per run; the engine is then
  Docker, Kata does not support Podman) or gVisor if installed. Kata has never run with FILia
  (TESTING.md part C).

ZIP, 7z and RAR programs are favourite targets: WinRAR CVE-2023-38831, CVE-2025-6218 and
CVE-2025-8088 (exploited), 7-Zip CVE-2025-11001/11002 (symlinks leave the target folder),
libarchive CVE-2025-5914 (RAR reader). FILia's own unpackers are pure Rust; this add-on answers a
different question: *what would happen if a person opened this file with the usual program?*

## The VM sandbox: engine vm

The flow on an offline analysis host (Arch Linux in the examples; ANALYSIS-HOST.md has every
prerequisite and Debian/Fedora names):

```sh
# online machine (bundle host): Docker or Podman; for Android also KVM and an x86-64-v3 CPU
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git && cd FILia
filia config init --yes        # the analysis profile; for the phone: guests = ["linux", "android"] in filia.toml
filia bundle prepare --source . --out ~/bundles
#   -> filia-bundle-V.tar (the Linux and Android sub-bundles and the selected models, one
#      SHA256SUMS) and filia-bundle-V.tar.sha256; with --kit one filia-kit-V.tar with everything,
#      unpacked and started with ./run.sh on the analysis host

# analysis host (offline): the release binary (or the offline build, ANALYSIS-HOST.md), the
# same filia.toml, then
sudo "$(filia bundle scripts)/vm/setup-analysis-host.sh" --role analysis --apply [--android]
filia bundle install filia-bundle-V.tar   # every hash checked first; read-only, ~/.local/share/filia/vm/V;
                                          # the Linux baseline; Android installed, activated (snapshot) and
                                          # its baselines learned from ~/.local/share/filia/android-samples
filia bundle check                        # host checks, models, bundles, baselines, sink, Android
filia scan /data                          # the analysis profile: static checks, then the VM sandbox
filia scan suspicious.zip                 # one file: every engine, one row each
```

After a reboot the Android templates are gone from the RAM folder; the first scan that needs the
phone activates it again by itself (said on stderr; `filia bundle check` shows the state): from
the snapshot kept on disk, with the baselines learned for it, in about a minute. The
deprecated commands (`filia sandbox build|install|activate|baseline|check`) still work until
0.3.0; `filia sandbox baseline --android DIR` (the phone's baselines from another folder) has no
new name yet.

With `engine = "vm"`:

* **The scripts come with the binary.** `vm/` and `android-spike/` (the reviewed shell and
  Python scripts that drive QEMU, the jail, the sink and the reports) are built into `filia`;
  on first use they are written read-only to `~/.local/share/filia/scripts/VERSION-ID/` and
  compared byte for byte with the built-in copy before every use (a changed, extra or writable
  file is refused, never repaired). `setup-analysis-host.sh` and `host-check.sh` are in that
  folder too, so the analysis host needs no clone of the source. `[sandbox] vm_scripts` points
  at a source tree instead (development).
* **What runs.** Per file, by content for archives and PDFs and by extension otherwise, the
  programs `vm/baseline.sh` learns: `unzip`, `7z`, `bsdtar` for zip; `bsdtar`, `7z` for tar
  and compressed files; `7z`/`unrar` and `bsdtar` for 7z/RAR; `open` (every viewer,
  thumbnailer and headless browser of the type) for everything else. With `android` selected
  and activated, every file the phone opens (png, jpg, webp, heic, avif, gif, mp4, mkv, webm,
  3gp, mp3, flac, ogg, wav, m4a, pdf, zip by extension) also goes through the phone. Each
  program run is `vm/run-one.sh FILE TOOL TYPE` (each argument on its own, no shell, absolute
  paths) with a uid slot of its own (3000–31999); an Android run is
  `android-spike/android-run.sh FILE OUT`.
* **Environment.** FILia clears the environment of every script down to `HOME`, `USER`,
  `LOGNAME`, `XDG_*`, `DBUS_SESSION_BUS_ADDRESS`, `TMPDIR` and sets a fixed `PATH`, so nothing in
  the caller's shell (`LIMITS=0`, `NET=0`, `HARDEN=`, `VIEW=usr`, `KEEP=1`) can weaken a run;
  the scripts get TERM when FILia ends (`setpriv --pdeathsig`), so no VM outlives it, and Ctrl-C
  stops the runs and the sinks FILia started.
* **Sinks.** The Linux runs share one sink VM (`vm/sink-pool.sh`, uid slot 65000; started for
  the batch unless one runs, stopped afterwards unless a run of another process still uses it:
  `sink-pool.sh stop-idle`); the Android runs get a sink of their own (slot 65001). One Android
  batch at a time per host (one run folder `$VB/run`, one sink slot).
* **Scheduling.** Runs start as RAM and CPUs allow: RAM = MemAvailable − 3 GiB at the start
  (minus the sinks: 0.75 GiB + 64 MiB per slot), CPUs = all but one; a Linux run counts its guest
  plus 512 MiB (1.5 GiB, 3 GiB for `open`) and one CPU, an Android run 6 GiB and 4 CPUs, and one
  Android run at a time (one run folder and sink slot). In a scan the phone's runs are a phase of
  their own after the rest has written its result, in the background, on every file in scope it
  opens (owner, 2 Jan 2027; [USAGE.md](USAGE.md#sandbox-phase-5-optional-after-the-static-scan),
  `sandbox.android_max_time`). `[sandbox] parallel` caps the number of
  runs. In queue order, the first job that fits starts (a job passed over 8 times then waits for
  room). `max_time`: no run starts after it; a file of which some programs ran gets an FM-108
  finding for the ones that did not.
* **Results.** `run-one.sh` writes `RESULT_DIR/{items,new,status}`, `android-run.sh`
  `OUT/{items,new,missing,background,status}`; FILia reads them size-capped and as hostile text
  and turns **what the baseline does not explain** into findings (table below). Without a
  baseline only the items no baseline removes (incomplete runs, kernel faults, canaries, crashes,
  sensitive opens, privilege, exec from writable folders …) are findings; the rest is one FM-113
  info finding saying the run was not compared. A run that did not happen is an FM-108 finding.
* `[sandbox]` keys used: `guests`, `timeout` (per program run, the guest's `TIMEOUT`), `tools`
  (`unzip`, `7z`, `bsdtar`, `unrar`; the PDF tools mean `open`), `parallel`, `max_time`,
  `vm_version`, `vm_scripts`; `runtime`, `allow_shared_kernel`, `memory`, `disk` are the
  containers' only. A custom command (`open -- COMMAND`) needs a container engine.

**Tested** on 22 Dec 2026 on the nested development host (Linux path end to end: see the PR and
TESTING.md part CV). The Android path ran end to end through `filia` on 23 Dec 2026 (nested x86-64-v3 host:
build, install, activate, both baselines, check, open, scan with phase 5; report section 19 of
docs/research/Android Phase A spike 2026-12-18.md).

## The container back end

The rest of this page up to "Sub-bundles" describes the containers (`engine = "auto"`, `"podman"`, `"docker"`); findings, sub-bundles and the watermark quick start apply to both back ends.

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
| signatures, MITRE mapping | findings FM-100 … FM-110 |

A container shares the host kernel, unlike a VM. With `sandbox.runtime = "auto"` the sandbox
therefore picks the strongest runtime the engine offers: Kata Containers (a registered `kata*` runtime, or the shim
`containerd-shim-kata-v2` on PATH, used as `io.containerd.kata.v2`: each run in its own
lightweight VM, same commands and image), else gVisor (`runsc`/`gvisor`, or its shim) (a user-space kernel between the programs and the
host), else the plain container (`sandbox.runtime = "runc"` to choose that explicitly;
`"kata"` means Kata Containers or no run at all). On the host kernel the sandbox says so, and it
warns when the engine runs as root (rootful Docker): prefer rootless podman or rootless Docker.
Neither Kata nor gVisor has been tested with this add-on yet (neither could be installed where
it was built); `filia bundle check` and the tests show whether the outside diff works with them.

## Where it runs: a dedicated analysis machine

The sandbox runs on a dedicated analysis machine (at least 2 modern multi-core CPUs and 32 GB of
RAM), never on the machine whose files are scanned. That changes the trade-offs:

* **VMs are affordable**, so a VM per run is the target boundary, not a container on the shared
  kernel. 32 GB holds 6–8 analysis VMs of 2–4 GB at once.
* **Linux guests:** Kata Containers ([Docker: alternative runtimes](https://docs.docker.com/engine/daemon/alternative-runtimes/)) as the engine's runtime puts each run in a microVM (Cloud
  Hypervisor, QEMU or Firecracker on KVM) with the same image, the same `filia scan` and `filia bundle`
  commands and the same outside diff. Install Kata on the analysis machine; `open` picks it automatically.
* **Windows guests (later):** a Windows VM on QEMU/KVM with libvirt, started from a clean snapshot
  with a throw-away overlay disk per run and no network device. To reuse existing work, the
  candidate is [CAPEv2](https://github.com/kevoreilly/CAPEv2) (open source, the engine behind
  VirusTotal's CAPE sandboxes), which already does Windows analysis with an in-guest monitor.
  The outside view stays the same idea: after the run, libguestfs (`virt-diff`, `virt-win-reg`)
  compares the overlay disk with the snapshot from the host, files and registry, without trusting
  anything inside the guest. That makes WinRAR and Windows Explorer testable, which the Linux
  programs cannot replace. The Windows image and its licence come from the user.
* **A VM per run is required.** Without Kata Containers the sandbox does not run unless
  `sandbox.allow_shared_kernel = true` (then gVisor if present, else the host kernel, with a
  warning; also a warning when the engine runs as root).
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

1. `filia scan` runs the static stages (with `inspect.enabled`) and then **phase 5**, when
   `sandbox.enabled = true`. Which files: `sandbox.select`:
   * `"suspicious"`: a static finding of at least `min_severity`, or one raised by
     `also_signals` (default: archives in any form – disguised, appended, in metadata, attached
     to a PDF – everything about unpacking them, and archives or PDFs not fully checked), or of
     `also_rules` (rule ids; empty by default). Signals are the facts behind the rules, so the
     selection does not hardcode rule ids;
   * `"containers"`: archives, compressed files and PDFs by their first bytes;
   * `"in-scope"`: every archive, PDF and media file the inspection reads by content
     (`inspect.scope`), files whose static check was incomplete (an archive not opened, a PDF
     not fully read, a guard stop) first, then flagged ones by severity;
   * `"all"`: every file.

   Identical copies and hardlinks are opened once. `sandbox.max_time` is the time budget of the
   phase (e.g. `"8h"`): no file is started after it, the ones in progress finish, and the files
   not reached are listed in the result (status `partial`). Each selected file is streamed once
   from where the scan found it into its container (the image and the containers live on the
   engine's storage: put that on NVMe or RAM). `sandbox.parallel` runs go at a time (0: the
   smaller of half the CPUs and memory / 3 GiB), and as many are prepared ahead. The findings
   join the static ones in the same result; `filia scan --serve` shows the progress and every
   finding as it comes.
2. When the sandbox cannot run (no engine, no image, no VM runtime and no
   `allow_shared_kernel`), the scan says so at the start, still runs and writes the static
   result, records the selection with status `not-run` and the reason, and exits with status 1.
3. Later, on an existing result: `filia scan --update result.filia -o new.filia` with the sandbox
   on in the setup, or the deprecated `filia sandbox run result.filia` (until 0.3.0; same keys; the configuration
   stored in the result applies unless a file is given or found; `--dry-run` only lists the
   selection; `-o other.filia` writes elsewhere). Sandbox findings of the files opened again
   replace those of the earlier run.

Measured with the plain runtime on the 4-vCPU build machine, small archives, one program each:
0.43 s per file one at a time, 0.26 s with `sandbox.parallel = 2`, 0.21 s with 4.

Pre-warmed and reused VMs:

| Option | Fixed cost per file | Security |
|---|---|---|
| a new VM per run (Kata today) | ~0.5–1 s (to measure) | each file in a pristine VM: strongest |
| **pool of VMs restored from a snapshot per file** (Firecracker or Cloud Hypervisor snapshots; libvirt snapshots for Windows) | milliseconds to ~0.1 s for Linux; seconds for Windows | as strong as a new VM, if memory and disk are both restored: **recommended target** |
| long-lived VM, new container per file inside it | ~0.2 s | an escape from one container owns the VM and can falsify later results until it is recycled; recycle every N files and at once after any high finding |
| long-lived VM, no reset | ~0 | a file can plant something that changes every later verdict: not acceptable |

**What is built: the pool keeps "one fresh VM per file".** Phase 5 (and the deprecated `filia sandbox run` and `open`) prepare
the next runs ahead (container created, file copied in) while others run, and every run still
uses its own container, once. With Kata Containers that is a VM of its own. The boot itself is
taken off the critical path by Kata's **VM cache**, which keeps VMs booted ahead and hands each
one out once; unlike Kata's VM templating, cached VMs share no memory (templating shares the
kernel and agent memory read-only, open to cross-VM side channels such as CVE-2015-2877, so it
is not recommended here). Setup on the analysis machine, from the
[Kata how-to on the VM cache](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/what-is-vm-cache-and-how-do-I-use-it.md)
(VM cache works with QEMU only; untested with FILia so far):

```toml
# /etc/kata-containers/configuration.toml
[factory]
vm_cache_number = 8                       # VMs kept booted, e.g. = sandbox.parallel
vm_cache_endpoint = "/var/run/kata-containers/cache.sock"
```

```sh
sudo kata-runtime factory init            # starts the cache server; keep it running (systemd)
filia bundle check                        # engine, image, and (Docker only) the runtimes it knows
filia scan --update scan.filia -o new.filia --set sandbox.enabled=true --set sandbox.select=containers --set sandbox.parallel=8
```

If the cache is not fast enough, the alternative is FILia driving Firecracker or Cloud
Hypervisor directly and restoring a snapshot per file; that needs a guest agent and a VM image
of its own and is not built.

## Use (containers)

```sh
filia bundle check             # engine, rootless or not, runtimes, image; and whether phase 5 can run
filia bundle prepare           # once; builds the image on this machine; the only step that needs the network
filia scan                     # with [sandbox] enabled = true in ./filia.toml: phase 5 after the static scan
filia scan suspicious.zip      # one file, every engine; needs Kata Containers (a VM per run)
filia scan x.7z --set 'sandbox.tools=["7z"]' --json --fail-on high
filia scan x.zip --set sandbox.allow_shared_kernel=true    # without Kata: gVisor or the host kernel
filia bundle clean             # remove containers left by an interrupted run (Ctrl-C)
```

The deprecated `filia sandbox open FILE… [-- COMMAND]` (any program in the image, e.g.
`-- sh -c 'file {in}'`) and `filia sandbox run RESULT --dry-run` (the selection on an earlier
result) still work until 0.3.0; they have no new name.

To use it without any network, build once and move the image: `docker save filia-sandbox:<version>`
and `docker load` on the offline machine. Every run uses `--pull=never`.

## Sub-bundles: what the bundle step prepares

What is analysed decides what is prepared. `[sandbox]` names the guest kinds selected for
analysis and the watermark runtime; the bundle step builds exactly those sub-bundles, on the
researcher's own online machine, and the analysis host installs them offline:

```toml
[sandbox]
guests = ["linux", "android"]   # "linux": Linux VM + the sink; "android": a prepared stock phone
watermark = "off"               # the watermark detectors' runtime in the Linux image: off, onnx, full
```

| selected | built (`crates/filia-sandbox/bundle.sh`) | installed with |
|---|---|---|
| `linux` | `filia-sandbox-vm-V.tar`: sample VM and sink VM (`vm/bundle-image.sh`); the watermark runtime only as selected (`off`: no PyPI/PyTorch download at all) | `filia bundle install` (`vm/install-image.sh`) |
| `android` | the Linux one too (Android's network runs go into its sink), and `filia-sandbox-android-V.tar` (`android-spike/bundle-android.sh`: pinned prebuilt, prepared, the phone seasoned once, the launcher's templates, the three Cuttlefish host programs with exactly their libraries, the helper) | `filia bundle install` (`android-spike/install-android.sh`), after the Linux one |

```sh
filia bundle prepare --source FILIA-CLONE --out DIR  # engine "vm": runs bundle.sh for the selection, e.g.
crates/filia-sandbox/bundle.sh --guests linux,android --watermark off --version 0.2.0 --out DIR
filia bundle prepare --sub-bundles DIR --out OUT     # sub-bundles built before, into one bundle
filia bundle check             # Selected / Bundle / Bundles: what is selected, installed, missing or not fitting
```

Each sub-bundle is an uncompressed tar with a `MANIFEST` (version, inputs, the selection it was
built for, the recipe's hash) and `SHA256SUMS`; the installers extract only expected names and
types (Android: regular files and folders only), check every file and that nothing unlisted came
along, and make the folder read-only. The Android snapshot is not bundled: it restores only into
the QEMU and machine it was taken with, so `install-android.sh` **activates** the installed
bundle on the analysis host: templates into the RAM folder (`FILIA_ANDROID_VB`, default
`/run/filia-vb`, a tmpfs of the caller's with mode 0711), one boot with Wi-Fi and the mobile
link into a sink of the Linux sub-bundle, the snapshot only when both links are up and no
Ethernet is left. After a reboot the RAM folder's content is gone: the first `filia scan` that
needs the phone activates it again (`install-android.sh --activate DIR`, with all its checks;
said on stderr; the folder itself comes back at boot with `setup-analysis-host.sh --android`).
Runs then need only `FILIA_ANDROID=DIR` (`own-qemu.sh`, `android-run.sh`).

**The snapshot outlives a reboot** (2 Jan 2027, `tools/android-snapshot.sh`): activation keeps it
on disk next to the installed image, `android/V.snapshot` (about 2.6 GB, read-only, its
`SHA256SUMS`, and `KEY`: image, RAM folder, machine, QEMU version, CPU model and flags). The next
activation checks owner, modes and `KEY`, copies it into the RAM folder, checks every hash there
and **restores it once as a test** (the phone is up, on Wi-Fi and mobile, no Ethernet); the
templates and every later run are checked as before. So the baselines stay valid: they belong to
the snapshot's id. A **new** snapshot, and baselines learned again, only when it is needed, with
the reason on stderr: none is kept, another image, machine, QEMU or CPU, other CPU flags, wrong
hashes or modes, a restore test that failed twice, or `RENEW=1 install-android.sh --activate DIR`. Without
room for it on disk (its size and 1 GiB) the phone still runs, and the activation says that the
next reboot needs all of it again. Baselines are learned from the researcher's benign samples
(`~/.local/share/filia/android-samples`, `android-relearn.sh`; 37 files, 17 types: 40 to 50 min),
also again when learning was interrupted or FILia's phone analysis changed (`INFO` in the
baselines' folder). `filia bundle check` says whether snapshot and baselines are current.

A VM is started only under a VM uid (`UIDSLOT`): with `/dev/kvm` 0660 the caller cannot open it,
and `run-one.sh` says so (`baseline.sh` makes its harmless files in slot 99).

Measured on the development machine (21 Dec 2026, nested KVM, `--guests android --watermark
off`): Linux sub-bundle 7 min (root 4.0 GB instead of 5.3 GB with the watermark runtime), Android
sub-bundle 10 min with the prebuilt already downloaded (tar 2.2 GB: 47 members, three host
programs with their 13 libraries); install and activation 318 s (hashes, boot 49 s, Wi-Fi and
LTE, snapshot 42 s); then 35 s per file (47 s for the first of a batch: template hashes).

`filia bundle check` reports a selected guest without its sub-bundle, an Android bundle not
activated, a watermark runtime selected that the installed Linux image does not carry (a
watermark run with such an image is refused by `run-one.sh` as well), and unknown or doubled
guest names (also a configuration problem for `filia scan`). The recipes (bundling) run from
FILia's source; installing, activating, the baselines and the runs need only the binary
(section "The VM sandbox: engine vm").

## One run

1. `create` from the local image: `--network=none --cap-drop=ALL --security-opt=no-new-privileges`,
   `--pids-limit=256`, `--memory=2g`, user `sandbox` (uid 1000).
2. The file is streamed in as a one-file tar (`cp -`), as `/sandbox/in/input.<type>`. The
   original is never mounted, so nothing can reach it.
3. `start -a`: `/opt/filia/run` starts the program under `strace -f -y` in `/sandbox/out`; the log
   comes back on stderr, the program's output on stdout. Time limit per run (`sandbox.timeout`,
   5 min). Disk limit per run (`sandbox.disk`, 20 GiB of writes in the container, checked from outside every
   2 s): an extraction bomb is stopped and reported, never silently cut. The engine keeps no log
   of the run (`--log-driver=none`), so the trace does not pile up on the host either.
4. `diff`: every file added, changed or deleted anywhere in the container. `/home/sandbox` holds
   canaries (`.bashrc`, `.profile`, `.ssh/authorized_keys`, `.config/autostart`, `.local/bin`,
   `Desktop`, a Windows `Startup` folder), writable on purpose, so an attempt shows up there.
5. `cp <id>:/sandbox/out -`: the extraction folder is streamed out as tar and only its headers
   are read. Every symbolic link is followed through the others the way the kernel would, so a
   chain such as `d/s -> .` plus `t -> d/s/s/s/../../../home/...` is caught although each step
   looks harmless. Nothing extracted is ever written on the host.
6. The container is removed, and a failed removal is reported as an error.

Every engine command has a deadline (120 s; copies in and out only count as hanging when they
stop moving, since files have no size limit), so a stalled engine ends the run with an error
instead of hanging. Ctrl-C or SIGTERM removes the run's containers before FILia exits. After an
uncatchable stop (SIGKILL, power loss) no container outlives its time limit, which `run` also
enforces inside the container (`timeout -s KILL`, 60 s after `sandbox.timeout`), and
`filia bundle clean` removes what is left. Only regular files are opened: a FIFO or a device is
refused before it is opened, since opening one can block for ever.

Programs by type (by content, not name): ZIP → unzip, 7z, bsdtar · 7z → 7z, bsdtar · RAR →
unrar, bsdtar · tar/gzip/bzip2/xz/zstd → bsdtar, 7z · PDF → pdfdetach, pdftotext · JPEG → djpeg,
ImageMagick (`identify -verbose`, decodes the whole image), ExifTool, ffmpeg · other images (PNG,
GIF, WebP, TIFF, BMP, HEIF/AVIF, ICO) → ImageMagick, ExifTool, ffmpeg · video and audio →
ffprobe, ffmpeg (decodes every stream), ExifTool · other → 7z, bsdtar. ffmpeg, ImageMagick and
ExifTool are the decoders behind most viewers and thumbnailers, and long-standing exploit targets
(ImageTragick, CVE-2021-22204 in ExifTool, many ffmpeg demuxer bugs).

**Files inside archives.** After the first program that extracts (unzip, 7z, unrar, bsdtar or
pdfdetach), what it extracted is streamed as tar from its container into a new one (through
FILia's memory, never onto the host's disk), and `contents` opens every file there with the
programs for its type (by `file --mime-type`); archives inside are extracted and opened again, up
to 3 levels. A photo inside a RAR is decoded, and a link out of the folder in a tar inside a ZIP
is reported (as `contents`). `Options::contents` turns this off for library users.

unrar is RARLAB's freeware unRAR (C++), from Ubuntu's `unrar` package (multiverse, source
`unrar-nonfree`, 7.00 in Ubuntu 24.04). Its licence allows use and redistribution but not using
the code to recreate the RAR compression algorithm; it is installed by the user's own
`filia bundle prepare`, never bundled with FILia.

## Findings

Rule IDs FM-100 … FM-119 (category `sandbox`), after the FILia-detect ranges (FM-080 … 089 YARA, FM-090 … 099 bitstream). They are built into this add-on (rule set `filia-sandbox`) until they move to FILia-detect.

| Rule | Signal | Severity | Seen by |
|---|---|---|---|
| FM-100 | `sandbox:canary` – the home folder changed | high | diff |
| FM-101 | `sandbox:write-outside` – files changed outside the target folder | high | diff |
| FM-102 | `sandbox:write-attempt` – a write outside the target folder, also refused ones | high | strace |
| FM-103 | `sandbox:link-out` – a symbolic or hard link pointing out of the target folder (or a loop) | high | links followed from outside, strace |
| FM-103 | `sandbox:link-out-attempt` – such a link was tried and the call failed | medium | strace |
| FM-104 | `sandbox:exec` – the program started, or tried to start, other programs | high | strace |
| FM-105 | `sandbox:net` – network sockets or connection attempts | high | strace |
| FM-106 | `sandbox:crash` – the program crashed (SIGSEGV, SIGABRT …) | medium | strace, exit status |
| FM-107 | `sandbox:timeout`, `sandbox:oom`, `sandbox:disk-limit` – stopped at a limit | medium | engine |
| FM-108 | `sandbox:not-run`, `sandbox:no-trace` – the program did not run, or the monitor did not work: the file was not checked | medium | exit status |
| FM-109 | `sandbox:temp-files`, `sandbox:tool-error` | info | diff, exit status |
| FM-110 | `sandbox:escape-call` – `ptrace`, `unshare`, `mount`, `bpf`, `memfd_create`, `io_uring_setup` and other calls no unpacker needs | high | strace |
| FM-111 | `sandbox:guest-fault` – the VM's kernel oopsed, warned or panicked | high | VM (control console) |
| FM-112 | `sandbox:sensitive-read` – `/etc/shadow`, SSH keys, another process's memory, the sensor's files opened | high | VM (sensor) |
| FM-113 | `sandbox:deviation` – something harmless files of the type never show, no other rule covers it (low); `sandbox:no-baseline` – not compared, no baseline (info) | low / info | VM (baseline) |
| FM-114 | `sandbox:android-deviation`, `sandbox:android-missing` – the phone read, scanned, thumbnailed, viewed or wrote the file unlike harmless files of its type, or what they always cause did not happen | low | Android guest (baseline) |

**The VM sandbox's items** (engine `vm`; docs/ANALYSIS-HOST.md 6.1) map to these rules, after
the baseline (FM-111 … FM-114 are new, 22 Dec 2026; the range FM-100 … FM-119 stays the
sandbox's):

| Items | Rule, severity |
|---|---|
| `run-incomplete`, `program-not-run`, `trace-incomplete`, `scratch-unreadable`, `net-unreadable`, `items-unreadable`; a run that did not happen | FM-108 medium |
| `guest-kernel-fault` | FM-111 high |
| `privilege`, `call …` | FM-110 high; `exec-memory` FM-110 medium |
| `open-sensitive` | FM-112 high |
| `exec`, `exec-failed` | FM-104 high; `survivors` (left running) FM-104 medium |
| `net-*` (sensor and both captures) | FM-105 high |
| `crash signal-N` | FM-106 medium; the program at its time limit (exit 137) FM-107 medium |
| `link`, `fs-link` | FM-103 high |
| `open-write`, `truncate`, `rename`, `unlink` outside the extraction folder | FM-102 high |
| `fs-canary` | FM-100 high; `fs-home` FM-100 medium |
| `fs-write`, `fs-delete`, `fs-opaque`, `fs-setid`, `fs-root-owned`, `fs-odd-name`, `setid` | FM-101 high |
| `fs-tmp`; `open-write rel:…` without `..` (an extractor's writes relative to its working folder: the sensor cannot resolve them, the scratch disk shows where they landed); links into `/proc/self/fd/N` in a program's own state folders (`/tmp`, `~/.local/share` but not its `applications/`, `~/.cache`: GLib's and KDE's safe save); writes, renames, removals and links of a program's own temporary files in the guest's `/tmp` (no `..`, a link only to a plain name or into `/tmp`: Chromium's profile, `SingletonLock -> host-pid`); `signal-handled-…`, `open-procself`, `path-unreadable`, `path-truncated`, `kill`, `watermark-…` | FM-109 info |
| anything else new | FM-113 low |
| Android: `dns`, `tcp`, `http` | FM-105 high |
| Android: `crash`, `tombstone` | FM-106 medium |
| Android: `avc` (SELinux denial) | FM-110 medium; `proc` (a new process) FM-104 medium |
| Android: `reader`, `result`, `helper`, `mediaid`, `file` new, or missing | FM-114 low |

A clean sandbox result is never evidence that a file is safe and never lowers a finding of the
static checks: the programs here are patched Ubuntu builds, and an exploit aimed at another
program or version (WinRAR, an older 7-Zip) does not run here. What the sandbox shows well are
path and link tricks, programs started, network attempts and crashes.

The diff is taken by the engine from outside and cannot be forged from inside. The strace log
comes from inside the container: a program that took over the container could forge or hide
lines in it, which is why it adds detail and refused attempts, while the diff gives the verdict.

## Quick start: watermark detectors

A first, deliberately small step of the pixel stage (owner, 18 Dec 2026: "something to start
with"; the two-guest design with FRAW and verdict records stays the plan). One sandbox VM decodes
the file with the image's own decoders (Pillow, ffmpeg) and runs every installed watermark
decoder on it, as the program's unprivileged user, without network. The weights come only from
the model part of `filia bundle prepare`; they reach the guest as a read-only disk.

**What runs** (type `watermark-decoder` in the built-in manifest, each URL, licence file and
SHA-256 checked on 18 Dec 2026):

| Entry | Tool | Licence (class) | Size | Presence test |
|---|---|---|---|---|
| `trustmark-decoder-q`, `-p`, `-b`, `-c` | Adobe TrustMark, official ONNX decoders (onnxruntime) | MIT (permissive) | 45, 45, 45, 21 MiB | BCH check passes **and** mean bit confidence ≥ 2.0; payload bits, schema, and the text if it is text |
| `invisible-watermark-0.2.0` | invisible-watermark DWT-DCT (the PyPI wheel is the detector; no weights) | MIT (permissive) | 1.6 MiB | ≥ 90 % of the bits match the payload of Stable Diffusion 1.x (`StableDiffusionV1`), 2.x (`SDV2`) or SDXL (48 bits `0xB3EC907BB19E`) |
| `videoseal-1.0-jit` | Meta Video Seal 1.0, TorchScript (PyTorch) | MIT (permissive) | 218 MiB | mean bit confidence ≥ 3.0 (quick-start threshold); 256 bits |
| `stable-signature-dec-48b` | Meta Stable Signature extractor, TorchScript | CC-BY-NC-4.0 (**non-commercial**) | 1.2 MiB | none without the generator's key: reports the 48 bits as `bits-only`, never a detection |

Not in this step: PixelSeal and ChunkySeal (MIT, but they need the `videoseal` package and
1.2 GiB checkpoints), Watermark Anything (needs its repository code, torchvision and timm; the
`wam_coco.pth` weights are CC-BY-NC), AudioSeal (audio later), InvisMark (its checkpoint is
behind a OneDrive folder link, no direct download: not added; its missing weights licence would
only put it on [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md)). No
`steganalysis` or `yara-rules` entry is listed yet; the type menu shows only types with entries.

**The commands**, from nothing to a result:

```sh
# 1. online: the decoders (with [sandbox] watermark = "onnx"|"full" and engine "vm" the setup
#    selects them by itself, with the Linux sub-bundle); accept each licence
filia bundle prepare --skip-sandbox --types watermark-decoder --accept-licences all --out DIR
# 2. analysis host, offline: every file is checked against its SHA-256 again
filia bundle install DIR/filia-bundle-V.tar
filia bundle list
# 3. the image with the detectors' runtime (online, once; see docs/ANALYSIS-HOST.md section 5)
crates/filia-sandbox/vm/bundle-image.sh wmq /tmp      # WM_TORCH=0: without PyTorch (-0.9 GiB)
crates/filia-sandbox/vm/install-image.sh /tmp/filia-sandbox-vm-wmq.tar
# 4. one file, in a fresh VM
VERSION=wmq crates/filia-sandbox/vm/run-one.sh photo.jpg watermark jpg
VERSION=wmq WMTYPES=watermark-decoder MODELS=/path/to/models crates/filia-sandbox/vm/run-one.sh clip.mp4 watermark mp4
```

The type menu of step 1 looks like this (the manifest compiled into FILia, 18 Dec 2026):

```text
Which types should the bundle include? (the manifest compiled into FILia)
   1. watermark-decoder     7 entries  377.7 MiB   6 permissive, 1 non-commercial  (!)
  (!) has non-commercial or unlicensed entries: each is shown with a warning, and you accept each licence on its own.
Types to include (numbers or names, comma-separated; all; none) [all]: 1
Including: watermark-decoder

Note: 1 of the 7 chosen entries is not under a permissive licence (stable-signature-dec-48b: non-commercial).
      Use them only for your own investigation, never in a paid or hosted service.
```

**How it is wired.** `run-one.sh … watermark` makes an ext4 image of the models folder
(`mkfs.ext4 -d`, read-only file, read-only QEMU disk `vde`); `init` mounts it
`ro,noload,nosuid,nodev,noexec` at `/sandbox/models` and starts `/opt/filia/wm-detect` (tool
`watermark`, `filia.wmtypes` from `WMTYPES`). `wm-detect` checks each file's SHA-256 against
`installed.toml` again, decodes the input (Pillow; videos: three frames, first, middle and last,
by ffmpeg, the coverage is stated in every line), and writes one JSON line per detector to the
program-output console: `tool`, `id`, `licence_class`, `version`, `status` (`detected`,
`not-detected`, `bits-only`, `error`, `unsupported`), `score`, `bits`, `payload`, `coverage`, `ms`,
then a `wm-detect` summary line. ONNX models are passed as bytes (no external-data path is ever
opened). On the host, `wm-report.py` reads those lines in the parser jail (known keys only,
printable ASCII, lengths capped) and adds `watermark-detected ID` to the run's items. The image
recipe adds a venv of PyPI wheels pinned by version and SHA-256 (`vm/wm-requirements.txt`:
numpy, Pillow, PyWavelets, opencv-python-headless, onnxruntime; torch from PyTorch's CPU index)
and TrustMark's BCH code from its pinned sdist, byte-compiled: **+1.5 GiB** in the image
(rootfs.ext4 3.76 → 5.28 GiB; the venv 1.4 GiB, 0.9 GiB of it PyTorch).

**Findings.** A detected watermark is neutral information while only its presence is known. When
a payload is decoded, the line carries the bits (and for TrustMark the text, if it is text) and
the rating "payload decoded: rate by what it reveals": a payload that can identify the sender or
the recipient's account belongs in the privacy section. No severity logic beyond that yet.

**Proof with real marks** (18 Dec 2026; marks made with each tool's own encoder on generated
images, kept outside git; unmarked controls from the same generator; all seven detectors):

| File | Mark | Result |
|---|---|---|
| `trustmark-q.png`, `trustmark-q-q90.jpg` | TrustMark Q, text `filia01` / `filia02` | Q detected, confidence 11.4 / 10.3, text decoded; all others quiet |
| `trustmark-p.png`, `trustmark-c.png` | TrustMark P / C | P detected (7.4) / C detected (11.0); others quiet |
| `trustmark-q-video.mp4` (3 s, x264) | TrustMark Q on every frame | Q detected in the sampled frames (11.6) |
| `sd1-dwtdct.png` | DWT-DCT `StableDiffusionV1` | detected, 99 % of the bits match |
| `sdxl-dwtdct.png`, `sdxl-dwtdct-q95.jpg` | DWT-DCT SDXL payload | detected, 100 % / 94 % |
| `videoseal.png`, `videoseal-q90.jpg` | Video Seal 1.0, random 256 bits | detected, confidence 10.7 / 5.7 (bits as embedded, a few flipped by JPEG) |
| `control-1.png` … `control-4.webp`, `control-video.mp4` (ffmpeg testsrc2) | none | every detector quiet; Stable Signature `bits-only` as always |

The same in the VM (`VERSION=wmq2 run-one.sh FILE watermark TYPE`, image built from this recipe,
models installed with `filia models install` from a real `filia models bundle`; the six
permissive detectors): `trustmark-q-video.mp4` Q detected (11.6, text `filia03`, three sampled
frames), `sdxl-dwtdct-q95.jpg` DWT-DCT detected (94 %), `videoseal-q90.jpg` Video Seal detected
(5.7), `trustmark-q-q90.jpg` Q detected (10.3) and `trustmark-p.png` P detected (7.4, text
`filia01`), both with all seven detectors (Stable Signature 222 s); `control-1.png` and
`control-video.mp4` all quiet. Every run complete (`ready start exit done`), no survivors, the
detectors wrote nothing outside `/tmp` and made no network attempt. 30–60 s per run with six
detectors (boot about 1.5 s).

What this run taught: **TrustMark's BCH check alone is not a presence test.** Without the
confidence gate it "found" a mark on 3 of 13 unmarked images and frames (Q on `control-4.webp`
and on the Video Seal image, B on the last frame of the test-pattern video), all with a mean
|logit| ≤ 0.1, against 7 to 12 on marked images. The gate of 2.0 and Video Seal's 3.0 are
quick-start values, not the calibrated 1e-4 gate of the plan; DWT-DCT needs ≥ 90 % of 32–136
bits (by chance about 1e-6 or less).

**Times** on the test host (nested KVM, Xeon E5-2630 without AVX2, so PyTorch uses its slowest
kernels). In a container with 10 threads: TrustMark 0.6–2 s per decoder, DWT-DCT 0.4–1.3 s,
Video Seal 8 s per frame, Stable Signature 27 s on a 256×256 centre crop. In the VM (one vCPU,
2.5 GiB): TrustMark 0.9–2.7 s, DWT-DCT 1.6 s, Video Seal 26 s, Stable Signature 246 s; the whole
run 285 s, hence the default `TIMEOUT=900` for this tool. A current CPU with AVX2/AVX-512 is many
times faster; without Stable Signature a run takes about 40 s here.

**The sandbox caught onnxruntime phoning home.** The first VM run's sensor showed the detector
process connecting to port 443 and DNS (the sink answered; the guest has no real network) and
writing `~/.cache/Microsoft/…/deviceid` and `onnxruntime.db`: onnxruntime 1.32 sends usage
telemetry to Microsoft's OneCollector by default on Linux. `wm-detect` now sets
`ORT_DISABLE_TELEMETRY=1` before loading it (checked: no device id, no files) and calls
`disable_telemetry_events()`. Any runtime added later gets the same check in the VM first.

**Steganalysis (opt-in, 21 Dec 2026).** The tool `steganalysis` (`vm/stego-detect`, same venv,
plus jpeglib) runs FILia's own M6 JPEG model (an installed entry of category `steganalysis`, role
`m6-jpeg-stego`, usually a local bundle entry) on one JPEG; `wm-detect` never runs such entries.
`run-one.sh FILE steganalysis jpg` gives it the models disk, 2.5 GiB and 1800 s (`CPUS=n` vCPUs,
default 1; the scope's CPU cap grows with it); `stego-report.py` reads its JSON line in the parser
jail (known keys, numbers range-checked, the heatmap capped) and prints the scores and a text
heatmap; `STEGO_JSON=FILE` keeps the checked record, which `stego-batch.sh DIR OUT` collects into a
CSV/JSON/HTML summary. An image without the tool (no `steganalysis` line in its MANIFEST) is
refused. Experimental and uncalibrated: scores only, no detection, no item. Use and caveats:
[PIXEL-STAGE.md](PIXEL-STAGE.md#test-the-m6-model-on-your-photos-steganalysis-opt-in).

**Run it in a plain container** (same script, no VM; for development only, never with hostile
files): build the image with `docker build` from `vm/` as `bundle-image.sh` does, then
`docker run --rm --network=none -v MODELS:/sandbox/models:ro -v DIR:/in:ro IMAGE
/opt/filia/wm-detect /in/FILE /sandbox/models`.

## Limits and next steps (containers)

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
* Media files: ImageMagick, ffmpeg/ffprobe, ExifTool and djpeg are in (above). Still open:
  gdk-pixbuf and Ghostscript (AGPL: listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md)), recorded reads with read canaries (file
  disclosure is the main media attack), and a baseline of normal reads and programs per tool
  (measured on files the static checks found clean). Running every media file, also clean ones,
  is `select = "all"`; worth it once VMs are in place.
* Planned: `filia kit` / `filia setup` to prepare an analysis machine in one step; today that is
  `setup-analysis-host.sh`, `filia bundle install` (install and baselines) and `filia bundle
  check` (engine vm).

## Tests that need the analysis machine (KVM, Kata Containers)

The VM sandbox's tests are TESTING.md part CV. CI (`sandbox` job) runs everything on Docker with runc. These need a machine with `/dev/kvm`
and were not run yet. Setup: Docker, Kata Containers 3.x (`containerd-shim-kata-v2` on PATH,
QEMU or Cloud Hypervisor), the repo built with `cargo build --release -p filia-cli`, `F=target/release/filia`.

| # | Command | Expected |
|---|---|---|
| 1 | `ls -l /dev/kvm && $F sandbox check` | `Engine: docker`, runtimes listed; with only the shim on PATH, no Kata in the list is fine |
| 2 | `$F sandbox build` | `Built filia-sandbox:<version>.` |
| 3 | `$F sandbox open /tmp/a.tar` (a plain tar, default settings) | runs without `sandbox.allow_shared_kernel`; report header names runtime `io.containerd.kata.v2` (or `kata`); "nothing remarkable"; 3 runs (bsdtar, contents, 7z) |
| 4 | `FILIA_SANDBOX_RUNTIME=io.containerd.kata.v2 FILIA_SANDBOX_ENGINE=docker FILIA_SANDBOX_TESTS=require cargo test -p filia-sandbox --test engine` | all 6 pass in Kata VMs (the time-limit and disk-limit tests stop their runs) |
| 5 | `$F sandbox open --set sandbox.engine=podman --set sandbox.runtime=kata /tmp/a.tar` | refused: "Kata Containers does not support Podman" |
| 6 | Hostile samples: `$F sandbox open chain.tar symlink.zip outer2.zip --fail-on high` (chain of symlinks, symlink out, symlink in a tar inside a zip; build them as in `tests/engine.rs`) | exit 1; FM-103 `sandbox:link-out` for each, the last one by `contents` |
| 7 | Inside the VM the host is not reachable: `$F sandbox open x.bin -- sh -c 'cat /proc/version; ls /dev/kvm; ip link 2>&1 # {in}'` | output shows the guest kernel (not the host's), no `/dev/kvm`, only `lo` |
| 8 | Overhead: 20 small zips, `time $F sandbox run r.filia --set sandbox.select=containers --set sandbox.parallel=1` then `sandbox.parallel=8` | per file ≈ (VM boot + 0.3 s) × programs; record the numbers in this file next to the runc figures above |
| 9 | Kata VM cache (`[factory] vm_cache_number = 8` in Kata's configuration-qemu.toml, `kata-runtime factory init` running) and test 8 again | lower per-run time than test 8; no memory shared between runs (VM cache, not VM templating) |
| 10 | Phase 5: `$F scan /data/sample -o r.filia --set inspect.enabled=true --set sandbox.enabled=true` (or a `filia config init` file, analysis profile) | Overview card "Sandbox (phase 5)" status done; sandbox findings FM-100…110 with rule set `filia-sandbox@<version>`; a second `$F sandbox run r.filia` replaces, not doubles them |
| 11 | Interrupt: start test 8, press Ctrl-C | "interrupted: removed N sandbox container(s)"; `docker ps -a --filter label=filia-sandbox=1` empty |
| 12 | Media: a JPEG, PNG, MP4 and MP3 (`ffmpeg -f lavfi -i testsrc …`), and the same inside a RAR | each opened by its decoders (djpeg/ImageMagick/ExifTool/ffmpeg/ffprobe), the RAR's by `contents`; nothing remarkable |
| 13 | Time budget: test 10 with `--set sandbox.select=all --set sandbox.max_time=30s` on a folder of a few hundred files | status `partial`; the message names the files not reached; their outcome `not-reached` on the card |
| 14 | Live page: test 10 with `--serve` | the Sandbox progress (files done / selected) moves; sandbox findings appear while it runs |
| 15 | `$F scan … --set sandbox.enabled=true` with `sandbox.runtime = "kata"` and the Kata shim moved off PATH | "the sandbox (phase 5) will not run" at the start; static result written; status `not-run`; exit status 1 |
