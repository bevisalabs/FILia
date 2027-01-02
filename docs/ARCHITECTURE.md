# FILia – Architecture

FILia is an offline tool that finds duplicate files and duplicate folders, and, as an optional
add-on, inspects photos, videos, PDFs and archives for anomalies that can attack the programs
that open them (static checks, rules from FILia-detect, and a sandbox that opens files with the
real programs in a VM per run).
A Rust CLI does the scanning. It writes a self-contained result file that you can
browse in a modern web UI, served by the same binary.

**Scope: identification only.** FILia reads and reports. It never deletes, moves or
modifies files. File actions are out of scope for now.

**Targets:** Linux (required, the only platform for the sandbox); macOS and Windows for duplicates and the static scan, best effort. Sizing target: about 300,000 files
and 1 TB per scan, reading at full speed (no I/O throttling).

Status (17 Dec 2026): **M1–M6 and 0.2 implemented** (core pipeline, folder analysis, SQLite result file, read-only web UI, offline HTML export, rescan after changes, exclude patterns, scan configuration files and recurring scans through the OS scheduler, an optional anomaly inspection add-on with five stages, the sandbox add-on, release builds, test suites; tests that need KVM, an HDD or real samples are listed in [TESTING.md](../TESTING.md) and have not run yet). Items marked *planned* are not built yet. Library versions were checked on 2026-12-16.

## 0. Binding rules and key decisions

FILia is the main project of three repositories: it holds the architecture, the test plan
([TESTING.md](../TESTING.md)) and the open points and roadmap ([ROADMAP.md](ROADMAP.md)) for
itself, FILia-detect and filia-detect-train (section 16). This section is the short version of
everything below. It holds the owner's standing rules and
the decisions taken so far (dates are 2026). Where a later section seems to disagree, this
section wins and the other one is out of date. The test plan for all of it is
[TESTING.md](../TESTING.md); rules for AI agents are in [AGENTS.md](../AGENTS.md).

### 0.1 Rules that always apply

| Rule | What it means in the code |
|---|---|
| **Offline at runtime (MUST)** | No network connection while scanning, inspecting, serving, exporting or installing models. Everything a scan needs is in the binary (UI, rules), the result file, the user's folders, or a bundle the user installed. Only `filia bundle prepare` (models: cargo feature `download`, can be left out of the build; sandbox: `bundle.sh` or the container image) uses the network, run on purpose by the user (and, until 0.3.0, its deprecated aliases `filia models bundle` and `filia sandbox build`). The analysis machine should also block outbound traffic in its firewall, so the rule does not depend on FILia alone |
| **Models are optional** | Duplicates, the static checks and the rules are the complete product with no model installed. A model may add a low finding; it never lowers or removes a rule finding and never changes the exit code. A model is adopted only after the evaluation in filia-detect-train shows a benefit over the rules alone |
| **Reuse open source** | Use existing offline projects (archive crates, lopdf, yara-x, Kata Containers, later CAPEv2) and write the glue, the rules and the explanations |
| **No size limits** | No file is skipped or cut because of its size. Checks stream through the whole file; guards are time per file, memory per structure and temporary disk per file, and a guard that stops a check is a finding |
| **Never skip compressed formats** | Every archive and compressed file gets its own container warning. A check that could not look inside is a finding of at least medium, never silence. The sandbox (phase 5) opens what FILia's own code cannot |
| **Identification only** | FILia never modifies, moves or deletes scanned files; it writes only its own result file. Two exceptions, off by default (owner, 18 Dec 2026): a clean re-encoded copy written by the host from validated FRAW into FILia's own output folder (never into a scanned tree), and FRAW kept as training data on explicit user opt-in |
| **Licences never block** | Any third-party tool, library, model, weight file or dataset may be tested, evaluated and integrated whatever its licence; nothing is refused, deferred or rewritten "clean room" because of a licence. The licence is recorded where the component is used, and a component that is a problem for a hosted or paid service is listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md) with what to do before such a service (owner, 23 Dec 2026; AGENTS rule 11). Not shipping third-party models, rule sets and binaries stays a rule of its own |
| **No Windows tools in the toolchain** | Owner, 23 Dec 2026: no Windows-only program, not even under Wine or in a Windows VM, is used to build, test, generate test data, analyse, train or run CI in FILia, FILia-detect or filia-detect-train. What such a tool would produce (e.g. DeepSound, OpenPuff or Xiao positives) is written in our own code instead. A Windows **guest** in the sandbox (an analysis target that shows how Windows programs react to a file, section 0.2 *Later*) is not a toolchain tool and needs its own owner decision (AGENTS rule 12) |

### 0.2 Decisions

| Area | Decision |
|---|---|
| Scope | Duplicate files and folders; anomaly inspection of **media plus PDF** (photos, videos, PDFs with active content), and archives as containers of those. **Office** documents are out of scope. **Audio** is media: checked by default by the static stage (owner, 23 Dec 2026; see *Audio: static checks* below) and by the pixel/sample stage (owner, 18 Dec 2026; see *Pixel stage: audio* below) |
| Platforms | **Linux is required.** Duplicate finding and the static scan (inspection stages 1–3, rules, serve, export) also run on **macOS and Windows**, best effort. The **sandbox** (phase 5, `[sandbox]` of `filia scan`) and the future Windows-VM analysis it will drive are **Linux-only** (owner, 17 Dec 2026), which keeps what must be programmed, reviewed and tested for macOS and Windows small; there the sandbox commands say that they need Linux |
| Where it runs | Inspection with the sandbox runs on a **dedicated analysis machine** (at least 2 modern multi-core CPUs, 32 GB RAM, KVM), never on the machine whose files are checked; files are copied in, results leave as text |
| Configuration | Every setting lives in one **TOML configuration** (`version = 1`; unknown keys are errors; `filia config init`, `-c`, `./filia.toml`, `--set`); the CLI keeps only per-run options. Precedence: defaults < file < `--set` < `PATHS` and `-o`. Each result stores its resolved configuration and hashes, and `serve` shows them (section 6.5). **`scan` without a configuration finds duplicates only; `config init` defaults to the analysis profile** (inspection on) |
| Command line | **Three commands for the three jobs; what a scan analyses is defined by the setup, not by the command** (owner, 26 Dec 2026, recommendations accepted). `filia index PATH…`: checksums only (path, size, time, hashes, duplicates; no content analysis). `filia scan PATH…`: every layer the setup selects (the profile, `[inspect]`, `[sandbox]`, installed models and YARA), for one file (the per-engine table of the former `filia check`) or a tree, and it **writes the index too**, so duplicates, `--update`/`--rescan` and findings come from one result. `filia bundle prepare` (online) builds **one installation bundle** (`filia-bundle-V.tar`, one `SHA256SUMS`) for exactly what the setup selects (sandbox sub-bundles, watermark runtime, model and YARA entries, `[bundle] models`); `filia bundle install` (offline) checks every hash first, then installs read-only, learns the Linux baseline, installs and activates Android (with its baselines); `filia bundle check` says whether the machine can run the setup. (1) Without a setup `filia scan` runs the built-in **`static` profile** (`inspect.enabled` defaults to `true`: names, structure incl. audio, PDF, archives as configured, YARA if installed; no sandbox); `config check` warns about a file without `inspect.enabled`, which used to mean duplicates only. (2) scan includes the index. (3) **Android is activated again automatically** by the first scan that needs it after a reboot, with the same script and checks as `install-android.sh --activate`, said on stderr; `bundle check` reports the state. (4) The old names (`inspect`, `check`, `bench`, `features`, `models …`, `sandbox …`) stay **one release as hidden aliases** that print the new command and then do what they did; **removed in 0.3.0**. Developer tools: `filia dev bench|features` (hidden). Section 10 |
| Manager | The built-in manager (`filia watch`, `filia manager`, `filia-manager`) is **removed**. Recurring scans use the OS scheduler with `filia scan --rescan` (section 6.3) |
| Live view | `filia scan --serve` serves a **live progress page** on loopback during the scan and the result afterwards (section 6.6) |
| Inspection stages | 1 content type, 2 structure walk (opening containers), 3 rules from FILia-detect, 4 optional model (planned), 5 sandbox (optional, after the static scan) |
| Containers | Archives and compressed files always get their **own warning** for separate investigation; the media inside is still checked when they are opened. Opening archives with FILia's own pure-Rust unpackers (`inspect.open_archives`) is **off by default for now and goes on by default once the sandbox approach is settled** (the Kata tests in TESTING.md part C). An unopened archive is a medium finding |
| RAR | No pure-Rust RAR reader. FILia reports RAR as not opened (medium). The sandbox opens RAR with **`unrar` from Ubuntu's 7.00 package**, installed when the user builds the image; FILia never ships unrar (non-free licence) |
| Third-party models and rule sets | Never shipped or downloaded by FILia. They come only through the user-run **`filia bundle prepare`** (formerly `filia models bundle`; online: licence accepted by the user, original source, SHA-256 pinned in the manifest) as an **uncompressed tar** inside the installation bundle, installed with `filia bundle install` or used directly with `inspect.models = "bundle.tar"` / `--set inspect.models=…` (`--models`). The manifest (`crates/filia-models/models.toml`) is maintained after a licence review in filia-detect-train. Each entry has a **type** (`category`: `watermark-decoder`, `steganalysis`, `yara-rules`, …; the setup selects them, `bundle prepare --types` adds more) and a **licence class** (`permissive`, `non-commercial`, `unlicensed`); the last two are allowed as optional entries for one's own investigation (owner, 18 Dec 2026), shown with a warning and never used in a paid or hosted service. First entries: the watermark decoders of the quick start (docs/SANDBOX.md) |
| Watermarks (quick start) | Before the two-guest pixel stage of the plan, one sandbox VM runs the installed watermark decoders (`watermark` tool, `vm/wm-detect`; TrustMark, invisible-watermark, Video Seal, Stable Signature) on the image's own decoders; the weights reach it as a read-only disk; the detectors' Python runtime is pinned by version and SHA-256 in the image recipe (owner, 18 Dec 2026). A detected mark is neutral information while only presence is known; a decoded payload is rated by what it reveals (privacy section if it can identify the sender or the recipient's account). Video: a few sampled frames, coverage stated |
| YARA | Installed rule sets run through the built-in yara-x engine (cargo feature `yara`); a match is FM-080. No rule set ships with FILia |
| Model manifests | **Manifests of your own add to the built-in list** (owner, 1 Jan 2027): `[bundle] manifests = [...]` and `--manifest` (repeatable) come after the built-in entries; `[bundle] builtin = false` / `--no-builtin` is the old replace; the old `manifest` key is a one-element list (config check warns). Each entry records its origin (`builtin`, or file + SHA-256); equal duplicate ids merge, different ones are an error naming both origins; `file:` paths are relative to their own manifest. `bundle prepare` writes `manifest-extra.toml` (only the user's entries it bundles, with origins and the FILia version) into the bundle, covered by `SHA256SUMS`; `bundle install` needs no manifest: built-in entries are checked against the compiled list, the rest against the verified `manifest-extra.toml`, whose licences are shown with their origin and confirmed (`--accept-extra`); with `[bundle] manifests` on the scanning machine they must match (strict). `installed.toml` keeps the origins, later bundles add, `bundle clean --models` removes, `bundle list|check` show the origin |
| Analyses in a scan | **The watermark decoders, the M6 steganalysis model and the audio analysis run in `filia scan`** when the setup selects them (owner, 26 Dec 2026: "wire the watermark, M6 and audio tools into scan"): `[sandbox] analyses = ["watermark", "steganalysis", "audio"]` or `["auto"]` (every one the installed image and models can run; the `analysis` profile, which now also selects `watermark = "onnx"`); `[]` (default) = none. Each is a VM tool of `run-one.sh` in its own single-use VM on the selected files it reads (watermark: photos and videos; steganalysis: JPEGs; audio: audio files and every audio stream of a video, each taken out with ffmpeg in the VM by `vm/audio-one`, owner 26 Dec 2026), with at least its own time limit; its report passes the parser jail (`wm-report.py`, `stego-report.py`, `audio-report.py` → `RESULT_DIR/analysis.json`) and is checked again in Rust (`vm::analysis_findings`). New sandbox rules in FILia's code: **FM-115** watermark found (info), **FM-116** steganalysis score (experimental, uncalibrated, at most low; raw scores kept as evidence), **FM-117** hidden data in the decoded audio (DeepSound payload medium, LSB low, echo info), **FM-118** tracking signal in the audio (beacons low, infrasound info; privacy). `filia-audio-analyze` is built in the image recipe's own build stage (no compiler in the image). `bundle prepare` adds the steganalysis entries of the manifest, `bundle check` reports each analysis |
| Steganography | Optional: a steganalysis model may be part of a user's bundle, and is **off by default** on scans (explicit opt-in, at most a low finding). **FILia's own M6 JPEG model (owner, 21 Dec 2026)** is bundled as a *local manifest entry* (`url = "file:model.onnx"` next to the user's manifest, `filia models fill` writes its SHA-256 and size; no network, checked and licence-accepted like any entry; template `models/m6/`) and runs only in the sandbox VM, as the opt-in tool `steganalysis` (`vm/stego-detect`, onnxruntime and jpeglib in the image's venv; never part of a `watermark` run; the host never loads it). Input exactly as in training (luminance DCT coefficients × quantisation table, 256-px tiles of whole blocks; the IDCT without rounding in the graph); grid plus three passes shifted by 128 px, tiles under 256 non-zero AC skipped; per file S_spread, S_local, method guess, payload bin, heatmap. Experimental and uncalibrated: raw scores, wording "statistical traces typical of steganography", no threshold until a calibration on real photos ([PIXEL-STAGE.md](PIXEL-STAGE.md)) |
| Sandbox | Phase 5 of `filia scan` (crate `filia-sandbox`; formerly also `filia sandbox`): opens files with the real programs (archive tools, PDF and media decoders) offline. **On the analysis host: the VM sandbox, `[sandbox] engine = "vm"`** (owner, 22 Dec 2026: "fix the integration of all the scripts"; the `analysis` profile's engine): FILia's own single-use KVM VMs from the installed sub-bundles, without Docker or any container engine; `filia` drives the reviewed scripts of `vm/` and `android-spike/` (carried in the binary, written read-only to `~/.local/share/filia/scripts/VERSION-ID` and compared byte for byte before every use; `filia bundle install|check|scripts`), with each file name as an argument of its own, a cleared environment and `setpriv --pdeathsig`, and reads their result files into FM-100 … FM-114 (section 6.7); their Rust port stays open (ANALYSIS-HOST section 9). The container back end below remains for other machines: a **Kata Containers VM per run** on KVM, with Docker as the engine (Kata does not support Podman). Without Kata it refuses unless `sandbox.allow_shared_kernel = true`. Runs after the static scan as phase 5 (`[sandbox] enabled`) or later with **`filia scan --update RESULT`** (the deprecated `filia sandbox run RESULT` until 0.3.0), on a selection (`sandbox.select = suspicious\|containers\|in-scope\|all`) within a time budget (`sandbox.max_time`); all its settings live in `[sandbox]`. Linux only. Each run is a fresh VM used once; Kata's VM cache keeps VMs booted ahead (no shared memory, unlike VM templating). The image is built by the user (`filia bundle prepare`, the only step with network) and never bundled. Nothing extracted is written to the host. A quiet sandbox result **never lowers or clears a static finding**. Sandbox rule ids FM-100…119 are reserved in FILia-detect |
| Android in a scan | **The phone opens every file, by default, in the background; the other results are already available** (owner, 2 Jan 2027: "on every file – on by default – running in the background, the other results shall be already available"). With `guests = ["linux", "android"]` (what `filia config init` writes for the `analysis` profile when an Android sub-bundle is installed) the phone opens **every file in scope of a type it opens**, whatever `select` picked for the rest; identical copies once. Measured on hp-dl380-g9 (28 files): Linux VMs 9 s per file, Linux and Android 35 s per file; the phone was 74 % of the scan time, so it is a **phase of its own after the rest**: `filia scan` runs the static checks, the Linux VMs and the analyses (budget `max_time`), writes the result, prints the summary and ends; its exit status covers the findings known then. **Lifecycle:** before it ends, the scan starts a **worker**, the same binary as `filia scan --resume RESULT --android-worker`, in a process group of its own, output in `RESULT.android.log`; it holds the result's lock (`RESULT.lock`, as `--rescan`; a scan into the result is refused meanwhile), writes `RESULT.android.pid`, and uses the setup stored in the result. It drives the phone through the same scripts, jails, uid slots and `setpriv --pdeathsig` as every VM run (no daemon, no new privileges; if the worker dies, its VM gets TERM). The phone opens the files with findings first (most severe first), then by type (PDF/zip, video, HEIC/AVIF/WebP/GIF, JPEG/PNG, audio), as many at a time as the VM scheduler allows (one phone today; the phase hands every pending file to the scheduler and records results as they arrive, so N phones in parallel need no change here), and the worker adds each file's findings and state to the result **in place, one SQLite transaction per file** (`filia_store::update_sandbox`; readers wait out the write, `filia serve` and the page reopen the changed file, the sandbox panel refreshes itself while the phone runs). `filia scan --status RESULT` ("Android: N of M files done, running/paused/done"; a lock nobody holds while the result says running is reported as "paused"), `--wait RESULT` (then the exit status over every finding; 1 if unfinished), `--stop RESULT` (TERM to the checked pid; the file being opened stays pending, the phase is `paused`), `--resume RESULT` (in the foreground), `--wait-android` (the same phase in the scan's own process after the early result and summary). Budget: `[sandbox] android_max_time` (default 0 = no limit, per run of the phase); files not reached stay pending, and a resume or the next rescan goes on, taking over the phone's result of unchanged, moved or identical files. A JSON result is written once, so there the phone runs before it. A single-file check shows the phone's row as pending, then done. Result: `SandboxPhase.android` (`status`, `total`, `done`, `seconds`, `reused`, `message`) and `SandboxFile.android` (`pending`, `done`, `error`, `not-run`), compatible additions to the phase 5 record (schema unchanged). Not measured yet with the real phone (this machine has no x86-64-v3 CPU): the first real run is on hp-dl380-g9 |
| Later | Windows guests (QEMU/KVM with libvirt, snapshot plus overlay per run, outside diff with libguestfs) and **CAPEv2** for in-guest monitoring come later; the Windows image and licence come from the user. A Firecracker snapshot pool only if the Kata VM cache is too slow |
| Sandbox bundles and the Android guest | **Project definition (owner, 18 Dec 2026).** FILia ships **recipes, never guest images**. The online bundle step (`filia bundle prepare`, formerly `filia sandbox build`) is divided into **sub-bundles** the researcher chooses, one per guest kind (the Linux guest; Android; later others); each is built by the user on an online machine and installed offline. Whoever wants to analyse Android runs the Android sub-bundle and does that work (download, licence/terms, preparation) on their own machine; FILia contributes how. The **Android sub-bundle** needs no AOSP source build: it downloads a pinned Cuttlefish prebuilt from ci.android.com (`aosp_cf_x86_64_only_phone-userdebug`, build id and SHA-256 pinned, cached because old builds are not guaranteed to stay available) and prepares it: userdata encryption off (fbe-off: the vendor fstab options `fileencryption=`/`keydirectory=` replaced in place in `super.img`, top-level vbmeta with verity and verification disabled), radio, Wi-Fi, Bluetooth and audio off by launch flags, keymint/gatekeeper in the guest, and (to be built) a seasoned userdata with settings, the helper app and the sensor. Proven on 18 Dec 2026: the prepared prebuilt boots (`ro.crypto.state=unsupported`) and the host reads Download, the tombstones and file contents from the ext4 userdata with `debugfs -c`. Android analysis hosts need an x86-64-v3 CPU (Intel Haswell+, AMD Excavator/Zen+). Runs use **FILia's own QEMU launcher in FILia's jail** (subordinate uid, systemd scope, bubblewrap, seccomp, QEMU `-sandbox`, helpers jailed too) and start from a **snapshot of the booted, preconfigured phone** (restore 3.9 s, fresh entropy and time after each restore; boot from the saved state: 44 s); console control; sample hot-plugged as a read-only disk; results read from the disk by the host; analysis per file 20–29 s; the phone has a simulated Wi-Fi (and, with the Cuttlefish launcher, a mobile) connection into the sink. The host's QEMU needs virtio-gpu (Arch: `qemu-hw-display-virtio-gpu-pci`). **Review of 19 Dec 2026** (`docs/research/Fable review 2026-12-19 – sandbox security and performance.md`), decided with it: (1) the Android VM runs on the **host's QEMU with `-sandbox`** only; the Cuttlefish host package supplies the simulators, never the VMM. (2) Every **host helper that reads guest data runs under a subordinate uid of its own** (not the caller's, not QEMU's), without groups, in a systemd scope with memory, task and CPU caps and the run's time limit, and sees only the folder it shares with QEMU (never QEMU's disks or QMP). (3) **The machine has only devices the phone uses**: no AC97, xHCI, balloon, virtio mouse/keyboard, no PMU; fixed PCI addresses; a device is added only with a use and a boot test. (4) A **snapshot is taken only from a run that never got a sample** and records the device set and QEMU version it restores into. (5) **Templates must be the caller's alone** (checked on every start); hashes once, then a stamp of size, times and inode. (6) The **sample's name never reaches a guest shell or a terminal** unescaped: in the guest the file is `sample.<ext>`. (7) In both sandboxes VM processes hold **no group but `kvm`** (none where `/dev/kvm` needs none), and the seccomp deny list also refuses **every system call newer than itself**. **Selection drives the bundle (owner, 21 Dec 2026):** `[sandbox] guests = ["linux", "android"]` and `watermark = "off"|"onnx"|"full"` name what is analysed; `crates/filia-sandbox/bundle.sh` (run by `filia bundle prepare`) builds exactly those sub-bundles (android brings linux for its sink; the watermark runtime only as selected), each a tar with MANIFEST and SHA256SUMS; `install-android.sh` installs read-only and **activates** on the analysis host (templates into the RAM folder, snapshot there, since a snapshot restores only into its own QEMU and machine; again after a reboot, by the first scan that needs it). **The snapshot is kept on disk over a reboot** (owner, 2 Jan 2027): read-only next to the image, hash-checked and restored once as a test, so the baselines learned for it stay valid; a new one only for another image, machine, QEMU or CPU, or when hashes or the test fail (`docs/SANDBOX.md`); `filia bundle check` reports selected, installed and not fitting. Open: the guest's CRNG after a restore (no `CONFIG_VMGENID` in the GKI kernel), the shared sink's root catch-all, RAM-backed overlays as a possible size limit |
| Single-file check | `filia serve` (and the live page) can take **one uploaded file** and run it through the whole investigation tree: name checks, static stages, bitstream, YARA and models if installed, and the sandbox with every viewer of its type, network and file-system reports and the baseline; the page shows it like a single file of a mass scan, with one row per engine (owner, 18 Dec 2026; design draft "FILia – single-file check"). The upload is the **only** endpoint that writes: `POST /api/check`, loopback, session cookie plus the token in an `X-Filia-Token` header and a matching `Origin` (no form can send it from another site), one file per request, streamed into FILia's work folder (never into a scanned tree; no size limit, a temp-space guard is a finding), deleted after the check unless the user keeps the result. Without a browser: `filia scan FILE [--serve]` (formerly `filia check FILE`) |
| Rules | Detection rules live in **FILia-detect** (submodule `detect/`, embedded at build time). It owns rule ids, severities and the vocabulary of signals; FILia produces the signals |
| Licence | **AGPL-3.0-or-later** in all three repositories, so the owner can dual-license later and offer a hosted media-analysis service; contributions only under the contributor agreement [CLA.md](../CLA.md) (section 15) |
| Platform and provenance markers | FILia recognises what platforms, apps, AI generators and devices write into the files they deliver (identifiers, encoder strings, IPTC/XMP fields, C2PA manifests, MP4 boxes, file-name patterns, known trailers) from one catalogue, [PLATFORM-MARKERS.md](PLATFORM-MARKERS.md) with the data in FILia-detect. All of it is of interest, but **the main interest is private information about the sender or about the account that downloads or receives the file**: account or user ids, post/message/upload ids that resolve to a person, names and contact data, device ids, GPS, per-recipient or per-download watermarks, timestamps tied to an action. Such markers are findings of their own (privacy), shown first and explained (what leaks, to whom it points); other platform markers are information and are never reported as hidden data (owner, 18 Dec 2026). **Catalogue licence CC BY-SA 4.0** (owner, 18 Dec 2026): PLATFORM-MARKERS.md, the notes in `research/platform-markers/` and FILia-detect `platforms/` (notice in `platforms/LICENSE`, attribution "FILia platform-marker catalogue, bevisalabs, CC BY-SA 4.0"); the code stays AGPL-3.0-or-later |
| Pixel stage: quick start | **Phase Q first** ("we are trying to achieve too much at once"): existing third-party watermark decoders, steganalysis models and provenance tools, **including non-commercial and unlicensed ones**, may be used now for the investigation setup. `filia bundle prepare` takes the entries the setup selects (and `--types`) and shows each item's licence class (permissive / non-commercial / unlicensed); the selected tools run in the existing single-use sandbox VM on the decoded file, decoding and analysis in **one guest for now**. The rows below stay the target design; the C2PA soft-binding signals, `filia compare` and FRAW/`filia-decode` are planned, paused ([PIXEL-STAGE.md](PIXEL-STAGE.md)) (owner, 18 Dec 2026) |
| Pixel stage: guests | Target design: pixels, JPEG coefficients and audio samples are decoded only in a **single-use decode guest**; watermark tools and models run in a second **single-use analysis guest** (own image, no viewers, no network card) that never sees the original file. The host never decodes media and never loads a model (owner, 18 Dec 2026) |
| Pixel stage: what crosses back | **FRAW** (raw pixels, coefficients or samples; fixed header, per-chunk caps, SHA-256, no strings, no compression) is the only format that leaves the decode guest. The host validates it with a minimal, fuzzed **safe-Rust parser** in a confined process and cross-checks it against the static scan before anything else reads it (owner, 18 Dec 2026) |
| Pixel stage: verdicts | Fixed-size **verdict records come only from the analysis guest** (tool, status, score, up to 4,096 payload bits, no text). Pixel results add facts and findings; they never lower or clear anything, and "nothing found" is never "clean" (owner, 18 Dec 2026) |
| Pixel stage: decoders | **Rust-first**: memory-safe crates in one `filia-decode` program; C tools (libheif, dav1d, ffmpeg) only where no Rust decoder exists, as **narrowed separate processes** (seccomp, rlimits, one file each). A crash, kill, guard stop or decoder disagreement is a finding (owner, 18 Dec 2026) |
| Pixel stage: tool sources | The user-run `filia bundle prepare` may fetch the pixel stage's tools from **PyPI or GitHub, pinned by version and SHA-256**, besides distribution packages; weights still come only through the model part of the bundle, as a read-only disk (owner, 18 Dec 2026; AGENTS rule 2) |
| Pixel stage: clean copy and kept FRAW | Allowed as exceptions to "identification only", both off by default: the **host** writes a clean re-encoded copy from validated FRAW into FILia's own output folder, never into a scanned tree and never replacing the original; FRAW is kept as training data only on **explicit user opt-in** (owner, 18 Dec 2026; AGENTS rule 7) |
| Watermark findings | **Neutral information** while only the presence of a watermark is known; once a payload is decoded it is **rated by what it reveals**, and it goes into the **privacy section** when it can identify the sender or the recipient. FILia never resolves a payload or a soft binding at a vendor (owner, 18 Dec 2026) |
| Pixel stage: audio | **Audio is in scope now**: AudioSeal and the audio tracks of videos, through the same stage (owner, 18 Dec 2026; AGENTS rule 8) |
| Audio: static checks | **Owner decisions of 23 Dec 2026** on `reports/Hidden audio signatures static checks.md`: (1) the host may **count bytes and bit planes of uncompressed WAV/AIFF sample data** (FM-140…143: Base64 share, DeepSound header, high-byte entropy, low-bit planes); this is counting like the entropy profile, **no decoder**, and FLAC/MP3 samples stay in the sandbox; (2) audio rules are the category `audio`, **FM-140…159** in `filia-media`, signals `audio:*`; (3) audio files are **checked by default** (`inspect.scope = "media"` and the class `Audio` in stage 1: WAV/RF64, AIFF, MP3/MP2, ADTS AAC, M4A, FLAC, Ogg Opus/Vorbis/FLAC/Speex walked; AMR, CAF, APE, AU, ASF recognised, coverage `partial` until walked); (4) DeepSound positives under Wine were approved, then **withdrawn the same day** by rule 12 (no Windows tools in the toolchain): positives of every kind come from **our own Rust generators**, including an own implementation of the DeepSound format; (5) **stegseek** as a sandbox tool for **detection only**, no extraction; (6) **static first**, the sandbox audio path (beacons, LSB statistics, watermark decoders) later. Thresholds of FM-140/142/143 are provisional until measured on ≥ 30,000 clean files (`cargo run -p filia-inspect --example audio-stats`) |
| Non-commercial and unclear weights | Allowed as **optional entries the user fetches** through `filia bundle prepare` (licence shown and accepted by the user, never shipped), each **marked** non-commercial or unclear in the manifest, and **listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md)**: kept out of a paid or hosted service until replaced or licensed, never kept out of testing or integration (owner, 18 and 23 Dec 2026) |
| Vulnerable test image | A **test-only** sandbox image with an old vulnerable libwebp may be built to see a real exploit trigger, **only for public proof-of-concept files**, run only in the sandbox, never the default image and never used for scans (owner, 18 Dec 2026) |
| Platform tests and contributed data | FILia does not make the platform test uploads itself: a contributed test list ([PLATFORM-TESTS.md](PLATFORM-TESTS.md)); results and training data come back through an opt-in, anonymous contribution path ([CONTRIBUTING-DATA.md](CONTRIBUTING-DATA.md), planned) (owner, 18 Dec 2026) |
| Training | Models are trained and evaluated in **filia-detect-train** on features from `filia dev features` (the same Rust code FILia runs; `filia features` until 0.3.0), against the rules-alone baseline |

### 0.3 Not yet measured (open points: [ROADMAP.md](ROADMAP.md))

The benefit of the sandbox, the bitstream checks, YARA and every model over the static rules has
not been measured on real samples. The evaluation corpus (TESTING.md part G, filia-detect-train)
decides what stays. The VM sandbox has run on a nested test host only (TESTING.md part CV);
the Android guest has run end to end through `filia` once, on that host (23 Dec 2026); Kata Containers, its VM cache and
HDD-scale scans have not run yet (TESTING.md parts C, D and E).

**Android guests, Phase A (18 Dec 2026): go for Phase B (owner, 18 Dec 2026).** Stock AOSP
(Cuttlefish build 17174557, Android 17) on a nested Broadwell host: cold boot crosvm median 53 s
(10/10), QEMU with per-run files in RAM about 80 s; ≈ 4.6 GiB host RAM per 4 GiB guest without a
per-run `super.img` copy; MediaProvider scan and thumbnails reach the extractor, codecs and
ImageDecoder without UI, **pdfium is not reached** (needs the helper app); tombstones and the crash
buffer are visible; every Cuttlefish host daemon except the launcher's own plumbing is optional;
userdata is unreadable from outside (metadata encryption plus FBE), so Phase B must turn both off;
the guest userland needs x86-64-v3. Conditions: PDF via the helper app, per-run files in RAM.
**Decided (owner, 18 Dec 2026): an analysis host for Android guests must have an x86-64-v3 CPU
(MOVBE, BMI2, AVX2): Intel Haswell or newer, or AMD equivalent (Excavator, Zen or newer).** Phase B is
approved and **redefined (owner, 18 Dec 2026)**: no AOSP source build; the Android sub-bundle
prepares the Cuttlefish prebuilt instead (section 0.2, "Sandbox bundles and the Android guest"). Report: [docs/research/Android Phase A spike 2026-12-18.md](research/Android%20Phase%20A%20spike%202026-12-18.md).

---

## 1. Goals and constraints

| Requirement | How the design handles it |
|---|---|
| Find duplicate files | A staged pipeline: MD5 of the first 50 KiB of **every** file (no size pre-filter) → full MD5 comparison of all files whose prefixes match |
| Fast | Most files are ruled out after reading at most 50 KiB. The full file is read only when the prefix matches |
| Mark partial and full matches | `Full` = whole content equal. `Partial` = first 50 KiB equal, rest differs. A partial version is further classified by full comparison as either a **truncated copy** (exact beginning of a longer file) or **diverged** (edited after the prefix) |
| Folder analysis | Every file is prefix-hashed, so the rest of any folder holding a duplicate is already checked. Folders are compared as sets, and FILia suggests which one to keep |
| Runs as a CLI, result browsable as a web page | `filia scan` writes `report.filia`. `filia serve` opens it in the browser. `filia export --html` writes a single offline HTML file |
| Rust | Everything except the UI is Rust. The UI is compiled to static files and embedded in the binary |
| Offline, ready to use | One static binary with all UI assets embedded. No CDN, no web fonts, no network calls |
| Easy to extend | A Cargo workspace with small crates, trait-based extension points, and a versioned result schema |
| Rescan after changes on disk | `filia scan --update previous.filia` reuses every result that is still valid. It reads only new and changed files, and finds moved, renamed and removed files (section 6.1) |
| Secure | Read-only by design, localhost only, a session token, strict CSP, `forbid(unsafe_code)` |

---

## 2. High-level overview

```
                    ┌──────────────────────────── filia (single binary) ───────────────────────────┐
                    │                                                                              │
  filia scan  ───►  │  filia-cli ──► filia-core (pipeline) ──► filia-store (SQLite: report.filia)  │
                    │                    │                              ▲                           │
                    │                    └── progress events ──► CLI    │                           │
                    │                                                   │                           │
  filia serve ───►  │  filia-web (axum, 127.0.0.1) ── JSON API ─────────┘                           │
                    │       └── embedded UI assets (Svelte build via rust-embed)                    │
                    │                                                                              │
  filia export ──►  │  filia-store ──► JSON / CSV / self-contained HTML (UI + data inlined)         │
                    └──────────────────────────────────────────────────────────────────────────────┘
```

### Why one binary that serves the UI, plus a static HTML export?

* **Serving the page:** axum (on tokio) runs inside the same binary. It is very
  small, already in the Rust stack, and needs no Node or Python at runtime. The
  UI build is embedded with `rust-embed`, so the binary alone is enough.
* **"The resulting file shall be browsable as a web page":** `filia export --html`
  writes **one** `.html` file with the UI and the data inlined (built with
  `vite-plugin-singlefile`). It opens from `file://` with no server and works fully
  offline. It is read-only, which suits archiving or sharing a result.
* **Browsing large results** (300k files) works best with paging and server-side
  filtering, so `filia serve` is the interactive mode. It serves read-only queries
  on the report. Both modes use the same UI code.

---

## 3. Repository layout (Cargo workspace)

```
filia/
├── Cargo.toml                 # workspace, shared lints, profile.release (lto, codegen-units=1)
├── crates/
│   ├── filia-core/            # pure library: walking, hashing, grouping, folder analysis
│   │   ├── walk.rs            #   parallel file system walk, hardlink detection   [M1]
│   │   ├── hash.rs            #   ContentHasher trait + md5 (default)             [M1]
│   │   ├── scan.rs            #   pipeline: prefix, full comparison, grouping      [M1]
│   │   ├── folder.rs          #   folder set comparison and scoring               [M1]
│   │   ├── model.rs           #   FileEntry, DupGroup, Variant, FolderPair        [M1]
│   │   └── progress.rs        #   progress events (no UI dependency)              [M1]
│   ├── filia-testkit/         # realistic test data generators + byte-wise oracle [M1]
│   ├── filia-audio/           # decoded-sample analysis for the sandbox (LSB, beacons, echo, spectrogram, DeepSound format); not linked into `filia` [0.2]
│   ├── filia-store/           # SQLite result file                                 [M2]
│   │   ├── schema.rs          #   DDL + schema version
│   │   ├── write.rs           #   ScanReport -> .filia (temp file + rename)
│   │   ├── read.rs            #   Store: read-only, paged queries, snapshot
│   │   └── view.rs            #   JSON shapes shared by the API and the HTML export
│   ├── filia-web/             # axum server, session cookie, CSP, HTML export      [M3]
│   ├── filia-config/          # scan configuration files: TOML, validation, hashes (6.5) [0.2]
│   ├── filia-inspect/         # optional anomaly add-on: format checks, rule engine (6.4) [M6]
│   ├── filia-models/          # optional third-party models: manifest, bundle, install
│   ├── filia-sandbox/         # optional sandbox: real programs in a VM per run (6.7, SANDBOX.md)
│   └── filia-cli/             # clap commands: scan, config, serve, export, inspect, rules, bench, models, sandbox
├── detect/                    # submodule FILia-detect: detection rules + test cases [M6]
├── ui/                        # Svelte 5 + TypeScript + Vite + Tailwind 4          [M3]
│   ├── src/lib/source.ts      #   one DataSource interface: HTTP API or embedded snapshot
│   ├── src/components/        #   Overview, Groups, GroupDetail, Pairs, PairDetail, Issues
│   ├── e2e/                   #   Playwright tests against `serve` and the export
│   └── dist/index.html        #   single-file build, committed, embedded via include_str!
└── docs/
```

`ui/dist/index.html` is committed so that `cargo build` needs no Node. CI rebuilds it
and fails if the committed file is out of date (the build is deterministic).

`filia-core` does no I/O apart from reading the scanned files. It has no knowledge
of SQLite, HTTP, or the terminal. That keeps it testable, and other front-ends
(a TUI, a GUI, a daemon) can reuse it later.

---

## 4. Duplicate detection pipeline

```
 Stage 0: walk + metadata ──► Stage 1: prefix MD5 of every file ──► Stage 2: full comparison ──► Stage 3: folders
```

### Stage 0 – Walk and metadata (no content reads)
* Parallel walk with `jwalk` (rayon-based). Collects path, size, mtime (ns), and (dev, inode) and ctime on Unix.
* **Hardlinks** (same dev and inode) are recorded as hardlinks and read only once. Windows has no stable
  inode API in std, so there hardlinks are resolved with `same-file` handles, among files whose prefixes match only.
  Hardlinks always share content, so none is missed.
* **Symlinks** are not followed by default (prevents loops and escaping the scan root). Set `scan.follow_symlinks = true` to change this.
* Filters: `scan.min_size`, `scan.exclude` patterns and `.filiaignore` files (section 6.2); excluded folders are not entered.
* **Unreadable folders** are reported as errors ("folder not scanned: Permission denied"); jwalk keeps
  that error internally, so the walk compares the folders it found with the folders it could read.
* Empty files are reported separately. They are trivially identical and are not real duplicates.

### Stage 1 – Prefix hash of every file (first 50 KiB)
* **No size check upfront** (by decision): every non-empty file gets `MD5(first min(size, 50 KiB) bytes)`.
  For 300k files that is at most 15 GB of reads, mostly small random reads.
  This is what makes truncated copies findable.
* The size is configurable with `scan.prefix_size`.
* The MD5 context is **kept after the prefix** (the `md-5` hasher is `Clone`). The prefix digest comes
  from a clone, and stage 2 continues from byte 50 KiB. **No byte is read twice.**
* Files ≤ 50 KiB are complete after this stage.

### Stage 2 – Full comparison inside prefix groups
* Every file longer than the prefix that shares its prefix with another file is hashed **to the end**,
  regardless of size.
* **Truncation proof in the same pass:** while hashing file *L*, the engine takes a digest snapshot
  at the size of every shorter member of its prefix group (cloned MD5 state). A shorter file *S* is a
  **truncated copy** of *L* exactly when `MD5(S) == MD5(L[0..len(S)])`. So one sequential read per
  candidate file proves both identity and truncation.
* Largest files are scheduled first, so all threads stay busy until the end. Each thread reads with a 2 MiB buffer.

| Result | Meaning |
|---|---|
| `Full` group | Identical content (same size and same full MD5), at least two inodes |
| `Partial` group | Same 50 KiB prefix, at least two distinct contents. It lists **variants**: distinct contents with their files |
| Variant `prefix_of` | This variant is an exact beginning of those longer variants, i.e. a **truncated copy**. If empty, the variant **diverges** (edited after the prefix) |
| File `truncated_of` | Per-file shortcut: points to the longest complete version |
| `Hardlink` group | Same inode: one file stored once, so it saves nothing |

### Stage 3 – Folders
Every file is prefix-hashed, so any folder that holds a duplicate has all of its other files checked already.
1. Compute each folder's **content multiset** (full groups as keys, unique files as singletons).
2. Build **folder pairs** only from folders that share a full or partial group (an inverted index, never all pairs of folders).
3. Classify and score each pair (see §5). Planned: recursive folder trees (`--recursive-folders`).

### Concurrency, I/O and scale (300k files / 1 TB)
* Reading runs **at full speed**: a `rayon` pool with one worker per CPU (`performance.threads` to override), and no HDD throttling.
* Cost model:
  * Stage 1 reads ≤ 50 KiB per file.
  * Stage 2 reads only files whose prefixes match, each exactly once.
  * Data without duplicates costs about 15 GB of reads, not 1 TB.
* The CLI shows live progress per phase: files, bytes, throughput and ETA.
* Memory: about 300 B per file (path, metadata, digests, kept hash state), so about 100 MB for 300k files.
* **Rescan after changes** (section 6.1) reads only new and changed files and recognizes moved ones.

---

## 5. Folder comparison and "which folder is better"

For a pair of folders A and B (comparing content sets, ignoring names):

| Relation | Condition |
|---|---|
| `Identical` | Same content multiset |
| `Superset` / `Subset` | One folder contains every file of the other |
| `Overlap` | Some files in common, some unique on both sides. Reported with Jaccard similarity |

**Suggestion score.** This is a pluggable `FolderScorer` trait. The default
scorer applies these criteria in order, and the first one that separates the two
folders decides:
1. **Completeness:** a superset beats a subset. For an overlap, the folder with more unique files wins.
2. **More complete versions:** where B holds a *proven* truncated copy of a file that A has completely, A gets the point. Diverged (edited) versions are not counted as more or less complete.
3. Total unique bytes.
4. Newer mtime of the files that differ (a configurable rule).
5. Path heuristics, as a tie-breaker only: paths such as `backup`, `copy`, `Kopie`, `old`, `tmp`, or ` (1)` count less.

Each suggestion comes with a **plain-language reason**. For example:
*"Keep `/data/Photos2021` – contains all 412 files of `/old/Photos` plus 37 more;
3 files in `/old/Photos` are truncated copies."* The UI shows the reason, so you can
see why a folder was chosen.

---

## 6. Result file: `report.filia` (SQLite)  [M2]

Why SQLite (`rusqlite` with the `bundled` feature, so there is no system dependency):
* Handles millions of rows. The UI pages through results and does not load them all at once.
* One portable file. Easy to query with other tools.

Tables (`meta.schema_version`, currently 6; files of versions 1–6 are read, others refused):

```
meta(key, value)              -- schema_version, tool_version, hasher, prefix_size, created_unix, stats (JSON)
roots(id, path BLOB, display)
folders(id, path BLOB, display)
files(id, path BLOB, display, size, mtime, folder_id, prefix_md5, full_md5,
      full_dup, partial_dup, truncated_of, hardlink_of,
      full_group, partial_group, variant)          -- group ids denormalized for fast filters
groups(id, kind, size, prefix_md5, full_md5, reclaimable_bytes,
       member_count, truncated_count, first_path)  -- summary columns for sorting/paging
group_members(group_id, file_id)
variants(group_id, idx, size, full_md5) ; variant_prefix_of(group_id, shorter, longer)
folder_pairs(id, a, b, relation, common, only_a, only_b, partial_only_a, partial_only_b,
             a_more_complete, b_more_complete, jaccard, keep, keep_folder, reason)
empty_files(...) ; errors(path BLOB, display, message)
artifacts(id, file_id, analysis, idx, name, mime, bytes BLOB)   -- schema 6, see below
```

**Pictures of phase 5 (schema 6, 2 Jan 2027).** The audio analysis' spectrograms leave the VM
as raw levels only; the host draws each as an indexed PNG (`vm::spectrogram_png`, 256-colour
palette, at most 1600 × 1024 pixels) and the result file keeps it in `artifacts`: one row per
picture, keyed by `file_id`, `analysis` (`audio`) and `idx` (N of `audio-spectrogram-N.png`,
the audio stream from 0), `mime` always `image/png`, at most `SandboxArtifact::MAX_BYTES`
(2 MiB, above the largest PNG such levels can give; a larger or non-PNG picture is not stored
and its record says why, `note`). The file's sandbox record in `meta.sandbox` names each
picture by that `id`, with `label` (the stream as the findings name it, e.g. `audio stream 1
(aac, eng, 12.0 s)`, or `audio`), `rate` (sample rate: the frequency axis runs from 0 to
`rate / 2`), `ms` (length: the time axis) and `size`. The result stays one file (no folder
next to it, so it moves to another machine whole); `load_report` puts the bytes back, so a
rescan that writes the result again keeps them. A **JSON** result (`-o r.json`) holds no
images: the pictures go next to it (`r.json.d/<file id>-audio-spectrogram-N.png`, `path` in
the record), and `filia export --json` of a `.filia` names them by `id`. `.filia` results of
schema 5 written by FILia between #52 and this change kept them in `RESULT.filia.d/` (`path`);
they are shown by that path. `filia serve` serves a picture at `GET /api/artifacts/<id>`
(session cookie, the id only, `image/png`, `nosniff`); the HTML export embeds them as `data:`
URIs, at most 32 MiB in all (`PictureView::EXPORT_BUDGET`; later ones say "not in this
export"). The overview carries them per file (`sandbox.pictures`), and the UI shows them in the
sandbox panel and beside FM-117/FM-118 with the time and frequency axes and the 17.5–22 kHz
beacon band marked. Neither CSP changed: `img-src 'self' data:` (server) and `img-src data:`
(export) were already there.

* **Writing:** one transaction into `<out>.filia-partial` (journal off, then `ANALYZE`),
  then an atomic rename. An interrupted scan never leaves a half-written report.
* **Reading:** `Store::open` opens read-only with `query_only`, checks the schema
  version, and offers paged queries (`groups`, `pairs`, …) with whitelisted sort keys,
  escaped `LIKE` search and a clamped page size (≤ 500). `load_report` reconstructs the
  full `ScanReport`; a test checks the round trip is exact.
* **Paths** are stored as raw bytes (Unix: `OsStr` bytes, Windows: UTF-16LE), so names
  that are not valid UTF-8 are kept exactly; a lossy `display` column is for the UI.

`filia scan -o x.json` (or `-o -`) still writes the JSON model; `filia export` turns a
`.filia` file into JSON or a single offline HTML page.

---

### 6.1 Rescan after changes on disk  [M4]

**Requirement:** after files were added, edited, moved, renamed or deleted, a new scan
must be possible in the most efficient way. Files whose results are still valid are not
read again, and the new report says what changed since the previous scan.

```
filia scan --update previous.filia -o current.filia           # same folders and excludes as before
filia scan <PATH>... --update previous.filia -o current.filia # other folders or options
filia scan --update previous.filia --rehash -o current.filia  # classify changes, read everything
```

`previous.filia` is only read; the result goes to a new file. Code: `filia_core::rescan`
(`scan.rs`: `match_previous`, `match_moved_by_content`, `take_over`).

**Step 1 – walk (metadata only).** Always needed, because this is how changes are
seen. No file content is read. For 300k files this takes seconds on an SSD and a few
minutes on an HDD.

**Step 2 – match every file against the previous scan.** Cheapest rule first:

| Case | How it is recognized | Content read | Results reused |
|---|---|---|---|
| **Unchanged** | same path, size and mtime in nanoseconds (plus inode and ctime on Unix) | none | prefix + full digest + checkpoints |
| **Moved / renamed, same volume** (Unix) | new path, but the same (device, inode), size and mtime as a file that disappeared | none | prefix + full digest + checkpoints |
| **Moved by content** (another volume; every move on Windows) | new path, same size and mtime as a file that disappeared, **and the same 50 KiB prefix MD5** | 50 KiB | prefix + full digest + checkpoints |
| **Modified** | same path, size or a timestamp differs | as a new file | none |
| **New** | no match | as in a normal scan (≤ 50 KiB, full only if the prefix matches another file) | none |
| **Removed** | in the previous scan, no match now | none | – |
| *Dropped* | in the previous scan, but now outside the roots, excluded, below `scan.min_size`, or in a folder that can't be read now | none | – |

Windows has no stable file ID in the standard library's metadata, so renames there are
found by the prefix rule; they cost one 50 KiB read each.

**The 50 KiB prefix as move indicator.** The prefix MD5 identifies a moved file well,
and it costs only one small read. It is not proof on its own: many files share their
first 50 KiB (PDFs with the same embedded font, a log that kept growing, a document
edited near the end). That is exactly the "diverged" case FILia reports. A prefix match
is therefore combined with **size and mtime**, and only then the old full digest is
reused. If several vanished files fit one new file and their full digests differ, the move
is still reported, but the file is read like a new one (test `ambiguous_moves_…`).

**Step 3 – full comparison only where needed.** Prefix groups are rebuilt from the
digests, both reused and new. Only files without a full digest are read in full, and only
if their prefix group has more than one member. A group that is unchanged costs nothing.
The truncation proofs need digests at the sizes of the shorter group members
("checkpoints"); they are stored in the result file and reused. If a new, shorter file
joins a group, the longer files are read **only up to the new file's length**, not completely.

**Step 4 – groups and folder analysis** are recomputed in memory from all digests. No
I/O. Digests a fresh scan would not have computed (a file that is no longer in a group) are
dropped, so the rescan report is identical to a fresh scan of the same tree; the tests
check exactly that.

**Change report.** `ScanReport.changes` holds the counts, the moved files (old path →
new path, and whether found by inode or by content) and the removed files; each file has a
`change` field. The CLI prints a summary, and the UI has a **Changes** page (filter by kind,
search) and a summary on the overview. Both appear only for a rescan.

**Correctness guards**
* **Same settings:** reuse requires the same hasher and prefix size as the previous scan,
  and a schema-2 result file. Otherwise FILia still classifies the changes, reads every file,
  and says why (`changes.fallback`). `--rehash` does the same on request.
* **Racy timestamps:** a file whose mtime is at most 2 s before (or after) the start of the
  previous scan may have changed unnoticed during it. It keeps its classification, but its
  results are not reused. This is the rule git uses; the 2 s window also covers FAT.
* **Edited with the mtime restored:** some tools write a file and then reset its mtime. On
  Unix, the ctime check catches this for unchanged paths, because programs can't set the ctime.
  For moves, and on Windows, such a change is not detected. `--rehash` covers it.
* **Files that change during the rescan** are reported as errors, as in a normal scan.

**Measured** (opt-in scale test, 4 cores, files likely cached): 30,000 files / 17 GiB, scan
7.6 s with 5 GiB read; after modifying 300 files the rescan took 0.16 s and read 40 MiB.

**Storage:** schema version 2 adds `mtime_ns`, `ctime_ns`, `dev`, `ino` and `change` to
`files`, the tables `checkpoints`, `moves`, `removed` and `ignore_files`, and the meta keys
`started_ns`, `exclude` and `changes` (counts). Version 1 files stay readable and browsable;
as `--update` input they only classify changes (no start time, so nothing is reused).

**Tests** (`filia-core/tests/rescan.rs`, store, CLI and browser tests): generate a library and
scan it, then rename, move within a volume, move with copy + delete, edit, append, edit with
the mtime restored, delete files and folders, and add a new truncated copy. The rescan must
equal a fresh scan of the changed tree, must match the byte-wise oracle, must classify every
change correctly, and its I/O counters must show that only changed data was read.

### 6.2 Excluding files and folders  [M4]

```toml
[scan]
exclude = ["node_modules", "*.tmp", "Photos/cache"]
exclude_from = ["my-excludes.txt"]
```

* A pattern **without** `/` matches a file or folder **name** at any depth: `node_modules`, `.git`,
  `*.tmp`, `Thumbs.db`.
* A pattern **with** `/` matches the path **relative to the scan root**, with `/` on every
  platform: `Photos/cache`, `/Downloads`, `backup/**/*.bak`. `*` stays within one folder level,
  `**` spans levels.
* An excluded folder is **not entered at all**, so nothing below it is listed or read.
* A **`.filiaignore`** file at the top of a scan root adds patterns for that root (one per line,
  `#` for comments); `scan.ignore_files = false` turns this off. The file itself is not scanned.
* Matching ignores case on Windows and macOS. An invalid pattern stops the scan before it starts.
* The report records the patterns, the ignore files used and the number of skipped entries.

Code: `filia-core/src/exclude.rs` (`globset`), applied in the walk through jwalk's
`process_read_dir`.

---

### 6.3 Recurring scans

```
filia scan -c photos.toml --rescan        # from a systemd timer, cron, launchd or the Task Scheduler
filia serve photos.filia                  # shows the latest result; reopens it after each rescan
```

**Decision (owner, 17 Dec 2026):** FILia has no scheduler of its own. The built-in manager of
0.1 (`filia watch`, `filia manager`, the crate `filia-manager` and the Watches page) was removed
in 0.2: a watch was a scan configuration plus an interval, and the operating system's
scheduler already does intervals, logging and starting at boot. `filia serve` stays a dedicated
command for one result file.

**`--rescan`** keeps the useful part of the manager:

1. it takes the lock `<output>.lock` (an OS file lock, released by the OS even if the process is
   killed), so a manual and a scheduled run never write the same result; a second run stops
   with "busy";
2. it uses the existing `output.file` as the previous result (6.1), so a daily rescan of an
   unchanged 1 TB set reads almost nothing; if there is none yet, it runs a full scan;
3. with `output.keep = N > 1` it keeps the previous result as `<stem>.<UTC time>.filia` (a
   hard link, or a copy where links are not possible) and deletes the oldest beyond N;
4. it writes the new result next to the old one and renames it over it, so readers never see a
   missing or half-written file.

**`serve`** checks the file's identity (size, modification time, device and inode on Unix) at
most once a second and opens the new file when a rescan replaced it.

**Packaging:** `packaging/systemd/filia-scan@.service` runs
`filia scan -c %E/filia/%i.toml --rescan` (i.e. `~/.config/filia/NAME.toml`), and
`filia-scan@.timer` starts it daily (`systemctl --user enable --now filia-scan@NAME.timer`). The
summary of each run goes to the journal. cron, launchd and Task Scheduler recipes are in
[USAGE.md](USAGE.md#recurring-scans).

Code: `filia-cli/src/rescan.rs` (lock, copies, pruning), `filia-web/src/server.rs`
(`SingleReport`). Tests: CLI tests for rotation, pruning and the lock; a web test for the
reopened file.

---

### 6.4 Anomaly inspection add-on  [M6]

On by default since 26 Dec 2026 (`inspect.enabled = true`, the built-in `static` profile of `filia scan`; `filia index` and `inspect.enabled = false` leave it out). Crate `filia-inspect`, in stages: content type detection (own signatures,
the `file-format` crate as fallback), read-only walks through the whole file (JPEG including its
scans, PNG, GIF, RIFF, ISO BMFF, TIFF, PDF) that open archives, compressed streams, attached files
and appended data and check each of them the same way, producing *signals* and text *regions*,
and a TOML rule engine that turns them into findings. The rules live in the repository FILia-detect, included as
the submodule `detect/`; `build.rs` embeds every ruleset folder at build time, and FILia's tests
run its test cases and compare its vocabulary of signals, regions and types. It runs after the duplicate scan on the scan's file list,
in parallel, with no size limit but a time limit per file (`inspect.time_limit`, default 300 s); on a rescan, unchanged files keep their findings
if the same rulesets and settings are loaded. `inspect.scope = "media"` reads photos, videos, PDFs and
archives by extension, `"content"` also every file whose first 4 KiB are a known format
(`detect::known_by_content`, stage 1's type table plus archives only `file-format` knows), `"all"`
every file; other files are checked by name only. Every inspected file gets a **coverage** (`full`, `partial` with reasons, `name_only`,
`none`; module `coverage`, from the signals of the file and everything inside it, `unpack:opened`
included), stored in the table `coverage` (schema 5) and summed up in one line per run.
Results go into `findings` and `inspection_rules` (schema 3),
`/api/findings` and the Findings page. Each finding keeps its **evidence** (schema 4): the
bytes the rule matched with up to 512 bytes before them, at most 4 KiB in all (for a script in
a metadata field, the script), where they come from, and their file offset when they are an
exact copy of the file (not for names or text decoded from UTF-16 or GIF sub-blocks). For a
signal, the evidence is the region that starts there (appended data, a disguised file's
content). `/api/findings/<id>/evidence[?at&len]` returns it with a live window of the file
(512 bytes, at most 4 KiB) around the match; the Findings page shows it as text with the match
highlighted, as a hex dump, and as the file on disk now (server only). Third-party models and
YARA rule sets are never bundled: crate `filia-models` holds the pinned manifest
(`models.toml`) and builds and installs the bundle the user fetches with `filia bundle prepare`
(online, ureq + rustls) and `filia bundle install` (offline, SHA-256 checked); installed YARA
rule sets run through yara-x on every file (signal `yara:match`). Evaluation: [ANOMALY-SCANNING.md](ANOMALY-SCANNING.md);
rule format: [RULES.md](RULES.md).

### 6.5 Scan configuration files  [0.2]

Every setting of a scan and of the inspection lives in one TOML file (`version = 1`), written by
`filia config init`: in a terminal it asks four questions (folders, what to look for, the result
file, the live page; Enter takes the suggestions, the `analysis` profile among them) and writes a
short file with the answers; `--yes`, `--preset analysis|duplicates|inspect|thorough` or PATHS write it
without questions, and `--full` writes every key with its explanation (the same text as
[filia.example.toml](filia.example.toml)). The command line keeps only what changes from one
run to the next: `PATHS`, `-o`, `--update`/`--rescan`, `--rehash`, `--force`, `-q`, and
`--set KEY=VALUE` for one-off changes of any key (value in TOML syntax; a bare word is a string).

**Profiles.** `analysis` is the default of `config init` (asked and unasked), because FILia runs
on a dedicated analysis machine: `inspect.scope = "content"` (stage 1 identifies every file by
its first bytes; a known format is read whatever its extension), archives unpacked, YARA on,
`[sandbox]` on with `select = "in-scope"`, `max_time = "8h"`, `engine = "vm"` (the VM
sandbox; until 22 Dec 2026 `"docker"` with `runtime = "kata"`), `parallel = 0`.
`duplicates` (the desktop duplicate finder), `inspect` and `thorough` stay. The built-in defaults
of `filia scan` without a file stay conservative (duplicates only): results and hashes of
existing scans stay comparable, and a desktop user who never ran `config init` gets no engine
checks and no exit status 1 for a missing sandbox. `filia kit` / `filia setup` to prepare an
analysis machine are planned.

| Table | Keys |
|---|---|
| `[scan]` | `paths`, `exclude`, `exclude_from`, `ignore_files`, `follow_symlinks`, `min_size`, `prefix_size` |
| `[output]` | `file`, `keep`, `json_pretty` |
| `[inspect]` | `enabled`, `scope` (`media`/`content`/`all`), `rules`, `time_limit`, `open_archives`, `temp_limit` (temporary disk space per file while unpacking; `"64GiB"`, 0 = no limit) |
| `[inspect.yara]` | `enabled` (default `true`), `rulesets` (`[]` = every set installed with `filia bundle install`; named sets must be installed and unchanged, and need a build with the cargo feature `yara`) |
| `[inspect.magika]`, `[inspect.model]` | reserved for the Magika model (`filia bundle`, later) and stage 4: they parse, and anything but the defaults is refused for now |
| `[sandbox]` | phase 5 (6.7): `enabled`, `select` (`suspicious`/`containers`/`in-scope`/`all`), `min_severity`, `also_rules`, `also_signals`, `max_time`, `engine`, `runtime`, `allow_shared_kernel`, `tools`, `timeout`, `memory`, `disk`, `parallel` |
| `[serve]` | the live page of `scan --serve` (6.6): `enabled`, `bind` (loopback only), `port`, `open`; never change results |
| `[performance]` | `threads`, `split_rules` (never change results) |

* **Which configuration:** `-c FILE`; else `./filia.toml` in the current folder (automatic
  discovery, decision of the owner; the scan names the file on stderr unless `-q`, and
  `--no-config` turns it off); else, for `--update`/`--rescan`, the configuration stored in the
  previous result; else the built-in defaults, which equal FILia's behaviour without a file.
* **Precedence:** defaults < file < `--set` < `PATHS` and `-o`. Lists are replaced, never merged.
  Relative paths are resolved against the file's folder (`--set` values: the current folder);
  `~/` is expanded.
* **Validation** (`filia config check`, and before every scan): TOML errors and unknown keys
  name file, line, column and key, with a "did you mean"; a newer `version` asks for a newer
  FILia; folders must exist, exclude patterns must compile, rules must load, reserved keys must
  be at their defaults. All problems are reported at once.
* **Reproducibility:** each result stores the resolved configuration (`meta` keys `config.toml`,
  `config.sha256` = SHA-256 of everything that can change results, i.e. without `[output]`,
  `[serve]` and `[performance]`; `config.inspect_sha256` = `[inspect]` plus the loaded rulesets;
  `config.source` = where it came from and the `--set` overrides), the JSON report a `config`
  object, and `finished_ns` next to `started_ns`. `filia config show --from r.filia` prints it;
  `--update` without a file repeats it; a changed `config.sha256` is reported. `serve` shows it on
  the Overview (**Scan parameters**, with the full TOML); results of 0.1 show "not recorded".
* **Findings on a rescan** are reused only when the rulesets and the inspection settings that
  change findings (`open_archives`, `temp_limit` with it, `time_limit`, `scope`) and the YARA
  rule sets are the same.

Code: `filia-config` (types, defaults, parsing with `toml` and serde, `--set`, hashes, the
template), `filia-cli/src/config.rs` (discovery, `config init|check|show`).

### 6.6 Live progress page: `filia scan --serve`  [0.2]

The CLI stays the primary interface: the terminal shows the same status block as without the
flag. `--serve` (or `serve.enabled = true`) also starts the server of `filia serve` before the
scan, on a tokio runtime with two worker threads next to the scan's own threads, and prints its
login URL (also with `-q`). The scan's `Progress` goes to both (a tee in `filia-cli`):

* `filia-web::live::Live` keeps the state of the run: the steps (`PhaseStarted`, `Advanced`, and
  `Read`, a new event that reports the bytes of a large file while it is read, so throughput and
  ETA move during a multi-GiB comparison in the terminal too), the duplicates (summary and the
  ten largest identical groups, known once stage 3 is done), every finding as it is found
  (`Progress::finding`, a new hook called from the inspection's worker threads; counts by
  severity, the 500 most severe kept), phase 5, and the end state.
* `/api/live` answers it (`null` under `filia serve`): state (`scanning`, `sandbox`, `writing`,
  `done`, `failed`), each step with its counts, fraction, rate (bytes/s or files/s) and ETA,
  the overall share as in the terminal, files found and bytes read, duplicates, findings.
  The page polls it every second (polling fits the read-only API; no SSE needed). The result
  queries answer 503 until the result is written.
* When the result file is written, `Live::finish` opens it as `filia serve` does (and reopens it
  when replaced); the page sees `done` and shows the normal result view without a reload.
* **After the scan the process keeps serving until Ctrl+C** and says so; the result file is
  complete by then. The Ctrl+C handler is installed only after the scan, so Ctrl+C during the
  scan stops it as before. A failed scan ends the process with its error; the page then says
  that the connection to the scan was lost.
* **Security:** the rules of `filia serve` (section 8): token URL to `HttpOnly; SameSite=Strict`
  cookie, `Host` allowlist, CSP, GET only (the single-file upload, section 8, is the one
  exception). `serve.bind` must be a loopback address (no
  `--bind 0.0.0.0` equivalent for a running scan). Nothing is fetched from the network.
* `--serve` needs a `.filia` result (not JSON). A timer job with `serve.enabled = true` would not
  end, so the flag is the intended use.

Code: `filia-web/src/live.rs`, `server.rs` (`Server::bind_live`, `/api/live`),
`filia-cli/src/main.rs` (`LiveServer`, `Tee`), `ui/src/components/LiveScan.svelte`.

### 6.7 Phase 5: the sandbox after the static scan  [0.2]

The static checks (stages 1–3 of the inspection) never run the files. The sandbox
(`crates/filia-sandbox`, `[sandbox]` of `filia scan`, set up by `filia bundle`, [SANDBOX.md](SANDBOX.md); **Linux only**) opens
archives, PDFs and media with the real programs, offline, in a fresh VM per run (the VM
sandbox, `engine = "vm"`; or a Kata Containers VM with the container back end). In a
scan it is **phase 5**, after the duplicate scan and the inspection, on a selection:

| `sandbox.select` | Files |
|---|---|
| `suspicious` (default) | a static finding of at least `min_severity` (default `medium`), or one raised by a signal of `also_signals` (default: archives in any form, unpacking, archives and PDFs not fully checked), or of a rule in `also_rules` (empty by default), at any severity. Needs `inspect.enabled` (checked) |
| `containers` | archives, compressed files and PDFs, by their first bytes |
| `in-scope` | every archive, PDF and media file the inspection reads by content (`inspect.scope`): files with an incomplete static check first (signals `unpack:closed`, `pdf:uninspected`, `limit`, …), then flagged files by severity, then the rest |
| `all` | every file |

Signals come from the loaded rules (`Rule::signals`), so the selection follows the rules when
ids change. Identical copies (one member per full group) and hardlinks are opened once; empty
files never; sandbox findings of an earlier run never select a file.

Code: `filia-cli/src/phase5.rs` selects (`select`), runs a `Runner` with the time budget
`max_time` (a deadline after which `filia_sandbox::pool::run_until`, or `filia_sandbox::vm::run_until`
for `engine = "vm"`, starts no file or program run) and records
`ScanReport::sandbox`: `status` `done`, `partial` (budget reached), `not-run` (no engine, image or
VM runtime; the reason in `message`) or `failed`, and every selected file with its reason and
outcome (`opened`, `not-reached`, `error`). `filia-cli/src/sandbox.rs` implements `Runner` with
`filia-sandbox`: for `engine = "vm"` the VM sandbox (`filia_sandbox::vm`: the installed Linux
sub-bundle of `vm_version`, the activated Android one when `guests` has `android`; per file the
programs `vm/baseline.sh` learns, each a `vm/run-one.sh` run in a uid slot of its own (3000–31999),
the phone through `android-run.sh`; runs scheduled by RAM and CPUs, an Android run counted with
4.5 GiB and 4 CPUs, up to `[performance] sandbox_phones` phones at a time (0: as half the RAM
and half the CPUs allow, at most 3; each phone its own uid slot 40 + n, sink slot n and run
folder), an `open` run with 2 GiB and a MemAvailable check before each start; the shared sink
started for the batch; the result files read
size-capped and as hostile text; items the baseline does not explain become findings, without a
baseline only the items no baseline removes), else containers (options from `[sandbox]`: engine,
runtime, `allow_shared_kernel`, tools, limits, `parallel`); the scan builds it before the static scan, so a missing engine is reported
at the start, and exits 1 after writing the static result if phase 5 did not run. Sandbox
findings (FM-100 … FM-114, `RuleInfo::ruleset = filia-sandbox@VERSION`; FM-111 guest kernel
fault, FM-112 sensitive files read, FM-113 behaviour the baseline does not know, FM-114 the
phone's deviations, added on 22 Dec 2026 inside the sandbox's reserved range) join
the inspection's; `Inspection::rulesets` is unchanged, and a rescan reuses only findings of the
loaded rules, so phase 5 renews its own. The live page shows phase 5 with files done / selected
and each sandbox finding as it comes.

`filia scan --update RESULT.filia` with the sandbox on in the setup runs phase 5 on an earlier
result. The deprecated `filia sandbox run RESULT.filia` (until 0.3.0) runs the same `select` and
runner on an existing result with the configuration stored in it (or a file / `--set`),
replacing earlier sandbox findings of the files it opens.

### 6.8 Single-file check: `filia scan FILE`, and an upload on the page  [0.2]

One file runs through the whole investigation tree, and the page shows one row per engine, as
a single file of a mass scan (owner, 18 Dec 2026; design draft "FILia – single-file check").

* **Pipeline** (`filia-cli/src/check.rs`, `run`): the file becomes a result with one file (the
  scan of the file itself, or of the upload's own folder), then the inspection with
  `Scope::All` (name checks, identify, structure, bitstream, YARA if installed) and, if asked for
  and available, phase 5 with `select = all` and no time budget (every program for the file's
  type, from `filia-sandbox`). The result is a normal `.filia` file; `ScanReport::check`
  (`filia_core::CheckSummary`, meta key `check`) adds the engine overview: name, size, SHA-256,
  type by content and extension, verdict (the highest severity), one `EngineRow` per engine and
  `EngineCounts`. The change is additive: `meta.schema_version` stays 5, older results simply
  have no `check`, and older FILia versions ignore the key. `SandboxFile::runs` (also additive)
  keeps each program run (tool, exit status, limits, its rule ids), so per-program rows come
  from the result.
* **Engine rows**: `static` (name checks; content type and structure; bitstream FM-090…092, only
  for JPEG, PNG and MP4/MOV, otherwise *not for this type*; YARA, *not installed* without a rule
  set or *not available* in a build without the engine; models, *not available*: no model runs
  in this build yet; ClamAV *planned*), `sandbox` (one row per program that ran; *off* when not
  asked for; *not available* with the reason when there is no engine, image or VM runtime; with
  `engine = "vm"` one row per VM run, the phone's included), `observer` (what the runs left
  behind, over all runs: network FM-105, file-system writes FM-100…103, programs and system
  calls FM-104/110/111/112, trace integrity and baseline FM-108/113/114), and Android (*planned*
  with containers; with engine vm a row per phone run, or *not available* with the reason). Rule ids are mapped to engines by range
  (`check::engine_of`). States: `clean`, `findings`, `not-checked` (should have run, did not
  work: counted with the findings), `not-installed`, `not-available`, `off`, `not-applicable`,
  `planned`. **Only `clean` counts as clean**; "N of M engines reported findings" counts every
  row but the planned ones. A quiet sandbox never lowers a static finding (the verdict is the
  maximum).
* **CLI**: `filia scan FILE [-c FILE | --no-config] [--set …] [--json] [-o out.filia|.json]
  [--no-sandbox] [--serve]`. The file is read where it lies and never changed. `--serve` starts a
  page with only checks (`Server::bind_checks`), follows this one live, and can take more files.
* **On the page** (`filia serve` and `filia scan --serve`, only when bound to loopback):
  "Check a file" opens the start screen (drop area and file picker, the engines, what this
  host offers, the CLI line). The browser sends the file with `fetch` to `POST /api/check`
  (section 8), the page polls `GET /api/check/{id}` (each engine `queued`, `running`, `done`
  with its state) and then reads the result through `GET /api/check/{id}/r/…`, the same queries
  as `/api/…` for a scan (the result's own router), so the findings list and the bytes view are
  the ones of a scan. `GET /api/check/{id}/result.filia` downloads the result.
* **Work folder**: `serve.check_dir` (default `filia-check` in the system's temporary folder;
  refused inside `scan.paths`), a private folder per check (`0700`). The upload is deleted right
  after the check; the result when the server stops, unless `serve.check_keep`. No size limit:
  while receiving, the free space is checked every 64 MiB, and an upload that would leave less
  than `serve.check_reserve` (default 1 GiB) is stopped there; the stored part is checked and
  the stop is the finding FM-024 "Inspection stopped early" (signal `limit`). One check at a time
  (409 otherwise). The `serve.check_*` keys do not change results and are not part of
  `config.sha256`.

## 7. Web UI  [M3]

**Stack:** Svelte 5 (runes) + TypeScript + Vite + Tailwind CSS 4, built by
`vite-plugin-singlefile` into **one** `index.html` (≈120 KB, ≈38 KB gzipped) with all JS and
CSS inlined. No CDN, no web fonts (system font stack), no runtime dependencies.

The same page runs in two modes behind one `DataSource` interface:
* **`filia serve report.filia`:** `ApiSource` calls the local JSON API, which pages through SQLite.
  Suited for any report size.
* **`filia export report.filia --html report.html`:** the server inserts a snapshot of the
  report as `<script type="application/json">` into the page; `LocalSource` answers the
  same queries in memory, with the same filters and sort orders. The file opens from disk
  with no server, e.g. to archive or mail it.

Views (all state is in the URL hash, so every view can be bookmarked):
1. **Overview:** roots, files scanned, reclaimable space, identical / partial groups,
   truncated copies, folder pairs, the largest groups and the most similar folders.
2. **Duplicates:** paged table, filter (All / Identical / Partial / Truncated / Hardlinks),
   search and sort. A group opens in the **tile view** (below) of the folders that hold
   its files: identical files are selected, so every copy lights up and all locations are
   listed; a partial group lists its **versions** (truncated copy of version N / complete
   version / diverged) and lights up all of them. API: `/api/groups/<id>/set`.
3. **Sets:** tile maps of a folder and **every** folder that shares files with it (any
   number of folders, in a scrollable stack, most shared first, loaded 20 at a time).
   Each file is a tile: its shade says in how many places the content exists (2, 3–9,
   10+, with the number), truncated copies are filled to the part that is present,
   complete and different versions and only copies have their own marks. Selecting a tile
   lights up every copy in all folders and lists all locations (including those outside
   the set) with identical / truncated / complete / other version. Each folder shows the
   **suggestion which of it and the root to keep, with the reason** (what the former
   Folders page showed), and can be made the new root. API: `/api/sets`,
   `/api/sets/<folder>?offset&limit&files`, `/api/files/<id>/copies`; the export answers
   the same from its embedded data. (Design: concepts on a Claude design canvas; the tile
   maps were chosen.) The former **Folders** page (pairs side by side) was removed in 0.1.1:
   the sets show the same information; old `#/folders` links open the sets.
4. **Byte comparison** of the versions of a partial match, on its page (design chosen from
   concepts on the canvas: block tiles + folded hex). Each version is a row of tiles, one per
   block (about 400 blocks for the longest version, at least 64 KiB), compared with the
   complete version (or the longest): identical / bytes differ / file ends here / missing;
   runs of identical blocks and the missing rest fold into one tile. Selecting a tile shows
   the hex dump of both versions there: the identical bytes before the first difference are
   one band, identical rows are folded, differing bytes highlighted; "Next difference" and
   "Back" step through. API: `/api/blockdiff?a&b&block` (compares up to 16 GiB, lists up to
   20,000 blocks) and `/api/hexdiff?a&b[&from|&at][&len]`. Server only: an export holds no
   file contents and says so.
5. **Changes** (rescans only): new, modified, moved (with the old path) and removed files,
   filter and search; the overview shows the counts and the excluded patterns.
6. **Issues:** unreadable files and files that changed during the scan.

One "neon" look in two variants: dark (default) and light, switched in the header and
remembered. Both come from one set of CSS variables (`app.css`: the neutral scale and link
color are remapped per theme, plus `--n-*`/`--t-*` for the tile maps), with text contrast
checked for >= 4.5:1 in both. Keyboard-accessible controls, forced-colors support. Status
colors are always paired with a text label.

---

## 8. Security

**File system and scanning**
* The scan opens files read-only and never writes into the scanned trees.
* Symlinks are not followed by default. Scanning never leaves the scan roots.
* No write, delete or move code exists in the tool. The only file FILia writes is its own report (atomically, via a temp file plus rename, and it refuses to overwrite one without `--force`).
* `#![forbid(unsafe_code)]` in all crates.
* Files that change during the scan (size differs from the walk) are reported as errors, not as results.
* **MD5 caveat:** MD5 is fast and fine for accidental duplicates, but collisions can be
  constructed on purpose. Planned: `--verify` compares `Full` matches byte by byte (cheap, because it runs only on
  confirmed groups). The hash algorithm can be swapped through the `ContentHasher` trait.

**Web server**
* Binds to `127.0.0.1` only, on a random port by default. A non-loopback bind needs `--bind` plus a warning.
  The live page of `filia scan --serve` is loopback only (`serve.bind` is checked), with the same
  token, cookie, Host check and CSP.
* A random **session token** (256 bit, OS random source) is in the URL printed and opened by
  `filia serve`. `/auth?token=…` swaps it for an `HttpOnly; SameSite=Strict` cookie and
  redirects, so the token leaves the address bar. The page and the API require the cookie,
  compared in constant time. Other sites and tabs can't use it (CSRF).
* A **Host header allowlist** (`127.0.0.1:port`, `localhost:port`, the bind address) blocks DNS rebinding.
* Strict **CSP**: `default-src 'none'`, scripts allowed only by the SHA-256 hashes of the
  page's own inline scripts (computed at startup), `connect-src 'self'`, `form-action 'none'`,
  `frame-ancestors 'none'`. Plus `nosniff`, `no-referrer`, `X-Frame-Options: DENY`,
  `Cache-Control: no-store` and COOP/CORP `same-origin`.
* **Read-only API:** GET only, except the single-file upload `POST /api/check` (section 0.2):
  it needs the session cookie **and** the token in the `X-Filia-Token` header (a cross-site form
  or `fetch` cannot set it without CORS, which the server never allows) and an `Origin` equal to
  the page's; it takes one file per request and streams it into FILia's own work folder. The
  report is opened read-only, and the scanned files are never written to. The CSP keeps
  `form-action 'none'`: the page uploads with `fetch` (`connect-src 'self'`).
  Implementation (`filia-web/src/check.rs`, section 6.8): the header carries a separate random
  **upload token**, not the session token, so the session token stays in its `HttpOnly` cookie;
  the page reads the upload token from `GET /api/check` (session cookie needed; no other site can
  read the answer). Checked in this order: `Host` in the allowlist (all requests), session
  cookie (all `/api`), the `Host` names a loopback address, the token (constant-time compare),
  `Origin` = `http://<Host>`, no `multipart/` or form body (the raw file is the body), a name,
  one check at a time. The name as given is kept for the result and shown escaped; the stored
  file gets it with `/`, `\` and NUL replaced (at most 255 bytes), in the check's own folder.
* **Pictures** of phase 5 (`/api/artifacts/<id>`) come from the result file only, looked up by
  their numeric id (no name or path from the request), served as `image/png` only if the stored
  row is a PNG within the size limit, with `X-Content-Type-Options: nosniff` like every response.
* **File contents** are read only by the byte comparison (`/api/blockdiff`, `/api/hexdiff`)
  and the evidence of a finding (`/api/findings/<id>/evidence`):
  files are named by their id in the report (no paths from the request) and opened
  read-only; at most 4 KiB of bytes are returned per request, the block map returns only
  block numbers, and one request reads at most 16 GiB (block map) or 1 GiB (next difference). Like the rest
  of the API it needs the session cookie.
* The **HTML export** carries its own `<meta>` CSP with `connect-src 'none'`: the page can't
  send data anywhere. The embedded JSON escapes `<`, so file names can't close the script tag.
* Svelte escapes all output; the UI uses no `{@html}`, so file names can't inject markup.

**Supply chain**
* `Cargo.lock` and `package-lock.json` are committed. CI runs `cargo deny` (advisories, licenses, sources) and `cargo audit`.
* `npm ci --ignore-scripts`. Dependencies are kept to a minimum.

---

## 9. Extension points

| Trait / mechanism | Purpose | Example extensions |
|---|---|---|
| `ContentHasher` | Hash algorithm | md5 (default), blake3, xxh3, SHA-256 |
| Pipeline stage | Additional matching step after stage 2 | Perceptual image hashing (similar photos), audio fingerprinting |
| `FolderScorer` | Folder suggestion strategy | "prefer newest", "prefer path under /archive" |
| `DataSource` (UI) | Where the UI gets its data | HTTP API, embedded snapshot |
| `Store` queries / exporters | Output formats | `.filia` (SQLite), JSON, HTML; CSV planned |
| `meta.schema_version` + migrations | Forward-compatible result files | |
| `Progress` trait | Progress events and findings as they are found, independent of the front-end | CLI bars [M1], the live page of `scan --serve` (6.6), a future TUI |
| `phase5::Runner` | The sandbox of phase 5 (6.7) | `sandbox::SandboxRunner`: the VM sandbox (`engine = "vm"`, `filia_sandbox::vm`) or containers (podman/docker, Kata, gVisor); later a Windows VM backend |

---

## 10. CLI

Three jobs, three commands (owner, 26 Dec 2026; section 0.2 "Command line"): checksums → `index`,
analysis → `scan` (what it analyses comes from the setup), preparing and installing a machine →
`bundle`.

```
filia index   [PATH...] [-c FILE | --no-config] [--set KEY=VALUE]... [-o report.filia|report.json|-]
              [--update previous.filia | --rescan] [--rehash] [--serve] [--force] [-q]
filia scan    [PATH...] [-c FILE | --no-config] [--set KEY=VALUE]... [-o report.filia|report.json|-]
              [--update previous.filia | --rescan] [--rehash] [--serve] [--force] [-q]
              [--json | --json-lines] [--fail-on SEV] [--min-severity SEV]   # one FILE: the per-engine table
              [--update RESULT --dry-run]                           # what phase 5 would open
filia bundle  prepare [-c FILE | --no-config] [--set ...] [--out DIR] [--version V] [--dry-run]
                      [--source DIR | --sub-bundles DIR | --skip-sandbox] [--only IDS] [--types TYPES]
                      [--manifest FILE]... [--no-builtin] [--accept-licences IDS|all] [--from-file ID=PATH]
                      [--ca-cert FILE] [--force]
filia bundle  install filia-bundle-V.tar [-c FILE] [--models DIR] [--manifest FILE]... [--accept-extra]
                      [--no-baseline] [--no-activate] [--repeat N]
filia bundle  baseline [--android [DIR]] [--repeat N]
filia bundle  check | scripts [-c FILE | --no-config] [--set ...]
filia bundle  clean [--models [IDS] [--model-dir DIR]]
filia bundle  list [--models DIR] [--manifest FILE]... [--no-builtin] | fill MANIFEST
filia config  init [--preset analysis|duplicates|static|thorough] [-o filia.toml|-] [--force]
filia config  check [FILE] [--set KEY=VALUE]...
filia config  show [FILE | --from report.filia | --no-config] [--set KEY=VALUE]...
filia serve   report.filia [--port 0] [--bind 127.0.0.1] [--no-open] [-c FILE | --no-config] [--set ...]
filia export  report.filia [--html out.html] [--json out.json [--pretty]] [--force]
filia rules   list | test DIR  [-c FILE | --no-config] [--set KEY=VALUE]...
filia dev     bench PATH... [--rounds 3] | features PATH... [-o FILE]     # hidden: developer tools
              | sandbox-run FILE... [-- COMMAND]                    # the sandbox directly, a program of your own

deprecated (hidden; print the new command, then do what they did; removed in 0.3.0):
filia inspect PATH... [--json]   -> filia scan PATH... [--json-lines]
filia check   FILE [--no-sandbox] -> filia scan FILE
filia bench | features           -> filia dev bench | features
filia models  list | bundle | install          -> filia bundle list | prepare | install
filia sandbox build | install | activate | baseline | check | scripts | clean
                                 -> filia bundle prepare | install | (scan) | install | check | scripts | clean
filia sandbox open FILE... | run RESULT         -> filia scan FILE | filia scan --update RESULT ([sandbox] enabled)
filia sandbox open -- CMD | run --dry-run | baseline --android DIR
                                 -> filia dev sandbox-run -- CMD | scan --update R --dry-run | bundle baseline --android DIR

planned: filia bundle verify ; scan --verify ; export --csv ; filia verify report.filia
```


---

## 11. Libraries (latest stable as of 2026-12-16)

**Rust** (toolchain 1.97, edition 2024)

| Crate | Version | Use |
|---|---|---|
| clap (derive) | 4.6.10 | CLI |
| md-5 | 0.11.0 | Default hash (RustCrypto) |
| blake3 / xxhash-rust | 1.8.9 / 0.8.21 | Optional hashers |
| rayon | 1.12.0 | Parallel hashing |
| jwalk / globset | 0.9.0 / 0.4.22 | Parallel walk, exclude patterns |
| rusqlite (bundled) | 0.44.0 | Result file |
| axum / tokio / tower | 0.8.9 / 1.54.2 / 0.5.3 | Local web server (UI page embedded with `include_str!`) |
| getrandom / sha2 / base64 | 0.4.4 / 0.11.3 / 0.23.1 | Session token, CSP script hashes |
| serde / serde_json | 1.0.230 / 1.0.157 | API and exports |
| indicatif | 0.18.6 | Progress bars |
| same-file / dunce | 1.0.6 / 1.0.5 | Windows hardlink identity, non-verbatim Windows paths |
| thiserror / anyhow | 2.0.21 / 1.0.105 | Errors (lib / bin) |
| toml | 1.2.3 | Watch configuration files |

**UI** (Node 22 at build time only, not needed at runtime)

| Package | Version |
|---|---|
| svelte | 5.61.1 |
| @sveltejs/vite-plugin-svelte | 7.3.3 |
| vite | 8.4.4 |
| typescript | 6.0.3 (7.0 is not yet supported by svelte-check 4.8) |
| tailwindcss | 4.3.5 |
| svelte-check | 4.8.1 |
| @playwright/test | 1.63.0 (e2e tests only) |
| vite-plugin-singlefile | 2.3.4 |

Renovate or Dependabot keeps these current, and CI gates updates with `cargo deny`.

---

## 12. Build, test, and delivery

* `cargo build --release` produces the single `filia` binary with the UI inside; Node is
  only needed to change the UI (`cd ui && npm ci --ignore-scripts && npm run build`).
* Tests (see [BUILDING.md](BUILDING.md#tests) and [TESTING.md](../TESTING.md)): seeded generators of realistic files and trees; a brute-force oracle that
  compares bytes directly; randomized trees around the 50 KiB boundary; store round-trip and
  query tests; web security tests; CLI end-to-end tests; Playwright tests that run the same
  UI checks against `filia serve` and the exported HTML; an opt-in scale test.
* CI: fmt, clippy (`-D warnings`) and tests on Linux and Windows (macOS when started by hand:
  the hosted macOS runners were often not assigned, 23 Dec 2026); a UI job runs
  svelte-check, rebuilds the bundle, checks the committed copy is current, and runs Playwright.
  Planned: cargo-deny.
* **Releases** (`.github/workflows/release.yml`): pushing a tag `vX.Y.Z` checks that it
  matches the version in `Cargo.toml`, that the UI bundle is current and that the tests pass;
  then builds `filia` for Linux x86_64 and aarch64 (static musl binaries, run on any
  distribution), macOS arm64 and x86_64, and Windows x86_64; runs a smoke scan with each; and
  publishes a GitHub release with `.tar.gz`/`.zip` archives and `SHA256SUMS.txt`. Tags with a
  `-` (`v1.0.0-rc.1`) become pre-releases. A change to the workflow on a branch runs the same
  build as a dry run, without publishing. Release builds use LTO and are stripped (≈ 7 MB).
* **Arch Linux package** (same workflow, job `arch`, in an `archlinux:base-devel` container):
  `packaging/arch/PKGBUILD` (`filia-bin`) is filled in with the version and the checksums
  of the two Linux archives; `makepkg` builds `x86_64` and `aarch64` packages from those
  archives (no compiling; aarch64 through a makepkg config with `CARCH=aarch64`), `namcap`
  checks them, and the x86_64 package is installed, run and removed again. The packages, the
  filled-in `PKGBUILD` and its `SRCINFO` go into the release. The package ships the systemd
  user units `packaging/systemd/filia-scan@.service` and `filia-scan@.timer` (6.3), which are
  never enabled automatically, and the example configuration.
  The same `PKGBUILD` downloads the release archives when built elsewhere, e.g. from the AUR.

---

## 13. Implementation milestones

1. **M1 – Core (done):** walk, prefix and full comparison with truncation proof, folder analysis and suggestions, JSON report, CLI with progress, test suite.
2. **M2 – Store (done):** SQLite result file, read-only paged queries, JSON export.
   Still planned: `--verify`.
3. **M3 – Web UI (done):** `filia serve`, overview, duplicates, folder comparison, issues, offline HTML export.
4. **M4 – Rescan and excludes (done):** `scan --update` with reuse of unchanged and moved files, a change report and a Changes page (6.1); exclude patterns, `.filiaignore` (6.2).
5. **M5 – Manager and releases (done; the manager was replaced in 0.2):** scheduled rescans (now `scan --rescan` from the OS scheduler, 6.3); release pipeline (12).
6. **M6 – Anomaly inspection add-on (done, branch `anomaly-scan`):** `filia-inspect`, `inspect.enabled`, `filia inspect`, `filia rules`, Findings page (6.4).
7. **0.2 – Scan configuration files (done):** `filia-config`, `filia config init|check|show`, `--set`, `--rescan`, the configuration stored with each result and shown by `serve` (6.5); `scan --serve`, the live progress page (6.6); phase 5, the sandbox after the static scan (6.7, SANDBOX.md); relicensed to AGPL-3.0-or-later (15).
8. **M7 – Extras:** recursive folder trees, more hashers, similar-image stage, `--verify`.

Out of scope for now: deleting, moving or linking files.

---

## 14. Decisions

1. **No size pre-filter.** Every file's prefix is hashed. Truncated copies are identified by full comparison (stage 2).
2. **No file actions.** FILia is identification only.
3. **Platforms:** Linux is required. macOS and Windows run duplicates and the static scan, best effort (CI on Linux and Windows, macOS by hand); the sandbox is Linux-only.
4. **Scale:** about 300k files and 1 TB, reading at full speed with no throttling.
5. **Rescan after changes** must be possible in the most efficient way (section 6.1). Unchanged
   files are reused without reading. Moved files are recognized by inode, or by size + mtime +
   the 50 KiB prefix MD5. Removed files are reported.
6. **Everything else** decided on 17 Dec 2026 (offline, models, scope, containers, sandbox,
   bundles, configuration, licence) is in section 0 and section 15.
7. **Command line (26 Dec 2026):** `index` / `scan` / `bundle`; the setup decides what a scan
   analyses; section 0.2 "Command line" and section 10.
8. **Nothing copied by hand (2 Jan 2027):** the bundle carries the phone's sample files;
   `bundle prepare --kit` writes one file with the bundle, `filia`, the setup and a run script.
   Baselines are learned on each machine (they belong to its snapshot).

---

## 15. Licence, dual licensing and the hosted service

**Decision (owner, 17 Dec 2026):** FILia, FILia-detect and filia-detect-train are licensed under
the **GNU Affero General Public License, version 3 or later** (AGPL-3.0-or-later; until then MIT
OR Apache-2.0). Reasons: the owner plans a **hosted media-analysis service** and wants to be able
to **dual-license** the code later (for example a commercial licence), while nobody else may run
a modified FILia as a closed service: AGPL section 13 requires anyone who offers a modified
version over a network to offer its source to the users. The owner, as the only copyright holder,
is free to run and license the code under other terms.

* **Contributor agreement.** Dual licensing works only while the owner holds the rights to all
  the code. Every repository has [CLA.md](../CLA.md), an individual contributor licence
  agreement adapted from the Apache ICLA 2.2 that lets the owner license contributions under any
  terms. It is a draft that needs legal review; until then outside contributions are not merged
  ([CONTRIBUTING.md](../CONTRIBUTING.md)).
* **Network use.** `filia serve` and `scan --serve` are network interactions in AGPL terms. A
  hosted or modified deployment must link its users to the corresponding source (planned: a
  "Source" link in the web page footer that points to the build's commit).
* **Dependencies** (checked 17 Dec 2026 on the merged workspace, all targets and features):
  every Rust crate is under a permissive licence compatible with AGPL-3.0: MIT, Apache-2.0
  (including the `LLVM-exception` of the wasmtime crates used by yara-x), BSD-2/3-Clause, ISC,
  Zlib, Unicode-3.0, BSL-1.0, CC0, Unlicense, 0BSD, `bzip2-1.0.6` (libbz2-rs-sys) and
  CDLA-Permissive-2.0 (webpki-roots, only in the optional `download` feature). `r-efi` is
  offered under MIT or Apache-2.0 as well as LGPL. No dependency is copyleft, so a commercial
  licence stays possible. The UI's npm packages are build tools (MIT, MPL-2.0, Apache-2.0, ISC,
  BSD, 0BSD, BlueOak); only Svelte's runtime (MIT) ends up in the embedded page. Their notices
  must still ship with release archives (planned: a generated `THIRD-PARTY-NOTICES` file).
* **Not distributed, so not affected:** the sandbox image is built by the user from Ubuntu
  packages (`unrar` is non-free, Ghostscript is AGPL; neither is shipped by FILia), and
  third-party models and YARA rule sets come only through the user's own bundle. Models trained
  on non-commercial data are not part of the default build (filia-detect-train, PLAN.md).
* **Components that are a problem for a hosted or paid service** (non-commercial or unlicensed
  weights and data, AGPL and GPL programs, unRAR, codec patents, the Android prebuilts, …) are
  listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md) with what has to happen
  before such a service. A licence never blocks testing or integrating a component (section 0.1,
  owner 23 Dec 2026).

---

## 16. The sister repositories: FILia-detect and filia-detect-train

FILia is the main project. Architecture, decisions, the test plan ([TESTING.md](../TESTING.md)
parts J and K) and the open points ([ROADMAP.md](ROADMAP.md)) of all three repositories live
here; the other two keep only a README, an `AGENTS.md`, their licence and the CLA, plus their
reference material (rule format, training runbooks).

### 16.1 FILia-detect: the rules

[FILia-detect](https://github.com/bevisalabs/FILia-detect) holds the detection rules (TOML), their
test cases and the vocabulary. It contains no code that runs at scan time: FILia embeds every
ruleset folder at build time (submodule `detect/`) and evaluates the rules with its own engine.

```
FILia (Rust)                                     FILia-detect
stage 1  content type      ─┐
stage 2  structure walk     ├─ signals, regions, types ──► schema/vocabulary.toml (the contract)
sandbox  phase 5 (Linux)   ─┘                                        │
stage 3  rule engine  ◄──────────── embedded at build time ── rulesets/<set>/*.toml, tests/
         findings (id, severity, title, why, evidence)
```

* **FILia gathers facts, the rules decide.** A signal is a fact with a detail and an offset, a
  region is a piece of text; a rule fires on any of its signals and/or on a regular expression in
  given regions, optionally limited to detected types.
* **The vocabulary is the contract.** Every signal, region and type a rule uses is listed with
  the FILia version that produces it (`since`); a ruleset's `min_filia` is at least the newest
  one, so an older FILia refuses it instead of silently missing findings. FILia's tests compare
  both directions.
* **Ids are permanent** and owned by FILia-detect. FILia never emits a finding whose id is not
  defined there.

| Ruleset | Prefix | Categories (ranges) |
|---|---|---|
| `filia-media` | FM | disguised 001–009, appended 010–019, structure 020–029, embedded 030–039, code 040–049, filenames 050–059, containers 060–069, pdf 070–079, yara 080–089, bitstream 090–099, sandbox 100–119, (pixels and watermarks 120–139, planned), audio 140–159 |
| `filia-names` | FN | shell 001–019, options 020–029, unicode 030–049, extensions 050–069, platform 070–089, tools 090–109, injection 110–129, secrets 130–139 |

Severities: `info`, `low`, `medium`, `high`; high only for what a normal file never has and is a
known attack path; every "not inspected" state at least medium. No third-party rule text lives
there (YARA sets come through the user's bundle; FM-080 reports their matches).

### 16.2 filia-detect-train: models and evaluation

[filia-detect-train](https://github.com/bevisalabs/filia-detect-train) prepares data, trains and
**evaluates** the optional models, and records source, SHA-256 and licence of every entry of
`crates/filia-models/models.toml` (a record, not a gate: section 0.1, "Licences never block"). Nothing there runs inside FILia.

```
data manifests (URL, SHA-256, licence) + generators
        │ fetched from the original sources only, never committed
        ▼
filia dev features (FILia's own Rust code, JSON lines) ──► training (CPU trees; GPU only for M6)
        ──► evaluation against the rules-alone baseline (left-out families, time split,
            false alarms on real clean data, CPU cost) ──► passes the gates?
                own model → FILia, SHA-256 pinned       third-party → manifest entry after review
```

* **No train/serve skew:** Python never reimplements a feature; `filia dev features` computes them.
* **Release gates** (PLAN.md there): ≤ 10 false alarms per 100,000 real clean files, recall on
  left-out families ≥ 60 % (names) / ≥ 70 % (structure), CPU cost ≤ 5 % of scan time, the same
  score on every platform. A model that does not beat the rules does not ship.
* **Model line-up:** M1 names, M2 folder anomaly, M3 structure trees (core), M4 metadata text,
  M7 compressed segments, M8 sandbox verdicts; M5 LSB and M6 JPEG steganography are optional and
  off by default. GPU training (M6 only) runs on AWS Spot in eu-north-1 under a fixed budget.
* **Data and malware:** never in git; samples in password-protected archives, opened only by
  FILia's parsers or in its sandbox. Weights trained on NC/ND data are never published.
* Python dependencies (numpy, scikit-learn, scipy, torch, pillow, lightgbm, onnx, onnxruntime,
  timm, boto3, pyarrow: permissive; conseal and jpeglib: MPL-2.0) are compatible with the
  AGPL (section 15).
