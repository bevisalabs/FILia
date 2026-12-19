# Plan: Android guests for FILia's VM sandbox (after the Linux VM sandbox)

**Owner decision (18 Dec 2026): stock Android (AOSP) first, no Samsung specifics.** Phase D (vendor codecs) is deferred until the owner asks for it; Phases A–C cover stock AOSP only.

Status: **Phase A done 18 Dec 2026** on a Broadwell host (nested KVM): result go with conditions; **owner decision 18 Dec 2026: go for Phase B**; also decided: Android analysis hosts need x86-64-v3 (Intel Haswell+ or AMD Excavator/Zen+); Phase B redefined as the prepared-prebuilt Android sub-bundle (no source build), encryption-off proven 18 Dec 2026 (report: [Android Phase A spike 2026-12-18](Android%20Phase%20A%20spike%202026-12-18.md); ARCHITECTURE section 0.3). Phase B approved, not started; C–D not started. Plan made 18 Dec 2026 from `docs/research/Android guests for the sandbox.md`, `docs/ANALYSIS-HOST.md`, the `crates/filia-sandbox/vm/` prototype, AGENTS.md, ARCHITECTURE.md section 0 and ROADMAP.md.

Findings while reading that shape the plan:

- **ANALYSIS-HOST.md is behind the scripts.** It still describes Ubuntu, `NET=1` as optional and "scratch disk not read yet". Bringing it up to date is part of finishing the Linux work.
- **ARCHITECTURE 0.2 still records Kata/Docker.** The KVM-VM decision has to be recorded first.
- **The sink has no DHCP.** Android Ethernet expects it unless the image sets a static address.
- **Only FM-111 to FM-119 are free** in the sandbox id range. Extending the range is an owner decision for FILia-detect.
- **The hardened host conflicts with Cuttlefish.** `setup-analysis-host.sh` blacklists vhost and sets `nested=0`, but Cuttlefish's own launcher (`launch_cvd`) needs vhost-vsock and tap devices. So the spike and variant A only run on a host that is not hardened.

## 1. Prerequisites from the Linux sandbox (step 0)

### 0.1 Finish the Linux VM sandbox (blocking)

1. **Record and document.** Write the KVM-VM sandbox decision into ARCHITECTURE 0.2. Bring ANALYSIS-HOST.md up to date.
2. **Rust backend** in `filia-sandbox`, replacing the shell scripts. It contains:
   - the jail: scope, uid slot, bubblewrap, seccompiler, QEMU `-sandbox`;
   - the shared sink with slots;
   - a pcap reader;
   - a user-space ext4 reader in a confined process;
   - the baseline store.
3. **aya-based eBPF sensor** (MIT/Apache), with the same line protocol as `sensor.bt`.
4. **Debian recipe** next to the Arch one, keeping the contract: kernel and initramfs at `/boot/filia-*`.

Exit: TESTING.md has a green Linux-VM part, and FM-100…110 are defined in FILia-detect.

### 0.2 What Android reuses unchanged

- **The jail:** scope, one uid per VM, bubblewrap, FILia's seccomp filter, QEMU `-sandbox`, VT-x hidden.
- **The sink:** slots, reset per run, capture on both ends, recycling, wire comparison.
- **Disks:** never mounted on the host; results arrive as a tar stream; file systems are read by the user-space ext4 reader.
- **Control and reports:** root-only consoles, parameters on the kernel command line, the baseline method, the reports, sensor integrity (FM-108 `no-trace`).
- **The rule:** a quiet sandbox result never lowers a static finding.

### 0.3 What to generalise in the Rust backend first

1. **Guest kinds:** `GuestKind { Linux { tool }, Android { triggers }, VendorCodec { pack } }`. Each turns a sample into a `RunPlan` and a work folder into `Observations`.
2. **Machine profiles:** `microvm` (Linux) and `q35` (Android), with fixed PCI addresses.
3. **Disk layouts as data:** a list of `{role, path, read_only, format, template}`. Android uses six disks; per-run copies use reflink or sparse copies.
4. **Resources per kind:**
   - Linux 1 GiB / 1 vCPU, Android 3–4 GiB / 2–4 vCPUs;
   - scope: `CPUQuota = cpus × 100%`, `TasksMax` about 128, `MemoryMax = mem + 768 MiB`;
   - separate boot timeout (Android: 600 s nested, about 180 s on bare metal) and run timeout.
5. **Two file-system collectors:** `overlay-upper` (Linux) and `ext4-tree-diff` (Android, against the "seasoned" userdata). Both produce the same `fs-*` items.
6. **Sink slots:** hold time, count and timeout configurable; slots reservable per kind; optional DHCP per slot (exactly one lease).
7. **Phase markers:** `T_boot`, `T_ready`, `T_inject`. Network and sensor items are split into the boot phase and the sample phase.
8. **Baseline key:** guest kind, image version, trigger set, file type.
9. **Result:** guest kind, image id and fingerprint, and Android's security patch level (SPL), as additive fields.
10. **Configuration keys:**
    - `sandbox.guests`, default `["linux"]`;
    - `[sandbox.android]`: `enabled`, `image`, `mem_mib`, `cpus`, `parallel`, `boot_timeout`, `run_timeout`, `select`, `triggers`;
    - `[sandbox.vendor]`: `packs`, `accept_terms`;
    - defaults equal today's behaviour (Android off).

Exit: Linux runs through `GuestKind::Linux` with the generalised types. A new guest kind is new code only, with no change to the jail.

## 2. Phase A: spike on the test host (2–3 days)

### A.0 Preconditions

- **Owner OK** to use ci.android.com prebuilts for the spike only (their terms are not stated).
- **A host that is not hardened** (vhost loadable, Docker allowed). Record every change, revert it afterwards, then run `host-check.sh`.

### A.1 Artifacts

1. **From ci.android.com:**
   - branch `aosp-android-latest-release`, target `aosp_cf_x86_64_only_phone-userdebug`;
   - download the image zip and `cvd-host_package.tar.gz` from the same build;
   - if one exists, also an older build from before SPL 2023-10-06, for the WebP PoC.
2. **Host packages:** build `cuttlefish-base` and `cuttlefish-user` from github.com/google/android-cuttlefish in a Debian 12/13 container, with `/dev/kvm`, `/dev/vhost-vsock`, `/dev/vhost-net` and `/dev/net/tun` passed through.

### A.2 Measurements (into a spike report)

1. **Boot:**
   - cold boot to `sys.boot_completed`, 10 times;
   - with `qemu_cli` and with crosvm, at 2 and 4 vCPUs and 3 and 4 GiB;
   - median, worst case and failures; the first boot separately.
2. **Resources:** RSS of the VMM and the host processes, disk use per instance, two instances in parallel.
3. **Host stack:**
   - the full QEMU command line and the list of devices;
   - stop each host daemon one at a time: `secure_env`, `modem_simulator`, `webrtc`, `kernel_log_monitor`, `logcat_receiver`, `socket_vsock_proxy`, `wmediumd`/OpenWRT, `metrics`;
   - the daemons that turn out mandatory are the work list for Phase B.
4. **AVX2:** which host tools fail on this CPU.
5. **Triggers:**
   - benign files (PNG, WebP, HEIC, AVIF, JPEG with EXIF, MP4 H.264/HEVC, MKV/VP9, MP3, FLAC, PDF, ZIP) into `/sdcard/Download` with `adb push` (spike only);
   - MediaProvider scan, `content call … scan_file`, `am start -W -a VIEW`;
   - which processes open the file (strace on media.extractor/swcodec/MediaProvider; perfetto with `raw_syscalls` and sched);
   - which VIEW handler exists per MIME type.
6. **Crashes:**
   - `kill -SEGV` of `media.extractor`: does a tombstone and a crash-buffer entry appear?
   - a public CVE-2023-4863 WebP PoC on the old build, if one is available.
7. **Observation:**
   - `adb root`;
   - whether `/sys/kernel/btf/vmlinux` exists;
   - whether `raw_syscalls` and `syscalls:*` tracepoints exist;
   - a minimal BPF program under `setenforce 0` (aya sensor as static musl, or bpftool);
   - avc denials during the triggers.
8. **Disk:**
   - `ro.crypto.state`/`type`, the fstab userdata line, file system type and features (casefold, quota, encrypt, verity, inline_data);
   - read the userdata with `debugfs -c` and with the Rust ext4 reader: how much does file-based encryption (FBE) hide?
9. **Network:** 10 minutes of spontaneous traffic without answers, then 10 minutes with the FILia sink connected through a QEMU hub. This gives the first "always" list: captive portal, NTP, Private DNS on port 853, NetworkStack.

### A.3 Go / no-go

| Criterion | Go | Conditional | No-go |
|---|---|---|---|
| Nested cold boot | ≤ 5 min, ≥ 9/10 succeed | 5–10 min: narrow selection plus a snapshot decision | > 10 min or < 8/10 succeed |
| RAM (4 GiB guest) | ≤ 5 GiB host RSS | ≤ 6 GiB | more |
| Triggers reach native parsers | extractor, codec, ImageDecoder, pdfium for each type | some types only | none without the UI |
| Crash visible | tombstone plus crash buffer | – | not visible |
| Host daemons | only ones that can live in the guest | modem needed but stub-able | WebRTC/display mandatory |
| CPU (no AVX2) | guest fine | host tools fail, not needed in B | guest needs AVX2 |

Exit: the spike report (numbers, daemon list, device list, FBE result, network baseline), and the go/no-go recorded in ARCHITECTURE section 0 as pending.

## 3. Phase B: the FILia-owned AOSP image (2–4 weeks after a "go")

> **Revised 18 Dec 2026 (owner): no source build.** Phase B is now the **Android sub-bundle**
> (ARCHITECTURE 0.2, "Sandbox bundles and the Android guest"): the user's online bundle step
> downloads a pinned Cuttlefish prebuilt and prepares it; FILia ships only the recipe. The
> sections B.1–B.6 below stay as the fallback if a prebuilt ever cannot be prepared. How each
> B.3 item is met without a build:
>
> | B.3 item | Prepared prebuilt | State |
> |---|---|---|
> | 1. Storage: no FBE, no metadata encryption, ext4 | `tools/fbe-off.py` on `super.img` + vbmeta `--flags 3`; `--userdata_format=ext4` | **proven** (spike report section 13): `ro.crypto.state=unsupported`, host reads files with `debugfs -c`; ext4 has casefold, quota, project, verity (the reader must handle them) |
> | 2. No radio, Wi-Fi, BT, … | launch flags (`--enable_modem_simulator=false --enable_wifi=false --enable_host_bluetooth=false --enable_audio=false`); in variant B the devices are simply not attached | flags proven (boot 53 s) |
> | 3. Security HALs in the guest | `--secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock` | proven |
> | 4. Audio, display | audio `none`; virtio-gpu as in the spike | as in the spike |
> | 5. Network | **phone scenario** (owner, 18 Dec 2026): the modem simulator's LTE link straight into a sink slot (sink with `SINK_SAMPLE_IPS=192.168.144.2` and DNS to any server caught), Ethernet dead, Android's network defaults kept; alternatively Ethernet + `tools/dhcp1.py` | **proven** (report section 14): 20 min, 0 restarts, every attempt at the sink, 0 on the host wire; Wi-Fi variant to do |
> | 6. Control without adb | the userdebug console shell on `hvc1` (`androidboot.console`, set in the bootconfig in place), held open by `tools/conrelay.py` | **proven** with the own launcher (report section 15) |
> | 7. Helper app | a dex run with `app_process` (`helper/`, built from Ubuntu's open-source android.jar + dx), on the phone from the saved state | **proven**: PdfRenderer reaches pdfium |
> | 8. Sensor | static binary pushed as root; BPF and BTF kprobes work under enforcing | proven in the spike |
> | 9. Kept as on a phone | everything else stays stock; dm-verity is off (the cost of the in-place patch) | – |
>
> **Variant B jailed, with snapshot start** (report section 16): QEMU and every helper in FILia's
> jail (subordinate uid, scope, bubblewrap, seccomp, `-sandbox`), restore from a snapshot of the
> booted phone in 3.9 s, analysis per file (fresh restore + four phases + stop) in 20–29 s.
>
> **Variant B (own QEMU) works** (report section 15): `vb-prepare.sh` turns a saved state into raw
> disks, `own-qemu.sh` boots them with plain QEMU (43 s, no Cuttlefish launcher, no container),
> sample via a read-only disk, Wi-Fi to the sink, results read by the host from the disk. Host
> counterparts still needed: oemlock (FILia's `tools/oemlock.py`) and sensors (Cuttlefish's
> `sensors_simulator`); Weaver off at assembly.
>
> Bundle size: one prebuilt (1.4 GB zip + 0.9 GB host package, 3.8 GB unpacked) plus the patched
> `super.img` (1.9 GB), instead of ≈ 400 GB of AOSP source and build output.

### B.1 Bundle host

- **Resources:** ≥ 400 GB NVMe, ≥ 64 GB RAM (32 GB is the minimum, with swap), ≥ 16 cores.
- **Time:** a first build takes 3–6 h on 16–32 cores (unverified). On the test host it would take 10–15 h, with a risk of running out of memory.
- **Setup:**
  - the build runs in a container (AOSP builds on Ubuntu LTS); the build OS has nothing to do with the guest;
  - online only for `repo sync`;
  - `setup-analysis-host.sh --role android-bundle`, or documented steps.

### B.2 Source and target

- **Source:** manifest branch `android-latest-release`, pinned with `repo manifest -r`; the pinned manifest goes into the bundle `MANIFEST`.
- **Product:** `filia_x86_64_phone` under `device/filia/` (local manifest), inheriting `aosp_cf_x86_64_only_phone`.
- **Build:** `lunch filia_x86_64_phone-<release-config>-userdebug` (release-config name unverified).

### B.3 Product changes (configuration, not a fork)

1. **Storage:**
   - userdata on ext4, without `fileencryption=` and `metadata_encryption`; `/metadata` small, with no checkpoint;
   - check `ro.crypto.state=unencrypted`;
   - casefold and project quota: extend the reader (preferred) or turn them off (an owner decision).
2. **No radio, Wi-Fi, Bluetooth, NFC, UWB, GNSS, camera or AVF.** `ro.radio.noril=yes`; Ethernet is the only network.
3. **Security HALs in the guest:**
   - software KeyMint and software Gatekeeper;
   - confirmationui, oemlock and weaver dropped or replaced with software;
   - no vsock-dependent HAL.
4. **Audio and display:**
   - a stub or `r_submix` audio HAL;
   - virtio-gpu 2D with SwiftShader and drm_hwcomposer, host `-display none`;
   - the spike confirms or replaces this.
5. **Network:**
   - static Ethernet through `config_ethernet_interfaces` (format unverified), or DHCP from the sink slot;
   - AOSP's defaults (captive portal, Private DNS, NTP) stay and are covered by the baseline, unless the owner decides otherwise.
6. **Control without adb:**
   - `persist.sys.usb.config=none`, no vsock;
   - a root init service `filia_runner` (`/system/bin/filia-run`, an `.rc` file, its own SELinux domain) reads `filia.*` from `/proc/cmdline`;
   - consoles: `hvc0` for `FILIA:` lines (root only), `hvc1` for the sensor, `hvc2` for logcat.
7. **FILia helper app** (priv-app, `MANAGE_EXTERNAL_STORAGE`, signed with the user's build), driven by `filia-run`. Per run:
   1. it inserts the sample into `Download/` through MediaStore;
   2. it waits for the MediaProvider scan;
   3. `loadThumbnail`;
   4. per type: `ImageDecoder`, `ExifInterface`, `MediaMetadataRetriever` with `getFrameAtTime`, `MediaExtractor`, `MediaPlayer` (prepare plus N s of playback), `PdfRenderer`;
   5. a `VIEW` intent.

   Its results are detail only, never the verdict.
8. **Sensor:**
   - the aya sensor as a static musl binary (`PRODUCT_COPY_FILES`);
   - a permissive SELinux domain `filia_sensor`, userdebug only;
   - it follows the media uids, MediaProvider, the helper, app uids ≥ 10000 after `T_inject`, and everything forked from them;
   - `raw_syscalls` if the per-syscall tracepoints are missing.
9. **Kept as on a phone:**
   - SELinux enforcing, except the sensor;
   - dm-verity with test keys;
   - all stock media code: Stagefright extractors, C2 codecs, Skia/ImageDecoder, libwebp, HEIF/AVIF, pdfium, MediaProvider;
   - no GMS and no Play.

### B.4 Booting with FILia's own QEMU (variant B)

- **Direct kernel boot on q35:**
  - the GKI kernel (prebuilt, or Kleaf if BTF or tracepoints are missing);
  - initrd = generic ramdisk + vendor ramdisk + static bootconfig;
  - per-run values on the kernel command line.
- **Disks:**

  | Disk | Access | Content |
  |---|---|---|
  | os | read-only | super, vbmeta_a, vbmeta_system_a |
  | state | per-run copy | misc, metadata |
  | userdata | per-run copy | the seasoned userdata |
  | sample | read-only | the sample, raw |
  | results | written by the guest | raw, receives a tar |

- **Devices:** virtio-serial with three consoles, virtio-rng, virtio-gpu, one `virtio-net-pci` to the sink with `filter-dump`, `-rtc base=<host time>`.
- **Seasoning:** at install, one offline boot without a sample (package scan, dexopt); then the userdata is stored read-only with its hash, and every run starts from a copy.

### B.5 The bundle

- **Format:** a separate `filia-sandbox-android-<version>.tar` with `kernel`, `initrd`, `os.img`, `state.img`, `userdata.img`, `MANIFEST`, `SHA256SUMS`, `NOTICE.xml.gz`.
- **MANIFEST contents:** the pinned repo manifest, release config, fingerprint, SPL, and the hashes of the product tree, helper and sensor.
- **`install-image.sh`:** its own member list per bundle kind, plus seasoning; the same checks as before.
- **Reproducibility:**
  - pinned source; `BUILD_DATETIME`, `BUILD_USERNAME` and `BUILD_HOSTNAME` fixed;
  - goal: the same fingerprint and the same package list; differences between two builds are recorded.

### B.6 Licensing

- **The user's own build:** AOSP is Apache-2.0, the kernel GPL-2.0. The user builds both from source themselves and FILia never ships them (rule 2).
- **Excluded:** GMS, Play and `google_apis` images, and SDK-licensed emulator images.
- **Owner decision:** the licence of the helper and runner (AGPL or Apache-2.0).

Exit for Phase B:

- two builds give the same fingerprint and package list;
- it boots under the unchanged jail with no host daemon, no vsock and no tap;
- `ro.crypto.state=unencrypted`;
- the host reader lists Download and the tombstones in plaintext;
- the helper finishes every trigger on the benign files;
- the bundle installs offline.

## 4. Phase C: run integration (2–3 weeks)

1. **`GuestKind::Android`:**
   - per-run copies of state and userdata, the sample disk read-only, the results disk, the consoles;
   - the sink slot is held for the whole run;
   - control lines: `FILIA:ready` (missing at the boot timeout: FM-108 `not-run`), `FILIA:inject`, `FILIA:trigger <name> <rc>`, `FILIA:done`;
   - then power-off and teardown.
2. **No `launch_cvd`, no host daemon.** QEMU is the only process, jailed like the Linux guests.
3. **Network:** one virtio-net to the shared (or own) sink. Captures are split into the boot phase (up to `T_inject`) and the sample phase; the boot phase is compared with the Android boot baseline.
4. **Reset:** fresh copies from the seasoned templates, os read-only, a single-use VM, the sink slot rebuilt.
5. **Observation:**
   - **Host side, the verdict:** the sample-QEMU capture, the userdata tree diff, tombstones/ANR/dropbox read from the image, QEMU exit and timing.
   - **Guest side, detail:** sensor events; logcat (crash buffer, avc denials of parser domains, SIGSYS in media.extractor/swcodec, ANRs); the helper's results; optionally perfetto.
   - **Integrity:** sensor gaps lead to FM-108 `no-trace`.
6. **Userdata diff:**
   - items `fs-write`, `fs-delete`, `fs-link`, `fs-exec-new` (new executables or dex/so) and `fs-canary` (`/data/system`, `/data/misc`, other apps' data);
   - paths normalised;
   - expected writes (Download copy, MediaProvider database, thumbnails) are learnt by the baseline;
   - a file with the encrypt flag counts as "not readable" (FM-108 class), never silent.
7. **Android baseline:**
   - benign files from `mkbenign` plus the evaluation corpus, about 3 runs per type and trigger set;
   - a separate `android-boot.items` for the boot phase;
   - rebuilt per image version.
8. **Findings:**
   - reuse FM-101, 104, 105, 106, 107, 108, 109, 110;
   - new signals in the vocabulary, with `since`:

     | Signal | Meaning | Proposed severity |
     |---|---|---|
     | `sandbox:android-parser-crash` | native crash while decoding | high |
     | `sandbox:android-seccomp-kill` | | high |
     | `sandbox:android-selinux-denial` | from a parser domain, outside the baseline | medium |
     | `sandbox:android-anr` | parser hang | medium |
     | `sandbox:android-boot-failed` | | medium, not run |
     | `sandbox:vendor-codec-crash` | Phase D | high |
     | `sandbox:vendor-codec-not-run` | Phase D | medium |

   - every finding names the guest kind, the image and the SPL;
   - report wording: "x86_64 AOSP, not your phone"; a quiet result never lowers a static finding.
9. **Selection:**
   - `sandbox.android.select` defaults to images, video and PDF;
   - audio is deferred by rule 8 and is an owner decision;
   - archives stay with Linux;
   - one `sandbox.max_time` budget covers both kinds.

Exit for Phase C:

- `filia sandbox open x.webp --guest android` and phase 5 produce reports with guest, image and SPL;
- 20 benign runs show nothing new;
- the crash test and the CVE-2023-4863 PoC raise the crash finding;
- netprobe-like behaviour appears only in the sample phase;
- parallel Android and Linux runs on one sink stay separate;
- FILia-detect has the rules and tests;
- 50 runs in a row without a flake.

**Interim variant A (`launch_cvd` wrapped)**, only if B stalls:

- development only; it refuses to run without `runner = "cvd"` and `allow_weaker_jail = true`;
- the Cuttlefish stack runs in one uid slot with user and network namespaces, and a QEMU hub connects the tap to the sink socket;
- it needs a relaxed seccomp filter and vhost, and its reports are marked "weaker jail";
- it is removed once B works.

## 5. Phase D: Samsung / vendor codec mode (1–2 weeks plus legal review) — DEFERRED (owner, 18 Dec 2026)

This phase doesn't depend on A–C. It can start right after step 0, and it remains even if the Android spike fails.

1. **Input:** firmware the user supplies for their own device (e.g. Samsung AP `tar.md5`). FILia has no downloader.
2. **Extraction on the bundle host** (`filia sandbox vendor-pack FIRMWARE`):
   - lz4 → simg2img → `system`/`vendor` (erofs-utils or debugfs);
   - the codec (`libimagecodec.quram.so`, later Dolby UDC) and its `DT_NEEDED` closure (linker64, bionic libc/libm/libdl, libc++, possibly Samsung Skia/libhwui);
   - result: `filia-vendor-pack-<device>-<build>.tar` with MANIFEST (firmware build, library hashes, the user's acknowledgement) and SHA256SUMS.
3. **Harness:**
   - a small arm64 bionic program in FILia's source, built in the user's AOSP tree (no NDK download);
   - level 1: Samsung Skia `SkCodec`, after the SkCodecFuzzer pattern; level 2: Quram exports directly;
   - one decode per sample; the exit code or signal is the result.
4. **Running it:**
   - `qemu-user` (`qemu-aarch64`) in the Linux image, in the Arch and Debian recipes;
   - pack and harness arrive on an extra read-only disk;
   - init runs `qemu-aarch64 -L /vendor-sysroot …` as uid 1000, watched by the eBPF sensor;
   - a crash raises `vendor-codec-crash`; a harness that can't load raises `vendor-codec-not-run` (medium).
5. **Pre-check:** AOSP parser fuzz harnesses (frameworks/av extractor fuzzers, Skia codec fuzzers) built for x86_64 and run in the Linux microVM. Fast, and no Android boot needed.
6. **Rules:**
   - packs live in `~/.local/share/filia/vendor/<name>`, read-only, mode 0700;
   - never in a bundle, result, export or test fixture;
   - use only with `sandbox.vendor.accept_terms = true`.
7. **Legal (documented):** proprietary firmware, EULA, EU Software Directive art. 5(3)/6, §69d/§69e UrhG, no redistribution, counsel to confirm. Samsung Remote Test Lab is excluded (online).

Exit for Phase D:

- a benign DNG/JPEG decodes cleanly;
- a public Quram crash sample (CVE-2020-8899 / CVE-2025-21042, if public) raises the crash finding;
- no vendor bytes in any bundle or result (a test checks this);
- without `accept_terms`, a clear refusal.

## 6. Tests, docs, decisions

### 6.1 TESTING.md, new part M "Android guests and vendor codecs"

Placed before part L. KVM tests are gated by `FILIA_TEST_KVM=1`, `FILIA_TEST_ANDROID_IMAGE` and `FILIA_TEST_VENDOR_PACK`.

**Unit tests (CI, without KVM, `filia-testkit` data):**

- `RunPlan` builder: QEMU argv snapshot (q35, PCI addresses, read-only flags, one netdev, no vsock, no tap);
- bootconfig and `filia.*` builder (escaping, refuses unsafe values);
- ext4 tree diff on generated images (add, change, delete, link, encrypt flag, casefold);
- parsers for tombstones, crash buffer, avc and SIGSYS;
- Android path normalisation;
- pcap phase split;
- baseline key;
- vendor-pack validation and refusals;
- configuration keys (defaults, validation, template);
- "no vendor bytes in bundles or results".

**KVM tests:**

| # | Test |
|---|---|
| M1 | install the bundle and its seasoning |
| M2 | the Android QEMU seen from outside (uid, caps, seccomp, no vsock or tap, view) |
| M3 | boot time and memory, 10× |
| M4 | benign files, nothing new |
| M5 | crash test and CVE PoC |
| M6 | network: boot phase versus sample phase |
| M7 | parallel isolation with Linux runs on one sink |
| M8 | FBE-off check from the host |
| M9 | sensor integrity (kill the sensor → FM-108) |
| M10 | timeouts: boot, run, hard kill |
| M11 | phase 5 with `guests = ["linux","android"]` and a time budget |
| M12 | escaping of logcat and helper output |
| M13 | vendor mode: benign, crash, refusal |
| M14 | offline proof during M4 to M13 |

Plus: extend JB5 so every Android and vendor rule fires on its sample.

### 6.2 Docs

| Doc | Change |
|---|---|
| ANALYSIS-HOST.md | Android host requirements (4–6 GB RAM per parallel Android VM, disk for templates, reflink file system recommended), bundle and seasoning, measurements, open points |
| SANDBOX.md | what the Android and vendor modes show and don't show (x86_64 not arm64; AOSP not One UI), the new findings |
| New `docs/ANDROID-GUEST.md` | product changes, helper, runner and console protocol, baseline, the legal section on vendor packs |
| ARCHITECTURE 0.2 / 0.3 | an entry per owner decision; open measurements |
| ROADMAP.md | the phases with their exit criteria; FILia-detect items |
| FILia-detect | vocabulary, rules, tests |

### 6.3 Owner decisions

1. ci.android.com prebuilts for the spike only.
2. Go/no-go after Phase A; per file, a narrow selection, or not at all.
3. Cold boot per file versus snapshot or warm boot. This contradicts "one VM, one sample, no cloned snapshots"; for Android the ASLR argument is weaker because zygote already shares the layout.
4. Variant A as an interim on development hosts (vhost, taps, relaxed seccomp).
5. Production on bare metal only; nested hosts only for development.
6. FBE off; casefold and quota off if the reader can't handle them.
7. Android network defaults: keep them and baseline them, or turn them off in the image.
8. MIME classes for Android, including whether audio (rule 8; the strongest 0-click history) is in.
9. Rule ids within FM-111…119 or a new range; the severities.
10. A permissive `filia_sensor` domain on userdebug.
11. Licence of the helper and runner (AGPL or Apache-2.0).
12. AOSP update cadence, SPL tracking, who rebuilds.
13. Bundle-host hardware: own machine or rented instance (public source only).
14. Whether to offer the vendor mode at all, after counsel's review; opt-in key; Quram first, Dolby next. *Decided 18 Dec 2026: deferred, stock Android first.*
15. Sample name in `Download/`: generic plus extension (proposed), or the original attacker-chosen name.
16. Sink slots shared with Linux or reserved per kind; maximum parallel Android VMs.

## 7. Risks, costs, what to drop

### Risks

| Risk | Mitigation |
|---|---|
| Android needs Cuttlefish host daemons (keymint over vsock, modem, display) | the spike's daemon list, software HALs in the guest, interim A, fallback BlissOS |
| Nested boot measured in minutes | narrow selection, bare metal, snapshot decision |
| FBE can't be fully switched off | the guest tars tombstones and Download onto the results disk (detail only, weaker); report the gap as FM-108 class |
| The Rust ext4 reader refuses casefold, quota or inline_data | extend the reader upstream, or turn the features off |
| GKI without BTF or syscall tracepoints | `raw_syscalls` without CO-RE, or Kleaf |
| Headless display or audio blocks SurfaceFlinger or MediaPlayer | virtio-gpu with SwiftShader, stub audio HAL, checked in the spike |
| AOSP publishes only twice a year, so the SPL lags | rebuild per release; the report names the SPL |
| Fidelity: x86_64 not arm64, AOSP not One UI | stated in the report wording; Phase D |
| qemu-user can't run bionic plus the Samsung libraries | call the Quram exports directly; stub the properties area |
| Legal (vendor firmware) | opt-in, user-supplied, counsel review, never shipped |
| Bundle builds fail without AVX2 | a separate build host |

### Costs

- **Effort:** step 0 about 1 week; A 2–3 days; B 2–4 weeks; C 2–3 weeks; D 1–2 weeks plus legal review.
- **Build host:** ≥ 16 cores, 64 GB RAM, 500 GB NVMe, or a rented 32 vCPU/128 GB instance for a few hours per build.
- **Analysis host:**
  - about 5 GB RAM per Android VM: 4–5 in parallel at 32 GB;
  - 2–8 GiB sparse per run;
  - minutes per Android file, against about 3 s per Linux file.

### What to drop if the spike fails

- **Boot too slow or unreliable:** no per-file Android runs. Keep Phase D (vendor harness plus AOSP parser harnesses in the Linux microVM): it covers most of the CVE value cheaply. Ask the owner about snapshots before dropping fully.
- **Host daemons can't be removed:** variant A only for development; BlissOS only if the owner wants a whole phone despite lower fidelity.
- **FBE or reader blocked:** Android without the outside disk diff (network, tombstones via results, sensor), marked weaker, or drop it.
- **Always dropped:** the Android Emulator (goldfish), Waydroid/Anbox/redroid, Samsung Remote Test Lab.

## Critical files

- `crates/filia-sandbox/vm/vmlib.sh` (jail and launch: machine profiles, disk lists, limits)
- `crates/filia-sandbox/vm/run-one.sh` (run flow, sink slots, reports, baseline → `GuestKind`)
- `crates/filia-sandbox/vm/bundle-image.sh` and `install-image.sh` (bundle kinds, seasoning)
- `crates/filia-sandbox/vm/baseline.sh` and `scratch-report.sh` (baseline keys, fs items for the ext4 diff)
- `crates/filia-sandbox/src/lib.rs`, `crates/filia-config/src/lib.rs` (findings, `[sandbox]` keys)
- `docs/ANALYSIS-HOST.md`, `docs/ARCHITECTURE.md` (0.2), `docs/ROADMAP.md`, `TESTING.md`, `detect/schema/vocabulary.toml` (FILia-detect)
