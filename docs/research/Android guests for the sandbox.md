# Android guests for FILia's detonation sandbox: feasibility

Date: 17 Dec 2026. Status: research only. Nothing was installed or changed on the test host.
Scope: can FILia show what happens when an Android phone (stock AOSP, ideally Samsung-like)
opens an untrusted image, video, audio file, PDF or archive, inside the same trust model as
the Linux guests (ANALYSIS-HOST.md sections 6 and 7)?

Markers: **[verified]** means checked against a primary source or the test host today.
**[unverified]** means from memory or secondary sources; the spike should confirm it.

---

## 0. Short answer

* **Yes for AOSP, with work.** The best fit is a **Cuttlefish x86_64 AOSP `userdebug`** guest
  that the user builds from AOSP source on the bundle host. FILia launches it with **its own
  jailed QEMU**, not with Google's `launch_cvd` host stack. Android boots on KVM, runs headless,
  and can reset per run with fresh overlays. Its media, image and PDF code paths are the same
  AOSP sources that ship on phones, compiled for x86_64 instead of arm64.
* **Two things do not carry over unchanged:**
  1. **File-based encryption (FBE)** on `/data`. If it stays on, FILia's outside read of the
     scratch disk sees ciphertext: file names and contents of everything a sample writes under
     `/data` are encrypted. The FILia image must be built with FBE and metadata encryption off.
     That is a custom fstab in a custom build, which is possible on `userdebug`.
  2. **Cuttlefish's host side.** `launch_cvd` starts several host daemons (keymint/gatekeeper
     emulation "secure_env", modem simulator, WebRTC, vsock proxies, log monitors). It also
     wants root-created tap devices and bridges (`cvd-etap-*`, `cvd-ebr`, dnsmasq, NAT). All of
     that breaks the "one jailed QEMU, AF_UNIX only, nothing on the host network stack" rule.
     The open question for the spike is **how much of that host stack Android needs in order
     to boot**.
* **Samsung: no.** There is no official One UI emulator image (§4). The Samsung-specific
  parsers are where the real 0-click history is: Qmage/Quram, CVE-2020-8899, and LANDFALL's
  DNG exploit of `libimagecodec.quram.so`, CVE-2025-21042 (2025). They can only be run offline
  as **extracted vendor libraries under a harness** (qemu-aarch64 user mode inside a FILia
  Linux microVM), from firmware the user supplies. That is a separate "codec harness" mode,
  not a phone.
* **Reject container approaches.** Waydroid, Anbox and redroid share the host kernel and need
  binder in the host kernel.

---

## 1. Android guest options on KVM

Test host, read-only checks today: Xeon E5-2630 (Sandy Bridge), `vmx`, `ept`, `sse4_2` and
`popcnt` present, **no AVX2**, nested KVM `Y`, `/dev/kvm`, `/dev/vhost-vsock` and
`/dev/vhost-net` present, QEMU 11.1.4 installed, Docker installed, kernel BTF present, 424 GB
free. Android's x86_64 ABI is x86-64-v2 (SSE4.2, POPCNT; no AVX), so the guest userland fits
([NDK ABIs](https://developer.android.com/ndk/guides/abis)). Some Google *host* tools may
assume AVX2 (**[unverified]**; e.g. Perfetto's host binaries check for it).

| | **Cuttlefish** (AOSP virtual device) | **Android Emulator** (goldfish/ranchu) | **Android-x86 / BlissOS** | **Waydroid / Anbox / redroid** |
|---|---|---|---|---|
| What it is | AOSP's reference virtual device: `aosp_cf_x86_64_only_phone`, `aosp_cf_arm64_only_phone` | Google's QEMU fork plus SDK system images (`google_apis`, `google_apis_playstore`, AOSP `default` for some API levels **[unverified]** which) | AOSP ported to PC hardware; plain virtio/q35 | Android userspace in LXC/Docker on the host kernel |
| VMM | crosvm (default) or QEMU (`--vm_manager={qemu_cli,crosvm}`, [vm_manager.cc](https://google.github.io/android-cuttlefish/cvd/vm__manager_8cc.html)) | Google's own QEMU fork (`-qemu` passthrough) | Stock QEMU | None: shared kernel |
| Headless | Yes. `launch_cvd --daemon`; WebRTC UI is optional ([get started](https://source.android.com/docs/devices/cuttlefish/get-started)) | Yes. `-no-window` ([cmdline](https://developer.android.com/studio/run/emulator-commandline)) | Yes. Serial console, no display needed **[unverified]** for current BlissOS | Yes |
| Boot time | Bare metal: tens of seconds. Nested on Sandy Bridge (no VMCS shadowing): expect minutes **[unverified]**; AOSP's own virtualization code allows 300 s instead of 30 s under nesting ([crosvm.rs](https://android.googlesource.com/platform/packages/modules/Virtualization/+/9b2fb098/virtualizationmanager/src/crosvm.rs)) | Cold boot similar; snapshot restore takes seconds | Similar to a Linux desktop | Seconds |
| Per-run reset | Composite disks plus per-instance overlays are built in. With FILia's own QEMU: qcow2 overlays over read-only `system`/`vendor`, and a fresh overlay over a pristine `userdata` | `-wipe-data`, `-no-snapshot-save`, `-read-only`, named snapshots | qcow2 overlay | Container reset |
| RAM/CPU | 2–4 GiB, 2–4 vCPU per instance **[unverified]** defaults; fits 10 vCPU / 31 GB for 2–3 parallel | `-memory 1536…8192` | 2–4 GiB | Small |
| Nested KVM | Supported; GCE documents nested setups | Works on Linux KVM | Works | n/a |
| Single virtio-net to the sink | **Not out of the box.** Cuttlefish expects host taps, a bridge and dnsmasq (`cvd-etap-*`, `cvd-ebr`, from `cuttlefish-base`'s host-resources script). Wi-Fi goes through an OpenWRT AP VM plus wmediumd ([connectivity](https://source.android.com/docs/devices/cuttlefish/connectivity)). Needs a patch, or bypassing `launch_cvd` | Default user-mode (SLIRP) networking with emulated DNS. Tap/socket options exist only in older docs **[unverified]**; `-qemu -netdev …` passthrough may work | **Yes.** Stock QEMU, `-netdev stream` as today | Host netns/veth |
| Injecting a file without adb over the network | Possible: an extra virtio-blk disk, read by a root init service. adb in Cuttlefish already runs over **vsock** **[unverified]**, not TCP. FILia can avoid adb entirely | Extra disk via `-qemu`; `-sdcard` image | Extra virtio-blk disk | Bind mount |
| Licence / provenance | AOSP sources: Apache-2.0 plus GPL kernel and others. User builds from source on the bundle host, or downloads ci.android.com artifacts (`aosp_cf_x86_64_only_phone-img-<build>.zip` + `cvd-host_package.tar.gz`, same build). The terms of the ci.android.com artifacts are not stated on the page **[unverified]** | Emulator binary and Google images fall under the Android SDK License Agreement. `google_apis*` images contain Google proprietary apps. The emulator can be built from AOSP `external/qemu`, but it is a large build | Open source. BlissOS "GApps" variants contain Google proprietary apps; use FOSS variants or build from source | Waydroid GPL-3.0, redroid Apache-2.0 **[unverified]**; Anbox archived |
| Fidelity to a phone | AOSP reference (same as Pixel's AOSP parts); current security patch level when built from the current release branch | Close to AOSP, plus Google APIs | Old Android, slow security patches; Android-x86 has had no release since 9.0-r2 (2020) **[unverified]** | AOSP userspace, host kernel |
| Fit with FILia | **Good guest, heavy host side** | Weakest. Large closed host binary (Qt, gRPC, netsim), SLIRP by default, Google SDK terms | **Best fit to the current jail**, poorest fidelity | **Reject** (shared kernel; host must load binder) |

Notes:
* The test host kernel has `CONFIG_ANDROID_BINDER_IPC_RUST=y` and no binder devices. Container
  approaches would expose the host's binder driver to the sample. That is exactly the
  shared-kernel risk FILia's VM design avoids.
* **arm64 guests on an x86 host** need TCG emulation. That works but is very slow; Cuttlefish
  documents arm64 only on arm64 hosts. Consequence: **an x86_64 guest runs the same parser
  sources, but an arm64 exploit will crash rather than succeed.** FILia sees the crash
  (tombstone, SIGSEGV in `media.extractor`/`media.codec`/`MediaProvider`), not the full
  exploit chain. For a file scanner that is the right signal anyway.
* Snapshot restore (emulator snapshots; Cuttlefish snapshot support in recent releases
  **[unverified]**) would cut boot cost from minutes to seconds. It contradicts the sandbox
  report's rule "one VM, one sample; the warm pool must not clone snapshots", because cloned
  RAM shares RNG and ASLR state. The rule's concern is evasion and fingerprinting, not
  isolation. If cold boots under nesting are too slow, this could be an owner's decision like
  the shared sink, made explicitly.

### 1.1 How Cuttlefish fits FILia's jail: two variants

* **A. `launch_cvd` as the vendor runs it, wrapped.** Fastest to get working. Costs: Debian
  packaging (`cuttlefish-base`, `cuttlefish-user`, built from
  [google/android-cuttlefish](https://github.com/google/android-cuttlefish)); root setup of tap
  devices and bridges; groups `kvm`, `cvdnetwork`, `render`; several host daemons that parse
  guest-controlled data outside the VM. Each of them would need FILia's jail (own uid,
  bubblewrap, seccomp). crosvm sandboxes its own devices with minijail, which is a plus, but
  the daemons around it are not FILia-jailed.
* **B. FILia's own QEMU command line with Cuttlefish guest artifacts** (`boot.img`,
  `init_boot.img`, `vendor_boot.img`, `super.img`, `userdata.img`, `vbmeta*`). Same jail as
  today, but on `q35` or `virt`-style PCI instead of `microvm`, because Android expects
  virtio-pci, an RTC and a few virtio devices. One `-netdev stream` to the sink, a sample disk,
  a results disk, and virtio consoles. The risk: Android's boot may block without Cuttlefish's
  host-side HALs (keymint/gatekeeper over vsock, the modem). A custom **FILia product** on the
  bundle host could inherit `aosp_cf_x86_64_only_phone` and drop or stub those HALs (software
  keymint inside the guest, no radio). That is ordinary AOSP product configuration, not a fork.

**Recommendation: B is the target, and A is the spike's step 1** to measure and to learn which
host daemons are really needed.

---

## 2. "Opening a file the way a phone does"

What touches a file on a stock phone without the user doing anything special:

| Trigger | Code path (AOSP) | Process / sandbox | How FILia triggers it headlessly |
|---|---|---|---|
| File lands in shared storage (download, messenger save) | **MediaProvider** (mainline module) scans it on FUSE close (Android 11+). It reads metadata with `MediaMetadataRetriever` (Stagefright **extractors** in `media.extractor`, codecs via `media.codec`/`media.swcodec`) and EXIF/XMP with `ExifInterface` | MediaProvider app; extractors in the constrained `mediaextractor` process with seccomp | A root init service copies the sample from the virtio disk into `/storage/emulated/0/Download/` **through the FUSE path**, which fires the scan. Alternative: `content call --uri content://media/... --method scan_file` **[unverified]** method names; a tiny FILia helper APK calling `MediaScannerConnection.scanFile` is reproducible |
| Thumbnail for gallery, file manager, picker | `ContentResolver.loadThumbnail` → `ThumbnailUtils` → `ImageDecoder` (Skia codecs: libjpeg-turbo, libpng, **libwebp**, GIF, BMP, ICO, WBMP, **HEIF/AVIF** via the HEIF decoder over MediaCodec; AVIF with **libdav1d/libgav1** **[unverified]** by release), video frames via `MediaMetadataRetriever.getFrameAtTime` | MediaProvider | Helper APK (instrumentation via `am instrument`): `loadThumbnail` per MIME type. Deterministic, no UI needed |
| Open in a viewer | `am start -a android.intent.action.VIEW -d content://… -t <mime>` → the default handler: AOSP Gallery2/Photos are absent from `aosp_cf`, so **[unverified]** which handler exists; `DocumentsUI` for archives/browsing; **PdfRenderer** (pdfium) for PDF | App process | `am start -W -a android.intent.action.VIEW -t image/png -d content://media/external/...`. A helper APK that calls `ImageDecoder.decodeBitmap`, `PdfRenderer.openPage().render()`, `MediaPlayer` prepare/playback and `MediaExtractor` track enumeration is more deterministic than relying on whichever activity resolves |
| Audio/video playback | `MediaPlayer`/ExoPlayer(media3) → `MediaExtractor` → `MediaCodec` (C2 software codecs: AAC, MP3, Opus, Vorbis, FLAC, AMR, AVC, HEVC, VP8/9, AV1) | `media.extractor`, `media.swcodec` | Helper APK, or `cmd media_session`/`am start VIEW` with `audio/*`/`video/*` |
| Archives | No system-wide archive handler in AOSP. `DocumentsUI` can browse ZIP via `ArchivesProvider` **[unverified]** whether still present | DocumentsUI | `am start VIEW` with `application/zip`; otherwise covered by the Linux guests |

Reproducibility: the helper APK is built by the user on the bundle host from FILia's source
(Apache/AGPL, no third-party binary). It is preinstalled in the image as a privileged system
app and controlled over a **virtio console** read by a root init service, not over adb. One
run means: boot, wait for `sys.boot_completed=1`, copy the sample, MediaProvider scan, wait,
thumbnail, open per MIME type, collect, power off.

### 2.1 Recent CVE history on these paths (the reason this is worth doing)

| Year | Component | Example | Source |
|---|---|---|---|
| 2015 | Stagefright (MP4 parsing in mediaserver; MMS auto-processing) | CVE-2015-1538 and siblings; led to the split into `mediaextractor`/`mediacodec` processes with seccomp | Android bulletins 2015 **[unverified link]** |
| 2020 | Samsung Qmage/Quram codec inside Samsung's Skia (0-click via MMS) | **CVE-2020-8899** (SVE-2020-16747), CVSS 9.8 (NVD); 5218 unique crashes; fixed in Samsung May 2020 SMR | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-8899), [CERT/CC VU#366027](https://www.kb.cert.org/vuls/id/366027), [Project Zero part 1](https://projectzero.google/2020/07/mms-exploit-part-1-introduction-to-qmage.html) |
| 2023 | libwebp (Skia/ImageDecoder, browsers) | **CVE-2023-4863**, exploited in the wild; Android fix at SPL 2023-10-06 | [Red Hat](https://access.redhat.com/security/cve/CVE-2023-4863), [SecurityWeek on Android Oct 2023](https://www.securityweek.com/androids-october-2023-update-patches-two-exploited-vulnerabilities/) |
| 2025 | Samsung `libimagecodec.quram.so`, malformed **DNG** files (LANDFALL spyware, Middle East, mid-2024 onward) | **CVE-2025-21042**, patched April 2025; related CVE-2025-21043 (Sept 2025) | [Unit 42](https://unit42.paloaltonetworks.com/landfall-is-new-commercial-grade-android-spyware/), [The Hacker News](https://thehackernews.com/2025/11/samsung-zero-click-flaw-exploited-to.html) |
| 2025/26 | Dolby Unified Decoder (DD+ audio), 0-click because Android decodes incoming audio for transcription | **CVE-2025-54957**; Pixel fix 5 Jan 2026, Samsung 12 Nov 2025; on Pixel 9 the UDC lacked AOSP's seccomp policy | [Project Zero, Jan 2026](https://projectzero.google/2026/01/pixel-0-click-part-1.html), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-54957) |

Lesson for FILia: **the most attacked parsers on recent phones are vendor codecs** (Samsung
Quram, Dolby on Pixel and Samsung), which are **not in AOSP**. An AOSP guest covers libwebp,
Skia, the Stagefright extractors, C2 codecs, pdfium and ExifInterface. It does not cover the
vendor blobs. Hence the separate harness mode in §4.

---

## 3. Observation

### 3.1 Inside the guest (`userdebug` or `eng` build, root init service)

| Tool | On Android | Notes |
|---|---|---|
| **logcat** | Always present | Stream `logcat -b all` to a virtio console the sample cannot write to (root service) |
| **tombstones / debuggerd** | `/data/tombstones/`, `crash` log buffer | The key signal: native crash in `media.extractor`, `media.swcodec`, `MediaProvider`, the helper. Copy to the results disk |
| **dropbox, ANR traces** | `/data/system/dropbox`, `/data/anr` | Java crashes, ANRs, watchdog |
| **perfetto + ftrace** | System binary since Android 9; root on userdebug | `raw_syscalls/sys_enter`/`sys_exit`, `sched_process_exec/fork/exit`, `android_fs` events. Good "who did what" timeline |
| **simpleperf** | In AOSP | Less useful here |
| **strace** | Built from `external/strace`; in debug product packages, so present on userdebug/eng **[unverified]** | Attach to the helper or `media.*` via `-p` |
| **eBPF** | GKI kernels have `CONFIG_BPF_SYSCALL=y` and `CONFIG_KPROBES=y` ([gki_defconfig](https://android.googlesource.com/kernel/common/+/7fad219d720dba31f39997ba2ceae0a542aa75fe/arch/x86/configs/gki_defconfig)). Android's **bpfloader** loads only programs from `/system/etc/bpf` at boot, and SELinux neverallows `bpf` prog-load outside bpfloader/netd | On a FILia-built userdebug image: either ship FILia's sensor as a bpfloader program (tracepoints) or run a root sensor in a **permissive domain** (allowed on userdebug only). bpftrace is not in AOSP; FILia would port `sensor.bt` to a small Rust **aya**-based sensor (MIT/Apache-2.0) cross-built for Android. BTF availability in the GKI build: **[unverified]** |

### 3.2 Outside the guest (the verdict layer)

* **Network:** unchanged. Same sink, same two captures. Android's baseline noise needs the
  "recurring traffic" filter the owner asked for: captive-portal checks
  (`connectivitycheck.gstatic.com`, `www.google.com/generate_204`), NTP/`time.android.com`,
  Private DNS probes to `dns.google:853`, NetworkStack validation. AOSP without GMS is much
  quieter than a Google image. A benign baseline run per image version gives the "always"
  set, so only the difference is reported.
* **Disk diff:** `userdata` is ext4 or f2fs, depending on the product's fstab **[unverified]**
  which one Cuttlefish uses by default. FILia's planned user-space ext4 reader covers ext4;
  **f2fs would need its own reader**, so build the FILia product with **ext4 userdata**.
  **FBE must be off** (fstab without `fileencryption=`/`metadata_encryption`); otherwise names
  and contents are ciphertext. Writable `system`/`vendor` are not needed: keep them read-only
  with dm-verity. Every write then lands on the `userdata` overlay, which plays the role of
  today's scratch disk.
* **RAM dump:** possible with QEMU as today; Volatility has no maintained Android profile
  workflow **[unverified]**. Low priority.

---

## 4. Samsung specifically

* **No official One UI emulator image.** Samsung's own guide says the Galaxy Emulator Skin "does
  not include any One UI feature"; it is a skin over a stock Android Studio AVD
  ([Samsung skin guide](https://developer.samsung.com/galaxy-emulator-skin/guide.html)). The
  2022 "emulator images for new Galaxy devices" news concerns skins and device definitions,
  not One UI system images. No 2026 source shows otherwise **[verified as far as searchable]**.
* **Remote Test Lab** is Samsung's cloud of real devices, reached over the internet with Remote
  Debug Bridge ([RTL](https://developer.samsung.com/remotetestlab/rtl/api/v1/static/gnb),
  [RTL + Android Studio, 2021](https://developer.samsung.com/sdp/blog/en/2021/06/04/using-remote-test-lab-with-android-studio)).
  That is **online and sends the sample to a third party**, so it conflicts with FILia's
  offline rule. Exclude it.
* **Exercising Quram/Qmage offline:** `libimagecodec.quram.so` (plus Samsung's Skia/`libhwui`
  integration) is an arm64 bionic shared library in `/system/lib64` of Samsung firmware.
  Options:
  1. **Codec harness mode (recommended for Samsung):** inside a normal jailed FILia Linux
     microVM, run **qemu-aarch64 user mode** with an Android sysroot taken from the same
     firmware: `linker64`, bionic `libc.so`, `libc++.so`, the codec. A small harness
     `dlopen`s the library and calls its decode entry points (or Samsung's Skia `SkCodec`
     path) on the sample. QEMU user mode is weak isolation by itself, but here it runs
     *inside* the single-use VM, so the VM is still the boundary. Crash equals finding. Project
     Zero's 2020 work published an open-source harness for exactly this
     (googleprojectzero/SkCodecFuzzer, Apache-2.0 **[unverified]**). I could not read its README
     or the blog's harness details today (fetch blocked), so **whether it ran on devices or
     under emulation is [unverified]**. Unicorn would be the alternative to qemu-user, but it
     emulates without a syscall layer, so it needs much more stubbing.
  2. **Run the Samsung libraries inside the AOSP guest:** dropping Samsung's arm64 libraries
     into an x86_64 AOSP guest does not work (wrong architecture). An arm64 AOSP guest under
     TCG has ABI and dependency mismatches (Samsung's Skia fork) and is very slow. Not
     recommended.
* **Legal caveats (not legal advice):** Samsung firmware is proprietary. FILia must never ship
  or download it. The user supplies firmware for devices they own and extracts the libraries
  locally on the bundle host. Official firmware download tools are not public; community tools
  (e.g. samloader-type clients) use Samsung's servers in ways Samsung does not document. Running
  an unmodified library for security testing of files is not redistribution, but the EULA may
  restrict extraction or reverse engineering; EU law (Software Directive art. 5(3)/6, German
  §69d/§69e UrhG) allows observation and testing and interoperability within narrow limits.
  Have the user's counsel confirm before offering this as a product feature. Keep it an opt-in,
  user-supplied "vendor codec pack" that is never part of FILia's bundle.
* **Other OEM layers:** the same pattern applies to **Dolby UDC** (CVE-2025-54957: Pixel and
  Samsung) and other vendor codecs (Qualcomm/MediaTek hardware codec drivers cannot be emulated
  at all). Only worth a harness when there is a concrete CVE history, as with Quram and Dolby.

---

## 5. Existing open-source projects

| Project | What | Licence | Status (Dec 2026) | Fit |
|---|---|---|---|---|
| **MobSF** dynamic analyzer | APK dynamic analysis with Frida on a rooted AVD/Genymotion | GPL-3.0 **[unverified]** (separate program: allowed) | Active. Dynamic analysis only up to **Android 11 / API 30** ([MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF)) | Low: app-centric, old API, Frida inside the guest is visible to the sample |
| **CAPEv2** | Windows/Linux detonation | GPL-3.0 | No Android support; CuckooDroid (Cuckoo 1.x) unmaintained since about 2016 **[unverified]** | None |
| **DroidBox** | Android 4.x taint sandbox | – | Dead | None |
| **Cuttlefish** itself | AOSP virtual device | Apache-2.0 | Very active (15k+ commits, 2026) | **Base of the recommendation** |
| **syzkaller** | Kernel fuzzing; Android over the `adb` VM type; Cuttlefish used in Google's setups **[unverified]** | Apache-2.0 | Active | Reference for driving Cuttlefish headlessly, not for file detonation |
| **AOSP fuzzers** (`frameworks/av/media/*/fuzzers`, Skia/libskia fuzzers in `platform/tools/security`) | Per-parser harnesses | Apache-2.0 | Maintained | **Useful:** ready-made entry points for a host-side "AOSP parser harness" mode in the existing Linux microVM |
| **SkCodecFuzzer** (Project Zero) | Harness for Samsung Skia/Qmage | Apache-2.0 **[unverified]** | Archived 2020 **[unverified]** | Template for the Samsung harness |

None of them does what FILia needs (file in, phone-like parsing, outside-verdict). FILia should
build its own thin layer on Cuttlefish/AOSP.

---

## 6. Recommendation

### 6.1 Ranked options (security first, then performance)

1. **FILia "Android phone" guest = custom AOSP product on Cuttlefish x86_64 (`userdebug`),
   launched by FILia's jailed QEMU (variant B).** Built by the user from AOSP source on the
   bundle host (current `android-latest-release` branch), with: FBE off, ext4 userdata,
   in-guest software keymint, no radio/Wi-Fi/Bluetooth, a single virtio-net Ethernet, FILia
   init service plus helper APK plus aya sensor, and virtio consoles for control and logs.
   Same jail as Linux guests, same sink. *Security: best achievable for real Android.
   Performance: cold boot of minutes when nested (measure); 2–4 GiB per VM.*
2. **Same guest via the vendor `launch_cvd` (variant A)**, as an interim solution if B stalls
   on host-HAL dependencies: run inside a FILia-jailed Debian container or VM, with the tap
   wired to the sink. Every Cuttlefish host daemon gets FILia's uid, namespace and seccomp
   treatment. Weaker: more host code that parses guest-controlled data.
3. **Vendor codec harness mode** (Samsung Quram/Qmage, Dolby UDC) in the **existing Linux
   microVM** with qemu-aarch64 user mode and user-supplied firmware libraries. Cheap, fast (no
   Android boot) and covers the CVE classes that AOSP cannot. Add **AOSP parser harnesses** (the
   AOSP fuzzers, built for Linux) in the same mode for a fast pre-check.
4. **BlissOS/Android-x86 on stock jailed QEMU**, only as a fallback if Cuttlefish cannot be made
   to boot without its host stack. Fits the jail perfectly, but old patch levels and lower
   fidelity.
5. **Android Emulator (goldfish)**: not recommended. Large Google-prebuilt host binary, SDK
   licence terms, SLIRP networking by default. Its only advantage is mature snapshots.
6. **Waydroid / Anbox / redroid**: rejected (shared kernel, host binder).

### 6.2 First spike on the test host (about 2–3 days, read-only for FILia's tree)

Goal: prove or disprove that Android boots in nested KVM on this CPU and that a file opened
the phone way produces observable decoding and crashes, and measure boot time and RAM.

1. **Get artifacts (online, bundle side):** from ci.android.com, branch
   `aosp-android-latest-release`, target **`aosp_cf_x86_64_only_phone-userdebug`**: download
   `aosp_cf_x86_64_only_phone-img-<build>.zip` and `cvd-host_package.tar.gz` from the same
   build (≈ 2–4 GB). The spike uses Google's prebuilt for speed; the product path later builds
   from AOSP source.
2. **Host side (variant A):** the Cuttlefish host debs `cuttlefish-base` and `cuttlefish-user`,
   built from github.com/google/android-cuttlefish (`tools/buildutils/build_packages.sh`). Arch
   is not supported, so do this in a **Debian 12/13 Docker container** (Docker is installed)
   with `/dev/kvm`, `/dev/vhost-vsock`, `/dev/vhost-net`, `/dev/net/tun` passed through. On
   the Arch host: **`android-tools`** (adb/fastboot; the host package also ships adb),
   **`f2fs-tools`** (only if userdata turns out to be f2fs; read-only `dump.f2fs`), and
   optionally **`qemu-user`** (`qemu-aarch64`) for a Quram harness smoke test. QEMU 11.1.4,
   tcpdump and debugfs are already there.
3. **Measure:** `HOME=$PWD ./bin/launch_cvd --daemon --vm_manager=qemu_cli --cpus 4 --memory_mb 4096 --start_webrtc=false`.
   Record time to `sys.boot_completed`, RSS, the list of host processes and the generated
   QEMU command line (launcher log), and which daemons are mandatory (stop them one by one).
   Compare with `--vm_manager=crosvm` (crosvm is inside the host package).
4. **Trigger:** `adb push` (spike only) a benign PNG, WebP, HEIC, MP4, MP3, PDF and ZIP to
   `/sdcard/Download`. Watch MediaProvider's scan in logcat. Run `am start -W -a android.intent.action.VIEW -t <mime> -d <content uri>`.
   Check which processes open the file (`strace -f -p` on `media.extractor`, perfetto
   `raw_syscalls`). Then a **public crash PoC on a pre-fix build**, e.g. a CVE-2023-4863 WebP
   on a build before SPL 2023-10-06, and confirm the tombstone appears.
5. **Observe:** `adb root`, then `perfetto` with ftrace, `strace`, `bpftool prog` (if present)
   and a minimal BPF tracepoint load under `setenforce 0`. Check `/sys/kernel/btf/vmlinux` in
   the guest.
6. **Disk:** `getprop ro.crypto.state`/`ro.crypto.type`, the fstab userdata line, filesystem
   type. Read `userdata` overlay files from the host with `debugfs -c` (read-only, no mount)
   to see how much FBE hides.
7. **Network:** with no sink, record Android's spontaneous traffic on the tap for 10 minutes.
   This is the "always" baseline list.

**What it proves:** nested boot time on this CPU (go/no-go for per-file cold boots); that
MediaProvider, thumbnails and VIEW intents reach the expected native parsers; that crashes
are visible; which host daemons variant B must replace; how much FBE blocks the outside diff;
the baseline network noise.
**What it does not prove:** that variant B works. That is spike 2: a FILia product build on the
bundle host (≈ 300–400 GB disk, 32–64 GB RAM recommended, hours per build **[unverified]**
current figures), launched with FILia's `run-one.sh`-style jail and the sink.

### 6.3 Risks and costs

* **Biggest blocker:** Cuttlefish's dependence on host-side daemons and tap networking. Until
  variant B boots with FILia's single virtio-net and no host HAL daemons, Android guests do not
  meet FILia's isolation standard.
* **FBE** hides the outside disk diff unless the image is custom-built without it. That rules
  out stock prebuilt images for production.
* **Boot cost under nesting** may be minutes per file (Sandy Bridge, no VMCS shadowing). Bare
  metal production is needed for throughput, or an owner's decision on snapshot reuse.
* **Fidelity:** x86_64 instead of arm64 (crash, not exploit); AOSP instead of One UI or Pixel
  vendor codecs. The vendor harness mode covers the latter only partially and only with
  user-supplied firmware (legal review).
* **Build cost:** AOSP builds need a big bundle host and hours. That is acceptable under
  "effort is not a blocker", and it keeps FILia's "user builds, FILia never ships" rule intact.
* **Host-tool CPU baseline:** this host has no AVX2. Guest images are fine (x86-64-v2), but
  some Google host prebuilts may refuse to run **[unverified]**. The spike will show it.
