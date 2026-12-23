# Android Phase A spike, 18 Dec 2026 (stock AOSP, Cuttlefish)

Phase A of [Android integration plan](Android%20integration%20plan.md) (A.0–A.3), run with the kit in
`crates/filia-sandbox/android-spike/` on a development machine that is **not** a hardened FILia
analysis host. Stock AOSP only (owner decision), no Samsung. No sudo was used, nothing on the host
was changed (no sysctl, module, firewall or udev change). Only harmless files from
`make-samples.sh` were opened; no malware, and no CVE PoC (no pre-fix build was downloaded, see 6).

**Result: go, with conditions** (section 9). **Owner decision, 18 Dec 2026: go for Phase B**, recorded in ARCHITECTURE section 0.3.

## 1. Host

| | |
|---|---|
| CPU | Intel Xeon E5-2620 v4 (Broadwell), 20 vCPUs; `movbe`, `bmi2`, `avx2`, `vmx` present |
| Virtualisation | the host is itself a KVM guest (nested KVM; `kvm_intel nested=Y`, shadow VMCS on); timings below are **nested** |
| RAM / disk | 31 GiB, no swap; 124 GB disk with 21–46 GB free during the spike (less than the 100 GB the kit asks for; it was enough once the per-run files moved to RAM, section 3) |
| OS | Arch Linux, kernel 7.3.9; Docker 29.10 usable without sudo; `/dev/kvm` usable by the user |
| Other load | other containers run on this machine (load 3–9) |
| Image | ci.android.com build **17174557**, `aosp-android-latest-release`, `aosp_cf_x86_64_only_phone-userdebug` (Android 17, SPL 2026-12-05, guest kernel 6.18.32 GKI); SHA-256 of both downloads equal to `PREBUILT-MANIFEST` |
| Host packages | `cuttlefish-base`/`cuttlefish-user` **1.60.2** from upstream's apt channel (`DEBS=apt`); the source build was skipped |

The first test host (Sandy Bridge) failed because the Android 17 userland is x86-64-v3 (evidence in
the kit). Here **no SIGILL** appeared in any host tool (`--help` of every binary) or in any launch log.

## 2. The guest never reaches the internet (proof)

Two barriers, plus a check before the first trigger (`spike.sh netproof`):

1. Every runner container runs with `docker --network none`: its only interface is `lo`, so no
   VMM process in it has a route anywhere.
2. **QEMU:** the wrapper `qemu-wrap/qemu-system-x86_64` adds `restrict=on` to every user-mode
   netdev (Cuttlefish's three cards: `hostnet0` 192.168.144.0/24 mobile, `hostnet1` 10.0.1.0/24,
   `hostnet2` 10.0.2.0/24 Ethernet). QEMU refuses an out-of-network `dns=` with `restrict=on`
   (Cuttlefish sets `127.0.0.1` and `8.8.4.4`), so the wrapper drops `dns=`.
   **crosvm:** Cuttlefish's "slirp" for crosvm is `passt` (outbound NAT), which was not used:
   crosvm ran with `--device_external_network=tap --enable_tap_devices=false`, i.e. **no network
   card at all**. The boot, trigger, crash, observation and disk measurements used no network on
   either VMM; only the network measurement (section 8) had one.

The check, on both VMMs: a host-network container of the runner image ran `tcpdump -i any` on
every host interface (the real NIC `enp1s0` and all Docker bridges; no sudo), filtered on a
control address and the test addresses. The host itself fetched `https://1.0.0.1` (control);
then the guest tried ICMP, TCP 80/443 and UDP 53 to 9.9.9.10 and 149.112.112.10, a DNS name,
slirp's host address (10.0.2.2:22) and IPv6 (2620:fe::10, `fec0::2`):

| | QEMU, slirp `restrict=on` | crosvm, no card | QEMU, no card |
|---|---|---|---|
| guest result | `Network is unreachable` for every target; DNS `unknown host`; slirp host `Connection refused` | `Network is unreachable` | `Network is unreachable` |
| host capture, control 1.0.0.1 | 21 packets | 24 | 24 |
| host capture, guest targets (v4 and v6), tcp/853 | **0** | **0** | **0** |

The host has no global IPv6 address, so IPv6 egress is impossible beyond the guest check. The
network measurement with FILia's sink (section 8) adds the same proof with names: every DNS name
Android asked the sink for was looked for in a capture of all host interfaces.

## 3. Boot (A.2.1) and resources (A.2.2)

Cold boot = `launch_cvd` start to `sys.boot_completed=1`, fresh userdata every time
(`--resume=false`), 4 vCPUs / 4 GiB unless stated.

**Per-run files on disk** (the kit's original layout, Cuttlefish default):

| config | n | ok | first | median | worst | VMM RSS |
|---|---|---|---|---|---|---|
| QEMU (bundled 10.2.90), no NIC | 10 | 8 (+2 harness) | 251 s | 269 s | 409 s | 4.06 GiB |
| crosvm, no NIC | 10 | **10** | 61 s | **53 s** | 61 s | 3.4–3.6 GiB |
| crosvm 2 vCPU / 3 GiB | 3 | 3 | 70 | 69 | 70 | 3.0 GiB |
| crosvm 2 vCPU / 4 GiB | 3 | 3 | 68 | 68 | 69 | 3.4 GiB |
| crosvm 4 vCPU / 3 GiB | 3 | 3 | 54 | 54 | 54 | 3.0 GiB |
| crosvm 4 vCPU / 4 GiB | 3 | 3 | 53 | 53 | 53 | 3.5 GiB |

The two QEMU failures were the harness (a launch 0.2 s after the previous `stop_cvd`, before the
old VMM had exited; fixed: `ensure_stopped`). No guest failed to boot. No boot of the series had a
system_server crash.

**Why QEMU was 5× slower:** Cuttlefish gives QEMU its guest RAM as a **file on disk**
(`memory-backend-file,mem-path=…/qemu.mem,prealloc=on,share=on`), and the disk images are served
by crosvm vhost-user block processes from files on disk. One instance had 2.0 GiB of dirty page
cache. **Per-run files in RAM** (`RAM=1`, now the kit's default, on the owner's request: `/work`
and `/var/tmp/cvd` as tmpfs inside the runner container, no host change):

| config | n | ok | first | median | worst | VMM RSS |
|---|---|---|---|---|---|---|
| QEMU, no NIC | 10 | **10** | 83 s | **79 s** | 83 s | 4.06 GiB |
| crosvm, no NIC | 10 | **10** | 53 s | **51 s** | 53 s | 3.5 GiB |
| QEMU 2 vCPU / 3 GiB | 3 | 3 | 99 | 99 | 100 | 3.1 GiB |
| QEMU 2 vCPU / 4 GiB | 3 | 3 | 105 | 103 | 105 | 4.1 GiB |
| QEMU 4 vCPU / 3 GiB | 3 | 3 | 76 | 75 | 76 | 3.1 GiB |

No failure and no system_server crash in these 29 boots. Two vCPUs cost about 25 s; 3 vs 4 GiB
makes no difference to the boot time.

Memory of one instance, 4 GiB guest:

| | QEMU, files on disk | QEMU, files in RAM | crosvm (memfd guest RAM) |
|---|---|---|---|
| VMM RSS | 4.06 GiB (file-backed) | 4.14 GiB (shmem) | 3.68 GiB (shmem; only touched pages) |
| anonymous memory, all host processes | ≈ 0.16 GiB | ≈ 0.14 GiB | ≈ 0.05 GiB |
| container cgroup | 6.8 GiB (4.0 guest file + 2.8 page cache of images, 2.0 dirty) | **6.5 GiB**, dirty 0 (4.0 guest + 1.9 `super.img` copy + ≈0.4 overlay/sdcard) | 6.4 GiB (3.7 guest + page cache) |
| what Phase B needs | – | ≈ **4.6 GiB** (no `super.img` copy: B opens it read-only) | – |

Two instances in parallel: crosvm both up in 62 s (3.5 GiB VMM RSS each, cgroup 10.4 GB);
QEMU with files on disk 671 s (cgroup 12 GB, 5 GB dirty); QEMU with files in RAM both up in **87 s** (cgroup 10.6 GiB for both, one shared `super.img` copy included, dirty 0).

Early observations that matter for Phase B: with the container capped at 6 CPUs for 4 vCPUs plus
the crosvm device processes, and other load on the host, one QEMU boot took 11.5 min with 8 soft
lockups and two system_server restarts (PersistentDataBlockService init timeout). With the cap at
10 CPUs this did not recur. Android does not tolerate vCPU starvation: give each guest real cores,
no tight CFS quota.

## 4. Host stack (A.2.3): command line, devices, daemons

QEMU command line (full copy in the results, `raw/vmm-cmdline.txt`): `-machine pc,nvdimm=on`,
`-cpu host`, `-accel kvm`, `-smp 4`, guest RAM `memory-backend-file … prealloc=on,share=on`,
`-nodefaults`, VNC on 127.0.0.1, `-no-user-config`. Devices:

| device | what for |
|---|---|
| `virtio-gpu-pci` (720×1348) | display; QEMU's VNC, no WebRTC under QEMU |
| `virtio-serial-pci` + 31 `virtconsole` (hvc0–hvc30) | kernel log, logcat, keymaster/gatekeeper/keymint/oemlock/weaver fifos (secure_env), bt, gnss, location, uwb, nfc, sensors control/data; the rest `null` |
| 3 × `vhost-user-blk-pci` | disks: os composite (`overlay.img`), persistent composite, `sdcard.img`, each served by a crosvm `devices --block` process |
| `nvdimm` + 2 × `virtio-pmem-pci` | ramoops (pstore), access-kregistry, hwcomposer-pmem (2 MiB each) |
| `vhost-user-vsock-pci` | vsock (adb, fastboot, bt/uwb via netsimd, keymint …) through `vhost_device_vsock` (user space; no kernel vhost) |
| 3 × `virtio-net-pci` | user-mode networks (with a network only) |
| `virtio-rng-pci`, `virtio-balloon-pci`, `virtio-mouse/keyboard-pci`, 2 × `vhost-user-input-pci` (switches, rotary), `AC97` (audio `none`), `qemu-xhci`, 2 × pflash (U-Boot) | |

Host processes of one QEMU instance (RSS): QEMU; crosvm block ×3; netsimd; vhost_device_vsock;
secure_env; casimir (+control); openwrt_control_server; screen_recording_server; gnss_grpc_proxy;
echo_server; control_env_proxy_server; modem_simulator; sensors_simulator; 2 × cf_vhost_user_input;
4 × socket_vsock_proxy; tcp_connector; logcat_receiver; kernel_log_monitor; tombstone_receiver;
process_restarter; ≈ 9 log_tee; run_cvd ×2. crosvm adds `webRTC` (its display/input frontend).

**Kill one at a time:** every kill (tombstone_receiver, logcat_receiver, kernel_log_monitor,
log_tee, socket_vsock_proxy, modem_simulator, openwrt_control_server, secure_env, netsimd,
process_restarter) took the **whole device down**: `run_cvd`'s process monitor stops everything
when any monitored process exits ("Stopping all monitored processes due to unexpected exit of
critical process"). Under stock `run_cvd` every started daemon is therefore critical; what Android
needs is shown by the launch flags instead (one boot each):

| launch flags | QEMU | crosvm |
|---|---|---|
| `--enable_modem_simulator=false` | boots (208 s, disk layout) | boots (55 s) |
| `--secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock` | boots | boots |
| `--enable_wifi=false` | boots | boots |
| `--enable_minimal_mode=true` | boots | boots |
| `--enable_kernel_log=false` | **launch never completes** (timeout) | **fails** |
| all of: modem off, wifi off, minimal mode, host bluetooth off, audio off, keymint/gatekeeper in the guest | (harness: lock of the timed-out launch) | **boots (53 s)** |

So: radio, Wi-Fi (OpenWRT), Bluetooth/netsim, audio, the secure_env keymint/gatekeeper and
WebRTC are all optional for Android. `kernel_log_monitor` is needed only by the launcher (it
watches the kernel log for `VIRTUAL_DEVICE_BOOT_COMPLETED`); Phase B replaces it by FILia's own
console. adb needs vsock plus `socket_vsock_proxy`, and the container's adb server must be
attached by hand (`adb connect 127.0.0.1:6520`; cvd 1.60 does not).

## 5. Triggers (A.2.5): which processes read each file

Method: kprobes with BTF-typed arguments (`CONFIG_PROBE_EVENTS_BTF_ARGS=y`) on `vfs_read`,
`vfs_iter_read` and `do_mmap`, filtered on the file name, in a private tracefs instance with tgid,
as root in the guest. This also sees parsers that only receive an fd over binder. (The kit's
perfetto capture did not work: this kernel has no `android_fs` tracepoints, `sched` events failed
to set up, and `adb push` leaves the data in the page cache.) Three phases per file, each traced
separately: media scan (`content call … scan_file`), thumbnail through MediaProvider
(`content read …/images|video/media/<id>/thumbnail`, `…/audio/media/<id>/albumart`), VIEW intent
(`am start -W -a VIEW`). crosvm; the same files on QEMU gave the same readers (7 files checked).

| file | scan: readers (events) | thumbnail via MediaProvider: result, readers | VIEW handler | VIEW: readers |
|---|---|---|---|---|
| sample.png | MediaProvider(19) | 11887 B, MediaProvider(24) | Gallery3D GalleryActivity | Gallery3D(3) |
| sample.webp | MediaProvider(11) | 11674 B, MediaProvider(9) | Gallery3D GalleryActivity | Gallery3D(3) |
| sample.heic | MediaProvider(80) | 11603 B, mediaserver(5) MediaProvider(4) drmserver(1) | Gallery3D GalleryActivity | none |
| sample.avif | MediaProvider(79) | 11313 B, MediaProvider(4) mediaserver(3) drmserver(2) | Gallery3D GalleryActivity | Gallery3D(3) |
| sample_exif.jpg | MediaProvider(4) | 11541 B, MediaProvider(17) | Gallery3D GalleryActivity | Gallery3D(50) |
| sample_h264.mp4 | mediaserver(160) MediaProvider(99) drmserver(2) | 11915 B, mediaserver(83) drmserver(1) servicemanager(1) | Gallery3D MovieActivity | none |
| sample_hevc.mp4 | mediaserver(98) MediaProvider(63) drmserver(2) | 11917 B, mediaserver(52) drmserver(1) | Gallery3D MovieActivity | none |
| sample_vp9.mkv | mediaserver(72) drmserver(1) MediaProvider(1) | 11916 B, mediaserver(146) drmserver(1) | none | – (no handler) |
| sample.mp3 | drmserver(1) mediaserver(1) MediaProvider(1) (media id not ready in time, see text) | not run | Music AudioPreview (disk-layout run) | not run |
| sample.flac | mediaserver(31) drmserver(1) MediaProvider(1) | 0 B, mediaserver(31) drmserver(1) | Music AudioPreview | media.extractor(76) drmserver(2) |
| sample.pdf | none | – | none | – (no handler) |
| sample.zip | none | – | none | – (no handler) |

`MediaProvider` = `com.android.providers.media.module`; `mediaserver` hosts
MediaMetadataRetriever, which runs the extractor and the decoders for scan metadata and thumbnails.
Notes: for MP4/HEIC the VIEW activity read nothing new in its 15 s window (Gallery shows the cached
thumbnail until playback is started by hand); FLAC has no embedded art (albumart 0 B, the file was
still parsed by `mediaserver`); for MP3 the scan had not yet given a media id when the script
queried it (the script now polls for up to 30 s), the earlier run without kprobes saw `mediaserver`
and MediaProvider on it and Music's AudioPreview as VIEW handler. Thumbnails of 11–12 KB were produced for
every image and video (JPEG/PNG/WebP decoded inside MediaProvider with ImageDecoder; HEIC, AVIF
and every video through `mediaserver`, i.e. MediaMetadataRetriever → extractor → codec). Logcat
of the disk-layout run shows `CCodec`/`Codec2`/`C2SoftMp3` and `makeExtractor` lines. **No process
read the PDF or the ZIP**, and there is **no VIEW handler** for PDF, ZIP or MKV on this image:
pdfium/PdfRenderer is not reachable without an app.

During one trigger run system_server restarted once ("Too many Binders sent to SYSTEM" →
`com.android.networkstack.process` killed → "Lost network stack" → system_server crash), with no
network card. It did not lose any trigger result, but Phase B must not churn the network stack.

## 6. Crashes (A.2.6)

`kill -SEGV` of a control process and of `media.extractor`: a tombstone in `/data/tombstones`
within 10 s each (text plus `.pb`), a crash-buffer entry with registers and backtrace (`F DEBUG`),
and dropbox `SYSTEM_TOMBSTONE` entries; init restarted `media.extractor`. The crash pipeline
works unchanged. **WebP PoC (CVE-2023-4863): not run.** The only pre-fix build found
(`aosp-android13-gsi` 17257712, SPL 2022-08-05) needs ≈ 14 GB unpacked plus run space, more
than this machine's free disk at the time; no PoC file was downloaded.

## 7. Observation (A.2.7) and disk (A.2.8)

* `adb root` works (userdebug), SELinux enforcing, `/sys/kernel/btf/vmlinux` present (7.3 MB),
  `raw_syscalls` present, per-syscall `syscalls:*` **absent** (`FTRACE_SYSCALLS` off), 139 event
  groups; `bpftool`, `strace`, `perfetto`, `simpleperf` on the image.
* A minimal static BPF program (tracepoint on `raw_syscalls/sys_enter` + array map,
  `tools/bpf-probe`) loads as root **under enforcing** (≈ 128k events/s) and with `setenforce 0`
  (≈ 141k); 0 avc denials. kprobes with BTF arguments work as root under enforcing (section 5).
* **Encryption:** `ro.crypto.state=encrypted`, `ro.crypto.type=file`, metadata encryption on.
  userdata (`/dev/block/vda11`) is under dm `default-key` (aes-xts-plain64, whole partition),
  with FBE on top (`aes-256-xts` contents, `aes-256-hctr2`/`cts` names, inlinecrypt). Every
  fstab variant (f2fs/ext4 × cts/hctr2) has `fileencryption=` and `keydirectory=`.
  The outside view (the raw partition, read as root in the guest; the same bytes a host-side
  reader of the image file gets) for **both f2fs and ext4**: `file` says `data`, `dumpe2fs` and
  `debugfs -c` find **no superblock**, a 64-line plaintext marker and a file name were found
  neither there nor on the dm-decrypted device (FBE also encrypts contents). Nothing on userdata
  is readable from the host. (`--use_overlay=false`, to read the image file directly on the host,
  fails with crosvm: "failed to lock file".) The Rust ext4 reader does not exist yet.

## 8. Network (A.2.9)

QEMU, files in RAM, 10 min each; QEMU `filter-dump` captures on every card (the sample end of
the wire). Android's own traffic, no app started.

**Phase 1: no answers** (slirp `restrict=on` on all three cards, container without network).
Android uses its **mobile data link** (`hostnet0`, the modem simulator's LTE, "akcell.mobi") as
the default network, not Ethernet:

| card | what Android sent in 10 min |
|---|---|
| `hostnet0` (LTE, 192.168.144.2) | 176 DNS queries to **8.8.8.8:53** (www.google.com A/AAAA 86, connectivitycheck.gstatic.com 70, play.googleapis.com 20), 11 TCP SYN to 8.8.8.8:443, 1 to 8.8.8.8:853 (Private DNS); the only packet back was a TCP RST with TTL 255, IP id 0: made by slirp itself for the refused connection |
| `hostnet2` (Ethernet, 10.0.2.15 from slirp's DHCP) | mDNS (224.0.0.251/ff02::fb), IGMP/MLD, router solicitations; no unicast |
| `hostnet1` | IPv6 link-local housekeeping only |

**Phase 2: with FILia's sink.** `vm/sink-pool.sh start 1` ran without root (one slot, the caller's
own uid instead of a subordinate uid: spike only). The Ethernet card (`hostnet2`) became a port of
a QEMU hub joined to `-netdev stream` to the sink's slot socket (bind-mounted into the runner) and
to `tools/dhcp1.py` (DHCP only, one lease: 10.0.2.15/24, router and DNS 10.0.2.1 = the sink). The
other two cards kept `restrict=on`. Android took the lease at once; Ethernet was evaluated but
**not validated** (the sink answers `generate_204` with an empty 200, and the HTTPS probes fail),
so the portal checks kept coming back. The LTE link stayed up beside it, stayed the primary
network, and repeated its phase-1 pattern into slirp.

| what | seen |
|---|---|
| DNS to the sink | www.google.com ×19, connectivitycheck.gstatic.com ×19, time.android.com ×4, play.googleapis.com ×3 |
| HTTP to the sink's catch-all (port 80) | `GET /generate_204` and `GET /gen_204` (captive-portal checks); intervals doubling from 1 s to 256 s |
| TLS to 443 | ClientHellos (SNI in the catch-all's first bytes), with each portal check |
| DoT to 853 | 6 connections (Private DNS "automatic") |
| NTP | 4 packets to 10.0.2.1:123 (time.android.com) |
| local | mDNS, ARP, IGMP/MLD |
| both ends of the wire | 529 frames at the sample end, 480 at the sink end; the hub also carries the DHCP port, so the counts cannot match; a frame-by-frame comparison (`net-report.sh`) was not run for this hub layout |

So the first "always" list for the baseline: DNS for those four names, HTTP `generate_204`/`gen_204`,
TLS to 443 with them, DoT on 853, NTP, mDNS; plus the LTE link's own DNS to 8.8.8.8 while a modem
exists.

**No leak:** during phase 2 a host-network container captured DNS, DoT, NTP and mDNS on every host
interface (310 packets: the host's own resolver, mDNS of the LAN, and NTP of another container on
this machine, `timecassie` at 10.10.6.2). **None of the names Android asked the sink for appears
there (0).** The no-internet check of section 2 ran again before phase 1 with the same result
(control 21 packets, guest targets 0).

## 9. Go / no-go (A.3)

| Criterion | Go | Conditional | No-go | Measured | Verdict |
|---|---|---|---|---|---|
| Nested cold boot | ≤ 5 min, ≥ 9/10 | 5–10 min | > 10 min or < 8/10 | crosvm 10/10 + 12/12, median 53 s, worst 70 s; QEMU with files in RAM 10/10 + 9/9, median 79 s, worst 105 s (2 vCPUs); QEMU on disk 8/10 (2 harness), median 269 s | **Go** |
| RAM (4 GiB guest) | ≤ 5 GiB host RSS | ≤ 6 GiB | more | crosvm 3.7 GiB VMM + 0.05 GiB other anon; QEMU in RAM 4.3 GiB without the `super.img` copy (6.5 GiB cgroup with it) | **Go** (Phase B without per-run `super.img` copy) |
| Triggers reach native parsers | extractor, codec, ImageDecoder, pdfium for each type | some types only | none without the UI | extractor + codec (video, audio, HEIC/AVIF), ImageDecoder (images) without UI; **pdfium not reached**, ZIP not opened, no VIEW for MKV/PDF/ZIP | **Conditional**: PDF needs the helper app (PdfRenderer) |
| Crash visible | tombstone + crash buffer | – | not visible | both, ≤ 10 s, plus dropbox | **Go** |
| Host daemons | only ones that can live in the guest | modem needed but stub-able | WebRTC/display mandatory | modem, Wi-Fi, BT, audio, secure_env optional; no WebRTC under QEMU; only the launcher's kernel-log monitor and vsock/adb plumbing | **Go** |
| CPU | guest fine | host tools fail, not needed in B | guest needs AVX2 | guest userland is x86-64-v3 (MOVBE, BMI2, AVX2); fine on Broadwell, impossible on Sandy Bridge | **Requirement, decided by the owner (18 Dec 2026)**: Intel Haswell or newer, or AMD Excavator/Zen or newer |

**Recommendation: go to Phase B**, with these conditions: PDF coverage comes from the helper app;
per-run files in RAM. **Owner decision, 18 Dec 2026:** Android analysis hosts need an x86-64-v3
CPU, Intel Haswell or newer or the AMD equivalent (Excavator, Zen or newer). **Go for Phase B
(owner, 18 Dec 2026).**

## 10. What Phase B must change, from these results

1. **Encryption off, ext4 userdata** (B.3): confirmed necessary. Both layers must go: remove
   `fileencryption=` **and** `keydirectory=` (metadata encryption, dm-default-key) from the fstab.
2. **Everything per run in RAM:** guest RAM as `memory-backend-memfd` (not a file on disk);
   per-run disks (overlay/userdata/sdcard) on tmpfs or as qcow2 overlays in RAM; `super.img`,
   `system`, `vendor` shared **read-only** between runs (no 1.9 GB copy per run). Budget ≈ 4.6 GiB
   per 4 GiB guest; a 3 GiB guest boots as fast (crosvm 54 s at 4 vCPUs).
3. **No Cuttlefish host daemons:** modem off (no radio), Wi-Fi off (no OpenWRT VM, no wmediumd),
   Bluetooth/UWB/NFC off (no netsimd, casimir), audio `none`, keymint/gatekeeper in the guest,
   no WebRTC, no gnss/sensors/screen-recording servers. Boot detection and control on FILia's own
   console (hvc) instead of `kernel_log_monitor` and adb over vsock.
4. **Own QEMU (variant B) is viable:** the bundled QEMU boots in 79 s (4 vCPUs) to 103 s (2 vCPUs) with per-run
   files in RAM. The device list in section 4 is the starting point; drop the 26 unused
   virtconsoles, pmem/nvdimm except ramoops, input, balloon, xhci, AC97.
5. **CPU:** x86-64-v3 guest; real cores per vCPU, no tight CPU quota (starvation gave soft lockups
   and system_server restarts).
6. **Triggers:** the helper app must call PdfRenderer (no handler on the image) and open types
   without a VIEW handler (MKV, ZIP members); MediaProvider scan + thumbnail URIs cover images,
   video and audio without UI.
7. **Sensor:** no `syscalls:*` tracepoints: the aya sensor uses `raw_syscalls` plus kprobes; BTF
   is present, so typed kprobe arguments (file names on `vfs_read`/`do_mmap`) give per-file reader
   attribution. BPF loads as root under enforcing SELinux.
8. **Network:** the sink needs DHCP with exactly one lease (prototype `tools/dhcp1.py`, plan
   0.3 item 6); with a modem Android prefers LTE and sends DNS to 8.8.8.8 regardless of the Ethernet card, so B must remove the radio (no mobile link) for the sink to see everything; Private DNS should be off or the sink must answer DoT, otherwise every name lookup has an extra 853 leg. The "always" list in section 8 is the starting baseline.
9. **Stability:** watch for system_server restarts (NetworkStack binder overload); a run with one
   must be reported, not silently accepted.

## 11. Kit changes made during the spike

`spike.sh`: adb attach by hand (`adb connect 127.0.0.1:6520+N` after every boot and `adb root`);
`boot` no longer runs in a subshell (it lost `BOOT_RC`/`SERIAL`, so every boot looked failed);
`ensure_stopped` (VMM and launcher leftovers); `docker run --init` (zombie VMMs); parallel needs
one `--system_image_dir` per instance; `vmm_pid` by largest RSS; RSS split anon/file/shmem and the
cgroup; `netproof` and `netsink` steps; kprobe-based trigger step with thumbnail phase; crash step
with a control process and polling; disk step reading the raw partition in the guest; `RAM=1`
(tmpfs), `LAUNCH_EXTRA`, `DAEMON_KILLS`, `MATRIX_VMMS`, `SAMPLES`; `DOCKER_CPUS` 10.
`qemu-wrap`: `restrict=on`, `dns=` dropped, hub mode for the sink. New `tools/dhcp1.py`.

## 12. Root commands

None were needed. Host changes that would only be needed for modes not used here: `modprobe tun`
(Cuttlefish's tap networking) and `modprobe vhost_vsock` (kernel vsock), see the kit README;
`tcpdump` is not installed on the host (host-check FAIL), the spike read captures with the
runner image's tcpdump instead.

## 13. Follow-up: encryption off without a source build (18 Dec 2026, evening)

Owner decisions after the report: go for Phase B; Android analysis hosts need x86-64-v3 (Intel
Haswell+, AMD Excavator/Zen+); **no AOSP source build**. The preparation of a pinned prebuilt
becomes the Android **sub-bundle** of the user-run bundle step (ARCHITECTURE 0.2, "Sandbox bundles
and the Android guest"). This section is the proof that the prebuilt can be prepared.

**How** (kit: `tools/fbe-off.py`, README "Encryption off without a source build"):

1. The vendor partition's four fstabs lie **uncompressed** in `super.img`. `fbe-off.py` copies
   `super.img` and overwrites the 16 options `,fileencryption=…` and
   `,keydirectory=/metadata/vold/metadata_encryption` on the 8 userdata lines **in place, with
   filler of the same length** (`,check`/`,wait`, flags the lines already have). Nothing moves; no
   unpacking or rebuilding, so file contexts and inodes stay as they are. 5.5 s.
2. The patched blocks no longer match the vendor hash tree, so the top-level `vbmeta.img` is made
   anew with `avbtool make_vbmeta_image --flags 3` (verity and verification disabled), the
   original rollback index and all original descriptors (`--include_descriptors_from_image`).
   U-Boot reports `OK_NOT_SIGNED`, then "Returning Verification success due to unlocked
   bootloader"; dm-verity is not set up.
3. Unchanged files are hardlinked (`cp -al`); the prepared image is `super.img` (1.9 GB) and
   `vbmeta.img` (12 KB) more than the download.

**Results** (QEMU, files in RAM; then crosvm for triggers and crashes):

| | ext4 userdata | f2fs userdata |
|---|---|---|
| boot | 83 s | 71 s |
| `ro.crypto.state` | `unsupported` | `unsupported` |
| /data device | `dm-9` (dm-bow, from `checkpoint=block`), plaintext below | `vda11` directly |
| plaintext marker (64 lines) and file name on the raw partition | found, same counts as on the mounted device | found |
| host-side `debugfs -c` on the raw partition | **lists `/media/0/Download/FILIA_MARKER.png`, `/tombstones/tombstone_00` (+ `.pb`), prints `/local/tmp/FILIA_MARKER.txt`** | `file`: F2FS; no debugfs for f2fs |
| ext4 features | `has_journal ext_attr dir_index filetype extent casefold sparse_super large_file huge_file uninit_bg dir_nlink extra_isize quota project verity` | – |

The raw partition was read through the guest (`adb exec-out dd`) because Cuttlefish's crosvm
block device cannot run with `--use_overlay=false` ("failed to lock file", also under QEMU); with
FILia's own QEMU (variant B) the host opens the data image file itself.

Triggers (12 files) and the crash pipeline on the prepared image (crosvm, ext4): **the same
readers per file as on the stock image** (section 5), tombstones within 10 s, `media.extractor`
restarted. A fresh blank userdata is needed (`--data_policy=always_create`): the prebuilt
`userdata.img` is f2fs, and `--userdata_format=ext4` on it leaves `/data` unmounted (boot loop).

**Reproducible:** about 7 min after boot in the configuration without a network card,
`com.android.networkstack.process` is killed for "Too many Binders sent to SYSTEM" and
system_server restarts (stock and prepared image alike). With the sink connected, system_server
ran the 10 min without a restart (the network agents still carried their creation time from boot);
the run without answers was not checked. Phase B must find the cause before runs are timed past a
few minutes; giving the guest its Ethernet card to the sink is the first thing to try.

**Consequences for the reader:** FILia's ext4 reader must handle casefold, quota, project quota
and the `verity` feature (plan 6.3; turning them off would need `mke2fs` options in the data image
the bundle step creates, which is possible but changes the guest's behaviour).

## 14. Follow-up: the phone scenario (simulated mobile connection into the sink)

Owner, 18 Dec 2026: a preconfigured guest near a real phone, with a simulated Wi-Fi or mobile
connection that catches every attempt. Built with the **mobile** connection (`spike.sh phone`,
prepared image from section 13, ext4, QEMU, files in RAM):

* Cuttlefish's modem simulator presents its carrier ("Android Virtual Operator", `NR_SA`, APN
  `akcell.mobi`); its data card (`hostnet0`, `buried_eth0` in the guest) is wired straight to a
  FILia sink slot (`-netdev stream`). Ethernet and the third card are **dead** (an isolated QEMU
  hub port: link up, nothing behind it): a phone has no Ethernet. Android's defaults stay
  (Private DNS automatic, portal check, NTP); preconfiguration only sets time zone and screen.
* Android keeps the carrier's addresses (192.168.144.2/30, gateway .1, DNS 8.8.8.8). Overriding
  them failed: `--extra_bootconfig_args` `:=` lines land **before** Cuttlefish's defaults, the
  kernel rejects the whole bootconfig ("Value is redefined") and Android boots into recovery;
  `androidboot.*` on the kernel command line lose against the bootconfig. The **sink adapts**
  instead (two changes in `vm/sink`, ANALYSIS-HOST section 7): extra sample addresses per slot
  (`SINK_SAMPLE_IPS=192.168.144.2`, the sink is then the gateway), and UDP/TCP port 53 to **any**
  address redirected to the slot's dnsmasq, so hard-coded resolvers like 8.8.8.8 are answered.
  Without the second change the phone's DNS reached no listener.

20 min, the 12 trigger files after 5 min (8.5 min for all of them):

| | |
|---|---|
| boot | 78 s |
| mobile link | LTE/NR connected the whole time, primary network |
| system_server restarts | **0** in 20 min (the restart after ≈ 7 min of section 13 happens only without any network) |
| DNS at the sink (from 192.168.144.2 to 8.8.8.8) | www.google.com 21, connectivitycheck.gstatic.com 21, play.googleapis.com 5, time.android.com 4 |
| TCP at the catch-all | 22 × port 80 (`GET /generate_204` 16, `GET /gen_204` 6), 11 × 443 (TLS ClientHello), 1 × DoT 8.8.8.8:853 |
| dead Ethernet | 1 frame from the guest |
| host wire (all interfaces, 593 DNS/DoT/NTP/mDNS packets) | **0** of the guest's names |
| triggers while online | same readers per file as offline (section 5); no file made a network attempt of its own |

This is the baseline of a quiet phone ("always" list): those four names, the two portal URLs,
TLS 443, DoT 853, NTP. Wi-Fi is the next variant: Cuttlefish's `virt_wifi` (`androidboot.wifi_impl`)
or the OpenWRT access point VM; not tried yet.

## 15. Follow-up: Wi-Fi, saved state, PDF helper, own launcher (18 Dec 2026, night)

Owner's list: a Wi-Fi connection besides the mobile one (in case a sample tries Wi-Fi only), save
the preconfigured phone, a helper for PDFs, the launcher, no fixed waits.

**No fixed waits.** Trigger phases end when the kprobe trace is quiet (`settle`); media ids, `adb
root`, tombstones and restarts are polled. 12 trigger files: 4.3 min instead of 8.5–10; crash step
10 s instead of ≈ 2.5 min (tombstone within 1 s, `media.extractor` back within 1 s).

**Wi-Fi.** Cuttlefish's Wi-Fi under QEMU is `virt_wifi`: `wlan0` on top of `eth2` (`hostnet2`),
access point "VirtWifi" (open). The image's `setup_wifi` (in the `com.google.cf.wifi` APEX) runs
too early at boot and leaves no `wlan0` (Cuttlefish's own TODO b/202731768); the runner repeats
it, switches Wi-Fi on and connects (`wifi_on`, `own-qemu.sh wifi`; 7 s). In the phone scenario the
mobile card (`hostnet0`) and the Wi-Fi card share one QEMU hub with the sink slot and
`tools/dhcp1.py` (wrapper `net.map` mode `hub`): Wi-Fi gets 10.0.2.15, mobile keeps
192.168.144.2; whatever a sample uses ends at the sink.

**Saving the preconfigured phone** (`spike.sh season`): a fresh boot, preconfiguration (time
zone, screen, auto time, Wi-Fi on and the access point saved, the helper on the phone), wait until
first-boot work is done (≈ 3.6 min of dexopt and package scan after boot), clean stop, and the
per-run state kept as a sparse tar: 419 MB, saved in 3 s, restored in 1.5 s
(`SEASON_RESTORE=1`, then `--resume=true`). Two variants: `seasoned/default` (Cuttlefish
launcher, modem and host Bluetooth on) and `seasoned/vb` (own launcher: `--enable_host_bluetooth=false
--enable_modem_simulator=false --secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock`).
The `*_fifo_vm` FIFOs must stay in the tar: `--resume` does not recreate them, and without the
sensors FIFOs system_server waits for `sensorservice` forever (first attempt: boot timeout).

**PDF helper** (`helper/`): a plain dex run with `app_process`, no APK and no UI, built from
Ubuntu 22.04's open-source `android-sdk-platform-23` (android.jar) and `dalvik-exchange` (dx), no
Google SDK. Results on the prepared image:

| API | result |
|---|---|
| `PdfRenderer` | **pages=1 rendered=1: pdfium reached** (it was not reached by anything in Phase A) |
| `ImageDecoder` (by reflection) / `BitmapFactory` | 320×240 for PNG, WebP, HEIC, AVIF, JPEG |
| `ExifInterface` | make=FILia (needs a context: `ActivityThread.systemMain()`) |
| `MediaMetadataRetriever` | mime, duration and a 320×240 video frame (codec); needs an fd of a file in shared storage (a path makes mediaserver open it with its own rights) |
| `MediaExtractor` | tracks and samples for AVC, HEVC, VP9/Opus, MP3, FLAC |

The trigger step runs it as a fourth traced phase.

**Own launcher (variant B), working** (`own-qemu.sh`, `vb-prepare.sh`). Android boots under
plain QEMU on the host: no `launch_cvd`/`run_cvd` and their ≈ 20 host processes, no container, no
vsock, no adb. Cuttlefish is only the offline assembler of the disks (bundle step).

* Disks: `tools/cdisk2raw.py` turns crosvm composite disks into raw ones (`super.img` is an
  Android sparse image, expanded); the saved overlay is folded in (`qemu-img rebase -u` +
  `convert`): `os-seasoned.raw` (2.2 GB used of 12.3 GiB), read-only; each run gets qcow2
  overlays in RAM.
* Guest RAM as `memory-backend-memfd`; 31 virtio consoles in Cuttlefish's order, most of them null.
* Control: the userdebug console shell (`androidboot.console=hvc1`, written into the bootconfig
  **in place**: the AVB footer behind it records its length, an appended line is ignored), held
  open by `tools/conrelay.py`; commands run as root via `su`, with the class path exports loaded
  (the console starts before `derive_classpath`). A round trip: 1.5 s. Boot completion is
  `sys.boot_completed` read over the console.
* What still needs a host counterpart, and what answers it: U-Boot's verified boot asks the
  oemlock channel (`hvc10`) whether the device is locked: `tools/oemlock.py` (8-byte header
  protocol) answers "unlocked"; the sensors HAL waits on `hvc18/19` for Cuttlefish's
  `sensors_simulator`, started standalone from the host package (`tools/sensors-sim.py`, config
  paths moved into the run dir). Without it system_server blocks on `sensorservice`.
  Weaver (`weaver.cf`) talks to `secure_env` on `hvc13`: with it, user unlock blocks and the
  watchdog kills system_server after 188 s; the `vb` variant assembles with Weaver `none`.
  Bluetooth's HAL needs netsim: without it the Bluetooth app crash-loops (no effect on boot);
  `BT_OFF=1` at seasoning switches it off.
* Network: `NET=sink`: the Wi-Fi card on a hub with the sink slot and `dhcp1.py`, the other two
  cards dead.
* Sample input: `SAMPLE=` becomes a read-only ext4 disk (`vdd`, like the Linux VM sandbox),
  mounted and copied into Download over the console (`own-qemu.sh deliver`).
* Results: after power-off the host reads the userdata straight from the run's disk
  (overlay flattened in 3.2 s; `debugfs -c 'disk?offset=<userdata>'`): `/data/local/tmp`, the
  marker file's contents, `/tombstones`. No guest cooperation, no `--use_overlay=false`.

| own launcher, prepared image, `seasoned/vb`, nested | |
|---|---|
| boot to `sys.boot_completed` | **43.3–43.4 s** (Cuttlefish launcher with the same image: 79 s) |
| watchdog kills | 0 (with host Weaver: 2) |
| `ro.crypto.state` | `unsupported` |
| Wi-Fi to the sink | connected in 7 s; DNS ×44 (www.google.com, connectivitycheck.gstatic.com, play.googleapis.com, time.android.com), 20 × HTTP, 10 × TLS, 2 × DoT at the sink |
| PDF via read-only sample disk → Download → scan → helper | `pdf ok pages=1 rendered=1` |
| host processes besides QEMU | conrelay.py, oemlock.py, sensors_simulator, dhcp1.py (with NET=sink) |

The host's own QEMU (11.1.4) lacks `virtio-gpu-pci` until `qemu-hw-display-virtio-gpu-pci` is
installed (Arch splits it from `qemu-hw-display-virtio-gpu`); until then the host package's QEMU
10.2.90 runs on the host as is (`QEMU=…`, `QEMU_SHARE=…`).

**Saved state and the Cuttlefish launcher: not usable.** Restoring the tar into a new runner and
launching with `--resume=true` boots, but `/data` has no filesystem ("invalid magic" on the
userdata device): Cuttlefish's resume path recreates the overlay that holds all of Android's writes,
system_server then crash-loops (zygote restarted ≈ 300 times in 6 min), with host or guest security
HALs alike. **Decision for the prototype:** Cuttlefish only assembles and seasons (offline, bundle
step); every run from the saved state uses the own launcher, which boots the saved disks directly.
The phone scenario with a mobile link (modem simulator) therefore still needs a fresh Cuttlefish
boot; under the own launcher the phone has Wi-Fi only until the modem simulator is started
standalone like the sensors simulator.

Not done yet: the own launcher inside FILia's jail (bubblewrap, seccomp, uid slot), the mobile
link without the modem simulator (none under the own launcher: Wi-Fi only), the trigger step on
the own launcher (kprobes over the console), a seasoned `vb` variant with `BT_OFF=1`.

## 16. Follow-up: the own launcher jailed, snapshot start, analysis per file (19 Dec 2026)

Owner: work on the open points so that they make sense for security and performance.

**Jail (security).** `own-qemu.sh` runs QEMU in the jail of the Linux VM sandbox (`vm/vmlib.sh`),
measured on the running VM:

| layer | Android VM |
|---|---|
| uid | subordinate uid per slot (100039 for slot 40; two VMs: 100040, 100041) |
| capabilities / privileges | CapEff 0, CapBnd 0, NoNewPrivs 1 |
| namespaces | own network, user, mount, pid (and ipc, uts, cgroup) |
| syscalls | FILia's seccomp filter (Seccomp 2) plus QEMU's `-sandbox` (required; the Cuttlefish host package's QEMU is built without it and is refused unless `ALLOW_NO_QEMU_SANDBOX=1`, tests only) |
| files | QEMU, its libraries, the virtio-gpu modules, `/dev/kvm`, the run's own dir (ACL: caller and VM uid only), the templates read-only |
| resources | systemd scope: CPU = vCPUs × 100 %, memory = guest + 768 MiB (2.6 GB used of 4.75 GB), swap 0, 256 tasks; no core dumps |
| guest | VT-x hidden (`vmx` absent in the guest), no network except the sink's socket |
| cost | boot 44.0–46.5 s jailed vs 43.3 s unjailed: none measurable |

The host helpers that read guest data run in bubblewrap too (no network, no capabilities,
seccomp, only the run dir writable): the console relay, the oemlock responder, the DHCP responder
and Cuttlefish's `sensors_simulator` (C++, the riskiest of them). Found on the way: bubblewrap's
`--die-with-parent` ended the VM when the start script returned (the jail is now started from a
subshell that stays its parent); sockets QEMU creates as the VM uid are granted to the caller as
namespace root (`mapped setfacl`; the directory's default ACL does not reach them; without it the
Wi-Fi got no DHCP lease); a RAM file written to tmpfs is charged to the writer's memory cgroup, so
the snapshot start gets `MEM_SLACK` = guest RAM + 768 MiB, runs keep the tight cap. Console output
is escaped before it reaches a terminal (AGENTS.md rule 10).

**Snapshot start (performance).** `own-qemu.sh snapshot` pauses the booted, idle phone (Wi-Fi
connected) and saves its RAM with QEMU's file migration (`mapped-ram`: only touched pages; 2.4 GB in
RAM, 21.6 s, once) and the disks of that moment as read-only, caller-owned templates without ACLs.
`SNAP=1 own-qemu.sh start` restores it: **3.8–4.0 s instead of a 44 s boot**, jailed. After each
restore the guest gets fresh entropy and the current time (identical runs would be a fingerprint;
virtio-rng keeps feeding host entropy as well). Two restores in parallel: both up in 4.6 s, own VM
uids, own sink slots, each sees only its own sample.

**Sample and analysis per file.** The sample disk is hot-plugged after boot or restore (the device
set stays the snapshot's, any sample size); `own-qemu.sh analyze` delivers it and runs
`tools/android-analyze.sh` inside the guest: scan, thumbnail, VIEW, helper, each phase ending when
its kprobe trace is quiet, readers attributed in the guest (one console call per file). The script
reaches the guest on the read-only sample disk. Fresh restore, analysis and shutdown per file:

| file | total | readers (scan / thumbnail / VIEW / helper) |
|---|---|---|
| sample.pdf | 20.7 s | – / – / no handler / helper: `PdfRenderer pages=1 rendered=1` |
| sample.heic | 29.4 s | MediaProvider / MediaProvider, mediaserver / Gallery3D / helper: ImageDecoder, extractor |
| sample_h264.mp4 | 29.1 s | mediaserver, MediaProvider, media.extractor / mediaserver / MovieActivity / helper: frame 320×240, 206 samples |
| sample.zip | 20.8 s | nobody / – / no handler / – |

The media id is 34 in every run: each file meets the same clean, preconfigured phone. With the
Cuttlefish launcher a run needed a 79 s boot before the first trigger.

**Bluetooth off** in the saved state (`BT_OFF=1`): no more Bluetooth crash loop, no tombstones from it.

Still open: the host's QEMU needs `qemu-hw-display-virtio-gpu-pci` (not yet installed here); until
then the tests above used the host package's QEMU without `-sandbox` (FILia's seccomp filter and
every other layer active). The mobile link under the own launcher (Cuttlefish's modem simulator
started standalone, jailed) is the next realism step; the Rust backend replaces these scripts.

## 17. Follow-up: mobile link under the own launcher, and the gaps PR #30 named (19 Dec 2026)

**Mobile link.** `MOBILE=1`: the guest's RIL reaches Cuttlefish's `modem_simulator` over vsock
(host port 9600) through the user-space backend `vhost_device_vsock`; both run jailed like the
other helpers; the SIM profile and the modem's state come from the saved state ("phone" variant:
modem on, host Bluetooth off, guest-side security HALs, `BT_OFF=1`). SIM `LOADED`, operator
"Android Virtual Operator", LTE; with `NET=sink` the mobile card joins the Wi-Fi card's hub, the
sink knows the carrier address (`SINK_SAMPLE_IPS=192.168.144.2`), and DNS, HTTP, TLS and DoT from
both 192.168.144.2 and 10.0.2.15 land at the sink. vhost-user vsock blocks migration, so
`snapshot` unplugs the device first and a restore plugs it in again in a fixed PCI slot (`1e.0`;
without a fixed slot the other devices moved and the restore failed with "Unknown ramblock"):
**LTE is back 1 s after the restore**.

**A phone has no Ethernet.** Android's Ethernet service claims the Wi-Fi card (`eth2`) at boot,
before virt_wifi renames it; the stale network stayed "CONNECTED". `own-qemu.sh wifi` now switches
Ethernet off (`EthernetManager.setEthernetEnabled(false)` through the helper) and creates and
deletes a dummy `eth2`, which gives the service its removal event; the third card's link is set
down at start. After a restore: only MOBILE and WIFI.

**The three points PR #30 named for Android, fixed:** a hard time limit for the VM
(`timeout -s KILL $RUN_LIMIT`, default 1 h); the templates and the snapshot carry `SHA256SUMS` and
`start` checks them once per batch (`FILIA_IMG_CHECKED=1` skips it; hashing about 5 GB costs about
60 s, so not per run); the console parser runs in the helper jail.

**Fixed on the way:** the tool disk (analysis script and the current helper) is plugged in every
run and unplugged before a snapshot; a snapshot taken from a restored phone rebases its overlays
onto the seasoned templates first (it pointed at itself before); the snapshot fails instead of
continuing when the RAM file cannot be taken over (a `/dev/shm` quota did it once, and the RAM file
was then missing from `SHA256SUMS`); the console reader prints a newline before its end marker
(output without one hid the marker, and the reader waited for its 10-minute timeout).

| per file, phone variant, jailed, nested | |
|---|---|
| restore (4 vCPU, 4 GiB) | 4.0–4.5 s |
| mobile link back after the restore | ≤ 1 s |
| analysis (scan, thumbnail, VIEW, helper) | 15–25 s |
| total per file incl. stop | 23–31 s |
| first run of a batch: template hash check | + ≈ 60 s |

## 18. Review of security and performance (19 Dec 2026): what changed, what remains

An independent review of both sandboxes, with its changes in the same pull request. The full text
(threat model, every finding with its test, root commands):
[Fable review 2026-12-19 – sandbox security and performance](Fable%20review%202026-12-19%20%E2%80%93%20sandbox%20security%20and%20performance.md).
For the own launcher:

**The host's QEMU, with `-sandbox`.** QEMU 11.1.4 on the host now has `virtio-gpu-pci`; the phone
boots, snapshots and restores on it. `Seccomp_filters: 2` on the QEMU process (FILia's filter and
QEMU's own; before 1). `QEMU=`, `QEMU_SHARE=` and `ALLOW_NO_QEMU_SANDBOX=1` are no longer part of
the test set-up; `CF_HOST` supplies only `sensors_simulator`, `modem_simulator` and
`vhost_device_vsock`.

**The helpers' jail.** Measured before: all six helpers ran as the caller (uid 1000, with its
groups `docker` and `wheel`), in no cgroup, without a time limit, with the whole run folder
writable (QEMU's overlays and QMP socket). Now:

| layer | helpers (console relay and client, oemlock, DHCP, sensors, modem, vsock) |
|---|---|
| uid | a subordinate uid of their own: `HSLOT` = `SLOT` + 1000 (101039 for slot 40); no groups |
| resources | one systemd scope each: 256 MiB, swap 0, 64 tasks, one CPU; peak measured 3–9 MiB |
| time | `timeout -s KILL $RUN_LIMIT`, as the VM |
| files | only `$RUN/vm/h` (sockets, FIFOs, their logs, the Cuttlefish instance folder); as that uid: `$RUN/vm`, `qmp.sock`, `os.qcow2` "Permission denied" |
| unchanged | bubblewrap without network, no capabilities, `no_new_privs`, FILia's filter (extended, section below) |

**A smaller machine** (`devset=2`). Removed: AC97, qemu-xhci, virtio-balloon, virtio mouse and
keyboard; `pmu=off`; every device at a fixed PCI address (serial 03, disks 04–06, pmem 07–08, rng
09, sample disk 0a, cards 0d–0f, vsock 1e). Boot 45.4 s (before 44–46.5 s); SIM `LOADED`, LTE,
Wi-Fi with a lease, no Ethernet, no sound card (the guest's audio HAL is the software example
HAL), no crash, no tombstone. A snapshot records `devset` and the QEMU version; `SNAP=1 start`
refuses another machine's snapshot with a clear message, so **the snapshot of section 16/17
(Cuttlefish QEMU, old device set) must be taken anew** with this launcher.

**Inputs the guest or the sample chooses.** The sample is `sample.<ext>` in the guest (a name
with quotes ran as root in the guest's shell; escape bytes reached the terminal); `analyze`
passes only plain paths back; the oemlock responder refuses payloads over 64 bytes (before: up to
4 GiB collected in memory), the console log stops at 64 MiB, the console client at 16 MiB with a
`GUARD console-output-limit` line, the DHCP responder survives malformed frames (a zero-length
message-type option ended it), QMP answers are bounded.

**Snapshot and templates.** `snapshot` refuses a run that got a sample; `SNAP.txt` is in
`SHA256SUMS`. Templates and snapshot must be the caller's alone on every start; hashes in
parallel, then a stamp (`~/.local/state/filia/checked`). The sink for the phone runs under its
own uid (`sock_acl` grants its socket; no `SINK_UIDSLOT=` any more).

| per file, phone variant, jailed, nested, host QEMU | before (section 17) | now |
|---|---|---|
| first start of a batch | 67.7 s (≈ 60 s hashing) | 6.3 s once the templates carry a stamp |
| restore until `boot_completed` | 4.2–4.4 s | 4.4–4.7 s |
| `start` in a batch | 5.3–5.6 s | 6.3–6.5 s (the helpers' scopes and uid switches) |
| analysis PDF / MP4 / MP3 | 15.6 / 23.5 / 23.0 s | 15.1 / 23.5 / 22.5 s, same readers and helper lines |
| total per file incl. stop, PDF / MP4 / MP3 | 22.4 / 30.5 / 29.9 s | 23.0 / 31.3 / 30.5 s |
| memory: VM after an analysis / each helper | 2.5 GiB of 4.75 GiB / not capped | 2.6 GiB of 4.75 GiB / 3–9 MiB of 256 MiB |

**Remains** (review S5, S12, S15–S17, P2): the guest's random generator is reseeded only within
60 s after a restore (the host's bytes reach the input pool at once; a VM generation ID was tried:
the device appears as `QEMUVGID`, the GKI kernel has no driver) and all runs share zygote's
layout: a helper mode calling `RNDRESEEDCRNG`, and a new snapshot per batch; the 28 unused console
ports, `hpet`, `vmport` and the PIIX IDE of the `pc` machine; overlays in RAM under the VM's
memory cap (a large sample can end the run by OOM; reasoned, not tested): the run folder on a
real disk for large samples (restore from disk measured: 4.5 s); `/dev/shm` with a user quota can
refuse the snapshot's RAM file after the VM was stopped; `stop` matches command lines; the
in-guest phases dominate the time per file (quiet windows of at least 2 s per phase).
`JAIL=0` was not re-tested.

## 19. First end-to-end run through `filia` (22–23 Dec 2026)

On the nested x86-64-v3 development host, `dev` at 8ae2b53 plus the fixes below, the documented
flow only (`filia sandbox build | install | activate | baseline [--android] | check | open`,
`filia scan` with phase 5; config from `filia config init --yes`, `guests = ["linux", "android"]`):

| step | result |
|---|---|
| `filia sandbox build --source . --out DIR` | both sub-bundles, 713 s (Android 10 min of it, prebuilt cached) |
| `filia sandbox install` Linux / Android | 45 s / 706 s (with the hang below; boot 541 s instead of 45 s) |
| `filia sandbox activate` (after the fix) | 216 s: boot 42.9 s, MOBILE + WIFI, no Ethernet, snapshot 36.8 s |
| `filia sandbox baseline --android` | 17 types from 37 benign files, 74 runs, 2415 s |
| `filia sandbox baseline` (Linux) | 54 runs 362 s; with 3 videos with sound added, 60 runs 400 s |
| `filia sandbox check` (CV1) | "Phase 5: ready", exit 0 (after the host-check fix) |
| CV5 (`--test vm`, real image) | 3 passed, 21 s |
| CV9 `open` benign JPEG + truncated MP4 | the MP4: FM-114 `result thumbnail empty` new, `result thumbnail ok`, the thumbnail and the extractor's read missing; the JPEG: none (with the background list below) |
| `open` 7 files (JPEG, PNG, MP3, PDF, ZIP, 2 MP4) | 231 s, phone-bound (one phone at a time, 26–36 s each); PNG, MP3, JPEG, ZIP clean on the phone |
| `filia scan DIR` with phase 5 | 197 s for 7 files, 6 selected, all opened on both guests |

Compared with `android-run.sh` alone (same snapshot, baselines and files): the same items. The
extra phone items seen through `filia` (Settings' battery-usage database, `servicemanager` as
a reader, once `ot-rcp`) also came with at most 3 runs at a time and on other files: random
phone background, not load and not the integration; three `android-run.sh` runs were clean by
chance. A benign 2-second H.264 video gets no thumbnail on the phone (reproduced alone): a real
difference from the 3-second learning videos, so short videos belong in the samples.

Bugs found and fixed (PR of 23 Dec 2026):

1. **Activation hung for up to an hour** (`own-qemu.sh`): the boot poll's `timeout 10 "$0" sh`
   ended only the calling shell; the jailed console client lived on with the pipe and waited 10
   min for a command sent before the console shell was up. The client now has its own deadline
   (`CON_TIMEOUT`; the boot poll 8 s).
2. **`filia sandbox check` said "not ready"** on the recommended setup: `host-check.sh` failed
   when the caller cannot open `/dev/kvm` (0660 group kvm, the kvm line in `/etc/subgid`: only
   the VM uids need it); its groups warning claimed every QEMU inherits the caller's groups.
3. **`filia sandbox baseline --android` without a folder** was refused ("a value is required").
4. **FM-114's text** read "android was handled by the phone"; now "the file was handled unlike
   harmless files of its type" and, for missing items, "was not handled as harmless files of its
   type always are".
5. **Linux baseline without sound**: `mkbenign`'s videos had no audio track, so every benign video
   with sound gave FM-102, FM-105 and FM-110 (high) from the viewers' audio servers (JACK,
   PulseAudio) and Chromium's audio process. `mkbenign` now makes videos with sound (next image);
   on an installed image: add such videos to `vm/V.baseline/samples/` and run the baseline again.
6. **Phone background**: Settings' battery-usage files and `servicemanager` as a reader added to
   `tools/android-background.txt`.

Open (recommendations, not changed): the Linux sensor keys `exec-memory` by thread name, and a
browser's JIT thread differs from run to run (`TaskCon~ller #0` on a benign PDF, FM-110 medium,
while the baseline has `DOM Worker`, `Web Content`, `firefox`): key it by process; learn 3–4
runs per file instead of 2 (`--repeat 3`) so random phone readers land in "sometimes"; a
local Unix socket connect inside the guest counts as FM-105 "network" (high) although it cannot
leave the VM (an owner decision).
