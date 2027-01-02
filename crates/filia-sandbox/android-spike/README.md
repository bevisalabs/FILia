# FILia Android spike (Phase A): prepared kit

Prepared 18 Dec 2026 on the first test host (`~/.cache/filia-android/`) for `docs/research/Android integration plan.md`, Phase A (A.0–A.3).
In the repository the kit keeps only its scripts: `artifacts/MANIFEST` of the first host is
`PREBUILT-MANIFEST` here (build id, URLs, SHA-256); `fetch.sh`, `build-debs.sh`,
`make-samples.sh` and `spike.sh` make the rest again (ignored by git). The first host's CPU was
too old for Android (see `evidence/`): run it on Haswell or newer.
Stock AOSP only (owner decision, no Samsung). Nothing here changes the host; the
host changes that some *optional* modes need are listed in section 3 for the owner.

## 1. What is here

| Path | What |
|---|---|
| `artifacts/` | Cuttlefish prebuilts from ci.android.com: build **17174557**, branch `aosp-android-latest-release`, target `aosp_cf_x86_64_only_phone-userdebug` (Android 17, SPL 2026-12-05). `MANIFEST` has URLs, sizes, SHA-256 and the licence note |
| `cf/` | The two artifacts unpacked into one directory (the layout `launch_cvd` expects: images + `bin/`, `lib64/`, `usr/`, `etc/`), 3.8 GB. Mounted read-only into the runner |
| `src/android-cuttlefish/` | github.com/google/android-cuttlefish (commit in `debs/SOURCE`) |
| `build-debs.sh` | Builds `cuttlefish-base` and `cuttlefish-user` in a Debian 12 container (upstream `tools/buildutils/cw` way, `--jobs=4`, CPU-capped, bazel cache in docker volume `filia-android-bazel-cache`) → `debs/` |
| `runner/` | **Current image is a stop-gap:** built with `DEBS=apt` from upstream's published stable channel (cuttlefish-base/user **1.60.2**, same source), because the source build did not finish in time. Once `debs/` has the source-built debs, run `runner/build-runner.sh` (default `DEBS=local`). |
| `runner/` (files) | `Dockerfile` + `build-runner.sh`: Debian 12 runner image `filia-android-cf-runner:latest` with the two debs, a user `cvd` (host uid, groups kvm/cvdnetwork/render), debugfs, f2fs-tools, tcpdump |
| `qemu-wrap/qemu-system-x86_64` | Wrapper used via `--qemu_binary_dir`: logs every QEMU command line, and adds `filter-dump` pcaps per user-mode netdev for A.2.9 |
| `samples/` + `make-samples.sh` | 12 benign trigger files: PNG, WebP, HEIC, AVIF, JPEG+EXIF, MP4 H.264, MP4 HEVC, MKV VP9, MP3, FLAC, PDF, ZIP |
| `tools/bpf-probe` (+ `.c`) | Static x86_64 binary: loads a minimal BPF tracepoint program with an array map on `raw_syscalls/sys_enter` (A.2.7; AOSP has no bpftool) |
| `tools/lpinfo.py` | Read-only lister of the logical partitions in a raw `super.img` |
| `inspect/` | Read-only inspection of the images (unpacked vendor ramdisk, fstabs, kernel config); `*.raw` are sparse 8 GiB files, delete freely |
| `spike.sh` | The Phase A measurements A.2.1–A.2.9 (section 4) |
| `results/<timestamp>/` | One folder per `spike.sh` run: `report.md`, `boots.csv`, `raw/`, `qemu/` |

## 2. Findings from the dry pre-check (no host change)

* **Host now:** `/dev/kvm` (0660 kvm, user in kvm), `/dev/vhost-vsock`, `/dev/vhost-net` (0666) and
  `/dev/net/tun` (0666) exist as static nodes. The modules `tun`, `vhost_net`, `vhost_vsock` are
  **not loaded** and **not blacklisted** (`/etc/modprobe.d/` is empty; `setup-analysis-host.sh`
  is not applied on this host). Opening one of those nodes autoloads its module **without root**,
  so "passing the device into a container" is itself a host change. `spike.sh` therefore passes
  only `/dev/kvm` by default. Nested KVM is on (`Y`); bridge and nf_tables are loaded (Docker).
* **Load state matters only for the kernel modes.** Cuttlefish (this release) has
  `--vhost_user_vsock` (user-space `vhost_device_vsock`, shipped in the host package) and
  `--device_external_network=slirp` (QEMU/crosvm user-mode network, no tap). With both, Android
  needs neither vhost module nor tun, and nothing on the host network stack. That also means the
  hardened host (`vhost` blacklisted, `nested=0` on the L1) does **not** block the spike in this
  mode: `nested=0` concerns guests of the L1 running KVM themselves, which Android does not.
  This changes the plan's statement that "the spike and variant A only run on a host that is not
  hardened" (to be confirmed by the first boot).
* **Guest images:** `super.img` holds erofs partitions only (system 1140 MiB, product 279,
  vendor 270, system_ext 230, small dlkm/odm). `userdata.img` is **f2fs** (sparse, 8 GiB).
  The vendor ramdisk has four fstabs (`fstab.cf.{f2fs,ext4}.{cts,hctr2}`); **every userdata line
  has `fileencryption=aes-256-xts:…` plus `keydirectory=/metadata/vold/metadata_encryption`**,
  i.e. FBE and metadata encryption on both formats. `--userdata_format=ext4` selects the ext4 line
  (still encrypted). Plan B.3 (FBE off, ext4) is confirmed as necessary.
* **Guest kernel** 6.18.32 (GKI): `CONFIG_DEBUG_INFO_BTF=y` (+modules), `BPF_SYSCALL`, `BPF_JIT`,
  `KPROBES`, `KPROBE_EVENTS`, `BPF_EVENTS`, `HAVE_SYSCALL_TRACEPOINTS` (so `raw_syscalls` exists),
  **`FTRACE_SYSCALLS` not set** (no per-syscall `syscalls:*` tracepoints: the aya sensor must
  use `raw_syscalls` + kprobes), `SECURITY_SELINUX_DEVELOP=y` (setenforce 0 possible on userdebug).
* **Host package:** bundles its own QEMU **10.2.90** (`bin/x86_64-linux-gnu/qemu/`) and crosvm.
  `launch_cvd` itself only `exec`s `cvd` from the `cuttlefish-base` deb, hence the runner image.
  First `--help` pass on the Arch host: no SIGILL in launch_cvd, crosvm, secure_env,
  modem_simulator, webRTC, netsimd, wmediumd, kernel_log_monitor, socket_vsock_proxy,
  vhost_device_vsock, adb, run_cvd, assemble_cvd (A.2.4 repeats this for all binaries in the
  runner). crosvm contains AVX/ymm code (probably runtime-dispatched).
* **Older build before SPL 2023-10-06:** `aosp-android13-gsi` build **17257712** (Android 13, SPL 2022-08-05),
  same target; noted in `artifacts/MANIFEST`, not downloaded (≈ 14 GB unpacked).

### First boot attempt (no host change) — **blocked by the CPU**

One boot was tried (`./spike.sh resources`, NET=slirp, VSOCK=user, qemu_cli, 4 vCPU / 4 GiB,
20 min limit): report in `results/20261218-041113/` (QEMU command line in `qemu/`, guest
kernel log in `raw/kernel.log`). Everything on the host side works without root or host change
(container, cvd/assemble_cvd/run_cvd, bundled QEMU on KVM, vhost-user vsock, slirp, U-Boot,
kernel). But **first-stage `init` traps on an invalid opcode at ~19 s guest time and the
guest boot-loops** (kernel panic → U-Boot → again; stopped by hand after 3 loops / 6 min).

* The instruction is **`movbe`**. This Android 17 build's `init` has 205 movbe, 603 BMI2 and 617
  AVX2/ymm instructions: the userland is built for **x86-64-v3** (Haswell or newer).
* The Xeon E5-2630 (Sandy Bridge) has no MOVBE, BMI2 or AVX2. QEMU refuses
  `-cpu host,+movbe,enforce` (and `max,…`) under KVM here, with both the bundled QEMU 10.2.90 and
  Arch's 11.1.4, so KVM's MOVBE emulation is not reachable.
* Older Cuttlefish builds are no way out: android13-gsi and android14-gsi `init` also use MOVBE
  (Cuttlefish x86_64 builds with the `silvermont` arch variant).
* **A.3, CPU row: no-go for every prebuilt Cuttlefish x86_64 image on this test host.**
  Options, for the owner:
  1. Run Phase A on a host with **Haswell or newer** (any current bare-metal x86 server, or a
     cloud VM with nested virtualisation). The kit here is host-independent; copy
     `~/.cache/filia-android` (without `inspect/`, `results/`), rebuild the runner, run.
  2. Build FILia's own product (Phase B) with a lower `TARGET_ARCH_VARIANT` (generic `x86_64`
     or `sandybridge`): plausible, AOSP supports these variants, but unverified for Android 17
     (some prebuilt/mainline parts may assume the cf baseline). That pulls Phase B before Phase A.
  3. QEMU TCG (no KVM, `-cpu max`): runs v3 code, but nested TCG is far too slow for per-file runs;
     at most for a functional smoke test.
* `spike.sh` now has a **CPU gate**: steps that boot are skipped when the host lacks
  movbe/bmi2/avx2 (`FORCE_CPU=1` overrides).

### Second host (18 Dec 2026, Broadwell, nested KVM): the spike ran

Everything booted; the measurements, the go/no-go and what Phase B must change are in
[docs/research/Android Phase A spike 2026-12-18.md](../../../docs/research/Android%20Phase%20A%20spike%202026-12-18.md).
Kit changes from that run: adb is attached by hand (`adb connect 127.0.0.1:6520`), `boot` no
longer runs in a subshell, leftover launchers/VMMs are stopped before a launch, `--init` reaps
zombie VMMs, per-run files live in RAM (`RAM=1`, tmpfs in the container), QEMU user-mode
networks get `restrict=on`, crosvm runs without a network card
(`LAUNCH_EXTRA="--device_external_network=tap --enable_tap_devices=false"`), new steps
`netproof` and `netsink`, a kprobe-based trigger step and an in-guest raw-partition disk step.

### Encryption off without a source build (18 Dec 2026, prototype of the Android sub-bundle)

```sh
mkdir cf-filia && cp -al cf/. cf-filia/ && rm cf-filia/super.img cf-filia/vbmeta.img
python3 -I tools/fbe-off.py cf/super.img cf-filia/super.img      # 16 options replaced in place, ~5 s
docker run --rm --network none -u $(id -u) -v $PWD/cf:/cf:ro -v $PWD/cf-filia:/o --entrypoint sh \
  filia-android-cf-runner:latest -c '/cf/bin/avbtool make_vbmeta_image --flags 3 --rollback_index 1796428800 \
  --padding_size 4096 --include_descriptors_from_image /cf/vbmeta.img --output /o/vbmeta.img'
CF=$PWD/cf-filia LAUNCH_EXTRA="--device_external_network=tap --enable_tap_devices=false" DISK_FORMATS=ext4 ./spike.sh disk
```

`cp -al` hardlinks the unchanged files (never edit them in place); the rollback index is the
original vbmeta's (`avbtool info_image`). Result: `ro.crypto.state=unsupported`, and
`debugfs -c` on the raw userdata lists Download and the tombstones and prints file contents.
`--use_overlay=false` (to read the data image file on the host) still fails: Cuttlefish's crosvm
block device cannot lock the file, under QEMU too.

### The Android sub-bundle: bundle, install, activate

Selected with `[sandbox] guests = ["android"]`; built by `../bundle.sh --guests android` (which
builds the Linux sub-bundle too, for the sink) or alone:

```sh
FILIA_ANDROID_WORK=~/.cache/filia-android ./bundle-android.sh 1 ~/bundles   # online, ~10 min + downloads
./install-android.sh ~/bundles/filia-sandbox-android-1.tar     # offline: checked, read-only, activated
FILIA_ANDROID=~/.local/share/filia/android/1 ./android-run.sh suspect.pdf
./install-android.sh --activate ~/.local/share/filia/android/1 # after a reboot (RAM folder gone): restores the snapshot kept on disk
```

The scripts below (`fetch.sh`, `prepare-image.sh`, `spike.sh`, `vb-prepare.sh`) keep their data
in `FILIA_ANDROID_WORK` (default: this folder); the pins always come from `PREBUILT-MANIFEST`.
`cpu-check.sh`: x86-64-v3 or exit 1.

### Prepared image and the phone scenario

`./prepare-image.sh` (after `./fetch.sh`) is the prototype of the Android sub-bundle's preparation:
checks the downloads against the MANIFEST, unpacks `cf/`, makes `cf-filia/` (encryption off,
vbmeta with verification disabled) and records the hashes in `cf-filia/FILIA-PREPARED`.

The phone scenario (`spike.sh phone`): Cuttlefish's modem simulator presents its LTE/5G
connection; its card goes straight to a FILia sink slot, Ethernet and the third card are dead.
Android keeps its carrier defaults (192.168.144.2/30, gateway .1, DNS 8.8.8.8), the sink adapts:

```sh
export TMPDIR=~/.cache/filia/tmp; SD=$TMPDIR/filia-sink-$USER
SINK_UIDSLOT= SINK_SAMPLE_IPS=192.168.144.2 ../vm/sink-pool.sh start 1
CF=$PWD/cf-filia LAUNCH_EXTRA="--userdata_format=ext4 --data_policy=always_create --blank_data_image_mb=4096" \
  SINK_DIR=$SD DOCKER_EXTRA="-v $SD/sock/slot0.sock:/sink/slot.sock" PHONE_MINUTES=20 ./spike.sh phone
../vm/sink-pool.sh stop
```

### Saved state, PDF helper and the own launcher (variant B)

```sh
helper/build-helper.sh                     # tools/filia-helper.dex (Ubuntu's open-source android.jar + dx)
# save a preconfigured phone (Cuttlefish only assembles and seasons it); vb = for the own launcher
CF=$PWD/cf-filia SEASON=$PWD/seasoned/vb BT_OFF=1 LAUNCH_EXTRA="--userdata_format=ext4 \
  --data_policy=always_create --blank_data_image_mb=4096 --enable_host_bluetooth=false \
  --enable_modem_simulator=false --secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock" \
  ./spike.sh season
./vb-prepare.sh seasoned/vb                # raw disks + console in bootconfig, in /run/filia-vb/spike
export CF_HOST=$PWD/cf-filia               # sensors_simulator; QEMU with virtio-gpu (or the host package's:)
export QEMU=$CF_HOST/bin/x86_64-linux-gnu/qemu/qemu-system-x86_64 QEMU_SHARE=$CF_HOST/usr/share/qemu/x86_64-linux-gnu
NET=sink SINK_SOCK=<sink slot socket> SAMPLE=samples/sample.pdf ./own-qemu.sh start   # ~43 s
./own-qemu.sh wifi; ./own-qemu.sh deliver
./own-qemu.sh sh 'CLASSPATH=/data/local/tmp/filia-helper.dex app_process /system/bin org.filia.Helper all /storage/emulated/0/Download/sample.pdf'
./own-qemu.sh stop
```

Jailed by default (`JAIL=1`: subordinate uid `SLOT`, systemd scope, bubblewrap, seccomp, QEMU
`-sandbox`; the host's QEMU with `qemu-hw-display-virtio-gpu-pci`: leave `QEMU` and `QEMU_SHARE`
unset, the host package's QEMU has no `-sandbox`). The host helpers run under a second
subordinate uid (`HSLOT`, default `SLOT` + 1000), each in a systemd scope of its own, and see
only `$RUN/vm/h`. A snapshot restores only into the machine and QEMU version it was taken with
(`devset=` in `snap/SNAP.txt`; `start` says so). Snapshot start:

```sh
MEM_SLACK=4864 NET=sink SINK_SOCK=... ./own-qemu.sh start && ./own-qemu.sh wifi   # boot once
./own-qemu.sh snapshot                                                           # RAM + disks, in RAM
SNAP=1 NET=sink SINK_SOCK=... SAMPLE=samples/sample.pdf ./own-qemu.sh start      # restore: ~4 s
./own-qemu.sh analyze; ./own-qemu.sh stop                                        # ~15-25 s per file
```

The phone variant (mobile + Wi-Fi): season with the modem on (`SEASON=seasoned/phone`, without
`--enable_modem_simulator=false`), `vb-prepare.sh seasoned/phone /run/filia-vb/phone`, then
`MOBILE=1 NET=sink` with a sink started with `SINK_SAMPLE_IPS=192.168.144.2` (under its own uid,
the default; `SINK_UIDSLOT=` is no longer needed). The templates are hashed once; afterwards a
stamp of their size, times and inode in `~/.local/state/filia/checked` skips the hashing until
one of them changes (`FILIA_IMG_RECHECK=1` hashes anyway; ownership and modes are checked on
every start). `/dev/shm` with a user quota (`usrquota`) can refuse the snapshot's RAM file
("Disk quota exceeded"): `VB` may be on a real disk, with links to the templates in RAM.

The saved state for the Cuttlefish launcher: `spike.sh season` (default `seasoned/default`), then
`SEASON_RESTORE=1 ./spike.sh phone`.

### Runner lessons (already handled in `runner/` and `spike.sh`)

* `launch_cvd` reads `/proc/<ppid>/exe`: under `docker exec` it must run below a non-exec'ing shell.
* The instance lock files `/var/tmp/cvd/lock/local-instance-N.lock` (normally made by the
  `cuttlefish-host-resources` service) are created by `runner/entry.sh` in every mode.
* `cvd` substitutes host-package tools by symlinks to the deb's versions
  (`etc/debian_substitution_marker`) and `assemble_cvd` writes `vbmeta*.img` and a
  `super.img.lock`: each run gets a writable symlink tree of `/cf` in `results/<ts>/home/hostout`,
  real copies of the small images and a hardlink of `super.img` (a real copy in the `disk` step).
* The bundled QEMU needs `libasound2` and `libpulse0` (in the runner).
* `launch_cvd --help` fails in cvd 1.60.2 (XML parse error); flags are read from
  `assemble_cvd/run_cvd --helpxml`.
* Default devices: `--start_webrtc=false`; the stock launch still starts an OpenWRT crosvm VM
  (Wi-Fi AP) and the modem simulator; the `daemons` step measures which can go.

## 3. Host changes the owner must make (only for the optional modes)

The default (`NET=slirp VSOCK=user`) needs **no host change**: Docker (already there, user in
group docker) and `/dev/kvm` only. Only if the slirp/vhost-user mode fails, or to compare with
Cuttlefish's stock networking, the owner runs (as root):

```sh
# tap mode (NET=tap): Cuttlefish's taps/bridge/dnsmasq inside the runner's own netns
sudo modprobe tun
# kernel vsock (VSOCK=kernel), only if vhost-user-vsock does not work
sudo modprobe vhost_vsock
# vhost-net is not needed (spike.sh passes --vhost_net=false)
lsmod | grep -E '^(tun|vhost)'          # record the state
```

Revert after the spike, then re-check the host:

```sh
sudo modprobe -r vhost_vsock vhost_net vhost vhost_iotlb 2>/dev/null
sudo modprobe -r tun                     # fails harmlessly if something else uses tun
docker volume rm filia-android-bazel-cache; docker image rm filia-android-cf-runner:latest filia-android-cf-build:bookworm
crates/filia-sandbox/vm/host-check.sh
```

No sudo is used by any script here. Nothing is added to `/etc`. If the owner later applies
`setup-analysis-host.sh --role analysis --apply` (blacklists vhost), only the optional
`VSOCK=kernel` mode stops working.

## 4. How to run the spike

```sh
cd ~/.cache/filia-android
./build-debs.sh                 # once, ~1.5-2.5 h at -j4; stopped at 15,600/29,227 actions on 18 Dec, re-run continues (bazel cache volume)
runner/build-runner.sh          # once, a few minutes
./spike.sh                      # precheck only (no boot)
./spike.sh resources            # one boot: RSS, QEMU command line, devices, daemons
./spike.sh all                  # everything, in plan order (long, see below)
NET=tap ./spike.sh network      # after `sudo modprobe tun`, Cuttlefish's own networking

# as run on the second host: no network card for everything but the network steps
NONET="--device_external_network=tap --enable_tap_devices=false"
./spike.sh netproof                                   # QEMU, slirp restrict=on: proof first
VMM=crosvm LAUNCH_EXTRA="$NONET" ./spike.sh netproof  # crosvm, no card
LAUNCH_EXTRA="$NONET" ./spike.sh boot resources parallel triggers crash observe disk
VMM=crosvm LAUNCH_EXTRA="$NONET" DAEMON_KILLS=0 MATRIX_VMMS=crosvm ./spike.sh daemons matrix
# network with FILia's sink (vm/sink-pool.sh, one slot, the caller's own uid; no root)
export TMPDIR=~/.cache/filia/tmp; SINK_UIDSLOT= ../vm/sink-pool.sh start 1
SD=$TMPDIR/filia-sink-$USER; SINK_DIR=$SD DOCKER_EXTRA="-v $SD/sock/slot0.sock:/sink/slot.sock" ./spike.sh network netsink
../vm/sink-pool.sh stop
```

Steps: `precheck netproof boot matrix resources parallel daemons avx2 triggers crash observe disk network netsink`.

| Step | Plan | What it does |
|---|---|---|
| boot | A.2.1 | `BOOT_N`=10 cold boots (fresh userdata, `--resume=false`) with qemu_cli and with crosvm at 4 vCPU/4 GiB: time to `sys.boot_completed`, rc, VMM RSS/PSS → `boots.csv`, table with first/median/worst/failures |
| matrix | A.2.1 | the other points (2/4 vCPU × 3/4 GiB, both VMMs), `MATRIX_N`=3 each |
| resources | A.2.2/3 | one boot: all runner processes with RSS, VMM RSS/PSS, disk use, full VMM command line, device list |
| parallel | A.2.2 | two instances (`--num_instances=2`) |
| daemons | A.2.3 | kills each host daemon after boot (secure_env, modem_simulator, kernel_log_monitor, logcat_receiver, socket_vsock_proxy, wmediumd/openwrt, metrics, …), checks guest and VMM after 60 s; then launch-time disable flags (modem off, in-guest keymint/gatekeeper, wifi off, minimal mode, all together) |
| avx2 | A.2.4 | every host binary with `--help`, SIGILL lines in launch logs |
| triggers | A.2.5 | per sample: `adb push` to Download, `content call … scan_file`, media id, VIEW handlers (`cmd package query-activities`), `am start -W VIEW`, which processes opened it (toybox `lsof` polling as root), perfetto trace (raw_syscalls, sched, android_fs), logcat, avc count |
| crash | A.2.6 | `kill -SEGV` media.extractor → tombstone, crash buffer, dropbox; WebP PoC if `OLD_CF`/`WEBP_POC` are given |
| observe | A.2.7 | adb root, SELinux, BTF, raw_syscalls/syscalls tracepoints, tools present, `bpf-probe` enforcing and permissive, avc count |
| disk | A.2.8 | boots with f2fs and ext4 userdata (`--use_overlay=false`), crypto props, /data mount, fstab line, then reads the image from outside (debugfs -c / dump.f2fs / fsck.f2fs --dry-run) and checks whether a plaintext marker is visible |
| network | A.2.9 | `NET_MINUTES`=10 min without answers (container `--network none`); slirp: pcaps from QEMU `filter-dump`; tap: tcpdump in the runner. Destinations and DNS names in the report |
| netproof | – | before any trigger: host-network tcpdump on every host interface; host control fetch, then guest ICMP/TCP/UDP/DNS/IPv6 to public addresses; guest packets on the host wire must be 0 |
| netsink | A.2.9 | Ethernet (`hostnet2`) through a QEMU hub to a slot of FILia's sink plus `tools/dhcp1.py` (one lease); sink DNS/TCP logs, both ends of the wire, and a host capture that must not contain any name the guest asked for |

Not automated: the second half of A.2.9 (10 min **with the FILia sink** through a QEMU hub). It
needs FILia's sink VM, which `spike.sh` must not touch while the Linux work runs. After the Linux
sandbox is finished: start a sink with `run-one.sh`'s sink setup, and point the guest's
ethernet netdev at it with a `-netdev stream` (variant B work, Phase B.4). The Rust ext4 reader
comparison in A.2.8 waits for that reader.

Safety: every run uses a fresh container `filia-android-cf-<timestamp>` with `--network none`,
CPU cap `DOCKER_CPUS` (default 6), `/cf` read-only. On exit (also Ctrl-C) a trap runs `stop_cvd`,
removes the container, chowns results back and deletes the GB-sized disk images from
`results/<ts>/home/`. `KEEP=1` keeps the device for manual work (`docker exec -it -u cvd -e
HOME=/work filia-android-cf-<ts> bash`, then `/cf/bin/adb shell`).

### Expected duration and resources

Not measured yet (no successful boot). Estimates for a Haswell+ host, nested: one cold boot
3–8 min (bare metal: about 1–2 min). `all` ≈ 55 boots (boot 20, matrix 18, daemons ~8,
disk 2, others 5) + 10 min network ⇒ **roughly 4–7 h nested** (1.5–2.5 h bare metal); run step
by step. Resources while booted: 4 vCPU + ~1 CPU host daemons (container capped by
`DOCKER_CPUS`, default 6), ~4.5–5 GiB RAM per instance (the guest RAM is a 4 GiB file-backed,
preallocated `memory-backend-file`), disk ≈ 3–6 GB per run in the container layer and
`results/<ts>/home` (big images deleted on exit; `disk` copies `super.img`, 2 GB). Downloads are
done; the source build of the debs needs ≈ 1.5–2.5 h at `-j4` and ≈ 15–20 GB in the docker
volume.

## 5. Go / no-go (plan A.3)

| Criterion | Go | Conditional | No-go | Measured by |
|---|---|---|---|---|
| Nested cold boot | ≤ 5 min, ≥ 9/10 succeed | 5–10 min: narrow selection plus a snapshot decision | > 10 min or < 8/10 succeed | `boot`, `matrix` |
| RAM (4 GiB guest) | ≤ 5 GiB host RSS | ≤ 6 GiB | more | `resources`, `boots.csv` |
| Triggers reach native parsers | extractor, codec, ImageDecoder, pdfium for each type | some types only | none without the UI | `triggers` |
| Crash visible | tombstone plus crash buffer | – | not visible | `crash` |
| Host daemons | only ones that can live in the guest | modem needed but stub-able | WebRTC/display mandatory | `daemons` |
| CPU (no AVX2) | guest fine | host tools fail, not needed in B | guest needs AVX2 | `avx2`, all boots |

Exit of Phase A: the spike report (numbers, daemon list, device list, FBE result, network
baseline) and the go/no-go recorded in ARCHITECTURE section 0 as pending.

## Noticing deviating behaviour: the per-type baseline (`android-run.sh`, `android-baseline.sh`)

What opening a benign file of one type always does on this phone (which processes read it, how
scan, thumbnail, VIEW and the helper end, which processes start, which files under `/data` are
written, crashes, SELinux denials, every DNS name and TCP/HTTP request the sink catches) is
learned from benign files; each run of a new file is compared with it:

    android-baseline.sh 3 benign1.jpg benign2.jpg ...   # learn (benign files only), 3 runs each
    android-run.sh suspect.jpg                          # exit 3 if anything deviates

- **new**: items benign files of the type never produced (a request, a process, a crash, a reader).
- **missing**: what opening benign files of the type always does on the file's own path (readers,
  phase outcomes, its thumbnail) and this file did not: a parser that bailed out.
- A reader is a process that read or mapped the sample **by name**. Until 2 Jan 2027 memory mapped
  without a file counted too, for whatever process got some during a phase (`servicemanager`,
  `netd`, the script's own `wc`): most LOW findings on benign files came from that.
- **background**: the phone's own connectivity check (`tools/android-background.txt`, exact items
  with their origin), shown but no deviation. Connections carry the server name they asked for
  (TLS SNI, HTTP Host), so the same port to any other server stays new.

**All types at once** (`android-relearn.sh [SAMPLES] [N]`): every benign file in
`~/.local/share/filia/android-samples` (the researcher's own set), N runs each (2), into fresh
baselines of the current snapshot, with its own sink; activation (`install-android.sh`) runs it
after every new snapshot. Types: png, jpg, webp, heic, avif, gif, mp4, mkv, webm, 3gp, mp3,
flac, ogg, wav, m4a, pdf, zip; extensions the phone opens alike share one baseline (jpeg = jpg,
heif = heic, m4v = mp4, opus = ogg). Learned on 21 Dec 2026 from 37 files in 50 min; checked
with unseen files: a benign PNG and MP3 without deviation, a truncated MP4 flagged by its
thumbnail (`+ result thumbnail empty`, `- result thumbnail ok`, `- …/Movies/.thumbnails/N.jpg`).
Also background: the Thread network stack (`ot-daemon` and its HAL), started on its own.

The baseline is kept per snapshot (hash of its `SHA256SUMS`) and file type, under
`~/.local/share/filia/android-baseline` (`ANDROID_BASELINE`). The items are parsed in the parser
jail (`vm/jail.sh`): they come from the guest and the sink. Kernel threads are no items; timer
services do not count as missing (few learning runs put them in "always" by chance).

Measured (host QEMU 11.1.4 with `-sandbox`, phone variant, nested): about 33 s per learning run,
36–43 s per compared run. 6 runs of 2 benign JPEGs, then: a third benign JPEG gave no deviation
(only background: the connectivity check after the restore's clock jump); a truncated JPEG gave
`+ result thumbnail empty`, `- result thumbnail ok`, `- file /data/media/N/Pictures/.thumbnails/N.jpg`.

**RAM folder.** Templates and snapshots belong in a tmpfs of their own, not `/dev/shm` (its
per-user quota broke a snapshot): `/run/filia-vb`, 14 GiB, owned by FILia's user, mode 0711.
`sudo ../vm/setup-analysis-host.sh --role analysis --android --user USER --apply` makes it a systemd
mount unit (`run-filia\x2dvb.mount`), so it is there after every boot (empty: activate again,
`install-android.sh --activate DEST`); `--android-ram SIZE` for another size; `host-check.sh
--android` checks it. By hand, until the next boot:
`sudo mount -t tmpfs -o size=14G,mode=0711,uid=$(id -u),gid=$(id -g),nosuid,nodev tmpfs /run/filia-vb`.
`mode=0711`: the VM and helper uids must be able to pass through the folders above `$VB`
(nothing can be listed); `own-qemu.sh start` refuses a parent without it.
