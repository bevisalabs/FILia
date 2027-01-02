# FILia – Preparing an analysis host for the VM sandbox

Status: **prototype, usable for experiments** (22 Dec 2026). The VM sandbox (`[sandbox] engine =
"vm"`, the `analysis` profile's engine) runs every program on a file in a fresh, single-use KVM
VM that FILia starts itself: QEMU jailed by bubblewrap and seccomp, Arch Linux guests, an eBPF
sensor inside, every write read back from the scratch disk, the network always on against a sink
VM, and a baseline that leaves only what is new. It replaced the Docker/Kata plan (SANDBOX.md
keeps the container back end for other machines; reasons in the research report [Secure KVM file
detonation sandbox](research/Secure%20KVM%20file%20detonation%20sandbox.md)). The machinery is the
reviewed shell scripts in `crates/filia-sandbox/vm/` (and `android-spike/` for the phone);
`filia` carries them in its binary and drives them (`filia scan` phase 5, `filia bundle
prepare|install|check|scripts`; until 0.3.0 also the deprecated `filia sandbox …`). Their port to Rust (section 9) follows.
The guest images are built on an online bundle host and installed on the offline analysis host
(section 2). The Android guest is integrated and has run end to end through `filia` once, on a nested
x86-64-v3 development host (23 Dec 2026; it needs an x86-64-v3 CPU; more hosts are welcome).

This page is the single list of what an analysis host needs, so that the setup can be repeated
on any machine.

## 1. Prerequisites at a glance

Everything a run needs comes in **one bundle** (section 5): the guest images with every program
and viewer, the sink, FILia's sensor, kernels and initramfs. The bundle host builds it online;
the analysis host installs it offline and needs only the packages below.

| | Bundle host (online, once per image version) | Analysis host (offline) |
|---|---|---|
| OS, CPU | Linux x86_64 (any distribution with Docker or Podman) | Linux x86_64; VT-x or AMD-V enabled; **bare metal** for real samples (SMT off, current microcode) |
| RAM | 8 GB | 32 GB recommended: a sample VM takes 1 GiB (+0.5 GiB overhead), 2 GiB for `open` (every viewer, headless browsers), the shared sink 0.5 GiB; parallel runs = (RAM − 4 GB) / 2.5 GB, e.g. 10 at 32 GB |
| Disk | ≈ 25 GB free on a real disk for the container build cache, the bundle and `TMPDIR` (export and file systems are built there: **not a tmpfs** `/tmp`, which many distributions mount in RAM; e.g. `TMPDIR=~/.cache/filia/tmp`) | the installed bundle (≈ BUNDLE_SIZE) plus its baseline (≈ 0.1 GB); per parallel run a work folder in `TMPDIR` with two sparse 20 GiB files that use what the run writes (a tmpfs `TMPDIR` holds them in RAM: fine for small files, but a large extraction then counts against memory); NVMe recommended |
| Packages | Docker with buildx, or Podman; e2fsprogs ≥ 1.47.1; tar; coreutils | QEMU (x86_64 system emulator), bubblewrap, e2fsprogs, python3, util-linux (unshare, setpriv), newuidmap/newgidmap (shadow/uidmap), systemd (user scopes), tcpdump, coreutils, tar (section 3, `setup-analysis-host.sh`) |
| Network | Docker Hub (`archlinux:base`), `archive.archlinux.org` (the pinned packages), `crates.io` / `static.crates.io` (FILia's sensor, built in the recipe) | **none**; outbound traffic blocked (section 3, `--firewall`) |
| User and settings | a user in group `docker` (or rootless Podman) | a user of its own in group `kvm` only, a subordinate uid/gid range, `/dev/kvm` 0660, no nested KVM, no vhost, KSM off, no swap, hardening sysctls (section 3) |
| Check | – | `host-check.sh` (section 4) |
| **Android guest** (`[sandbox] guests` with `"android"`) | in addition: an **x86-64-v3 CPU** (Intel Haswell+, AMD Excavator/Zen+) and a usable **`/dev/kvm`**: `bundle-android.sh` boots the phone once to season it; Docker with the runner image (`android-spike/runner/build-runner.sh`), python3, qemu-img, bsdtar, curl, readelf (binutils); ≈ 40 GB free in `FILIA_ANDROID_WORK`. `setup-analysis-host.sh --role bundle --android` | in addition: an **x86-64-v3 CPU**; QEMU's **`virtio-gpu-pci`** module (Arch: `qemu-hw-display-virtio-gpu-pci`, which `qemu-base` lacks; Debian/Ubuntu: `qemu-system-common`, pulled in by `qemu-system-x86`; Fedora: `qemu-device-display-virtio-gpu-pci`), qemu-img; the **RAM folder** `/run/filia-vb` (tmpfs, 14 GiB, FILia's user, mode 0711, mounted at every boot by `setup-analysis-host.sh --android`); RAM ≥ RAM folder + 5.75 GiB per Android VM (4 GiB guest, 0.75 GiB scope slack, 4 × 0.25 GiB helpers) + the Linux VMs + 4 GiB, i.e. **≥ 28 GiB** for one Android VM, one Linux `open` VM and the sink; a subordinate uid range of more than 65001 ids (Android slots 40…, helpers 1040…, sinks 65000/65001) |

### 1.1 The machine

| | Required | Recommended |
|---|---|---|
| OS | Linux, x86_64 | a minimal, current distribution used only for this; automatic security updates |
| CPU | VT-x or AMD-V, enabled in the firmware | bare metal (not a VM); SMT off; current microcode |
| RAM | 8 GB | 32 GB (see above) |
| Disk | 30 GB free for images and work files (each run makes sparse 20 GiB scratch and results files) | NVMe for the work folder (`TMPDIR`); a separate disk for images |
| Network | none at run time | no internet uplink; a separate management interface only |
| Data | no access to the libraries that are scanned | samples arrive as copies |

A **VM as analysis host** (nested KVM) is fine for developing and for functional tests with
synthetic or public proof-of-concept samples. It is not fine for timings, side-channel
protection or live malware: an escape from the inner VM lands on a host shared with others.

## 2. Two machines: bundle host (online) and analysis host (offline)

The VM image, like third-party models, is **built and bundled on an online machine**
(`filia bundle prepare`: one installation bundle with everything the setup selects) and
**installed on the offline analysis host** (`filia bundle install`). The
analysis host never needs internet access or a container engine.

| | Bundle host (online) | Analysis host (offline) |
|---|---|---|
| Purpose | builds the guest images from Arch Linux packages (pinned archive date), writes one bundle file | installs the bundle, runs the VMs |
| Needs | Docker (with buildx) or Podman, e2fsprogs ≥ 1.47.1, tar, internet | KVM, QEMU, bubblewrap, e2fsprogs, python3, util-linux, newuidmap, systemd, tcpdump, coreutils, tar |
| Scripts | `setup-analysis-host.sh --role bundle`, `bundle-image.sh` | `setup-analysis-host.sh --role analysis`, `host-check.sh`, `install-image.sh`, `run-one.sh` |
| Android (`--android`) | also KVM and an x86-64-v3 CPU: `bundle-android.sh` boots and seasons the phone here; `bundle.sh --guests linux,android` | also x86-64-v3, QEMU's virtio-gpu-pci, the RAM folder `/run/filia-vb`; `install-android.sh` (installs and activates), `install-android.sh --activate` after each reboot |

Both roles can be the same machine for development (as on the first test host). Then do the
bundling before the host firewall cuts the network, and stop Docker afterwards (it turns IP
forwarding on).

## 3. Setting up a host: setup-analysis-host.sh

`crates/filia-sandbox/vm/setup-analysis-host.sh` prepares either role on Arch, Debian/Ubuntu or
Fedora. It is idempotent, shows what it would change unless given `--apply`, and needs root
only with `--apply`. On an analysis host without a clone of the source it comes with the
`filia` binary (section 5.1): `sudo "$(filia bundle scripts)/vm/setup-analysis-host.sh" …`
(the folder `filia bundle scripts` prints is written read-only by FILia's user; read the script
before running it as root):

```sh
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role analysis                    # dry run: what would change
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role analysis --apply --firewall eno1
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role bundle --apply              # the online bundle host
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role both --apply                # one development machine
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role analysis --android --apply  # also the Android guest
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role bundle --android --apply    # also bundle Android
```

| Section | What | Why |
|---|---|---|
| A. Packages | analysis: QEMU, bubblewrap, e2fsprogs, python3, util-linux (unshare, setpriv), newuidmap (shadow / uidmap), systemd, tcpdump · bundle: docker + buildx or podman, e2fsprogs ≥ 1.47.1 | the run-time tools; the build tools only where images are bundled |
| B. FILia's user | user `filia` (or `--user`), group `kvm` only, a subordinate uid/gid range of 65536 | every QEMU inherits the user's groups (no docker, no sudo); each VM gets a host uid of its own |
| C. /dev/kvm | udev rule: group `kvm`, mode 0660 | some distributions ship 0666 (any local user could start VMs) |
| D. Kernel modules | `kvm_intel`/`kvm_amd nested=0`; `vhost_net` and `vhost_vsock` blacklisted and not loadable | nested KVM code paths had many escapes; FILia uses no vhost |
| E. Memory | KSM off (tmpfiles.d); swap reported | page merging between VMs is a side channel; guest memory must not reach disk |
| F. Kernel settings | `/etc/sysctl.d/90-filia.conf`: no forwarding (analysis role only), no unprivileged bpf, bpf JIT hardening, no unprivileged userfaultfd, kptr and dmesg restricted, ptrace admin-only, kexec off, tty line disciplines not autoloaded, protected links and files; user namespaces kept on | less host kernel surface for an escaped process; bubblewrap needs user namespaces |
| G. CPU | SMT state, `nosmt` on the kernel command line, CPU vulnerability status: reported only | the boot loader is the administrator's |
| H. Firewall | only with `--firewall IFACE` and role `analysis`: outbound dropped except replies on the management interface, inbound only SSH there, no forwarding | nothing leaves the analysis host, even from an escaped VM |
| I. Container engine | analysis role: Docker stopped and disabled | Docker turns IP forwarding on and is root |
| J. Android guest | only with `--android`: x86-64-v3 reported; a systemd mount unit `/etc/systemd/system/run-filia\x2dvb.mount` (tmpfs `/run/filia-vb`, `size=` from `--android-ram SIZE`, default 14G, `mode=0711`, FILia's user and group, `nosuid,nodev`; enabled and started; a mounted folder is only remounted, never emptied); RAM sizing and the subordinate uid range reported. With `--role bundle`: /dev/kvm and the CPU reported, the packages of `bundle-android.sh` installed | Android's userland needs x86-64-v3; the templates and the snapshot every run restores live in RAM, and `/dev/shm`'s per-user quota broke a snapshot. Without `--android` no RAM is reserved and nothing of it installed |

The RAM folder is empty after every boot (it is a tmpfs): the Android sub-bundle must be
activated again; the first `filia scan` that needs the phone does it by itself (the same
`install-android.sh --activate DEST`, with its checks, said on stderr; by hand: that command). Only what is in it uses RAM; `size=` is the cap.

Not changed by the script: swap (`swapoff -a` and `/etc/fstab` are yours), the kernel command
line (`nosmt mitigations=auto,nosmt`), and the firewall unless asked for. On a machine with both
roles, IP forwarding stays as it is (Docker's image build needs it) and `--firewall` is refused.

After `--apply`, log in anew as the FILia user (group changes apply to new sessions only) and
run the check (section 4).

## 4. Check

```sh
filia bundle check --set sandbox.enabled=true --set sandbox.engine=vm
                                                  # runs host-check.sh (with --android when selected),
                                                  # and shows models, bundles, baselines, sink, Android
crates/filia-sandbox/vm/host-check.sh              # the Linux VM sandbox
crates/filia-sandbox/vm/host-check.sh --android    # also the Android guest
```

Prints `OK`, `WARN` (works, weaker) or `FAIL` (fix first) per check: KVM and its permissions,
CPU extensions, bare metal or VM, nested virtualization, tools and versions, user namespaces,
SMT, KSM, swap, CPU vulnerability status, vhost modules, IP forwarding. With `--android` (and on
its own when an Android sub-bundle is installed under `~/.local/share/filia/android/`): x86-64-v3,
QEMU's `virtio-gpu-pci`, qemu-img, setfacl, the RAM folder (`FILIA_ANDROID_VB`, default
`/run/filia-vb`: present, tmpfs, the caller's, mode 0711, ≥ 13 GiB, parents searchable), RAM
(≥ 28 GiB) and the subordinate uid range (> 65001 ids). Exit status 1 on any `FAIL`. Every line
starts with `OK    `, `WARN  ` or `FAIL  ` (other programs may parse them).

## 5. The guest image: bundle (online), install (offline)

On the bundle host:

```sh
crates/filia-sandbox/vm/bundle-image.sh 0.1 /path/to/out
# bundle: /path/to/out/filia-sandbox-vm-0.1.tar
# sha256: <hash>      <- note it, compare it on the analysis host
```

It builds two images from **Arch Linux** packages, pinned to one day of the Arch Linux Archive
(`ARCHIVE_DATE` in the recipes, now 2026/12/16: the same recipe gives the same packages), and
writes one uncompressed tar (≈ 3.2 GB) of eight files:

* `rootfs.ext4`, `vmlinuz`, `initrd`: the **sample image** (`vm/Dockerfile`): the programs people
  open files with (7-Zip, unrar, libarchive/bsdtar, unzip, poppler, ffmpeg, ImageMagick, ExifTool,
  libjpeg-turbo), FILia's eBPF sensor (`crates/filia-sensor`, built in a build stage of the
  recipe: the BPF program with clang, the loader with cargo; no compiler in the image), FILia's
  init (`vm/init`, PID 1 of every VM) and its test programs;
* `sink.ext4`, `sink-vmlinuz`, `sink-initrd`: the **sink image** (`vm/Dockerfile.sink`): only the
  kernel, iproute2, nftables, dnsmasq, python and the sink's scripts; about 0.76 GB;
* `MANIFEST`: version, build date and engine, per image the kernel and the archive date, a hash
  of the recipes, and every package of both images with its version;
* `SHA256SUMS`: of the seven files above.

Every recipe leaves its kernel at `/boot/filia-vmlinuz` and an initramfs at
`/boot/filia-initrd.img` (the contract that lets a Debian recipe replace the Arch one later).
The initramfs is FILia's own (`vm/mkinitcpio-filia.conf`: virtio, ext4, overlay; no udev), and
each image keeps **only the kernel modules it loads** (sample: the boot modules and overlay;
sink: those plus netfilter): a guest that gains root finds nothing else to load. The build
checks that every kept module still resolves. The bundle host needs Docker Hub
(`archlinux:base`) and `archive.archlinux.org`.

(`filia bundle prepare --source . --out DIR` in a clone runs `bundle.sh` for the selection of
`[sandbox] guests` and `watermark`, which calls this recipe, and puts the sub-bundles, with the
models the setup selects, into one `filia-bundle-V.tar` with one hash list; `--sub-bundles DIR`
takes sub-bundles built before; `--kit` puts the bundle, `filia`, the setup and a run script that
does sections 3 and 5 into one `filia-kit-V.tar`, see [USAGE.md](USAGE.md).) Move the file to the analysis host (removable media or a
one-way transfer) and:

```sh
sha256sum filia-bundle-0.1.tar                           # the same hash as prepare printed (.sha256 file)
filia bundle install filia-bundle-0.1.tar                # every part checked against SHA256SUMS first,
# installed 0.1: ~/.local/share/filia/vm/0.1   (read-only; chmod -R u+w before removing it)
#                then the Linux baseline (section 6.1) and, if in the bundle, Android (activated)
filia bundle check                                       # phase 5 ready?
```

A single sub-bundle still installs with `crates/filia-sandbox/vm/install-image.sh` (or the
deprecated `filia sandbox install FILE.tar`). `install-image.sh` refuses a bundle with other member names, checks every hash, never
overwrites an installed version and makes the folder read-only. The hashes are checked again
before each batch of runs.

### 5.1 FILia itself on the analysis host

**Prefer the release binary**: `filia-<version>-x86_64-unknown-linux-musl.tar.gz` from the
[GitHub release](https://github.com/bevisalabs/FILia/releases), checked against its
`SHA256SUMS.txt` on the online machine and copied over with the bundles; or the Arch package
(`packaging/arch/PKGBUILD`, built online). It is one static file, the UI and the rules inside.

**Building from source offline** is the alternative (crates.io is not reachable from the analysis
host). On the online machine, in a checkout with the `detect/` submodule:

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git && cd FILia
packaging/source-bundle.sh ~/out      # ~/out/filia-src-<version>.tar (≈ 400 MB) and .sha256
```

It packs the tracked files of FILia and `detect/`, the committed prebuilt UI
(`ui/dist/index.html`: no Node.js needed), every crate of `Cargo.lock` (`cargo vendor --locked`,
checked against the lock file's hashes) in `vendor/`, and a `.cargo/config.toml` that points cargo
at `vendor/`. On the analysis host:

```sh
sha256sum -c filia-src-<version>.tar.sha256
tar -xf filia-src-<version>.tar && cd filia-src-<version>
cargo build --release --offline --locked                                        # target/release/filia
cargo build --release --offline --locked --no-default-features --features yara  # no downloader at all
```

Toolchain: Rust at least the `rust-version` of `Cargo.toml` (1.95; Arch's `rust` package is
1.100.1 on 22 Dec 2026) and a C toolchain, because Rust links with `cc` and some crates compile C:
`zstd-sys` (zstd), `libsqlite3-sys` (the bundled SQLite of rusqlite), and others through `cc`.
On Arch: `pacman -S --needed rust gcc make pkgconf` (or `base-devel`), installed while the host
is still online or from a local package cache. Tested on 22 Dec 2026: the tarball built in an Arch
container with exactly these packages, no network (`--network none`) and an empty `CARGO_HOME`.

**The sandbox scripts come with the binary** (since 22 Dec 2026): `filia` carries `vm/` and
`android-spike/` and writes them read-only to `~/.local/share/filia/scripts/VERSION-ID` on first
use, compared with its built-in copy before every use (`filia bundle scripts` prints the folder).
With the binary and the bundles the analysis host needs no clone of the source; the whole flow
(setup, install, baseline, check, scan, activate) is in [SANDBOX.md](SANDBOX.md), "The VM
sandbox: engine vm".

## 6. A run

```sh
export VERSION=0.1
crates/filia-sandbox/vm/run-one.sh some.zip bsdtar zip
crates/filia-sandbox/vm/run-one.sh some.tar 7z tar
crates/filia-sandbox/vm/run-one.sh /etc/hostname probe     # guest kernel, no /dev/kvm, only lo
DEBUG=1 KEEP=1 crates/filia-sandbox/vm/run-one.sh x.zip unzip zip   # kernel log on a serial port; keep the work folder
```

Options: `UIDSLOT=n` runs QEMU as host uid *subordinate base + n − 1* (the Rust pool gives each
parallel VM its own slot), `LIMITS=0` drops the systemd scope, `VIEW=usr` shows QEMU all of
`/usr` instead of its own files only, `MACHINE=q35` for comparison, `TRACE=strace` the old trace
instead of the eBPF sensor, `NET=0` no network card (diagnosing only: the network is always on).

One run, outside in:

1. **systemd user scope:** memory capped at guest RAM + 512 MiB with no swap, 64 tasks, one CPU.
2. **One host uid per VM** (`UIDSLOT`): a user namespace maps the subordinate uid range
   (`newuidmap`); in its own mount namespace the image is bind-mounted read-only into the run's
   work folder; then `setpriv` switches to the VM's uid. No two VMs share a host uid, and the
   VM's uid has no access to the caller's home. Its only group is `kvm` (the `kvm` line in
   `/etc/subgid`); without that line it has **no group at all** where `/dev/kvm` is open to
   everyone, and only on a host with `/dev/kvm` 0660 and no line does it keep the caller's
   groups, with a warning (review of 19 Dec 2026: before, a missing line always meant the
   caller's groups, on the test host `docker` and `wheel`).
3. **bubblewrap:** QEMU in new user, mount, pid, ipc, uts, cgroup and network namespaces, no
   capabilities, `no_new_privs`, a new session, killed with the parent. It sees only the QEMU
   binary, its libraries and `/usr/share/qemu`, `/dev/kvm`, the image and the sample
   (read-only) and its own work files.
4. **FILia's seccomp filter** (`seccomp-deny.py`, loaded by bubblewrap): x86_64 only; no
   io_uring (QEMU falls back to epoll); no new namespaces, mounts, bpf, perf, userfaultfd,
   keyrings, kernel modules, kexec, ptrace or cross-process memory access; sockets `AF_UNIX`
   only (no netlink, packet, vsock or `AF_ALG`). Since the review of 19 Dec 2026 also: no Linux
   AIO, `execveat`, `kcmp`, `pidfd_getfd`, `process_madvise`, `modify_ldt`, `vmsplice`,
   page migration, fanotify, `personality`, System V IPC, POSIX message queues, terminal input
   injection, and **no system call newer than the list** (numbers above 462 answer `ENOSYS`: a
   deny list must not allow what did not exist when it was written). `vm/jail-selftest.sh`
   makes 28 such calls inside the jail and compares the errors (half a second, no VM;
   `host-check.sh` runs it).
5. **QEMU's own seccomp filter** (`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`).
6. **A minimal machine:** `microvm` (no PCI, no firmware beyond qboot), no default devices, no
   USB, no display, VT-x hidden; four virtio disks, three virtio consoles and one network card
   that leads only to the sink (section 7).
7. **Inside:** FILia's init mounts the read-only root with an overlay (`nosuid`) whose upper
   layer is the scratch disk (`/tmp` included: there is no tmpfs the program could write unseen),
   copies the sample in from its raw disk, starts the **eBPF sensor** as root, hardens the guest
   kernel (module loading locked, io_uring, unprivileged BPF and perf off, kernel addresses and
   log hidden, kexec off; on the command line: no 32-bit entry, no vsyscall, no slab merging,
   memory cleared on allocation, random kernel stack offsets, an oops or warning is a panic,
   lockdown, signed modules only), then starts the program as uid 1000 **in a mount namespace
   of its own with `pivot_root`** into the overlay (not `chroot`: a chrooted process may not
   create user namespaces, which Chromium's sandbox needs; and init's own files are unmounted
   for the program), in a cgroup of its own (pids capped; what it leaves running is counted as
   `survivors` and killed before the sensor stops), with `/proc` hiding other users' processes
   and the sensor's files masked. Then it writes the extraction folder as tar onto the results
   disk and powers off. Every VM is used once. The image has no set-id program at all (Chromium's
   setuid helper removed: it uses its user-namespace sandbox).

**On the host, around the VM** (made equal to the Android launcher's jail on 19 Dec 2026):

* **Every host program that parses what a run left behind runs in the parser jail**
  (`vm/jail.sh`: bubblewrap `--unshare-all` with the network, `--cap-drop ALL`, FILia's seccomp
  filter, `/usr` read-only, an empty `/tmp`, inputs bound read-only and each output file bound
  on its own, never a folder the host later trusts): `tar` on the results disk, the three
  reports (`trace-report.sh`, `scratch-report.sh`, `net-report.sh` re-run themselves in it, so
  their awk, sed, Python and tcpdump/debugfs never see guest data with the caller's rights),
  the cut of the shared sink's logs and capture (`pcap-slice.py`, section 7.1) and
  `scheduler.py`'s `file` call on the sample. A report that fails in the jail adds
  `trace-incomplete`, `scratch-unreadable` or `net-unreadable` (never removed by a baseline).
  Left on the host on purpose: `grep`/`sed`/`tr`/`head` with fixed patterns on the control
  console (whether the run was complete) and on the sink's ready lines. They interpret nothing,
  only numbers and `[a-z]` words go on, and everything shown is escaped.
* **Everything a run or a sink wrote is escaped before it reaches the terminal** (`cat -v`, rule
  10), error paths included (QEMU's messages, a sink that did not come up); so are sample file
  names (`run-one.sh`'s error, `scheduler.py`'s status line) and the names of the baseline's
  files (made in a VM).
* **Files:** templates (the image, the baseline) are the caller's and read-only, without ACLs.
  The run folder is `0700`; only the run's VM uids may pass through it (ACL `--x`), the sample
  copy and the models disk are `0400` plus read for the run's VM uid, the VM's own files belong
  to its uid during the run, the filter is the caller's alone (`umask 077` in the scripts).
  The own sink's `net/` and `sock/` follow the same rule. The sockets a sink's QEMU creates are
  `0700` (its uid) and granted by ACL: the control socket to the caller, a slot's socket to the
  one run that uses it.
* **Templates** (`vmlib.sh check_templates`, the Linux image and the Android templates): on
  every start the files named in `SHA256SUMS` and their folder must be the caller's and not
  writable by anyone else (also with `FILIA_IMG_CHECKED=1`, which before checked nothing). The
  hashes are computed in parallel and, after a successful check, skipped while a stamp of every
  file's size, times, inode, owner and mode in `~/.local/state/filia/checked` still matches
  (`FILIA_IMG_RECHECK=1` hashes anyway). `sink-pool.sh start`: 18.1 s before, 2.3 s from the
  second start on.
* **ACLs on sockets a VM uid made** go through `vmlib.sh sock_acl`: the path is opened without
  following links, must be a socket, and the ACL is set on that inode (`setfacl` alone follows a
  link that a taken-over sink could put in its socket folder).
* **Lifetime:** the VM chains run in the background and are waited for, so Ctrl-C, a closed
  terminal or `TERM` (the scheduler) stop the sample VM and an own sink at once and remove the
  run folder; if `run-one.sh` is killed outright, each VM's `timeout` gets `TERM` from the
  kernel (`setpriv --pdeathsig`) and bubblewrap's `--die-with-parent` ends QEMU. Before, Ctrl-C
  was ignored until the VM ended, and a killed script left its VMs running up to the time
  limit. Only the shared sink is detached on purpose (`sink-pool.sh stop` ends it).

| Disk / channel | Direction | Content |
|---|---|---|
| vda | read-only | root file system |
| vdb | read-only | the sample, raw bytes (length on the kernel command line) |
| vdc | written by the guest | scratch: the overlay's upper layer, i.e. the **end state** of every file the run left changed anywhere (a file made and deleted again leaves no entry; the sensor sees that) |
| vdd | written by the guest | results: the extraction folder as a tar stream |
| hvc0 | guest → host | control lines `FILIA:` from init and kernel messages (root only) |
| hvc1 | guest → host | the sensor's events (root only) |
| hvc2 | guest → host | the program's own output |

The host never mounts a disk the guest wrote. Control and sensor lines come on channels the
program's uid cannot write to, so the program cannot fake the end of its run or forge the trace
**without first gaining root in the guest**.

**Trust model** (independent review, 18 Dec 2026). Trusted, because written outside the guest:
the capture written by the sample's own QEMU, and the scratch disk's end state. From inside the
guest, and so forgeable by a sample that compromised the guest kernel: the sensor's events,
heartbeat, sequence numbers and end line, the `FILIA:` control lines and the per-viewer
`FILIA-TOOL` lines. Their integrity checks detect accidents and unprivileged interference, not
a compromised guest kernel. A failed kernel exploit usually oopses: with `oops=panic` that ends
the run incomplete with a `guest-kernel-fault` item, never as clean. An incomplete run, an
unreadable scratch disk or a broken trace is never shown as clean.

### 6.1 What a run reports, and the baseline

After the VM is gone, three reports turn the run into **items** (one line each, paths
normalised: `/proc/<pid>`, numbers and random names become `#`), and the baseline removes what
the program always does:

| Report | Reads | Items |
|---|---|---|
| `trace-report.sh` | the sensor's events (`crates/filia-sensor`, root in the guest: the program's uid cannot stop or forge it, and `/proc` hides it; repeated read-only opens of the same path by the same process are reported once, the repeats counted) | `exec`, `net-connect`/`net-socket`/`net-sendto`, `call` (ptrace, unshare, setns, mount, bpf, memfd_create, module loading, io_uring, userfaultfd, perf, keyrings, setuid family, capset, prctl), `crash signal-N`, `exec-memory` (anonymous executable memory), `link`, `rename`, `unlink`, `setid`, `open-write` outside the extraction folder, `open-sensitive` (`/etc/shadow`, `.ssh`, `/proc/*/mem`, …) |
| `scratch-report.sh` | the scratch disk's `upper/`, with `debugfs` in user space (read-only "catastrophic" mode) in bubblewrap with the seccomp filter | `fs-write` anywhere outside the extraction folder, `fs-delete` (overlay whiteouts), `fs-link PATH -> TARGET`, `fs-canary` (`.bashrc`, `.profile`, `.ssh/`, autostart, `.local/bin`, Desktop, Windows Startup), `fs-home`, `fs-tmp`, `fs-opaque` |
| `net-report.sh` | both captures and the sink's logs (section 7) | `net-dns`, `net-tcp`, `net-udp`, `net-arp`, `net-icmp`, `net-ip6` |

**The sensor** (`crates/filia-sensor`): a BPF program in C (`bpf/sensor.bpf.c`) and a loader in
Rust (aya, MIT/Apache-2.0; no `unsafe`). The BPF program attaches to the generic system-call
tracepoints (`raw_syscalls`) and to exec, fork, exit and signal delivery; it follows the
processes that start as the program's uid and everything forked from them, also after a change
of uid. For each reported system call it records the entry (arguments; paths read from the
caller's memory) and the exit (the **return value**, so a refused attempt is told apart from a
done one; paths read again there if the page was not in memory at entry). Paths up to 256 bytes;
every byte that is not plain printable ASCII is escaped as `\xNN`, so one event is one line.
Kernel-version differences (the fork tracepoint's layout) are read from tracefs at start.
Compared with strace (`TRACE=strace`) it leaves no `TracerPid` and no failing
`ptrace(TRACEME)`, cannot be stopped or forged by the program's uid, does not change the
program's behaviour (setuid, timing), and sees every process, not only a ptrace tree. It is not
perfectly hidden: a determined sample can infer it (timing, the BPF programs loaded), and with
root in the guest it can stop it (which the checks below then show, unless the kernel itself is
compromised).

The sensor's **integrity** is checked too: it must say "ready" before the program starts and
"end" after it, its lines are numbered without gaps, and it sends a heartbeat every second. The
kernel side numbers every event before writing it and counts what the ring buffer had no room
for and the strings it could not read; the end line carries those counts. A missing start, end
or heartbeat, or a gap, is "monitor tampered"; events missing, lost or unreadable in the kernel
make the trace "incomplete" (both FM-108 `no-trace`), and both are items no baseline removes:
the program's uid cannot silence the sensor unnoticed, and a lost event is never silent.

**Three classes of items.** (1) Never removed by a baseline, whatever was seen on harmless
files: incomplete runs or traces, programs that did not start, a guest kernel fault, an
unreadable scratch disk, privilege gained, canaries, set-id or root-owned files, odd names,
sensitive opens (`/etc/shadow`, `.ssh`, the sensor's files), real crashes, module loading and
kexec, exec from writable folders. (2) Attributed to the process: calls a sandboxed program
makes for itself (Chromium: namespaces, chroot, seccomp, ptrace by its crash handler, `exec
/proc/self/exe`, reading `/proc/self/maps`) carry the process name (`call unshare by
chromium`), so the baseline allows them for that program and never for another. (3) Everything
else, compared with the baseline. Paths are normalised by known patterns only (pids, UUIDs,
hex strings, random temp names in temp and cache folders; names programs make up by a fixed
pattern of their own: the viewers' link `filia-open.XXXXXX`, Chromium's and Firefox's downloads,
gwenview's socket, the number in `/proc/self/fd/N`; the number of a pool thread: `made_up` and
`thread` in `trace-report.sh`, the first also in `scratch-report.sh`), never inside canaries. The
folder, the fixed part and the extension stay: a `.desktop` file in `Downloads` is never a
download of the photo that was opened. A change of these rules needs a new baseline
(`filia bundle baseline`).

**Baseline** (`baseline.sh`, once per installed image, on the analysis host, offline): a VM with
the test program `mkbenign` makes harmless files with the image's own programs (video: mp4, mkv,
webm, avi; audio: mp3, wav, flac, ogg; images: jpg, png, gif, webp, tiff, bmp, avif, heic, jxl; a
PDF; tar, zip, 7z, tar.gz of them; since 2 Jan 2027 also files of an ordinary size: 30 s of 720p
video with sound as mp4, mkv, webm, avi, a 6-megapixel jpg, png, heic, and 8 pages of PDF with
text and a photo, because viewers do more on them than on a 1 s clip), then every program FILia
uses for a type opens every file of that type twice (a run that did not finish is repeated once). The union of their items per program and type is the baseline
(`~/.local/share/filia/vm/VERSION.baseline/TOOL-TYPE.items`); real harmless files (the
evaluation corpus) added to its `samples/` make it better. A run then prints only what is new:

```
== new this time: 0 (and 9 that open always shows on a jpg file)          <- a harmless JPEG
== new this time: 2 (and 4 that bsdtar always shows on a tar file)        <- the hostile tar
  link cfg -> /home/sandbox
  link up -> ../../../etc/passwd
```

Test programs in the image (not analysis tools): `netprobe` (phones home, sweeps SMB),
`fsprobe` (changes a canary, deletes `.profile`, writes `/tmp`, links to `/etc/shadow`, tries
cron and `/etc/shadow`), `mkbenign` (the baseline's files). `fsprobe` is seen completely by
both the sensor and the scratch disk.

### 6.2 Scripts: environment, paths, uid slots and exit codes

The one place for what the scripts of `vm/` and `android-spike/` share (22 Dec 2026). `filia`
(`[sandbox] engine = "vm"`, ARCHITECTURE 6.7) drives them with exactly these names; it clears
every other variable, so the diagnostic switches below never reach a run started by `filia`.
The scripts come with the binary: `filia bundle scripts` prints their folder
(`~/.local/share/filia/scripts/VERSION-ID`, read-only, compared with the built-in copy before
every use).

| Variable | Used by | Meaning, default |
|---|---|---|
| `VERSION`, `IMG` | `vmlib.sh` (run-one, sink-pool, baseline) | the installed Linux image: `IMG` = `${XDG_DATA_HOME:-~/.local/share}/filia/vm/$VERSION`, `VERSION` default `dev`; `filia` sets `IMG` |
| `TMPDIR` | all | work folders (run folders, sink pools); a real disk, not a tmpfs (section 1) |
| `FILIA_SINK_DIR` | run-one, sink-pool, android-run | a sink pool's folder: `$TMPDIR/filia-sink-$USER` for Linux runs; Android runs `$TMPDIR/filia-sink-android-UID` (`filia`) or a `mktemp` folder (activation, relearning) |
| `SINK_UIDSLOT` | sink-pool | the sink's uid slot: 65000 (Linux runs), 65001 (Android runs) |
| `UIDSLOT` | run-one | the sample VM's uid slot (below); `SINK=own` gives its own sink slot + 32768 |
| `SLOT`, `HSLOT` | own-qemu (android-run) | the phone's uid slot (40) and its helpers' (SLOT + 1000) |
| `FILIA_ANDROID` | own-qemu, android-run, android-relearn | an installed Android sub-bundle (`~/.local/share/filia/android/V`) |
| `FILIA_ANDROID_VB` | install-android, android-env, own-qemu, `filia` | the RAM folder, default `/run/filia-vb` (made at boot by `setup-analysis-host.sh --android`); the templates: `VB` = `$FILIA_ANDROID_VB/android-V` with `FILIA_ANDROID`, else `$FILIA_ANDROID_VB/spike` (was `/dev/shm/filia-vb`) |
| `SINK_VERSION` | install-android, android-relearn | the Linux sub-bundle whose sink the phone uses (default the newest installed) |
| `BASELINE` | run-one, baseline | the Linux baseline, default `$IMG.baseline` |
| `RENEW`, `RELEARN` | install-android | `RENEW=1`: a new snapshot even if the kept one fits; `RELEARN=0`: no baselines now |
| `ANDROID_BASELINE`, `ANDROID_SAMPLES` | android-run, android-relearn, install-android | `~/.local/share/filia/android-baseline`, `~/.local/share/filia/android-samples` |
| `RESULT_DIR` | run-one | the run's result for programs: `items`, `new`, `status` (`filia` reads them) |
| (OUT argument) | android-run | the same for a phone run: `items`, `new`, `missing`, `background`, `status` |
| `TIMEOUT`, `MEM` | run-one, stego-batch | the guest's time limit (300 s; 900 for `watermark` and `audio`; 1800 for `steganalysis`; `filia scan` never gives an analysis less), memory (1024 MiB; 2048 for `audio`; 2560 for `open`, `watermark`, `steganalysis`). `audio` analyses an audio file, or every audio stream of a video (taken out with ffmpeg in the VM by `audio-one`, at most 600 s and 16 streams); its checked report is `RESULT_DIR/analysis.json` (`audio-report.py`), like those of `watermark` and `steganalysis` |
| `CPUS` | run-one, stego-batch | the sample VM's vCPUs, 1–16 (default 1; `stego-batch.sh` 2); the run scope's CPU cap is *n* × 100 %; the sink keeps 1 |
| `MODELS`, `WMTYPES`, `STEGO_JSON` | run-one, stego-batch | the installed models folder (`~/.local/share/filia/models`) for the tools `watermark` and `steganalysis`; only these detector types; the checked steganalysis record (`stego-report.py`) |
| `JOBS`, `MODE` | stego-batch | files at the same time (1); `container` for development only (default `vm`) |
| `FILIA_IMG_CHECKED`, `FILIA_IMG_RECHECK` | vmlib (all) | skip / force the templates' hashing (the ownership check always runs) |
| `LIMITS=0`, `NET=0`, `VIEW=usr`, `TRACE=strace`, `HARDEN`, `DBG_INIT`, `DEBUG`, `KEEP` | run-one, vmlib | **diagnosing only**, weaken or change a run; `filia` never passes them |

**Paths** (all the caller's; templates read-only): `~/.local/share/filia/vm/V` (Linux image),
`vm/V.baseline` (its baseline), `android/V` (Android sub-bundle), `android/V.snapshot` (the phone's
snapshot kept over a reboot: `KEY`, `snap/`), `android-baseline/SNAPSHOT/TYPE` (and `INFO`: complete),
`android-samples/` (the researcher's benign files), `scripts/VERSION-ID` (the scripts of a
`filia` binary), `models/`; `~/.local/state/filia/checked` (template stamps);
`/run/filia-vb/android-V` (templates and snapshot in RAM); `$TMPDIR/filia-batch.*` (a `filia` batch), `$TMPDIR/filia-vm.*` (a run of `run-one.sh`),
`$TMPDIR/filia-sink-*` (sink pools); next to a `.filia` result: `RESULT.lock` (a rescan or the
phone's phase), `RESULT.android.pid` and `RESULT.android.log` (the phone's background worker).

**The phone in a scan** (owner, 2 Jan 2027: every file, by default, in the background; the
decision and its lifecycle: [ARCHITECTURE.md](ARCHITECTURE.md) section 0.2 *Android in a scan*).
`filia scan` runs the Linux VMs and the analyses first and writes its result; then a worker
(`filia scan --resume RESULT --android-worker`, its own process group) runs `android-run.sh`
one file at a time, the files with findings first, and adds each file's findings to the result
in place. The worker is an ordinary `filia` process of the FILia user: the same environment,
uid slots (Android slot 40, helpers 1040, sink 65001), scopes and `setpriv --pdeathsig` as a run
in the foreground, so it needs no rights of its own, and its VM ends with it. It lives as long as
the user's processes do: after logout only with `loginctl enable-linger USER` (or run the scan
from a systemd service or timer, or with `--wait-android`); after a reboot the RAM folder is
gone, the next scan or `filia scan --resume RESULT` activates the phone again and goes on with
the pending files. `[sandbox] android_max_time` is its budget (0 = none); `max_time` covers the
rest. `filia scan --status|--wait|--stop RESULT` follow, wait for and stop it
([USAGE.md](USAGE.md#sandbox-phase-5-optional-after-the-static-scan)).

**Uid slots** (slot *n* is host uid subordinate base + *n* − 1; the range must hold 65536):

| Slots | Who |
|---|---|
| 10–99 | Android VMs (`own-qemu.sh SLOT`, default and `filia`: 40); 99: `baseline.sh`'s `mkbenign` |
| 100–999 | `baseline.sh`'s runs (100 + 2*n*, wrapping) |
| 1010–1099 | Android helpers (`HSLOT` = SLOT + 1000) |
| 2000–2999 | `stego-batch.sh` (`UIDSLOT=2000`: slots 2000 … 2000+JOBS−1, each held by a lock in `$TMPDIR/filia-stego-slots-UID` while a run uses it) and single `run-one.sh` runs started by hand |
| 3000–31999 | Linux sample VMs of `filia` and `scheduler.py` (`--slot-base 3000`, checked) |
| *s* + 32768 | the own sink of a Linux run in slot *s* |
| 65000 | the shared sink of Linux runs |
| 65001 | the sink of Android runs (activation, relearning, `filia`) |

Fixed on 22 Dec 2026: the Android activation and relearning started their sink in slot 65000,
the same host uid as a running Linux sink; `baseline.sh` wrapped its slots at 60000, into the
own-sink and Linux ranges (now 100–999, clear of the Android helpers); the phone's templates defaulted to `/dev/shm/filia-vb` in
`own-qemu.sh`, `android-run.sh` and `vb-prepare.sh` but to `/run/filia-vb` everywhere else.

**Exit codes:**

| Script | 0 | 1 | 2 | other |
|---|---|---|---|---|
| `run-one.sh` | the run happened (what it found is in the report and `RESULT_DIR`, even an incomplete run) | the infrastructure failed (sink did not come up, slot did not reset) | usage or setup (TOOL/TYPE, no image, template check, no VM uid for `/dev/kvm`) | 129, 130, 143: ended by HUP, INT, TERM |
| `android-run.sh` | no deviation | the phone did not start or run | usage or setup | 3: something deviates, or no baseline |
| `sink-pool.sh` | done; `status`: running | the sink did not come up; `status`: not running | usage or setup | |
| `install-image.sh`, `install-android.sh` | installed (and activated) | bad contents or hashes, already installed, not activated (CPU, RAM folder, phone not online) | a name that is not a bundle's | |
| `stego-batch.sh` | summary written (failed files are listed in it, `runs/N.log`) | | usage or setup (folder, `JOBS`, `UIDSLOT`, no M6 model installed) | |
| `baseline.sh`, `android-baseline.sh`, `android-relearn.sh` | done (single failed runs are reported, not fatal) | | usage or setup | |
| `host-check.sh` | no `FAIL` | a `FAIL` | | |
| `setup-analysis-host.sh` | done (dry run or applied) | | usage, `--apply` without root | |
| `bundle.sh` and the recipes | bundle written | a step failed | usage | |

### 6.3 Warm-up: runs restored from a snapshot taken at the analyser's start

Since 2 Jan 2027, the Linux runs are **restored from a snapshot instead of booted**
(`[performance] sandbox_warmup = true`, the default).

**When ("analyser start").** FILia warms up at the start of every sandbox batch: each phase 5 of
a `filia scan`, each scan of `filia scan --serve`, each `filia sandbox`. For each guest memory
size the batch needs (1024 MiB for archives, 2048 for audio, 2560 for `open`), `vm/warmup.sh`
does three things:

1. boots one sample VM as far as init gets without a file;
2. lets it say `FILIA:warm`;
3. pauses it and saves its RAM (mapped-ram, ~150–180 MiB used) into the batch's own work folder
   (0700, removed at the end of the batch).

With `sandbox_warmup_every = N`, a new warm-up is taken after N runs of one size; the runs keep
using the last one until the new one is ready. A snapshot is never shipped, never kept past its
batch and never shared between hosts, so nothing in it is known before the analyser starts.

**Each run** gets a fresh jailed QEMU, fresh sample, scratch and results disks and a fresh params
disk. The params disk (read-only, written by the host) carries:

* the run's settings, instead of the kernel command line;
* the current time;
* 32 bytes of the host's entropy.

run-one.sh restores the RAM and lets the VM run. init then reads the params disk, sets the clock,
writes the entropy and **forces the kernel's random generator to reseed** (`RNDRESEEDCRNG`: the
pool with those bytes and the CPU's RDRAND/RDSEED). It drops every block it had cached of the
empty warm-up disks, and goes on as a booted run does. The VM is used once and discarded.

microvm has no VM generation id device (its ACPI tables have none; tested), so the reseed is
explicit. QEMU's self-announcement after a restore is limited to one round at once, while the
card is still down. With the default rounds the guest sent a gratuitous ARP that no booted VM
sends. (`announce-rounds 0` made QEMU 11.2 crash at the guest's power-off, exit 139.)

**The same in every run of one warm-up:**

* the guest kernel's address layout (KASLR);
* its early heap and stack layout;
* whatever init did before `warm` (the mounts of /proc, /sys, /dev).

An exploit tuned on one run fits the other runs of that warm-up. It cannot carry anything from
one run to the next: nothing a run writes survives it.

**No longer done in a run:** the guest kernel does not parse the sample disk's partition table.
It scanned only the empty warm-up disk.

**Boots as before:**

* `watermark` and `steganalysis` (the models disk is not in the warm-up's device set);
* `MACHINE=q35`, `NET=0`, `DEBUG`, `TRACE=strace`, `DBG_INIT` and an own `HARDEN`;
* samples over 64 GiB (the warm-up's sample disk has a fixed size);
* any run whose restore fails (run-one.sh then boots it; `start cold-after-failed-restore` in
  its status).

Each run's status says `start warm` or `start cold`.

**Measured** on nagini-arch (nested, loaded; 5 interleaved pairs of a bsdtar run on a small
zip, same items):

| | cold boot | restored |
|---|---:|---:|
| QEMU wall, median | 3.99 s | 3.39 s |
| whole run-one.sh, median | 7.52 s | 7.28 s |

In `open` runs of a JPEG (3 pairs: 49.3 vs 44.4 s median), the items were identical between a
warm and a cold run whenever Chromium did the same. A warm-up itself takes 2.6–3.8 s (boot) plus
1.7–2.2 s (snapshot).

The restore is bound by loading the RAM file into the guest (1.4 s of the 1.8 s on this host,
the VM's scope capped at one CPU). Mapping the snapshot's RAM file copy-on-write instead
(`memory-backend-file,share=off,readonly=on`, `x-ignore-shared`) restored in 0.46–0.57 s in a
test. It was not adopted: the VMs of one warm-up would then share read-only physical pages while
they run, a cross-VM side channel the copy avoids.

**Android:** `[performance] sandbox_phone_snapshot = "new"` (the default) takes a new phone
snapshot at every activation. For the phone, "analyser start" is the activation: after each
reboot, or `filia bundle activate`. No phone snapshot is reused across analyser starts or kept
on disk. The baselines no longer belong to one snapshot but to what makes the phone behave: the
image, the RAM folder, the machine, QEMU, the CPU and its flags (`VB/BASEID`). A new snapshot
does not mean learning them again; baselines learned under the old id are taken over once.
`"kept"` is the behaviour of PR #66: the snapshot kept on disk comes back after a reboot.

## 7. Network runs: a sink VM, both ends of the wire

**The network is always on** (owner, 17 Dec 2026): every sample VM gets one network card, so
any traffic is recorded. It leads to nothing but a **sink**: a VM that
pretends to be the whole internet and the local network. Every attempt to reach out, look up a
name or scan the network shows what it wants, and is recorded on both ends of the wire by QEMU,
outside both guests. Nothing reaches the host's network stack.

```
 sample VM (10.0.2.15) ─ virtio-net ─ QEMU ══ Unix socket ══ QEMU ─ virtio-net ─ sink (10.0.2.1, one namespace per slot)
          sample.pcap (written by the sample's QEMU) ┘           └ slotN.pcap (written by the sink's QEMU)
```

* **The wire:** QEMU `-netdev stream` over a Unix socket: no tap device, no bridge, no host
  interface; every QEMU stays in an empty network namespace, and FILia's seccomp filter allows
  it `AF_UNIX` sockets only. Userspace virtio-net, no vhost.
* **The sink** (`vm/sink`, `vm/catchall.py`, its own small image), jailed exactly like a sample
  VM under its own host uid. Each **slot** is one network card in **its own network namespace**
  inside the sink, with its own routes, nftables, dnsmasq and catch-all; there is no forwarding
  between slots, so samples never reach each other. In each slot:
  * every IPv4 address is the sink's (AnyIP) except the sample's: ARP is answered for every
    address in 10.0.2.0/24, and connections to any internet address land on it;
  * dnsmasq answers every name with 10.0.2.1 and logs the query, also queries sent to any
    other server: UDP and TCP port 53 to any address are redirected to it (18 Dec 2026), so
    hard-coded resolvers such as 8.8.8.8 are caught;
  * extra sample addresses per slot (`SINK_SAMPLE_IPS`, kernel argument `filia.sample_ips`):
    for a guest whose address is not 10.0.2.15, e.g. an Android guest's mobile link
    (192.168.144.2/30, gateway .1, DNS 8.8.8.8 from the carrier); the sink is then its gateway;
  * every TCP connection, any address and port, is redirected (nftables) to a catch-all that
    logs the original target and the first 4 KiB, and answers HTTP with an empty 200;
  * UDP other than DNS, ICMP and IPv6 are seen in the captures.

  Every log line carries slot and run; a heartbeat every 2 s shows the sink is alive.
* **The report** (`net-report.sh`, after the run): DNS names (wire and sink log), TCP connection
  attempts, ARP requests, UDP, ICMP, IPv6 beyond the kernel's own link-local discovery, what the
  sink received (target and first bytes, escaped), and a verdict: network used, IPv6 used,
  scans (TCP to ≥ 5 hosts or ≥ 10 ports, ARP for ≥ 3 local addresses besides the gateway), and
  whether the two ends of the wire differ. The whole report runs in the parser jail (section 6),
  `tcpdump -r` included (the Rust version reads pcap itself). A capture it cannot read (no
  `tcpdump` on the host, a damaged file) is said in the verdict (`UNREAD: … the network was NOT
  inspected`) and gives the item `net-unreadable`, which no baseline removes; before 19 Dec 2026
  the report then stopped silently after its header and the run looked as if it had no network
  traffic.

### 7.1 Shared sink (default when running) or a sink per run

```sh
crates/filia-sandbox/vm/sink-pool.sh start 4        # one long-running sink with 4 slots (≈ 3 s)
crates/filia-sandbox/vm/run-one.sh some.pdf open pdf            # uses it: SINK=shared
SINK=own crates/filia-sandbox/vm/run-one.sh some.pdf open pdf   # a sink VM of its own
crates/filia-sandbox/vm/sink-pool.sh status | maintain | stop
```

| | `SINK=shared` (sink-pool.sh) | `SINK=own` |
|---|---|---|
| What | one jailed sink VM, `SLOTS` cards, long-running | a sink VM per run, used once |
| Per run | lock a free slot; the host sends `reset SLOT RUN` on a console only it writes to; the sink deletes the slot's namespace and builds it anew (fresh network stack, fresh services) and confirms | boot it, wait until it answers |
| Sink side of the run | its log lines with slot and run; its capture cut to the run's time window (`pcap-slice.py`), both in the parser jail: the pool's files read-only, only the run's three output files writable | its own logs and capture |
| Isolation | samples in separate namespaces of one VM; a sample that takes over the sink can affect the answers later runs get until the sink is recycled | nothing shared |

**Why sharing is acceptable** (owner's decision, 17 Dec 2026, weighed here):

| Risk | Answer |
|---|---|
| A sample takes over the sink (its kernel network stack, dnsmasq, the catch-all) and falsifies later runs | The verdict of a run comes from the capture **written by that run's own sample QEMU**, outside both guests; the sink only answers and adds detail. A taken-over sink can lie in its log or answer differently; it cannot erase what a sample sent. If the two ends differ, the run says so and the sink is retired. |
| The taken-over sink attacks the sample VMs of later runs through its answers | Every sample VM is single-use and reaches nothing else; the worst case is a changed verdict for later files, bounded by the recycling below. |
| Samples reach each other | Each slot is its own card and namespace; no forwarding. Checked: 4 parallel runs each saw only their own traffic. |
| State left from an earlier run (DNS cache, connections) | The slot's namespace and services are rebuilt before every run. |

**Recycling** (`sink-pool.sh maintain`, called before every network run): a new sink after
`SINK_MAX_RUNS` runs (500) or `SINK_MAX_AGE` seconds (3600), and as soon as a run flags an
anomaly (the two captures differ, a slot does not reset). Runs hold `$POOL.lock` shared for
their whole run (a lock beside the pool's folder, so it survives the recycling); `maintain`
recycles only when it gets it exclusively. Under constant load it never would: the pool then
**drains** (no new runs on it; they take a sink of their own) until the runs in progress end,
and the next `maintain` recycles it. A sink that died or reached its hard limit is started anew
by the next run. Every process the pool starts closes the lock descriptors first (a sink that
inherited the exclusive lock would block every run). A new
sink takes about 3 s. The pool's folder is `${TMPDIR:-/tmp}/filia-sink-$USER`, not
`/run/user`, which the sink's own uid cannot reach. It and its `io/` and `sock/` are `0711`
(the sink's uid and every run's sample uid pass through them); every file in them is protected
on its own: the pool's state files and the filter are the caller's `0600`/`0400`, the io files
belong to the sink's uid (`0600`, read for the caller by ACL), the sockets are `0700` with ACLs.

### 7.2 Results on the test host

| Run | What the report shows |
|---|---|
| `netprobe` | DNS `c2.evil-tracker.example` (wire and sink log); HTTP `GET /beacon?id=42` with its Host header and the 200 answer; the bytes sent to 8.8.8.8:443; SYN and ARP for all 11 hosts of the 445 sweep; UDP to 1.2.3.4:123; verdict NETWORK, SCAN (tcp to 13 hosts), SCAN (arp for 11 addresses); the same frames on both ends |
| same, 4 in parallel on a shared sink with 4 slots, each sample its own host uid | each report exactly its own: 3 DNS queries, 13 connections, both ends equal |
| `ok.zip` with bsdtar | "no network traffic (only the guest kernel's link-local discovery)" |
| recycling | due by runs or age: a new sink in ≈ 3 s; with a slot in use: "later"; a false wire mismatch (a bug, since fixed) retired the sink as designed |

Per file, whole script, `ok.zip` with bsdtar, each sample its own host uid:

| | one at a time | 4 in parallel |
|---|---|---|
| no network | 2.69 s | |
| `NET=1`, shared sink | **3.95 s** | **0.94 s** |
| `NET=1`, sink per run | 5.29 s | 1.23 s |

Found on the way: the kernel merges the local and main routing tables while there are no policy
rules, so AnyIP must be built from prefixes (`local 0.0.0.0/0`, `local 10.0.2.0/24`, a /32 back
to the sample), not with a `throw` route; MLD reports come behind a hop-by-hop header, so the
kernel's IPv6 housekeeping is recognised by address, not by `icmp6`; the minimal init has to
create `/dev/stdin`, `/dev/fd` and friends (nft reads rules from stdin, and so may programs); a
QEMU stream server accepts the next sample after the previous one disconnected; resolving the
64 libraries of QEMU's view one `readlink` at a time cost 0.4 s per script start.

## 8. Measurements

First test host: a VM (nested KVM) on a Xeon E5-2630 (Sandy Bridge, 2012), 10 vCPUs, 31 GB;
QEMU 11.1.4, guest kernel Ubuntu 6.8.0-155 (the first image; Arch since 18 Dec 2026, below),
1 vCPU and 1 GiB per guest; a small zip opened by
bsdtar, everything included (disks made, QEMU started, boot, run, results, teardown). Nested
numbers: relative only, bare metal will be faster.

| Machine | Guest boot to init | Per file, one at a time | 4 parallel | 8 parallel | 10 parallel |
|---|---|---|---|---|---|
| q35 (PCI, SeaBIOS) | 5.3 s | 7.07 s | | | |
| **microvm** (`pit=off,pic=off`) | **0.9 s** | **2.34 s** | 0.53 s | **0.29 s** | 0.25 s |
| **microvm, fully hardened** (scope, own host uid per VM, both seccomp filters, narrowed view) | 1.2 s | **3.01 s** | | **0.38 s** | 0.27 s |
| for comparison: Docker/runc container (build machine, SANDBOX.md) | – | 0.43 s | 0.21 s | | |

**Arch guests** (kernel 7.3.8 with FILia's initramfs), everything on: hardening, own host uid
per VM, network against the shared sink, the three reports and the baseline comparison; a small
zip opened by bsdtar:

| Trace | Guest boot to init | Per file, one at a time | 4 parallel |
|---|---|---|---|
| eBPF sensor, first version (bpftrace, compiles in the guest: ≈ 3 s) | 1.15 s | 7.70 s | 1.98 s |
| `TRACE=strace` | 1.15 s | 4.28 s | |
| **eBPF sensor `filia-sensor`** (aya; ready 0.11 s after start) | 1.05 s | **4.98 s** | **1.15 s** |
| the same after the review's hardening (guest kernel, jail, reports) | 1.1–1.5 s | ≈ 3.5–5 s (archives), 25–40 s (`open`: every viewer, browsers) | see the load distribution report |

The baseline (30 harmless files, 70 runs, 4 at a time) takes about 12 minutes on the
nested test host (19 files and 48 runs: 2 minutes on the first one). With
`filia-sensor` instead of bpftrace the sample image shrank from 2.37 GB to 1.59 GB (no LLVM), the
VM of an `fsprobe` run from 6.2 s to 2.9 s, and refused attempts are told apart
(`open-write /etc/cron.d/evil (refused)`); a non-blocking connect under way (EINPROGRESS) is not
a refusal.

Findings on the way:

* The hardening costs about 0.7 s per run one at a time (systemd scope, user namespace, filter
  generation) and little in parallel; the filter can be generated once per batch.
* A running hardened QEMU, seen from outside: host uid of its own (100008 for slot 9), no
  capabilities, `NoNewPrivs`, two seccomp filters, no io_uring handle, memory 1.5 GiB with no
  swap, 64 tasks, one CPU; its root holds only `dev lib lib64 proc tmp usr vm`, and listing
  `/usr/bin` is refused. It still carries the caller's supplementary groups (only own and
  subordinate ids can be mapped, so `kvm` cannot be kept alone): run FILia as a user that is in
  group `kvm` only.
* A session started before the user joined group `kvm` (a terminal multiplexer server started
  earlier, for example) cannot open `/dev/kvm`; `host-check.sh` says so. `newgrp kvm` is no way
  out: it makes `kvm` the primary group, which `newuidmap` refuses.

* `microvm` must keep its option ROMs (`x-option-roms=off` stops `-kernel` from loading);
  `pit=off,pic=off` works with the Ubuntu kernel.
* Hashing the 0.9 GB root image costs about 5 s; it is checked once per batch, not per run.
* The Ubuntu 6.8 kernel has everything built in that the boot needs (virtio-mmio, virtio-blk,
  ext4, overlayfs, virtio console): no initramfs.
* Arch: `modprobe --show-depends A B C` resolves only A (the rest are module parameters); the
  module list needs `-a`. modprobe prints `/lib/modules/…`, `find` sees `/usr/lib/modules/…`:
  the keep list is normalised, and the build checks that every kept module resolves.
* The review's hardening, found on the way: `chroot` blocks user namespaces (Chromium aborted;
  now `pivot_root`); `nosuid` with a setuid helper in the image breaks its program (all set-id
  bits removed); a missing `/etc/localtime` made Chromium flood the sensor (now in the image,
  and repeated opens are de-duplicated in the kernel); `init_on_free=1` stretches the boot under
  load and keeps all guest RAM resident (dropped; `init_on_alloc=1` kept: a single-use VM is
  discarded, so clearing on free buys little); a recycling sink pool could vanish under runs
  that had not locked a slot yet (runs now hold `$POOL.lock` shared, `maintain` needs it
  exclusive).
* Load distribution (`vm/scheduler.py`, prototype, and the report
  [Sandbox load distribution](research/Sandbox%20load%20distribution.md)): the costs per run are the viewers run one after another inside
  `open`, the guest boot, a sink per run (the shared sink is ≈ 30 % faster) and the host-side
  reports; a scheduler that runs cheap jobs and small files first had all archive results 5.6×
  sooner than fixed parallelism at the same total time. Rule of thumb for parallel runs:
  min((threads − 1), (RAM − 3 GB) / (3 GB per `open` job, 1.5 GB per archive job)).
* Arch: bpftrace needs a writable temporary folder (`TMPDIR=/run`) and `tracefs` mounted;
  `pacman -Scc --noconfirm` keeps the cache (its question defaults to "no"), so the recipes
  delete `/var/cache/pacman/pkg` themselves (−0.6 GB).
* The legacy Docker builder rejects `COPY --chmod` (needs BuildKit, `docker-buildx`); the VM
  recipe avoids it. The container image of `filia bundle prepare` (container engines) still uses it.

## 9. Open points of the prototype

Done: hardening (io_uring and other host-kernel interfaces denied, one host uid per VM, QEMU's
view narrowed, caps, setup script); the shared sink with slots; Arch guests pinned to the
archive with only the needed modules; the eBPF sensor with integrity checks; the scratch disk
read from the host; the network always on; the baseline. Parity with the Android launcher's
jail (19 Dec 2026, section 6 "On the host, around the VM"): every parser of run or sink data in
the parser jail, escaped output on every path, per-run files for the caller and the run's VM
uids only, no VM outliving its run (Ctrl-C, `TERM`, a killed script), an unreadable capture
reported instead of a silent "no traffic".

From the review of 19 Dec 2026 (security and performance, both sandboxes; the full review with
every finding, its test and the root commands: [docs/research/Fable review 2026-12-19 – sandbox security and performance.md](research/Fable%20review%202026-12-19%20%E2%80%93%20sandbox%20security%20and%20performance.md)): applied in the scripts: the
VM processes' groups, the filter's gaps and its self-test, the template check (ownership,
parallel hashes, stamp), `sock_acl`, the parser jails reusing the run's filter (61 ms → 19 ms
each), and for Android the helpers' own uid, scopes and folder, the host's QEMU with
`-sandbox`, the smaller machine, bounded helper inputs, the neutral sample name and the snapshot
guards (Android report, section 18). Open from it:

| Review item | Plan |
|---|---|
| S3: the filter is still a deny list | allow lists per program with `seccompiler`, `ioctl` limited to KVM numbers (B9 below) |
| S5: after a snapshot restore the Android guest's CRNG is reseeded only within 60 s; all runs share zygote's layout | `RNDRESEEDCRNG` from the helper right after the restore (the GKI kernel has no `CONFIG_VMGENID`: tried); a new snapshot per batch |
| S12: the sink's catch-all runs as root in the sink guest; a sink taken over serves up to 500 runs | catch-all as an unprivileged user on a high port, a cgroup per slot (B13), fewer runs per sink for hostile batches; needs an image rebuild |
| S9: `SHA256SUMS` lies in the folder it guards | the expected hashes in FILia's own state folder at install time |
| S14: `-cpu host` | a named CPU model per guest kind, measured |
| S17: the Android run's overlays are RAM charged to the VM's memory cap (guest RAM + 768 MiB); a large sample can end the run by OOM (reasoned, not tested) | the run folder on a real disk for large samples, or slack by sample size; an OOM-killed run is "not inspected" |
| S13: host posture | the root commands in the review's section 5 (`setup-analysis-host.sh` covers the analysis host) |

From the independent review of 18 Dec 2026 (the full review:
[docs/research/Fable review – VM sandbox and eBPF sensor.md](research/Fable%20review%20%E2%80%93%20VM%20sandbox%20and%20eBPF%20sensor.md)): done in the prototype: jail layout (no host-trusted folder in any jail, files and
sockets per VM uid, group kvm only), fail-closed runs and reports, the scratch reader's
hardening, path handling and privilege items, a never-baseline class, the sensor's flood,
tracking, compat/io_uring, openat2, sockaddr, call-list and signal fixes, guest kernel
hardening, the program's cgroup with survivors, QEMU flags, the base image pinned by digest.
For the Rust backend and sensor v2:

| Review item | Plan |
|---|---|
| B1: the sensor reads user pointers at the syscall (TOCTOU, unresolved `..`/relative/fd-relative paths, io_uring ops not seen) | LSM/fentry hooks on the kernel's own objects (`security_file_open` with `bpf_d_path`, `security_path_*`, `bprm`, `security_socket_*`, `security_mmap_file`/`file_mprotect`, `task_fix_setuid`, `ptrace_access_check`, `bpf`, `kernel_read_file`, `sb_mount`); `raw_syscalls` kept for attempts and return values |
| B2: credential changes by a kernel exploit | fentry on `commit_creds` (euid, fsuid, capabilities) |
| B3, A13: attribution per viewer | one cgroup per viewer started by init (not by `open-one` as the sample's uid), the cgroup id in every event, `FILIA:tool name rc` from init on the root-only console, a viewer that did not run is a finding; baselines per viewer |
| B5: the sensor against guest root | BPF-LSM denies `bpf()`, module loading, signals and ptrace to the sensor and tracefs writes for anything init did not start (not against a kernel write primitive) |
| B7: use the outside evidence more | extract files written outside the extraction folder (jailed), hash them and run FILia's static scan on them; look for the canaries' bytes in the sample capture |
| B8: first-use system-call profile per viewer | one event the first time a process uses a call number; baselined per viewer |
| B9: QEMU's seccomp as an allowlist | the calls a microvm run makes (`seccompiler`), `ioctl` limited to KVM and tty numbers |
| B11: baseline frequency | per-item frequency over ≥ 5 runs, bound to the image hash; a richer PDF set (fonts, forms) |
| A4: no size guard on what a guest grows | per-uid quota on the work file system (each VM has its own uid), hitting it is a finding |
| A23: network items | a fallback item for any frame no class matched, other DNS types, per-destination IPv6, per-frame hashes instead of counts |
| B13: shared sink | a cgroup per slot inside the sink, per-slot captures rotated at reset (check whether `filter-dump` stamps frames with host time) |

| Point | Plan |
|---|---|
| the sensor reads the program's uid and its descendants; a kernel exploit that gains root can stop it (a gap or a missing end shows that) | the verdict stays with the outside evidence (scratch disk, wire) |
| exec is recorded with its path, not its arguments | read argv from the new process's memory at exec |
| the filter is generated per run (since 19 Dec 2026 once per run, reused by the run's six parser jails) | once per batch (in the Rust version: once per process, `seccompiler`) |
| the control console's lines are checked on the host with `grep`/`sed`/`tr` (fixed patterns, nothing interpreted, output escaped) | the Rust version reads them itself, in its confined report process |
| a `run-one.sh` killed with `SIGKILL` stops its VMs (pdeathsig) but leaves its run folder (files of VM uids: remove with vmlib's `mapped rm -rf`) | the Rust backend owns the folder and cleans up at the next start |
| the Android launcher (`android-spike/own-qemu.sh`): time limit, template hashes and the jailed console reader came with PR #26; its helpers' own uid, scopes and time limit with the review of 19 Dec 2026 | `stop` should end the run's scopes instead of matching command lines (S16) |
| the scratch disk is read with `debugfs` (C, jailed) | a user-space ext4 reader in Rust (`ext4-view`, read-only, no unsafe) in a confined process |
| the baseline's files come from `mkbenign` only | add real harmless files (the evaluation corpus) to `samples/`; RAR files (no free RAR writer) |
| the sink's capture runs for its lifetime and is cut per run | the Rust version keeps per-slot captures and rotates them at each reset |
| the captures have no size guard | a disk guard on the run folder, reported as a finding (no truncation) |
| TLS: only the first bytes are kept | extract the server name (SNI) in the report; interception stays out (it needs a CA in the guest) |
| the sink answers TCP; UDP services (NTP, QUIC, SSDP) do not answer | small UDP responders where the corpus shows a benefit |
| the viewers people use are not in the image yet: VLC (`cvlc`), the Gwenview stack (Qt + KImageFormats, exiv2, libraw), thumbnailers (gdk-pixbuf, ffmpegthumbnailer, evince, totem), browser decoders (dwebp, avifdec, djxl), headless chromium/firefox | add them to the Arch recipe as tools of `open-one`, with their baselines (owner's request, 17 Dec 2026) |
| a Debian recipe next to the Arch one | **only on request** (owner, 18 Dec 2026); same contract (`/boot/filia-vmlinuz`, `/boot/filia-initrd.img`), pinned with snapshot.debian.org |
| the sample is copied and padded to whole sectors | stream it in (NBD over a socket, or a pipe) |
| the guest clock comes from the emulated RTC | set it from the host on the kernel command line, then `rtc=off` |
| Android guests (stock AOSP first) | after the Linux sandbox: plan in `docs/research/Android integration plan.md`; spike kit in `crates/filia-sandbox/android-spike/` (needs a Haswell-or-newer CPU, see section 10) |
| Windows guests | later; q35 + OVMF and libguestfs (research report, step 12) |

Open after the integration into `filia` (22 Dec 2026): the Android path through `filia`
(`android-run.sh` driven by `filia_sandbox::vm`) ran end to end on 23 Dec 2026 (nested
x86-64-v3 host; report section 19 of docs/research/Android Phase A spike 2026-12-18.md); one Android run at a time (one run folder and sink slot per host: parallel phones
need `RUN`, `SLOT` and a sink slot per run, and `android-items.py`'s `s0` tag made a parameter);
the baseline's noise on `open` (Chromium's profile: a few random names per run, now FM-109 info
when they stay in `/tmp`; learning with `REPEAT` 3+ and more samples reduces the rest); the
scripts' Rust port (B1–B13 above) and a native pcap/debugfs reader in Rust.

## 10. Developing on the scripts from a clone

The analysis host itself needs no clone (section 5.1; the flow is in SANDBOX.md, "The VM
sandbox: engine vm"). To work on the scripts, run them from a source tree, by hand or through
`filia` with `--set sandbox.vm_scripts=$PWD/crates/filia-sandbox`:

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git
cd FILia/crates/filia-sandbox/vm
sudo ./setup-analysis-host.sh --role both            # dry run: read it; then --apply
./host-check.sh                                       # no FAIL; TMPDIR on a real disk
export TMPDIR=~/.cache/filia/tmp; mkdir -p "$TMPDIR" ~/.cache/filia/bundles
./bundle-image.sh dev ~/.cache/filia/bundles && ./install-image.sh ~/.cache/filia/bundles/filia-sandbox-vm-dev.tar
./jail-selftest.sh                                    # "OK seccomp filter and jail: 28 calls checked, 0 wrong"
./baseline.sh 3
UIDSLOT=3000 ./run-one.sh ~/.local/share/filia/vm/dev.baseline/samples/image.jpg open jpg   # "new this time: 0"
UIDSLOT=3001 ./run-one.sh /etc/hostname fsprobe       # canaries, link, delete
UIDSLOT=3002 ./run-one.sh /etc/hostname netprobe      # DNS, HTTP, scans
```

Timings in section 8 come from nested KVM on a 2012 CPU; record numbers from newer or bare-metal
hosts there. The Android guest's development kit is `crates/filia-sandbox/android-spike/` (its
README); it needs an x86-64-v3 CPU.
