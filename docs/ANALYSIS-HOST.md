# FILia – Preparing an analysis host for the VM sandbox

Status: **prototype** (branch `agent/2026-12-17-kvm-sandbox`). The VM sandbox replaces the
Docker/Kata plan of SANDBOX.md with VMs that FILia starts itself on KVM: one fresh,
single-use VM per program run, QEMU jailed by bubblewrap and seccomp, no network card yet.
The reasons and the target architecture are in the research report "Secure KVM file
detonation sandbox" (decision pending in ARCHITECTURE.md section 0). The prototype is the
shell scripts in `crates/filia-sandbox/vm/`; the Rust backend follows once the setup is settled.
The image is built on an online bundle host and installed on the offline analysis host (section 2).

This page is the single list of what an analysis host needs, so that the setup can be repeated
on any machine.

## 1. The machine

| | Required | Recommended |
|---|---|---|
| OS | Linux, x86_64 | a minimal, current distribution used only for this; automatic security updates |
| CPU | VT-x or AMD-V, enabled in the firmware | bare metal (not a VM); SMT off; current microcode |
| RAM | 8 GB | 32 GB (6–8 VMs of 1–2 GB at once) |
| Disk | 30 GB free for images and work files (each run makes sparse 20 GiB scratch and results files) | NVMe for the work folder (`TMPDIR`); a separate disk for images |
| Network | none at run time | no internet uplink; a separate management interface only |
| Data | no access to the libraries that are scanned | samples arrive as copies |

A **VM as analysis host** (nested KVM) is fine for developing and for functional tests with
synthetic or public proof-of-concept samples. It is not fine for timings, side-channel
protection or live malware: an escape from the inner VM lands on a host shared with others.

## 2. Two machines: bundle host (online) and analysis host (offline)

Like third-party models (`filia models bundle` / `filia models install`), the VM image is
**built and bundled on an online machine** and **installed on the offline analysis host**. The
analysis host never needs internet access or a container engine.

| | Bundle host (online) | Analysis host (offline) |
|---|---|---|
| Purpose | builds the guest image from Ubuntu packages, writes one bundle file | installs the bundle, runs the VMs |
| Needs | Docker or Podman, e2fsprogs ≥ 1.47.1, tar, internet | QEMU, bubblewrap, e2fsprogs ≥ 1.47.1, coreutils, tar, KVM |
| Scripts | `bundle-image.sh` | `host-check.sh`, `install-image.sh`, `run-one.sh` |

Both roles can be the same machine for development (as on the first test host). Then do the
bundling before the host firewall cuts the network, and stop Docker afterwards (it turns IP
forwarding on).

### 2.1 Packages on the bundle host

```sh
sudo pacman -S --needed docker docker-buildx e2fsprogs      # Arch (or podman instead of docker)
sudo apt install docker.io docker-buildx e2fsprogs           # Debian 13 / Ubuntu 24.04+
sudo dnf install podman e2fsprogs                            # Fedora
```

### 2.2 Packages on the analysis host

```sh
sudo pacman -S --needed qemu-base bubblewrap e2fsprogs       # Arch
sudo apt install qemu-system-x86 bubblewrap e2fsprogs        # Debian 13 / Ubuntu 24.04+
sudo dnf install qemu-system-x86-core bubblewrap e2fsprogs   # Fedora
```

FILia itself, when built from source: the stable Rust toolchain (`rustup default stable`).

## 3. Host settings (analysis host)

```sh
# a user of its own for FILia, in group kvm only (not docker, not wheel/sudo):
# supplementary groups are inherited by every QEMU process
sudo useradd -m -G kvm filia

# KVM for group kvm only (some distributions, Arch among them, ship /dev/kvm as 0666)
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0660"' | sudo tee /etc/udev/rules.d/65-kvm.rules
sudo udevadm control --reload && sudo udevadm trigger /dev/kvm

# no nested virtualization (FILia also hides VT-x/AMD-V from its guests: -cpu host,vmx=off,svm=off)
echo 'options kvm_intel nested=0' | sudo tee /etc/modprobe.d/filia-kvm.conf   # kvm_amd on AMD

# FILia uses no vhost devices: keep them out of the host kernel
printf 'blacklist vhost_net\nblacklist vhost_vsock\n' | sudo tee /etc/modprobe.d/filia-vhost.conf

# side channels between VMs: no memory merging, no swap, no SMT (kernel command line: nosmt)
echo 0 | sudo tee /sys/kernel/mm/ksm/run
sudo swapoff -a       # and remove swap from /etc/fstab

# no routing on a dedicated host
echo 'net.ipv4.ip_forward = 0' | sudo tee /etc/sysctl.d/90-filia.conf && sudo sysctl --system

# unprivileged user namespaces must work for bubblewrap; on Ubuntu 24.04+ with AppArmor:
#   sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0   (or an AppArmor profile for bwrap)
```

In the host firewall, drop all outbound traffic except administration.

## 4. Check

```sh
crates/filia-sandbox/vm/host-check.sh
```

Prints `OK`, `WARN` (works, weaker) or `FAIL` (fix first) per check: KVM and its permissions,
CPU extensions, bare metal or VM, nested virtualization, tools and versions, user namespaces,
SMT, KSM, swap, CPU vulnerability status, vhost modules, IP forwarding. Exit status 1 on any
`FAIL`.

## 5. The guest image: bundle (online), install (offline)

On the bundle host:

```sh
crates/filia-sandbox/vm/bundle-image.sh 0.1 /path/to/out
# bundle: /path/to/out/filia-sandbox-vm-0.1.tar
# sha256: <hash>      <- note it, compare it on the analysis host
```

It builds, from Ubuntu 24.04 packages, the same programs as the container image plus an Ubuntu
kernel and FILia's own init (`vm/init`, PID 1 of every VM), and writes one uncompressed tar
(≈ 0.9 GB) with:

* `rootfs.ext4`: the read-only root file system (made from the image's tar, no root needed);
* `vmlinuz`: the kernel of the same image;
* `MANIFEST`: version, build date and engine, kernel, a hash of the recipe, and every package
  with its version (for review and for reproducing the image);
* `SHA256SUMS`: of the three files above.

Move the file to the analysis host (removable media or a one-way transfer) and:

```sh
sha256sum filia-sandbox-vm-0.1.tar                       # the same hash as on the bundle host
crates/filia-sandbox/vm/install-image.sh filia-sandbox-vm-0.1.tar
# installed 0.1: ~/.local/share/filia/vm/0.1   (read-only; chmod -R u+w before removing it)
```

`install-image.sh` refuses a bundle with other member names, checks every hash, never
overwrites an installed version and makes the folder read-only. The hashes are checked again
before each batch of runs.

## 6. A run

```sh
export VERSION=0.1
crates/filia-sandbox/vm/run-one.sh some.zip bsdtar zip
crates/filia-sandbox/vm/run-one.sh some.tar 7z tar
crates/filia-sandbox/vm/run-one.sh /etc/hostname probe     # guest kernel, no /dev/kvm, only lo
DEBUG=1 KEEP=1 crates/filia-sandbox/vm/run-one.sh x.zip unzip zip   # kernel log on a serial port; keep the work folder
```

One run, outside in:

1. **bubblewrap:** QEMU in new user, mount, pid, ipc, uts, cgroup and network namespaces, no
   capabilities, `no_new_privs`, a new session, killed with the parent; it sees only `/usr`,
   `/dev/kvm`, the image (read-only), the sample (read-only) and its own work files.
2. **QEMU's seccomp filter** (`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`).
3. **A minimal machine:** `microvm` (no PCI, no firmware beyond qboot), no default devices, no
   network card, no USB, no display, VT-x hidden; four virtio disks and three virtio consoles.
4. **Inside:** FILia's init mounts the read-only root with an overlay whose upper layer is the
   scratch disk, copies the sample in from its raw disk, runs the program as uid 1000 under
   strace, writes the extraction folder as tar onto the results disk and powers off. Every VM is
   used once.

| Disk / channel | Direction | Content |
|---|---|---|
| vda | read-only | root file system |
| vdb | read-only | the sample, raw bytes (length on the kernel command line) |
| vdc | written by the guest | scratch: the overlay's upper layer, i.e. every file the run wrote anywhere |
| vdd | written by the guest | results: the extraction folder as a tar stream |
| hvc0 | guest → host | control lines `FILIA:` from init (root only) and kernel messages |
| hvc1 | guest → host | the strace log |
| hvc2 | guest → host | the program's own output |

The host never mounts a disk the guest wrote. The results disk is read as a tar stream (in the
Rust version by FILia's own tar reader); the scratch disk is kept for a user-space ext4 reader
(next step). Control lines come on a channel the program cannot write to, so a sample cannot
fake the end of its run.

## 7. Measurements

First test host: a VM (nested KVM) on a Xeon E5-2630 (Sandy Bridge, 2012), 10 vCPUs, 31 GB;
QEMU 11.1.4, guest kernel Ubuntu 6.8.0-155, 1 vCPU and 1 GiB per guest; a small zip opened by
bsdtar, everything included (disks made, QEMU started, boot, run, results, teardown). Nested
numbers: relative only, bare metal will be faster.

| Machine | Guest boot to init | Per file, one at a time | 4 parallel | 8 parallel | 10 parallel |
|---|---|---|---|---|---|
| q35 (PCI, SeaBIOS) | 5.3 s | 7.07 s | | | |
| **microvm** (`pit=off,pic=off`) | **0.9 s** | **2.34 s** | 0.53 s | **0.29 s** | 0.25 s |
| for comparison: Docker/runc container (build machine, SANDBOX.md) | – | 0.43 s | 0.21 s | | |

Findings on the way:

* `microvm` must keep its option ROMs (`x-option-roms=off` stops `-kernel` from loading);
  `pit=off,pic=off` works with the Ubuntu kernel.
* Hashing the 0.9 GB root image costs about 5 s; it is checked once per batch, not per run.
* The Ubuntu 6.8 kernel has everything built in that the boot needs (virtio-mmio, virtio-blk,
  ext4, overlayfs, virtio console): no initramfs.
* The legacy Docker builder rejects `COPY --chmod` (needs BuildKit, `docker-buildx`); the VM
  recipe avoids it. The container image of `filia sandbox build` still uses it.

## 8. Open points of the prototype

| Point | Plan |
|---|---|
| QEMU uses io_uring (a frequent host-kernel attack surface); QEMU's own filter allows it | a second seccomp filter in bubblewrap (`--seccomp`), generated with `seccompiler` (Apache-2.0) in the Rust version, denying `io_uring_*` so QEMU falls back to epoll |
| every VM runs as the same host uid | one uid per VM from a subordinate range (`newuidmap`), in the Rust version |
| QEMU sees all of `/usr` read-only | bind only the QEMU binary, its libraries and firmware |
| the scratch disk is not read yet | a user-space ext4 reader (`ext4-view`, read-only, no unsafe) in a confined process: every file written outside the extraction folder becomes FM-101 |
| the strace log comes from inside and can be forged | an eBPF sensor as root in the guest with sequenced events and a heartbeat on its own channel |
| no network card: network attempts are seen only in the guest's trace | a network card that leads to a sink VM in a sealed namespace, packets recorded on both ends (research report, step 6) |
| the sample is copied and padded to whole sectors | stream it in (NBD over a socket, or a pipe) |
| Windows guests | later; q35 + OVMF and libguestfs (research report, step 12) |
