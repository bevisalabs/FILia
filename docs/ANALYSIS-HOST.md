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
| Needs | Docker (with buildx) or Podman, e2fsprogs ≥ 1.47.1, tar, internet | KVM, QEMU, bubblewrap, e2fsprogs, python3, util-linux, newuidmap, systemd, tcpdump, coreutils, tar |
| Scripts | `setup-analysis-host.sh --role bundle`, `bundle-image.sh` | `setup-analysis-host.sh --role analysis`, `host-check.sh`, `install-image.sh`, `run-one.sh` |

Both roles can be the same machine for development (as on the first test host). Then do the
bundling before the host firewall cuts the network, and stop Docker afterwards (it turns IP
forwarding on).

## 3. Setting up a host: setup-analysis-host.sh

`crates/filia-sandbox/vm/setup-analysis-host.sh` prepares either role on Arch, Debian/Ubuntu or
Fedora. It is idempotent, shows what it would change unless given `--apply`, and needs root
only with `--apply`:

```sh
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role analysis                    # dry run: what would change
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role analysis --apply --firewall eno1
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role bundle --apply              # the online bundle host
sudo crates/filia-sandbox/vm/setup-analysis-host.sh --role both --apply                # one development machine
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

Not changed by the script: swap (`swapoff -a` and `/etc/fstab` are yours), the kernel command
line (`nosmt mitigations=auto,nosmt`), and the firewall unless asked for. On a machine with both
roles, IP forwarding stays as it is (Docker's image build needs it) and `--firewall` is refused.

After `--apply`, log in anew as the FILia user (group changes apply to new sessions only) and
run the check (section 4).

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

Options: `UIDSLOT=n` runs QEMU as host uid *subordinate base + n − 1* (the Rust pool gives each
parallel VM its own slot), `LIMITS=0` drops the systemd scope, `VIEW=usr` shows QEMU all of
`/usr` instead of its own files only, `MACHINE=q35` for comparison.

One run, outside in:

1. **systemd user scope:** memory capped at guest RAM + 512 MiB with no swap, 64 tasks, one CPU.
2. **One host uid per VM** (`UIDSLOT`): a user namespace maps the subordinate uid range
   (`newuidmap`); in its own mount namespace the image is bind-mounted read-only into the run's
   work folder; then `setpriv` switches to the VM's uid. No two VMs share a host uid, and the
   VM's uid has no access to the caller's home.
3. **bubblewrap:** QEMU in new user, mount, pid, ipc, uts, cgroup and network namespaces, no
   capabilities, `no_new_privs`, a new session, killed with the parent. It sees only the QEMU
   binary, its libraries and `/usr/share/qemu`, `/dev/kvm`, the image and the sample
   (read-only) and its own work files.
4. **FILia's seccomp filter** (`seccomp-deny.py`, loaded by bubblewrap): x86_64 only; no
   io_uring (QEMU falls back to epoll); no new namespaces, mounts, bpf, perf, userfaultfd,
   keyrings, kernel modules, kexec, ptrace or cross-process memory access; sockets `AF_UNIX`
   only (no netlink, packet, vsock or `AF_ALG`).
5. **QEMU's own seccomp filter** (`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`).
6. **A minimal machine:** `microvm` (no PCI, no firmware beyond qboot), no default devices, no
   network card, no USB, no display, VT-x hidden; four virtio disks and three virtio consoles.
7. **Inside:** FILia's init mounts the read-only root with an overlay whose upper layer is the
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

## 7. Network runs: the sink VM and both ends of the wire

With `NET=1` the sample VM gets one network card. It leads to nothing but a second single-use
VM, the **sink**, which pretends to be the whole internet and the local network. Every attempt
to reach out, look up a name or scan the network shows what it wants, and is recorded on both
ends of the wire by QEMU, outside both guests. Nothing reaches the host's network stack.

```
 sample VM (10.0.2.15) ─ virtio-net ─ QEMU ══ Unix socket ══ QEMU ─ virtio-net ─ sink VM (10.0.2.1)
          sample.pcap (written by the sample's QEMU) ┘           └ sink.pcap (written by the sink's QEMU)
```

```sh
NET=1 crates/filia-sandbox/vm/run-one.sh some.pdf open pdf
NET=1 crates/filia-sandbox/vm/run-one.sh x netprobe          # the test program: DNS, HTTP, TLS, SMB sweep, UDP
NET=1 UIDSLOT=20 crates/filia-sandbox/vm/run-one.sh x netprobe   # sample uid base+19, sink uid base+20
```

* **The wire:** QEMU `-netdev stream` over a Unix socket in the run's folder: no tap device, no
  bridge, no host interface; both QEMUs stay in empty network namespaces, and FILia's seccomp
  filter allows them `AF_UNIX` sockets only. Userspace virtio-net, no vhost.
* **The sink** (`vm/sink`, `vm/catchall.py`; same image, `filia.role=sink`), jailed exactly like
  the sample VM, with its own host uid (`UIDSLOT + 1`):
  * owns every IPv4 address (AnyIP) except the sample's: ARP is answered for every address in
    10.0.2.0/24, and connections to any internet address land on it;
  * dnsmasq answers every name with 10.0.2.1 and logs the query;
  * every TCP connection, any address and port, is redirected (nftables) to a catch-all that
    logs the original target and the first 4 KiB, and answers HTTP with an empty 200;
  * UDP other than DNS, ICMP and IPv6 are seen in the captures.
* **Both ends recorded:** QEMU's `filter-dump` on each card. The sample's capture is written by
  the sample's QEMU, the sink's by the sink's QEMU under another uid; `net-report.sh` compares
  them, so a capture that differs (frames lost, or one side tampered with) is itself reported.
* **The report** (`net-report.sh`, run after both VMs are gone): DNS names (wire and sink log),
  TCP connection attempts, ARP requests, UDP, ICMP, IPv6 beyond the kernel's own link-local
  discovery, what the sink received (target and first bytes, escaped), and a verdict: network
  used, IPv6 used, scans (TCP to ≥ 5 hosts or ≥ 10 ports, ARP for ≥ 3 local addresses besides the
  gateway), the two captures differ. `tcpdump -r` reads the captures in bubblewrap with the
  seccomp filter (the Rust version reads pcap itself).

Results on the test host (`netprobe` as the sample):

| Run | What the report shows |
|---|---|
| `netprobe` | DNS `c2.evil-tracker.example` (wire and sink log); HTTP `GET /beacon?id=42` with its Host header and the 200 answer; the bytes sent to 8.8.8.8:443; SYN and ARP for all 11 hosts of the 445 sweep; UDP to 1.2.3.4:123; verdict NETWORK, SCAN (tcp to 13 hosts), SCAN (arp for 11 addresses); 125 frames on each end; 3.0 s |
| same, `UIDSLOT=20` | the same, sample as host uid 100019 and sink as 100020 |
| `ok.zip` with bsdtar | "no network traffic (only the guest kernel's link-local discovery)" |

Found on the way: the kernel merges the local and main routing tables while there are no policy
rules, so AnyIP must be built from prefixes (`local 0.0.0.0/0`, `local 10.0.2.0/24`, a /32 back
to the sample), not with a `throw` route; MLD reports come behind a hop-by-hop header, so the
kernel's IPv6 housekeeping is recognised by address, not by `icmp6`; the minimal init has to
create `/dev/stdin`, `/dev/fd` and friends (nft reads rules from stdin, and so may programs).

## 8. Measurements

First test host: a VM (nested KVM) on a Xeon E5-2630 (Sandy Bridge, 2012), 10 vCPUs, 31 GB;
QEMU 11.1.4, guest kernel Ubuntu 6.8.0-155, 1 vCPU and 1 GiB per guest; a small zip opened by
bsdtar, everything included (disks made, QEMU started, boot, run, results, teardown). Nested
numbers: relative only, bare metal will be faster.

| Machine | Guest boot to init | Per file, one at a time | 4 parallel | 8 parallel | 10 parallel |
|---|---|---|---|---|---|
| q35 (PCI, SeaBIOS) | 5.3 s | 7.07 s | | | |
| **microvm** (`pit=off,pic=off`) | **0.9 s** | **2.34 s** | 0.53 s | **0.29 s** | 0.25 s |
| **microvm, fully hardened** (scope, own host uid per VM, both seccomp filters, narrowed view) | 1.2 s | **3.01 s** | | **0.38 s** | 0.27 s |
| for comparison: Docker/runc container (build machine, SANDBOX.md) | – | 0.43 s | 0.21 s | | |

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
* The legacy Docker builder rejects `COPY --chmod` (needs BuildKit, `docker-buildx`); the VM
  recipe avoids it. The container image of `filia sandbox build` still uses it.

## 9. Open points of the prototype

Done in the hardening round: io_uring and other host-kernel interfaces denied by a second
seccomp filter, one host uid per VM, QEMU's view narrowed to its own files, memory/task/CPU caps,
the setup script.

| Point | Plan |
|---|---|
| the filter is generated per run | once per batch (in the Rust version: once per process, `seccompiler`) |
| the scratch disk is not read yet | a user-space ext4 reader (`ext4-view`, read-only, no unsafe) in a confined process: every file written outside the extraction folder becomes FM-101 |
| the strace log comes from inside and can be forged | an eBPF sensor as root in the guest with sequenced events and a heartbeat on its own channel |
| network runs are opt-in (`NET=1`) | decide the default (every run, or files the static checks flag); the sink VM costs about one boot per run |
| the sink is built from the sample's image, so the sample VM carries dnsmasq, nftables and python3 (root only, unused) | a separate, smaller sink image |
| the captures have no size guard | a disk guard on the run folder, reported as a finding (no truncation) |
| TLS: only the first bytes are kept | extract the server name (SNI) in the report; interception stays out (it needs a CA in the guest) |
| the sink answers TCP; UDP services (NTP, QUIC, SSDP) do not answer | small UDP responders where the corpus shows a benefit |
| the sample is copied and padded to whole sectors | stream it in (NBD over a socket, or a pipe) |
| the guest clock comes from the emulated RTC | set it from the host on the kernel command line, then `rtc=off` |
| Windows guests | later; q35 + OVMF and libguestfs (research report, step 12) |
