# Isolation boundary and VM lifecycle for a secure offline file-detonation sandbox (Linux/KVM)

Research date: 2026-12-17. About 18 tool calls. Primary docs were preferred. Items marked "unverified" came from secondary reporting only.

## 1. Full VM (QEMU/libvirt) vs microVM VMMs: attack surface, language, escape history, Windows support

### Takeaway
Rust microVM VMMs expose far less to the guest than full QEMU. Firecracker has only virtio-net/block/vsock plus a few legacy devices; Cloud Hypervisor is also minimal. Firecracker cannot run Windows. Cloud Hypervisor can (Windows 11 / Server 2025 per its README). Full QEMU is the established choice for Windows malware sandboxes (CAPE). Every VMM has had escape-class bugs, including Rust ones in 2026, and the host kernel (KVM, TAP/networking) is part of the attack surface no matter which VMM is used.

### Cited Findings
- Firecracker device model: virtio-net (TAP-backed), virtio-block (file-backed) and virtio-vsock, plus a serial console that is not exposed in production builds, a partial i8042 used only for reboot, and the KVM-provided PIC/IOAPIC/PIT. There is also optional MMDS and VFIO passthrough — [Firecracker design.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- Firecracker threat model: "all vCPU threads are considered to be running malicious code as soon as they have been started". Guest egress "should be filtered at the host-level". Firecracker does not filter it — [Firecracker design.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- Cloud Hypervisor is written in Rust on the rust-vmm crates. Its stated goals include "minimal emulation" and a "small attack surface". It "supports 64-bit Linux and Windows guests, such as Windows Server 2025 and Windows 11". Snapshot/restore and live migration are guaranteed across the previous two major releases from v54 onward — [Cloud Hypervisor README](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/README.md)
- Older sources give a narrower picture of Cloud Hypervisor's Windows support:
  - Phoronix: CH 0.11 was the first release with official Windows guest support — [Phoronix](https://www.phoronix.com/news/Cloud-Hypervisor-0.11)
  - Cyberus: the docs then listed only Windows Server, yet Win11 booted. There is no video output, so RDP or SSH is needed, and the vCPU thread panicked with the TPM option — [Cyberus](https://cyberus-technology.de/en/articles/windows-11-on-chv/)
  - The current README is the newer and more authoritative of these sources.
- Firecracker Windows guests: Firecracker's docs are Linux-only. A Northflank blog claims Windows 10/Server 2019 guests run on Firecracker, which conflicts with the other sources and should be treated as unreliable — [Northflank](https://northflank.com/blog/firecracker-vs-cloud-hypervisor); [Firecracker FAQ](https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/FAQ.md)
- crosvm (Google/ChromeOS) is written in Rust. Each virtual device runs in its own forked process, jailed with minijail (namespaces plus a per-device seccomp policy). Separate control sockets per request type limit what a compromised device can do — [crosvm book, architecture overview](https://crosvm.dev/book/architecture/overview.html)
- QEMU security policy:
  - Only KVM/HVF-accelerated use with listed machine types counts as a security boundary. On x86 these are `microvm`, `pc` and `q35`. TCG emulation provides "no guest isolation or security guarantees".
  - Only devices flagged "secure" are eligible for CVEs. `-compat insecure-input=reject` refuses non-secure types.
  - vhost-user/vfio-user backends are not a security boundary. virtio-gpu 3D is for trusted guests only.
  - Source: [QEMU security docs](https://www.qemu.org/docs/master/system/security.html)
- QEMU escape history (examples):
  - VENOM, CVE-2015-3456: floppy controller (FDC) overflow — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-3456)
  - CVE-2024-3446: double free via DMA reentrancy in virtio-gpu/-serial/-crypto, allowing crash or code execution in the QEMU process — [SUSE](https://www.suse.com/security/cve/CVE-2024-3446/)
  - CVE-2024-7730: virtio-snd heap overflow — [Debian tracker](https://security-tracker.debian.org/tracker/source-package/qemu)
  - Public virtio-snd 0-day to hypervisor-escape write-up, March 2026 — [OtterSec blog](https://osec.io/blog/2026-03-17-virtio-snd-qemu-hypervisor-escape) (body not read)
  - QEMU/UTM escape PoC in emulation mode — [Calif](https://blog.calif.io/p/mad-bugs-qemu-and-utm-escape)
- Firecracker vulnerability history:
  - CVE-2019-18960: vsock buffer overflow in v0.18.0–0.19.0 — [oss-security](https://openwall.com/lists/oss-security/2022/09/11/2) (link from the search result; verify)
  - CVE-2026-5747 (published 2026-04-07): out-of-bounds write in the opt-in virtio-PCI transport (`--enable-pci`), affecting 1.13.0–1.14.3 and 1.15.0. A guest-root user can crash the VMM or "potentially execute arbitrary code on the host". The default MMIO transport is not affected. Fixed in 1.14.4/1.15.1 — [AWS bulletin 2026-015](https://aws.amazon.com/security/security-bulletins/2026-015-aws)
  - CVE-2026-122192: improper handling of failed memory remapping, letting a privileged guest read or modify VMM memory. Unverified, Red Hat entry only — [Red Hat](https://access.redhat.com/security/cve/CVE-2026-122192)
- "PwnEscape" (disclosed mid-October 2026, article 2026-11-09):
  - The bug is in the host kernel's IPv4 code on the virtio-net/TAP path, not in Firecracker or KVM. A guest leaks host memory, then chains a read/write primitive to hijack the Firecracker vCPU thread and runs code as root.
  - The demo ran Firecracker 1.16.1 without the jailer, as root. The article notes the jailer's namespaces, chroot and seccomp would limit post-exploitation.
  - Affected host kernels are 4.4–6.18. The kernel CNA scored it 9.3; distros scored it 8.8.
  - The CVE ID in the article (CVE-2026-99999) looks like a placeholder; verify it.
  - Source: [iTnews](https://www.itnews.com.au/news/researchers-turn-pwnescape-linux-flaw-into-firecracker-breakout-630201)

### Inferences
- For Linux detonation guests, Firecracker or Cloud Hypervisor (Rust, minimal devices) offers the smallest VMM surface. For Windows guests, Cloud Hypervisor is the only Rust microVM VMM with documented Windows support. QEMU q35 with a curated, "secure"-flagged device set is the mature fallback.
- Using one VMM for both is attractive: Cloud Hypervisor covers Linux and Windows guests.
- Lesson from PwnEscape: for an offline scanner, the best attack-surface reduction is to give the guest **no virtio-net/TAP at all**. Use only vsock and block, so host network-stack bugs are unreachable. Always run the VMM jailed and unprivileged.
- Avoid opt-in or exotic features (Firecracker PCI, virtio-gpu, virtio-snd, virtio-fs, USB). Every 2024–2026 escape example above sits in a non-essential device.

### Gaps
- The Cloud Hypervisor security doc (docs/security.md) returned 404. The seccomp/landlock details below are not confirmed from primary docs in this session; from background knowledge, CH has `--seccomp` (on by default) and `--landlock`. Verify these in the CH docs.
- No consolidated CVE count per VMM was found. The OtterSec body was not read.

## 2. VMM hardening and what multi-tenant operators do

### Takeaway
Operators agree on the core layering: a dedicated unprivileged UID per VM; chroot or empty mount namespace; network/PID namespaces; seccomp on by default; cgroup limits; only /dev/kvm and explicitly passed FDs. Host settings: SMT off, KSM off, no swap, current microcode, nested virtualization off. QEMU's own policy lists the same layers, adding SELinux/AppArmor (libvirt sVirt). gVisor targets the syscall boundary and does not document stacking itself inside a VM.

### Cited Findings
- Firecracker jailer: it does the privileged setup (cgroups, chroot), drops privileges and execs Firecracker. Afterwards Firecracker sees only files copied into the chroot or FDs passed to it. Seccomp filters are installed per thread before guest code runs — [design.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- Firecracker production host setup:
  - Run via the jailer with a dedicated UID/GID and `--netns` per VM, and keep "the most restrictive filters" (never `--no-seccomp`).
  - One tenant per Firecracker process.
  - Disable SMT where tenant separation is needed, disable KSM, disable swap, and load microcode early.
  - Set `kvm_intel.nested=0` (nested is not needed). Running Firecracker inside a VM is not well tested; prefer bare metal.
  - Firewall guest egress on the host. Use ECC/TRR memory against Rowhammer. Set `8250.nr_uarts=0`.
  - Use an overwatcher that SIGKILLs hung VMMs.
  - Source: [prod-host-setup.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
- QEMU isolation: "QEMU processes must run as unprivileged users". The policy also lists `--sandbox` (seccomp), SELinux/AppArmor, cgroups and namespaces. The monitor (QMP) is privileged and should be on a local UNIX socket only — [QEMU security docs](https://www.qemu.org/docs/master/system/security.html)
- Fly.io runs every workload as a Firecracker microVM on bare metal, started via the jailer with seccomp. It also stresses that security depends on what credentials the sandbox holds and what it can reach — [Fly.io: Firecracker VM](https://fly.io/learn/firecracker-vm/); [Fly.io: Firecracker vs gVisor](https://fly.io/learn/firecracker-vs-gvisor/)
- gVisor model:
  - The Sentry reimplements the syscall API, and "No system call is passed through directly to the host". The Gofer mediates filesystem access. CGo is prohibited.
  - Hardware side channels are left to the host. "one should not assume that the mere use of virtualization hardware makes a system more or less secure."
  - The security page does not discuss running gVisor inside a VM.
  - Source: [gVisor security](https://gvisor.dev/docs/architecture_guide/security/)

### Inferences
- Recommended layering for FILia (defence in depth, outermost first):
  1. A dedicated bare-metal analysis host with no other trust, plus host firewall default-DROP on all VM interfaces.
  2. A VMM process per sample: its own UID, chroot or pivot_root into an empty dir, all namespaces (incl. an empty netns), seccomp, cgroup v2 limits, no capabilities, only /dev/kvm plus pre-opened FDs.
  3. A Rust VMM with a minimal device set.
  4. A hardened guest kernel with minimal modules, lockdown, and no network driver.
  5. Inside the guest, each parser runs unprivileged, ideally further sandboxed with seccomp, Landlock or bubblewrap. gVisor inside the guest is possible but its benefit is mainly against guest-kernel exploitation, which the VM boundary already contains.
- FILia can implement a jailer-equivalent itself in Rust for Cloud Hypervisor, or use the Firecracker jailer as-is for the Linux path.

### Gaps
- No primary E2B or AWS Lambda hardening doc was fetched in this session. No Google statement on gVisor-in-VM was found.

## 3. Snapshot/restore per sample and the pitfalls of cloning one snapshot

### Takeaway
Firecracker explicitly calls resuming the same snapshot more than once "insecure", because unique state gets duplicated. VMGenID reseeds the guest kernel CSPRNG (Linux ≥5.18), but userspace state, the clock and connections are still duplicated. For a malware or exploit sandbox, identical state also means identical ASLR layout in every clone, which helps an attacker who learns it once. The safest per-sample model is a fresh cold boot from a read-only image with a throw-away overlay. If snapshots are used for speed, rely on VMGenID, re-randomise userspace after restore, and fix the clock.

### Cited Findings
- Firecracker: "we consider resuming execution from the same state more than once insecure". The secure pattern is to snapshot, never resume the source, and load into exactly one microVM. Loading one snapshot into many VMs means "identifiers, random numbers, and tokens meant for single use may be used twice" — [snapshot-support.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)
- VMGenID and VMClock:
  - Firecracker always enables VMGenID. Linux ≥5.18 (ACPI) or ≥6.10 (DeviceTree) reseeds the kernel PRNG on resume. State "other than the guest kernel entropy pool... will still be replicated", and users must de-duplicate it.
  - Snapshot only after guest boot has completed.
  - A VMClock `vm_generation_counter` lets userspace detect restores. This needs kernel support, merged in Linux 7.0.
  - Source: [snapshot-support.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)
- Clock, vsock and network after restore:
  - The restored wall clock continues from snapshot time unless `clock_realtime` is set, and that can cause jumps.
  - Network connection state is not guaranteed.
  - Open vsock connections close on resume; listen sockets remain.
  - Source: [snapshot-support.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)
- Snapshot file trust: snapshot files are trusted input, protected only by a CRC64, and Firecracker "does not defend against crafted ones". Users must authenticate or encrypt them. Diff snapshots are still developer preview — [snapshot-support.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md); [design.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- CAPE/Cuckoo per-sample revert: CAPEv2 uses a "machinery" module (kvm via libvirt, and others). Each VM is a `kvm.conf` section named after its `virsh` label — [CAPEv2 host configuration](https://capev2.readthedocs.io/en/latest/installation/host/configuration.html)
- libvirt `snapshot-revert` is destructive: it discards everything since the snapshot. Internal qcow2 snapshots are the common libvirt form — [RHEL virt admin guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/virtualization_administration_guide/sub-sub-sect-managing_snapshots-snapshot_revert_domain); [fabianlee.org](https://fabianlee.org/tag/snapshot-revert/)

### Inferences
- A "warm VM pool" should be N distinct pre-booted VMs, each used for exactly one sample and then destroyed. It should not be one snapshot restored N times. Two options fit Firecracker's guidance:
  - a) Cold-boot each VM in the pool (Linux microVMs boot in roughly 100–200 ms), so every VM has fresh ASLR and entropy.
  - b) Restore from a snapshot only together with VMGenID, post-restore re-randomisation (re-exec the agent and parsers so ASLR is fresh), and a clock set from the host.
- Snapshot and image files must be host-owned, read-only to the VMM UID, and integrity-checked (hash/HMAC). Never let a guest write into its own future snapshot source.
- The disk model should be a read-only base image plus a per-VM tmpfs/qcow2 overlay deleted after the run.

### Gaps
- The CAPEv2 snapshot-name/revert docs were not retrieved. Known behaviour from background knowledge: CAPE reverts the libvirt snapshot named in `kvm.conf` (`snapshot =`) before each analysis. Verify this.
- Firecracker's network-for-clones doc was not read.
- No source found quantifying the ASLR-reuse risk for sandbox clones.

## 4. Guest communication channel security

### Takeaway
vsock is the established host↔guest channel (Kata ttRPC, Firecracker). The safest design avoids guest networking entirely. The input goes in on a read-only virtio-blk device, results come back over vsock (or a write-only output block device), and the host treats all guest output as hostile, untrusted data.

### Cited Findings
- Kata runtime↔agent uses "a ttRPC based protocol over a VSOCK socket", which also carries stdio. The OCI bundle is shared via virtio-fs — [Kata architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md)
- Firecracker emulates virtio-vsock. Block devices are host files. Production builds hide the serial console because it "may contain guest data that the host should not see" — [design.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- Firecracker vsock had a historical overflow (CVE-2019-18960), so vsock is still device attack surface — [oss-security](https://openwall.com/lists/oss-security/2022/09/11/2)
- CAPE's result server listens on TCP 2042 on the analysis bridge. The docs warn that host services listening on all interfaces are "exposed to potential attacks from the analysis VMs", so restrict them with ufw — [CAPE routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)

### Inferences
- Recommended I/O design:
  - The sample goes in on a read-only virtio-blk device, as a raw image or a small FS image built on the host.
  - The guest agent is minimal and statically linked Rust, with a fixed, length-prefixed schema (e.g. CBOR/protobuf with size caps) over vsock, using a host-side listener on the UDS backend.
  - The host parser enforces size, time and rate limits and treats everything as untrusted.
  - No virtio-fs: it is a shared-FS daemon (virtiofsd) and a large attack surface.
  - No network device.
- Artifacts extracted from archives (for recursive scanning) can be returned as a tar stream over vsock or written to a separate output block device. The host then opens them only in another fresh VM, never on the host.

### Gaps
- No primary comparison of vsock vs virtio-serial security was found.

## 5. Nested virtualization caveats (testing on a VM host)

### Takeaway
Nested KVM is fine for functional testing, but not representative for security or timing. Firecracker says it is "not well tested" and recommends `nested=0` in production. Most recent KVM escape CVEs sit in nested SVM/VMX code. Production must run on bare metal with nested disabled for guests.

### Cited Findings
- Firecracker: set `kvm_intel.nested=0` / `kvm_amd.nested=0`. Running Firecracker inside a VM is not well tested; prefer bare metal — [prod-host-setup.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
- Nested-virtualization CVEs (Red Hat):
  - CVE-2021-3656: AMD nested VMCB validation, potential guest-to-host escape. Mitigation is nested=0 — [Red Hat](https://access.redhat.com/security/cve/cve-2021-3656)
  - CVE-2021-3653: AMD AVIC int_ctl — [Red Hat](https://access.redhat.com/security/cve/CVE-2021-3653)
  - CVE-2022-2196: nVMX Spectre-v2 from L2 to L1 — [Red Hat](https://access.redhat.com/security/cve/cve-2022-2196)
  - CVE-2023-30456: nVMX with ept=0, host DoS — [Red Hat](https://access.redhat.com/security/cve/CVE-2023-30456)
- 2026 reports (secondary, unverified):
  - "Zapscape", CVE-2026-64561: UAF in the KVM shadow MMU, L1 kernel to host root when nested is exposed — [The Hacker News](https://thehackernews.com/2026/08/new-zapscape-kvm-flaw-could-let.html)
  - CVE-2026-99312: AMD nested SVM UAF — [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-kvm-cve-2026-99312-nested-virt-escape-2026/)

### Inferences
- On the test VM: functional tests (boot, vsock, agent, parsers, pool lifecycle) are valid. Boot or restore latency will be inflated and noisy, especially with shadow paging if the L0 lacks nested EPT, so benchmarks are not representative. Side-channel mitigations and SMT settings can't be validated.
- On the production host: bare metal, `nested=0`, and never expose VMX/SVM to analysis guests.

### Gaps
- No quantitative nested-vs-bare-metal latency figures for Firecracker or CH were collected.

## 6. Kata Containers vs a direct VMM; what established sandboxes do

### Takeaway
Kata wraps the same VMMs (QEMU, CH, Firecracker, Dragonball) but adds a container runtime, a general-purpose guest agent API (ttRPC over vsock) and usually virtio-fs. That is more trusted code and a wider host-guest interface than a purpose-built minimal agent. Driving the VMM directly from FILia gives a smaller, auditable boundary, matching the owner's "pure KVM" preference. Malware sandboxes (CAPE, VirusTotal) use full VMs, not containers.

### Cited Findings
- Kata runs a long-lived Rust kata-agent per VM that "acts as the supervisor for managing the containers". It talks ttRPC over vsock and mounts the bundle with virtio-fs. Agent APIs can be enabled or disabled through a policy (`kata-runtime policy set`) — [Kata architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md)
- CAPEv2 per-analysis network routing:
  - `none` is the default.
  - `drop` "completely drops all non-CAPE traffic", the most restrictive option.
  - `internet` is a "dirty line". `inetsim` is fake services, which should run in a VM "to avoid any possible leaks". `tor` is discouraged. `vpn`, `wireguard` and `socks` are also available.
  - Management and analysis interfaces are separate.
  - Source: [CAPE routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)
- VirusTotal in-house sandboxes: Jujubox (Windows, hooks via Frida) and Zenbox Linux (x86/x86_64/ARM/MIPS ELF). No public description of their VM/isolation internals was found — [VT in-house sandboxes](https://docs.virustotal.com/docs/in-house-sandboxes); [VT Jujubox blog 2019](https://blog.virustotal.com/2019/10/in-house-dynamic-analysis-virustotal-jujubox.html)

### Inferences
- Kata is designed to make containers safe. FILia does not need container semantics. A direct-VMM design avoids virtio-fs, a general exec/agent API and containerd/shim code.
- CAPE's model (full VMs, per-sample revert, a default-drop or fake-internet network, separate management) is the accepted malware-analysis practice. FILia's "offline" requirement maps to CAPE `drop` plus no NIC at all. If network behaviour must be *observed* rather than just blocked, attach a NIC only to an isolated bridge or netns that holds an INetSim-style sinkhole and a pcap tap, with host default-DROP.

### Gaps
- No independent security review (audit report) of Kata versus direct VMM use was found. No published security audits of Cloud Hypervisor or Firecracker were retrieved in this session.
