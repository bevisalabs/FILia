# Drive jailed single-use KVM guests, trust only the outside

FILia should drop the Docker/Kata plan and drive its own VMM directly: **one cold-booted, single-use KVM guest per program run, launched by a FILia-owned Rust jailer (own UID, empty mount and network namespaces, seccomp, cgroups), with a minimal virtio-only device set, a read-only image, and a network card wired to a throw-away "sink" VM instead of to any host interface**. That is what the established malware sandboxes converge on: CAPEv2 (the engine behind VirusTotal's CAPE service), DRAKVUF, VMRay and Joe Sandbox all use full VMs, and none uses containers. The lesson they learned the hard way is that **evidence collected outside the guest (packets on the virtual wire, the disk the guest wrote, a RAM dump, VMM crashes) is ground truth, while anything an in-guest monitor reports can be forged once the sample owns the guest kernel**. The owner's "pure KVM" preference is therefore not a compromise. It is the more secure design, because Kata adds a general-purpose agent API, virtio-fs and the containerd stack between FILia and the boundary. To capture every internet call and network scan, the guest needs a NIC, but that NIC must never reach the host's IP stack (the 2026 "PwnEscape" breakout went through it). Frames should flow over a UNIX socket to a sink VM that answers every DNS query and accepts every TCP port, while both ends are recorded to pcap. The current test machine (a nested VM on a 2012 Sandy Bridge Xeon) can validate almost all of the functional design but none of the timing, side-channel or real-escape properties, so production needs a bare-metal host. Several 2026 CVE IDs that motivate parts of this design come only from secondary sources. They are flagged where used, and the design does not depend on any single one of them.

## Every mature malware sandbox uses full VMs, and Kata adds surface FILia does not need

The field splits into two monitoring philosophies on one isolation primitive, the full VM. **CAPEv2 and Cuckoo3 run under KVM/QEMU with a monitor inside the guest (API hooks, a debugger, an agent). DRAKVUF Sandbox runs on Xen with no guest agent at all, watching from the hypervisor through altp2m** ([DRAKVUF Sandbox docs](https://drakvuf-sandbox.readthedocs.io/en/v0.18.2/understanding_sandbox.html); [Check Point Research](https://research.checkpoint.com/2022/invisible-cuckoo-cape-sandbox-evasion/)). The commercial leaders split the same way. VMRay says its monitor is part of the hypervisor and that guest VMs run unmodified with no hooks **[vendor claim]** ([VMRay whitepaper](https://www.vmray.com/wp-content/uploads/2024/03/VMRay-Technology-Whitepaper.pdf)). Joe Sandbox Hypervisor is a custom hypervisor "which does not derivate from … XEN and KVM" **[vendor claim]** ([Joe Security](https://www.joesecurity.org/joe-sandbox-hypervisor)). Hatching Triage monitors Linux guests with a custom in-guest kernel module called "stahp" ([Hatching](https://hatching.io/blog/triage-for-linux/)).

VirusTotal publishes no isolation internals. Its documentation lists each sandbox, and every one except CAPE runs with the network mode "Direct; no internet". **For Linux it runs upstream CAPE (Ubuntu 22.04) next to its own Zenbox Linux**, and its Windows Zenbox runs on Google Cloud VMware Engine ([VirusTotal in-house sandboxes](https://docs.virustotal.com/docs/in-house-sandboxes)). So the honest answer to "is VirusTotal doing it like that?" is this: it uses throw-away VMs with no internet and host-side pcap, and its hypervisor and reset details are not public.

Kata Containers wraps the same VMMs (QEMU, Cloud Hypervisor, Firecracker) but adds three things. Each VM runs a long-lived kata-agent that "acts as the supervisor for managing the containers". Runtime and agent talk over a general ttRPC API on vsock. The bundle is usually shared into the guest over virtio-fs ([Kata architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md)). FILia needs none of these container semantics. Every one of them is extra trusted code and extra host↔guest interface, and virtio-fs in particular brings a shared-filesystem daemon on the host. Driving the VMM directly gives a smaller boundary that FILia can audit, and it is the same move the microVM operators made: Firecracker, E2B and Fly.io all run one microVM per workload behind a jailer ([Firecracker design](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md); [E2B infra](https://raw.githubusercontent.com/e2b-dev/infra/main/README.md); [Fly.io](https://fly.io/learn/firecracker-vm/)). The Kata VM cache in FILia's SANDBOX.md becomes unnecessary once FILia keeps its own pool of single-use VMs.

Owner's question about host software: the programs under test (unzip, 7z, unrar, bsdtar, ffmpeg, ImageMagick, ExifTool, poppler) belong only in the guest image. The analysis host needs only:

- the VMM;
- FILia itself;
- nftables;
- the offline analysers (pcap analysis, memory forensics, disk diff), each run confined because they parse hostile bytes.

The established open options do not fit as a whole. **CAPEv2 is the only mature, actively maintained open sandbox with a KVM backend, but it is GPLv3, Windows-first, and states that "Linux guests don't have official CAPE support!"** ([CAPEv2 Linux guest docs](https://capev2.readthedocs.io/en/latest/installation/guest/linux.html); [CAPEv2 LICENSE](https://github.com/kevoreilly/CAPEv2/blob/master/LICENSE)). Its Linux `zip.py` package also extracts with Python's `zipfile` rather than the real `unzip` or `7z`, which defeats FILia's purpose of exercising the real parsers ([CAPEv2 Linux packages](https://github.com/kevoreilly/CAPEv2/tree/master/analyzer/linux/modules)). DRAKVUF requires Xen and an Intel CPU, and its Sandbox product supports only Windows guests ([drakvuf-sandbox README](https://github.com/CERT-Polska/drakvuf-sandbox)). Cuckoo3 calls itself "not a production ready solution just yet" ([Cuckoo3 docs](https://cuckoo-hatch.cert.ee/static/docs/introduction/cuckoo/)). For the Linux path, FILia should build its own orchestrator on established patterns. For later Windows guests, CAPE is still a candidate as a separate service.

## A jailed, minimal QEMU per run fits FILia's requirements best

No VMM is escape-free. QEMU's history includes VENOM (CVE-2015-3456, floppy controller), CVE-2024-3446 (DMA reentrancy in virtio-gpu/-serial/-crypto) and virtio-snd bugs, including a public March 2026 escape write-up ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-3456); [SUSE](https://www.suse.com/security/cve/CVE-2024-3446/); [OtterSec](https://osec.io/blog/2026-03-17-virtio-snd-qemu-hypervisor-escape)). Firecracker, written in Rust, had CVE-2026-5747: an out-of-bounds write in its opt-in virtio-PCI transport that could "potentially execute arbitrary code on the host" ([AWS bulletin 2026-015](https://aws.amazon.com/security/security-bulletins/2026-015-aws)). The pattern matters more than the language: **every 2024–2026 escape example in the research sits in a non-essential or opt-in device**. QEMU's own policy treats only KVM-accelerated `microvm`, `pc` and `q35` machines with devices flagged "secure" as a security boundary ([QEMU security docs](https://www.qemu.org/docs/master/system/security.html)). The decisive control is therefore a minimal device set, whichever VMM is chosen.

The host kernel is part of the boundary too. **"PwnEscape" (disclosed October 2026) used a bug in the host kernel's IPv4 code on the virtio-net/TAP path to hijack a Firecracker vCPU thread and run code as root.** The demo ran without the jailer, and the article notes that the jailer's namespaces, chroot and seccomp would have limited post-exploitation ([iTnews](https://www.itnews.com.au/news/researchers-turn-pwnescape-linux-flaw-into-firecracker-breakout-630201)). The CVE number in that article (CVE-2026-99999) looks like a placeholder and is **unverified**, but the lesson holds without it: never let guest frames enter the host IP stack, and always jail the VMM.

| Criterion | QEMU (q35 / microvm), minimal devices | Cloud Hypervisor | Firecracker |
|---|---|---|---|
| VMM language / device surface | C, large codebase; surface controlled by config and `secure` flag ([QEMU](https://www.qemu.org/docs/master/system/security.html)) | Rust, "minimal emulation" ([CH README](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/README.md)) | Rust, virtio-net/blk/vsock only ([design](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)) |
| Windows guests (WinRAR, Explorer later) | Yes; CAPE's standard platform | Yes per README (Win 11 / Server 2025); earlier reports of no video output ([Cyberus](https://cyberus-technology.de/en/articles/windows-11-on-chv/)) | No |
| NIC without a host TAP | Socket netdevs to a userspace peer (unverified in fetched docs) | Not researched | TAP only |
| Host-side pcap and RAM dump built in | `filter-dump` (unverified), `dump-guest-memory` ([QEMU commit](https://qemu.googlesource.com/qemu/+/2da91b54fe98faa8676264ac6e5a3aac5b69bec2%5E%21)) | Not researched | No |
| Reference jailer | libvirt sVirt, or own | Own (seccomp/landlock options unverified) | `jailer` ([jailer.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)) |

**Recommendation: QEMU/KVM as the single VMM, driven directly by FILia.** Use the `microvm` or `q35` machine type for Linux and `q35` with OVMF for Windows. It is the only option that covers both guest families, keeps network frames out of the host kernel through socket netdevs, and has host-side pcap and memory dumps built in. The price is a C device model, which FILia offsets by allowing only a handful of devices and wrapping the process in a strict jail. This is a judgement call on partly unverified features, and the steelman for the alternative is real: Firecracker's Rust device model is far smaller and its jailer is a published reference. FILia's VMM driver should therefore sit behind a narrow trait, so that Cloud Hypervisor can be benchmarked as the Linux backend once its NIC and seccomp options are verified.

The jail follows Firecracker's production guide and QEMU's own policy ([Firecracker prod-host-setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md); [QEMU security](https://www.qemu.org/docs/master/system/security.html)). Each VMM process gets:

- a unique unprivileged UID/GID;
- a pivot_root into an empty directory holding only its disk files and sockets;
- new mount, PID, IPC, UTS and network namespaces;
- no capabilities and `no_new_privs`;
- QEMU's `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny` (option semantics taken from general knowledge, **verify for the QEMU version used**);
- an AppArmor/SELinux profile;
- cgroup v2 memory, CPU and pids limits;
- only `/dev/kvm` plus pre-opened file descriptors;
- QMP on a local UNIX socket owned by the orchestrator;
- an overwatcher that SIGKILLs hung VMMs.

The device list is closed:

- read-only virtio-blk for the root image;
- read-only virtio-blk for the sample;
- a writable scratch disk;
- a write-only results disk;
- one virtio-serial port for telemetry;
- one userspace virtio-net with no `vhost=on`.

Everything else is off: floppy, USB, sound, GPU/3D, SPICE, virtio-fs, balloon, PCI passthrough and qemu-guest-agent. Avoid QEMU's vsock in particular. It is backed by the host kernel's `vhost_vsock` module, which drew CVE-2026-53365 (Red Hat 7.8) and CVE-2026-23086 this year ([Red Hat](https://access.redhat.com/security/cve/CVE-2026-53365); [NVD](https://nvd.nist.gov/vuln/detail/cve-2026-23086)). Blacklist `vhost_net` and `vhost_vsock` on the analysis host, since CVE-2019-14835 shows vhost-net can be a guest-to-host kernel escape ([Red Hat](https://access.redhat.com/security/vulnerabilities/kernel-vhost)).

Data flows across this boundary in one direction at a time, and FILia parses everything as hostile:

- **In:** the sample arrives as raw bytes on a block device. There is no filesystem to parse, and the root is a read-only erofs/squashfs image.
- **Telemetry out:** events stream over virtio-serial into a host-side Rust reader that enforces a length-prefixed schema with size, rate and time caps.
- **Files out:** extracted members leave as a tar stream on the results disk. The host reads that disk only after the VM is destroyed, and parses only tar headers, which FILia already does today.
- **Recursion:** members to open recursively go into a fresh VM, never onto the host.

This rule comes straight from the field's history. **Cuckoo let malware "upload arbitrary files from the virtual machine to the host system" from version 0.6 until 1.1.1** because its path check missed absolute paths ([SecurityWeek](https://www.securityweek.com/critical-vulnerability-found-cuckoo-sandbox/)). A Cure53 audit later found the Cuckoo web interface reachable from inside an analysis VM ([Cure53](https://webcf.waybackmachine.org/web/20210428060101/https://cure53.de/pentest-report_cuckoo.pdf)).

## One VM, one sample, then destroy: the warm pool must not clone snapshots

Snapshot restore is tempting for speed, but Firecracker's documentation is blunt: **"we consider resuming execution from the same state more than once insecure"**. Loading one snapshot into many VMs means "identifiers, random numbers, and tokens meant for single use may be used twice" ([Firecracker snapshot docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)). VMGenID reseeds the guest kernel's random pool (Linux ≥5.18), but userspace state, the clock and identical ASLR layouts are still duplicated. Snapshot files are also trusted input, protected only by a CRC64, and Firecracker "does not defend against crafted ones" (same source).

In an exploit sandbox, identical ASLR across clones means an attacker who learns the layout once can reuse it. No source quantifies that risk, but it is reason enough not to clone. FILia's existing analysis in SANDBOX.md already rejects VM templating for the same reason: shared memory opens cross-VM side channels.

The pool should therefore be **N distinct VMs, each cold-booted from the hash-pinned read-only image, idling until it receives exactly one job, then destroyed**. Each VM gets a fresh scratch overlay on tmpfs, deleted afterwards. Booting happens off the critical path, so performance stays acceptable, and boot latency stops mattering once the pool is deeper than the run rate.

The pool needs a way to hand a sample to a VM that is already booted. One option is to pre-attach an empty "sample slot" block device that the host fills just before sending "go"; this needs a test for cache coherence with `cache=none`. The other is to stream the sample over the control channel into a size-capped guest tmpfs. Disk hotplug through QMP would also work, but it exercises more QEMU code and should be avoided.

Snapshot restore should only be revisited if the boot rate becomes the bottleneck. Even then it must follow Firecracker's rule: one snapshot loaded into exactly one VM, plus VMGenID, re-exec of the agent so ASLR is fresh, and a clock set from the host. Windows guests boot slowly, so for them a libvirt-style revert of a disk overlay, combined with a fresh boot, is the conservative choice.

## Trust the wire and the disk, not the guest

On stock KVM, the gold standard of agentless syscall-level introspection does not exist in production form. **DRAKVUF needs Xen plus Intel altp2m ("not possible to run it on a AMD CPU").** KVM's introspection patches (KVMi, from Bitdefender) were posted as RFCs from 2017 to 2021, apparently never merged, and remain tied to an old kernel fork. A 2026 OSDI paper measured LibVMI-on-KVM slowdowns of **5.15×–37.6×** ([DRAKVUF FAQ](https://github.com/CERT-Polska/drakvuf-sandbox/blob/master/docs/faq.rst); [KVM-VMI](https://github.com/KVM-VMI/kvm-vmi); [OSDI 2026](https://www.usenix.org/system/files/osdi26-teguia.pdf)). Pure KVM therefore means splitting observation into a trusted outside layer and a rich but forgeable inside layer, and treating any disagreement between them as a finding. The SaMOSA research sandbox (QEMU/KVM, 2025) uses exactly that split ([arXiv 2508.14261](https://arxiv.org/html/2508.14261v1)):

- in-guest Sysdig;
- host-side perf counters;
- tcpdump on the tap;
- QEMU disk tracing;
- FakeNet in a separate container.

The **outside layer** is the verdict. It consists of:

- the pcap and sink logs;
- a host-side diff of the scratch disk;
- an on-demand RAM dump;
- VMM-level facts: QEMU crash, guest panic, timeout, out-of-memory, disk full.

To make the disk diff complete, the guest mounts its root as an overlayfs with the read-only image as the lower layer and the scratch disk as the upper layer. **Every write anywhere in the guest then lands on one disk the host can diff**, which is the VM equivalent of the Docker diff FILia trusts today.

The **inside layer** is an eBPF sensor running as guest root, observe-only, while the tools run as an unprivileged user with the existing canary home. Tracee and Falco are both Apache-2.0; Tetragon is an alternative whose licence was not checked in this research. The sensor writes every event immediately to the virtio-serial port, with sequence numbers and a heartbeat. **Events already on the host cannot be erased by a later guest compromise, and a sequence gap or a missed heartbeat is itself a high-severity finding** ("monitor tampered"). Tracee already ships rules for most of what FILia cares about, including fileless execution, dynamic code loading, ptrace and `/proc/<pid>/mem` injection, LD_PRELOAD, kernel module loading, syscall-table hooking and reverse shells ([Tracee security events](https://aquasecurity.github.io/tracee/dev/docs/events/builtin/security-events)).

`strace` should become a debugging tool only. A tracee can see it through TracerPid, and the hardened guest disables ptrace anyway. The guest kernel should turn escalation into observable failure:

- `kernel.modules_disabled=1` once the sensor is loaded;
- lockdown=confidentiality;
- `unprivileged_bpf_disabled=1`;
- `yama.ptrace_scope=3`;
- `io_uring_disabled=2`;
- no user namespaces for the sample user.

Do not use seccomp user-notify as a control. Its man page says it "is explicitly not intended as a method implementing security policy" ([seccomp_unotify(2)](https://man.archlinux.org/man/seccomp_unotify.2.en.html)).

### What counts as abnormal for a parser

A file parser's baseline is narrow: it reads the input, writes under the output folder and exits. Almost anything else is a finding. The catalogue below folds the research into FILia's existing FM-100…110 scheme. [T] marks Tracee rules ([Tracee](https://aquasecurity.github.io/tracee/dev/docs/events/builtin/security-events)), [F] Falco rules ([Falco](https://falco.org/docs/reference/rules/default-rules/)) and [S] Sigma rules ([detection.fyi](https://detection.fyi/sigmahq/sigma/linux/process_creation/proc_creation_lnx_auditctl_clear_rules/)). Unmarked items are FILia-specific inference.

| Category | Capture | Trusted source |
|---|---|---|
| Network | any non-baseline frame; DNS query; TCP SYN/UDP to any address; ARP for non-sink addresses; mDNS/LLMNR/NetBIOS/SSDP; `socket(AF_INET/INET6/PACKET/NETLINK)`, raw sockets, stdio-over-socket [T] | pcap + sink (outside); sensor for process attribution |
| Process | exec beyond the tool's known children (e.g. ImageMagick→gs, ExifTool→perl), exec from memfd/deleted file [T], shells [T] | sensor; RAM dump on anomaly |
| Privilege / escape prep | setuid family, capset, unshare/setns/mount, bpf, perf_event_open, keyctl, userfaultfd, io_uring_setup, sudoers change [T] | sensor (denied attempts still logged) |
| Kernel | module load [T], kexec, /dev/mem, /proc/kcore [T], core_pattern/sysrq writes [T], syscall-table hooks [T] | sensor; Volatility `check_syscall`/hidden modules |
| Code injection | ptrace, process_vm_writev, /proc/pid/mem, W→X or RWX memory, LD_PRELOAD / ld.so.preload [T] | sensor; RAM dump |
| Filesystem | writes outside the output folder, link escapes (FILia's link walk), new or hidden executables [T], persistence (cron [T], systemd units, autostart, shell rc files, authorized_keys) | scratch-disk diff (outside) |
| Read canaries | opens of ~/.ssh keys, /etc/shadow, ~/.gnupg, cloud credentials, browser profiles [F] | sensor |
| Recon / anti-analysis | DMI/CPUID probing, /proc/self/status TracerPid, /proc/sched_debug [T], ASLR inspection [T], long sleeps | sensor |
| Exploitation side effects | SIGSEGV/SIGABRT ("malloc(): corrupted"), core dumps, CPU/memory blow-up, scratch disk full | VMM + exit status |
| Sensor integrity | audit rule deletion [S], killing or tracing the sensor, seq gap, heartbeat loss, guest panic | host channel bookkeeping |

FILia should build a per-tool allow-list baseline by running each tool and version over its benign corpus in the exact guest image, and rebuild the baseline with every image. No published per-tool baselines exist for these parsers. Known benign deviations include ImageMagick delegates, ExifTool's many `@INC` opens, ffmpeg probing `/proc/cpuinfo`, and poppler's fontconfig lookups.

One addition goes beyond what the sources say. An optional second pass with ASan/UBSan builds of the same parsers would turn silent memory corruption into a loud signal, even when an exploit fails to complete.

### Anti-evasion matters less for parsers than for executables

A crafted archive or image triggers its bug deterministically when the tool opens it, before any environment check can run. Evasion only becomes relevant for second-stage shellcode, and the research found no data on how often document or archive exploits check for VMs.

Full KVM hiding is not achievable. The kernel's own documentation says masking KVM CPUID features is "not always guaranteed to work", and timing-hiding patches are unofficial forks whose authors say they fail ([kernel docs](https://docs.kernel.org/6.14/virt/kvm/x86/cpuid.html); [kvm-rdtsc-hack](https://github.com/LWSS/kvm-rdtsc-hack)). Running a forked KVM would also break the "keep the host patched" rule.

FILia should do the cheap cosmetics instead:

- realistic SMBIOS through `-smbios`;
- a real SSD model and serial;
- a vendor MAC OUI;
- a plausible disk size, RAM and vCPU count;
- a normal hostname and user;
- no QEMU guest agent;
- a correct clock.

It should log every CPUID/DMI probe as a signal. For Windows guests it should invest more: CAPE-style QEMU/SeaBIOS string patches, user artefacts, human-interaction simulation, and pafish/al-khaser as a regression score per image build ([CAPE kvm-qemu.sh](https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/kvm-qemu.sh); [VMRay on Pafish](https://www.vmray.com/a-pafish-primer/)).

## Capture every network attempt through a sink VM with no route out

A guest with no network card only ever sees "network unreachable". The only evidence is then in-guest tracing, which a compromised guest can suppress. The containment literature therefore goes the other way. The GQ paper (IMC 2011, six years of operation) starts "from a complete default-deny" and *reflects* all outbound traffic to a sink server that accepts anything, so "we understand the extent to which the specimen comes alive". It also warns that malware "changes its behavior once it detects suspiciously diminishing connectivity" ([GQ paper](https://cryptosec.ucsd.edu/miscpapers/IMCGQ.pdf)). FortiSandbox, Kaspersky, Triage, ANY.RUN and CAPE's `inetsim` mode all provide simulated internet for the same reason ([Fortinet](https://docs.fortinet.com/document/fortisandbox/3.2.3/administration-guide/862556); [Kaspersky](https://support.kaspersky.co.uk/sandbox/188104); [Hatching](https://hatching.io/blog/tt-2021-08-19/)).

CAPE's own model is weaker than FILia needs. It routes with `ip_forward=1` and NAT, so containment depends on iptables state that, as CAPE itself warns, Docker can break ([CAPEv2 routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)). FILia should invert that, so that containment rests on topology and firewall rules are only the second layer:

1. Each analysis gets a sealed network namespace containing only `lo`, with no veth and no route.
2. Inside it, the sample VM's userspace virtio-net is connected by a QEMU socket/stream netdev (UNIX socket) to the NIC of a **single-use sink VM**. Frames never touch the host IP stack, which closes the PwnEscape path. These netdev details come from QEMU knowledge rather than fetched docs and must be verified for the QEMU version used.
3. The sink VM runs a small FILia-owned Rust sink, following GQ's "a mere 100 lines of code" catch-all idea and the pattern used by FakeNet-NG and INetSim:
   - wildcard DNS that logs qname, qtype and the resolver used;
   - handshakes accepted on every TCP port, keeping the first N bytes;
   - minimal HTTP 200/404 answers;
   - UDP payloads logged;
   - TLS ClientHello and SNI captured;
   - proxy-ARP for a whole /24, so a scan proceeds past ARP and shows its intent.
4. Both QEMU processes record the link with `filter-dump`. A sample that escapes into its own QEMU process could forge that process's pcap but not the sink side's, so FILia keeps both pcaps and cross-checks them.

Fake services parse attacker input, so they belong in their own VM, not in the host's root namespace. INetSim (Perl, last copyright 2020) and FakeNet-NG (Python) are not hardened, and CAPE itself suggests a separate VM for InetSim "to avoid any possible leaks" ([INetSim](https://www.inetsim.org/documentation.html); [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng); [CAPE routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)). There should be **no forwarding code path at all**: no "internet", Tor or VPN mode, even as an option.

The host keeps a second layer of defence:

- `ip_forward=0` for IPv4 and IPv6;
- a root-namespace nftables `forward` chain with policy drop;
- no `br_netfilter`;
- ideally no uplink at all, or a separate management NIC/VLAN with an allow-list;
- a startup self-test that tries to egress from a test namespace and refuses to run if it succeeds.

Scan detection is easy at sandbox scale, because a fresh single-file VM has an almost empty baseline. Zeek's `scan.zeek` defaults (25 hosts or 15 ports) are far too high for this setting and can be lowered with `&redef` ([Zeek docs](https://docs.zeek.org/en/lts/scripts/policy/misc/scan.zeek.html)). Simpler FILia heuristics over the pcap are stronger. Any of the following is a finding:

- ARP for more than one non-sink address;
- ICMP echo to more than one address;
- SYNs to more than a few distinct (IP, port) pairs;
- any mDNS, LLMNR, NetBIOS or SSDP traffic;
- PTR sweeps;
- SMB or RDP to the local subnet.

IPv6 neighbour discovery and MLD are guest baseline noise and should be filtered out. The Emerging Threats Open rule licences vary by SID range and are unresolved for some third-party files ([ET community](https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396)), so FILia should ship its own heuristics plus Zeek's BSD scripts rather than bundle ET rules. Process attribution comes from the in-guest sensor. **Packets on the wire that the sensor did not report are a tampering signal, not a discrepancy to smooth over.**

## Post-run forensics without letting the host parse hostile bytes

The host kernel must never mount a disk the guest wrote. libguestfs states this plainly: "You should never mount an untrusted guest filesystem directly on your host kernel". Filesystem drivers are a proven fuzzing target. Janus found 90 bugs with 32 CVEs, and Hydra found 59 memory errors ([libguestfs security](https://libguestfs.org/guestfs-security.1.html); [Janus](https://sanidhya.github.io/pubs/2019/janus.pdf); [Hydra](https://gts3.org/assets/papers/2019/kim:hydra.pdf)).

FILia should collect two views and compare them:

- **The guest's own view.** After the tool exits, the in-guest collector writes an `lstat`-based JSON manifest and a tar of the outputs to the results disk. The host treats both as untrusted and checks symlinks lexically, as today.
- **An independent view.** The host diffs the scratch disk with a memory-safe userspace reader such as the Rust `ext4-view` crate (`#![forbid(unsafe_code)]`), running in its own seccomp-confined, unprivileged, network-less process ([ext4-view](https://docs.rs/crate/ext4-view/latest)).

The scratch filesystem should be created fresh by the host with a minimal ext4 feature set. Two points are unverified: whether `ext4-view` handles overlayfs whiteouts and xattrs, and whether it is fuzzed. For Windows guests, `virt-diff --format=qcow2 --checksum --csv` and `virt-win-reg` run inside libguestfs's own throw-away appliance VM. That is acceptable, but it still needs an unprivileged user, because libguestfs has had CVEs from hostile images, such as CVE-2022-2211 ([virt-diff](https://libguestfs.org/virt-diff.1.html)). Pass the disk format explicitly every time: CVE-2010-3851 let a raw image pose as qcow2 with a backing file pointing at host files.

Memory forensics is cheap insurance. Take a QEMU `dump-guest-memory` at the end of every run, and analyse it only on triggers:

- any finding;
- sensor silence;
- a crash or timeout.

On a trigger, run Volatility 3's `linux.check_syscall`, hidden-module detection, pslist versus psscan and malfind against a clean baseline dump. Volatility needs an exact-match ISF symbol file generated with `dwarf2json` from the guest's debug vmlinux. FILia controls the guest kernel, so it can build that file once per image ([Volatility 3 symbol tables](https://volatility3.readthedocs.io/en/latest/symbol-tables.html); [check_syscall](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/linux/malware/check_syscall.html)). Two caveats apply. Whether Volatility automatically stacks QEMU's ELF dump is unverified and needs a test. Volatility also parses attacker-controlled kernel structures, so it runs confined with timeouts, ideally inside a separate forensics VM.

## Host hardening and what to reuse versus build

The production analysis host should be **dedicated bare metal** whose only job is running these VMs. The settings below follow Firecracker's production guide, the kernel's L1TF guide and KSM research ([Firecracker prod-host-setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md); [kernel L1TF guide](https://docs.kernel.org/admin-guide/hw-vuln/l1tf.html); [CAIN](https://www.nebelwelt.net/files/15WOOT.pdf)):

- **Patching:** a minimal, patched stable distribution with early microcode.
- **SMT off:** `mitigations=auto,nosmt l1tf=full,force`. The default `l1tf=flush` "leaves SMT systems vulnerable when running untrusted guests with EPT enabled".
- **Nested virtualization off:** `kvm_intel.nested=0`, so analysis guests never see VMX.
- **KSM off:** CAIN broke a KVM guest's ASLR through page deduplication in under 5 hours, and short-lived VMs gain little from KSM anyway.
- **Memory:** swap off and ECC RAM.
- **Storage:** images on a separate read-only, hash-pinned partition, and overlays on tmpfs.
- **Network:** no route to the scanned data. Samples are pushed in through a one-way queue, results leave as validated JSON, and admins reach the host only over a management interface.
- **Logging:** logs and pcaps are shipped off-box, append-only.
- **Alerting:** any VMM crash during a run is treated as a possible escape attempt.

A startup self-test reads `/sys/devices/system/cpu/vulnerabilities/*`, the SMT, KSM and nested states and the egress test, and refuses to run if any of them is wrong.

FILia is AGPL with planned dual licensing, so everything it links must be permissive. GPL tools are fine as separate programs.

| Component | Choice | Licence position |
|---|---|---|
| VMM | QEMU, separate process | GPLv2, separate program: fine |
| Jailer, orchestrator, pool, channel parsers, sink, pcap heuristics, manifest/diff logic | **build** in Rust | FILia's own |
| ext4 reader | `ext4-view` crate (linked) | licence not checked in the research: verify it is permissive |
| In-guest sensor | Tracee or Falco | Apache-2.0 ([Tracee](https://github.com/aquasecurity/tracee); [Falco](https://github.com/falcosecurity/falco)); runs in the guest, not linked |
| Network analysis | Zeek (BSD scripts); own heuristics; Suricata optional | Suricata GPLv2 as a separate program; avoid bundling ET rules |
| Memory forensics | Volatility 3, separate program | licence not checked in the research: verify |
| Windows disk diff | libguestfs `virt-diff`/`virt-win-reg`, separate programs | separate program |
| Windows behaviour (later) | CAPEv2 via REST on its own host, or FILia-native | GPLv3; REST-only use is the "separate program" case, but get legal confirmation for a combined appliance |
| Agentless Windows VMI (optional later) | DRAKVUF | GPLv2 with exceptions; needs Xen + Intel, so it breaks "pure KVM" |

## Recommended architecture and ordered plan

The target architecture, from the outside in, has these layers:

1. **Host.** A dedicated bare-metal host, hardened as above, with no uplink. FILia's orchestrator takes samples from a one-way queue.
2. **Per analysis.** The orchestrator creates a sealed netns and starts two jailed QEMU processes: a single-use sample VM and a single-use sink VM, joined by a socket netdev, with pcap at both ends.
3. **Sample VM.** It boots a hardened guest kernel from a read-only erofs root and has an overlayfs upper on a fresh scratch disk. The sample arrives as raw bytes. Each tool runs as an unprivileged user with canary files around it, while an eBPF sensor streams sequenced events and a heartbeat over virtio-serial. Outputs leave as a tar on a results disk.
4. **After the VM is destroyed.** In confined processes, FILia parses the results tar and manifest, diffs the scratch disk, analyses the pcaps and sink log, optionally runs Volatility on the RAM dump, and maps everything to FM-1xx findings. The Docker backend survives only as a development fallback behind `allow_shared_kernel`.

| Step | Work | Exit criterion | On the nested test VM? |
|---|---|---|---|
| 1 | Install QEMU, nftables and tcpdump on the test VM. Set the L1's `kvm_intel.nested=0` for analysis guests and tighten `/dev/kvm` (currently mode 0666) to a group. | Self-test reports nested off for guests | Yes |
| 2 | Rust jailer plus a minimal QEMU boot: read-only root and serial only, with the full namespace, seccomp, AppArmor and cgroup set. | Boots; `/proc/<qemu>/status` shows no caps; denied syscalls kill QEMU | Yes |
| 3 | Guest image pipeline: reproducible build of today's filia-sandbox toolset into erofs, a custom kernel with lockdown and hardening sysctls, an ISF via dwarf2json, a hash manifest. | Image hash pinned; tools run | Yes |
| 4 | I/O channels: raw sample disk, virtio-serial schema, results-tar disk. Fuzz the host parsers with cargo-fuzz. | Malformed or oversized guest output never crashes the host side | Yes |
| 5 | Port the runner and FM-100…110 to the VM backend, and rerun SANDBOX.md tests 3, 6, 7, 10 and 12 against it. | Parity with the Docker findings on the hostile corpus | Yes |
| 6 | Network: sealed netns, sink VM, dual pcap, scan heuristics, egress self-test. Scripted test guests run curl, DNS lookups, nmap-style sweeps, mDNS and raw sockets. | Every attempt appears in pcap and sink log; no packet leaves the namespace | Yes |
| 7 | eBPF sensor, sequencing, heartbeat. Tamper tests kill the sensor, flood the channel, and fill the disk. | Each tamper test yields a "monitor" finding | Yes |
| 8 | Out-of-band scratch-disk diff and the guest-vs-host comparison; RAM dump plus a Volatility trigger. | A planted file hidden from the manifest is caught by the diff | Yes (memory dumps slow) |
| 9 | Warm pool of cold-booted single-use VMs, watchdog, crash handling, load test. | No VM is ever reused; a crashed VMM yields a finding | Function yes; **throughput no** |
| 10 | Validation corpus: public PoCs for known CVEs in the tool versions (an older image), per-tool baselines, an anti-evasion score. | Known-bad samples flagged; benign corpus clean | Synthetic and public PoCs only |
| 11 | Bare-metal production host: SMT, KSM, microcode and mitigation checks, management VLAN, off-box logging, then repeat steps 5–10. | Self-test green; benchmarks recorded | **No, needs bare metal** |
| 12 | Windows guests: q35 + OVMF, virt-diff/virt-win-reg, the WinRAR/Explorer runner, anti-evasion work; decide between CAPE over REST and FILia-native. | Windows parity tests pass | Functionally yes, slowly |

The test machine was inspected directly for this report. It is an Intel Xeon E5-2630 first generation (Sandy Bridge-EP, 2012), exposed to the L1 guest with `vmx`, `ept`, `vpid`, `flexpriority` and `vnmi`, but without `ept_ad`. It runs kernel 7.3.6-arch, has KVM nested=Y, KSM off and SMT control "notsupported", and reports "MDS: … SMT Host state unknown". QEMU, Cloud Hypervisor, Firecracker, tcpdump, Zeek and libguestfs are not installed; Docker is.

**What it can validate:** everything functional, meaning the jail, the device set, the channels, image building, detection logic, the sink and pcap, tamper handling, forensics and pool lifecycle.

**What it cannot validate:**

- Performance and timing. Nested KVM on Sandy Bridge lacks hardware VMCS shadowing, Firecracker itself calls nested "not well tested", and boot and restore numbers would be inflated and noisy.
- Side-channel posture. SMT, microcode and L1TF settings belong to the unknown L0 host.
- The real cost of an escape. An escape from L2 lands in an L1 that shares L0 with other tenants.
- Anti-evasion appearance. Guests see a stack of two hypervisors.

The test machine should therefore handle synthetic hostile samples and public PoCs only, not live malware campaigns.

Unverified items to resolve before relying on them:

- **Secondary-source-only 2026 CVE claims:**
  - CVE-2026-122192 (Firecracker, Red Hat entry only);
  - the PwnEscape CVE number;
  - "Zapscape" CVE-2026-64561 and CVE-2026-99312 (nested KVM);
  - CVE-2026-1386 (Firecracker jailer, from a preprint);
  - the 2026 vhost IOTLB PoC;
  - CVE-2026-120453 (The Sleuth Kit).
- **QEMU features:** socket/stream netdevs, `filter-dump` and `-sandbox` semantics in the version FILia pins.
- **Other components:** Cloud Hypervisor's seccomp/landlock options, `ext4-view`'s licence and fuzzing status, Volatility's licence, and whether Volatility accepts QEMU ELF dumps.

## Conclusion

Security and observability point the same way here. The configuration that isolates best is also the one that sees most: no shared kernel, no general agent API, no host IP stack in the data path, and single-use VMs. In it, every network attempt becomes a packet on a wire that FILia owns, and every write becomes a block on a disk FILia reads after the guest is dead. That turns FILia's current trust model, where the outside diff is the verdict and strace adds detail, into a stronger one. The pcap, the scratch-disk diff and the RAM dump give the verdict. The eBPF sensor gives attribution. When the outside and inside layers disagree, that disagreement is a first-class finding, which is the one thing no in-guest-only sandbox can offer.

The real strategic choice comes later, with Windows. Pure KVM cannot provide agentless, tamper-proof syscall visibility, because only Xen-based DRAKVUF or proprietary hypervisors do. FILia should build the Linux path now on jailed QEMU. It should keep the VMM driver abstract, and treat "add a DRAKVUF/Xen backend for Windows" as a deliberate, separately justified exception if in-guest monitoring of WinRAR and Explorer proves too easy to blind.
