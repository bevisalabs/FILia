# Observing program behaviour inside a sandbox VM (tamper-resistant monitoring + catalogue of abnormal OS interactions)

Research date: 2026-12-17. Source dates noted where known. Scope: how FILia should watch unzip/7z/unrar/bsdtar/ffmpeg/ImageMagick/ExifTool/poppler (later WinRAR/Explorer) inside throw-away KVM VMs so a hostile file cannot hide or forge the evidence, and what to capture.

## Q1. Out-of-guest monitoring: VM introspection (VMI), hypervisor tracing, and what commercial/open sandboxes use

### Takeaway
Real agentless VMI for malware analysis (DRAKVUF, DRAKVUF Sandbox) is mature only on **Xen + Intel CPUs (altp2m/EPT)**; on KVM, VMI depends on Bitdefender's out-of-tree KVMi patches that were never merged upstream and are pinned to an old kernel (5.4-era), and LibVMI-on-KVMi is slow (5-37x, up to 110x). For a pure-KVM design, the realistic "outside" observations are host-side: network capture on the tap device, QEMU block/disk tracing, post-run disk diff and full memory dump, plus in-guest telemetry streamed out immediately. Commercial leaders (VMRay, Joe Sandbox Hypervisor) use custom hypervisors, not stock KVM.

### Cited Findings
**DRAKVUF / DRAKVUF Sandbox (CERT Polska)**
- DRAKVUF Sandbox install guide (v0.20.0, with 2025-dated notes) has you install Xen first; the source route uses Xen 4.19.2; dom0 needs xen-evtchn/xen-privcmd/xen-gntdev modules; `draksetup test` checks setup — [DRAKVUF Sandbox getting started](https://drakvuf-sandbox.readthedocs.io/en/v0.20.0/usage/getting_started.html)
- "DRAKVUF is tightly coupled with altp2m feature, implemented only for Intel CPUs. Thus it's not possible to run it on a AMD CPU." Requires VT-x + EPT; cloud instances don't work, bare metal recommended (Equinix Metal, Scaleway tested), AWS EC2 Metal appears broken — [DRAKVUF Sandbox FAQ](https://github.com/CERT-Polska/drakvuf-sandbox/blob/master/docs/faq.rst)
- Latest docs warn the Xen package should come from the same DRAKVUF Sandbox release; cloud hosting unsupported; Hyper-V doesn't work — [DRAKVUF Sandbox docs](https://drakvuf-sandbox.readthedocs.io/en/latest/usage/getting_started.html)
- DRAKVUF build instructions pass `--disable-kvm` to LibVMI; project lists agentless monitoring of Windows and Linux kernel functions, mainly tested on Ubuntu 22.04 — [DRAKVUF project page](https://tklengyel.github.io/drakvuf)
- DRAKVUF README: guests supported "Linux 2.6.x – 6.x, 32 and 64-bit"; Intel VT-x with EPT required, AMD not supported; repo ships a Xen submodule; no KVM backend mentioned — [tklengyel/drakvuf](https://github.com/tklengyel/drakvuf)
- Academic use 2025/26: NDSS 2026 BYOVD paper built a kernel-control-flow tracing sandbox as a DRAKVUF plugin ("kernelmon") on Xen with Windows 10 guests; it argues "most public sandboxes inspect only user-mode activity, this kernel-level abuse typically flies under the radar" — [Monzani et al., NDSS 2026](https://s3.eurecom.fr/docs/ndss26_monzani.pdf)

**VMI on KVM (KVMi / LibVMI)**
- KVM-VMI project: VMI patches "currently developed by Bitdefender for KVM"; stable version KVMi-v7; kernel tree is a fork with two incompatible patch sets (Nitro and KVMi) — [KVM-VMI](https://github.com/KVM-VMI/kvm-vmi), [KVMi docs](https://kvm-vmi.github.io/kvm-vmi/master/kvmi.html)
- Bitdefender posted KVMi as RFC series repeatedly (v6 with 92 patches in Oct 2019; another in Oct 2021); a 2019 list post summarised "Xen: upstream since 2011 … KVM: patches under review since 2017". No evidence of a merge found — [lore.kernel.org v6](https://lore.kernel.org/kvm/20191003154233.GA4421@redhat.com/T/), [patchwork 2021](https://patchwork.kernel.org/project/kvm/cover/20211006173113.26445-1-alazar@bitdefender.com/)
- libkvmi needs a kernel built with CONFIG_KVM_INTROSPECTION and a QEMU with introspection support on the kvmi-v7 branch — [bitdefender/libkvmi](https://github.com/bitdefender/libkvmi)
- OSDI 2026 ("Inside Out", GOODKIT): LibVMI on KVM builds on KVMI; LibVMI pauses the VM for consistent views (prior work reports up to 9x slowdown) and routes every access through a KVMI socket; measured LibVMI slowdowns 5.15x–37.6x (up to 110x in one probe) vs 1.06x for GOODKIT; their host ran **Linux 5.4.24+** (i.e. the KVMi fork era) — [Teguia et al., OSDI 2026](https://www.usenix.org/system/files/osdi26-teguia.pdf)
- DFRWS 2022: implementing live Linux syscall tracing via LibVMI found memory reads "too slow" for live tracing — [DFRWS 2022 paper](https://dfrws.org/wp-content/uploads/2022/07/2022_usa_paper-live_system_call_trace_reconstruction_on_linux.pdf)

**Commercial / open sandboxes**
- VMRay: monitor runs as part of the hypervisor; analysis VMs run unmodified ("nothing for malware to detect"); uses virtualization extensions + "Intermodular Transition Monitoring"; agentless, no emulation/hooking; extracts TLS keys by introspecting guest memory from the hypervisor — [VMRay Technology Whitepaper (2024 PDF)](https://www.vmray.com/wp-content/uploads/2024/03/VMRay-Technology-Whitepaper.pdf). VMRay does not publicly name EPT; a USPTO patent on hypervisor-based monitoring uses EPT/VT-d to protect monitor memory, but ownership/implementation by VMRay not confirmed — [US 9589132](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/9589132)
- Joe Sandbox Hypervisor: uses Intel hardware virtualization, "custom hypervisor which does not derivate from … XEN and KVM"; Joe Sandbox Linux targets Ubuntu/CentOS (agent-based engine, separate from Hypervisor plugin) — [Joe Sandbox Hypervisor](https://www.joesecurity.org/joe-sandbox-hypervisor), [Joe Security blog](https://joesecurity.org/blog/68779205757215410)
- Hatching Triage (by ex-Cuckoo devs): Linux analysis uses a **custom in-guest kernel module "stahp"**, inspired by SystemTap, like its Windows kernel-driver approach; Linux signatures described as limited/early — [Triage for Linux blog](https://hatching.io/blog/triage-for-linux/)
- CAPEv2: "Linux guests don't have official CAPE support!"; Linux guest uses systemtap-runtime; optional community Tracee (eBPF) integration (Tracee 0.20.0 container) to highlight "fileless execution and syscall hooking"; recommends disabling firewall/NTP/auto-updates/snapd in guest to reduce noise — [CAPEv2 Linux guest docs](https://capev2.readthedocs.io/en/latest/installation/guest/linux.html). A 2024 CSIT write-up built strace-based Linux analysis on CAPEv2 and called Linux signatures immature — [CSIT tech blog](https://medium.com/csit-tech-blog/building-a-automated-linux-sandbox-for-malware-analysis-6fb1fb6cb7c2)
- ANY.RUN added Linux (Ubuntu 22.04.2) interactive analysis; MITRE ATT&CK mapping for Linux in Jan 2024 — [ANY.RUN Linux](https://any.run/cybersecurity-blog/linux-in-anyrun/), [release notes Jan 2024](https://any.run/cybersecurity-blog/release-notes-january-2024/). Internal monitoring method not documented publicly.
- SaMOSA (arXiv, Aug 2025): QEMU/KVM Linux sandbox; in-guest **Sysdig** for syscalls + **host-side** perf hardware counters on the QEMU process, tcpdump on the tap, QEMU built-in tracing for disk reads/writes, FakeNet in a separate container; authors note host-side monitoring avoids in-guest agents malware can detect/tamper. Survey: LiSa (QEMU+SystemTap), ELFEN (QEMU+eBPF), Limon/Detux outdated, Padawan closed; Cuckoo/CAPE Windows-focused — [SaMOSA, arXiv 2508.14261](https://arxiv.org/html/2508.14261v1)

### Inferences
- "Pure KVM" and "agentless VMI with syscall-level visibility" are currently in tension: the only production-grade open VMI sandbox needs Xen + Intel. If FILia insists on stock KVM, the trustworthy outside channels are: (a) network at the host tap (pcap; guest has no route anyway, so any packet is a finding), (b) QEMU block-layer tracing / disk overlay diff after the run (qcow2 overlay → mount read-only on host with libguestfs/qemu-nbd), (c) guest RAM dump from QEMU (`dump-guest-memory`) for Volatility, (d) exit status/crash/timeout of the VM itself. Syscall-level detail must come from inside the guest (see Q2) and be treated as "best-effort, tamper-evident", with the outside channels as ground truth.
- If the team later wants out-of-guest syscall tracing with high assurance, the evidence favours a second, Xen-based DRAKVUF backend (Intel host) over KVMi (unmaintained fork, old kernel, slow). This is a deliberate trade against the "pure KVM" preference and should be presented as such.
- For FILia's threat model (exploit in a parser such as libavcodec / ImageMagick / unrar), the attacker is a user-space process that may gain guest-root via a kernel exploit; in-guest monitoring is credible until guest-kernel compromise, after which only host-side channels remain trustworthy. Hence: stream in-guest events out before they can be erased, and treat "monitor silence / heartbeat loss" as a high-severity finding.

### Gaps
- No primary source found confirming any 2025/26 KVM backend for DRAKVUF, nor a current upstream status of KVMi beyond 2021 (absence of merge inferred, not confirmed by a rejection notice).
- Intel PT / EPT-breakpoint tracing on stock KVM for sandboxing: not researched to source level within budget (KVM supports Intel PT passthrough to guests, but no malware-sandbox source verified here).
- Joe Sandbox Linux, ANY.RUN and VMRay Linux internals (hooking points) are not publicly documented.

## Q2. In-guest monitoring and its trust limits; making in-guest data tamper-evident

### Takeaway
In-guest eBPF tools (Tracee, Tetragon, Falco), auditd and strace give rich syscall/LSM-level data, but they live in the same kernel the sample may compromise, and strace/ptrace is directly detectable by the sample. Best practice (as used by Triage, CAPE+Tracee, SaMOSA) is a kernel-level in-guest sensor run with higher privilege than the sample, whose events are pushed out of the VM immediately, combined with host-side ground truth. seccomp user-notify is explicitly *not* a security-policy mechanism.

### Cited Findings
- Tracee (Aqua, eBPF) ships default behavioural signatures incl. Anti-Debugging, Ptrace Code Injection, Kernel Module Loading, Fileless Execution, Dynamic Code Loading (write to executable memory), /proc/kcore read, /proc/<pid>/mem access & injection, process_vm_writev injection, Scheduled Tasks Modification, Docker socket abuse, Container device mount, /proc fops hooking, Syscall table hooking, LD_PRELOAD injection, ASLR inspection, cgroup release_agent/notify_on_release modification, core-dump config modification, default dynamic loader modification, Dropped Executables, Hidden executable file creation, Illegitimate Shell, stdio over socket (reverse shell), sudoers modification, sched_debug recon, SysRq config modification — [Tracee security events (dev docs)](https://aquasecurity.github.io/tracee/dev/docs/events/builtin/security-events)
- Tracee rule IDs changed across versions (e.g., fileless execution TRC-5 → TRC-105; dropped executable TRC-1022 → TRC-9); fileless execution keys off `sched_process_exec` of processes run from memory; Tracee can capture binaries executed via memfd_create()+execveat() — [Tracee fileless_execution](https://aquasecurity.github.io/tracee/dev/docs/events/builtin/man/security/fileless_execution), [AVD TRC-9](https://avd.aquasec.com/tracee/defense-evasion/trc9), [Aqua blog](https://www.aquasec.com/ebpf-container-tracing-malware-detection)
- Tetragon (Cilium, eBPF): TracingPolicies on kprobes/tracepoints/LSM hooks with in-kernel filtering; enforcement via return-value Override (only syscalls and security_* check functions) or Sigkill; docs warn SIGKILL "does not always stop the operation"; Override is stronger; monitoring vs enforcement modes — [Tetragon enforcement docs](https://tetragon.cilium.io/docs/concepts/enforcement/), [hook points](https://tetragon.cilium.io/docs/concepts/tracing-policy/_print/). Third-party note: security_ hook override needs kernel ≥5.7 and CONFIG_BPF_KPROBE_OVERRIDE, otherwise the kill silently never happens (unverified blog) — [DEV Community guide](https://dev.to/indra_gustiprasetya_a80a/tetragon-17-runtime-enforcement-block-processes-in-the-kernel-46p4)
- Falco: default rules file `/etc/falco/falco_rules.yaml`; only "stable" maturity rules load by default; rules include "Read sensitive file untrusted", "Launch Suspicious Network Tool on Host/in Container" — [Falco default rules](https://falco.org/docs/reference/rules/default-rules/), [Falco rules overview](https://falcosecurity.github.io/rules), [Sysdig rule changelog](https://docs.sysdig.com/en/docs/release-notes/falco-rules-changelog)
- seccomp user notification "is explicitly not intended as a method implementing security policy"; supervisor reading pointer args must avoid races (use SECCOMP_IOCTL_NOTIF_ID_VALID) — i.e. TOCTOU — [seccomp_unotify(2)](https://man.archlinux.org/man/seccomp_unotify.2.en.html)
- Sigma has Linux `process_creation` and auditd rules, e.g. "Audit Rules Deleted Via Auditctl" (auditctl -D, high) and security-tool disabling; native auditd a0/a1 fields are awkward and usually remapped — [detection.fyi Sigma rule](https://detection.fyi/sigmahq/sigma/linux/process_creation/proc_creation_lnx_auditctl_clear_rules/), [SigmaHQ discussion #2085](https://www.github.com/SigmaHQ/sigma/discussions/2085); Elastic's auditd detection engineering guide — [Elastic Security Labs](https://www.elastic.co/security-labs/blog/linux-detection-engineering-with-auditd)
- Triage uses a custom in-guest kernel module for Linux (not ptrace) — [Hatching](https://hatching.io/blog/triage-for-linux/); SaMOSA uses in-guest Sysdig (eBPF/kmod) — [arXiv 2508.14261](https://arxiv.org/html/2508.14261v1)
- SaMOSA/LiSa/ELFEN critique: SystemTap/eBPF need custom filters per event (better for debugging than comprehensive monitoring) — [arXiv 2508.14261](https://arxiv.org/html/2508.14261v1)

### Inferences (design recommendations for FILia, derived from the above)
- Replace `strace -f` as the primary sensor with an eBPF/LSM sensor (Tetragon or Tracee) running as guest-root while the tool runs as an unprivileged, no-capability user; keep strace only for debugging/baselining (ptrace is visible to the tracee via /proc/self/status TracerPid and blocks the sample's own ptrace, which is itself an anti-analysis signal).
- Tamper-evidence: sensor writes each event immediately to a host-owned channel (virtio-vsock or virtio-serial/console chardev captured by QEMU on the host), with sequence numbers + periodic heartbeat; the host records arrival time. Events already on the host cannot be erased by a later guest compromise; a gap in sequence numbers or a missing heartbeat = "monitor tampered/killed" finding. Never trust logs stored on guest disk.
- Harden the guest kernel so escalation attempts are *observable failures*: `kernel.modules_disabled=1` after boot, lockdown=confidentiality, `kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=3`, `io_uring_disabled=2`, user namespaces off for the sample user — attempts then show as denied syscalls the sensor records.
- Use Tetragon in *observe-only* mode by default (FILia wants evidence, not prevention); the VM boundary is the containment. Consider Override only for actions that would destroy evidence (e.g. killing the sensor).
- Keep FILia's existing host-side filesystem diff, now as a post-run diff of the qcow2 overlay mounted read-only on the host: this is ground truth that in-guest malware cannot forge.

### Gaps
- No primary source found on "Sysmon for Linux" maturity in 2026 (not fetched).
- Landlock as an observation tool: not researched; it is an enforcement (sandboxing) LSM, so it reduces attack surface but is not a monitor.
- No sourced benchmark of Tetragon vs Tracee vs Falco overhead in a VM sandbox.

## Q3. Catalogue of abnormal OS interactions to capture (archive/media/PDF tools and general)

### Takeaway
Most needed detections already exist as Tracee/Tetragon/Falco/Sigma rules; for parser tools the baseline is narrow (read input, write under output dir, exit), so nearly any exec, network, privilege, memory-permission or sensitive-read event is anomalous. Anti-analysis checks (CPUID hypervisor bit, RDTSC timing) are themselves useful signals.

### Cited Findings
- Existing rule coverage (Tracee): exec from memory (memfd), dropped executables, hidden executable creation, dynamic code loading/writable+executable memory, ptrace & /proc/pid/mem & process_vm_writev injection, LD_PRELOAD and dynamic loader modification, kernel module loading, syscall table and /proc fops hooking, /proc/kcore read, cron/scheduled task modification, sudoers modification, cgroup release_agent (container escape), core-dump config change, reverse-shell stdio-over-socket, illegitimate shell — [Tracee security events](https://aquasecurity.github.io/tracee/dev/docs/events/builtin/security-events)
- Falco: sensitive file reads by untrusted programs, suspicious network tools — [Falco rules](https://falco.org/docs/reference/rules/default-rules/)
- Sigma Linux: audit-rule deletion, disabling security tools — [detection.fyi](https://detection.fyi/sigmahq/sigma/linux/process_creation/proc_creation_lnx_auditctl_clear_rules/)
- Anti-analysis: CPUID leaf 1 ECX bit 31 = hypervisor present (0 on bare metal) and a hypervisor vendor leaf; RDTSC is the most common timing check; CPUID traps to the hypervisor so timing around it is a VM tell; trap-flag single-step around CPUID/RDTSC exposed a hypervisor bug (Unit 42, Lampion) — [anti-analysis course notes](https://web.cecs.pdx.edu/~dmcgrath/courses/malware/anti_analysis.html), [Longitudinal study of evasive techniques, arXiv 2112.11289](https://arxiv.org/pdf/2112.11289), [Unit 42 trap flag](https://unit42.paloaltonetworks.com/single-bit-trap-flag-intel-cpu/)
- Survey: evasion splits into detection-dependent (fingerprint the sandbox) and detection-independent (e.g., stalling/delays, triggers); malware increasingly prefers detection-independent tactics — [Afianian et al., arXiv 1811.01190 / ACM CSUR](https://ar5iv.labs.arxiv.org/html/1811.01190)

### Catalogue (synthesis; items with a rule source are marked [T]=Tracee, [F]=Falco, [S]=Sigma; others are FILia-specific inference)
1. Process: any execve/execveat by the tool beyond its known children (e.g. ImageMagick→gs delegates, ExifTool→perl) [T illegitimate shell]; exec from memfd/deleted file [T]; prctl PR_SET_NAME renames.
2. Privilege: setuid/setgid/setresuid, capset, writes to setuid binaries, sudo/su exec, sudoers change [T]; unshare/clone with CLONE_NEW*, setns, mount/umount/pivot_root, bpf(), perf_event_open, keyctl, userfaultfd, io_uring_setup (FILia already flags most).
3. Kernel: init_module/finit_module [T], kexec_load, /dev/mem, /proc/kcore [T], /proc/sys writes (core_pattern [T], sysrq [T]), syscall table hooking [T].
4. Injection / code: ptrace (any) [T], process_vm_writev [T], /proc/pid/mem [T], mprotect/mmap with PROT_EXEC on anonymous or writable memory, i.e. RWX/W→X [T dynamic code loading], LD_PRELOAD/ld.so.preload [T].
5. Filesystem: writes outside output dir, symlink/hardlink escapes, creation of executables or hidden executables [T], chmod +x, writes to persistence locations — crontab/cron.d [T], systemd (user) units, ~/.config/autostart, ~/.bashrc/.profile, ld.so.preload, authorized_keys; Windows guests later: Run/RunOnce keys, Startup folder, scheduled tasks, services.
6. Read canaries (honeytokens): ~/.ssh/id_*, /etc/shadow, ~/.gnupg, browser profile dirs, ~/.aws/credentials, password-manager files [F read sensitive file]; any open() of them = finding, since no parser needs them.
7. Network: socket() of AF_INET/AF_INET6/AF_PACKET/AF_NETLINK, connect/sendto/bind, DNS lookups, raw sockets (scan), stdio over socket [T]; host-side pcap on tap must be empty.
8. Recon / anti-analysis: CPUID/DMI reads (/sys/class/dmi/id/*), /proc/cpuinfo, /proc/self/status TracerPid checks [T anti-debugging], /proc/sched_debug [T], ASLR inspection [T], long sleeps/nanosleep, timing loops; uname, listing of /proc.
9. Crash / exploitation: fatal signals (SIGSEGV/SIGBUS/SIGILL/SIGABRT from glibc heap checks such as "malloc(): corrupted"), core dumps, abnormal exit codes, stack pivot indicators (stack pointer outside thread stack at syscall entry — needs kernel-level sensor), timeouts / CPU or memory blow-up (decompression bombs).
10. Sensor integrity: auditctl -D / audit rule deletion [S], killing or ptracing the monitor, bpf program detach, sequence-number gaps.

### Inferences
- Running sanitizer-instrumented builds (ASan/UBSan) of the parsers is the most direct way to turn silent memory corruption into a reliable signal; this is a FILia design suggestion, not sourced here.
- Hide the obvious VM tells cheaply (DMI strings, MAC OUI, disk model), but also *log* CPUID/DMI probing as a signal; full CPUID-bit hiding on KVM (`-cpu host,-hypervisor`, `kvm=off`) is possible but timing-based detection remains.

### Gaps
- No exact count of Sigma Linux rules retrieved; no fetched list of Tetragon's published example policies library.
- Stack-pivot detection in eBPF: no primary source verified.

## Q4. Memory forensics (Volatility 3) of the guest after the run

### Takeaway
A full RAM dump taken from the hypervisor after (or at timeout of) each run is cheap on KVM and is the only out-of-guest view of kernel-level tampering (hidden modules, syscall hooks, injected code) when VMI is unavailable. Volatility 3 needs an ISF symbol file matching the exact guest kernel — easy for FILia because guest images are fixed.

### Cited Findings
- Volatility 3 `linux.check_syscall` checks the syscall table (incl. ia32 table) for hooks — [Volatility 3 docs](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/linux/malware/check_syscall.html)
- `linux.hidden_modules` carves memory for kernel modules unlinked from the module list; moved under `linux.malware`; helpers deprecated with removal dated 2026-03-25 — [Volatility 3 docs](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/linux/malware/hidden_modules.html); DFRWS 2025 paper on detecting hidden kernel modules in memory snapshots — [DFRWS 2025](https://dfrws.org/wp-content/uploads/2025/05/Detecting-hidden-kernel-modules-in-memory-snapshots.pdf)
- Linux plugins need an ISF for the exact kernel (generate with dwarf2json); without it pslist returns nothing — [HTB blog](https://www.hackthebox.com/blog/how-to-create-linux-symbol-tables-volatility?hs_amp=true)
- VMRay uses hypervisor memory introspection, e.g. to extract TLS keys — [VMRay whitepaper](https://www.vmray.com/wp-content/uploads/2024/03/VMRay-Technology-Whitepaper.pdf); SaMOSA stores a VM snapshot per run — [arXiv 2508.14261](https://arxiv.org/html/2508.14261v1)

### Inferences
- When worth it: always capture (cost = seconds + disk), analyse automatically only when (a) the run has any finding, (b) the in-guest sensor went silent, or (c) a crash occurred — then run check_syscall, hidden_modules, modxview-like checks, pslist vs psscan, malfind, and compare against a clean baseline dump of the same image.
- Build the ISF once per guest image in the image pipeline.

### Gaps
- Volatility 3 Linux `malfind` semantics not verified from a primary source.

## Q5. Baselining normal behaviour per tool

### Takeaway
No source found describing per-tool baselines for unzip/ffmpeg/etc. in sandboxes; sandboxes instead reduce noise by stripping the guest (CAPE recommends disabling firewall, NTP, auto-updates, snapd). For FILia the tool set is small and fixed, so allow-list baselines are feasible and recommended.

### Cited Findings
- CAPE Linux guest: disable firewall, NTP sync, automatic updates, snapd; purge optional packages to reduce noise — [CAPEv2 Linux guest](https://capev2.readthedocs.io/en/latest/installation/guest/linux.html)
- Tetragon docs recommend running policies observe-only and confirming events before enforcing (third-party guide) — [DEV Community](https://dev.to/indra_gustiprasetya_a80a/tetragon-17-runtime-enforcement-block-processes-in-the-kernel-46p4)
- Falco/Sysdig changelogs show continual exception tuning to reduce false positives (e.g., "Read sensitive file untrusted" exceptions expanded 2022; network-tool rules tuned July 2024) — [Sysdig Falco changelog](https://docs.sysdig.com/en/docs/release-notes/falco-rules-changelog)

### Inferences
- Procedure: for each tool+version, run a corpus of benign and fuzz-generated files (incl. FILia's existing test corpus) in the exact guest image, record the set of (syscall/LSM event, path pattern, child exec, signal) tuples, store as a versioned allow-list; anything outside = finding with severity by catalogue category. Re-baseline on every guest image rebuild. Known benign deviations to expect: ImageMagick delegates (gs, etc.), ExifTool being perl (many opens of @INC), ffmpeg probing /proc/cpuinfo and /dev/dri, poppler font lookups (fontconfig cache).
- Minimise the guest (no network stack services, no cron/systemd timers firing during the run) so that any background noise is near zero.

### Gaps
- No public dataset or paper found with per-tool syscall baselines for archive/media/PDF parsers.
