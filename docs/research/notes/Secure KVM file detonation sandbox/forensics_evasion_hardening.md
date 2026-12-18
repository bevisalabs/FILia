# Safe post-run forensics, anti-evasion and analysis-host hardening for a KVM file-detonation sandbox (FILia)

Research date: 2026-12-17. Source dates are given where known. Tool-call budget was limited (~17 calls). Items without a fetched source are in the Gaps sections or marked as inference.

## 1. Safe disk forensics of attacker-written guest disks

### Takeaway
Never let the host kernel parse a disk the guest wrote. Filesystem drivers are a proven, fuzzable attack surface: Janus found 90 bugs and 32 CVEs; Hydra found 59 memory errors plus semantic bugs. For FILia, the best order of choices is: (a) in-guest manifest plus an exported results tarball, treated as untrusted data; (b) a diff of the qcow2 overlay against the base, computed by a pure-userspace, memory-safe parser (for example the Rust `ext4-view` crate, which has `#![forbid(unsafe_code)]`) running in a sandboxed unprivileged process; (c) libguestfs `virt-diff`, which runs in its own throw-away appliance VM, for richer comparisons and for Windows (NTFS/registry). Use a simple guest filesystem (ext2/ext4 without exotic features), and pass the disk format explicitly every time.

### Cited Findings
- libguestfs docs: "You should never mount an untrusted guest filesystem directly on your host kernel (eg. using loopback or kpartx)." Kernel filesystem bugs can escalate to host compromise, and filesystem autodetection makes unexpected drivers reachable. Such exploits "can be present in the kernel for a very long time." — [libguestfs guestfs-security(1)](https://libguestfs.org/guestfs-security.1.html)
- The libguestfs isolation layers are: untrusted filesystem, appliance kernel, qemu (non-root), sVirt/SELinux (if the libvirt backend is used), then the host kernel. Escalating through all of them "is thought to be extremely hard to do, although we never say 'never'." — [libguestfs security](https://libguestfs.org/guestfs-security.1.html)
- libguestfs recommendations:
  - Specify the disk format explicitly. CVE-2010-3851 let a raw image pose as qcow2 with a backing file pointing at host files.
  - Force the filesystem type (`guestfs_mount_vfs`).
  - Treat all data read from the guest as hostile, including missing, empty, oversized or oddly encoded files.
  - Escape output.
  - Avoid `guestfs_sh` on untrusted guests.
  - Keep appliance networking off; CVE-2018-11806 SLIRP affects the `direct` backend with networking.
  - Prefer the libvirt backend.
  - Keep libguestfs and qemu patched.

  — [libguestfs security](https://libguestfs.org/guestfs-security.1.html)
- libguestfs has had its own CVEs from hostile images:
  - CVE-2017-5208 (icoutils `wrestool`): inspecting a crafted "Windows" guest could lead to local code execution on the host. "Any disk image or guest can be crafted to look like a Windows guest."
  - CVE-2014-8484/8485: binutils `strings`.
  - CVE-2015-5745: virtio-serial escape from the appliance to host qemu.
  - CVE-2022-2211: OOB read/write in `--key` handling, which affected virt-diff among others.

  — [libguestfs security](https://libguestfs.org/guestfs-security.1.html)
- `virt-diff -a old.img -A new.img` lists differences in "filenames, file sizes, checksums, extended attributes, file content and more."
  - Its typical use is to snapshot a VM, run it, then diff against the snapshot.
  - `--checksum` hashes file contents. Without it, changes are detected by time and size only.
  - `--format` forces the disk format: "If you have untrusted raw-format guest disk images, you should use this option."
  - `--csv` gives machine output.
  - It does not examine unused space or the boot loader, and "is not a security or forensics tool."

  — [virt-diff(1)](https://libguestfs.org/virt-diff.1.html)
- Janus (IEEE S&P 2019, Xu, Kashyap, Tseng, Kim, Min) mutates filesystem image metadata together with file operations.
  - It found 90 upstream Linux bugs across 8 filesystems; 43 were fixed with 32 CVEs, for example ext4 CVE-2018-10880 (kernel crash).
  - It covers 4.19x (Btrfs) and 2.01x (ext4) more code paths than Syzkaller.

  — [Janus paper](https://sanidhya.github.io/pubs/2019/janus.pdf), [Georgia Tech news](https://cc.gatech.edu/news/622029/janus-finds-more-bugs-file-systems-any-fuzzer)
- Hydra (SOSP 2019, Seulbae Kim et al.) found 11 crash-consistency bugs (ext4, Btrfs, F2FS, FSCQ, Yxv6) plus 59 memory errors. The expanded ACM TOS 2020 version reports 155 new bugs in Linux filesystems. — [Hydra paper](https://gts3.org/assets/papers/2019/kim:hydra.pdf), [GT news](https://cc.gatech.edu/news/628763/hydra-first-fuzzing-framework-find-any-file-system-bug), [GitHub](https://github.com/sslab-gatech/hydra)
- LFuzz (ESORICS 2024) found 21 more new bugs in ext4/Btrfs/F2FS. Its tech report says 17, so the two versions conflict. — [LFuzz ESORICS 2024](https://www.cs.fsu.edu/~awang/papers/esorics2024.pdf), [TR](https://www.cs.fsu.edu/files/reports/TR220922.pdf)
- Rust `ext4-view` (latest 0.9.3):
  - It gives read-only ext2/ext4 access, `no_std` with `alloc`, and has `#![forbid(unsafe_code)]`.
  - Its dependencies are minimal (bitflags, crc).
  - On load it reads and validates the superblock, the block group descriptors and the journal.

  — [docs.rs ext4-view](https://docs.rs/crate/ext4-view/latest), [lib.rs](https://docs.rs/ext4-view/0.9.3/src/ext4_view/lib.rs.html)
- The Sleuth Kit (C) has a steady CVE history from crafted images:
  - CVE-2019-1010065 (HFS integer overflow in fls)
  - CVE-2017-13755 (ISO9660 OOB read)
  - CVE-2020-10232 (YAFFS stack overflow in istat)
  - CVE-2017-13760 (exFAT hang)
  - a "Gaslight Revisited" fuzzing paper reporting "many critical programming errors"

  — [NVD CVE-2019-1010065](https://nvd.nist.gov/vuln/detail/CVE-2019-1010065), [NVD CVE-2020-10232](https://nvd.nist.gov/vuln/detail/CVE-2020-10232), [NVD CVE-2017-13760](https://nvd.nist.gov/vuln/detail/CVE-2017-13760), [Gaslight Revisited](https://par.nsf.gov/servlets/purl/10210323). A Debian tracker entry, CVE-2026-120453 (HFS+ heap OOB in TSK ≤4.15.0), appeared in search but was not verified — [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-120453)
- CAPE collection:
  - CAPE stores dropped files in a per-task `files/` dir, alongside `memory.dmp`, `dump.pcap` and `logs/`. Collection is done by the in-guest analyzer/monitor (hooks), not by offline disk diff. — [CAPEv2 docs: Analysis Results](https://capev2.readthedocs.io/en/latest/usage/results.html), [DeepWiki pipeline summary](https://deepwiki.com/kevoreilly/CAPEv2/5-analysis-pipeline)
  - A CAPE issue (#2014, Mar 2024) reports that hook-based collection is incomplete. Only the title was seen: "Dropped files not gathering all dropped files". — [CAPEv2 issues](https://de.github.com/kevoreilly/CAPEv2/issues)
- DRAKVUF Sandbox:
  - It uses VMI (no in-guest agent). Its `filetracer` plugin monitors file operations "from the kernel point of view," and the report lists modified files and deleted files.
  - `memdump` dumps memory regions.
  - DRAKVUF can extract files from memory before deletion.

  — [DRAKVUF Sandbox basic usage](https://drakvuf-sandbox.readthedocs.io/en/latest/usage/basic_usage.html), [DRAKVUF project](https://tklengyel.github.io/drakvuf)

### Inferences
- **FILia's current approach.** It uses Docker's container diff from outside. That works because overlayfs upper-dir is a host directory, but the host kernel still processes attacker-created dentries and xattrs. For KVM, the equivalent is the qcow2 overlay. Run every run on `-snapshot`, or on a fresh overlay with `backing_fmt` pinned and the format given explicitly. Never open the overlay with qemu-nbd or loop-mount on the host.
- **Recommended layered design for FILia:**
  1. Inside the guest, after the tool exits, a small trusted collector walks the extraction directory with `lstat` (never follows links) and emits a JSON manifest (path, type, size, mode, symlink target via `readlink`, hash). It also tars up the outputs and sends both over virtio-vsock or a second virtio-blk "results" disk.
     - Treat the manifest as untrusted, since the guest may be compromised.
     - The host validates the schema and size caps.
     - Symlink-escape checks are done purely lexically on the host, on the `readlink` strings. FILia must never resolve them against the host filesystem.
  2. For integrity independent of the possibly-compromised guest, do an out-of-band diff of the overlay against the base, using a memory-safe userspace ext4 reader such as `ext4-view`. Run it in a separate, seccomp-confined, unprivileged, no-network process, or inside a second clean "forensics VM" (essentially the libguestfs appliance model).
     - Compare the two views; a disagreement is itself a strong detection signal.
     - `ext4-view` only parses; the diff logic (inode/dirent walk of base vs overlay) must be written. The qcow2 overlay itself must be parsed safely too, for example with `qemu-img convert` in a confined process, or with a Rust qcow2 reader.
  3. Use `virt-diff --format=qcow2 --checksum --csv` (libvirt backend, no network) as the off-the-shelf option, especially for Windows/NTFS guests and registry (`virt-win-reg`). Its own CVE history (CVE-2022-2211) shows it must still run as an unprivileged user on the dedicated host.
- **Minimise parser risk with a simple filesystem.**
  - For the scratch or results disk, use ext2, or ext4 with journal, extents and inline data limited to what the reader supports, or even a raw tar stream on a virtio-blk device. That avoids filesystem parsing entirely.
  - The OS root can be a read-only base (squashfs/erofs), or simply discarded and never inspected.
  - Only the writable data disk needs diffing.
- Hook-based collection (CAPE) misses files. VMI-based collection (DRAKVUF) needs Xen, not KVM, upstream. For a KVM-only design, filesystem-level diff plus an in-guest manifest is the most complete and cheapest option.

### Gaps
- No source confirmed whether `ext4-view` is fuzzed (check its repo for cargo-fuzz targets). No mature Rust NTFS reader was evaluated. The `ntfs` crate by Colin Finck exists but was not researched here.
- dfVFS/dfimagetools security posture (Python, wraps libyal C libraries) was not found.
- Whether virt-diff opens both images in one appliance was not stated in its man page.
- How CAPE's guest agent hands dropped files back (agent.py upload) was not confirmed from official docs.
- DRAKVUF Sandbox is Xen-based. There is no KVM-VMI production equivalent in the sources fetched; the KVMi patches status was not researched.

## 2. Memory forensics (guest RAM from the hypervisor)

### Takeaway
QEMU can dump guest RAM from outside with `dump-guest-memory` / `virsh dump --memory-only`, in ELF or kdump-compressed formats. Volatility 3 has an ELF64 layer. For Linux guests it needs an exact-match ISF built with `dwarf2json` from the guest kernel's debug vmlinux. Since FILia controls the guest kernel, it can pre-build that ISF once per image. For FILia's mostly file-output-driven detection, memory forensics is a secondary, on-demand capability: for example, when a run shows anomalies, or for Windows guests and exploit triage. It need not run on every run.

### Cited Findings
- QEMU `dump-guest-memory` writes ELF by default and can write kdump-compressed (zlib/lzo/snappy). A Windows dump format was added later. Files are usually opened with `crash`/gdb. — [QEMU commit: Windows dump format](https://qemu.googlesource.com/qemu/+/2da91b54fe98faa8676264ac6e5a3aac5b69bec2%5E%21), [Oracle blog: what's inside a Linux kernel core dump](https://blogs.oracle.com/linux/post/whats-inside-a-linux-kernel-core-dump)
- QEMU "just dumps the guest-physical frames." Kdump-format headers from QEMU hardcode some fields. — [kexec ML 2014](https://lists.infradead.org/pipermail/kexec/2014-November/012962.html)
- Volatility 3 has an `Elf64Layer` (ELF magic and class check, accepts VirtualBox's off-spec ELF) and a `QemuSuspendLayer` for QEMU suspend/savevm files. — [vol3 ELF layer](https://volatility3.readthedocs.io/en/latest/volatility3.framework.layers.elf.html), [vol3 qemu layer](https://volatility3.readthedocs.io/en/v2.7.0/_modules/volatility3/framework/layers/qemu.html)
- Volatility 3 symbol tables are JSON ISF.
  - Windows tables are matched by PDB GUID and age, and auto-downloaded from Microsoft's Symbol Server if missing (`pdbconv.py` for manual builds).
  - Linux tables are matched by exact kernel banner; "a kernel with debugging symbols is the only suitable means."
  - The Linux build is `dwarf2json linux --elf <debug vmlinux> > name.json`. System.map is "recommended for completeness."

  — [Volatility 3 symbol tables](https://volatility3.readthedocs.io/en/latest/symbol-tables.html)
- CAPE keeps `memory.dmp` per task. — [CAPE results](https://capev2.readthedocs.io/en/latest/usage/results.html)
- DRAKVUF Sandbox's `memdump` exports dumped memory regions for YARA and config extraction. — [DRAKVUF basic usage](https://drakvuf-sandbox.readthedocs.io/en/latest/usage/basic_usage.html), [regression testing](https://drakvuf-sandbox.readthedocs.io/en/latest/regression_testing.html)

### Inferences
- **For FILia's Linux guests:**
  - Build the guest kernel yourself, or pin a distro kernel and keep its `-dbg` vmlinux.
  - Generate the ISF at image-build time and store it next to the image hash. Then Volatility runs fully offline.
  - Useful plugins: `linux.pslist`/`pstree`, `linux.bash`, `linux.lsof`, `linux.sockstat`, `linux.malfind`, `linux.check_syscall`/`check_modules` (rootkit), `linux.elfs`. These reveal unexpected child processes (a shell spawned by ImageMagick/ghostscript delegates), injected code, and sockets.
- **For Windows guests:** mirror the PDB symbols offline, because the dedicated host should have no internet egress.
- **When it adds value:**
  - When a parser is suspected of being exploited, since memory-resident shellcode leaves no file.
  - For Windows guests.
  - When the process or syscall tracer shows anomalies.
- Low value as a routine step for every benign archive. Dumping a 1-2 GB VM per run also costs time and disk.
- **Treat the dump and Volatility as untrusted input processing.** Volatility parses attacker-controlled kernel structures (Python, memory-safe but DoS-able). Run it in the same confined analysis zone, with timeouts.
- **Firecracker snapshot memory file:** it is a raw guest-memory file, which Volatility's raw layer could read. Not verified from sources here.

### Gaps
- No source directly confirms that Volatility 3 auto-stacks QEMU `dump-guest-memory` ELF output, though the ELF64 layer suggests so. Needs a test.
- The Firecracker snapshot memory-file format was not fetched.
- No data was found on the dump time or size cost per run.

## 3. Anti-evasion (making the guest look real)

### Takeaway
Fully hiding KVM is not achievable. CPUID/VM-exit timing remains detectable, and the patches for it are unofficial and fragile. CAPE's approach is cosmetic string patching of QEMU and SeaBIOS plus SMBIOS and MAC changes. For FILia's threat (exploits in unzip/7z/ffmpeg/ImageMagick/poppler/ExifTool), the payload is a parser exploit that fires during parsing, before any environment check is possible. So heavy anti-evasion has low marginal value for Linux guests. The cheap, worthwhile measures:
- realistic SMBIOS, disk model and MAC OUI
- a non-tiny disk, plausible RAM and vCPU counts
- no "sandbox" usernames or hostnames
- the guest clock synced to real time
- no QEMU guest agent strings in the guest

Invest more only for Windows guests (WinRAR/Explorer), where second-stage payloads do check.

### Cited Findings
- CAPE's `installer/kvm-qemu.sh` (header "Update date: 22.02.2025", QEMU 9.2.2, libvirt 11.1.0, SeaBIOS 1.16.3, Ubuntu 24.04) patches QEMU source strings:
  - "QEMU HARDDISK" becomes "SAMSUNG MZ76E120"; "QEMU DVD-ROM"/"CD-ROM" are replaced
  - the KVM CPUID signature "KVMKVMKVM" becomes "GenuineIntel"
  - "BOCHS " becomes "ALASKA"; BXPC and Bochs strings are replaced
  - PCI vendor 0x1b36 (Red Hat) becomes 0x8086

  In SeaBIOS it changes:
  - BIOS vendor to "AMIBios"
  - BIOS date to 11/03/2018
  - ACPI table IDs (BXDSDT to AMDSDT, etc.)

  Several defaults are the literal placeholder `<WOOT>`, which must be edited. The script does not change the CPUID hypervisor-present bit. The clone function generates random locally administered MACs. — [CAPEv2 kvm-qemu.sh](https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/kvm-qemu.sh)
- A 2026 Brno University (FIT VUT) student work on CAPEv2 anti-sandbox reports remaining virtualization indicators in firmware tables. This is a student project, not official guidance. — [FIT Excel@FIT 2026 #53](https://excel.fit.vutbr.cz/submissions/2026/053/53.pdf)
- SMBIOS can be set without patching, via QEMU `-smbios type=0,...`/`type=1,...` (libvirt `<sysinfo>` or qemu:commandline). — [wbenny blog 2025](https://wbenny.github.io/2025/06/29/i-made-my-vm-think-it-has-a-cpu-fan.html); third-party [qemu-anti-detection](https://github.com/zhaodice/qemu-anti-detection), which reportedly breaks VirtIO.
- On KVM CPUID leaves, guests detect KVM via CPUID 0x40000000 "KVMKVMKVM". Userspace can mask some or all KVM CPUID features, "not always guaranteed to work." — [kernel docs KVM CPUID bits](https://docs.kernel.org/6.14/virt/kvm/x86/cpuid.html)
- QEMU/KVM "are not made to be invisible." The timing tell is the CPUID-induced VM exit, not rdtsc itself. — [Proxmox forum thread](https://forum.proxmox.com/threads/preventing-vm-detection-from-rdtsc-vm-exit-checks.73669/)
- Timing-hiding patches are unofficial and unreliable:
  - kvm-rdtsc-hack's author says it is impossible to consistently pass VM detection — [LWSS kvm-rdtsc-hack](https://github.com/LWSS/kvm-rdtsc-hack)
  - BetterTiming (AMD SVM) warns of guest side effects and that "some rootkits still detect it" — [BetterTiming](https://github.com/samueltulach/bettertiming)
  - kvm-hidden covers Intel VMX only — [kvm-hidden](https://github.com/elianel/kvm-hidden)
- Pafish's checks:
  - reverse-Turing mouse checks (presence, movement within ~2 s, speed; added in v0.6)
  - checks for VirtualBox, VMware, Bochs, Wine, Sandboxie and Cuckoo artifacts

  VMRay describes passing Pafish as a baseline. — [VMRay: Passing the Pafish test](https://www.vmray.com/a-pafish-primer/)
- al-khaser covers anti-debug, anti-VM, timing attacks and "human interaction" categories. It is described as a "PoC malware with good intentions" to stress-test analysis systems. — [al-khaser fork README](https://github.com/4144/al-khaser)
- MITRE ATT&CK T1497.001 catalogues system checks used for sandbox evasion. — [MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)
- Check Point's evasion encyclopedia catalogues the techniques, for example process checks. — [evasions.checkpoint.com](https://evasions.checkpoint.com/src/Evasions/techniques/processes.html)

### Inferences
- **Why evasion matters less for FILia.** A malicious archive, PDF or media file triggers a memory-corruption or logic bug in the parser (for example a path-traversal entry or symlink in an archive, or an ImageMagick or ghostscript delegate). That happens deterministically when the tool opens the file. The exploit cannot "wait and look around" before the bug fires.
  - Evasion only matters for the second stage: shellcode deciding whether to download or drop.
  - FILia's main signals (unexpected files outside the extraction dir, symlinks escaping, process spawn, any network attempt) occur at or right after exploitation.
  - The highest-yield anti-evasion is therefore "don't look obviously like a sandbox to a cheap check": hostname, username, DMI, disk model and MAC.
  - Hiding the hypervisor fully is not worth the stability cost of out-of-tree KVM patches. Those also break the "keep host patched" requirement, because you would be maintaining a forked KVM.
- **Concrete low-cost list for FILia guests:**
  - Use the libvirt `<sysinfo type='smbios'>` with real-looking vendor/product/serial (avoid "QEMU"/"Standard PC").
  - Set the disk `model`/`serial` to a real SSD string.
  - Use a NIC MAC with a real vendor OUI.
  - Give disk ≥ 60-100 GB virtual (a sparse qcow2 costs nothing), ≥ 2 vCPU and ≥ 4 GB RAM.
  - Use a real-looking hostname and user with some home files.
  - Remove qemu-guest-agent and spice-vdagent.
  - Keep the guest clock right.
  - Avoid `-cpu host,kvm=off` breakage on Linux guests: Linux uses kvmclock, and hiding it only adds timing noise.
- **Windows guests, later:**
  - adopt CAPE-style string patches (or CAHI Ansible roles), Office/user artifacts, uptime and recent-files
  - human-interaction simulation: mouse movement and clicking dialog buttons, as in CAPE/Cuckoo's "human" auxiliary module
  - validate with pafish and al-khaser as a regression test in CI
- **Sleep acceleration** (hooking Sleep and skipping time) is a CAPE/Cuckoo feature for executables. It is not relevant to parser exploits, and timing manipulation is itself detectable.
- **Use pafish/al-khaser as a measurement tool, not a goal.** Run them once per image build and record the score, so regressions are visible.

### Gaps
- The CAPEv2 "human" auxiliary module and ANY.RUN interactivity specifics were not found in fetched sources. The CAPE auxiliary modules page exists ([CAPE aux modules](https://capev2.readthedocs.io/en/latest/customization/auxiliary.html)) but did not mention it.
- No empirical data was found on how often document or archive exploits perform VM checks. The claim that they are less evasive is an inference.
- The CAHI Ansible repo ([ditekshen/CAHI](https://github.com/ditekshen/CAHI)) was not reviewed in depth.

## 4. Analysis-host hardening

### Takeaway
Use a dedicated bare-metal host whose only job is running throw-away VMs:
- minimal patched OS with early microcode
- VMM processes as per-VM unprivileged users, with seccomp, cgroups and a namespace jail (the Firecracker jailer model; libvirt+sVirt/AppArmor for QEMU)
- KSM disabled
- SMT disabled with `l1tf=full,force` (or `nosmt=force` plus `mitigations=auto,nosmt`)
- swap off, ECC RAM
- nested virtualization off
- guest networks with default-deny egress; any "allowed" traffic only to a logging sinkhole
- VM images on a separate disk

Also keep the scanned data and the results store on the other side of a narrow, schema-validated channel.

### Cited Findings
- Firecracker production host setup (main branch, fetched 2026-12):
  - **Jailer and processes.**
    - Run under the jailer.
    - Use "a dedicated non-privileged POSIX user and group," with a unique uid/gid per instance.
    - Give each microVM its own network namespace.
    - Keep exec, chroot and netns paths unwritable.
    - Use one tenant workload per process.
  - **Seccomp.** Keep the default most-restrictive filters; never use `--no-seccomp` in production.
  - **Resource limits.** Use the cgroups and resource limits for memory, CPU, blkio, fsize and no-file.
  - **NUMA.** Pin each microVM to one NUMA node.
  - **SMT.** "disable SMT in production scenarios that require tenant separation."
  - **KSM.** "disable Kernel Samepage Merging to mitigate side channel issues."
  - **Hardware vulnerabilities.** Follow the latest kernel hardware-vulnerability docs and vendor advisories, and check with spectre-meltdown-checker.
  - **Rowhammer.** Use DDR4 with TRR plus ECC.
  - **Swap.** Disable swap, so guest memory never hits disk.
  - **Microcode.** Load updated microcode early.
  - **Nested virtualization.** Disable it: `kvm_intel.nested=0` / `kvm_amd.nested=0`.
  - **Network.** Firecracker does not filter guest traffic; block metadata IPs on tap interfaces.
  - **Rate limiting.** Rate-limit network and block devices.
  - **Logging.** Bound serial and log output.
  - **Watchdog.** Run an overwatcher that SIGKILLs hung VMMs.
  - It also mentions `kvm.nx_huge_pages=never` in the context of a Linux 6.1 boot-time regression. Note this relaxes the iTLB-multihit mitigation, so do not copy it blindly.

  — [Firecracker prod-host-setup.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
- Kernel L1TF docs:
  - For untrusted guests, "Disabling SMT and enforcing the L1D flushing provides the maximum amount of protection." `l1tf=full,force` implies `nosmt=force` and disables runtime control.
  - Disabling EPT also fully protects, but at significant performance cost.
  - The default `l1tf=flush` "leaves SMT systems vulnerable when running untrusted guests with EPT enabled."
  - L1D flush on VMENTER alone "does not prevent the SMT problem."

  — [kernel.org L1TF admin guide](https://docs.kernel.org/admin-guide/hw-vuln/l1tf.html)
- KSM side channels:
  - **Suzaki et al. (EuroSec 2011).** Write-timing on deduplicated pages reveals which applications run in another VM (sshd, apache2, IE6, Firefox). — [EuroSec 2011](https://people.kth.se/%7Eartho/papers/EuroSec2011-suzaki.pdf)
  - **CAIN (WOOT 2015).** Breaks the ASLR of a 64-bit Windows Server 2012 VM on KVM in under 5 hours. — [CAIN WOOT'15](https://www.nebelwelt.net/files/15WOOT.pdf)
  - **Lindemann (2018).** Detects software versions in co-resident VMs. — [Uni Hamburg 2018](https://svs.informatik.uni-hamburg.de/publications/2018/2018-12-Lindemann-Application-Detection.pdf)
  - **Covert channels.** Dedup also gives an inter-VM covert channel. — [UDel paper](https://www.eecis.udel.edu/~hnw/paper/memdedup.pdf)
  - **CVE-2015-2877** (disputed). Red Hat's guidance: "if you care about this attack vector, disable deduplication." — [Red Hat CVE-2015-2877](https://access.redhat.com/security/cve/cve-2015-2877)
  - **CVE-2024-0564.** The KSM max-page-sharing side channel; the mitigation is to disable dedup. — [Red Hat CVE-2024-0564](https://access.redhat.com/security/cve/CVE-2024-0564)
- libguestfs: run qemu non-root, use the libvirt backend with sVirt/SELinux confinement, keep networking off for the appliance, and keep it patched. — [libguestfs security](https://libguestfs.org/guestfs-security.1.html)

### Inferences
- **Concrete FILia host baseline:**
  - **OS and boot:**
    - Minimal distro: Debian stable, Fedora Server, or an immutable OS like Fedora CoreOS. No desktop and no extra daemons.
    - Unattended security updates, and a reboot policy for kernel updates.
    - Early microcode (`intel-ucode`/`amd-ucode`).
    - Kernel cmdline: `mitigations=auto,nosmt l1tf=full,force kvm_intel.nested=0` (or the AMD equivalent). Check `/sys/devices/system/cpu/vulnerabilities/*` in a startup self-test, and refuse to run if not mitigated.
  - **Memory:**
    - `echo 0 > /sys/kernel/mm/ksm/run`, with the ksmtuned service masked.
    - No swap (or encrypted swap).
    - ECC RAM.
    - Hugepages are fine and help performance. Preallocate per NUMA node, and keep them out of shared dedup.
  - **VMM and processes:**
    - Each VM runs as its own uid under systemd or a jailer.
    - Apply seccomp: QEMU `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`, or use Firecracker or cloud-hypervisor with built-in seccomp.
    - Use a cgroup v2 memory, CPU and pids limit.
    - Minimise devices: no USB, sound or SPICE, and virtio only. Fewer emulated devices means less VMM attack surface.
  - **Network:**
    - Guests get no route out. Use a dedicated bridge with an nftables default-drop.
    - Optionally use a sinkhole (INetSim-style DNS and HTTP responder) on an isolated namespace, with full pcap for every packet. Every DNS query or SYN is then a detection event, which matches the user's demand that internet and scan attempts be captured.
    - Block guest-to-host traffic on all host IPs except the single vsock or results channel.
  - **Storage:**
    - Base images are read-only and hash-pinned on a separate disk or partition (noexec, nodev, nosuid).
    - Overlays go on tmpfs or a dedicated scratch disk and are deleted after the run.
  - **Data separation:**
    - The scanner host has no mounts of the scanned data source; samples are pushed in through a one-way queue.
    - Results go out as validated JSON.
    - Admin access only via a management interface, never from the guest network.
  - **Logging:**
    - Ship host and VMM logs and pcaps off-box, append-only.
    - Alert on VMM crashes, since a QEMU segfault during a run may indicate an escape attempt.
- KSM gives little benefit with short-lived VMs anyway, so disabling it costs FILia almost nothing.

### Gaps
- CAPE and DRAKVUF documentation pages on host hardening were not fetched. The CAPE installer focuses on anti-detection, not host security.
- Kernel MDS, Retbleed, GDS, RFDS and later (2024-2026) hardware-vulnerability docs were not individually fetched. Use docs.kernel.org/admin-guide/hw-vuln/ as the authority.
- QEMU `-sandbox` option semantics were given from general knowledge, not fetched this session. Verify them against the current QEMU docs.
