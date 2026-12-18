# Established malware sandboxes: architectures and what FILia can reuse

Research date: 2026-12-17. GitHub metadata (licence, last push, latest release) was queried live with `gh api` on that date. Vendor statements are marked as **[vendor claim]**. Where no primary source was found, the point is listed under Gaps.

## Q1. How each established sandbox is built (hypervisor, reset, monitoring, network, licence, Linux guests, maintenance)

### Takeaway
Open-source sandboxes use one of two designs. CAPEv2 and Cuckoo3 put a monitor inside the guest (API hooks, a debugger, an agent) and run under KVM/QEMU. DRAKVUF Sandbox has no agent in the guest and watches it from the hypervisor (Xen with altp2m). Commercial leaders split along the same line: VMRay and the Joe Sandbox Hypervisor option watch from the hypervisor, while Falcon Sandbox, Triage, Jujubox and Observer monitor from inside the guest (kernel driver, kernel module, Frida, Sysmon). The only open-source sandbox that is mature, under active development in late 2026, and offers a KVM backend is CAPEv2. Its licence is GPLv3 and its Linux-guest support is officially "unsupported".

### Cited Findings

**CAPEv2 (kevoreilly/CAPEv2, open source)**
- Licence is the **GNU GPL v3**, inherited from Cuckoo: LICENSE reads "Cuckoo Sandbox is copyrighted by the Cuckoo Foundation and is licensed under the following GNU General Public License version 3". GitHub shows SPDX "NOASSERTION" because of that preamble. — [CAPEv2 LICENSE](https://github.com/kevoreilly/CAPEv2/blob/master/LICENSE); [CAPE docs licence page](https://capev2.readthedocs.io/en/latest/introduction/license.html)
- Very active: last push 2026-12-17, about 3,756 stars (gh api, 2026-12-17). — [GitHub repo](https://github.com/kevoreilly/CAPEv2)
- Machinery modules include `kvm.py`, `kvmremote.py`, `qemu.py`, `proxmox.py`, `virtualbox.py`, `vmware*`, `vsphere.py`, `xenserver.py`, `hyperv.py`, `esx.py`, `physical.py`, `aws.py`, `az.py`, `gcp.py` and `multi.py`. The reset between samples is a snapshot revert through the machinery. — [CAPEv2 modules/machinery](https://github.com/kevoreilly/CAPEv2/tree/master/modules/machinery)
- Monitoring on Windows happens in the guest: "CAPE works by controlling malware via a bespoke debugger and API hooks". It descends from Cuckoo v1. — [Check Point Research 2022](https://research.checkpoint.com/2022/invisible-cuckoo-cape-sandbox-evasion/); [CAPE docs](https://capev2.readthedocs.io/en/latest/introduction/what.html)
- Recommended setup: Linux host with Windows 10 or Windows 11 23H2 guests. Install is done with the `kvm-qemu.sh` helper. A May 2025 write-up reports errors in those scripts that needed manual fixes. — [CAPE docs](https://capev2.readthedocs.io/); [blog write-up](https://blog-304.pages.dev/posts/cyber-lab-series/post-5)
- **Linux guests:** the docs say verbatim "Linux guests don't have official CAPE support!" The Linux agent is a Python `agent.py` started from cron `@reboot`. Files are collected with inotify, screenshots with Pillow, and optional tracing comes from **Tracee eBPF** (in Docker inside the guest; community feature). The guide installs systemtap-runtime, uses a static IP and one tap interface per VM, and has you disable the firewall, NTP and updates. — [CAPE Linux guest docs](https://capev2.readthedocs.io/en/latest/installation/guest/linux.html)
- Network options as exposed on VirusTotal's CAPE deployment: "Direct; no internet; simulated; VPN; country change", and the PCAP includes a TLS dump. — [VirusTotal in-house sandboxes docs](https://docs.virustotal.com/docs/in-house-sandboxes)

**Cuckoo3 (cert-ee/cuckoo3)**
- Licence EUPL-1.2. Last push 2026-04-08, latest release 0.11.1 (2025-05-09) (gh api). — [GitHub](https://github.com/cert-ee/cuckoo3)
- "You can currently only set up Cuckoo3 on Linux(Ubuntu) machines with Python 3.10 and run Windows sandboxes." The docs list Windows 7 with the Tmstage stager and **Threemon** monitor (in-guest), and the quickstart builds Windows 10 with VMCloak. — [Cuckoo3 README](https://raw.githubusercontent.com/cert-ee/cuckoo3/main/README.md); [Cuckoo3 docs](https://cuckoo-hatch.cert.ee/static/docs/introduction/cuckoo/)
- Self-described as "not a production ready solution just yet". — [Cuckoo3 docs](https://cuckoo-hatch.cert.ee/static/docs/introduction/cuckoo/); [LinuxLinks](https://www.linuxlinks.com/cuckoo3-automated-malware-analysis-sandbox/)
- No Linux guest support is documented. — same sources

**DRAKVUF Sandbox (CERT Polska) and the DRAKVUF engine (Tamas K. Lengyel)**
- Layers: Intel VT-x/EPT, then **Xen** ("spawns virtual machines and exposes interfaces for interaction and introspection"), then the DRAKVUF VMI engine (altp2m for stealthy breakpoints), then the drakrun worker and the web UI/task queue (Karton microservices). — [DRAKVUF Sandbox docs v0.18.2](https://drakvuf-sandbox.readthedocs.io/en/v0.18.2/understanding_sandbox.html); [VB2020 talk](https://www.virusbulletin.com/conference/vb2020/abstracts/new-open-source-hypervisor-level-malware-monitoring-and-extraction-system-current-state-and-further-challenges)
- No agent in the guest; monitoring is VMI from the hypervisor. — [VB2020 abstract](https://www.virusbulletin.com/conference/vb2020/abstracts/new-open-source-hypervisor-level-malware-monitoring-and-extraction-system-current-state-and-further-challenges)
- README requirements: an **Intel** CPU with VT-x+EPT; Debian 12 or Ubuntu 22.04 host with GRUB; **guests Windows 10 (2004+, recommend 22H2) or Windows 7 x64 only**. The "KVM works" line in the README refers to *nested* virtualization (running the Xen host itself inside KVM for development), not to KVM as the analysis hypervisor. Cloud (AWS/GCP/Azure) and Hyper-V are not supported. — [drakvuf-sandbox README](https://github.com/CERT-Polska/drakvuf-sandbox)
- Active: latest release v0.21.1 (2026-11-26), last push 2026-12-16 (gh api). The docs warn that master is "under heavy development" and that "maintaining your own sandbox is a difficult task". — [GitHub](https://github.com/CERT-Polska/drakvuf-sandbox)
- Licences: the DRAKVUF engine is "GPL Version 2, BUT ONLY WITH ALL OF THE CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN", and alternative (proprietary) licences can be bought from the author. DRAKVUF Sandbox has its own licence file and notes that it incorporates DRAKVUF under that separate licence. — [drakvuf COPYING](https://github.com/tklengyel/drakvuf/blob/main/COPYING); [drakvuf-sandbox LICENSE](https://github.com/CERT-Polska/drakvuf-sandbox/blob/master/LICENSE)
- The DRAKVUF engine README lists Linux 2.6.x–6.x (32/64-bit) guests as supported by the engine, but the Sandbox product supports only Windows guests. — [drakvuf README](https://github.com/tklengyel/drakvuf)
- Karton (CERT Polska's pipeline framework) is **BSD-3-Clause** and active (pushed 2026-12-14). — [Karton](https://github.com/CERT-Polska/karton)

**VirusTotal in-house sandboxes (Google)**
- Official list, with monitoring method where stated. Every entry's network mode reads "Direct; no internet" except CAPE:
  - **Jujubox**: Windows 7, "Frida hooks and tracks Windows API calls". Handles EXE/DLL/MSI/CHM/BAT/CRX/PDF/VBS/MS Office/PowerShell.
  - **Observer**: Windows 7, Sysmon-based. Same file types.
  - **Zenbox**: Windows 11, runs on Google Cloud VMware Engine. Adds LNK, SVG and VHDX.
  - **Zenbox Linux**: Ubuntu 20.04 on x86, x86_64, ARM and MIPS. Handles ELF, scripts, DEB, JAR, and ZIP only when inside an executable.
  - **Zenbox macOS**, **Zenbox Android**, **R2DBox** (Android 8 on GCE, Frida), **Droidy** (Android 4.4, droidmon-inspired API logging), **Box of Apples** (macOS syscall hooks).
  - **CAPE Sandbox** (Windows 10) and **CAPE Linux** (Ubuntu 22.04, with Sysmon logs). These handle ELF, scripts, JAR, DEB and Python wheels.
  - Deprecated: Cuckoofork (Windows XP) and OS X Sandbox.

  Source: [VirusTotal in-house sandboxes docs](https://docs.virustotal.com/docs/in-house-sandboxes)
- For Zenbox and Zenbox Linux, a ZIP without a password runs the first binary inside. Password-protected ZIPs are opened only with the password "infected". — [VT docs](https://docs.virustotal.com/docs/in-house-sandboxes)
- Jujubox announcement (Oct 2019): Windows 7, 32- and 64-bit binaries under 80 MB. It extracts HTTP, DNS, TCP, DGA and JA3 activity and indexes report text in Elasticsearch. The post does not describe the hypervisor or the reset method. — [VT blog 2019-10](https://blog.virustotal.com/2019/10/in-house-dynamic-analysis-virustotal-jujubox.html)
- Notably, VirusTotal runs **upstream CAPE** for Linux guests alongside its own Zenbox, and does not use a custom Linux monitor for that service. — [VT docs](https://docs.virustotal.com/docs/in-house-sandboxes)

**VMRay (commercial)**
- Monitoring runs in the hypervisor with no agent in the guest. It combines CPU virtualization extensions with "Intermodular Transition Monitoring", and guest VMs run unmodified with no hooks or emulation. **[vendor claim]**, whitepaper dated 2020. — [VMRay Technology Whitepaper](https://www.vmray.com/wp-content/uploads/2024/03/VMRay-Technology-Whitepaper.pdf)
- SonicWall Capture ATP uses VMRay as one of its engines. — [SonicWall blog](https://blog.sonicwall.com/en-us/?p=12419)

**Joe Sandbox (commercial)**
- "Joe Sandbox Hypervisor" is described as a standalone hypervisor that does not depend on KVM or Xen. It can run on VMs or on bare metal, and it observes PEB access, performance counters and CPUID. The default product uses a ring-0 kernel driver; HBI is an add-on. **[vendor claim]** (2018/2020 blog posts). — [Joe Sandbox Hypervisor](https://www.joesecurity.org/joe-sandbox-hypervisor); [Joe blog](https://joesecurity.org/blog/68779205757215410)
- Joe Sandbox Linux is described as analysing Ubuntu/CentOS, and the product line covers Windows, Android, macOS and Linux on VMs or bare metal. Mouse and click simulation has been included since v8.0.0. **[vendor claim]** — [Joe Security products](https://joesecurity.org/joe-security-products)

**Hatching Triage (Recorded Future, commercial)**
- Built for scale and distributed. Claims up to 500,000 analyses per day **[vendor claim]**. The team came from Cuckoo (Jurriaan Bremer). — [hatching.io/triage](https://hatching.io/triage/)
- Linux analysis (Nov 2020) uses a custom kernel module, **"stahp"**, partly inspired by SystemTap, on AMD64, ARM and MIPS (including big-endian), with PowerPC/SPARC on request. Each analysis gets a live root shell and no GUI. — [Triage for Linux blog](https://hatching.io/blog/triage-for-linux/)

**CrowdStrike Falcon Sandbox / Hybrid Analysis**
- "Falcon Sandbox implements monitoring at the operating system level (kernel mode) leaving the target process untouched." Hybrid Analysis is a free service powered by a subset of Falcon Sandbox. **[vendor claim]** — [Falcon Sandbox FAQ](https://crowdstrike.com/products/falcon-sandbox-faq)

**ANY.RUN (commercial, interactive)**
- Linux guests are Ubuntu 22.04.2 and Debian 12.2 (including ARM 64-bit). The user drives the VM live, and the product provides a process graph and MITRE mapping. No hypervisor details were published. **[vendor claim]** — [ANY.RUN Linux](https://any.run/cybersecurity-blog/linux-malware-analysis-sandbox/); [platform page](https://any.run/platforms/linux/)

**Microsoft Defender for Office 365 Safe Attachments**
- After the anti-malware scan, Safe Attachments "opens files in a virtual environment to see what happens when the attachment is opened (a process known as detonation)" before delivery. The same applies to SharePoint, OneDrive and Teams. No internal architecture is public. — [Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/safe-attachments-about); [SPO/ODB/Teams](https://learn.microsoft.com/en-us/defender-office-365/safe-attachments-for-spo-odfb-teams-about)

**Linux-focused open-source sandboxes**
- **LiSa** (danieluhricek/LiSa): Apache-2.0, last push 2023-05-01, so effectively unmaintained. It runs guests under QEMU *emulation* on x86_64, i386, arm, mips and aarch64, collects behaviour with SystemTap kernel modules (syscalls, open files, process tree), analyses DNS/HTTP/Telnet/IRC traffic, and scales with Celery/RabbitMQ in Docker. — [LiSa README](https://github.com/danieluhricek/LiSa)
- **Qiling**: GPL-2.0, last push 2026-10-23. It is a binary *emulation* framework, not a VM sandbox. — [qiling repo](https://github.com/qilingframework/qiling)
- **Detux** still exists on GitHub, but I did not verify its activity or design. — [detux repo](https://github.com/detuxsandbox/detux/)

**MicroVM / code-execution sandboxes (not malware sandboxes)**
- **Firecracker**: Apache-2.0 and very active. The jailer sets up cgroups and chroot, drops privileges and starts Firecracker unprivileged; seccomp filters limit the VMM. — [Firecracker repo](https://github.com/firecracker-microvm/firecracker); [Vercel guide](https://vercel.com/kb/guide/vercel-sandbox-vs-e2b)
- **E2B** (infra Apache-2.0): one Firecracker microVM on KVM per sandbox with its own guest kernel, its own cgroup and network namespace, and per-sandbox nftables rules. — [E2B infra README](https://raw.githubusercontent.com/e2b-dev/infra/main/README.md); [E2B enterprise](https://e2b.dev/enterprise.md)
- **gVisor**: Apache-2.0, a user-space kernel. — [gVisor](https://github.com/google/gvisor); [gVisor security intro](https://gvisor.dev/docs/architecture_guide/intro/)
- One 2026 arXiv preprint reports "Firecracker's first two Escape-class CVEs" in 2026, including CVE-2026-1386 (jailer symlink host write). This is unverified against NVD. — [arXiv 2606.08433](https://arxiv.org/pdf/2606.08433)

### Inferences
- For a KVM-only, open-source, actively maintained base, **CAPEv2 is the only realistic off-the-shelf candidate**. DRAKVUF Sandbox requires Xen and an Intel CPU and offers no Linux guests. Cuckoo3 is Windows-only and not production-ready. LiSa is dormant.
- The trend among the most security-focused commercial products (VMRay, Joe HBI) and DRAKVUF is to leave **no agent or hooks inside the guest**, because in-guest monitors can be detected and attacked (see Q4). For a pure-KVM design, the nearest open equivalents to hypervisor-side visibility are libvmi/KVMi-style introspection and host-side network capture. The KVM VMI maturity was not verified here.
- **Linux-guest monitoring:** every Linux product I could check uses a kernel-level tracer inside the guest. Triage uses its stahp kernel module, LiSa uses SystemTap, CAPE Linux uses Tracee eBPF, and the VT CAPE Linux deployment logs Sysmon. FILia could reuse Tracee (Apache-2.0) or Falco (Apache-2.0) inside the guest, but must treat their output as attacker-influenced once the guest kernel is compromised.
- MicroVM stacks (Firecracker, E2B) give strong *isolation* patterns (jailer, seccomp, per-VM netns and nftables) but no *behavioural monitoring*. They are a source of hardening patterns, not detection.

### Gaps
- No primary source found for the hypervisor behind Triage, ANY.RUN, Zenbox Linux, Falcon Sandbox, or Google's internal (non-VT) detonation. The Microsoft internals are undocumented.
- Whether the DRAKVUF engine currently supports KVM as the analysis hypervisor (through KVMi/libkvmi) was not verified. Its docs only cover Xen.
- No sources were checked for Limon, ELFEN or "Cuckoo Linux". Their status is unknown; Limon is believed old and unmaintained, but this is unverified.
- No details on how VirusTotal resets its sandboxes.

## Q2. Which sandboxes handle documents and archives, and how

### Takeaway
Document and archive handling everywhere is done by "analysis packages". These are small per-type launchers that open the file with the associated application (Office, a PDF viewer, a browser, `xdg-open`) or extract an archive and then run a chosen member. Mouse and keyboard activity is simulated by a separate "human" module. CAPE has the richest open set and includes Linux packages for `pdf`, `doc`, `zip`, `archive` and `xdg_open`.

### Cited Findings
- CAPE Windows packages include `doc/doc2016/xls/ppt/pub/one/pdf/xps/hwp/ichitaro/eml/msg/mht/lnk/chm/hta/js/vbs/wsf/ps1/zip/zip_compound/rar/archive/msi/msix/nsis/...` plus browser packages (chrome, edge, firefox, ie, tor_browser). — [CAPEv2 analyzer/windows/modules/packages](https://github.com/kevoreilly/CAPEv2/tree/master/analyzer/windows/modules/packages)
- CAPE **Linux** packages: `archive, bash, deb, doc, firefox, generic, jar, js, pdf, perl, ps1, python, python_whl, wget, xdg_open, zip`. Auxiliary modules: `filecollector, human, screenshots`. — [CAPEv2 analyzer/linux/modules/packages](https://github.com/kevoreilly/CAPEv2/tree/master/analyzer/linux/modules/packages)
- Implementation details from the CAPE Linux code (read 2026-12-17):
  - `pdf.py` opens the target with `/usr/bin/xpdf`.
  - `xdg_open.py` runs `/usr/bin/xdg-open <file>`.
  - `zip.py` extracts with Python's `zipfile` (supports a password option) and auto-runs the first file unless a `file` option names one.
  - `archive.py` supports multiple passwords, recursion depth and a maximum number of executables.
  - `human.py` moves the mouse randomly with pyautogui/Xlib.

  Source: [CAPE linux packages](https://github.com/kevoreilly/CAPEv2/tree/master/analyzer/linux/modules)
- VirusTotal: the Windows sandboxes accept PDF, MS Office, LNK, SVG, VHDX and CHM. Zenbox Linux accepts ZIP only when it contains an executable. ZIPs auto-run their first binary, and password-protected ZIPs are opened only with the password "infected". — [VT docs](https://docs.virustotal.com/docs/in-house-sandboxes)
- VirusTotal's CAPE (Windows) accepts both MS Office and LibreOffice documents. — [VT docs](https://docs.virustotal.com/docs/in-house-sandboxes)
- Microsoft Safe Attachments detonates every attachment, including PDFs and Office documents. — [Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/safe-attachments-about)
- Joe Sandbox simulates mouse movement and clicks **[vendor claim]**. ANY.RUN instead relies on a human operator interacting live. — [Joe blog](https://joesecurity.org/blog/68779205757215410); [ANY.RUN](https://any.run/cybersecurity-blog/linux-malware-analysis-sandbox/)

### Inferences
- CAPE's Linux `zip.py` extracts with Python's `zipfile`, **not with the real `unzip`, `7z` or `bsdtar` binaries**. FILia's goal is to exercise the real (vulnerable) parser, so it needs its own packages that call the actual program (`unzip`, `7z`, `unrar`, `bsdtar`, `file-roller`, `evince`, `ffmpeg`) and then *also* open the extracted members. This is a small, low-risk extension to write, whether as CAPE packages or as a FILia guest runner.
- The established pattern for "open with the associated application" is a per-type launcher plus an `xdg-open` fallback, with a separate human-simulation thread. This is worth imitating.

### Gaps
- No public data on how commercial products handle nested or encrypted archives beyond the "infected" password convention.

## Q3. Integration options for FILia: drive CAPEv2 via its API, or build its own

### Takeaway
CAPEv2 is **GPLv3**. Running it as a separate service and talking to its REST API is the "separate GPL program" case the owner accepts, as long as FILia does not import CAPE's Python code. The cost is operational weight: a large Python/Django stack with MongoDB/PostgreSQL, a fragile installer, Windows-first defaults, and "unsupported" Linux guests. DRAKVUF Sandbox is not an option without Xen. Reusable permissive building blocks exist for pipelines (Karton, BSD-3) and Linux tracing (Tracee, Falco, both Apache-2.0).

### Cited Findings
- CAPE licence is GPLv3. — [LICENSE](https://github.com/kevoreilly/CAPEv2/blob/master/LICENSE)
- CAPE supports KVM through its machinery modules and has an official Linux guest guide, while disclaiming official support for Linux guests. — [CAPE Linux guest docs](https://capev2.readthedocs.io/en/latest/installation/guest/linux.html)
- The CAPE installer scripts needed manual fixes as of May 2025 (one practitioner report). — [blog](https://blog-304.pages.dev/posts/cyber-lab-series/post-5)
- The DRAKVUF engine is "GPLv2 with clarifications and exceptions", and a proprietary licence can be bought from the author. — [drakvuf COPYING](https://github.com/tklengyel/drakvuf/blob/main/COPYING)
- Permissive components: Karton (BSD-3-Clause), Tracee (Apache-2.0), Falco (Apache-2.0), Firecracker (Apache-2.0), gVisor (Apache-2.0), LiSa (Apache-2.0, dormant). Cuckoo3 is EUPL-1.2, a copyleft licence compatible with GPL. mquery is AGPL-3.0. Qiling is GPL-2.0. (gh api licence fields, 2026-12-17.) — [Karton](https://github.com/CERT-Polska/karton); [Tracee](https://github.com/aquasecurity/tracee); [Falco](https://github.com/falcosecurity/falco)
- VirusTotal itself runs CAPE Linux in production next to its own sandboxes, which shows CAPE's Linux path is usable at scale. — [VT docs](https://docs.virustotal.com/docs/in-house-sandboxes)

### Inferences
- **Option A: CAPE as a backend.** FILia (Rust) submits over the CAPE REST API and parses its JSON reports. This is licence-safe for dual licensing, with the caveat that a lawyer should confirm. It gives FILia mature Windows support for later (WinRAR/Explorer packages, anti-anti-VM work, signatures) almost for free.
  - Downsides: large attack surface on the host (Django web, result server, processing of attacker-controlled output). The Linux path is community-grade. Archive packages do not run real archivers. FILia would also have to harden a Python stack it does not own.
- **Option B: build its own, imitating CAPE and DRAKVUF.** A Rust orchestrator drives libvirt/QEMU-KVM, using either qcow2 overlay or snapshot revert per sample. It uses a minimal guest runner (or none: a cloud-init/virtio-serial one-shot job), monitors from the host side (QEMU on an isolated bridge with a sinkhole network and full PCAP), and collects guest-internal telemetry from Tracee or Falco. All licences involved are permissive.
  - This is more work, but it keeps the trusted host component small and in Rust, matching the minimal-host-trust approach of microVM stacks.
- **Pragmatic hybrid:** prototype the Linux path with Option B. Keep CAPE (separate host, REST only) as the planned Windows backend, since CAPE's real strength is Windows (WinRAR, Explorer, Office), which is what FILia plans later.
- DRAKVUF is the gold standard for agentless monitoring of Windows guests. Adopting it means giving up "pure KVM" for Xen and requiring an Intel host. Revisit it if guest-side monitoring proves too detectable or too easy to tamper with.

### Gaps
- Not verified: whether CAPE's REST API and report JSON schema are stable across versions.
- No legal opinion obtained on the GPL "separate program" boundary when shipping a combined appliance image.

## Q4. Lessons learned and known failures (escapes, detection, post-mortems)

### Takeaway
Documented real-world failures cluster in three places. (1) The in-guest monitor is evaded or abused (Cuckoo and CAPE hook flaws, 2022). (2) The guest-to-host data channel attacks the sandbox host (Cuckoo 2014 arbitrary file write from the guest; Cure53 2018 audit). (3) Generic VMM escapes through emulated devices (QEMU VENOM, VirtualBox 3D) and, per a 2026 preprint, Firecracker's jailer. Defences that follow from this: a minimal device model, untrusted handling of everything that comes out of the guest, and running the host side unprivileged and isolated.

### Cited Findings
- **Cuckoo host compromise (2014):** every version from 0.6 on let malware "upload arbitrary files from the virtual machine to the host system". The path check blocked `./` traversal but allowed absolute paths. Fixed in 1.1.1. — [SecurityWeek](https://www.securityweek.com/critical-vulnerability-found-cuckoo-sandbox/); [G Data](https://blog.gdatasoftware.com/2014/10/23943-cuckoo-sandbox-evasion-poc-available)
- **Cure53 pentest of Cuckoo (2018):** findings included "analysis evasion via special characters" (High) and "web interface reachable from inside of a container" (Medium). — [Cure53 report (archived)](https://webcf.waybackmachine.org/web/20210428060101/https://cure53.de/pentest-report_cuckoo.pdf)
- **Check Point (2022):** flaws in the Cuckoo monitor, which also affect CAPE, let malware evade analysis. One cause was missing argument checks in hooked functions. CAPE fixed them promptly. — [Check Point Research](https://research.checkpoint.com/2022/invisible-cuckoo-cape-sandbox-evasion/)
- **VMM escapes:** CVE-2015-3456 (VENOM, QEMU floppy controller) and CVE-2014-0983 (VirtualBox 3D acceleration), plus a public exploit for a VirtualBox guest-to-host escape before 5.1.30. — [Wikipedia: VM escape](https://wikipedia.com/wiki/Virtual_machine_escape)
- Firecracker jailer symlink host-write CVE-2026-1386, from one preprint and unverified. — [arXiv 2606.08433](https://arxiv.org/pdf/2606.08433)
- **Sandbox detection:** VMRay's argument is that in-guest hooks are detectable and emulation has timing artefacts **[vendor claim]**. One academic thesis picked KVM because VMware detection is more widespread and QEMU/KVM leaves fewer traces. — [VMRay whitepaper](https://www.vmray.com/wp-content/uploads/2024/03/VMRay-Technology-Whitepaper.pdf); [AAU thesis](https://projekter.aau.dk/projekter/files/473082271/Signed_MasterThesis.pdf)
- **Academic guidance:** Alrawi et al., "SoK: An Essential Guide For Using Malware Sandboxes in Security Applications" (arXiv:2403.16304, Mar 2024), concludes that no single sandbox configuration fits all uses and argues for explicitly scoping the analysis goals and the threat model. Older surveys: an evasion-techniques survey (arXiv:1811.01190) and Egele et al. (ACM CSUR 2012). — [arXiv 2403.16304](https://arxiv.org/abs/2403.16304); [PDF](https://k-karakatsanis.github.io/assets/pdf/sok_sandboxes.pdf); [arXiv 1811.01190](https://arxiv.org/pdf/1811.01190)

### Inferences
- FILia's highest-value hardening steps:
  - Use a minimal QEMU device model: no floppy, no 3D, no USB, no shared folders, virtio only, consider `-sandbox on` (seccomp), and run QEMU unprivileged under libvirt with sVirt/AppArmor.
  - Use one-way, strictly parsed result channels. Never write to host paths that the guest supplies; all guest output is hostile data.
  - Keep the host-side orchestrator and parser small and memory-safe (Rust fits here).
  - Isolate the analysis network: no route, a sinkhole or simulated network, and full PCAP captured on the host.
- Because in-guest monitors have been evaded and attacked, guest telemetry (Tracee/Falco) should be treated as supporting evidence. Host-side observation (PCAP, disk diff of the qcow2 overlay, optional memory dump) should be the trusted source.

### Gaps
- No public post-mortems found of VMM escapes against production commercial sandboxes (VMRay, Joe, Triage, VirusTotal).
- No CVE records checked for CAPEv2 itself (2020–2026); this should be checked against NVD/OSV.
- The Firecracker CVE claim needs NVD confirmation.
