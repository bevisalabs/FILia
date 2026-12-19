# FILia sandbox: independent review of security and performance, 19 Dec 2026

Scope: `crates/filia-sandbox/vm/` (the Linux VM sandbox: `vmlib.sh`, `jail.sh`, `run-one.sh`, `sink`,
`sink-pool.sh`, the reports, `seccomp-deny.py`) and `crates/filia-sandbox/android-spike/` (the
Android own launcher: `own-qemu.sh`, `vb-prepare.sh`, `prepare-image.sh`, `tools/`, `helper/`) at
`dev` e19bbd8 (after PR #26 and PR #30), with `docs/ANALYSIS-HOST.md`, `docs/ARCHITECTURE.md` section 0
and the Android reports. The reviewer did not build any of it. Unlike the review of 18 Dec, this
one also **applied** what could be implemented and verified on the test machine (same pull
request); every applied item names its test below. Not a Rust rewrite: the scripts stay scripts.

Test machine (a development machine, not an analysis host): Arch Linux, kernel 7.3.9, nested KVM on
a Broadwell Xeon, 20 vCPU, 31 GiB, QEMU 11.1.4 (now with `virtio-gpu-pci`), user in the groups
`docker` and `wheel`, `/dev/kvm` 0666, no `kvm` line in `/etc/subgid`, `/dev/shm` with a user quota.
Other work ran on the machine at the same time, so timings carry about ±10 %.

**Overall.** The design is sound and consistently applied: single-use guests, one host uid per VM,
bubblewrap with every namespace, two seccomp filters, a minimal machine for the Linux guest, no
host mount of anything a guest wrote, parsers of guest data in a jail, the wire recorded outside
the guest, fail-closed reports. The weak points were not in the layers but **beside** them:

- the Android launcher's **host helpers** stood outside most layers the QEMU next to them had
  (S1), and its test set-up ran a QEMU without `-sandbox` and a sink under the caller's uid (S4, S11);
- on a host that is not set up by `setup-analysis-host.sh`, every VM process **kept the caller's
  groups** (S2);
- the seccomp filter is a **deny list** and had the gaps a deny list gets (S3);
- several host programs trusted **sizes and names chosen by the guest or the sample** (S6, S10);
- the 60 s template hash per batch was skipped with a switch that then checked nothing (P1, S9).

Severity: HIGH = a second barrier is missing where the first is the only one, or the fix is cheap
and the exposure real on the test host; MEDIUM = defence in depth or denial of service; LOW =
needs two compromises or is cosmetic. "Applied" means changed in this pull request and proven by
the test named.

## 1. Threat model, as reviewed

The attacker controls the sample's bytes and its file name. In the guest the sample's code runs as
an app or viewer user and may take the guest kernel. From there it reaches, in this order of size:

| Surface | Linux guest | Android guest |
|---|---|---|
| KVM (host kernel) | yes: the largest surface, not reducible by scripts; `-cpu host`, VT-x and PMU hidden | the same; PMU was not hidden (S4) |
| QEMU device emulation | microvm: virtio-blk ×4, virtio-serial (3 ports), one virtio-net | `pc` (i440FX: PIIX IDE, ISA, HPET, PM, fw_cfg, pflash) plus virtio-gpu, virtio-serial with 31 ports, 3–4 virtio-blk, nvdimm, 2 virtio-pmem, virtio-rng, 3 virtio-net, vhost-user-vsock, and until now AC97, xHCI, balloon, virtio mouse and keyboard (S4) |
| host programs fed by the guest while it runs | none (consoles and captures are files) | console relay, oemlock responder, DHCP responder (Python), Cuttlefish's `sensors_simulator` and `modem_simulator` (C++), `vhost_device_vsock` (Rust): S1 |
| host programs fed after the run | `tar`, `debugfs`, awk/sed/Python reports, `pcap-slice.py`: all in the parser jail | the console client (jailed), `qmp.py` (not jailed, JSON only: S6) |
| another VM | the sink (its QEMU, its guest services), shared by later runs: S12 | the same sink slot |
| files the host trusts later | none in any jail (review of 18 Dec, A1) | the run folder; a snapshot's disks if one is taken after a sample (S7) |

What a hostile guest must **not** get: the caller's uid or groups, another run's files, a file the
host later executes or parses unjailed, unbounded host memory or disk, a process that outlives the
run, or the network.

## 2. Findings, ranked

| # | Severity | Finding | Applied |
|---|---|---|---|
| S1 | HIGH | Android: the host helpers that parse guest data ran as the **caller's uid with the caller's groups**, outside any memory, CPU or time limit, with QEMU's whole run folder writable, QMP socket included | **yes** |
| S2 | HIGH | Without the `kvm` line in `/etc/subgid` every VM process (QEMU, sink) kept **all of the caller's groups** (here: `docker`, `wheel`) | **yes** where `/dev/kvm` is 0666; root command for 0660 hosts |
| S3 | MEDIUM | The seccomp filter is a deny list: Linux AIO, `execveat`, `kcmp`, `pidfd_getfd`, `process_madvise`, `modify_ldt`, `vmsplice`, SysV IPC, POSIX queues, `personality`, `TIOCSTI` and **every system call newer than the list** were open | **yes**; an allow list stays planned (B9) |
| S4 | MEDIUM | Android: the tests ran the Cuttlefish host package's QEMU **without `-sandbox`**; the machine carried AC97, xHCI, balloon, virtio mouse and keyboard and a PMU that the phone never uses | **yes** (host QEMU with `-sandbox`, devices removed, PMU off, fixed PCI addresses, new snapshot) |
| S10 | MEDIUM | Android: the **sample's file name** went into the guest's root shell inside quotes and onto the host terminal unescaped (rule 10) | **yes** |
| S6 | MEDIUM | Guest-chosen sizes on the host: oemlock payload up to 4 GiB, console log in RAM without bound, console reader buffer, QMP line; the DHCP responder died on a zero-length option | **yes** |
| S5 | MEDIUM | Snapshot restore: the guest kernel's random generator is **not reseeded** for up to 60 s (the "fresh entropy" reaches only the input pool); every run also shares zygote's address layout and canaries | no: VM generation ID tried, the guest kernel has no driver; comment corrected; way forward below |
| S12 | MEDIUM | Shared sink: its catch-all runs as root in the sink guest; a sink taken over stays for up to 500 runs or 1 h and feeds frames to later samples' QEMU | no (needs an image rebuild; recommendations) |
| S13 | MEDIUM | The test host's posture: nested KVM, `/dev/kvm` and the vhost nodes 0666, user in `docker`/`wheel`, home 0755, `kptr_restrict=0` | root commands (section 5) |
| S17 | MEDIUM | Android: the overlays live in RAM and count against the VM's memory cap (guest RAM + 768 MiB): a large sample, or what a sample writes, can end the run by OOM (rule 4: no size limits); reasoned, not tested | no (design; recommendation) |
| S7 | LOW | A snapshot taken after a sample was in the guest would become every later run's template, and its disks would be read unjailed by `qemu-img rebase`; a snapshot of another machine or QEMU failed in the middle of the restore | **yes** (refused; `devset`/QEMU version recorded and checked; `SNAP.txt` hashed) |
| S8 | LOW | `setfacl` followed a symbolic link in a folder a VM uid can write (the sink's socket folder): a taken-over sink could have the caller grant a sample's uid access to any file of the caller | **yes** (`sock_acl`) |
| S9 | LOW | Templates: ownership and modes never checked; `FILIA_IMG_CHECKED=1` checked nothing; `SHA256SUMS` lies beside the files it guards | **yes** for the first two; an anchor outside stays open |
| S11 | LOW | Android: the sink for the phone was started under the caller's uid (`SINK_UIDSLOT=`) because the launcher could not grant its socket | **yes** |
| S14 | LOW | `-cpu host` shows the guest every host CPU feature and the exact model (fingerprint, and KVM surface) | no (recommendation) |
| S15 | LOW | Android: the per-phase "readers" come from kprobes inside the guest; a guest that took its kernel can forge them (as the Linux sensor); the outside evidence is the capture only | no (noted; same trust model as section 6 of ANALYSIS-HOST) |
| S16 | LOW | `own-qemu.sh stop` ends "every process whose command line names the run folder" (`pkill -f`): an editor on a log file would go too | no (the Rust backend ends the scopes) |
| P1 | high impact | Template hashing: 15 s (Linux image) to 60 s (Android, 20 GB) at the start of every batch | **yes**: 18.1 s → 2.3 s (sink start), 67.7 s → 6.3 s (Android start) from the second batch on |
| P2 | medium | Android per file: 15–24 s of 23–31 s are the in-guest phases, of these about 8 s are quiet-window waits and 3 s `am start -W` | no (a detection parameter; options below) |
| P3 | low | Each parser jail wrote the seccomp filter again with Python: 61 ms per jail, six per run | **yes**: 19 ms |
| P4 | info | Memory: 2.6 GiB per Android VM after an analysis (cap 4.75 GiB), under 10 MiB per helper; 0.22 GiB per sink; parallelism is bounded by RAM first | measured |
| P5 | info | The helpers' new jail costs 0.6–0.8 s per file (six scopes, uid switches) | measured, accepted |
| P6 | low | The sample is copied three times (host folder, ext4 image, guest Download), all in RAM for Android | no |

### S1. HIGH – The Android helpers were the weakest jail next to the strongest (applied)

- Where: `android-spike/own-qemu.sh` `helper()` and every `helper ... &` in `start()`.
- Before (measured on a running phone, `/proc/<pid>/status` and cgroup): the console relay,
  oemlock responder, DHCP responder, `sensors_simulator`, `modem_simulator` and
  `vhost_device_vsock` ran as **uid 1000**, the caller, with the groups `docker` and `wheel`, in no
  systemd scope (no memory, task or CPU cap), with no time limit (QEMU had one), and with
  `--bind "$W" "$W"`: the whole run folder writable, that is QEMU's disks and its **QMP socket**.
  The modem simulator is a C++ AT-command parser fed directly by the guest's RIL; it is the most
  likely of all host programs to be taken over by a guest, and it sat one kernel bug in user
  namespaces away from the user's account, with QMP (full control of the QEMU process) one
  `connect()` away.
- Now: a subordinate uid of their own (`HSLOT`, default `SLOT` + 1000; not QEMU's, not the
  caller's), no groups, a systemd scope each (256 MiB, 64 tasks, one CPU), the run's hard time
  limit, the same bubblewrap and filter, and only `$RUN/vm/h` writable (sockets, FIFOs, their logs,
  the Cuttlefish instance folder). The tools and the Cuttlefish host package are bind-mounted
  read-only inside the mapping's mount namespace before the uid switch, as `vmlib.sh` does for the
  image (the helpers' uid cannot reach the caller's home).
- Test: live run, restored phone, analysis of a PDF, an MP4 and an MP3 with unchanged results.
  Every helper: `uid=101039`, `Groups:` empty, `CapEff 0`, `NoNewPrivs 1`, `Seccomp 2`, a scope with
  `MemoryMax=268435456`, peak 3–9 MiB. As that uid, outside any jail: listing `$RUN/vm`,
  connecting to `qmp.sock`, reading `os.qcow2`: "Permission denied"; `$RUN/vm/h` and
  `console.sock`: allowed. Another slot's uid: neither folder. After `stop`: 0 processes of both
  uids.
- Found on the way: `systemd-run` expands `${VAR}` inside the command's arguments, so a console
  command such as `${f##*/}` reached the guest empty (`--expand-environment=no`); sockets made by
  the helpers need `umask 007`, because the kernel applies the umask to Unix sockets even under a
  default ACL.
- Left: the helpers of one run share one uid and one folder (the modem simulator can reach the
  console relay's socket). One uid per helper is cheap in the Rust backend.

### S2. HIGH – VM processes kept the caller's groups (applied where no group is needed)

- Where: `vm/vmlib.sh` (`SETGROUPS="--keep-groups"` without the `kvm` line in `/etc/subgid`).
- On the test host every QEMU and every sink ran with the groups `pix uhid docker wheel`. The
  jail hides the Docker socket, but a process that leaves the mount namespace is root through
  `docker`. `run-one.sh` warned; `own-qemu.sh` did not.
- Now: where `/dev/kvm` is open to everyone (0666) no group is needed to open it and all groups
  are dropped (`setpriv --clear-groups`). With `/dev/kvm` 0660 and no `kvm` line nothing changes
  (the warning stays); the root command is in section 5.
- Test: `/proc/<sink QEMU>/status`: `Groups:` empty (before: `--keep-groups` in the command line of
  every chain); both probes and the Android phone run.

### S3. MEDIUM – The seccomp filter's gaps (applied)

- Where: `vm/seccomp-deny.py`. It stacks on QEMU's `-sandbox`, which is a deny list too.
- Open before: Linux AIO (`io_setup` …; a recurring source of kernel bugs, and the disks use
  `aio=threads`), `execveat` (exec of a memfd), `kcmp`, `pidfd_getfd`, `process_madvise`,
  `process_mrelease`, `modify_ldt`, `vmsplice`, `move_pages`, `migrate_pages`, `memfd_secret`,
  fanotify, `personality`, `chroot`, the clock and host-name setters, System V IPC, POSIX message
  queues, `ioctl(TIOCSTI/TIOCLINUX)`, and **every call added to Linux after the list was written**:
  a deny list silently allows each new kernel interface.
- Now: all of these are denied; call numbers above 462 (`mseal`, Linux 6.10) return `ENOSYS`,
  which programs read as "old kernel".
- Test: `vm/jail-selftest.sh` (new, also run by `host-check.sh`): 28 calls made inside the jail,
  each compared with its expected error: `OK seccomp filter and jail: 28 calls checked, 0 wrong`;
  against the filter before: 12 wrong. Both VMs, the sink, all helpers and all reports run under
  the new filter (fsprobe 24 items, netprobe 27 items, as before).
- Left: an allow list per program (review of 18 Dec, B9) with `ioctl` limited to KVM numbers; in
  the Rust backend with `seccompiler`. The helpers and the parser jail need `execve` once
  (bubblewrap starts them), so a filter loaded by bubblewrap cannot deny it; QEMU's `-sandbox
  spawn=deny` does it for QEMU, which is one more reason for S4.

### S4. MEDIUM – Android: QEMU without `-sandbox`, and devices nobody uses (applied)

- The host's QEMU 11.1.4 now has `virtio-gpu-pci`. The phone boots, snapshots and restores on it
  with `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`:
  `Seccomp_filters: 2` on the QEMU process (before: 1, FILia's only). `ALLOW_NO_QEMU_SANDBOX=1` and
  `QEMU=`/`QEMU_SHARE=` are no longer needed; the Cuttlefish host package supplies only the three
  simulators.
- Removed from the machine: **AC97** and **qemu-xhci** (emulated legacy hardware with a long CVE
  history each; no audio back end and no USB device were attached), **virtio-balloon**, **virtio
  mouse and keyboard** (no host input ever; the analysis injects key events inside the guest).
  The guest gets **no PMU** (`pmu=off`, as the Linux sample VM). Every remaining device has a
  **fixed PCI address**, so the guest's names (`boot_devices` 04.0/05.0, `eth0`–`eth2`) do not
  depend on what is left out; the hot-plugged sample disk takes 0a.0, the vsock stays at 1e.0.
- Test: boot 45.4 s (before 44–46.5 s), SIM `LOADED`, LTE, Wi-Fi with a DHCP lease, no Ethernet, no
  sound card in the guest (its audio HAL is the software example HAL), no crash, no tombstone;
  PDF, MP4 and MP3 analyses give the same readers and helper lines as before (section 4).
- Left, not applied because each needs its own boot test: the 28 unused console ports (`null`
  chardevs; the guest's services expect the numbering, explicit `nr=` would allow dropping them),
  `-machine pc,hpet=off,vmport=off`, the two virtio-pmem devices, the PIIX IDE controller that `pc`
  always has (a `q35` or `microvm` phone is a larger change, U-Boot expects `pc`).

### S5. MEDIUM – After a restore the guest's random numbers are not fresh yet (not applied)

- Where: `own-qemu.sh` after `cont`: 256 host bytes are written to the guest's `/dev/urandom`.
- That mixes them into the kernel's input pool, but the generator that hands out random numbers
  (the CRNG) takes the pool up only at its next reseed, at most 60 s after the previous one, in
  guest time that the snapshot froze. An analysis takes 15–25 s, so much of it can run on a
  generator state that every restored phone shares: stack canaries and address layouts of newly
  started processes, `getrandom()` results. In addition every app is forked from the snapshot's
  zygote, so its base layout and canary are the same in every run by construction. An attacker who
  knew one snapshot would know them all. He cannot learn one through the sink (nothing leaves),
  which is why this is MEDIUM and not HIGH.
- Tried: QEMU's VM generation ID (`-device vmgenid,guid=auto`): the kernel reseeds at once when the
  ID changes on restore. QEMU changes the ID (0dfd1c99… at boot, 88678448… after the restore), the
  guest shows the ACPI device (`QEMUVGID:00`), but the guest kernel (`6.18.32-android17` GKI) has no
  `CONFIG_VMGENID`: no driver binds, no reseed. Removed again (a device that does nothing is
  surface).
- Way forward: (a) a helper mode that calls `RNDRESEEDCRNG` on `/dev/urandom` as root right after
  the restore (`Os.ioctlInt`; the guest has no `ioctl` tool), or (b) a kernel with `CONFIG_VMGENID`
  if FILia ever builds the guest kernel; (c) take a new snapshot per batch or per day so that
  layouts rotate; (d) restart zygote after the restore where the time is acceptable.
- Applied: only the comment in `own-qemu.sh`, which claimed more than happens.

### S6. MEDIUM – Sizes chosen by the guest (applied)

- `tools/oemlock.py`: the header's payload size (up to 4 GiB) was collected in memory. Test: a
  1 GiB header, then data: before, the helper held 212 MiB after 200 MiB sent and kept growing; now
  "payload of 1073741824 bytes refused", connection closed, next request answered.
- `tools/conrelay.py`: the console log is in the run folder (RAM on tmpfs) and had no bound; the
  helper was in no cgroup. Now 64 MiB, then one marker line; the relay goes on. Test: 80 MiB of
  console output: log 80 MiB before, capped at 64 MiB now. The scope's 256 MiB is the second bound.
- The console client in `own-qemu.sh sh`: unbounded buffer for up to 10 minutes, searched from
  the start after every read. Now 16 MiB, then `GUARD console-output-limit` and exit 125 (reported,
  not silent). Test on the phone: 20 MiB printed by the guest: guard after 1.6 s, the console
  works afterwards.
- `tools/dhcp1.py`: a DHCP message-type option of length 0 raised `IndexError` and ended the
  responder (reproduced); malformed frames are now logged and ignored.
- `tools/qmp.py` (not jailed, reads what QEMU answers): lines bounded to 8 MiB.

### S10. MEDIUM – The sample's file name (applied)

- Where: `own-qemu.sh start` (`cp "$SAMPLE" sample.d/`, `echo "... (sample: ${SAMPLE##*/})"`),
  `analyze` (`sh_ "sh ... '$p'"`), `tools/android-analyze.sh` (`'$N'` in a SQL `where`, `'$P'` in
  `sh -c`).
- A name such as `a';reboot;'.pdf` ran as root in the guest before the file was opened (the
  guest is the sandbox, so this spoils the analysis rather than the host), and escape sequences in
  the name reached the host terminal.
- Now the file is called `sample.<ext>` in the guest, `<ext>` reduced to `[a-z0-9]{1,8}` (the
  analysis picks the MIME type by it); the name is printed escaped; `analyze` passes only paths
  matching `[A-Za-z0-9._-]+` back into the guest's shell.
- Test: a sample named `we ird';echo INJECTED-$(id -u);'<ESC>[31mRED.PDF`: no raw escape byte in the
  output, `sample.pdf` in the guest, the usual three PHASE lines.

### S7, S8, S9, S11 (applied)

- **S7.** `snapshot` refuses a run that got a `SAMPLE` ("this run got a sample: refused"). It
  writes `devset=2 qemu=<version>` into `SNAP.txt`, which is now in `SHA256SUMS`; `SNAP=1 start`
  compares and says "the snapshot … is of another machine or QEMU" before anything starts (test:
  the old snapshot with the new launcher). Left: `qemu-img rebase` still reads overlays written by
  the VM's uid; with the refusal above only a clean boot's.
- **S8.** `vmlib.sh sock_acl`: opens the path without following links, checks that it is a
  socket, sets the ACL on that inode. Test: a link to a file of the caller in place of the
  socket: "not a socket: refused", no ACL entry on the file; with the code before: the sample
  uid's entry on the file.
- **S9.** `vmlib.sh check_templates` (the Linux image and the Android templates and snapshot):
  owner and modes on every start, also with `FILIA_IMG_CHECKED=1` (test: a group-writable
  template, a world-writable folder, a template owned by a VM uid: each refused); the hashes in
  parallel; a stamp skips them while nothing changed (P1). Left: `SHA256SUMS` is in the folder it
  guards; whoever can write a template can write it too. The bundle's hash that the user notes
  at build time is the only anchor outside; the Rust backend should keep the expected hashes in
  its own state folder at install time.
- **S11.** The sink for the phone runs under its own uid like every other sink (`sock_acl`
  grants the slot socket through the mapping); `SINK_UIDSLOT=` is gone from the instructions.
  Test: sink QEMU uid 164999, LTE and Wi-Fi up, DNS answered by the sink.

### S12. MEDIUM – The shared sink (not applied)

- `vm/sink`: `catchall.py` runs as root in each slot's namespace (dnsmasq drops to `nobody`); it
  listens on port 9, a privileged port, only by choice.
- A sample that takes over the catch-all is root in the sink guest, shared with the other slots
  and with every run until the recycle (500 runs or 1 h). It cannot reach the host (the sink QEMU
  has the same jail), and the verdict comes from the sample's own capture; but it can answer later
  samples with anything, write anything into the logs later runs cut their lines from, and send
  crafted frames into later samples' QEMU (`-netdev stream`, virtio-net).
- Recommendations: run the catch-all as an unprivileged user on a high port (the redirect rule
  names the port); a cgroup and pid limit per slot (B13); for a batch that is expected to be
  hostile, `SINK_MAX_RUNS` of 20–50 instead of 500, or `SINK=own`; recycle on any `FILIA:error`
  line. Needs an image rebuild (`bundle-image.sh`, online), so not done here.

### S13, S14, S15, S16, S17 (not applied)

- **S13.** The host: see section 5.
- **S14.** `-cpu host` passes every host feature and the exact model to the guest. A named model
  (the oldest the fleet has) gives the same guest on every host and hides features KVM then need
  not emulate; Android needs x86-64-v3. Needs measuring per guest.
- **S15.** As in ANALYSIS-HOST section 6: guest-side observation is forgeable by a guest that took
  its kernel. For Android the outside evidence is `wifi.pcap` (the mobile card is on the same hub;
  not checked here whether every mobile frame is in the capture: check it, or add a second
  `filter-dump` on `hostnet0`). The media id is 34 in every run and the operator is "Android
  Virtual Operator": a sample that wants to know it is in Cuttlefish can.
- **S16.** `stop` should end the run's systemd scopes (it knows them) instead of matching command
  lines.
- **S17.** `MemoryMax` = guest RAM + 768 MiB, and the overlays and the logs QEMU writes are tmpfs
  pages charged to the same scope. The guest's RAM alone may fill 4096 MiB, which leaves 768 MiB
  for QEMU itself, the overlays and the logs. Measured after an analysis the scope holds 2.6 of
  4.75 GiB, so there is room while the guest has not touched all its RAM; but a sample of several
  hundred MiB copied into Download (overlay plus guest page cache), or a sample that writes that
  much, can exhaust it, and the run then ends by OOM kill. Reasoned from the caps, not tested
  here. That would be fail-closed, but a size limit by accident (rule 4). Options:
  the run folder on a real disk for large samples (measured here: restore 4.5 s with the snapshot
  and the run folder on disk, no slower than RAM), or slack = 768 MiB + 2 × sample size; and an
  OOM-killed run must be reported as "not inspected".

## 3. What is good and should stay

- Nothing a guest writes is in a folder the host trusts; each output file is bound on its own.
- The sample VM's capture is written by its own QEMU; the sink only adds detail.
- `timeout -s KILL` plus `--die-with-parent` plus `setpriv --pdeathsig`: measured, no VM or helper
  process of the run's uids is left after `stop`, and none after the tests of this review.
- Reports fail closed (`trace-incomplete`, `scratch-unreadable`, `net-unreadable`).
- The snapshot's disks and RAM file are the caller's, read-only, without ACLs (a VM uid cannot
  write them: tested, "Permission denied").

## 4. Performance

Where the time goes (this machine, nested KVM):

| Step | Before | After | Note |
|---|---|---|---|
| Linux image check at `sink-pool.sh start` | 18.1 s | 15.5 s first time, **2.3 s** afterwards | P1: parallel hashing, then the stamp |
| Linux run, `fsprobe` / `netprobe` (shared sink) | 4.1 s / 4.6 s | 4.3 s / 4.7 s | unchanged within noise; the guest's boot and the tool dominate |
| one parser jail (`parse_jail true`) | 61 ms | 19 ms | P3; six per run |
| Android: first start of a batch | 67.7 s (≈ 60 s hashing) | 6.3 s once stamped | P1; the first check of new templates still hashes (13 GB in one file bound it: ≈ 40–100 s under load) |
| Android: restore until `boot_completed` | 4.2–4.4 s | 4.4–4.7 s | |
| Android: `start` in a batch | 5.3–5.6 s | 6.3–6.5 s | P5: +0.8 s for the helpers' scopes, uid switches and ACL calls |
| Android: analysis PDF / MP4 / MP3 | 15.6 / 23.5 / 23.0 s | 15.1 / 23.5 / 22.5 s | unchanged |
| Android: per file incl. stop, PDF / MP4 / MP3 | 22.4 / 30.5 / 29.9 s | 23.0 / 31.3 / 30.5 s | |
| Android: boot (for a snapshot) | 44–46.5 s | 45.4 s | fewer devices do not change it |
| Android: snapshot | 21.6 s migration | 21.7 s migration, 40 s with rebase and hashing on disk | |

- **What dominates Android (P2):** the in-guest phases. Each of the four phases waits until its
  trace is quiet for two checks one second apart (at least 2 s, 8 s per file), `am start -W` takes
  3.1 s, the media id is polled once a second. Checking every 0.5 s with three equal readings
  would save about 2 s per file; running the helper phase while the VIEW activity settles would
  save more. Both change what "quiet" means for detection, so they are left to a measured
  decision with the evaluation corpus.
- **Parallelism (P4):** one Android VM holds 2.6 GiB after an analysis (cap 4.75 GiB) and may use
  four CPUs; the six helpers hold under 10 MiB each. By the caps, 31 GiB carry six phones; by CPU,
  five on 20 vCPU. A sink holds 0.22 GiB, a Linux sample VM up to 1 GiB + 512 MiB. Two template sets
  and snapshots in `/dev/shm` (5.1 GiB each here) come off the same RAM.
- **Sample copies (P6):** `cp` into the run folder, `mkfs.ext4 -d` into the tool disk, `cp` inside
  the guest. For large files, pass the sample as a raw read-only disk as `run-one.sh` does and
  put only the tools on the ext4 disk.
- **`/dev/shm` with a user quota:** `snapshot` stops the VM, then takes over the RAM file; the
  `chown` failed with "Disk quota exceeded" once here and the booted phone was lost (2 minutes).
  `VB` on a real disk with links to the templates works (used for the tests above). `snapshot`
  should check the room before it stops the VM.

## 5. Recommendations that need root (not done: the reviewer never used sudo)

For the analysis host, `vm/setup-analysis-host.sh --apply` does 1–4 (sections B, C, D, F). On this
machine, by hand:

| # | Why | Command | Revert |
|---|---|---|---|
| 1 | S2: VM processes hold only `kvm` | `echo "pix:$(getent group kvm \| cut -d: -f3):1" \| sudo tee -a /etc/subgid` | `sudo sed -i "/^pix:$(getent group kvm \| cut -d: -f3):1\$/d" /etc/subgid` |
| 2 | `/dev/kvm` not for everyone (then 1 is required) | `echo 'KERNEL=="kvm", GROUP="kvm", MODE="0660"' \| sudo tee /etc/udev/rules.d/65-filia-kvm.rules && sudo udevadm control --reload && sudo udevadm trigger -s misc` | `sudo rm /etc/udev/rules.d/65-filia-kvm.rules && sudo udevadm control --reload && sudo udevadm trigger -s misc` |
| 3 | the vhost nodes are 0666 and load their module on open; FILia uses neither | `printf 'install vhost_net /bin/false\ninstall vhost_vsock /bin/false\n' \| sudo tee /etc/modprobe.d/filia-no-vhost.conf` | `sudo rm /etc/modprobe.d/filia-no-vhost.conf` |
| 4 | kernel addresses hidden from unprivileged users; io_uring off host-wide (the filter denies it in the jails) | `printf 'kernel.kptr_restrict=1\nkernel.io_uring_disabled=2\n' \| sudo tee /etc/sysctl.d/90-filia-review.conf && sudo sysctl --system` | `sudo rm /etc/sysctl.d/90-filia-review.conf && sudo sysctl -w kernel.kptr_restrict=0 kernel.io_uring_disabled=0` |
| 5 | guests must not start VMs of their own (analysis host; on this nested test VM only for completeness) | `echo 'options kvm_intel nested=0' \| sudo tee /etc/modprobe.d/filia-kvm.conf` (then reload `kvm_intel` or reboot) | `sudo rm /etc/modprobe.d/filia-kvm.conf` |
| 6 | a RAM folder for templates without the user quota of `/dev/shm` | `sudo mkdir -p /run/filia-vb && sudo mount -t tmpfs -o size=14G,mode=0700,uid=1000,gid=1000,nosuid,nodev tmpfs /run/filia-vb` | `sudo umount /run/filia-vb` |
| 7 | A4 of the last review: what a guest can grow on disk | a quota per VM uid on the file system of `TMPDIR` (`setquota -u 100010 0 30G 0 0 /` and so on), or a file system of its own for `TMPDIR` | `setquota -u 100010 0 0 0 0 /` |
| 8 | `tcpdump` for the network report (`host-check.sh` FAIL: every network run here says "NOT inspected") | `sudo pacman -S tcpdump` | `sudo pacman -R tcpdump` |

Without root, the user's own choice: `chmod 750 ~` (the home is 0755: any uid that leaves a jail
can read the world-readable files in it; revert `chmod 755 ~`), and running FILia as a user that
is not in `docker` or `wheel` (`setup-analysis-host.sh` section B makes one).

## 6. For the Rust backend

- One uid per helper, sockets passed as file descriptors (`-chardev socket,fd=`, `-netdev
  stream,addr.type=fd`) instead of paths in shared folders: S1's remaining gap, S8 and the
  `umask`/ACL dance disappear.
- Allow lists from `seccompiler` per program, `ioctl` limited to KVM numbers for QEMU (S3, B9).
- Expected template hashes kept in FILia's own state at install time (S9); the stamp as here.
- Scopes owned and ended by the backend (S16), a disk quota or guard per run (A4, S17).
- The reseed after a restore (S5) and a second capture on the mobile card (S15).
