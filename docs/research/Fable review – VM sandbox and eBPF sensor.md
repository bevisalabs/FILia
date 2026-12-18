# FILia VM sandbox and eBPF sensor: independent review

Scope: read-only review of `crates/filia-sandbox/vm/*`, `crates/filia-sensor/{bpf/sensor.bpf.c,src/main.rs}`, `docs/ANALYSIS-HOST.md`, `docs/SANDBOX.md`, `AGENTS.md`, and the conclusions of the research report. No VM was run, so every finding comes from reading the code. The one exception is A1's shell injection, which I reproduced locally (`/bin/sh` is bash on this host).

Effort: S = half a day or less, M = 1–3 days, L = more. Paths are relative to the repository root; `vm/` means `crates/filia-sandbox/vm/`.

**Overall:** the layering (single-use VM, uid per VM, bwrap, two seccomp filters, microvm, no host mounts, wire captured outside the guest) is sound and matches established practice. Three clusters undermine it:
- **Jail:** the jail gives QEMU writable directories and a shared group that the unjailed host scripts then trust (A1, A2).
- **Sensor:** an unprivileged sample can blind or bypass it in at least eight cheap ways (A3–A10).
- **Reports:** several steps fail open or can be hung or hidden from by file names (A11–A16).

The docs' claims "invisible to the program", "cannot be silenced unnoticed" and "every file the run wrote" are stronger than the code supports.

---

## A. Bugs (must fix), ranked

### Isolation and host safety

**A1. HIGH – A QEMU escape becomes unjailed code execution as the FILia user, with no kernel exploit.** Effort M.
- Where: `vm/sink-pool.sh:55` (`--bind $STATE /vm/state`), `:82`, `:94-99`; `vm/run-one.sh:88,94-98,116,151,168-171,200,203`.
- The sink QEMU gets the whole pool folder read-write (mode 2770, no sticky bit, group = caller's group). That folder holds `pid`, `runs`, `slots`, `started`, `recycle`, the lock files and `deny.bpf`. The sample QEMU likewise gets `$W/net` read-write.
- The unjailed scripts then trust these paths:
  - `$(( $(cat "$POOL/runs") + 1 ))` executes commands under bash: a `runs` file containing `a[$(cmd)]` runs `cmd` (reproduced).
  - `kill "$(cat "$STATE/pid")"` kills any pid written there.
  - `exec 8>"$POOL/slot$i.lock"`, `>"$W/net/sink-dns.log"`, `tee "$W/net/report.txt"`, `echo … >"$POOL/recycle"` and `pcap-slice.py … "$W/net/sink.pcap"` all follow symlinks. That is an arbitrary overwrite of any caller-writable file, partly with attacker-controlled bytes (frames, DNS names), e.g. `~/.bashrc` or the scripts themselves.
- Fix:
  - Never bind a directory the host later reads or writes. Pre-create `sample.pcap` and bind only that file.
  - Pass sockets and chardevs as file descriptors (`-netdev stream,addr.type=fd`, `-add-fd`), or use a socket-only directory the host only `connect()`s into.
  - Keep pool state (`pid`, `runs`, `slots`, locks, `recycle`) in a caller-only directory outside any jail view.
  - Open every guest- or QEMU-writable file with `O_NOFOLLOW` and require a regular file. No shell arithmetic on file contents.

**A2. HIGH – "One host uid per VM" is nullified by the shared group.** Effort S–M.
- Where: `vm/vmlib.sh:118` (`--keep-groups`); `vm/run-one.sh:71-73,88` (`chown $UIDSLOT:0`, `chmod 0660`, `mkdir -m 2770`).
- Every VM process keeps the caller's primary group as a supplementary group, and every run's `scratch.ext4`, `results.raw`, logs and `net/` are group-read-write for it. Any VM uid that leaves its mount namespace can alter every other run's evidence and the pool (which feeds A1).
- Fix:
  - Own the files by `slot:slot` with mode 0600. The caller reads them through `mapped` (namespace root has DAC override over mapped ids).
  - Drop `--keep-groups`. For `/dev/kvm`, add a `/etc/subgid` line `filia:<kvm-gid>:1`, map it in `newgidmap`, and use `setpriv --groups <that id>`, so the process holds only its own gid plus kvm.
  - Have `setup-analysis-host.sh` write that line and `host-check.sh` verify it.

**A3. MEDIUM – The host parses the guest-written results tar unjailed.** Effort S.
- Where: `vm/run-one.sh:183-185`.
- `tar -tvf` and `tar -xf` run as the caller, while `debugfs` and `tcpdump` are jailed. This contradicts the stated principle; set-id bits also survive extraction.
- Fix: run the listing and extraction in the same bwrap + seccomp jail under a parser uid, or use the Rust reader (`crates/filia-sandbox/src/tar.rs`). Extract regular files only.

**A4. MEDIUM – No disk guard on anything the guest can grow, and no check that `TMPDIR` is a real disk.** Effort M.
- Where: `vm/run-one.sh:49,64-66`; `vm/vmlib.sh:60-65`.
- Scratch and results are 20 GiB each; the three console logs and both pcaps are unbounded. `TMPDIR` defaults to `/tmp`, which is tmpfs on Arch.
- On tmpfs, pages are charged to the QEMU scope (`MemoryMax = guest + 512M`, no swap), so a sample writing about 0.5 GB gets its own VM OOM-killed (no verdict). With `LIMITS=0` it eats host RAM.
- Fix:
  - `host-check.sh` fails if the work folder is on tmpfs.
  - Use per-uid quota on the work filesystem: each VM already has its own uid, so `usrquota` bounds scratch, results, logs and pcap together.
  - Report hitting the guard as a finding (AGENTS rule 4).

**A5. MEDIUM – Limits fail open.** Effort S.
- Where: `vm/vmlib.sh:87-94`.
- Without a working user scope the VM runs uncapped with only a warning.
- Fix: fail unless `LIMITS=0` is given explicitly. Also check that the `cpu` controller is delegated to the user manager; I did not verify this, and if it is not, `CPUQuota` is silently ignored. Add a `host-check.sh` test.

**A6. LOW – Unvalidated `TYPE`/`TOOL` go onto the kernel command line and paths go through `eval`.** Effort S.
- Where: `vm/run-one.sh:40,144-145`; `vm/vmlib.sh:122`.
- A type containing spaces injects kernel parameters such as `filia.trace=strace` or `init=`.
- Fix: validate `[a-z0-9]+` on the host. The Rust launcher should build argv directly.

### eBPF sensor: correctness and evasion

**A7. HIGH – An event flood kills the sensor; large archives do it by accident.** Effort S for the first two fixes, M for the rest.
- Where: `vm/init:52,95,101,109-112`; `main.rs:279-290,428`.
- The sensor writes to `/run/sensor.log` on a 64 MiB tmpfs and `tail -f` copies it to hvc1. After roughly 600k lines the write fails, the `?` exits the sensor, and everything after is unobserved.
- An unprivileged `openat` loop does this in about a second. An archive with several hundred thousand members does it legitimately and gets a false "monitor tampered".
- `kill $TAIL` after 0.3 s can also truncate a long backlog.
- Fix:
  - Write straight to `/dev/hvc1` (blocking) and wait for sensor exit instead of using `tail`.
  - Never exit on a write error: count it and continue.
  - Filter and aggregate in the kernel (drop read-only opens that are not sensitive; rate-limit per event class with "N suppressed" counters).
  - Use two ring buffers: rare high-value events (exec, creds, ptrace, bpf, mount, connect) and bulk events.
  - Use variable-size records instead of 664 bytes each.

**A8. HIGH – Thread-group leader exit untracks the whole process.** Effort S.
- Where: `sensor.bpf.c:311-324`.
- `sched_process_exit` of the main thread deletes `tracked[tgid]` while other threads keep running. Shellcode that starts a thread and calls `SYS_exit` in the leader is invisible from then on.
- Fix: delete the tgid on `sched_process_free` of the leader (released only when the group is empty), or keep a per-tgid live-thread count.

**A9. HIGH – The `tracked` map fills and fails silently.** Effort S.
- Where: `sensor.bpf.c:73-78,288-309`.
- The fork tracepoint also fires for threads; their tids are inserted and never removed (exit only removes `tid == tgid`). After 65,536 thread creations (a second or two), `bpf_map_update_elem` returns E2BIG. Later forks and execs are then untracked with no counter.
- Fix: delete `tid` entries on thread exit (or key by tgid only), check every update's return value, and add a `track_failed` counter that makes the trace "incomplete".

**A10. HIGH – Tracing by x86_64 syscall number has three complete bypasses.** Effort S for the boot parameters.
- Where: `sensor.bpf.c:209-221`; `main.rs:53-102`.
- (a) **Compat syscalls:** `int 0x80` arrives at `raw_syscalls` with i386 numbers, so i386 `open` = 5 is read as `fstat` and ignored. x32 numbers are `>= NR_MAX` and dropped.
- (b) **io_uring:** openat, connect, sendmsg, unlink, rename, symlink and link done through the ring never reach the tracepoint; only `io_uring_setup` is logged.
- (c) **openat2:** it is emitted as `open2` with no flags, and `trace-report.sh:62` handles only `open`, so every openat2 open (write or sensitive) is dropped.
- Fix:
  - Guest command line `ia32_emulation=0`; emit an event for any `nr >= NR_MAX`.
  - Guest sysctl `kernel.io_uring_disabled=2` (attempts still show, as refused).
  - Read `open_how.flags` for openat2 and report it as `open`.
  - The real fix is B1.

**A11. HIGH – Path logic is lexical, on unresolved strings from user memory.** Effort S for the stopgap, M for the real fix (B1).
- Where: `vm/trace-report.sh:59-68`; `sensor.bpf.c:191-207`.
- (a) `/sandbox/out/../../home/sandbox/.bashrc` matches the `^/sandbox/out/` exclusion, so zip-slip attempts, including refused ones that leave no trace on disk, are hidden.
- (b) Every relative path is dropped (`p !~ /^[^\/]/`), and `chdir` is not traced. `chdir("/home/sandbox")` then `open(".bashrc")`, or `openat(dirfd, …)`, is invisible.
- (c) The sensitive patterns are start-anchored on the raw string. `//etc/shadow`, `/./etc/shadow`, `/proc/self/root/etc/shadow` and `/proc/self/mem` (the pattern wants `/proc/[0-9]+/mem`) all miss.
- (d) Paths are cut at 255 bytes with no marker; padding with `/./` pushes the real tail out.
- (e) A second thread can swap the string between the sensor's read and the kernel's (classic TOCTOU); the retry at exit reads user memory again.
- (f) An unreadable path is printed as `?`, but the report tests for `""`, so it is dropped as "relative".
- Stopgap: treat any path containing `..`, any relative path and any truncated path (`s1len == STR`) as outside the extraction folder and flag truncation; add `self`/`thread-self` to the patterns.

**A12. MEDIUM – Sample processes outlive the run and act after the sensor stops.** Effort S.
- Where: `vm/init:105-118`.
- `timeout` kills only its own process group. A child that calls `setsid` survives "exit"; init then stops the sensor, tars `out`, syncs and powers off. The orphan can watch `/proc` for the sensor's pid to vanish and act in that window. Writes after `sync` may not reach the scratch disk.
- Fix:
  - Run the program in its own cgroup with `pids.max`.
  - After it exits, report the survivor count on hvc0 (daemonising is itself a finding) and `cgroup.kill`.
  - Only then stop the sensor, remount scratch read-only, and say "done".

**A13. MEDIUM – Per-viewer status lines are forgeable.** Effort M.
- Where: `vm/open-one:25-29`; `vm/init:106`.
- `FILIA-TOOL name rc=N` goes to hvc2, which the sample's uid owns. The planned "which engines scanned this file" view would rest on it.
- The outer limit (`filia.timeout`, 300 s) is also below the sum of the per-viewer limits. Stalling four early viewers for 60 s each means Chromium and Firefox never run, silently.
- Fix:
  - Let init (root) start each viewer in its own cgroup and write `FILIA:tool name rc` on hvc0.
  - Budget = sum of limits.
  - A viewer that did not run is a finding (rule 5).

**A14. MEDIUM – Sockaddr read can be made to fail, and UDP coverage has a hole.** Effort S.
- Where: `sensor.bpf.c:204`.
- The read is always 28 bytes regardless of `addrlen`. A `sockaddr_in` at the end of a page gives EFAULT and `connect family 0`.
- `sendto` with a destination is traced; `sendmsg` and `sendmmsg` are not.
- Fix: read `min(addrlen, 28)`; add 46 and 307, or use B1's socket hooks.

**A15. MEDIUM – Call list gaps let named indicators be evaded with a sibling syscall.** Effort S.
- Where: `main.rs:53-102`.
- Missing siblings:
  - `clone`/`clone3` with `CLONE_NEW*` (instead of `unshare`).
  - `fsopen`/`fsmount`/`move_mount`/`open_tree`/`mount_setattr` (instead of `mount`).
  - `pkey_mprotect`, `personality(READ_IMPLIES_EXEC)`, `shmat(SHM_EXEC)`, and file-backed or memfd `mmap(PROT_EXEC)` (only anonymous is flagged).
  - `fchmod`/`fchmodat2` with set-id bits.
  - `setregid`/`setresgid`/`setfsuid`/`setfsgid`/`setgroups`.
  - `pidfd_open` + `pidfd_getfd`, `request_key`, `delete_module`, `kexec_file_load`, `seccomp`, `chroot`, `truncate`, `open_by_handle_at`.
  - Failed `execve`/`execveat` (only successful execs are seen).
- `call prctl`, `call ptrace`, `call bpf` and `call keyctl` carry no option, so one harmless `prctl(PR_SET_NAME)` in the baseline hides every other prctl.
- Fix: add the numbers; include arg0 (or flags) in the item, e.g. `call prctl-15`.

**A16. MEDIUM – Privilege gain is recorded but never evaluated.** Effort S.
- Where: `vm/trace-report.sh` (the uid column `$4` is unused).
- Fix: any line of a tracked process with uid ≠ 1000 is a "privilege gained" item that is never baselined. See B2 for euid and capabilities.

**A17. LOW – Sensor has no OOM protection.** Effort S.
- A sample that drives the 1 GiB guest into OOM can get the sensor killed.
- Fix: `oom_score_adj=-1000` for init, the sensor and helpers; `memory.max` on the program's cgroup.

**A18. LOW – Handled and fatal signals are not told apart.** Effort S.
- Where: `sensor.bpf.c:326-342`.
- Browsers handle SIGSEGV on purpose (wasm traps), so `crash signal-11 firefox` can enter the baseline and hide real crashes.
- Fix: read `sa_handler` and `code` from the tracepoint; report "killed by signal" from the exit status separately; never baseline a fatal one.

### Trustworthiness of the reports

**A19. HIGH – `scratch-report.sh` can be hung and hidden from by file names, and fails open.** Effort S for timeout and sentinel, M for the reader.
- Where: `vm/scratch-report.sh:19-47`.
- (a) **Hang:** the queue is newline-separated. A directory named `a\nupper` in `/tmp` enqueues `upper`, which debugfs resolves from the root, so the whole tree is walked again and again. There is no timeout and no output cap. Unprivileged, trivial.
- (b) **Hide:** children of any directory whose name contains a newline or `"` are never listed. A tab in a name shifts the awk fields and truncates the reported path.
- (c) **Slow:** one `debugfs` process per directory, per symlink and per `ea_get`, including inside `/sandbox/out`. An archive with a million directories takes hours.
- (d) **Fail open:** `2>/dev/null || true` turns any debugfs failure (a guest root zeroing the superblock) into "nothing written outside the extraction folder".
- (e) **Symlink targets:** targets of 60 bytes or more (not "fast links") come back empty.
- Fix:
  - Timeout and output cap, reported as a finding.
  - A positive control: init always writes `upper/sandbox/in/input.TYPE`; if it is absent or the wrong size, report "scratch unreadable" at medium or higher.
  - Batch one debugfs process per level with `-f cmdfile`; refuse or escape names with control characters and report them.
  - Prioritise the planned `ext4-view` reader.

**A20. HIGH – No run-completeness check on the host.** Effort S.
- Where: `vm/run-one.sh:159-218`.
- QEMU's exit code and the `FILIA:ready/start/exit/done` sequence are printed but never evaluated; the script always exits 0 and prints a baseline diff.
- A run killed by the hard timeout has lost its last seconds of writes (no journal, delayed allocation) and still yields "new this time: 0".
- Fix: require the full control sequence and a clean power-off; otherwise the verdict is "run incomplete" (medium or higher, never clean).

**A21. MEDIUM – Normalisation creates both false negatives and flaky false positives.** Effort M.
- Where: `vm/scratch-report.sh:54`; `vm/trace-report.sh:17-21`.
- Any token containing a digit becomes `#`. A payload at `~/.cache/a1/b2` collapses to `fs-home home/sandbox/.cache/#/#`, which browser baselines will contain.
- A `mktemp` name has no digit in about 35% of cases ((52/62)^6), so `link /tmp/filia-open.AbCdEf.jpg -> …` from `open-one:18` shows up as "new" at random.
- Fix:
  - Normalise by known patterns (mktemp templates, pids, hashes of fixed length) rather than "has a digit".
  - Keep the raw path alongside for display.
  - Never normalise inside canary or system paths.

**A22. MEDIUM – Baseline is a plain set difference over a union of about 15 programs.** Effort M.
- Where: `vm/run-one.sh:206-212`; `vm/baseline.sh:60-65`.
- For `open`, anything any viewer ever did hides the same string from any other viewer: `exec /usr/bin/sh`, `exec-memory`, `call memfd_create`, `net-tcp 10.0.2.1:443`. Because the sink answers every name with 10.0.2.1, all TCP by name looks identical.
- Items have no process attribution, no counts and no volume.
- Fix:
  - Key the baseline per viewer and executable (B3 gives attribution).
  - Compare counts.
  - Keep a never-baseline class: canary and system writes; open-sensitive; privilege gain; fatal signals; ptrace, bpf, mount, setns and module loading; exec from a writable directory, memfd or `/proc/*/fd`; set-id; unknown DNS names.
  - Add bytes-sent per destination as an item.

**A23. MEDIUM – Network items miss whole classes.** Effort S.
- Where: `vm/net-report.sh:24-35,40,56-61`.
- DNS items exist only for A, AAAA, TXT, MX, SRV, PTR, ANY and HTTPS. CNAME, NS, NULL and SVCB queries, and malformed DNS (tunnelling), give no item, and port 53 is excluded from the UDP list.
- All filters are `src host 10.0.2.15`; spoofed-source or VLAN frames (after guest root) raise only the NETWORK line, not an item.
- IPv6 is one boolean `net-ip6`.
- The two ends are compared by frame count only.
- Fix:
  - A fallback item for any frame no class matched (`net-other ethertype/proto dst`).
  - `net-dns-other` for unmatched port-53 traffic.
  - Per-destination IPv6 items.
  - Compare per-frame hashes.
  - Add a timeout around each jailed `tcpdump`.

**A24. LOW–MEDIUM – No `LC_ALL=C` anywhere.** Effort S.
- `sort -u`, `comm` and the awk/sed character classes depend on the caller's locale. A baseline sorted under one locale and a run under another makes `comm` mis-diff (items wrongly new or wrongly hidden).
- Fix: `export LC_ALL=C` at the top of every script.

**A25. LOW – Smaller robustness issues.** Effort S each.
- Slot reset races the asynchronous namespace teardown (`vm/sink:39-41`, a 50 ms sleep): a false "did not reset" retires the sink.
- `SINK=own` uses `UIDSLOT+1`, which collides with a neighbour's slot.
- The run's lock fd 8 is inherited by QEMU, which could unlock it.
- The sample QEMU's stderr goes unescaped to the caller's terminal (rule 10).
- `scratch-report.sh` and `net-report.sh` run the parser as the caller's uid with all of `/usr` visible; use a parser uid and the narrow view.
- `catchall.py` starts one thread per connection without a cap, so one slot can exhaust the shared sink's memory.

---

## B. Improvements, ranked

**B1. HIGH – Move semantic events from `raw_syscalls` to LSM/fentry hooks; keep `raw_syscalls` for rare "call X" indicators with return values.** Effort L (about a week; the guest kernel is pinned, so one `vmlinux.h` suffices; aya supports `Lsm` and `FEntry`).
- Why: the tracepoint sees user pointers before the kernel resolves them (A11), is bypassed by io_uring and compat (A10), and cannot call `bpf_d_path`.
- Hooks on the kernel's own objects:
  - `security_file_open` (resolved path via `bpf_d_path`, real mode).
  - `security_path_unlink/rename/symlink/link/mkdir/chmod/chown/truncate`.
  - `security_bprm_check` or `bprm_committed_creds` (resolved executable; argv from `bprm`, which closes the open point; whether the inode is on the overlay upper = a dropped file).
  - `security_socket_connect/bind/sendmsg` (address already copied in; covers sendmmsg and io_uring).
  - `security_mmap_file` and `security_file_mprotect` (file-backed and W→X exec).
  - `security_task_fix_setuid`, `security_ptrace_access_check`, `security_bpf`, `security_kernel_read_file`, `security_sb_mount`.
- Prefer fentry/LSM over kprobes: they are BTF-typed and still allowed under `lockdown=integrity`.
- Needs `lsm=…,bpf` on the guest command line for LSM programs; fentry on `security_*` works without it.
- Do not use BPF-LSM to block the sample (it changes behaviour and hides later stages). Use blocking only to protect the sensor (B5).

**B2. HIGH – Credential-change detection independent of syscalls.** Effort M.
- fentry on `commit_creds`: emit when euid, fsuid or the effective capabilities of a tracked task change outside `execve` of a set-id file.
- This catches kernel-exploit `commit_creds(prepare_kernel_cred(0))` and reports euid, which `bpf_get_current_uid_gid` (real uid) misses.

**B3. HIGH – Attribution by cgroup.** Effort M.
- One cgroup per viewer (started by init, see A13); put `bpf_get_current_cgroup_id()` in every event.
- Gives per-viewer verdicts and baselines, robust tracking across `setsid` and double forks (replaces the fragile pid map of A8/A9), `cgroup.kill` between viewers, and `pids.max`/`memory.max` per viewer.

**B4. HIGH – Harden the guest kernel to keep the sensor trustworthy.** Effort S (init plus the kernel command line in `vm/run-one.sh:144`).
- The viewers are under test, not the kernel.
- Command line: `oops=panic panic_on_warn=1 ia32_emulation=0 vsyscall=none slab_nomerge init_on_alloc=1 init_on_free=1 randomize_kstack_offset=on module.sig_enforce=1 lockdown=integrity`.
- Sysctls in init: `kernel.modules_disabled=1` (after the sensor attaches), `kernel.io_uring_disabled=2`, `kernel.unprivileged_bpf_disabled=1`, `kernel.perf_event_paranoid=3`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.kexec_load_disabled=1`.
- A guest panic line on hvc0 becomes a critical "guest kernel fault" finding: failed kernel exploits usually oops.
- Mount the overlay `nosuid` and strip set-id bits in the recipe (`vm/init:47`, `vm/Dockerfile`). The image likely carries set-id helpers through its desktop dependencies; no viewer needs them.

**B5. MEDIUM – Protect the sensor from guest root reached by userspace means.** Effort M.
- BPF-LSM deny for anything not started by init: `bpf()`, module load, `task_kill` and ptrace on the sensor, writes to tracefs.
- This does not survive a kernel write primitive; say so in the docs.

**B6. MEDIUM – State what is trusted after guest-kernel compromise, and fix the over-claims** (`docs/ANALYSIS-HOST.md` §6, §6.1, §9). Effort S for the docs and the directory items; M–L for a write log.
- Trusted: only the sample-side pcap and the scratch disk's final state.
- Heartbeat, sequence numbers and the end line are written by guest root on a tty and are forgeable. They detect accidents and unprivileged interference only.
- The scratch disk shows the end state, not "every file the run wrote": a file created, executed and deleted leaves no entry. Today only the sensor sees that.
- The sensor is not invisible: `/proc` in the chroot shows `filia-sensor`, `/opt/filia/sensor.bpf.o` is readable, and `/proc/cmdline` shows `filia.*`.
- Fixes:
  - Report copied-up directories with no surviving entries (`fs-touched-dir`); `scratch-report.sh:61` currently skips all directories.
  - Mount `/proc` with `hidepid=invisible` (`vm/init:49`) and over-mount `/opt/filia` in the chroot.
  - Flag opens of `/opt/filia/*` and `/proc/<sensor pid>` as sandbox-probing items.
  - Optionally QEMU's `blklogwrites` on the scratch disk for an outside write log.

**B7. MEDIUM – Use the outside evidence more.** Effort S–M.
- Report `fs-root-owned` (new files with uid 0 that init did not write) and `fs-setid`; uid and mode are already parsed in `scratch-report.sh:26`.
- Search the sample pcap for the canary strings (the planted SSH key, plain and base64) as `net-exfil-canary`.
- Extract files written outside the extraction folder (jailed `debugfs dump`), hash them, and run FILia's own static scan on them. A dropped ELF or script is a strong signal, and this is what CAPE and Cuckoo do.
- Widen the canary list: `.bash_profile`, `.zshrc`, `.config/systemd/user/`, `.config/environment.d/`, `.local/share/applications/`, `mimeapps.list`, `.gnupg/`, `/etc/ld.so.preload`, cron spools.

**B8. MEDIUM – First-use syscall profile per viewer.** Effort S–M.
- A per-tgid 512-bit map in the kernel; one event the first time a process uses each syscall number; baseline per viewer.
- Exploits use calls viewers never make (msgsnd sprays, add_key, odd setsockopt, sched_setaffinity). It costs about 100 events per process and fits the "what this program always does" model.

**B9. MEDIUM – Seccomp allowlist for QEMU instead of the denylist.** Effort M.
- Where: `vm/seccomp-deny.py`.
- Still open today: `splice`/`vmsplice`/`tee`, SysV IPC, `mq_*`, `io_setup`/`io_submit` (unused with `aio=threads`), `modify_ldt`, `personality`, `pidfd_*`, `process_madvise`, `fanotify_init`, `kcmp`, `add_key` siblings, and any future syscall.
- Trace the microvm run, allow that set (Firecracker's approach, about 50 calls), and restrict `ioctl` to the KVM and tty numbers QEMU uses. `seccompiler` does allowlists.

**B10. MEDIUM – QEMU flags.** Effort S.
- Where: `vm/vmlib.sh:53,134`.
- `-cpu host,pmu=off,…`: the vPMU is KVM attack surface and a side channel.
- `-machine …,dump-guest-core=off`, and `RLIMIT_CORE=0` plus `RLIMIT_NOFILE` on the process: a crashing QEMU must not hand guest memory to the host's coredump handler.
- `-global virtio-mmio.force-legacy=false`: microvm's virtio-mmio has defaulted to the legacy transport; check on QEMU 11.1.
- Check on the host: `kvm.nx_huge_pages` and `kvm_intel.vmentry_l1d_flush` (add to `host-check.sh`).

**B11. MEDIUM – Baseline quality.** Effort M.
- Record per-item frequency over N ≥ 5 runs (always, sometimes, new) instead of a union of two.
- Bind the baseline to the image hash.
- The single ImageMagick-drawn PDF (`vm/mkbenign`) has no fonts, forms or JavaScript, so real PDFs will show fontconfig and cache noise. Add a small generated set with fonts and forms before judging real files.

**B12. LOW–MEDIUM – Supply chain of the bundle.** Effort S.
- Where: `vm/Dockerfile:15,23,27`.
- `archlinux:base` is pulled by tag, not digest, so the bundle is not reproducible and trusts Docker Hub at build time. Pin `@sha256:`.
- `cargo build --release` runs without `--locked`.
- `install-image.sh` should require regular-file members.
- Optionally sign the bundle (`ssh-keygen -Y sign`) and verify offline.

**B13. LOW – Shared sink.** Effort S–M.
- The trust model as documented is sound once A1 is fixed: the verdict comes from the sample-side capture.
- Residual risk: a taken-over sink can serve exploit content to later runs' browsers, bounded by recycling.
- Add: a cgroup (memory, pids) per slot inside the sink; hashes instead of counts for the wire comparison; per-slot captures rotated at reset instead of time-window slicing.
- Verify one thing: QEMU's `filter-dump` has historically stamped frames with the VM's virtual clock, not Unix time, which `pcap-slice.py` compares against `date +%s`. I could not confirm QEMU 11.1's behaviour.

**B14. LOW – Smaller sensor items.** Effort S each.
- Use epoll on the ring-buffer fd instead of a 5 ms poll.
- Print the kernel `seq` in each line so the host can check ordering itself.
- Emit the exit status in `exit` events.
- Read up to PATH_MAX through a per-CPU scratch buffer.
- Capture abstract and full-length AF_UNIX addresses.

**B15. LOW – A minimal guest kernel config** (microvm-style, no unused subsystems) would cut guest-kernel surface far more than deleting modules. Effort L. It conflicts with "distribution packages only" unless built in the user-run recipe.

---

## C. Direct answers

**Is `tracepoint/raw_syscalls` the right attach point?**
- As the only one, no. It is right for cheap "this syscall was attempted, with this return value" indicators and the first-use profile (B8).
- It is wrong for file, exec, network and credential semantics, for the reasons in A10/A11.
- Recommended split: `raw_syscalls` (indicators, return values); fentry/LSM hooks (resolved paths, sockets, exec, mmap/mprotect); `commit_creds` (escalation); sched tracepoints plus cgroup id (process tree).
- No kprobes. BPF-LSM blocking only for sensor self-protection.

**Is the evidence hierarchy sound?**
- Yes in principle, with three corrections:
  - the outside filesystem evidence is end-state only (B6);
  - the outside readers currently fail open or can be hung (A19, A20, A23);
  - the baseline can subtract real findings (A21, A22).
- Until those are fixed, a "new this time: 0" result should not be shown as clean.

**Fix first, in this order:** A1 and A2 (jail), A20 and A19d (fail-open), A7–A10 (sensor blind spots with small fixes), A12, then B4 (an afternoon, large gain), then B1 and B3 as the next sensor version.
