# FILia – Sandbox: opening archives with the real programs

Status: **add-on, off unless used** (`filia sandbox`). Nothing else in FILia calls it.
Linux containers only, run by podman or docker (on macOS and Windows through their Linux VM).

ZIP, 7z and RAR programs are favourite targets: WinRAR CVE-2023-38831, CVE-2025-6218 and
CVE-2025-8088 (exploited), 7-Zip CVE-2025-11001/11002 (symlinks leave the target folder),
libarchive CVE-2025-5914 (RAR reader). FILia's own unpackers are pure Rust; this add-on answers a
different question: *what would happen if a person opened this file with the usual program?*

## How VirusTotal does it, and what FILia takes from it

VirusTotal's in-house sandboxes (Jujubox, Zenbox, CAPE, Zenbox Linux and others) run each
sample in a throw-away virtual machine **without internet**, record API or system calls (Frida
hooks, Sysmon, strace-like tracers), the files written, processes started and network attempts
(a pcap even with no route out), and turn that into signatures. FILia does the same on a
smaller scale, offline and on the user's machine:

| VirusTotal sandbox | FILia sandbox |
|---|---|
| fresh VM per sample, reverted afterwards | fresh container per program run, removed afterwards (`rm -f`) |
| no internet; network attempts still recorded | `--network=none`; `socket`/`connect` calls recorded |
| API/syscall hooks (Frida, Sysmon) | `strace -f` inside the container |
| files dropped | the engine's own `diff` of the container (outside view) + canary files |
| signatures, MITRE mapping | findings FM-080 … FM-089 |

A container shares the host kernel, unlike a VM. When the engine has gVisor's `runsc` runtime,
`open` uses it by default: its user-space kernel sits between the programs and the host
(`--runtime runc` to opt out). Without it, `open` says that it runs on the host kernel, and it
warns when the engine runs as root (rootful Docker): prefer rootless podman or rootless Docker.
gVisor has not been tested with this add-on yet.

## Use

```sh
filia sandbox check            # engine, rootless or not, gVisor, image
filia sandbox build            # once; the only step that needs the network (Ubuntu packages)
filia sandbox open suspicious.zip invoice.rar report.pdf
filia sandbox open x.7z --tool 7z --json --fail-on high
filia sandbox open x.zip --runtime runsc
filia sandbox open x.bin -- sh -c 'file {in}'      # any program in the image
filia sandbox clean            # remove containers left by an interrupted open (Ctrl-C)
```

To use it without any network, build once and move the image: `docker save filia-sandbox:<version>`
and `docker load` on the offline machine. Every run uses `--pull=never`.

## One run

1. `create` from the local image: `--network=none --cap-drop=ALL --security-opt=no-new-privileges`,
   `--pids-limit=256`, `--memory=2g`, user `sandbox` (uid 1000).
2. The file is streamed in as a one-file tar (`cp -`), as `/sandbox/in/input.<type>`. The
   original is never mounted, so nothing can reach it.
3. `start -a`: `/opt/filia/run` starts the program under `strace -f -y` in `/sandbox/out`; the log
   comes back on stderr, the program's output on stdout. Time limit per run (`--timeout`, 300 s).
   Disk limit per run (`--disk`, 20 GiB of writes in the container, checked from outside every
   2 s): an extraction bomb is stopped and reported, never silently cut. The engine keeps no log
   of the run (`--log-driver=none`), so the trace does not pile up on the host either.
4. `diff`: every file added, changed or deleted anywhere in the container. `/home/sandbox` holds
   canaries (`.bashrc`, `.profile`, `.ssh/authorized_keys`, `.config/autostart`, `.local/bin`,
   `Desktop`, a Windows `Startup` folder), writable on purpose, so an attempt shows up there.
5. `cp <id>:/sandbox/out -`: the extraction folder is streamed out as tar and only its headers
   are read. Every symbolic link is followed through the others the way the kernel would, so a
   chain such as `d/s -> .` plus `t -> d/s/s/s/../../../home/...` is caught although each step
   looks harmless. Nothing extracted is ever written on the host.
6. The container is removed.

Programs by type: ZIP → unzip, 7z, bsdtar · 7z → 7z, bsdtar · RAR → unrar, bsdtar ·
tar/gzip/bzip2/xz/zstd → bsdtar, 7z · PDF → pdfdetach, pdftotext · other → 7z, bsdtar.

## Findings

Rule IDs are proposals until the rules are added to FILia-detect.

| Rule | Signal | Severity | Seen by |
|---|---|---|---|
| FM-080 | `sandbox:canary` – the home folder changed | high | diff |
| FM-081 | `sandbox:write-outside` – files changed outside the target folder | high | diff |
| FM-082 | `sandbox:write-attempt` – a write outside the target folder, also refused ones | high | strace |
| FM-083 | `sandbox:link-out` – a symbolic or hard link pointing out of the target folder (or a loop) | high | links followed from outside, strace |
| FM-084 | `sandbox:exec` – the program started, or tried to start, other programs | high | strace |
| FM-085 | `sandbox:net` – network sockets or connection attempts | high | strace |
| FM-086 | `sandbox:crash` – the program crashed (SIGSEGV, SIGABRT …) | medium | strace, exit status |
| FM-087 | `sandbox:timeout`, `sandbox:oom`, `sandbox:disk-limit` – stopped at a limit | medium | engine |
| FM-088 | `sandbox:not-run`, `sandbox:no-trace` – the program did not run, or the monitor did not work: the file was not checked | medium | exit status |
| FM-089 | `sandbox:temp-files`, `sandbox:tool-error` | info | diff, exit status |
| FM-090 | `sandbox:escape-call` – `ptrace`, `unshare`, `mount`, `bpf`, `memfd_create`, `io_uring_setup` and other calls no unpacker needs | high | strace |

A clean sandbox result is never evidence that a file is safe and never lowers a finding of the
static checks: the programs here are patched Ubuntu builds, and an exploit aimed at another
program or version (WinRAR, an older 7-Zip) does not run here. What the sandbox shows well are
path and link tricks, programs started, network attempts and crashes.

The diff is taken by the engine from outside and cannot be forged from inside. The strace log
comes from inside the container: a program that took over the container could forge or hide
lines in it, which is why it adds detail and refused attempts, while the diff gives the verdict.

## Limits and next steps

* Its benefit over the static checks is not measured yet. Plan: run the archive and media corpus
  of FILia-detect-train through both and count what only the sandbox finds (so far: link chains
  that a name check cannot resolve, and the behaviour of the real programs).
* Trust: the engine's diff, the link walk and the disk watchdog are seen from outside; the strace
  log comes from inside. A monitor outside the container (gVisor's syscall log, seccomp
  user-notify, or eBPF) is the most important next step, with gVisor or a microVM as the default.

* Linux programs only. Windows programs (WinRAR) would need a Windows VM; their bugs are mostly
  path tricks, which the Linux programs also meet in the same archive and which FILia's own archive checks report as unsafe paths.
* `strace` can be noticed by malware. A host-side monitor (gVisor's own syscall log, or eBPF with
  Tetragon/Tracee, both need root) is the stronger option.
* Media files (idea under review): the same chamber with ImageMagick, ffmpeg/ffprobe, exiftool,
  gdk-pixbuf, Ghostscript and poppler. Needs recorded reads (file disclosure is the main media
  attack) with read canaries, a baseline of normal reads and programs per tool (measured on files
  the static checks found clean), and licence checks (Ghostscript is AGPL).
* Not yet part of `filia inspect`: a later `--detonate` passes containers flagged by stages 1–3
  to this add-on and adds the findings to the report.
