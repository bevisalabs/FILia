# FILia – Testing

The single test plan of the FILia project: FILia itself (parts A to I), its rules in
FILia-detect (part J) and the models and evaluation corpus in filia-detect-train (part K), in the
order to run them, with the exact commands and the expected results. Part A is what CI runs on
every pull request and push to `dev` and `main`. Most of the rest could **not** run where FILia was built (no bare-metal KVM, no x86-64-v3 CPU for
Android, no Kata Containers, no HDD, no real samples) and must be run on the analysis machine. Write every result into the report template at the end (section L).

Related: [AGENTS.md](AGENTS.md) (rules for agents), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
(design and decisions), [docs/SANDBOX.md](docs/SANDBOX.md) (sandbox design; its last section
lists the same Kata tests as part C here; the VM sandbox is part CV), [docs/ROADMAP.md](docs/ROADMAP.md) (open points of
all three repositories). The other two repositories keep no test plan of their own.

## 0. The test machine

The target is the dedicated analysis machine: Linux on x86_64, at least 2 modern multi-core CPUs,
32 GB RAM, KVM, an NVMe for the container storage and an HDD with real data for part D.

```sh
uname -a; nproc; free -g; lsblk -d -o NAME,ROTA,SIZE,MODEL   # ROTA=1 is an HDD
ls -l /dev/kvm                                               # must exist
grep -cE 'vmx|svm' /proc/cpuinfo                             # > 0
```

Install (Ubuntu 24.04 names; any current distribution works):

```sh
sudo apt install build-essential pkg-config git curl python3 strace jq sqlite3 \
                 docker.io systemd-container
curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal \
     --component clippy,rustfmt
# Node 22 for the UI tests (nodesource, nvm or the distribution's nodejs 22)
sudo usermod -aG docker "$USER"   # then log in again
```

Kata Containers 3.x for part C: follow the Kata install guide for your distribution (release
tarball `kata-static-<version>-amd64.tar.xz` into `/opt/kata`), then:

```sh
sudo ln -sf /opt/kata/bin/containerd-shim-kata-v2 /usr/local/bin/
sudo ln -sf /opt/kata/bin/kata-runtime /usr/local/bin/
kata-runtime check --verbose            # expected: "System is capable of running Kata Containers"
docker run --rm --runtime io.containerd.kata.v2 busybox uname -r   # prints the guest kernel, not `uname -r` of the host
```

Get the code (all three repositories next to each other):

```sh
git clone --recurse-submodules -b dev https://github.com/bevisalabs/FILia.git
git clone https://github.com/bevisalabs/FILia-detect.git
git clone https://github.com/bevisalabs/filia-detect-train.git
cd FILia
cargo build --release -p filia-cli
F=$PWD/target/release/filia
$F --version
```

Keep hostile samples out of the repositories, in password-protected archives
(`/srv/filia-samples/` in the examples below), and never open them outside the sandbox.

**Local CI image.** Where the host has no C toolchain, run the suite in a container of the CI
toolchain: `docker build -t filia-ci:local packaging/ci` (Rust 1.101, rustfmt, clippy,
util-linux, python3, ffmpeg; raise its tag with every new stable Rust, as CI takes the current
stable and clippy adds lints), then the `docker run` line in that Dockerfile's comment. Use a
release build for real bundles (`filia bundle prepare|install` hash several GiB).

## A. The standard suite (CI, must stay green)

| # | Command | Expected |
|---|---|---|
| A1 | `cargo fmt --all --check` | no output, exit 0 |
| A2 | `cargo clippy --all-targets -- -D warnings` | no warnings |
| A3 | `cargo test --all` | all pass; 1 ignored (the opt-in `scale` test). About 285 tests at the time of writing; a lower count than the last report means tests were lost |
| A4 | `FILIA_FUZZ_SEEDS=300 cargo test --release -p filia-core --test generated_library randomized` | passes (randomized trees around the 50 KiB boundary against the byte-wise oracle) |
| A5 | `FILIA_FUZZ_ROUNDS=2000 cargo test --release -p filia-inspect --test stages` | passes (damaged archives and PDFs never panic, never hang past the time limit) |
| A6 | `$F rules test detect/` | every FILia-detect test case passes with the real engine (348/348 or more) |
| A7 | `cd ui && npm ci --ignore-scripts && npm run check && npm run build && git diff --exit-code -- dist/index.html` | type check clean; the committed bundle is current |
| A8 | `cargo build -p filia-cli && cd ui && npx playwright install chromium && npx playwright test` | all pass (about 55, a few skipped; `e2e/check.spec.ts` uploads a file through **Check a file** and checks every engine row; `e2e/spectrogram.spec.ts` shows two audio spectrograms of a fixture result, `cargo run -p filia-sandbox --example spectrogram_fixture`, with axes and beacon band, from the server and from the export) |
| A9 | the `systemd-analyze verify` step of `.github/workflows/ci.yml` | no errors |
| A10 | `FILIA_SANDBOX_ENGINE=docker FILIA_SANDBOX_TESTS=require cargo test -p filia-sandbox --test engine` (after `$F bundle prepare --set sandbox.enabled=true --set sandbox.engine=docker`) | 6 pass on runc (CI job `sandbox`) |
| A18 | `cargo test -p filia-inspect --test audio` | 16 or more pass: generated clean WAV, AIFF, MP3, AAC, FLAC, Ogg Opus and M4A raise nothing; every hidden-data variant (Base64 samples, DeepSound header, noise, LSB-only, filler, unknown chunks, second streams, gaps between frames, header bits, appended data) gets its rule; 9,000 mutated audio files never panic or hang |
| A19 | `cargo test -p filia-audio` | 15 or more pass: DeepSound-format round trips in all modes (encrypted: key check only), chi-square and RS on LSB embedding, FSK beacon, infrasound, echo hiding, PNG; `tests/positives.rs`: every file of `filia-audio-gen` gets its rule or analysis result, clean files nothing |
| A20 | `cargo test -p filia-cli --test commands --test models --test bundle_vm` | the command set of 26 Dec 2026: `index` writes checksums only whatever the setup analyses; `scan` without a setup runs the static profile and writes the index; one file gives the engine table; `--json`, `--fail-on`, `--min-severity`; every old name prints the new command and does what it did; `bundle prepare`/`install` with a local manifest (a damaged bundle installs nothing) and with a sub-bundle against stand-in scripts (installed, baseline learned); `bundle check`; `config check` warns about a file without `inspect.enabled` |

Checks by hand in a real terminal (not covered by CI):

| # | Command | Expected |
|---|---|---|
| A11 | `cd /tmp/x && $F config init`, press Enter for every question | writes `filia.toml` with the **analysis** profile (inspection on); `$F scan` in that folder then runs with it and names the file on stderr |
| A12 | `diff <($F config init --full -o -) docs/filia.example.toml` | no difference |
| A13 | bare `$F`, and `$F scan` in a folder without `filia.toml` and without paths | helpful messages that say what to do, exit status not 0, no stack trace |
| A14 | `./filia.toml` present: `$F scan` uses it; `$F scan --no-config ~/x` ignores it; `$F scan` with no file finds duplicates only | as described; `config show` names the source |
| A15 | `$F scan -c lib.toml --rescan`, change `inspect.open_archives`, `time_limit`, `temp_limit`, `inspect.models` or `scope` in `lib.toml`, rescan again | the second rescan re-inspects every file instead of reusing findings (and says why); an unchanged setting reuses them |
| A16 | `$F scan photo.jpg --set sandbox.enabled=true`, `$F scan photo.jpg --json -o /tmp/c.filia`, `$F scan photo.jpg --serve` (the old `$F check photo.jpg` too, with its deprecation note) | one row per engine; YARA *not installed* (no rule set), models *not available*, sandbox *not available* with the reason (or one row per program where it runs; with engine vm the rows say so), ClamAV *planned*, Android *planned* (containers) or *not available* with the reason (engine vm); "N of M engines reported findings" counts only engines that ran as clean; the photo is unchanged; `--serve` shows the check live, then the result, and **Check a file** takes another |
| A17 | `$F serve /tmp/s.filia`, **Check a file**, drop a 10 GiB file (`truncate -s 10G big.img`), then one with `--set serve.check_reserve=100000GiB` | the first is checked in full (its SHA-256 matches `sha256sum`); the second stops at once and its result has FM-024 "Inspection stopped early" naming `serve.check_reserve`; the work folder (`/tmp/filia-check/<id>`) has no upload after the check and is gone after Ctrl+C |

CI runs A1–A3 on Linux and Windows on every PR and push; macOS only when CI is started by hand
(Actions → CI → Run workflow), because GitHub's hosted macOS runners were often not assigned at
all (23 Dec 2026). Run it by hand before a release. macOS and Windows are best effort and
scan-only (no sandbox); a failure there is still a bug, but it does not block the Linux release.

## B. Offline proof (rule 1, nothing may leave the machine)

| # | Test | Expected |
|---|---|---|
| B1 | Build without the downloader: `cargo build --release -p filia-cli --no-default-features --features yara`, then `cargo tree -p filia-cli --no-default-features --features yara -e normal \| grep -E 'ureq\|rustls\|reqwest\|hyper-rustls'` | grep finds nothing |
| B2 | Run everything in a network namespace with no interfaces: `sudo unshare -n sudo -u "$USER" $F scan ~/testdata --set inspect.enabled=true -o /tmp/off.filia && sudo unshare -n sudo -u "$USER" $F export /tmp/off.filia --html /tmp/off.html` | both succeed, same findings as with network |
| B3 | Watch for any network call: `strace -f -e trace=socket,connect,sendto -o /tmp/net.log $F scan ~/testdata --set inspect.enabled=true -o /tmp/s.filia; grep -vE 'AF_UNIX\|AF_NETLINK' /tmp/net.log` | no AF_INET or AF_INET6 sockets |
| B4 | Same for `$F serve /tmp/s.filia --no-open` while the page is open | only the loopback listener and its accepted connections; the page loads nothing from other hosts (browser devtools: every request to 127.0.0.1) |
| B5 | `$F export /tmp/s.filia --html /tmp/s.html`, open it from `file://` with the network off | opens and works; its CSP has `connect-src 'none'` |
| B6 | `$F bundle install filia-bundle-V.tar` (from F1) and `$F scan … --set inspect.models=bundle.tar` inside `unshare -n` (bundle from F1) | both work offline |
| B7 | `$F bundle prepare` inside `unshare -n` | fails with a clear message (it is the one command allowed to need the network); `bundle install`, `bundle check` and every scan work offline (part C) |
| B8 | `$F serve /tmp/s.filia --no-open` and `$F scan FILE --serve` inside `unshare -n`, upload a file on the page | the upload, the live engines and the result work; devtools show only requests to 127.0.0.1; `curl -X POST` from another page or without the `X-Filia-Token` header, or with another `Origin`, gets 403 |

## C. Sandbox on KVM with Kata Containers (container back end; never run yet)

Needs part 0 with Kata. The engine is Docker (Kata does not support Podman). Run the image build
once with network, then cut the network of the analysis machine (host firewall: drop all outbound
traffic except what you need to administer it) before C3.

| # | Command | Expected |
|---|---|---|
| C1 | `$F bundle check --set sandbox.enabled=true` | `Engine: docker`; the Kata runtime found (registered `kata*` or the shim `io.containerd.kata.v2`); image missing before C2 |
| C2 | `$F bundle prepare --set sandbox.enabled=true` | `Built filia-sandbox:<version>.`; unrar in the image is Ubuntu's 7.00 package (`docker run --rm filia-sandbox:<version> unrar \| head -2`) |
| C3 | `tar cf /tmp/a.tar /etc/hostname && $F sandbox open /tmp/a.tar` | runs **without** `sandbox.allow_shared_kernel`; the header names the Kata runtime; "nothing remarkable"; one run per program (bsdtar, contents, 7z) |
| C3a | `$F scan /tmp/a.tar --set sandbox.enabled=true`, then the same file through **Check a file** of `$F serve` | one sandbox row per program (bsdtar, contents, 7z) with exit status and time, the observer rows (network, file-system writes, programs and system calls, trace integrity) clean; a crafted archive with a link out of the target folder shows FM-103 on the extracting programs and on the file-system row |
| C4 | `FILIA_SANDBOX_RUNTIME=io.containerd.kata.v2 FILIA_SANDBOX_ENGINE=docker FILIA_SANDBOX_TESTS=require cargo test -p filia-sandbox --test engine` | all 6 pass inside Kata VMs; the time-limit and disk-limit tests stop their runs. If the diff, `cp` or the disk watchdog do not work with Kata's storage, this is where it shows: record the failing assertion |
| C5 | `$F sandbox open --set sandbox.engine=podman --set sandbox.runtime=kata /tmp/a.tar` | refused: Kata Containers does not support Podman |
| C6 | Without Kata (`sudo mv /usr/local/bin/containerd-shim-kata-v2 /tmp/`): `$F sandbox open /tmp/a.tar` | refused unless `--set sandbox.allow_shared_kernel=true`; with it, it runs and warns (root engine, host kernel). Move the shim back |
| C7 | Hostile archives (build them as in `crates/filia-sandbox/tests/engine.rs`: a chain of symlinks, a symlink out of the folder, a symlink in a tar inside a zip): `$F sandbox open chain.tar symlink.zip outer2.zip --fail-on high` | exit 1; FM-103 `sandbox:link-out` for each, the last one found by `contents` |
| C8 | Isolation from the host: `$F sandbox open /tmp/a.tar -- sh -c 'cat /proc/version; ls /dev/kvm; ip link 2>&1 # {in}'` | the guest kernel (not the host's), no `/dev/kvm`, only `lo` |
| C9 | Cost, cold VMs: 20 small zips scanned into `r.filia`, then `time $F sandbox run r.filia --set sandbox.select=containers --set sandbox.parallel=1`, then `sandbox.parallel=8` | per file ≈ (VM boot + 0.3 s) × programs. Record both numbers in docs/SANDBOX.md next to the runc figures (0.43 s / 0.21 s) |
| C10 | Warm pool: Kata VM cache (`[factory] vm_cache_number = 8` in Kata's `configuration-qemu.toml`, `sudo kata-runtime factory init` running), then C9 again | lower per-file time than C9; every run still a fresh VM (`/proc/version` boot time differs per run); no memory shared between runs (VM cache, not VM templating). If the cache does not work with the shim v2 under Docker, record it: the fallback (Firecracker snapshots) is a design decision |
| C11 | Phase 5 in a scan: `$F scan /srv/filia-samples/set1 -o r.filia --set inspect.enabled=true --set sandbox.enabled=true` | Overview card "Sandbox (phase 5)" with status done; sandbox findings FM-100…110 from rule set `filia-sandbox@<version>`; a second `$F sandbox run r.filia` replaces them, never doubles them |
| C12 | Selection: `$F sandbox run r.filia --dry-run --set sandbox.select=suspicious`, then `containers`, `in-scope`, `all` | the lists grow in that order; `in-scope` lists files with an incomplete static check first; identical copies and hardlinks appear once; empty files never |
| C13 | Interrupt: start C9 with `sandbox.parallel=8`, press Ctrl-C | "interrupted: removed N sandbox container(s)"; `docker ps -a --filter label=filia-sandbox=1` is empty. Then `kill -9` a run: `$F sandbox clean` removes what is left |
| C14 | Limits: a 10 GiB zip bomb and an endless decompressor input | stopped by `sandbox.disk` (default 20 GiB) and `sandbox.timeout`; FM findings for disk limit and time limit, medium; the host's free space never drops below the limit |
| C15 | Media: a JPEG, PNG, MP4 and MP3 made with `ffmpeg -f lavfi -i testsrc …`, and the same four inside a RAR | each opened by its decoders (djpeg, ImageMagick, ExifTool, ffmpeg/ffprobe), the RAR's members by `contents`; nothing remarkable |
| C16 | Known-bad archives: the public CVE samples for 7-Zip symlinks (CVE-2025-11001/11002), UnRAR traversal (CVE-2022-30333) and libarchive RAR (CVE-2025-5914) | each gives a high or medium sandbox finding, or a medium "not checked"; never "nothing remarkable" without a finding. Record which sample gave which id |
| C17 | Verdict wording: open a harmless and a hostile file with `--json` | a quiet result says it is no proof of safety and names tool versions and image id; a sandbox result never lowers or removes a static finding of the same file in `r.filia` |
| C19 | Phase 5 on a rescan: `$F scan -c lib.toml --rescan` twice with `sandbox.enabled = true` and no file changed | the second run reuses the sandbox results of unchanged files (no new VMs started; `docker ps -a` stays quiet) |
| C20 | Phase 5 time budget: C11 with `--set sandbox.select=all --set sandbox.max_time=30s` on a few hundred files | status `partial`; the message names the files not reached, their outcome `not-reached` on the card; the static result written |
| C21 | `$F scan … --set sandbox.enabled=true --set sandbox.runtime=kata` with the Kata shim moved off PATH (as in C6) | "the sandbox (phase 5) will not run" at the start; status `not-run`; exit status 1; the static result still written and complete |
| C22 | Live page during phase 5: `$F scan … --set sandbox.enabled=true --serve` | the page shows the sandbox step with files done, rate and ETA, then the result with the Sandbox card |
| C18 | Escaping: an archive whose member names contain `\e[31m`, a bidi override and a newline | the terminal shows `\u{…}` escapes, never raw control characters; the web page shows them as text |

### CV. The VM sandbox through `filia` (`[sandbox] engine = "vm"`)

On an analysis host prepared as in docs/ANALYSIS-HOST.md (setup, `filia bundle install`, a
baseline). `S='--set sandbox.engine=vm'`; a real disk for the work folders
(`export TMPDIR=~/.cache/filia/tmp`). The hostile samples as in part C (C7), the benign ones from
the baseline's `samples/` or made with `ffmpeg`.

| # | Command | Expected |
|---|---|---|
| CV1 | `$F bundle check $S` (`--set 'sandbox.guests=["linux","android"]'` on an Android host) | `Scripts:` the built-in copy in `~/.local/share/filia/scripts/VERSION-ID`; `Host:` host-check.sh's WARN/FAIL lines; the bundles, the baseline (program/type pairs), the sink; Android: activated, its baselines; `Phase 5: ready`, exit 0 (1 with a FAIL) |
| CV2 | `$F bundle prepare $S --sub-bundles DIR --version V` (DIR with `filia-sandbox-vm-V.tar`), then `$F bundle install filia-bundle-V.tar $S --repeat 1` with `FILIA_HOME` set to an empty folder and two files in `$FILIA_HOME/vm/V.baseline/samples/`, then CV1 | every part checked against `SHA256SUMS` first; installed read-only under `$FILIA_HOME/vm/V`; a baseline of the programs of those two types; nothing written under `~/.local/share/filia` |
| CV3 | `$F scan $S --set sandbox.select=all -o /tmp/cv3.filia photo.jpg doc.pdf archive.zip evil.zip evil.tar`, and `$F scan $S evil.zip` (the table) (benign files the baseline knows; a zip and a tar with links out of the folder) | the benign ones: nothing above info; evil.zip, evil.tar: FM-103 high (and FM-102 for refused writes through the link) on each extractor; the same items as `run-one.sh FILE TOOL TYPE` prints under "new this time" |
| CV4 | A sample named `x; touch PWNED $(touch PWNED2) \`touch PWNED3\`.jpg` through CV3 | opened, no file `PWNED*` anywhere: the name is an argument, never shell text |
| CV5 | `FILIA_VM_TESTS=1 FILIA_VM_VERSION=V cargo test -p filia-sandbox --test vm -- --test-threads=1` (build the test binary where a C compiler is, run it on the host) | 4 pass: fsprobe (FM-100 canary, FM-103 link, FM-112 /etc/shadow), netprobe (FM-105), a read-only sample (0444), the hostile name |
| CV6 | Phase 5: `$F scan DIR -o r.filia --set inspect.enabled=true --set sandbox.enabled=true $S --set sandbox.select=all` | `Opened N of N files with the VM sandbox (linux V)…`; status done; findings from rule set `filia-sandbox@VERSION`; `$F sandbox run r.filia $S` replaces them |
| CV7 | Interrupt: CV6 on a folder of PDFs, Ctrl-C (or `kill -TERM` the `filia` process) during the runs | "stopped N VM run(s)"; no `qemu-system-x86_64` of the user left (`pgrep -u $USER -f qemu-system`), no `filia-batch.*` or `filia-vm.*` folder left in `$TMPDIR`, the sink FILia started stopped (`sink-pool.sh status`: not running) |
| CV8 | A caller's shell with `LIMITS=0 NET=0 HARDEN= KEEP=1 VIEW=usr` exported, then CV3 | the runs are the same (FILia passes none of them: every run has its systemd scope, network card, hardened kernel line), no kept work folders |
| CV9 | Android (x86-64-v3 host, Android installed; after a reboot, to see the automatic activation): `$F scan $S --set 'sandbox.guests=["linux","android"]' --set sandbox.select=all -o /tmp/cv9.filia photo.jpg truncated.mp4` | first `Android: … activating it now` (only after a reboot), then each file also runs on the phone (tool `android`); the truncated MP4 gives FM-114 (`result thumbnail empty` new, `… ok` missing); a benign one only background; one phone at a time |
| CV9b | The phone's snapshot over a reboot: `$F bundle check`, reboot (or empty `/run/filia-vb` with no phone running), `$F bundle check`, then CV9 | before: `snapshot ID kept on disk, current`, `baselines current`; after: not activated, the same two lines; the scan activates in about a minute ("from disk, hashes checked, restore tried", "baselines: current"), the same snapshot id, benign files as before. Automated with a stand-in phone: `cargo test -p filia-sandbox --test vm_fake the_phones_snapshot_outlives_a_reboot` |
| CV10 | `max_time`: CV6 with `--set sandbox.max_time=30s` on 20 PDFs | status `partial`; no run starts after 30 s; a file with some programs run has FM-108 for the rest |
| CV11 | Analyses: image bundled from this source with `watermark = "onnx"` (MANIFEST has `audio filia-audio-…`), watermark decoders and the M6 local entry installed (`filia bundle install`), then `$F scan $S --set 'sandbox.analyses=["auto"]' --set sandbox.select=all -o /tmp/cv11.filia DIR` on a TrustMark-marked JPEG, a clean JPEG, a conseal stego JPEG, a `filia-audio-gen` WAV with a beacon and one with a DeepSound payload, and the same two muxed with ffmpeg into an MP4 (AAC + the PCM track) and an MKV (two tracks, one with `language=deu`), plus a video without audio | `bundle check`: `Analysis: watermark|steganalysis|audio: ready`; FM-115 on the marked photo with its bits; FM-116 (info or low, never more) on every JPEG with S_spread/S_local in the detail; FM-118 on the beacon, FM-117 (medium) on the DeepSound file (in the videos: naming the stream index and codec; the DeepSound payload only on a PCM track); the video without audio: run output "no audio stream", no finding; the clean files nothing above info. Automated without KVM: `cargo test -p filia-sandbox --test vm_fake --test watermark_scripts` (with ffmpeg: `audio_one_takes_out_every_audio_stream_of_a_video` on generated MP4/MKV with 0, 1, 2 tracks), `--lib vm::tests` |
| CV12 | The phone in the background (x86-64-v3 host, Android installed; owner, 2 Jan 2027): `$F scan $S --set 'sandbox.guests=["linux","android"]' -o /tmp/cv12.filia DIR` on 20+ photos, videos, PDFs (some with static findings) and a text file, then at once `$F scan --status /tmp/cv12.filia` a few times, `$F serve /tmp/cv12.filia`, `$F scan --stop /tmp/cv12.filia` after a few files, `$F scan --resume /tmp/cv12.filia`, then `$F scan --rescan -o /tmp/cv12.filia DIR` and `--wait-android --fail-on high` | the scan ends after the Linux VMs with "Report written to" and "Android: the phone opens N files in the background (pid …)"; `--status` counts up ("running"), the files with findings first (`/tmp/cv12.filia.android.log`); the page's sandbox panel says "Android: k of N files done" and updates itself, each file pending → done; `--stop` leaves "paused" with the cut file pending and no VM running (`pgrep -f own-qemu` empty); `--resume` opens only the pending ones; the rescan of unchanged files says "taken over" and starts no phone; `--wait-android` prints the summary first and exits 1 if the phone found something high. Automated without KVM: `cargo test -p filia-cli --test android_background`, `phase5::tests`, `filia-store` `the_android_phase_adds_findings_in_place_while_readers_read`, `ui/e2e/android.spec.ts` |

## D. Real HDD-scale scans (300,000 files, 1 TB)

Use a real library on an HDD (photos, videos, PDFs, archives), mounted **read-only**. Drop the
page cache before every timed run (`sync; echo 3 | sudo tee /proc/sys/vm/drop_caches`). Use
`/usr/bin/time -v` for wall time and peak memory, `iostat -x 10` in a second terminal for disk
throughput.

| # | Command | Expected |
|---|---|---|
| D1 | Generated scale test: `FILIA_SCALE_FILES=300000 cargo test --release -p filia-core --test scale -- --ignored --nocapture` | passes; prints files/s and MiB/s; the rescan after 1 % changes reads only the changed data |
| D2 | Duplicates only: `/usr/bin/time -v $F scan /mnt/hdd -o /nvme/d.filia --no-config` | finishes; bound by the HDD (expect 1.2–2 h per TB when most files must be read, far less when few prefixes match); peak memory about 300 B per file plus overhead (≈ 100–200 MB for 300k files); no errors other than unreadable files |
| D3 | Rescan without changes: `/usr/bin/time -v $F scan --update /nvme/d.filia -o /nvme/d2.filia` | seconds to a few minutes (walk only); bytes read ≈ 0 in the summary; same groups as D2 |
| D4 | Rescan after changes: rename a folder, move 100 files, edit 50, delete 20 (on a writable copy), then D3 again | moved, modified, new and removed counts match what you did; only the changed files are read |
| D5 | Duplicates plus inspection: `/usr/bin/time -v $F scan /mnt/hdd -o /nvme/i.filia --set inspect.enabled=true --set inspect.open_archives=true` | finishes; no file is skipped for size; every archive has a finding; files that hit a guard have a medium finding; peak memory bounded (record it) and temporary disk use within `inspect.temp_limit` |
| D6 | Live page during D5: add `--serve` | the URL works; steps, throughput and ETA move during multi-GiB files; the page turns into the result when done |
| D7 | `$F dev bench /mnt/hdd/<a 20 GB sample> --rounds 3` | all settings agree on the findings; record the recommended `[performance]` keys |
| D8 | `$F serve /nvme/i.filia` with 300k files | every page answers in under 1 s; Findings, Duplicates, Sets and the byte comparison work |
| D9 | Very large single files: a 50 GB video and a 20 GB archive in the tree | both fully read and inspected (no truncation); the time limit, if hit, is a finding |
| D10 | Recurring scan: `systemctl --user enable --now filia-scan@lib.timer` with `~/.config/filia/lib.toml`, then `systemctl --user start filia-scan@lib.service` twice in a row | the second waits or says "busy" (lock); `output.keep` copies rotate; `journalctl --user -u filia-scan@lib` shows the summary |

Record files, bytes, wall time, peak RSS, bytes read and the disk's MB/s for D2, D3, D5.

## E. Static checks on real files (not run yet)

The static stages were tested on files made with Pillow, ImageMagick and ffmpeg and on crafted
samples only. These need real files; use copies on the NVMe, not the originals.

| # | Command | Expected |
|---|---|---|
| E1 | Bitstream checks on real media: `$F inspect /srv/real/photos /srv/real/videos --json > e1.jsonl` (thousands of camera and phone JPEG, PNG, HEIC; MP4/MOV with H.264 and HEVC from iPhone, Android, DSLR, screen recordings) | no FM-090, FM-091 or FM-092 on undamaged files. Every hit is a false alarm: record file, camera or app, and the detail |
| E2 | Acropalypse: a real cropped screenshot from an unpatched Pixel Markup or Windows Snipping Tool (PNG) | FM-092 (data hidden after the image data) |
| E3 | Speed on big files: a multi-GB video and JPEGs or PNGs of 100 MP and more, under `/usr/bin/time -v` | within `inspect.time_limit`; memory flat regardless of file size (measured in the build environment: 24 MP JPEG ≈ 0.1 s, 33 MB PNG ≈ 0.3 s) |
| E4 | Progressive and lossless JPEG (including DNG previews) | checked at table level only, not decoded: a known gap. Record whether any real file gives a finding |
| E5 | Huge and nested archives with `--set inspect.open_archives=true`: a 100 GB tar, a zip nested 16 levels, a zip bomb | members checked; temp disk within `inspect.temp_limit` (64 GiB default), reaching it is a finding; nesting past the limit is a finding; the bomb is a finding |
| E6 | RAR files | never opened by the static stages; FM-066 (medium) on each |
| E7 | Real PDFs over 64 MiB and PDFs with non-Flate filters (LZW, ASCII85, chains) | `pdf:uninspected`, FM-066 (medium) where the parser could not look; keyword findings still reported |
| E8 | Disguised files: a JPEG+ZIP polyglot named `notes.dat`, a PDF with no extension | with `inspect.scope = "content"` (the `config init` default) both are read: coverage `partial` (archives closed) or `full` (opened), findings for the ZIP; with `"media"` both are `name_only` and the reason names `"content"` |
| E9 | Names: a folder with the hostile names from FILia-detect's tests created as real files (where the file system allows) | each name gives its FN rule; the terminal shows escapes, never raw control characters |

## F. Third-party models and YARA (user-run bundle)

The built-in manifest lists no YARA rule set yet, so F1–F5 use a manifest of your own with one
permissively licensed YARA rule set. F8–F10 use the built-in watermark decoders, F11–F13 FILia's own M6 steganalysis model as a local entry.

| # | Command | Expected |
|---|---|---|
| F1 | Online machine: `$F bundle prepare --manifest my.toml --out /tmp/b` (the setup selecting the entries: `[inspect.yara]`, `[bundle] models`) | shows each licence and asks; downloads from the original URL; SHA-256 checked; `/tmp/b/filia-bundle-V.tar` is an uncompressed tar with `SHA256SUMS`, and its SHA-256 is printed |
| F2 | Offline machine: `$F bundle install /tmp/b/filia-bundle-V.tar && $F bundle list` (no manifest: the entries travel in `manifest-extra.toml`; confirm their licences, or `--accept-extra`); then again with `--manifest my.toml` (strict) and with another manifest | installed, every file checked again, the origin column shows `my.toml (sha256 …)`; the strict run passes, the other manifest refuses |
| F3 | Tamper: change one byte of an installed rule file, then `$F scan ~/testdata` | refused or reported, never used silently |
| F4 | Use without installing (with the real built-in manifest as soon as it has an entry; a model bundle of the old `models bundle`): `$F scan ~/testdata --set inspect.models=/tmp/m.tar --set inspect.models_manifest=my.toml` | works with no network (run inside `unshare -n`); nothing is written to the models folder; the temporary folder is deleted afterwards (`ls ${TMPDIR:-/tmp}` before and after) |
| F5 | A real public YARA rule set (bundled with `filia bundle prepare`) and a sample it matches | finding FM-080 on that file and on the same file inside a zip (with `open_archives`) |
| F6 | No models installed at all: the scans of part D | identical duplicate results and identical rule findings: models are optional |
| F7 | Steganography: the M6 model installed (F11), then a scan, a `watermark` run and `run-one.sh FILE watermark jpg` without opting in | the model does not run (off by default; `wm-detect` skips category `steganalysis`); only the `steganalysis` tool runs it, with raw scores and no finding above low, and it never changes an exit code |
| F8 | In a terminal: `$F bundle prepare --skip-sandbox --types watermark-decoder --out /tmp/wm` and `y` to each licence; then `$F bundle prepare --types nope` (the deprecated `$F models bundle` still shows the type menu) | the Stable Signature entry shows the NON-COMMERCIAL warning; 7 items added, SHA-256 checked; `--types nope` names the known types |
| F9 | Analysis host: `$F bundle install /tmp/wm/filia-bundle-V.tar`, image built with `bundle-image.sh` (docs/SANDBOX.md, quick start), then `VERSION=<v> run-one.sh FILE watermark jpg` on a TrustMark-marked, an SD/SDXL-marked, a Video Seal-marked file and on unmarked photos | marked files: `detected` by the right detector with the payload bits (TrustMark: the text); unmarked: every detector `not-detected`, Stable Signature `bits-only`; the sensor shows no network attempt by the detectors (onnxruntime telemetry is off) |
| F10 | `run-one.sh clip.mp4 watermark mp4` on a short marked video | three sampled frames, the coverage named in every line |
| F11 | M6 as a local entry: copy `models/m6/` to a folder, add the exported `model.onnx`, `$F bundle fill manifest.toml`, `$F bundle prepare --skip-sandbox --manifest manifest.toml --types steganalysis --out m6` inside `unshare -n` (also with the `--no-default-features --features yara` build), `$F bundle install m6/filia-bundle-V.tar --manifest manifest.toml` | fill writes sha256/bytes and keeps the comments; bundle works with no network, shows the licence, `local file …`; install checks the hash; a changed `model.onnx` is refused with the hint to run `fill` (automated: `cargo test -p filia-cli --test models`) |
| F12 | Parity of the model input with training: `FILIA_STEGO_PYTHON=/opt/filia/wm/bin/python cargo test -p filia-sandbox --test stego_scripts` (or any Python with numpy and jpeglib 1.0.2) | `stego_input_matches_the_training_code` passes: every tile tensor of the six fixtures in `tests/stego/` equals filia-detect-train's (`make_fixtures.py` regenerates them with `--fdt PATH`) |
| F13 | Image with the tool (`bundle-image.sh`, watermark runtime `onnx`), F11 installed: `VERSION=<v> CPUS=4 run-one.sh photo.jpg steganalysis jpg` on a clean photo, a conseal stego file of filia-detect-train and a 200×200 JPEG; then `stego-batch.sh DIR OUT` on a folder of ~20 photos and a few stego files | per photo `scored` with S_spread, S_local, method, heatmap, marked EXPERIMENTAL, UNCALIBRATED; the small one `too-small`; run complete, no network attempt by the tool; `OUT/summary.csv` sorted by S_local, the stego files near the top; `report.html` opens offline |

## G. Evaluation corpus (decides what stays)

No component has been measured on real samples yet. The corpus, the detection matrix and the metrics are in
part KD; FILia's part is to produce the findings:

```sh
$F inspect /srv/filia-corpus/bad   --set inspect.open_archives=true --json > bad.jsonl
$F inspect /srv/filia-corpus/clean --set inspect.open_archives=true --json > clean.jsonl
$F scan /srv/filia-corpus/bad -o bad.filia --set inspect.enabled=true \
   --set inspect.open_archives=true --set sandbox.enabled=true --set sandbox.select=all
```

Expected (targets, to be confirmed): every bad sample has at least one finding of medium or
more, or a medium "not checked"; false alarms at medium or more ≤ 10 per 100,000 clean files.
For each component (static rules, bitstream checks FM-090…092, YARA, sandbox) count the bad
samples only it finds. A component that finds nothing the others miss is a candidate for
removal; record that, do not remove it.

## H. Release and packaging

| # | Command | Expected |
|---|---|---|
| H1 | Push a branch that touches `.github/workflows/release.yml` (dry run) | all targets build; smoke scan passes on each; nothing is published |
| H2 | `docker run --rm -v $PWD:/src -w /src archlinux:base-devel …` with `packaging/arch/PKGBUILD` | `makepkg` and `namcap` pass; the package installs `filia`, the systemd user units and the example config |
| H4 | systemd timer on the machine: D10 | as there |
| H3 | The static musl binary from the release on a clean Debian, Fedora and Arch container | runs `scan`, `inspect`, `serve` with no extra library |

## I. macOS and Windows (best effort, no sandbox)

Decision (owner, 17 Dec 2026): duplicate finding and the static scan (including the inspection
stages 1–3 and the rules) run on macOS and Windows too; the sandbox, and later the Windows VMs
it will drive, is a **Linux-only** feature. Only these tests are needed there; parts C and the
sandbox rows of G and JB are Linux only.

| # | Command | Expected |
|---|---|---|
| I1 | CI A1–A3 on Windows (every run) and macOS (CI started by hand) | pass (the `filia-sandbox` tests do not run there) |
| I2 | `filia scan`, `inspect`, `serve`, `export` on a real folder on each | work; same duplicates and static findings as on Linux for the same files |
| I4 | Windows: `filia serve r.filia` while `filia scan -c lib.toml --rescan` replaces `r.filia` | `serve` reads a private copy of the result, so the rescan can replace it; the page shows the new result within about 1 s |
| I3 | `filia bundle check --set sandbox.enabled=true` and `filia scan … --set sandbox.enabled=true` on each | a clear message that the sandbox needs Linux; the scan still finishes and records phase 5 as not available, never a crash |

## J. FILia-detect: the rules

Run in a checkout of [FILia-detect](https://github.com/bevisalabs/FILia-detect) next to FILia
(`F` as in part 0). Python 3.11 or newer, no packages. Parts JA run in its CI; JB and JC have not
run yet.

### JA. Rule files (CI)

| # | Command | Expected |
|---|---|---|
| JA1 | `python3 tools/validate.py` | `2 ruleset(s), N rules, M/M test cases passed, 0 error(s), 0 warning(s)` (106 rules and 332 cases at the time of writing; the counts only grow) |
| JA2 | `$F rules test .` (from this checkout) | every case passes with FILia's real engine, same count as JA1 |
| JA3 | `$F rules list --set inspect.rules='["'$PWD'"]'` | the checkout's versions replace the bundled rulesets of the same name |
| JA4 | In FILia: `git -C detect fetch && git -C detect checkout origin/dev && cargo test -p filia-inspect` | passes, including the vocabulary comparison (every signal FILia emits is in `schema/vocabulary.toml`, and the reverse) |
| JA5 | Id hygiene: `grep -rhoE '^id = "F[MN]-[0-9]{3}"' rulesets \| sort \| uniq -d` | no output (no duplicate ids); every id inside its category's range (JA1 checks it too) |

### JB. End to end on real files (not run yet)

The test cases check that a rule fires on its signal. These check that FILia produces the signal
from a real file, so that the rule fires on the file.

| # | Command | Expected |
|---|---|---|
| JB1 | One real sample per rule: `$F inspect /srv/filia-samples/per-rule --set inspect.rules='["'$PWD'"]' --set inspect.open_archives=true --json > b1.jsonl` (samples named `<rule-id>-*.ext`) | every sample produces its rule id. Record the rules without a sample |
| JB2 | Evasion set (padding past 64 MiB, other zlib windows and filters, `#xx` and split keywords, encrypted and damaged variants, wrong extensions, the payload inside a zip inside a tar) | every file still has a finding of at least medium (the attack rule, or a "not inspected" rule). A file with no finding or only info is a bug: record it |
| JB3 | Clean files: 10,000 or more real camera, phone and editor photos and videos, real PDFs and archives (the clean corpus of part KD) | false alarms at medium or more ≤ 10 per 100,000 files; list every rule that fired with the files |
| JB6 | Clean audio (≥ 30,000 files: LibriSpeech, MUSAN, Common Voice, FMA, own recordings, voice notes; see reports "Hidden audio signatures static checks" §7): `cargo run --release -p filia-inspect --example audio-stats -- /srv/filia-corpus/clean-audio > audio-stats.tsv` | per-rule hit counts on stderr; FM-140…148 and FM-153 at 0 hits before they stay above info; the columns of the TSV fix the provisional thresholds of FM-140, FM-142 and FM-143 (`formats::pcm::Thresholds`) |
| JB4 | Bitstream rules FM-090…092 on clean files from real cameras and phones (not only Pillow, ImageMagick, ffmpeg output) | no hits; any hit is a false alarm to record with the camera model |
| JB5 | Sandbox rules FM-100…119 (with FILia's sandbox, part C above) | each rule fires on the hostile sample of its signal; ids and severities in the result match FILia-detect |

### JC. Release into FILia

| # | Command | Expected |
|---|---|---|
| JC1 | `version` raised in `ruleset.toml` and a CHANGELOG line for each change | JA1 passes |
| JC2 | In FILia: update the submodule, `cargo test -p filia-inspect`, `$F rules test detect/` | pass; FILia's PR names the new ruleset version |


## K. filia-detect-train: features, models, evaluation corpus, AWS

Run in a checkout of [filia-detect-train](https://github.com/bevisalabs/filia-detect-train) next to
FILia, with Python 3.13 via [uv](https://docs.astral.sh/uv/):
`uv sync --frozen --group cpu --group prep --group train --group export --group dev`. Run Python
with `-I` when it reads downloaded data. KA and KB run anywhere in minutes. KC and KD are built
and ran once at small scale (5,916 files); the full-scale runs are in
[docs/EVALUATION.md §8](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/EVALUATION.md#8-tests-to-run-on-a-kvm-machine--at-full-scale)
of filia-detect-train (K1 to K7 there). KE and KF have not run.

### KA. Code checks (minutes, no data)

| # | Command | Expected |
|---|---|---|
| KA1 | `uv run --frozen --group dev ruff check .` | `All checks passed!` |
| KA2 | `uv run --frozen --group cpu python -I -m train.m1_names --demo --out /tmp/m1` | ends with a JSON report (`seconds` ≈ 30); `/tmp/m1/m1_coef.npy` and `m1_report.json` exist. Demo data is synthetic: the numbers prove the code runs, nothing else |
| KA3 | `uv run --frozen --group cpu python -I -m train.m3_structure --demo --out /tmp/m3` | JSON report with `in_distribution` and `lofo` per family; `m3_lightgbm.txt` exists |
| KA4 | M6 smoke test (≈ 2 min, CPU): `FDT_SYNTHETIC=24 FDT_ROOT=/tmp/fdt FDT_DATASET=smoke prep/run_prep.sh && uv run --frozen python -I -m train.m6_jpeg_stego --data /tmp/fdt/datasets/smoke --run-dir /tmp/fdt/run --epochs 1 --batch-size 8 --no-pretrained --device cpu --amp none && test -f /tmp/fdt/run/model.onnx && echo SMOKE-OK` | `SMOKE-OK`; the export step's onnxruntime check passes |
| KA5 | `uv run --frozen --group export python -I -m eval.cpu_bench --model /tmp/fdt/run/model.onnx --data /tmp/fdt/datasets/smoke --threads 1 4 --batches 1 8 --out /tmp/bench` | a speed table; numbers are meaningless for an untrained model |

### KB. Features from FILia (the train/serve contract)

| # | Command | Expected |
|---|---|---|
| KB1 | `$F dev features ~/testdata -o /tmp/f.jsonl && head -c 600 /tmp/f.jsonl` | one JSON line per file and per file inside it (with `inspect.open_archives`), including the ids of the rules that fire |
| KB2 | Same files twice, and on another OS (CI runner or a Mac) | byte-identical lines (determinism gate) |
| KB3 | Train M3 on FILia's own features for a corpus index: `uv run --group cpu python -I -m train.m3_structure --index $C/index.jsonl --filia $F --jobs 8 --features-out /tmp/m3real/features.jsonl --out /tmp/m3real` | trains on FILia's feature columns (schema 2, about 276 per line), not the 13 hand-named demo features; `m3_report.json` exists |

### KC. Release gates in the scripts (to fix before any real training)

| # | Check | Expected |
|---|---|---|
| KC1 | Recall reported at the gate's false-alarm rate | the M3 report shows recall at 1e-4 and 1e-3, and null with a reason when there are fewer than 10,000 clean files |
| KC2 | Grouped splits | M3: leave-one-family-out for bad files, clean files in 5 folds by `group` (M1 still uses a random split: record as open) |
| KC3 | Rules-alone baseline | the M3 report has the rules' recall, the uplift (model minus rules) and the files only the model catches, from the `severity` in the `filia dev features` lines |
| KC4 | Time split | trained on attacks published before 2024, tested on 2024–2026; reported |

### KD. Evaluation corpus and detection matrix (decides what stays)

Built in filia-detect-train: `corpus/` (sources with licences, `fetch.py`), `gen/` (seeded,
harmless bad samples), `eval/matrix.py` (the matrix below) and `eval/engines.py` (ClamAV and
sandbox results as extra engines). Commands and the first small-scale result:
[docs/EVALUATION.md](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/EVALUATION.md);
the full-scale runs are its §8. The text below is the original specification.

This is the most important missing piece. Every component of FILia (static rules, bitstream
checks, YARA, sandbox, each model) is kept or dropped by these numbers.

**Corpus** (outside git, on the analysis machine, `/srv/filia-corpus/`; a manifest per source in
`data/` with URL, SHA-256, licence, label and family):

* **bad**, about 200 files at first: public CVE proof-of-concept files for media and PDF
  decoders (libwebp CVE-2023-4863, FORCEDENTRY/JBIG2, DNG, ImageTragick, ExifTool), corkami and
  Mitra polyglots, about 100 malicious PDFs, traversal and symlink archives (7-Zip, UnRAR,
  libarchive CVEs), OSS-Fuzz crash reproducers. Malware stays in password-protected archives and
  is opened only by FILia's parsers or inside the sandbox.
* **clean**, about 100,000 files: VISION phone photos and videos, an Open Images slice, GovDocs1
  PDFs, real archives of media, decoder conformance suites, and fuzzing seeds as "odd but benign".

**Runs:**

```sh
$F inspect /srv/filia-corpus/bad   --set inspect.open_archives=true --json > bad.jsonl
$F inspect /srv/filia-corpus/clean --set inspect.open_archives=true --json > clean.jsonl
$F scan /srv/filia-corpus/bad -o bad.filia --set inspect.enabled=true \
   --set inspect.open_archives=true --set sandbox.enabled=true --set sandbox.select=all
```

Then a script here (to be written, `eval/matrix.py`) builds the detection matrix: rows = bad
samples, columns = components (rule families, FM-090…092, FM-080 YARA, FM-100…119 sandbox,
each model), cell = highest severity found.

| # | Metric | Expected / gate |
|---|---|---|
| KD1 | Bad samples with at least one finding ≥ medium (or a medium "not checked") | 100 %. Every miss is listed with its family |
| KD2 | False alarms ≥ medium per 100,000 clean files, per component | ≤ 10 |
| KD3 | Unique detections per component (found by it and by nothing else) | recorded; a component with none is a removal candidate (record, do not remove) |
| KD4 | Sandbox only: findings on bad archives and PDFs that the static stages miss | recorded (the review expects few beyond link chains) |
| KD5 | Each model vs. rules alone: recall at 1e-4 on left-out families and on the time split | ≥ 60 % names, ≥ 70 % structure (PLAN.md); otherwise the model does not ship |
| KD6 | Optional: Aletheia vs. M6 on a cross-camera test | steganography stays in scope as an optional model, off by default in scans (owner, 17 Dec 2026); run with `--engine stego=…` (EVALUATION.md §8) |

### KE. CPU inference (per model release)

Follow [docs/CPU-INFERENCE-TEST-PLAN.md](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/CPU-INFERENCE-TEST-PLAN.md) in filia-detect-train section 5: reference
benchmark, int8 variants, tile budget sweep, a false-alarm run on ≥ 10,000 clean phone photos,
cross-platform runs and FILia's tract runtime against the frozen test vectors (scores to 1e-4).
Expected: only a variant with every rule PASS goes into FILia; a slowdown > 10 % blocks a release.

### KF. AWS GPU benchmark and training (costs money)

Only with the owner's go-ahead and an AWS account prepared by the owner. Follow
[docs/AGENT-TRAINING-INSTRUCTIONS.md](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/AGENT-TRAINING-INSTRUCTIONS.md) in filia-detect-train exactly; its rules
(no credentials in files, budget at most US$60 in total and US$15 per run, region eu-north-1,
nothing left running) always apply.

| # | Step (section of the instructions) | Expected |
|---|---|---|
| KF1 | Pre-flight (§1): `aws sts get-caller-identity`, quotas | G quotas ≥ 4, Spot vCPUs ≥ 64; otherwise stop and report |
| KF2 | Account setup (§2): `aws/setup_account.sh` | bucket and instance profile exist; idempotent on a second run |
| KF3 | Local smoke test (§3) | `SMOKE-OK` (same as KA4) |
| KF4 | Data prep (§4) | `dataset.json` in `s3://$FDT_BUCKET/filia-detect/datasets/v1-256/`; ≈ 1 h, ≈ US$1–3 |
| KF5 | **GPU benchmark** (§5): `FDT_RUN_ID=bench-g5 FDT_DATASET=v1-256 FDT_TRAIN_INSTANCE_TYPES=g5.xlarge FDT_TRAIN_ARGS="--epochs 1 --max-steps 600 --log-every 100 --no-export" aws/launch_train.sh && aws/results.sh bench-g5 && grep img_per_s results/bench-g5/train_log.jsonl \| tail -3` | ≈ 700 img/s at 256² on the A10G, < US$0.50; full-run estimate ≤ 8 h |
| KF6 | Clean-up (§8): `aws/cleanup.sh` | no instance, Spot request or volume left running (`aws ec2 describe-instances --filters Name=instance-state-name,Values=running` empty) |

The review recommended parking M6 and AWS until the evaluation corpus (part KD) shows that
steganography is worth owning; F5 alone is cheap and checks that the pipeline still works.

## L. Report template

Copy this into a file `test-report-<date>.md` (not committed unless asked) and fill it in:

```markdown
# FILia test report <date>
Machine: <CPU, cores, RAM, disks, kernel, distribution>   FILia: <git describe>   FILia-detect: <submodule commit>   filia-detect-train: <commit>
Kata: <version, hypervisor>   Docker: <version>

| Test | Result | Numbers / notes |
|---|---|---|
| A1–A17 | pass / fail | test counts |
| B1–B7 | | |
| C1–C22 | | C9/C10: s per file at sandbox.parallel 1 and 8, cold and warm |
| D1–D10 | | files, bytes, wall time, peak RSS, bytes read, MB/s |
| E1–E9 | | false alarms of FM-090…092, times and peak memory |
| F1–F13 | | F13: S_local of clean vs stego files, CPU s per file |
| G | | detections per component, false alarms per 100k |
| H1–H4, I1–I4 | | |
| JA1–JC2 (FILia-detect) | | rules without a real sample, false alarms per rule |
| KA1–KF6 (filia-detect-train) | | detection matrix, gate results, AWS cost |

## Failures
<test id, command, exact output, what you think the cause is; no fix without an issue or PR>
```
