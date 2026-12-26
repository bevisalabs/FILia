# FILia

**Finds malicious and hidden content in photos, videos, audio, PDFs and archives, offline.**
FILia looks at every file in layers, from its name and structure to what happens when a real
program opens it in a throw-away virtual machine, and explains each finding. **Identification
only:** FILia never modifies, moves or deletes anything, and a scan never touches the network.

The static layers run in `filia` on any OS and never decode pixels or samples; whatever needs a
real decoder runs in the sandbox (Linux, KVM). Rules: 61 name rules (`filia-names` 2026.12.1)
and 56 content rules (`filia-media` 2026.12.4: 31 for images, video and general structure,
11 audio, 10 PDF, 3 coded data, 1 YARA), from [FILia-detect](https://github.com/bevisalabs/FILia-detect),
built into the binary; the sandbox's findings FM-100…114 are defined in FILia's code.

| Layer | Where it runs | What it finds |
|---|---|---|
| **Names** | host, static | disguised extensions (`invoice.pdf.exe`, right-to-left tricks), shell commands, option injection and control characters in file names (61 rules, ruleset `filia-names`) |
| **Type and structure** | host, static | a file that is not what its name says (a DjVu, SVG or script named `.jpg` or `.mp4`), data appended after the end of an image, video or audio file, polyglots (JPEG+ZIP, MP4+ELF), broken length fields, code or archives in metadata, coded data no encoder writes (JPEG and PNG entropy data walked without building the image, H.264/HEVC parameter sets) |
| **Audio** (since 0.2) | host, static | WAV, RF64, AIFF, MP3/MP2, AAC (ADTS), M4A, FLAC and Ogg walked chunk by chunk, tag by tag, frame by frame: Base64 text or noise in place of PCM samples, DeepSound's header, an LSB-only bit plane (raw sample bytes counted, never decoded), filler that is not empty, unknown chunks and blocks, a second stream, data between frames, MP3 header bits used as a channel, chained Ogg (11 rules, FM-140…148, 153, 154; thresholds provisional until a 30,000-file calibration) |
| **PDF** | host, static | active content: JavaScript, launch and submit actions, attached files, XFA forms (10 rules, FM-070…079) |
| **Archives** | host, static; sandbox | every archive and compressed file is reported (FM-060…066); optionally opened on the host and everything inside checked the same way; the sandbox opens them with the real unpackers |
| **YARA** | host, static | rule sets you install yourself, run on every file and every file inside it (FM-080) |
| **Sandbox: Linux VMs** (Linux host) | sandbox | opens archives, PDFs, photos, videos and audio with the real programs (unzip, 7-Zip, bsdtar, unrar, ffmpeg, ImageMagick, ExifTool, poppler, VLC, browsers, …) in a fresh, jailed KVM VM per program (network only into a fake sink VM) and reports what harmless files of the type never cause: files changed, programs started, network use, crashes, kernel faults (FM-100…114) |
| **Sandbox: Android guest** (experimental) | sandbox | a stock Android phone (Cuttlefish) opens the file too and reports what deviates from its baseline (FM-114) |
| **Watermark decoders** (optional bundle) | sandbox VM, started by hand | open decoders you bundle yourself (TrustMark, invisible-watermark, Video Seal, Stable Signature) as the `watermark` tool of the VM scripts; not yet part of a scan or `filia check` |
| **Steganalysis model M6** (opt-in, experimental) | sandbox VM, started by hand | FILia's own JPEG model as a local bundle entry, the `steganalysis` tool (one photo, or a folder with `stego-batch.sh`): raw, uncalibrated scores and a heatmap; no finding, never part of a scan |
| **Audio sample analysis** (prototype) | separate program, started by hand | `filia-audio-analyze` (crate `filia-audio`) decodes the samples: LSB statistics, ultrasonic beacons, infrasound, echo hiding, DeepSound header and file table, spectrogram. Not linked into `filia` and **not yet in the sandbox image** |

Details per layer: [docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md) (static checks; audio in
[section 10](docs/ANOMALY-SCANNING.md#10-audio-static-checks-02)), [docs/SANDBOX.md](docs/SANDBOX.md)
and [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md) (sandbox), [docs/PIXEL-STAGE.md](docs/PIXEL-STAGE.md)
(watermarks, steganalysis, decoded pixels and samples).

`filia check FILE` runs one file through every layer a scan runs (all but the three started by
hand) and shows one row per engine, comparable to an online multi-scanner but entirely on your
machine. As a side function FILia also finds
[duplicate files and folders](#duplicate-files-and-folders).

Runs on Linux, macOS and Windows; the sandbox needs Linux. Built for scans of about 300k files /
1 TB at full read speed.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and the key decisions,
[docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md) for the checks,
[docs/SANDBOX.md](docs/SANDBOX.md) and [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md) for the
sandbox and the analysis machine, [TESTING.md](TESTING.md) for every test,
[docs/ROADMAP.md](docs/ROADMAP.md) for the open points, [docs/research/](docs/research/) for the
background research, and [AGENTS.md](AGENTS.md) for AI agents. These cover the two sister
repositories as well: [FILia-detect](https://github.com/bevisalabs/FILia-detect) (the detection
rules) and [filia-detect-train](https://github.com/bevisalabs/filia-detect-train) (models and
evaluation).

## Try it

**Status: early and experimental: expect rough edges.** Solid: the name and structure checks,
PDF and archive findings, YARA, the result file and its web page (CI-tested on Linux and Windows,
macOS on demand). New in 0.2, thresholds provisional: the static audio checks. Prototype: the VM
sandbox (tested on one nested-KVM development host). Experimental: the Android guest
(integrated; run end to end once, on a nested x86-64-v3 test host), the M6 steganalysis tool and
`filia-audio-analyze` (both started by hand, not part of a scan). Every level below is identification
only: FILia changes none of your files and sends nothing anywhere.

**1. Five minutes, any OS: your own files.** Download the binary for your system from the
[releases](https://github.com/bevisalabs/FILia/releases) (or build it, see [Download](#download);
the newest features are on `dev` until the next release), then:

```sh
filia check ~/Downloads/some-photo.jpg     # one file through every engine, one row each
filia scan ~/Pictures --serve              # a folder: duplicates; the result opens in your browser
filia config init && filia scan            # the full analysis profile (asks 4 questions)
```

**2. An afternoon, Linux with KVM: the VM sandbox.** On a spare machine or a VM with nested KVM
(fine for experimenting with harmless or public test files; **real malware only on a dedicated
bare-metal host**, docs/ANALYSIS-HOST.md section 1.1). About 30 GB of disk, 8 GB RAM, Docker on
the machine that builds the guest images (about 10 minutes):

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git && cd FILia
cargo build --release && sudo install -m755 target/release/filia /usr/local/bin/   # Rust + gcc
sudo "$(filia sandbox scripts)/vm/setup-analysis-host.sh" --role both --user "$USER"   # dry run: read it, then add --apply; log in anew
filia config init --yes                       # ./filia.toml: the analysis profile, [sandbox] engine = "vm"
filia sandbox build --source . --out ~/bundles  # online: builds the guest images (Docker)
filia sandbox install ~/bundles/filia-sandbox-vm-0.2.0.tar
filia sandbox baseline                        # what harmless files look like (15–30 min)
filia sandbox check                           # host, image, baseline: "Phase 5: ready"
filia sandbox open some.zip photo.jpg doc.pdf
```

(Run the `filia` commands in the folder with that `filia.toml`, or pass `-c` to it.)

The analysis host itself can stay offline: release binary or source bundle, then install,
baseline, scan ([docs/SANDBOX.md](docs/SANDBOX.md#the-vm-sandbox-engine-vm),
[docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md)).

**3. Experimental extras: help us test them.**
* **Android guest**: a stock Android phone opens each file too. Needs an x86-64-v3 CPU (Intel
  Haswell, AMD Zen or newer), 32 GB RAM, `setup-analysis-host.sh --android` and
  `--set 'sandbox.guests=["linux","android"]'`; it has run end to end through `filia` on one nested test host (23 Dec 2026).
  Reports of either outcome are very welcome.
* **Models and watermark decoders**: third-party detectors you fetch yourself with
  `filia models bundle` and install offline
  ([below](#third-party-models-and-yara-rule-sets-optional),
  [watermark quick start](docs/SANDBOX.md#quick-start-watermark-detectors)); FILia's own M6 JPEG
  steganalysis model can be tried opt-in in the sandbox VM
  ([below](#test-the-m6-steganalysis-model-on-your-photos-opt-in-experimental)): raw,
  uncalibrated scores.
* **Audio sample analysis**: `cargo run --release -p filia-audio --bin filia-audio-analyze -- FILE
  --png spec.png` prints LSB statistics, beacons, infrasound, echo and DeepSound facts as JSON
  (prototype; it decodes the file, so use harmless files or a machine you do not mind until it is
  in the sandbox image, [docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md#10-audio-static-checks-02)).

## Tell us what FILia misses

The most useful thing you can send us is what FILia got wrong or could not see: a hidden payload
it missed, a false alarm on an ordinary file, a file it could not open or explain, a platform or
app marker it does not know ([docs/PLATFORM-MARKERS.md](docs/PLATFORM-MARKERS.md),
[docs/PLATFORM-TESTS.md](docs/PLATFORM-TESTS.md)), or a setup that failed on your distribution.
Open an [issue](https://github.com/bevisalabs/FILia/issues/new/choose): there are forms for
each. Feedback needs no CLA (only code contributions do, [CONTRIBUTING.md](CONTRIBUTING.md)).

**Keep it safe:** never attach personal photos or real malware to a public issue. Send the
SHA-256, the finding ids and FILia's output instead (the terminal lines or an excerpt of
`filia export --json`; **reports contain file names and paths: redact them**), a public link to
a known sample, or a small file you made yourself that shows the same thing. Contributing real
samples or scan data: [docs/CONTRIBUTING-DATA.md](docs/CONTRIBUTING-DATA.md). A security
problem in FILia itself (a sandbox escape, a way to make a scan write or reach the network):
report it privately, see [SECURITY.md](SECURITY.md).

## What FILia does not see yet

Where the blind spots are, whether closing them needs a model of our own, and how hard that is.
**Effort:** easy = weeks, data available · medium = data must be generated or the false-alarm
target is hard · hard = little usable data, research territory. Every model must reach 1 false
alarm in 10,000 clean files on real data before it ships (AGENTS rule 3). Background:
[JPEG](docs/research/JPEG%20steganography%20techniques%20detection%20and%20test%20data.md) and
[video](docs/research/Video%20steganography%20techniques%20detection%20and%20test%20data.md)
steganography research, model plan in filia-detect-train `docs/PLAN.md` (M1–M8).

**Hidden data and file tricks**

| Media | Threat | Today | Blind spot | Own model? | Effort |
|---|---|---|---|---|---|
| All | data after the end, polyglots, wrong type (`.mp4` that is a script or APK) | ✅ rules | new formats need rules | no, rules are exact | easy |
| Images | script or Base64 in metadata (EXIF, XMP, PNG text, comments) | ✅ rules for clear markers | encoded or disguised payloads | **M4** metadata text | easy |
| JPEG | academic steganography (J-UNIWARD, UERD, nsF5, J-MiPOD) | ⏳ **M6** v2 as an opt-in sandbox tool, started by hand: raw, uncalibrated scores and a heatmap, no finding | real photos: double compression, other qualities, platform images (false alarms) | **M6 v2** with double-compressed covers, quality 60–98, more methods | **hard** |
| JPEG | real tools (Steghide, OutGuess, F5, JSteg, JPHide) | ⏳ prototype in filia-detect-train (`eval/extract`, [STEGO-EXTRACTION.md](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/STEGO-EXTRACTION.md)): jsteg extracted, Steghide header always and content without a passphrase, OutGuess/F5 with their default keys, F5 encoder fingerprint; not in FILia yet | the port into FILia (host part in Rust, default-key attempts with the tools in the sandbox); JPHide (no default key, nothing without the passphrase); FILia guesses no passwords | no: format logic and the tools themselves; M6 classes for the statistics | medium |
| PNG, BMP, TIFF | LSB hiding | ❌ | everything | **M5** statistics + trees | easy |
| PNG, BMP, TIFF | adaptive pixel-domain stego (HILL, S-UNIWARD, WOW) | ❌ | everything | pixel-domain CNN like M6 | hard |
| GIF | palette and frame hiding | structure only | palette and frame tricks | small model or statistics | medium |
| WebP, HEIC, AVIF, JPEG XL | steganography | ❌ | everything | not yet: hardly any tools or research | hard, low relevance |
| Video | container hiding: unreferenced `mdat` areas, extra tracks or boxes, MKV attachments, reserved fields | partly (data after end, unknown boxes) | sample-table coverage, size accounting, attachments, walking NAL units | no: rules; **M7** for borderline cases | easy–medium |
| Video | steganography in the video stream (motion vectors, prediction modes, coefficients) | ❌ | everything | **deliberately not built**: full decode, fragile, no benchmark | – |
| Audio | hiding in the file structure: Base64 or noise in place of samples, DeepSound, LSB-only bit planes, filler, extra chunks or streams, data between frames, MP3 header bits | ✅ static rules FM-140…148, 153, 154 (0.2; thresholds provisional) | calibration on 30,000 clean files; MP3 ancillary data and LAME tag (FM-149/150), codec configurations (FM-151/152), Matroska audio, AMR/CAF/APE/AU/ASF walks | no, rules | easy |
| Audio, video soundtracks | hiding in the samples: LSB in decoded audio, steghide in WAV/AU, MP3Stego, echo hiding, ultrasonic beacons (17.5–22 kHz), infrasound | ⏳ prototype `filia-audio-analyze` (LSB statistics, beacons, infrasound, echo, DeepSound), started by hand; not in the sandbox image; soundtracks of videos not read | sandbox wiring, false-alarm rates on music and lossy codecs, MP3Stego, steghide (stegseek in the sandbox) | LSB → M5; beacons → a signal rule; MP3 → targeted statistics | easy to medium |
| All | invisible AI and platform watermarks (SynthID, Meta, TikTok) | ❌ | not detectable offline | **not feasible**: proprietary detectors, no data | – |
| Images, video, audio | invisible watermarks with an open decoder (Stable Diffusion DWT-DCT, Adobe TrustMark, Meta Video Seal / PixelSeal / AudioSeal) and per-recipient marks | ⏳ TrustMark, invisible-watermark, Video Seal and Stable Signature run in the sandbox VM as the `watermark` tool, started by hand ([pixel stage](docs/PIXEL-STAGE.md)) | not part of a scan or `filia check` yet; PixelSeal, AudioSeal, per-recipient marks | no: existing decoders first (quick start), own watermark-presence model later | medium |
| All | platform markers (Facebook `FBMD`, TikTok `vid:`, C2PA, messenger file names): 149 in the [catalogue](docs/PLATFORM-MARKERS.md), privacy first | metadata is read | not shown yet: FILia emits no field-level signals (catalogue section 7) | no, rules on the catalogue data | easy |
| All | private data about the sender or the receiving account (GPS kept by "send as file", names, ids that resolve to a post) | metadata is read | not reported as privacy yet | no, rules plus a privacy finding kind | easy–medium |
| PDF | obfuscated or encrypted streams, exploits in fonts and images inside the PDF, data after `%%EOF` | ✅ active content, attachments | what hides below the object level | rules; **M3** structure model | medium |
| Archives | links out of the folder, zip bombs, nested tricks | ✅ names, container findings, sandbox | rules on the archive structure itself | no, rules | easy |

**Attacks on the programs that open files**

| Media | Threat | Today | Blind spot | Own model? | Effort |
|---|---|---|---|---|---|
| All media, PDF | malformed files that exploit decoders (e.g. WebP CVE-2023-4863, WhatsApp MP4 CVEs, crafted H.264) | ✅ structure rules, ✅ Linux sandbox | unknown exploits that neither break the structure nor crash | **M3** structure, **M7** compressed segments, **M8** sandbox verdicts (need `filia features`) | medium–hard |
| Images, video, audio | exploits against Android, iOS or Windows decoders (e.g. Samsung Quram, ImageIO, Explorer) | ⏳ experimental Android guest: a stock AOSP phone opens images, video, audio, PDF and ZIP, deviations from its baseline are findings | vendor decoders (Samsung, Pixel), iOS, Windows | no: more guests; Windows and iOS open | hard (platform work) |

**Names and folders**

| Area | Threat | Today | Blind spot | Own model? | Effort |
|---|---|---|---|---|---|
| File names | disguised extensions, Unicode tricks, shell injection | ✅ 61 rules | new disguise patterns | **M1** | easy |
| Folders | a file that does not fit its neighbours | ❌ | everything | **M2** (statistics, no training) | easy |

**Across everything:** a corpus of at least 100,000 clean real files per type, from sources
outside the training data and including versions that went through the platforms (WhatsApp,
Instagram, TikTok, Telegram, Signal), is needed before **any** model can prove its false-alarm
rate; `filia features` (exporting FILia's signals for training) is needed before M3, M7 and M8;
M6 starts from ImageNet-pretrained weights, which is listed as an open point for a hosted service
in [docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md).

**Order:** close the cheap blind spots with rules first (calibrate the audio thresholds, video
container checks, the F5 signature, platform markers, archive structure), then the easy models (M1, M2, M4, M5), then
M6 v2 together with the clean corpus, then M3/M7/M8. Not planned: stego in the video stream,
AI watermarks, AI-generated-content detection.

## Download

Release builds for Linux (x86_64, aarch64; static, any distribution), macOS (Apple silicon,
Intel) and Windows (x86_64) are attached to each
[GitHub release](https://github.com/bevisalabs/FILia/releases), with `SHA256SUMS.txt`.
One file, no installation: unpack and run `filia`.

**Publishing** (`.github/workflows/release.yml`):
- **Release:** push a tag that matches the version in `Cargo.toml`, e.g.
  `git tag v0.1.2 && git push origin v0.1.2`, or create the release on GitHub with that tag.
- **Pre-release of a feature branch:** Actions → Release → "Run workflow", choose the branch,
  leave the tag empty. It publishes `v<version>-rc-<branch>` (e.g. `v0.1.2-rc-anomaly-scan`) from
  the branch's latest commit, marked as pre-release. Any tag `v<version>-<suffix>` works too, also
  pushed by hand. A tag is never moved: for a newer commit, run it with a tag such as
  `v0.1.2-rc-anomaly-scan.2`.
- `filia --version` shows the full version, e.g. `filia 0.1.2-rc-anomaly-scan`.

**Arch Linux:** each release also has a package for x86_64 and aarch64:

```sh
sudo pacman -U filia-bin-0.2.0-1-x86_64.pkg.tar.zst
systemctl --user enable --now filia-scan@photos.timer   # optional: see "Recurring scans"
```

Pre-release packages are named e.g. `filia-bin-0.1.2rc_anomaly_scan-1-x86_64.pkg.tar.zst`
(Arch versions cannot contain `-`); pacman sorts them after 0.1.1 and before 0.1.2. It installs `/usr/bin/filia`, the systemd user units `filia-scan@.service` and
`filia-scan@.timer` (not enabled by installing), the README, the example configuration and the
licenses. The release also carries the `PKGBUILD` (with
checksums) and `SRCINFO`, ready for the AUR as `filia-bin`
([packaging/arch/PKGBUILD](packaging/arch/PKGBUILD)).

## Usage

**Quick start**

```sh
filia                            # how to start
filia check suspicious.jpg       # one file through every engine: names, structure, YARA, sandbox
filia inspect ~/Downloads        # the checks on a folder, findings printed to the terminal
filia config init                # set up a scan once: 4 questions, Enter takes the suggestions
filia scan                       # then: runs ./filia.toml (the suggestion: everything, with the sandbox)
filia scan ~/Downloads --serve   # follow a scan live in the browser
```

`filia config init` in a terminal asks:

```text
Setting up a FILia scan: 4 questions. Enter takes the suggestion in [brackets].

1. Which folders should FILia scan? Duplicates are found across all of them.
   One folder per line; an empty line when done.
   Folder [~/Pictures, ~/Videos]:
2. What should FILia look for?
   1  duplicates only (fastest; the desktop duplicate finder)
   2  duplicates, and hidden content in photos, videos, PDFs and archives (archives not unpacked)
   3  duplicates, and hidden content in every file, archives unpacked
   4  analysis machine: every file identified by content, archives unpacked, then archives, PDFs and media opened in single-use KVM VMs (the VM sandbox) (recommended)
   Choice [4]:
3. Where should the result go? A name alone puts it next to the configuration file.
   File [filia-report.filia]:
4. Show every scan live in the browser? `filia scan --serve` does it for one scan.
   (Say no if the operating system's scheduler will run this configuration.)
   Live page [y/N]

Wrote filia.toml.
The sandbox (phase 5) is on, engine "vm": once on this machine install the VM sub-bundles (`filia sandbox install`, bundled online with `filia sandbox build`) and run `filia sandbox baseline`; `filia sandbox check` shows whether it can run. …
Next: filia scan   (or filia scan --serve to follow it in the browser)
```

The suggestion is the **`analysis` profile**: FILia is meant to run on a dedicated analysis
machine, which can afford to read every file, unpack archives and open what is in scope with the
real programs in a VM. It writes:

```toml
[inspect]
enabled = true
scope = "content"          # every file identified by content, whatever its extension
open_archives = true
time_limit = "5m"
temp_limit = "64GiB"
[inspect.yara]
enabled = true
[sandbox]
enabled = true
select = "in-scope"        # every archive, PDF and media file in scope; incomplete checks first
max_time = "8h"            # what was not reached is listed in the result
engine = "vm"              # FILia's own KVM VMs (no Docker); or "docker"/"podman"
guests = ["linux"]         # + "android" (x86-64-v3 CPU); install: filia sandbox install
parallel = 0               # VMs at the same time; 0 = as RAM and CPUs allow
[serve]
enabled = false
```

On a desktop, choose `1` (`--preset duplicates`: the duplicate finder, as without a file), `2`
or `3`. Without a configuration file `filia scan` keeps the conservative built-in defaults
(duplicates only). Preparing an analysis machine: `setup-analysis-host.sh` (packages, user,
KVM, hardening; [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md)), then `filia sandbox install`,
`filia sandbox baseline` and `filia sandbox check` (see the sandbox section below).

The suggested folders are the current folder, or, when it is the home folder, the picture and
video folders there. It writes a short `filia.toml` with these answers; every other setting keeps
its default (`filia config show` lists them all). Without a terminal, or with `--yes`,
`--preset`, `--full` or folders on the command line, it asks nothing:
`filia config init ~/Pictures /mnt/backup --preset duplicates -o photos.toml`.

### Building and other commands

```sh
git submodule update --init      # the detection rules (submodule detect/), needed to build
cargo build --release            # one binary, the web UI is built in; no Node needed
filia scan ~/Pictures /mnt/backup -o photos.filia
filia scan ~/Pictures /mnt/backup -o photos.filia --serve   # the same, and live in the browser
filia serve photos.filia         # opens the result in your browser (local only)
filia export photos.filia --html photos.html   # one offline page, opens without a server
filia export photos.filia --json photos.json --pretty
```

Building needs Rust (≥ `rust-version` in `Cargo.toml`) and a C toolchain (`gcc`: the linker,
zstd, SQLite). For a machine without internet access (the analysis host), use the release binary,
or pack the source with every crate on an online machine (`packaging/source-bundle.sh`) and build
it there with `cargo build --release --offline --locked`:
[docs/ANALYSIS-HOST.md section 5.1](docs/ANALYSIS-HOST.md#51-filia-itself-on-the-analysis-host).

The command line takes only what changes from one run to the next: the folders (`PATHS`),
`-o FILE` (`x.json` or `-` writes JSON instead of a `.filia` file), `--update`/`--rescan`,
`--rehash`, `--serve`, `--force` and `-q`. Every other setting is a key of the configuration file;
`--set KEY=VALUE` changes one for a single run:

```sh
filia scan ~/Pictures --set scan.min_size=1KiB --set scan.follow_symlinks=true
filia scan ~/Pictures --set inspect.enabled=true -o photos.filia   # with the anomaly add-on
```

### Checking one file with every engine

```sh
filia check suspicious.jpg                  # one row per engine, the findings, the verdict
filia check suspicious.jpg --json -o r.filia  # the whole result as JSON; keep it as a .filia
filia check suspicious.jpg --serve          # the same in the browser, live; more files can be checked there
```

One file goes through the whole investigation tree: name checks, content type and structure,
bitstream checks, YARA (if you installed rule sets), and the sandbox with every program for its
type (if it can run here; `--no-sandbox` leaves it out). The result has one row per engine, and an
engine that did not run says why (*not installed*, *not available*, *off*, *not for this type*,
*planned*): only an engine that ran and found nothing counts as clean, and a quiet sandbox never
lowers a static finding. The result is a normal `.filia` file with one file.

`filia serve` (and `filia scan --serve`) offer the same on the page: **Check a file** takes one
file (drop it or choose it), follows each engine live and then shows the file like a file of a
scan, with its findings and the bytes behind them; **Save as .filia** keeps the result. The upload
is the only thing the page can send: only on a loopback address, with the session and a token in a
header that other web sites cannot set, into FILia's own work folder (`serve.check_dir`, never
inside a scanned folder), with no size limit but at least `serve.check_reserve` (1 GiB) left free;
the file is deleted after the check and the result when the server stops (`serve.check_keep =
true` keeps both).

### Checks of photos, videos, PDFs and archives

FILia can check photos and videos for anomalies that can be dangerous for programs which
process them: disguised formats (a DjVu or SVG file named `.jpg`), code or commands hidden in
metadata, data appended after the end of the image, broken length fields; audio files (WAV, RF64,
AIFF, MP3, AAC, M4A, FLAC, Ogg) are walked the same way, with checks of their own for data hidden
in samples, filler and streams (see the layer table above). PDFs are checked for
active content (JavaScript, launch and submit actions, attached files, XFA forms): most PDFs have
none, and although each has legitimate uses, it is how a PDF attacks its reader, so it is
reported for review. Archives and compressed files (ZIP, 7z, tar, gzip, bzip2, xz, zstd, RAR) get
a finding of their own. With `inspect.open_archives = true` they are also opened: every file inside, and
inside those, is checked the same way, and its findings say where it is (`in photos.tar ›
a/b.jpg: …`); PDF attachments too. Opening is **off by default**, because unpackers are a
favourite target of exploits and opening does not run in a sandbox yet; an archive that was not
opened gets a medium finding, so `--fail-on medium` does not pass it silently. There is no size limit;
`inspect.time_limit` (default 5 minutes) bounds the time per file and `inspect.temp_limit`
(default `"64GiB"`) the temporary disk space for what is unpacked from it; a file that hits either
gets a finding. It only reports; it never changes files and never runs other programs on them.
With `inspect.scope = "media"` (the built-in default) photos, videos, audio, PDFs and archives are
recognised by extension and other files are checked by name only; `"content"` (the default of
`config init`) also reads every file whose first bytes are a known format (a ZIP named
`notes.dat` is checked as an archive); `"all"` reads every file. Every inspected file also gets a coverage
level (fully, partly with the reasons, by name only, not readable), in the JSON report and the
`.filia` file, and each run prints one line such as
`Coverage: 120 files fully inspected, 3 partly, 800 by name only, 0 not inspected`. Details:
[docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md), rule format: [docs/RULES.md](docs/RULES.md).

```sh
filia scan ~/Pictures --set inspect.enabled=true -o photos.filia   # duplicates + anomalies;
                                  # Findings page in serve ("show bytes": the matched script, its hex)
filia inspect ~/Pictures                          # anomalies only, printed to the terminal
filia inspect ~/Pictures --min medium --fail-on high   # exit code 1 if a high finding exists
filia inspect ~/Pictures --json                   # one JSON line per file with findings
filia inspect ~/Downloads --set inspect.open_archives=true --set inspect.time_limit=15m
filia bench ~/Pictures                            # the fastest thread settings for this machine
filia rules list                                  # list the bundled rules
filia rules test detect/                          # run the FILia-detect test cases
```

`inspect`, `bench`, `rules` and the scan read the same `[inspect]` and `[performance]` tables
(from `-c`, `./filia.toml` or `--set`), so `filia inspect` and a scan with
`inspect.enabled = true` check the same way. `inspect.scope = "all"` checks every file by
content, not only photos, videos, PDFs and archives.

The rules come from the separate repository
[FILia-detect](https://github.com/bevisalabs/FILia-detect) (submodule `detect/`) and are built into
the binary. A newer checkout, or your own rule files, load with `inspect.rules = ["PATH", …]`;
a checkout replaces the bundled ruleset of the same name. Details: [docs/RULES.md](docs/RULES.md).

#### Third-party models and YARA rule sets (optional)

FILia ships no third-party models or rule sets, so their licences stay between you and their
authors, and it never downloads anything while it scans. You fetch them yourself, once, on a
machine with internet access, and copy the bundle to the scanning machine:

```sh
filia models list                                  # what FILia can use, and what is installed
filia models bundle --out filia-models.tar         # online: shows each licence, asks to accept
                                                   # it, downloads from the original source and
                                                   # checks the SHA-256
filia models install filia-models.tar              # offline: checks every file again, installs
```

Or skip the install: `inspect.models = "filia-models.tar"` in the configuration (or
`--set inspect.models=filia-models.tar` on `scan`, `inspect` and `features`) checks the bundle
against the manifest and uses it for that run only, from a temporary folder; nothing is
installed. A folder there is used as another model folder; `inspect.models_manifest` checks a
bundle against your own manifest. Both are part of the stored configuration of a result.

`bundle` asks in a terminal which **types** to include (e.g. `watermark-decoder`,
`steganalysis`, `yara-rules`; each with its number of entries, size and licence classes), then
asks for each licence; `--types watermark-decoder,steganalysis` chooses without asking. Every
entry has a licence class: `permissive`, `non-commercial` or `unlicensed`. The last two are
offered for your own investigation (owner decision, 18 Dec 2026), shown with a warning, and
must never be used in a paid or hosted service (they are listed in
[docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md)). `filia models list` shows
type and class.
`bundle` takes `--only ID` (repeatable), `--accept-licences IDS|all` for scripts, `--install` to install on the same machine, `--ca-cert FILE` for a
company proxy, and `--from-file ID=PATH` for a file you downloaded yourself (gated sources).
An entry of your own manifest may name a file next to the manifest instead of a URL
(`url = "file:model.onnx"`; `filia models fill MANIFEST` writes its `sha256` and `bytes`): it is
bundled without network, checked the same way.
`--manifest FILE` uses your own list instead of the one built into FILia (same format as
[crates/filia-models/models.toml](crates/filia-models/models.toml)); `install` records it, so
scans trust only what was checked at install time. Models live in `models` in FILia's data
folder, or `--models DIR` / `$FILIA_MODELS`.

Installed YARA rule sets (role `yara-rules`, `.yar` files or a ZIP of them) are run by the
built-in [yara-x](https://github.com/VirusTotal/yara-x) engine on every inspected file and every
file inside it; a match is finding FM-080. Without installed rule sets nothing changes. The scan
setting is `[inspect.yara]`: `enabled` (default `true`) and `rulesets` (installed ids to use;
`[]` = every installed one; a named set that is missing or changed stops the scan before it
starts). The engine is the cargo feature `yara` (on by default). The built-in manifest lists no
YARA rule set yet; use your own manifest (`--manifest FILE`).

#### Quick start: watermark detectors

The built-in manifest lists a first set of open watermark decoders (type `watermark-decoder`):
Adobe TrustMark (four ONNX decoders, MIT), invisible-watermark (the DWT-DCT marks of Stable
Diffusion 1.x, 2.x and SDXL, MIT), Meta Video Seal 1.0 (MIT) and the Stable Signature extractor
(CC-BY-NC-4.0, class `non-commercial`). They run only inside the sandbox VM (`watermark` tool,
Linux analysis host), never on the host:

```sh
filia models bundle --types watermark-decoder --out wm.tar   # online; asks for each licence
filia models install wm.tar                                    # on the analysis host, offline
crates/filia-sandbox/vm/run-one.sh photo.jpg watermark jpg     # one JSON line per detector
```

A detected watermark is neutral information while only its presence is known; a decoded payload
is shown with its bits and rated by what it reveals. Details, the image build and the results on
marked and unmarked test images: [docs/SANDBOX.md](docs/SANDBOX.md#quick-start-watermark-detectors).

#### Test the M6 steganalysis model on your photos (opt-in, experimental)

FILia's own JPEG steganalysis model (M6, from filia-detect-train) is not in the built-in manifest:
you bundle the exported `model.onnx` as a **local entry** (`url = "file:model.onnx"`, relative to
the manifest; no network needed, SHA-256 and size checked, licence accepted as for any entry) with
the template in [models/m6/](models/m6/), and run it in the sandbox VM only when you ask for it:

```sh
cp -r models/m6 ~/m6 && cp /path/to/model.onnx ~/m6/        # the template and your model
filia models fill ~/m6/manifest.toml                         # fills in sha256 and bytes
filia models bundle --manifest ~/m6/manifest.toml --types steganalysis --out m6.tar
filia models install m6.tar --manifest ~/m6/manifest.toml    # analysis host, offline
VERSION=<v> CPUS=2 UIDSLOT=2000 "$(filia sandbox scripts)/vm/stego-batch.sh" ~/Pictures/test /tmp/m6-out
sort -t, -k12 -g -r /tmp/m6-out/summary.csv | head            # already sorted: highest S_local first
```

Per photo: S_spread (mean tile logit), S_local (mean of the 3 best non-overlapping tiles), a method
guess (J-UNIWARD, UERD, nsF5), a payload bin, a heatmap and the CPU time; `report.html` shows the
heatmaps over the photos. **Raw, uncalibrated scores**: a high one means statistical traces typical
of steganography, never a found message; expect false alarms on recompressed photos. Details,
image build and caveats: [docs/PIXEL-STAGE.md](docs/PIXEL-STAGE.md#test-the-m6-model-on-your-photos-steganalysis-opt-in).

Files are inspected in parallel: `performance.threads` (default: number of CPUs), and
`performance.split_rules = true` also spreads the rules of one file over the threads, for
folders where a few large files take most of the time. Every setting finds the same, in the
same order. `filia bench PATHS [--rounds 3]` times each setting on your files, checks that all
agree, and prints the recommended `[performance]` keys.

### Sandbox (phase 5, optional, after the static scan)

The static checks never run the files. The sandbox (`filia-sandbox`, [docs/SANDBOX.md](docs/SANDBOX.md))
opens files with the real programs (unzip, 7-Zip, bsdtar, unrar, poppler; ffmpeg, ImageMagick,
ExifTool, djpeg, headless browsers for photos, videos, audio and PDFs) and reports what opening
them tried to change, start or connect to: files changed outside the target folder or in the
home folder, links out of it, programs started, network use, crashes, kernel faults (findings
FM-100 … FM-114, rule set `filia-sandbox`). In a scan it is phase 5, after the static scan, on a
selection of the files. Linux only: on macOS and Windows FILia finds duplicates and runs the
static checks, and the sandbox says it needs Linux.

Two back ends, `[sandbox] engine`:

* **`"vm"` (the analysis host; the `analysis` profile's choice):** a fresh, single-use KVM VM per
  program run, QEMU jailed (a uid of its own, systemd scope, bubblewrap, seccomp), an eBPF sensor
  in the guest, the network always on but only into a sink VM, the scratch disk read back from
  outside, and a baseline per program and file type, so only what harmless files never cause
  becomes a finding; with `guests = ["linux", "android"]` also a stock Android phone. No
  container engine, **no Docker** on the analysis host. The scripts that drive the VMs are built
  into `filia`; the guest images are sub-bundles you build online and install offline.
* **`"auto"`, `"podman"`, `"docker"`:** a throw-away container per program run without network,
  with Kata Containers (a VM per run) or gVisor if installed (`runtime`, `allow_shared_kernel`,
  `memory`, `disk`).

```toml
[sandbox]
enabled = true
select = "suspicious"        # or "containers", "in-scope", "all"
min_severity = "medium"      # suspicious: a static finding at least this severe, or one raised by
also_signals = ["*:archive", "container:*", "unpack:*", "pdf:embedded-file", "pdf:uninspected"]
max_time = "8h"              # time budget; files not reached are listed; 0 = no limit
```

`"in-scope"` takes every archive, PDF and media file the inspection reads by content, those whose
static check was incomplete (archive not opened, PDF not fully read) first, then the flagged ones.
`"containers"` takes archives, compressed files and PDFs (by their first bytes), `"all"` every
file. Identical copies and hardlinks are opened once. `engine`, `guests`, `tools`, `timeout`,
`parallel` (and for containers `runtime`, `allow_shared_kernel`, `memory`, `disk`) set up the runs.

Once per analysis host (engine `"vm"`; [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md) has the
prerequisites and every step):

```sh
# online machine, in a clone of FILia: the sub-bundles of the selection (Docker or Podman there)
filia sandbox build --source . --out ~/bundles        # filia-sandbox-vm-V.tar (+ android)
# analysis host, offline
sudo "$(filia sandbox scripts)/vm/setup-analysis-host.sh" --role analysis   # dry run; then --apply
filia sandbox install filia-sandbox-vm-V.tar          # checked, read-only
filia sandbox baseline                                # what each program always does on harmless files
filia sandbox check                                   # host, bundles, baselines, sink: phase 5 ready?
filia sandbox activate                                # Android only, after every reboot
```

With containers: `filia sandbox check` (engine, runtimes, image) and `filia sandbox build` (the
image; the only step that needs the network). If the sandbox cannot run during a scan (no
sub-bundle, no engine, no image, no VM runtime), the static result is still written, it says that
the dynamic check did not run and why (the **Sandbox (phase 5)** card, `sandbox` in the JSON
report), and the exit status is 1.

```sh
filia sandbox open suspicious.zip invoice.rar --fail-on high   # one-off, same [sandbox] settings
filia sandbox run scan.filia --dry-run      # phase 5 on an earlier result: what it would open
filia sandbox run scan.filia                # ... and run it, adding the findings to the result
```

### Watching a scan in the browser: `scan --serve`

```sh
filia scan ~/Pictures -o photos.filia --serve       # or serve.enabled = true in the configuration
```

The terminal shows the progress as always. `--serve` also starts the local web server at the
start of the scan and prints its URL (with the session token, also with `-q`), and opens the
browser (`serve.open = false` not to). The page shows the scan live, updated every second: each
step with its progress, files and bytes, throughput and ETA, the files found and read, the
duplicates once the candidates are compared, the inspection's findings as they are found (most
severe first), and phase 5. When the result file is written, the same page turns into the normal
result view. **After the scan, FILia keeps serving the result until Ctrl+C** (it prints the URL
again); the result file is complete at that point, so stopping it loses nothing. If the scan
fails, it stops with the error, as without `--serve`.

The same rules as `filia serve` apply: loopback only (`serve.bind` must be `127.0.0.1` or `::1`;
use `filia serve --bind` afterwards to show a result elsewhere), a random 256-bit token in the
URL that becomes an `HttpOnly; SameSite=Strict` cookie, the `Host` check and the strict CSP. Nothing
is fetched from the network. `--serve` needs a `.filia` result file (not `.json` or `-`).
`serve.enabled = true` in a file that a timer runs with `--rescan` would keep the timer's job
running until it is stopped: use `--serve` on the command line for runs you watch.

### Configuration file

```sh
filia config init                       # asks 4 questions, writes a short ./filia.toml
filia config init ~/Pictures -o photos.toml          # no questions; --preset analysis|duplicates|inspect|thorough
filia config init --full -o all.toml    # every key, commented, with its default
filia config check photos.toml          # every check that is possible without scanning
filia config show photos.toml           # the effective configuration, and where it comes from
filia scan -c photos.toml               # run it
filia scan                              # uses ./filia.toml when there is one
```

The file is TOML ([docs/filia.example.toml](docs/filia.example.toml) is what `filia config
init --full` writes). It starts with `version = 1`; every other key is optional. The presets
change `[inspect]` and `[sandbox]`: `analysis` (the suggestion, see above) reads every file
identified by content, unpacks archives and runs the sandbox on what is in scope; `duplicates`
is FILia without a file; `inspect` adds the checks of photos, videos, PDFs and archives without
unpacking archives; `thorough` checks every file and unpacks archives.

| Table | Keys (default) |
|---|---|
| `[scan]` | `paths` (`[]`), `exclude` (`[]`), `exclude_from` (`[]`), `ignore_files` (`true`), `follow_symlinks` (`false`), `min_size` (`0`), `prefix_size` (`"50KiB"`) |
| `[output]` | `file` (`"filia-report.filia"`), `keep` (`1`, for `--rescan`), `json_pretty` (`false`) |
| `[inspect]` | `enabled` (`false`), `scope` (`"media"`, `"content"` or `"all"`), `rules` (`[]`), `models` / `models_manifest` (unset: the installed models), `time_limit` (`"5m"`; `0` = none), `open_archives` (`false`), `temp_limit` (`"64GiB"`: temporary disk space per file while unpacking; `0` = none) |
| `[inspect.yara]` | YARA rule sets installed with [`filia models`](#third-party-models-and-yara-rule-sets-optional): `enabled` (`true`), `rulesets` (`[]` = every installed one) |
| `[sandbox]` | phase 5, see [below](#sandbox-phase-5-optional-after-the-static-scan): `enabled` (`false`), `select` (`"suspicious"`, `"containers"`, `"in-scope"` or `"all"`), `min_severity` (`"medium"`), `also_rules` (`[]`), `also_signals` (archives and incomplete checks), `max_time` (`0` = no limit), `engine` (`"auto"`; `"vm"` for the VM sandbox), `runtime` (`"auto"`), `allow_shared_kernel` (`false`), `memory` (`"2g"`), `disk` (`"20GiB"`), `tools` (`[]`), `timeout` (`"5m"`), `parallel` (`0`), `guests` (`["linux"]`), `watermark` (`"off"`), `vm_version` (`""`: the newest installed), `vm_scripts` (`""`: built in) |
| `[serve]` | the live page of `scan --serve`: `enabled` (`false`), `bind` (`"127.0.0.1"`, loopback only), `port` (`0` = any free port), `open` (`true`: open the browser); the single-file check: `check_dir` (`""` = `filia-check` in the system's temporary folder), `check_keep` (`false`), `check_reserve` (`"1GiB"`) |
| `[performance]` | `threads` (`0` = number of CPUs), `split_rules` (`false`) |

Sizes are bytes or `"4KiB"`, `"1M"` (binary units); durations are seconds or `"90s"`, `"5m"`,
`"1h"`. Relative paths are resolved against the file's folder, and `~/` is expanded. The tables
`[inspect.magika]` and `[inspect.model]` are reserved for later add-ons (the Magika model, stage
4): they parse, but anything but their defaults is refused for now.

**Which configuration is used:** `-c FILE`; otherwise `./filia.toml` in the current folder if
there is one (the scan says so on stderr; `--no-config` ignores it); otherwise, for `--update`
and `--rescan`, the configuration stored in the previous result; otherwise the built-in
defaults. On top of that come `--set` overrides, then `PATHS` and `-o`. Lists are replaced, never
merged. An unknown key, a wrong type or a missing folder is an error that names the file, line,
column and key, e.g. `photos.toml:9:1: unknown key `scan.exlude` (did you mean
`scan.exclude`?)`.

Every result stores the fully resolved configuration, its SHA-256 and where it came from.
`filia serve` shows it on the Overview page (**Scan parameters**), together with when the scan
started and finished; `filia config show --from photos.filia > again.toml` reproduces the scan.

### Rescan after changes

```sh
filia scan --update photos.filia -o photos-2.filia   # repeats the stored configuration
filia scan -c photos.toml --rescan                   # rescans output.file in place
```

Unchanged files are not read again. Renamed and moved files are recognized (by inode, or by
size + date + the first 50 KB), and the report lists what is new, modified, moved and
removed; `filia serve` shows it on a **Changes** page. `--rehash` reads everything again.
Without `-c` (and without `./filia.toml`), `--update` repeats the configuration stored in the
previous result: the same folders, excludes and inspection settings. A changed setting is
reported, and inspection results are reused only when the inspection settings are the same.
Results of FILia 0.1 have no stored configuration; for them the folders and excludes are
repeated and everything else comes from the defaults.

`--rescan` uses `output.file` as the previous result (a full scan if it does not exist yet),
takes the lock `<output>.lock` (a second run at the same time stops with "busy"), and replaces
the file in one rename. With `output.keep = N` the previous results are kept as
`<name>.<UTC time>.filia` up to N files in all.
Details: [architecture, section 6.1](docs/ARCHITECTURE.md#61-rescan-after-changes-on-disk--m4).

### Recurring scans

FILia has no scheduler of its own: the operating system's scheduler runs
`filia scan -c FILE --rescan`, and `filia serve FILE.filia` shows the latest result (it opens
the new file by itself after each rescan).

* **systemd** (Linux; the units are in [packaging/systemd](packaging/systemd) and in the Arch
  package):

  ```sh
  filia config init ~/Pictures -o ~/.config/filia/photos.toml   # then set output.file, output.keep
  systemctl --user enable --now filia-scan@photos.timer               # daily; journalctl --user -u filia-scan@photos
  ```

* **cron:** `0 3 * * * filia scan -c ~/.config/filia/photos.toml --rescan -q`
* **launchd** (macOS): a LaunchAgent with `ProgramArguments` `filia scan -c
  /Users/me/.config/filia/photos.toml --rescan -q` and a `StartCalendarInterval`.
* **Task Scheduler** (Windows): `schtasks /Create /SC DAILY /ST 03:00 /TN "FILia photos" /TR
  "C:\Tools\filia.exe scan -c C:\Users\me\photos.toml --rescan -q"`

Details: [section 6.3](docs/ARCHITECTURE.md#63-recurring-scans).

### Excluding files and folders

```toml
[scan]
exclude = ["node_modules", "*.tmp", "Photos/cache"]
exclude_from = ["my-excludes.txt"]
```

or for one run: `filia scan ~/ --set 'scan.exclude=["node_modules", "*.tmp"]'`.
A pattern without `/` matches a name at any depth; with `/` it matches a path relative to
the scan root (`**` spans folders). Excluded folders are not entered. A `.filiaignore` file
at the top of a scan root is applied automatically (`scan.ignore_files = false` to skip it).
Details: [section 6.2](docs/ARCHITECTURE.md#62-excluding-files-and-folders--m4).

## Duplicate files and folders

A side function, on by default (without a configuration file `filia scan` does only this):

* FILia hashes the first 50 KiB of every file with MD5. Files whose prefixes match are
  compared completely, regardless of size.
* Every duplicate is marked as a **full** match (identical) or a **partial** match.
  A partial match is further classified, by full comparison, as a **truncated copy**
  (an exact beginning of a longer file, such as an interrupted download or an older
  log) or a **diverged** version (edited after the prefix).
* For folders that share files, FILia suggests which folder holds the better,
  more complete set, and says why.

```sh
filia scan ~/Pictures /mnt/backup -o photos.filia   # duplicates (read-only)
filia serve photos.filia                            # the result in the browser
```

The web page (dark or light, "neon" look) shows the overview, the duplicate groups and
**Sets**: a folder and every folder that shares files with it as scrollable tile maps,
with the suggestion which folder to keep. Selecting a file lights up all of its copies
(also when a file exists 50 times); a duplicate group opens in the same tile view. For
files that are only partly identical, block tiles show where the versions differ and a
folded hex dump shows the bytes (with `filia serve`).

`filia serve` listens on `127.0.0.1` on a random port and prints a one-time login URL;
`--port`, `--bind` and `--no-open` change that. The page and the export are read-only.

## Changing the UI

The UI lives in `ui/` (Svelte 5, TypeScript, Vite, Tailwind). Its build output
`ui/dist/index.html` is committed and embedded into the binary.

```sh
cd ui && npm ci --ignore-scripts
npm run dev       # http://127.0.0.1:5173; run `filia serve REPORT --port 7777 --no-open`
                  # and open its login URL once first
npm run check     # type check
npm run build     # rebuild dist/index.html, then rebuild the Rust binary
```

## Tests

```sh
cargo test                                   # whole suite, about 5 s
FILIA_FUZZ_SEEDS=500 cargo test --release randomized   # longer randomized run
FILIA_SCALE_FILES=100000 cargo test --release --test scale -- --ignored --nocapture  # throughput
cargo build -p filia-cli && (cd ui && npx playwright test)   # UI tests in a real browser
```

The tests generate realistic file trees in temporary directories
(`crates/filia-testkit`):

* **Content generators:** JPEG/EXIF photos, PDFs (optionally sharing an embedded font
  larger than 50 KiB), MP3, MP4, CSV bank statements, log files, text and binaries.
  All are seeded, so every run is reproducible.
* **Copy operations that people really produce:** exact copies, folder copies,
  partial backups, interrupted downloads (truncated copies), edited documents
  (same size, one byte changed), growing logs (appended data), re-downloads
  such as `setup (1).exe`, hardlinks and symlinks.
* **A generated "home directory"** (`generate_library`) that combines all of the
  above, with known expectations about which folder should be kept.
* **A brute-force oracle** that reads every file completely and compares bytes
  directly (no hashing). It checks full and partial groups, every truncation
  relation, and that each truncated file points to its longest complete version.
  Scan results are checked against it, both on the generated library and on
  randomized trees whose sizes and edit offsets cluster around the 50 KiB
  prefix boundary.

| Test file | What it covers |
|---|---|
| `filia-core/src/*` (unit) | MD5 test vectors, continuing the hash state, folder scoring rules, path heuristics |
| `filia-core/tests/file_matching.rs` | Full and partial matches, truncated vs. edited copies, the exact prefix boundary, I/O behaviour (unique files read only up to the prefix, every candidate read exactly once), hardlinks, symlinks, non-UTF-8 names, overlapping roots, determinism |
| `filia-core/tests/folder_analysis.rs` | Superset, identical, overlap, truncated-copy and edited-copy folders; keep suggestions and their reasons |
| `filia-core/tests/rescan.rs` | Rescan after renames, moves (same volume, by copy), edits (also with the mtime restored), deletions and new copies: equals a fresh scan and the oracle, every change classified, only changed data read; racy timestamps, fallbacks, dropped files, ambiguous moves |
| `filia-core/tests/exclude.rs` | Name and path patterns, `.filiaignore` per root, excluded folders never entered, invalid patterns |
| `filia-core/tests/scale.rs` (opt-in) | Throughput on a large generated tree with planted copies and truncations, then a rescan after 1 % of the files changed |
| `filia-core/tests/generated_library.rs` | The realistic library and randomized trees checked against the oracle |
| `filia-config/src/tests.rs` | Every key and its default, sizes and durations, errors with file, line, column and key, unknown keys with a suggestion or the table they belong in, errors worded for people, `version`, reserved tables, the `[sandbox]` and `[serve]` keys and their checks (engine, runtime, tools, rule patterns, memory, loopback only), the sandbox selection needing the inspection, path resolution, `--set`, precedence, hashes stable across key order and comments (with `[sandbox]`, without `[serve]`), the `config init` presets and the short file of its answers |
| `filia-sandbox/src/vm.rs`, `scripts.rs` (unit) | The VM back end: item classes and the never-removed items (kept equal to `run-one.sh`), result files with and without a baseline, Android results (`android-items.py` on synthetic input, a recorded run), scheduling by RAM, CPUs and one phone at a time, host-check lines; the built-in scripts written read-only and refused when changed |
| `filia-sandbox/tests/vm_fake.rs` | `vm::run_until` against stand-in scripts: one argument per value (a hostile name), the cleared environment, uid slots, both sinks started and stopped, the Android run's environment and exit 3, Android not activated as FM-108 |
| `filia-sandbox/tests/vm.rs` (opt-in, `FILIA_VM_TESTS=1`, KVM) | Real VMs: fsprobe (FM-100, FM-103, FM-112), netprobe (FM-105), a hostile name (TESTING.md CV5) |
| `filia-cli/src/phase5.rs` (unit) | The sandbox selection: suspicious by severity, signals and rules, containers by their first bytes, in-scope (incomplete checks first, by content with `scope = "content"`), all files, identical copies once, earlier sandbox findings ignored; without an engine nothing is opened and the selection is recorded as `not-run`; a runner's findings and rules join the result; files beyond `max_time` are `not-reached`; the sandbox ids are not used by the bundled rules |
| `filia-web/src/live.rs` (unit) | The live state: phases, rates and ETA, findings counted with the most severe kept, the sandbox phase and the end states |
| `filia-store/tests/store.rs` | `.filia` round trip is exact (incl. non-UTF-8 names), paged queries, filters and sorting, read-only access, foreign files rejected |
| `filia-web/tests/web.rs` | Session required, Host header check, security headers and CSP, API answers, scan parameters and times on the Overview (also for results without them), a replaced result file is reopened, export page; the live page of a running scan (`/api/live`, results answered only once written) |
| `filia-cli/tests/cli.rs` | Runs the real binary: `.filia` and JSON reports, `export`, `serve`, `--set`, overwrite protection, error handling; bare `filia`, `scan` without folders, `config init` answered through a pipe (Enter takes the suggestions, asks before replacing) and without questions, `config check/show`, `./filia.toml` discovery and `--no-config`, precedence, `--update` repeating the stored configuration, `config show --from` round trip, `--rescan` with copies, pruning and the lock; phase 5 recorded in JSON and `.filia` results; `scan --serve` (URL with token, the result served until Ctrl+C, refused for JSON and non-loopback addresses) |
| `ui/e2e/live.spec.ts` | `filia scan --serve` in Chromium: a real scan of two large sparse files, watched while the comparison runs (steps, files found, bytes read growing, throughput, ETA), then the page turns into the result with the phase 5 card; the findings and duplicates of a running scan, updated by polling, and the message when the process ends |
| `ui/e2e/sets.spec.ts` | Folder sets in Chromium (server and export): set list, tile maps, selecting a tile lights up every copy and lists its locations, truncated tiles, links from folder pairs |
| `ui/e2e/ui.spec.ts` | Generates a library, scans it, and runs the same checks in Chromium against `filia serve` and the exported HTML: lists match the SQL results, filters, partial-match variants, the folder suggestion, dark mode, the scan parameters (and "not recorded" for an old result), no console errors or CSP violations |

## License

AGPL-3.0-or-later ([LICENSE](LICENSE)): the GNU Affero General Public License, version 3 or (at
your option) any later version. Until 17 Dec 2026 FILia was MIT OR Apache-2.0. The project owner
plans to offer FILia under other terms as well (dual licensing, for example for a hosted
media-analysis service); contributions are therefore accepted only under the
[contributor licence agreement](CLA.md) (a draft that still needs legal review), see
[CONTRIBUTING.md](CONTRIBUTING.md).

Third-party components keep their own licences. A licence never stops us from testing or
integrating a component (project rule, [AGENTS.md](AGENTS.md) rule 11); the ones that are a
problem for a hosted or paid service (non-commercial or unlicensed weights and data, AGPL and GPL
programs in the sandbox image, unRAR, codec patents, the Android prebuilts) are listed in
[docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md).
