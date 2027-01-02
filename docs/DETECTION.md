# FILia – What FILia detects, and what it does not see yet

The layers in detail, with rule counts and finding ids, and the known blind spots. The short
version is in the [README](../README.md). How to run each layer: [USAGE.md](USAGE.md).

## Layers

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
| **Watermark decoders** (optional bundle) | sandbox VM, in a scan with `[sandbox] analyses` | open decoders you bundle yourself (TrustMark, invisible-watermark, Video Seal, Stable Signature) on the selected photos and videos: a mark whose check passed is FM-115 (info), with the scheme and payload bits |
| **Steganalysis model M6** (opt-in, experimental) | sandbox VM, in a scan with `[sandbox] analyses` | FILia's own JPEG model as a local bundle entry on the selected JPEGs: FM-116, at most low, "experimental, uncalibrated", with S_spread, S_local, the method guess and the heatmap kept in the result (also by hand: `stego-batch.sh`) |
| **Audio sample analysis** (prototype) | sandbox VM, in a scan with `[sandbox] analyses` | `filia-audio-analyze` (crate `filia-audio`, built into the VM image) decodes the selected audio files and every audio stream of the selected videos: a DeepSound-format payload, LSB embedding, echo hiding (FM-117), near-ultrasonic beacons and infrasound (FM-118, privacy); thresholds provisional |

Details per layer: [ANOMALY-SCANNING.md](ANOMALY-SCANNING.md) (static checks; audio in
[section 10](ANOMALY-SCANNING.md#10-audio-static-checks-02)), [SANDBOX.md](SANDBOX.md)
and [ANALYSIS-HOST.md](ANALYSIS-HOST.md) (sandbox), [PIXEL-STAGE.md](PIXEL-STAGE.md)
(watermarks, steganalysis, decoded pixels and samples).

`filia scan FILE` runs one file through every layer a scan runs (all but the three started by
hand) and shows one row per engine, comparable to an online multi-scanner but entirely on your
machine. As a side function FILia also finds
[duplicate files and folders](USAGE.md#duplicate-files-and-folders).

Runs on Linux, macOS and Windows; the sandbox needs Linux. Built for scans of about 300k files /
1 TB at full read speed.

## Status

**Status: early and experimental: expect rough edges.** Solid: the name and structure checks,
PDF and archive findings, YARA, the result file and its web page (CI-tested on Linux and Windows,
macOS on demand). New in 0.2, thresholds provisional: the static audio checks. Prototype: the VM
sandbox (tested on one nested-KVM development host). Experimental: the Android guest
(integrated; run end to end once, on a nested x86-64-v3 test host), the analyses in the VM
(watermark decoders, the M6 steganalysis model, the audio analysis: part of a scan when the setup
selects them, `[sandbox] analyses`; the `analysis` profile takes every one that is installed). Every level below is identification
only: FILia changes none of your files and sends nothing anywhere.

## Further reading

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design and the key decisions,
[ANOMALY-SCANNING.md](ANOMALY-SCANNING.md) for the checks,
[SANDBOX.md](SANDBOX.md) and [ANALYSIS-HOST.md](ANALYSIS-HOST.md) for the
sandbox and the analysis machine, [TESTING.md](../TESTING.md) for every test,
[ROADMAP.md](ROADMAP.md) for the open points, [research/](research/) for the
background research, and [AGENTS.md](../AGENTS.md) for AI agents. These cover the two sister
repositories as well: [FILia-detect](https://github.com/bevisalabs/FILia-detect) (the detection
rules) and [filia-detect-train](https://github.com/bevisalabs/filia-detect-train) (models and
evaluation).

## What FILia does not see yet

Where the blind spots are, whether closing them needs a model of our own, and how hard that is.
**Effort:** easy = weeks, data available · medium = data must be generated or the false-alarm
target is hard · hard = little usable data, research territory. Every model must reach 1 false
alarm in 10,000 clean files on real data before it ships (AGENTS rule 3). Background:
[JPEG](research/JPEG%20steganography%20techniques%20detection%20and%20test%20data.md) and
[video](research/Video%20steganography%20techniques%20detection%20and%20test%20data.md)
steganography research, model plan in filia-detect-train `docs/PLAN.md` (M1–M8).

**Hidden data and file tricks**

| Media | Threat | Today | Blind spot | Own model? | Effort |
|---|---|---|---|---|---|
| All | data after the end, polyglots, wrong type (`.mp4` that is a script or APK) | ✅ rules | new formats need rules | no, rules are exact | easy |
| Images | script or Base64 in metadata (EXIF, XMP, PNG text, comments) | ✅ rules for clear markers | encoded or disguised payloads | **M4** metadata text | easy |
| JPEG | academic steganography (J-UNIWARD, UERD, nsF5, J-MiPOD) | ⏳ **M6** v2 as an opt-in analysis of a scan (`[sandbox] analyses`): raw, uncalibrated scores and a heatmap, at most a low finding (FM-116) | real photos: double compression, other qualities, platform images (false alarms) | **M6 v2** with double-compressed covers, quality 60–98, more methods | **hard** |
| JPEG | real tools (Steghide, OutGuess, F5, JSteg, JPHide) | ⏳ prototype in filia-detect-train (`eval/extract`, [STEGO-EXTRACTION.md](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/STEGO-EXTRACTION.md)): jsteg extracted, Steghide header always and content without a passphrase, OutGuess/F5 with their default keys, F5 encoder fingerprint; not in FILia yet | the port into FILia (host part in Rust, default-key attempts with the tools in the sandbox); JPHide (no default key, nothing without the passphrase); FILia guesses no passwords | no: format logic and the tools themselves; M6 classes for the statistics | medium |
| PNG, BMP, TIFF | LSB hiding | ❌ | everything | **M5** statistics + trees | easy |
| PNG, BMP, TIFF | adaptive pixel-domain stego (HILL, S-UNIWARD, WOW) | ❌ | everything | pixel-domain CNN like M6 | hard |
| GIF | palette and frame hiding | structure only | palette and frame tricks | small model or statistics | medium |
| WebP, HEIC, AVIF, JPEG XL | steganography | ❌ | everything | not yet: hardly any tools or research | hard, low relevance |
| Video | container hiding: unreferenced `mdat` areas, extra tracks or boxes, MKV attachments, reserved fields | partly (data after end, unknown boxes) | sample-table coverage, size accounting, attachments, walking NAL units | no: rules; **M7** for borderline cases | easy–medium |
| Video | steganography in the video stream (motion vectors, prediction modes, coefficients) | ❌ | everything | **deliberately not built**: full decode, fragile, no benchmark | – |
| Audio | hiding in the file structure: Base64 or noise in place of samples, DeepSound, LSB-only bit planes, filler, extra chunks or streams, data between frames, MP3 header bits | ✅ static rules FM-140…148, 153, 154 (0.2; thresholds provisional) | calibration on 30,000 clean files; MP3 ancillary data and LAME tag (FM-149/150), codec configurations (FM-151/152), Matroska audio, AMR/CAF/APE/AU/ASF walks | no, rules | easy |
| Audio, video soundtracks | hiding in the samples: LSB in decoded audio, steghide in WAV/AU, MP3Stego, echo hiding, ultrasonic beacons (17.5–22 kHz), infrasound | ⏳ `filia-audio-analyze` (LSB statistics, beacons, infrasound, echo, DeepSound) in the VM image, run by a scan with `[sandbox] analyses` on audio files and on every audio stream of a video (ffmpeg takes them out in the VM; FM-117, FM-118) | false-alarm rates on music and lossy codecs, MP3Stego, steghide (stegseek in the sandbox) | LSB → M5; beacons → a signal rule; MP3 → targeted statistics | easy to medium |
| All | invisible AI and platform watermarks (SynthID, Meta, TikTok) | ❌ | not detectable offline | **not feasible**: proprietary detectors, no data | – |
| Images, video, audio | invisible watermarks with an open decoder (Stable Diffusion DWT-DCT, Adobe TrustMark, Meta Video Seal / PixelSeal / AudioSeal) and per-recipient marks | ⏳ TrustMark, invisible-watermark, Video Seal and Stable Signature run in the sandbox VM in a scan with `[sandbox] analyses` (FM-115; [pixel stage](PIXEL-STAGE.md)) | PixelSeal, AudioSeal, per-recipient marks | no: existing decoders first (quick start), own watermark-presence model later | medium |
| All | platform markers (Facebook `FBMD`, TikTok `vid:`, C2PA, messenger file names): 149 in the [catalogue](PLATFORM-MARKERS.md), privacy first | metadata is read | not shown yet: FILia emits no field-level signals (catalogue section 7) | no, rules on the catalogue data | easy |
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
rate; `filia dev features` (exporting FILia's signals for training) is needed before M3, M7 and M8;
M6 starts from ImageNet-pretrained weights, which is listed as an open point for a hosted service
in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md).

**Order:** close the cheap blind spots with rules first (calibrate the audio thresholds, video
container checks, the F5 signature, platform markers, archive structure), then the easy models (M1, M2, M4, M5), then
M6 v2 together with the clean corpus, then M3/M7/M8. Not planned: stego in the video stream,
AI watermarks, AI-generated-content detection.
