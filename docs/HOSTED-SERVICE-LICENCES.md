# Third-party components that are a problem for a hosted or paid service

**Project rule (owner, 23 Dec 2026):** a licence **never blocks testing or integrating** a
component in FILia, FILia-detect or filia-detect-train. Any tool, library, model, weight file
or dataset may be tried, evaluated and wired in. When its licence would be a problem for a
**hosted or paid service** (the owner's plan: dual licensing and a hosted media-analysis
service, [ARCHITECTURE.md section 15](ARCHITECTURE.md#15-licence-dual-licensing-and-the-hosted-service)),
the component is **listed here** with what has to happen before such a service goes live. That
is the only consequence. See [AGENTS.md](../AGENTS.md) rule 11.

Keep this list current: whoever adds, evaluates or plans a component with a licence that is not
plainly permissive adds a row in the same change. The other duties stay as they are: FILia
still never *ships* third-party models, rule sets or tool binaries (AGENTS rule 2, an offline and
supply-chain rule), and the manifests still record every licence.

Columns: **Where** = repository and path or feature (FILia = `bevisalabs/FILia`, detect-train =
`filia-detect-train`). **Status** = in use / evaluated / planned. **Risk** = how hard the
problem is for a hosted or paid service: **high** (the licence forbids commercial use, or there
is no licence at all), **medium** (allowed, but with duties or open legal questions that need
action first), **low** (allowed as long as we keep running it as a separate, unmodified program
and honour the source-offer duty if we ever hand the image to customers).
Licence facts marked *[unverified]* were not checked against the licence text itself;
Arch package licences were read with `pacman -Si` on 23 Dec 2026 (the sandbox image pins the
Arch archive of 16 Dec 2026; the licences did not change in between as far as known).
This is an engineering list, not legal advice: a lawyer should review it before a service
launches.

## 1. Models, weights and data

| Component | Where | Status | Licence | Why it is a problem | Before a hosted or paid service | Risk |
|---|---|---|---|---|---|---|
| Meta Stable Signature extractor `stable-signature-dec-48b` | FILia `crates/filia-models/models.toml`; sandbox `watermark` tool | in use (bundle entry) | CC-BY-NC-4.0 ([LICENSE](https://raw.githubusercontent.com/facebookresearch/stable_signature/c91217c06e953a4eaf270ef9de4a3939bcea3366/LICENSE)) | non-commercial only | drop the entry from the service's manifest, or get a commercial licence from Meta | high |
| Watermark Anything `wam_coco.pth` | FILia docs/SANDBOX.md, research "Safe pixel decoding …" | evaluated, not in the manifest | CC-BY-NC-4.0 (the MIT `wam_mit.pth` is the alternative) | non-commercial only | use `wam_mit.pth` | high |
| Microsoft InvisMark checkpoint | same | evaluated, not in the manifest (no direct download) | **no licence stated** for the weights (code MIT) | no permission at all for the weights | ask Microsoft, or leave out | high |
| RivaGAN ONNX files inside the `invisible-watermark` 0.2.0 wheel | FILia `models.toml` entry `invisible-watermark-0.2.0` (the wheel is installed whole) | bundled in the wheel, **never used** | no licence stated for these files *[unverified upstream RivaGAN licence]* | unlicensed files are present in what the user installs | keep them unused, or strip them from the service's image | medium |
| SilentCipher (Sony) weights | audio proposal `reports/Hidden audio signatures static checks.md` (B2) | planned | code MIT; weights licence *[unverified]* | weights may be non-commercial or unlicensed | check the weights' licence; drop if non-commercial | high until checked |
| Timbre (audio watermark) | audio proposal (B2) | planned, optional | GPL-3.0 | copyleft code (Python, would be imported, not a separate program) | run as a separate program in the sandbox guest only, or leave out | medium |
| M6 starting weights: timm `efficientnet_b0` ImageNet-1k pretrained (`--pretrained`, the default) | detect-train `train/m6_jpeg_stego.py`; FILia PR #36 (M6 as a local bundle entry) | in use | timm weights Apache-2.0 *[unverified for this tag]*; trained on **ImageNet-1k, whose terms allow non-commercial research only** | whether weights derived from ImageNet-pretrained weights inherit the ImageNet terms is legally unsettled | train the service's M6 from scratch (`--no-pretrained`) and compare, or get a legal opinion | medium |
| Models trained on ALASKA2, BOSSbase, BOWS2, IStego100K ("full builds") | detect-train docs/PLAN.md, `FDT_EVAL_ONLY_FAMILIES`, manifests with `ship_ok = false` | planned (allowed for training and testing) | non-commercial or no licence (per dataset) *[ALASKA2 Kaggle rules unread]* | data terms forbid or do not grant commercial use | use only `ship_ok = true` builds in the service, or license the data | high |
| ESC-50 (clean audio) | audio proposal, test corpus | planned | CC BY-NC (version *[unverified]*) | non-commercial | evaluation only for the service; no weights trained on it in the service | high |
| Evaluation corpus sources off by default: corkami-pocs, corkami-collisions, cve-2023-4863-poc, mei-fuzz, mei-camera, exif-samples, pdfjs-testpdfs, govdocs1-000, VISION | detect-train `corpus/sources.toml`, docs/EVALUATION.md | in use for local evaluation (`--include`) | no licence / custom statements / CC-BY-SA-4.0 / per-file unknown (see EVALUATION.md "Sources and licences") | no licence, or ShareAlike, for redistribution and for weights trained on them | never re-host the files; train the service's models only on sources with a licence that allows it | medium |
| Third-party YARA rule sets: Neo23x0 signature-base, Yara-Rules/rules | detect-train docs/EVALUATION.md (YARA) | evaluated candidates | DRL-1.1 *[unverified terms for a service]*; GPL-2.0 | DRL has attribution and use conditions; GPL rule text in a service's rule store | read DRL-1.1 for service use; GPL rule sets as user-supplied bundle entries only | medium |
| Local LLM candidates with community licences (Llama, Gemma) | detect-train docs/PLAN.md "Optional: local LLM" | idea | Llama / Gemma community licences | use restrictions and acceptable-use policies | pick an Apache-2.0 model (Qwen, Granite) for the service | medium |

## 2. Sandbox guest images (built by the user from distribution packages)

The image recipes are `crates/filia-sandbox/vm/Dockerfile` (Linux guest, Arch Linux archive),
`crates/filia-sandbox/src/image/Dockerfile` (container image, Ubuntu 24.04) and
`crates/filia-sandbox/vm/Dockerfile.sink`. All programs run as **separate programs** inside a
single-use guest; FILia does not link them. For a service we run ourselves, GPL and LGPL
programs run unmodified are fine; duties start when we **distribute** an image (source offer,
licence texts) or **modify** an AGPL program that users reach over the network.

| Component | Where | Status | Licence | Why it is a problem | Before a hosted or paid service | Risk |
|---|---|---|---|---|---|---|
| unrar (RARLAB unRAR) | both image recipes (`unrar`; RAR members) | in use | LicenseRef-UnRAR (freeware, non-free) | non-free: may not be used to re-create the RAR compressor; cannot be relicensed; Arch/Ubuntu ship it as non-free | keep it as a separate program in the guest (allowed); do not ship it in our own downloads | medium |
| 7-Zip (`7zip`, `7z`) | both image recipes | in use | LGPL-2.1-or-later AND LicenseRef-UnRAR AND BSD-3/2-Clause | its RAR code carries the unRAR restriction | as unrar | low |
| mupdf-tools (`mutool`) | Linux guest image | in use | AGPL-3.0-or-later (commercial licence from Artifex) | AGPL: network-use clause if we modify it | run unmodified as a separate program, or buy the Artifex licence | medium |
| Ghostscript | docs/SANDBOX.md "Still open" | planned | AGPL-3.0-or-later (commercial licence from Artifex) | as mupdf | as mupdf | medium |
| ffmpeg, ffmpegthumbnailer, x264, x265 | Linux guest image; pixel stage (video frames) | in use | ffmpeg (Arch build) GPL-3.0-only; ffmpegthumbnailer GPL-2.0-or-later; x264 GPL-2.0-only; x265 GPL-2.0-or-later | GPL; plus **codec patents** (below) | separate programs, unmodified; source offer if images are distributed | low |
| Codec patents: H.264, HEVC (libde265, x265, ffmpeg), AAC, and others decoded by ffmpeg, GStreamer (`gst-libav`, `gst-plugins-bad`), VLC, libheif | Linux guest image, Android guest | in use | patent pools (Via LA, Access Advance and others) *[unverified which apply to decoding in a service]* | a paid service that decodes these formats may need patent licences, whatever the software licence | legal check of the patent situation for the service's countries | medium |
| poppler (`pdftotext`, `pdfdetach`) | both image recipes | in use | GPL-2.0-only, GPL-3.0-or-later, LGPL, MIT | GPL | separate program, unmodified | low |
| VLC (`vlc-cli`, `vlc-plugins-all`) | Linux guest image | in use | GPL-2.0-or-later, LGPL-2.1-or-later | GPL | separate program | low |
| ExifTool (`perl-image-exiftool`) | Linux guest image; cited in docs/PLATFORM-MARKERS.md | in use | Artistic-1.0-Perl OR GPL-3.0-or-later | GPL option; documentation text is cited, not copied | separate program | low |
| exiv2, gwenview, ffmpegthumbnailer | Linux guest image | in use | GPL-2.0-or-later | GPL | separate programs | low |
| qt6-imageformats | Linux guest image | in use | GPL-3.0-only, LGPL-3.0-only, Qt commercial | GPL/LGPL | separate program (part of the viewers) | low |
| LGPL libraries: libheif, libde265 (LGPL-3.0-or-later), kimageformats, libraw (LGPL-2.1/CDDL-1.0), gdk-pixbuf2, webp-pixbuf-loader, GStreamer plug-ins, strace | Linux guest image | in use | LGPL (and CDDL) | weak copyleft | used by separate programs; nothing to do unless we modify and distribute them | low |
| ClamAV | optional external engine (`--engine clamav=…`), docs/ANOMALY-SCANNING.md | optional | GPL-2.0 | GPL | separate program | low |
| Linux kernel of the guests | both guest images | in use | GPL-2.0-only | GPL | source offer if images are distributed | low |
| Windows guests (later) and CAPEv2 | docs/ARCHITECTURE.md section 0, docs/SANDBOX.md | planned | Microsoft licence (image from the user); CAPEv2 GPL-3.0 | a service needs Windows licences that allow hosting (SPLA or equivalent) *[unverified which]*; CAPEv2 GPL | buy the right Windows licences; run CAPE as a separate program | medium |

## 3. Android guest

| Component | Where | Status | Licence | Why it is a problem | Before a hosted or paid service | Risk |
|---|---|---|---|---|---|---|
| AOSP Cuttlefish prebuilts from ci.android.com (build 17174557, `aosp_cf_x86_64_only_phone-userdebug`) | FILia `crates/filia-sandbox/android-spike/PREBUILT-MANIFEST`, `fetch.sh` | in use (spike and Android sub-bundle) | AOSP: Apache-2.0 plus GPL kernel and others (notices in `system/etc/NOTICE.xml.gz`); **no terms shown** for the ci.android.com download *[unverified]* | unclear download terms; GPL parts | build the image from AOSP source for the service, or clarify the ci.android.com terms | medium |
| cuttlefish-base / cuttlefish-user 1.60.2 debs | android-spike `runner/` | in use | Apache-2.0 | – (listed for completeness) | – | low |
| `android.jar` from Ubuntu's `android-sdk-platform-23`, `dx` | android-spike `helper/build-helper.sh` | in use (build time only) | Apache-2.0 (Debian build from AOSP source) | – | – | low |

## 4. Tools used to make test data and to evaluate (filia-detect-train)

These run only at data-preparation time in a locked-down container
(`tools/stego-gen/`, versions in `tools/stego-gen/versions.tsv`). They become a problem for a
service only if the service runs them (for example the default-key extraction of
detect-train PR #21, or stegseek in the sandbox).

| Component | Where | Status | Licence | Why it is a problem | Before a hosted or paid service | Risk |
|---|---|---|---|---|---|---|
| Steghide 0.5.1 (Debian 0.5.1-15) | detect-train `tools/stego-gen`; `eval/extract` (`steghide extract -p ""` for the content of empty-passphrase files, docs/STEGO-EXTRACTION.md); planned for FILia's sandbox VM (default-key attempts) | in use | GPL-2.0-or-later | GPL if linked into a service component | separate program in the guest, unmodified; source offer if images are distributed | low |
| F5 (Westfeld, `matthewgao/F5-steganography` @ d08b5f8) | detect-train `tools/stego-gen`; `eval/extract` (extraction with the default password `abc123`); planned for FILia's sandbox VM | in use | GPL-2.0 (+ IJG / James R. Weeks encoder terms *[unverified]*) | GPL, extra encoder terms | as Steghide | low |
| JPHide/JPSeek 0.3 (`h3xx/jphs` @ 33a11e1) | detect-train `tools/stego-gen` (no default key, so not used for extraction) | in use | GPL-3.0 | GPL | as Steghide | low |
| OutGuess 0.4 | detect-train `tools/stego-gen`; `eval/extract` (extraction with the built-in "Default key"); planned for FILia's sandbox VM | in use | BSD-4-Clause (advertising clause) | advertising clause | attribution in advertising material, or own implementation | low |
| stegseek | audio proposal (B2: steghide in WAV/AU), JPEG research report R6, detect-train docs/STEGO-EXTRACTION.md (comparison and second Steghide oracle for the seed search) | planned, optional sandbox tool | GPL-2.0 | GPL | separate program in the guest | low |
| MP3Stego 1.1.19 | audio proposal, test-data generator | planned | **no licence file**; ISO dist10 reference code | no permission granted | test data only; never in a service | high (only if used in a service) |
| SilentEye 0.4.1 | audio proposal, generator | planned | GPL-3.0 | GPL | test data only | low |
| SoniControl | audio proposal (method reference) | not used (method only) | GPL-3.0 plus the proprietary Superpowered SDK | proprietary dependency | not used | – |
| tf_audio_steganalysis, bolin-chen CNN, stego-toolkit | audio proposal (research reference) | not used | GPL-3.0 / none | GPL or no licence | not used | – |

## 5. Permissive components, for completeness

No action needed beyond the usual notices (planned `THIRD-PARTY-NOTICES`, ROADMAP "Licence
follow-ups"): all Rust crates of the workspace (checked 17 Dec 2026, ARCHITECTURE section 15:
MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, BSL-1.0, CC0, Unlicense, 0BSD, bzip2-1.0.6,
CDLA-Permissive-2.0); the UI's npm packages and Svelte (MIT); Adobe TrustMark decoders (MIT,
code and weights); invisible-watermark (MIT); Meta Video Seal, PixelSeal, ChunkySeal, AudioSeal
(MIT, code and weights); `wam_mit.pth` (MIT); WavMark (MIT); IDEAW (Apache-2.0); Aletheia (MIT);
conseal and jpeglib (MPL-2.0, file-level copyleft: fine unless we modify their files); sealwatch
and symphonia, symphonia-opus (MPL-2.0; `crates/filia-audio`, sandbox only); jsteg (MIT); the sandbox's Python stack (torch BSD-3-Clause,
onnxruntime MIT, OpenCV Apache-2.0, numpy, Pillow, PyWavelets); training stack (timm code
Apache-2.0, lightgbm MIT, scikit-learn BSD, boto3 Apache-2.0); libarchive, libjpeg-turbo, libjxl,
Chromium (BSD), Firefox (MPL-2.0), ImageMagick (ImageMagick licence), libavif; Open Images
photos (CC BY 2.0, **attribution required**: the model cards and the M6 bundle `LICENCE.txt`
carry it); LibriSpeech, MUSAN, VCTK (CC BY 4.0, attribution); ReversingLabs YARA rules (MIT).
Our own platform-marker catalogue is CC BY-SA 4.0 (docs/PLATFORM-MARKERS.md section 9); the
owner holds the rights, so it is no problem for the owner's own service.
