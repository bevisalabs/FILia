# FILia – Pixel stage: safe decoding and invisible watermarks

State: 21 Dec 2026. Status: the target design is **planned**; built so far: the watermark quick
start (SANDBOX.md) and FILia's own M6 steganalysis model as an opt-in sandbox tool (below).
Binding decisions: [ARCHITECTURE.md](ARCHITECTURE.md) section 0.2 (rows "Pixel stage …",
"Watermark findings", "Non-commercial and unclear weights", "Vulnerable test image"). Full
background, licences and sources: the research report
[Safe pixel decoding and watermark detection plan](research/Safe%20pixel%20decoding%20and%20watermark%20detection%20plan.md)
(its "Decisions after review" box overrides it where they differ).

## What the stage is for

The static checks read structure and metadata; they never decode pixels. Some things live only in
the decoded content: **invisible watermarks** (AI generators, provenance tools, platforms, possibly
per-recipient marks), pixel- and coefficient-domain steganography (FILia's own models M5 and M6), and
signals in **audio** samples (AudioSeal, beacons in video soundtracks). The main interest is the same
as for platform markers ([PLATFORM-MARKERS.md](PLATFORM-MARKERS.md)): whether a file carries
private information about its **sender** or about the **account that downloaded or received it**.

Decoding a hostile file is exactly what an attacker wants a program to do. So decoding happens only
inside the sandbox ([SANDBOX.md](SANDBOX.md), [ANALYSIS-HOST.md](ANALYSIS-HOST.md)).

## Start small: phase Q (quick start)

The owner (18 Dec 2026): *"we are trying to achieve too much at once"*. The full design below stays
the target, but the first step is to get something running with tools that already exist.

- **Existing third-party tools and models, used as they are**, including **non-commercial and
  unlicensed** ones: the owner accepts these for the investigation setup. Examples: watermark
  decoders (invisible-watermark DWT-DCT, Adobe TrustMark, Meta Video Seal / PixelSeal / AudioSeal,
  Watermark Anything, Stable Signature, InvisMark), steganalysis models (for example Aletheia),
  provenance tools (c2patool).
- **`filia bundle prepare` (formerly `filia models bundle`) takes the types the setup selects** (watermark decoders,
  steganalysis models, provenance tools, …) and shows **each item's licence class**:
  *permissive*, *non-commercial* or *unlicensed*. The user accepts each licence; nothing is shipped
  with FILia (AGENTS rule 2), and non-commercial or unlicensed entries are marked in the manifest and
  never used by a paid or hosted service.
- **The selected tools run in the existing single-use sandbox VM** on the decoded file. For now
  decoding and analysis happen **in one guest**; the tools see the hostile file's decoded pixels in
  the same VM. That is accepted for the start, because the VM is single-use, has no route out and a
  quiet result never lowers a finding.
- Output: one line per tool and file (ran / failed / timed out, detected or not, payload bits),
  shown as information, or as a privacy finding when a decoded payload can identify a person
  (severity rule below).
- Tool code comes into the image through the user-run `filia bundle prepare`, pinned by version and
  SHA-256 (AGENTS rule 2).

## Test the M6 model on your photos (steganalysis, opt-in)

FILia's **own** JPEG steganalysis model (M6, trained in filia-detect-train) runs as the sandbox
tool `steganalysis` (`vm/stego-detect`), owner 21 Dec 2026: *"prepare FILia to use this model in a
bundle … so I can run a test on real data"*. It is **off by default**: it runs only when you ask
for it, in a scan (`[sandbox] analyses = ["steganalysis"]`, or `["auto"]` of the `analysis`
profile with the model installed; owner, 26 Dec 2026) or by hand with that tool or
`stego-batch.sh`, never as part of a `watermark` run. In a scan each selected JPEG becomes finding
FM-116 (low if S_local > 0, else info) with the raw scores, method guess and heatmap as evidence
in the result, for later calibration. It is
**experimental and uncalibrated**: the report shows raw scores and never a verdict; a finding made
from it is at most `low` (ARCHITECTURE 0.2), and the wording is *statistical traces typical of
steganography*, never "hidden message found".

**1. The model as a local bundle entry.** Copy [models/m6/](../models/m6/) (a manifest template and
the licence text) to a folder of your own, put the exported `model.onnx` next to it (and, if you
have it, the model card: see the comment in the manifest), then:

```sh
filia bundle fill manifest.toml                     # sha256 and bytes of model.onnx into the manifest
filia bundle prepare --skip-sandbox --manifest manifest.toml --types steganalysis --out m6
filia bundle install m6/filia-bundle-V.tar          # analysis host, offline (the entry travels in the bundle)
filia bundle list --manifest manifest.toml          # m6-v2  steganalysis … installed
```

`url = "file:model.onnx"` is a path relative to the manifest (no `..`, no absolute path). Such an
entry needs no network, also in a FILia built without the download client; it is checked by
SHA-256 and size and its licence is shown and accepted exactly like a download's. A different
`model.onnx` (a later epoch) is refused until you run `filia bundle fill` again. (`[bundle] manifests` and `[bundle] models` in
the setup put it into every `filia bundle prepare` without these flags.)

**2. The image.** The tool is part of the Linux sub-bundle's Python runtime (`[sandbox] watermark =
"onnx"` or `"full"`; it adds jpeglib 1.0.2, 78 MiB, pinned by SHA-256). An image built before
21 Dec 2026 has no `steganalysis` line in its MANIFEST and `run-one.sh` refuses the tool: build
the Linux sub-bundle again (`crates/filia-sandbox/bundle.sh --guests linux --watermark onnx …`, or
`WM_TORCH=0 crates/filia-sandbox/vm/bundle-image.sh VERSION OUTDIR` and `install-image.sh`).

**3. One photo, or a folder.**

```sh
S="$(filia bundle scripts)/vm"                               # the scripts this filia carries
VERSION=<v> CPUS=4 UIDSLOT=2000 "$S/run-one.sh" photo.jpg steganalysis jpg
VERSION=<v> CPUS=2 JOBS=2 UIDSLOT=2000 "$S/stego-batch.sh" ~/Pictures/test /tmp/m6-out
```

Each file runs in a fresh single-use VM (no network but the sink, the models disk read-only, the
eBPF sensor on, as for the watermark tool). The scripts are the ones built into `filia`
(`filia bundle scripts`, checked byte for byte before use; from a clone,
`crates/filia-sandbox/vm/` works the same). `UIDSLOT=2000` runs QEMU as a host uid of its own;
`stego-batch.sh` takes the slots 2000 … 2000+JOBS−1, one per running VM, held by a lock, so
parallel runs never share a uid (the range 2000–2999 is kept for it, ANALYSIS-HOST section 6.2). `stego-batch.sh` takes every regular file below the
folder (JPEGs by their first bytes; others are listed as `not-jpeg`), and writes into the output
folder `summary.csv` and `summary.json` (path, size, status, size in pixels, QF estimate, tiles,
skipped tiles, S_spread, S_local, max p_stego, method guess, payload bin, CPU and wall time;
**highest S_local first**), `report.html` (the table and a heatmap over each photo, offline, no
script) and `runs/N.log` (each run's full report). `MODE=container` runs the same script in a
container of the image instead (`--network=none`, read-only, no capabilities): faster to start,
for development and your own known photos only, never for hostile files.

**What it computes.** The model input is exactly the training input: the quantised luminance DCT
coefficients as libjpeg reads them (jpeglib, the library and block layout of the training shards)
times the luminance quantisation table, float32, in tiles of 32 × 32 whole blocks (256 × 256 px);
the inverse DCT without rounding or clipping is inside the ONNX graph
(`tests/stego/`: the tensors of six generated JPEGs equal the training code's bit for bit). Colour
photos use their luminance channel; partial blocks at the right and bottom edge are left out.

* **Tiles**: a grid plus three passes shifted by 16 blocks (128 px) in x, in y and in both; the
  last row and column of each pass are anchored at the far edge. Tiles with fewer than 256 non-zero
  AC coefficients (sky, flat colour) are skipped, as in training (`MIN_NZAC`). A photo under
  256 × 256 is `too-small`; one with no textured tile is `no-tiles`.
* **S_spread** = mean logit of p_stego over all scored tiles (a message spread over the photo);
  **S_local** = mean of the three highest tile logits among tiles that share no block (a message
  in one region). Logit 0 is p_stego 0.5.
* **Method guess**: the stego class (J-UNIWARD, UERD, nsF5) with the highest mean probability over
  the tiles; **payload bin** (small / medium / large, only for a model with the `payload_bpnzac`
  output): the estimate of the S_local tiles, rough.
* **Heatmap**: per 128-px cell the mean logit of the tiles covering it; in the text report one
  character per cell (`.` < 0.1 … `#` ≥ 0.9 p_stego, blank where nothing was scored).
* **QF estimate**: the IJG quality whose standard table equals the luminance table ("approx." for
  cameras and editors with tables of their own). CPU and wall time per file.

**Read the results with care.**

* Trained on **simulated** J-UNIWARD, UERD and nsF5 in Open Images photos (CC BY 2.0) at QF 60–98,
  single and double compressed. Real tools (Steghide, OutGuess, F5 implementations, JSteg) and
  other embedding schemes were never seen; LSB in PNG is M5's field, not this model's.
* **Uncalibrated**: no false-alarm rate on real photos is known yet. Expect false alarms, most on
  photos that a platform or an editor recompressed, resized or sharpened, on very high qualities
  (QF ≥ 98) and on unusual quantisation tables. Compare a photo with others from the same camera
  and the same path (same QF, same platform) rather than with a fixed number.
* A platform that recompresses (most messengers and social networks for photos sent as photos)
  destroys a coefficient-domain message; traces survive only where the JPEG bytes are delivered as
  they are (files sent as documents, mail attachments, cloud links, original downloads).
* Time: about 0.85 CPU-seconds per tile on the test host (Xeon E5-2630, no AVX2): a 12-MP photo has
  about 600 tiles, so 8–9 CPU-minutes, hence `CPUS` and a time limit of 1800 s for this tool; a
  current CPU with AVX2/AVX-512 is several times faster.

## In a scan: watermark, steganalysis and audio (26 Dec 2026)

`[sandbox] analyses` (engine `"vm"`) runs the quick start's tools as part of `filia scan` and
`filia scan FILE`, each in its own single-use VM on the selected files it reads: `watermark` on
photos and videos (FM-115, info: presence is neutral information; scheme, rating and payload bits
in the detail), `steganalysis` on JPEGs (FM-116, at most low), `audio` on audio files and on
**every audio stream of a video** (MP4/MOV/3GP, Matroska/WebM, AVI, MPEG-TS, FLV, WMV/ASF, Ogg
video: `vm/audio-one` lists the streams with ffprobe in the VM, takes each out with ffmpeg as WAV
— the samples copied when they are PCM, lossless codecs decoded at 24 bit, lossy ones at 16 bit
with the LSB statistics left out — at most 600 s each, and analyses it with its index, codec,
language and handler; owner, 26 Dec 2026; the
`filia-audio-analyze` binary, built into the image by the recipe's build stage: FM-117 hidden data,
FM-118 tracking signals). Their reports pass the parser jail and are checked again in Rust;
`"auto"` takes every analysis the installed image and models can run. A video without audio is
said in the run ("no audio stream"), not a finding; a stream ffmpeg cannot take out is a note, and
an ffmpeg crash the sandbox's own crash finding. The spectrogram of each file or stream leaves the VM as raw
levels only (`--levels`: `FSPG`, width, height, one byte per pixel; run-one.sh takes nothing else
from the results tar; the analyser's JSON names the levels file, so the host knows which stream
each picture shows and its sample rate); the host draws the PNG (indexed, 256 colours) and the
`.filia` result keeps it in its `artifacts` table (schema 6, ARCHITECTURE section 6; a JSON
result next to it, `r.json.d/`). The web page and the HTML export show it with the stream's
label, time and frequency axes (0 to Nyquist) and the 17.5–22 kHz beacon band. Still open:
calibrated thresholds.

## The target design (as decided)

```
file (hostile bytes)
  ▼
DECODE GUEST  single use; filia-decode, one process per file, seccomp, rlimits, eBPF sensor
  │  FRAW stream (raw pixels, JPEG coefficients or audio samples)
  ▼
HOST  minimal safe-Rust FRAW parser in a confined process; cross-checks with the static scan
  │  validated FRAW            └──► optional: clean copy, kept FRAW (opt-in), pixel diff
  ▼
ANALYSIS GUEST  single use; own image, no viewers, no network card; read-only models disk
  │  fixed-size verdict records
  ▼
HOST  verdict parser → facts and findings (never lower anything) → result file
```

- **Two single-use guests.** A decoder exploit in the decode guest can then only choose pixels; it
  can never forge a verdict. Cost: about 1–1.5 s of extra boot per file (estimate).
- **FRAW** is the only format that crosses back from the decode guest: a 96-byte header, fixed chunk
  headers, at most 64 MiB per chunk, no strings, no compression, no offsets, SHA-256 trailer. There is
  no total size cap (AGENTS rule 4); guards on time, memory and disk stop a stream and are findings.
- **Verdict records** come only from the analysis guest: tool id, status, score, up to 4,096 payload
  bits, hashes of the model and of the FRAW read. No text.
- **Decoders Rust-first** (png, gif, image-webp, tiff, zune-jpeg, jxl-oxide, symphonia); C tools
  (libheif, dav1d, ffmpeg) only as narrowed separate processes where no Rust decoder exists. JPEG
  coefficients through libjpeg-turbo in the guest. A crash, kill, guard stop or disagreement between
  decoders is a finding.
- **Static first.** A C2PA `c2pa.soft-binding` assertion names the watermark algorithm before any pixel
  is decoded; it is a finding by itself and selects the decoder.
- **Differential method** (`filia compare`) for marks without an open decoder: copies of the same post
  downloaded by two accounts; "A1 = A2, B1 = B2, A ≠ B" shows a per-recipient mark even if it cannot
  be read.
- **Clean copy and kept FRAW** (exceptions to AGENTS rule 7, off by default): the host writes a clean
  re-encoded copy from validated FRAW into FILia's own output folder, never into a scanned tree; FRAW is
  kept as training data only on explicit opt-in. A clean copy removes metadata, appended data and
  exploits, but **keeps invisible watermarks** (they are in the pixels); the user is told.
- **Severity.** Neutral information while only the presence of a watermark is known. Once a payload is
  decoded it is rated by what it reveals, in the privacy section when it can identify the sender or the
  recipient. No payload or soft binding is ever looked up at a vendor.
- **Models.** FILia's own models (M6, then M5, later a watermark-presence model) run in the analysis
  guest, gated at 1 false alarm in 10,000 clean files, at most a low finding (AGENTS rule 3).

## Phases

Efforts are estimates for one developer or agent with review: about 33–50 working days for phases
0–5.

| Phase | Deliverables | Effort | Status |
|---|---|---|---|
| **Q** | Quick start: the model bundle (`filia bundle prepare`) with type selection and licence classes (permissive / non-commercial / unlicensed); existing third-party tools in the existing single-use sandbox VM, decoding and analysis in one guest; one result line per tool | small, to be estimated | **planned, next** |
| 0 | Decisions in ARCHITECTURE section 0 and AGENTS rules 2, 7, 8; this document, [CONTRIBUTING-DATA.md](CONTRIBUTING-DATA.md), [PLATFORM-TESTS.md](PLATFORM-TESTS.md) | 3–5 days (with the next two lines) | **in progress** (this pull request) |
| 0 | Static C2PA soft-binding signals (algorithm, watermark actions, generator hints), vocabulary and rules in FILia-detect | (in phase 0) | planned, paused |
| 0 | `filia compare`, static part: hashes, metadata and container differences, hash per compressed sample | (in phase 0) | planned, paused |
| 1 | FRAW format and `filia-raw` host parser (fuzzed), `filia-decode` for PNG, GIF, BMP, TIFF, WebP, JPEG pixels and coefficients; exploit and bomb tests (CVE-2023-4863 trigger, pixel bombs, `decodeprobe`) | 7–10 days | planned, paused |
| 2 | HEIC, AVIF, JPEG XL, video frames, audio samples; second decoders and decoder comparison | 6–9 days | planned |
| 3 | Analysis image and guest, models disk, verdict records; DWT-DCT and TrustMark | 6–9 days | planned |
| 4 | FILia's own models M6, then M5; FRAW export for filia-detect-train (opt-in) | 5–8 days plus evaluation | planned |
| 5 | Video Seal, PixelSeal, AudioSeal; pixel part of `filia compare`; clean copy | 6–9 days | planned |
| 6 | Watermark-presence model; the 100,000-file evaluation; scheduler classes for pixel jobs | open | planned |

Also planned: the test-only sandbox image with an old vulnerable libwebp (public proof-of-concept
files only, never the default image, never for scans).

## Threats and mitigations (short)

| Threat | Mitigation |
|---|---|
| Decoder exploit (CVE-2023-4863 class; libheif, libde265, ffmpeg) | Decoding only in a single-use jailed guest; memory-safe decoders first; one process per file with seccomp, rlimits, no path access; eBPF sensor; a crash or kill is a finding |
| Forged guest output | The host parses only FRAW and verdict records; source hash and dimensions cross-checked against the static scan; results never lower findings; an incomplete run is never clean. A compromised decode guest can only choose pixels |
| Bug in the host parsers | Tiny safe-Rust parsers, checked arithmetic, fuzzing, a confined worker (seccomp, Landlock) |
| Hostile pixel values against numpy, OpenCV, PyTorch | Single-use analysis guest without a network card; fixed types and ranges; one process per tool |
| Hostile model files (pickle, ONNX path traversal, custom operators) | No model is loaded on the host; ONNX and safetensors preferred; pickles only in the guest; hashes pinned to the vendor's file; no custom operators |
| Resource exhaustion (pixel bombs, endless video) | Streaming decode; guards on time, memory, disk and host temp space, each a finding; declared-pixels-to-size ratio reported |
| Supply chain of the tools | Archive date and base image pinned; PyPI and GitHub sources pinned by SHA-256; licence recorded per entry; image built by the user |
| Licence traps | Non-commercial and unlicensed entries only user-fetched and marked; listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md) and kept out of a paid or hosted service, never out of testing (AGENTS rule 11) |
| Privacy | Nothing leaves the machine; FRAW deleted after the run unless kept on opt-in; a payload can itself be personal data, so it is shown locally, marked private, and can be left out of an export |

**Phase Q accepts one gap**: decoding and analysis share one guest, so a decoder exploit could also
forge the tool results of that run. It still cannot reach the host or the network, and a quiet result
never lowers a finding. The two-guest design closes this gap later.

## Links

- Decisions: [ARCHITECTURE.md](ARCHITECTURE.md) section 0; rules: [AGENTS.md](../AGENTS.md) (2, 7, 8)
- Plan and sources: [research report](research/Safe%20pixel%20decoding%20and%20watermark%20detection%20plan.md)
- Sandbox: [SANDBOX.md](SANDBOX.md), [ANALYSIS-HOST.md](ANALYSIS-HOST.md)
- Markers and privacy: [PLATFORM-MARKERS.md](PLATFORM-MARKERS.md)
- Contributed tests and data: [PLATFORM-TESTS.md](PLATFORM-TESTS.md), [CONTRIBUTING-DATA.md](CONTRIBUTING-DATA.md)
- Open points: [ROADMAP.md](ROADMAP.md)
