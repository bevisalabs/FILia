# FILia – Pixel stage: safe decoding and invisible watermarks

State: 18 Dec 2026. Status: **planned**; nothing of this stage is built yet.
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
- **`filia models bundle` asks the user which types to include** (watermark decoders,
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
- Tool code comes into the image through the user-run `filia sandbox build`, pinned by version and
  SHA-256 (AGENTS rule 2).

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
| **Q** | Quick start: `filia models bundle` with type selection and licence classes (permissive / non-commercial / unlicensed); existing third-party tools in the existing single-use sandbox VM, decoding and analysis in one guest; one result line per tool | small, to be estimated | **planned, next** |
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
