# Safe pixel decoding and watermark detection: plan

Date: 18 Dec 2026. Status: plan only. No code and no repository was changed.
Scope: FILia's new pixel stage (reading what lives in pixels, DCT coefficients and audio samples),
first for invisible watermarks, then for FILia's own models (M6, M5, watermark presence).

How facts were checked: local documents were read (AGENTS.md, ARCHITECTURE section 0, SANDBOX.md,
ANALYSIS-HOST.md, the files in `crates/filia-sandbox/vm/`, the research reports, the platform-marker
reports, the training plan and `train/m6_jpeg_stego.py`). Licences, versions and tool facts were
checked on 2026-12-18 from primary sources (repositories, licence files, PyPI, crates.io, Arch package
pages, NVD) by two research runs. Every fact I could not confirm is marked **unverified**. All time
figures that are not quoted from a source are **estimates** and must be measured. Effort figures are
estimates too.

> **Decisions after review (owner, 18 Dec 2026).** They override this report where they differ.
> The binding version is [ARCHITECTURE.md](../ARCHITECTURE.md) section 0.2 and
> [PIXEL-STAGE.md](../PIXEL-STAGE.md).
>
> - **Quick start first (phase Q).** "We are trying to achieve too much at once": existing
>   third-party tools and models, including **non-commercial and unlicensed** ones, may be used now
>   for the investigation setup. `filia models bundle` asks which types to include and shows each
>   item's licence class; the selected tools run in the existing single-use sandbox VM (decoding and
>   analysis in one guest for now). The plans below stay the target; the C2PA signals,
>   `filia compare` and FRAW/`filia-decode` work is planned, paused.
> - **Two guests** (decode guest, analysis guest) remain the target design (question 1).
> - **Pinned PyPI and GitHub sources** in the user-run `filia sandbox build`, by version and SHA-256
>   (question 2; AGENTS rule 2 amended).
> - **Clean copy and kept FRAW allowed** (question 3): a clean copy written by the host from
>   validated FRAW into FILia's own output folder, never into the scanned tree; FRAW kept as training
>   data only on explicit opt-in (AGENTS rule 7 amended).
> - **Audio now** (question 5): AudioSeal and the audio tracks of videos are in scope (AGENTS rule 8
>   amended). Where this report says "audio is deferred", that no longer holds.
> - **Non-commercial and unclear weights** (questions 6 and 7): unlike the recommendation here, they
>   are **allowed as optional entries the user fetches** through `filia models bundle` (licence shown
>   and accepted by the user, never shipped), marked non-commercial or unclear in the manifest, and
>   excluded from any paid or hosted service until cleared.
> - **Severity** (question 8): neutral information while only the presence of a watermark is known;
>   once a payload is decoded, rated by what it reveals; a privacy finding when it can identify the
>   sender or the recipient.
> - **Vulnerable test image** (question 9): yes, test-only, never the default image, only public
>   proof-of-concept files, run only in the sandbox.
> - **Own test uploads** (question 10): not made by us. A contributed test list is published
>   ([PLATFORM-TESTS.md](../PLATFORM-TESTS.md)); results come back through the anonymous contribution
>   path ([CONTRIBUTING-DATA.md](../CONTRIBUTING-DATA.md)).
> - **Still open:** sampled video frames with stated coverage as the default (question 4); a Rust port
>   of DWT-DCT (question 11).

---

## Summary (one page)

**Recommendation: decode in one single-use guest, pass only a trivial raw format across, analyse in a
second single-use guest. The host only validates and relays.**

1. **Decode guest.** Hostile bytes are decoded only inside the jailed single-use KVM guest that
   ANALYSIS-HOST.md describes. One decoder process per file, as an unprivileged user, with seccomp,
   resource limits and the eBPF sensor. Memory-safe Rust decoders come first. C decoders (libheif,
   ffmpeg) are used only where no mature safe decoder exists.
2. **FRAW, the canonical intermediate.** The guest writes raw planar pixels, raw JPEG coefficients or
   raw audio samples to the results disk in one fixed format: a 96-byte header, fixed-size chunk
   headers, no compression, no strings, no offsets, SHA-256 at the end. The host reads it with a
   minimal safe-Rust parser and never mounts or decodes anything else. This is the form in which a
   file is "safe to use": for models, for training data and for a clean copy.
3. **Analysis guest.** Watermark decoders and models run in a second single-use guest built from a
   second image recipe (no viewers, no browsers, no network card). It sees only validated FRAW and a
   read-only models disk. It returns a small fixed-format verdict record (tool id, status, score,
   payload bits). The third-party Python stacks never see the hostile file, and never run on the host.
4. **Weights only through `filia models bundle`.** No weight file is in the repository or in any image
   FILia publishes. The user's installed bundle becomes a read-only models disk. Tool code is fetched
   by the user's `filia sandbox build`, pinned by version and SHA-256.
5. **A model never lowers a finding.** Pixel results can only add facts and low findings. A guest can
   forge its output, so a "nothing found" from this stage never clears anything.

**Why not the two simpler designs.** Running everything in one guest is cheaper by one boot (about
1 to 1.5 s), but then a decoder exploit sits next to the model code and can forge verdicts directly,
and the large Python stack makes the sensor baseline noisy. Running the models on the host keeps third-
party Python and C++ code out of the sandbox image, which the owner ruled out. With the split, a
compromised decode guest can only choose pixels. An attacker can already do that by crafting the file.

**First watermark tools (all keyless, all MIT code):** `invisible-watermark` DWT-DCT with the known
Stable Diffusion payloads (no weights needed), Adobe TrustMark (MIT weights, official ONNX files),
then Meta Video Seal / PixelSeal and AudioSeal (MIT weights, PyTorch). Not included: Stable Signature
and the COCO checkpoint of Watermark Anything (CC-BY-NC-4.0), InvisMark (weight licence not stated).
SynthID, Digimarc, IMATAG and platform production marks have no open decoder. For those the
**differential method** is the only way: compare copies of the same post downloaded by two accounts.

**Static first.** Before any pixel is decoded, FILia reads the C2PA `c2pa.soft-binding` assertion. It
names the watermark algorithm. That is a finding by itself and it selects the decoder to run.

**Phases (about 33 to 50 working days in total for phases 0 to 5, estimates; corrected 18 Dec 2026 to match the table):**

| Phase | Deliverable | Effort |
|---|---|---|
| 0 | Decisions in ARCHITECTURE section 0; static soft-binding signals; static part of `filia compare` | 3–5 days |
| 1 | FRAW format, host parser with fuzzing, `filia-decode` for PNG, GIF, BMP, TIFF, WebP, JPEG (pixels and coefficients), findings, exploit and bomb tests | 7–10 days |
| 2 | HEIC, AVIF, JPEG XL, video frames, audio samples; second decoder and decoder comparison | 6–9 days |
| 3 | Analysis image, models disk, verdict record, DWT-DCT and TrustMark | 6–9 days |
| 4 | FILia's own models in the same stage: M6, then M5; FRAW export for training | 5–8 days plus evaluation |
| 5 | Video Seal, PixelSeal, AudioSeal; pixel part of the differential method; clean copy | 6–9 days |
| 6 | Watermark-presence model, the 100,000-file evaluation, scheduler integration | open |

**Owner decisions needed** (details in section 6.4): two guests or one; whether PyPI and GitHub
sources are allowed in the user-built analysis image; whether a clean copy may be written at all
(rule 7 says FILia writes only its result file); frame sampling for long videos; whether audio enters
scope now; whether non-commercial weights may appear in the manifest; whether a deliberately
vulnerable test image is wanted.

---

## 1. Trust boundary and data flow

### 1.1 What exists today

- Static checks on the host never decode pixels. `jpeg_scan.rs` walks baseline JPEG scans with the
  Huffman codes only and builds no picture.
- The VM sandbox prototype runs each file in a single-use jailed QEMU microvm (ANALYSIS-HOST.md
  section 6): one host uid per VM, bubblewrap, two seccomp filters, an Arch guest pinned to one
  archive date, FILia's init as PID 1, the eBPF sensor as root, the program as uid 1000 after
  `pivot_root`, a scratch disk and a results disk that the host reads without mounting.
- The trust model is already written down: what QEMU writes outside the guest and the end state of the
  scratch disk are trusted. Everything the guest says (sensor lines, control lines, tool results) can
  be forged by a sample that owns the guest kernel.

The pixel stage must fit this model. It adds one more thing the guest says: pixels.

### 1.2 Three possible designs

| | A: models on the host | B: all in one guest | C: two guests (recommended) |
|---|---|---|---|
| Where hostile bytes are decoded | guest | guest | decode guest |
| Where models and watermark tools run | host | same guest | analysis guest |
| What crosses to the host | raw arrays (FRAW) | verdicts only | FRAW, then verdicts |
| Third-party Python/C++ on the host | yes | no | no |
| Tools in the sandbox image (owner's rule) | no | yes | yes |
| Tool code sees hostile file bytes | no | yes (same VM) | no |
| A decoder exploit can forge | pixels | verdicts directly | pixels only |
| Sensor baseline during decoding | small | noisy (PyTorch, JIT, threads) | small |
| Extra cost per file | none | none | one more boot, about 1–1.5 s (nested KVM figure) |
| Safe raw data left for training and clean copy | yes | no | yes |

**Forged output.** A compromised guest kernel can forge whatever it sends in all three designs. The
question is what a forgery is worth.

- In B the attacker writes the verdict. It can report any payload, any score, or "clean".
- In A and C the attacker writes pixels. Supplying chosen pixels is something it can do anyway by
  putting those pixels into the file. The only gain is to show the analysis different pixels than a
  viewer would show. That hides a mark or a hidden payload from the analyst. It cannot make the host
  or the analysis tools run code, as long as the FRAW parser is correct.
- In all three, the damage is bounded by the standing rule: this stage never lowers a finding. A forged
  "clean" equals "no extra finding". And a kernel exploit that fails usually ends the run as
  incomplete (`oops=panic`), which is a finding.

**CPU cost, GPU, model size.** The analysis machine has no GPU (KVM guests get none). All tools run on
CPU. The decoders of interest are small (TrustMark 21 to 45 MB, M6 planned at 4 to 16 MB). PyTorch
itself is large (more than 1 GB installed, **unverified** for the Arch package), which is one more
reason to keep it out of the sample image and in its own analysis image. Design A would be the
cheapest in CPU time, but only for FILia's own small models, and it would split the mechanism in two.

**Recommendation: C.** Keep one mechanism for all pixel analysis: decode guest, FRAW, analysis guest.
FILia's own models run in the analysis guest too, with a Rust runner. This costs one extra boot per
file. If measurements show that the boot dominates, there are two fall-backs to decide later: analyse
several validated FRAW files in one analysis guest (they are not hostile bytes any more), or run
FILia's own pure-Rust models in a confined host process.

### 1.3 Data flow

```
file (hostile bytes)
  │  raw disk vdb, read-only, as today
  ▼
DECODE GUEST (single use, sample image, tool "decode")
  filia-decode as uid 1000: seccomp, rlimits, cgroup, eBPF sensor, sink network as trap
  │  FRAW stream on the results disk vdd (raw bytes, never mounted)
  ▼
HOST (confined worker process, safe Rust)
  FRAW parser: header, caps, exact lengths, SHA-256 → reject or accept
  cross-checks: file hash, dimensions against the static scan, decoder comparison
  │  validated FRAW (work folder, deleted after the run)
  ├──────────────► optional: clean copy, training export, pixel diff of two copies
  ▼
ANALYSIS GUEST (single use, analysis image, no network card)
  vdb = validated FRAW (read-only), vde = models disk (read-only, built by the host)
  watermark decoders and models, one process per tool
  │  FVR verdict records on the results disk
  ▼
HOST: FVR parser → facts and findings (never lower anything) → result file
```

The host never runs an image, video or audio decoder, never loads a model, and never mounts a disk a
guest wrote.

### 1.4 FRAW: the canonical intermediate

Prior art: Dangerzone sends page count, width and height as 2-byte integers and then RGB bytes, and
the host enforces fixed maxima
([source](https://raw.githubusercontent.com/freedomofpress/dangerzone/main/dangerzone/isolation_provider/base.py),
2026-12-18). The Qubes image converter sends `"<w> <h>\n"` and raw RGBA from a disposable VM
([source](https://raw.githubusercontent.com/QubesOS/qubes-linux-utils/main/imgconverter/qubesimgconverter/__init__.py),
2026-12-18). FRAW follows the same idea and adds coefficients, frames, audio and chunking.

Rules of the format:

- Little-endian integers only. No floats, no strings, no compression, no offsets or pointers, no
  optional fields, no nesting. Reserved bytes must be zero.
- Every length is **computed by the host from the header**, never taken from the stream.
- The stream is chunked, so the decoder and the parser never hold a whole picture.
- A stream is valid only if it ends with a trailer whose SHA-256 matches.

**Header (96 bytes):**

| Field | Type | Rule |
|---|---|---|
| magic | 8 bytes | `FILIARAW` |
| version | u16 | 1 |
| kind | u8 | 1 pixels · 2 JPEG coefficients · 3 audio PCM |
| sample type | u8 | 1 u8 · 2 u16 · 3 i16 · 4 i32 |
| channels | u8 | pixels 1–4 · coefficients 1–4 · audio 1–64 |
| colour | u8 | grey · grey+alpha · RGB · RGBA · YCbCr · indexed (palette follows) |
| flags | u16 | bit 0: frames are a sample of the stream; other bits zero |
| width, height | u32, u32 | non-zero; for audio: sample rate and 0 |
| frames declared | u32 | 0 = not known in advance |
| time base | u32, u32 | numerator, denominator (video and audio) |
| decoder id | u16 | from a fixed table (which decoder, which build) |
| reserved | 26 bytes | zero |
| source SHA-256 | 32 bytes | hash of the bytes the guest read |

**Chunk (24-byte header, then payload):** tag u32 (`ROWS`, `COEF`, `QTAB`, `PLTE`, `PCM `), frame index
u32, first row u32, row count u32, timestamp i64, then exactly
`rows × width × channels × bytes per sample` payload bytes, planar. For `COEF`: rows of 8×8 blocks of
i16, one component per chunk; `QTAB` is 64 × u16, all non-zero. For `PCM `: sample count in "rows".

**Trailer (56 bytes):** tag `END `, status u32 (complete · decode error · stopped by a guard), frames
written u32, payload bytes u64, reserved u32, SHA-256 of everything before the trailer.

**Hard caps of the format (per chunk, not per file):**

- chunk payload at most 64 MiB;
- one row must fit one chunk;
- rows must be in order, without gaps or overlap, and stay inside `height`;
- frame indices must rise;
- a stream without a valid trailer is `incomplete`.

There is **no cap on the total size**: that would break rule 4 (no size limits). The total is bounded
by the guards (time, guest memory, results disk, host temp space). A guard that stops the stream is a
finding, and what was decoded up to there is still analysed. A row wider than a chunk allows (about
22 million RGB pixels in one row) is reported as a finding, not skipped silently.

**The host parser:** one small crate (`filia-raw`), `#![forbid(unsafe_code)]`, no dependencies besides
the hash, checked arithmetic everywhere, a state machine of about 200 lines, constant memory. It is
fuzzed (`cargo-fuzz`) and has a property test: any byte string either fails or yields exactly the
arrays the header promises. It runs in a worker process with a seccomp filter and Landlock (the
`seccompiler` and `landlock` crates expose safe functions, so the calling crate can keep
`forbid(unsafe_code)`; licences Apache-2.0 OR BSD-3-Clause and MIT OR Apache-2.0, checked on crates.io
2026-12-18).

**Cross-checks on the host** (cheap, and they limit forgery):

- the source hash in the header equals the hash of the file FILia sent;
- width, height and frame count agree with what the static scan read from the file's own headers;
  a disagreement is a finding (`pixel:header-mismatch`);
- for baseline JPEG, the coefficients from the guest equal the ones FILia's own `jpeg_scan.rs` walks
  on the host. They are integers, so they must match exactly;
- optionally a second decoder in a second guest, and a comparison of the two FRAW streams (section 2.4).

### 1.5 FVR: the verdict record

The analysis guest answers with fixed-size records, one per tool run: magic, version, tool id u16
(fixed table), status u8 (ran · failed · timed out · model missing), detected u8 (no · yes · not
decidable), score u32 (fixed point), payload bit length u16 (at most 4,096), payload bytes (512, zero
padded), frames or tiles used u32, SHA-256 of the model file used, SHA-256 of the FRAW it read.
No text at all. Payload bits are shown as hex and, if printable, as escaped text through `visible()`.

---

## 2. Decoders inside the guest

### 2.1 One Rust decoder program, C decoders only as helpers

A new crate `filia-decode` is built in the image's build stage, like `filia-sensor` today. It reads the
sample, picks the decoder by content type and writes FRAW. Crates linked into it must be permissive
(AGENTS.md licence rule). C and C++ decoders are distribution packages in the user-built image and run
as **separate programs** whose raw output `filia-decode` wraps into FRAW. They are not linked, so their
LGPL or GPL licences do not touch FILia (the same position as ffmpeg and unrar in the image today).

| Format | First decoder (memory-safe) | Second decoder / fallback (C, separate process) | Notes |
|---|---|---|---|
| PNG | `png` 0.18 (MIT OR Apache-2.0, `forbid(unsafe_code)`) | — | lossless, so pixels are exact for M5; palette indices are kept (`indexed`) |
| GIF | `gif` 0.14 (MIT OR Apache-2.0, `forbid(unsafe_code)`) | — | every frame, palette indices kept |
| BMP | `image` 0.25 (MIT OR Apache-2.0) | — | |
| TIFF | `tiff` 0.11 (MIT, one small unsafe block) | — | strips and tiles streamed |
| WebP | `image-webp` 0.2 (MIT OR Apache-2.0, `forbid(unsafe_code)`) | `dwebp` (libwebp, BSD-3-Clause) | the format of CVE-2023-4863 |
| JPEG pixels | `zune-jpeg` 0.5 with SIMD features off (then `forbid(unsafe_code)`; MIT OR Apache-2.0 OR Zlib) | `djpeg` (libjpeg-turbo) | lossy: decoders differ by ±1, compared with a tolerance |
| JPEG coefficients | FILia's own scan walker (`jpeg_scan.rs`, extended to keep the values) for baseline | `jpeglib` 1.0.2 (MPL-2.0, wraps C libjpeg) or a small program on libjpeg-turbo's `jpeg_read_coefficients` | no Rust crate exposes quantised coefficients; `jpeglib` is what the training uses, so serving and training read the same numbers |
| JPEG XL | `jxl-oxide` 0.12 (MIT OR Apache-2.0, two unsafe blocks) | `djxl` (libjxl, BSD-3-Clause) | |
| AVIF | — (`rav1d` 1.1 is BSD-2-Clause but has about 470 unsafe lines and assembly; no Arch package) | `avifdec` (libavif + dav1d, BSD-2-Clause) | C first, for now |
| HEIC / HEIF | — (pure-Rust HEVC crates exist since 2026 but are new and unaudited) | `heif-dec` (libheif + libde265, LGPL-3.0-or-later) | the riskiest decoder in the list: 47 NVD records for libheif and 12 for libde265 in 2026 |
| Video frames | — (no mature safe H.264, HEVC or VP9 decoder) | `ffmpeg` (Arch build is GPL-3.0-only) writing raw video to a pipe | demuxer and decoder allow-lists, see 2.2 |
| Audio samples | `symphonia` 0.6 (MPL-2.0, `forbid(unsafe_code)`: AAC-LC, MP3, FLAC, Vorbis, ALAC, WAV; no Opus, no HE-AAC) | `ffmpeg` for the rest | audio is deferred in section 0; built but off |

Versions and licences: crates.io and the Arch package pages, 2026-12-18. The exact versions are pinned
by `Cargo.lock` and by the archive date of the image recipe.

Why memory-safe first: a safe decoder turns a malformed file into an error, not into code execution.
The question "what happens when a person opens this with the usual program" is already answered by the
existing `open` runs with every viewer. The pixel stage asks a different question, "what is in the
pixels", and needs a decoder that is hard to exploit. Where only C exists, the run is still inside
the single-use VM, and the tighter process jail below applies.

### 2.2 Hardening of the decoder process

Already there, from the VM prototype: single-use VM, the sample on a read-only raw disk, uid 1000 after
`pivot_root`, no set-id programs, a cgroup with a process cap, the hardened guest kernel, a time limit
with `KILL`, the sensor, and "an incomplete run is never clean".

Added for the tool `decode`:

- **One process per file and per decoder.** `init` starts it, not a shell script running as the
  sample's user (this is review item B3: one cgroup per program, and the result line comes from init on
  the root-only console).
- **Input and output are open file descriptors.** `init` opens the sample read-only and the results
  disk write-only and hands them over. The decoder never needs to open a path.
- **seccomp allow-list for the Rust decoder**, set before the first input byte is read (`seccompiler`):
  read, write, memory mapping without execute permission, exit and a few harmless calls. No `open`, no
  `socket`, no `execve`, no `clone`, no `mprotect` with execute. A violation kills the process with
  SIGSYS, which the sensor reports. The C helpers get a wider allow-list from the same mechanism (they
  open libraries at start), applied by a small launcher after the dynamic loader is done, or a deny
  list where that is not possible.
- **Resource limits:** address space, CPU time, file size, open files (`setrlimit` through the
  launcher), plus `memory.max` and `pids.max` on the cgroup. One thread, so the output is deterministic
  and any new thread or process is a finding.
- **ffmpeg is narrowed:** `-nostdin`, explicit `-f` and decoder chosen from the static scan's content
  type, `-protocol_whitelist file,pipe`, allow-lists for demuxers and decoders (`-format_whitelist`,
  `-codec_whitelist`), no filters besides format conversion, one thread, raw video or PCM to a pipe.
  Many of the 2026 ffmpeg CVEs are in rare decoders and filters, which the allow-lists remove
  (334 NVD records for "ffmpeg" in 2026 by keyword search, 2026-12-18).
- **Network:** the decode run keeps the prototype's network card to the sink VM. A decoder has no
  reason to talk. If something in the VM does, the sink and the capture outside the guest record it.
  The decoder itself cannot create a socket (seccomp), so an attempt is seen twice.
- **Deterministic output:** fixed decoder builds, one thread, no time stamps in FRAW. The same file in
  the same image gives the same FRAW hash. A test decodes twice in two VMs and compares. The hash also
  allows a cache keyed by file hash and image version.

### 2.3 Size guards without size limits

Rule 4 forbids skipping or cutting a file because it is large. So:

- Decoding is streamed in strips or frames wherever the format allows it. The decoder libraries'
  own limits are set explicitly and high (`image::Limits`, `png::Limits`, `gif` memory limit,
  `jxl-oxide` allocation tracker, `zune-jpeg` maximum width and height, whose default is 16,384 and
  must be raised).
- The real bounds are guards: time per file, guest memory, results-disk size (20 GiB today), host temp
  space. Each guard stop is a finding of at least `medium` ("pixels not fully read"), with the
  coverage reached. The analysis still runs on what was decoded.
- A picture that declares 64,250 × 64,250 pixels in a 5 KB file is itself reported
  (`pixel:size-ratio`: declared pixels against file size), before any decoding.
- **Video:** decoding every frame of a long video is possible (`pixels.frames = "all"`), bounded by
  the time budget. The default I propose is a **sample** (for example one frame per second and every
  key frame), with the coverage shown as a fact ("120 of 216,000 frames"). Watermark decoders for
  video only need some frames. This default needs the owner's decision, because a sample is a partial
  inspection.

### 2.4 A crash, a kill or a disagreement is a finding

| What happens | Meaning | Proposed signal | Severity proposal |
|---|---|---|---|
| Decoder returns an error (safe Rust `Err`) | the file does not decode | `pixel:decode-error` | medium (not inspected) |
| Rust decoder panics | a bug in a safe decoder, not memory corruption | `pixel:decoder-fault` | medium |
| SIGSEGV, SIGBUS, SIGILL, SIGABRT in a C decoder | memory corruption: likely exploit attempt | `pixel:decoder-crash` | high |
| SIGSYS (seccomp kill) | the decoder tried a call it never needs | `pixel:decoder-escape` | high |
| exec, socket, write outside, executable anonymous memory, new process (sensor) | exploit behaviour | existing sandbox items | high |
| time, memory or disk guard | resource exhaustion (bomb) | `pixel:guard-stop` | medium |
| safe decoder fails, C decoder "succeeds", or two decoders give different pictures | parser differential: the file shows different things to different programs | `pixel:decoder-mismatch` | medium |
| guest kernel fault, missing trailer, bad FRAW | run incomplete or forged | `pixel:incomplete` | medium, never clean |
| stage not run (no KVM, not Linux, off) | not inspected | `pixel:not-run` | as the sandbox's `not-run` today |

Signal names and rule ids belong to FILia-detect (`detect/schema/vocabulary.toml`). The names here are
proposals. A new id range is needed, for example FM-120 to FM-139 "pixels and watermarks". These
observations are also inputs for the planned model M8 (sandbox verdicts).

### 2.5 A clean, re-encoded copy

Should the guest produce a re-encoded copy the user can open safely? **Not the guest. The host can,
from validated FRAW, and only on request.**

- If the guest encoded the copy, a compromised guest could hand over a hostile "clean" file. The whole
  point would be lost. Dangerzone therefore rebuilds the document outside the sandbox from pixels.
- From validated FRAW the host can write a PNG with the `png` crate (safe Rust). The encoder's input
  is a trusted format, so the output is as trustworthy as FILia itself.
- Video would be re-encoded by an encoder in the **analysis guest**, which only ever saw validated raw
  frames. That is later work.
- What a clean copy does: it removes metadata, appended data, container tricks and decoder exploits.
  What it does **not** do: it keeps invisible watermarks (they are in the pixels and are built to
  survive) and, if written without loss, it keeps pixel-level hidden data too. The user must be told.
- **Rule conflict:** rule 7 says FILia's only output is its result file. A clean copy is a new kind of
  output. It needs an owner decision and, if allowed, strict limits: its own command
  (`filia sanitize FILE --out DIR`), never inside a scanned tree, never replacing the original, off by
  default. The same applies to keeping FRAW for training (`pixels.keep`).

---

## 3. Watermark tools in the sandbox image

### 3.1 Static first step: what the file declares

No pixels needed, runs on every platform:

- **C2PA `c2pa.soft-binding`** names the algorithm (`alg`), with `blocks` (scope and value) and `pad`
  (C2PA specification 2.2). The names come from the C2PA soft-binding algorithm list (CC-BY-4.0,
  <https://github.com/c2pa-org/softbinding-algorithm-list>, state of 2026-12-14). Examples:
  `com.adobe.trustmark.Q`, `.C`, `.P`, `.F`; `com.digimarc.validate.1`; `com.imatag.lamark.v1`;
  `com.nagra.nexguard.watermark.1`; `com.microsoft.invismark.1`;
  `com.aiwatermark.videoseal.1` / `.pixelseal.1` / `.audioseal.1` (a third party, not Meta).
  The entry count differs between my two sources (87 and 96): **unverified**, count again at import.
- C2PA actions such as `c2pa.watermarked` and generator metadata (Stable Diffusion and ComfyUI PNG
  text, IPTC digital source type) are further hints.
- Result: a fact "this file declares an invisible watermark of algorithm X" even when the pixel stage
  is off, and a routing table from `alg` to the decoder to run. The list is imported into the
  catalogue with attribution. It also marks algorithms built for per-session tracing (NexGuard,
  castLabs), which matter most for the owner's privacy question.
- FILia never follows a resolution URL of a soft binding. Fetching it would tell the vendor who opened
  the file (offline rule, and the provenance report says the same).

### 3.2 Which decoders, in which order

All facts in this table were checked on 2026-12-18 at the URL given. "Keyless" means anyone can decode.

| Tool | Code licence | Weights and their licence | Weight format | Runtime needs | Reports | Decision |
|---|---|---|---|---|---|---|
| **invisible-watermark**, methods dwtDct and dwtDctSvd ([repo](https://github.com/ShieldMnt/invisible-watermark), PyPI 0.2.0 of 2023-07-06) | MIT | none needed | — | numpy, OpenCV, PyWavelets (`torch` is a hard dependency of the package but not used by these methods) | raw bits of a length the caller gives; no score, no presence flag | **first**. Presence only by matching known payloads: SD 1.x bytes `StableDiffusionV1` (136 bits) and SDXL 48 bits `0xB3EC907BB19E`. README timing on CPU: 150–200 ms for 1920×1080, 60 ms for 600×600 |
| invisible-watermark, method rivaGan | MIT | two ONNX files inside the repository, no licence stated; upstream RivaGAN licence **unverified** | ONNX | onnxruntime | 32 bits | later, after the weight licence is clear |
| **Adobe TrustMark** ([repo](https://github.com/adobe/trustmark), PyPI 0.9.2, Rust crate 0.5.0) | MIT | MIT (README: the licence covers the model files) | official ONNX (`decoder_Q/P/B/C.onnx`, 21–45 MB) and PyTorch `.ckpt`; host `cai-watermark.adobe.net` | onnxruntime only, if the ONNX files are used | 100 raw bits; BCH error correction gives 40–75 data bits; `present` = the error correction succeeded; schema; no numeric score | **second**. Each variant needs its own decoder. In "signpost" mode the payload is the algorithm's id in the soft-binding list. CPU time **unverified** |
| **Meta Video Seal, PixelSeal, ChunkySeal** ([repo](https://github.com/facebookresearch/videoseal), commit f12875a of 2026-11-10) | MIT | MIT (README and model card `facebook/video_seal`); no separate cards for PixelSeal and ChunkySeal | PyTorch `.pth` (loader uses `weights_only=True`); TorchScript for Video Seal 1.0 only; no official ONNX | PyTorch CPU, torchvision, timm and more | detection logit plus 96, 256 or 1,024 bits; no error correction | **third**. Heavy dependency list. CPU time **unverified** |
| **Meta AudioSeal** ([repo](https://github.com/facebookresearch/audioseal), PyPI 0.2.1) | MIT | MIT (README, model card) | `.pth`; loader passes `weights_only=False` | PyTorch | probability per sample, overall probability, 16 bits | with audio (deferred). Must be loaded our own way, see 3.4 |
| Meta Watermark Anything ([repo](https://github.com/facebookresearch/watermark-anything), archived, last commit 2025-06-20) | MIT | `wam_mit.pth`: MIT · `wam_coco.pth`: **CC-BY-NC-4.0** | `.pth`, loaded without `weights_only` | PyTorch | mask per pixel, 32-bit messages, several per image | optional, MIT checkpoint only |
| Meta Stable Signature ([repo](https://github.com/facebookresearch/stable_signature)) | **CC-BY-NC-4.0** (parts MIT) | no separate statement, so CC-BY-NC by default | `.pth` and TorchScript | PyTorch | 48 bits; attribution needs the key of the fine-tuned generator | **not in the manifest** unless the owner allows non-commercial entries |
| Microsoft InvisMark ([repo](https://github.com/microsoft/InvisMark), last commit 2024-11-18) | MIT | one checkpoint behind a OneDrive link, **no licence stated** | `.ckpt` | PyTorch, kornia, bchlib | 100 bits | **not included** (weight licence unknown; whether this is the production model is unknown) |
| Google SynthID image, audio, video | — | no public offline detector (vendor page lists only Google's own products and the detector portal) | — | — | — | not possible offline. Differential method only |
| Digimarc, IMATAG, Steg.AI, NexGuard, TikTok, Meta production marks | proprietary | — | — | — | — | not possible offline. Static declaration plus differential method |

What a neural decoder says about an **unmarked** picture needs care: it always outputs bits. So every
tool gets a defined presence test, and its false-alarm rate is measured on clean files (section 4.3):

- DWT-DCT: exact or near match with a known payload (bit errors counted against the payload length).
- TrustMark: the BCH check passes.
- Video Seal and PixelSeal: the detection logit, and for video the agreement of the bits across
  frames. Whether frame agreement separates marked from unmarked video well enough is **unverified**
  and must be measured.
- AudioSeal: its own detection probability.

**What the payload means.** The tools give bits, not meaning. TrustMark's payload is an id that
resolves at Adobe to a stored manifest ("identifies the post"). Video Seal's 256 bits are free for the
deployer and **can** hold a user or session id. No vendor documents doing so (provenance report,
section 0). FILia reports: algorithm, payload bits, how sure, and the privacy class from the catalogue.
It never looks a payload up anywhere.

### 3.3 The analysis image

A second recipe next to `Dockerfile` and `Dockerfile.sink`: `Dockerfile.analysis`. Same contract
(kernel, initramfs, read-only ext4 root, FILia's init), same pinning to one day of the Arch Linux
Archive and to the base image digest, own entry in the bundle's `MANIFEST` and `SHA256SUMS`.

- **From distribution packages** (rule 2 as it stands): Python, numpy, OpenCV, PyWavelets,
  `python-onnxruntime-cpu` (1.32.0 on 2026-12-18, MIT), `python-safetensors`, and PyTorch CPU for the
  tools that need it. Whether the pinned Arch versions satisfy each tool's version needs is
  **unverified** and is the first thing to try.
- **Tool code that Arch does not package** (invisible-watermark, trustmark, videoseal, audioseal):
  fetched by the user's `filia sandbox build` from the original source at a pinned version with a
  SHA-256 per file (`pip install --require-hashes --no-deps`, or a source archive of a pinned commit).
  The recipe holds only names, versions and hashes. Nothing is shipped by FILia. This widens rule 2's
  wording ("built from distribution packages") and needs the owner's decision.
- **No weights in the image.** They come on the models disk (3.4).
- **No viewers, no browsers, no network card, no sink.** The analysis guest has nothing to talk to.
- FILia's own runner `filia-analyze` (Rust) is built in the build stage, like the sensor.
- Each tool runs as its own process and its own uid, with a time limit. A small wrapper per tool (ours,
  in the repository) reads FRAW, calls the tool and writes one FVR record. The wrappers are short and
  import only what the method needs (for DWT-DCT: no `torch`).

### 3.4 Weights: only through the user's bundle

- `crates/filia-models/models.toml` gets new roles, for example `watermark-decoder` and `pixel-model`.
  Each entry: original URL at a pinned revision, SHA-256, size, licence of the **weights** (separately
  from the code), `gated`, notes. Entries pass the licence review in filia-detect-train first, as today.
- `filia models bundle` (online, user accepts each licence) and `filia models install` (offline, every
  hash checked again) stay as they are.
- When the pixel stage starts, the host builds a read-only **models disk** from the verified files
  (`mkfs.ext4 -d`, the same way the root image is built) and attaches it read-only to analysis guests.
  The host trusts it because the host wrote it. A missing or changed model turns that tool off, with
  one info line, as today.
- **Avoid pickle.** Order of preference per model:
  1. a file the vendor publishes as ONNX or safetensors (TrustMark's ONNX files): no code in the file;
  2. vendor PyTorch checkpoints, loaded **only inside the analysis guest** and only with
     `torch.load(weights_only=True)` (the default since PyTorch 2.6,
     [docs](https://docs.pytorch.org/docs/2.6/generated/torch.load.html)). Our wrappers load the
     weights themselves and do not use loaders that pass `weights_only=False` (AudioSeal's does).
     TorchScript files are not covered by that switch and are avoided where a plain checkpoint exists;
  3. later, **conversion to ONNX inside an analysis guest** (`filia models convert`): the guest loads
     the pinned checkpoint, exports ONNX to the results disk, the host stores it with its hash next to
     the original. After that PyTorch is not needed at run time for that model. The export is not
     guaranteed to be bit-identical across PyTorch versions, so the converted file's hash is recorded
     locally and tied to the image version, not pinned in the manifest.
- A pinned SHA-256 means a checkpoint is exactly the file the vendor published and the user accepted.
  The single-use guest contains what is left of the risk.

### 3.5 Runtime and CPU time

- **onnxruntime (CPU)** for everything that has ONNX. Custom operator libraries load only through an
  explicit session call, which the wrappers never make. Models must be single files (no external
  data), and the wrapper passes the model as bytes, so no path inside the model is followed.
- **PyTorch (CPU)** only for tools without ONNX. Importing it costs seconds per run (**estimate**:
  2–5 s), which is one reason for the later conversion step.
- **tract** (pure Rust, MIT OR Apache-2.0, 0.23.12; it does contain `unsafe`, about 1,200 lines across
  three crates) runs FILia's own ONNX models inside `filia-analyze`, as the training plan says.

Time per file, all **estimates to be measured** except the quoted README figures:

| Step | Time on one CPU core |
|---|---|
| second guest boot | 1.1–1.5 s (measured for the sample guest, nested KVM) |
| DWT-DCT decode, 1920×1080 | 0.15–0.2 s (README), dwtDctSvd about 1 s |
| TrustMark decode (ResNet-50 at a small fixed input size) | 0.1–0.5 s plus session start |
| Video Seal / PixelSeal, one frame | 0.2–1 s; a video of 60 sampled frames: 15–60 s |
| M6, one 256×256 tile, EfficientNet-B0 in tract | 0.05–0.2 s; a 12-megapixel photo has about 180 tiles |

The scheduler (`vm/scheduler.py`) should treat pixel jobs as their own class: cheap decode jobs first,
long video jobs last.

### 3.6 The differential method (per-recipient marks)

For marks without an open decoder this is the only test, and it answers the owner's main question
directly: **does a platform mark the copy with who downloaded it?**

The user supplies copies of the same post: ideally two downloads by account A and two by account B,
same method, same day (`filia compare A1 A2 B1 B2`). Nothing is uploaded by FILia.

1. **Static (host, no pixels):** byte hash; container and metadata differences (for example Meta's
   `FBMD` field); for video, a hash per compressed sample from the sample tables. If all compressed
   samples are equal, the pictures are equal and only the wrapping differs.
2. **Encoder settings:** if quantisation tables, dimensions or encoder strings differ, the platform
   encoded the copies separately. Pixel differences are then expected and prove nothing.
3. **Pixels (decode guests, then safe Rust on the host):** exact comparison of the FRAW streams.
   Equal pixels across accounts rule out a per-recipient pixel mark for that path. That is a strong
   negative result.
4. **If pixels differ:** how many samples differ, by how much, where (spread evenly at low amplitude
   looks like a mark; concentrated at block edges looks like a different encode).
5. **The control decides:** A1 = A2 and B1 = B2 but A ≠ B means the difference follows the account:
   a per-recipient mark is shown, even if the payload cannot be read. A1 ≠ A2 means the platform's
   output is not stable, and the test is inconclusive.
6. **Open decoders on every copy:** the same payload everywhere is a mark of the content. Different
   payloads per account are a mark of the recipient.

Results go into the platform-marker catalogue (confidence "verified by own test", with date and path).
The meta report lists exactly this test as its open question 1.

---

## 4. Models, step by step

### 4.1 One stage, one way in

Every model and decoder of the pixel stage is an entry in the model manifest with a **model card**
(JSON, hashed with the model). The card states the input contract and the output. `filia-analyze` in
the analysis guest reads the card, builds the input from FRAW exactly as stated, runs the model and
writes one FVR record. No model gets hostile bytes. No model runs on the host.

FILia's own models trained only on permissive and generated data may be shipped by FILia (training
plan: "compiled in or a release file, pinned SHA-256"). They still enter through the same manifest
and the same models disk, so there is one mechanism. Third-party weights come only from the user's
bundle.

### 4.2 Input contracts

| Model | FRAW kind | Input contract | Output | State |
|---|---|---|---|---|
| **M6 JPEG steganalysis** | 2 (coefficients) | input `coef`, float32, shape N×32×32×8×8: **dequantised luminance DCT coefficients** of 256×256 tiles (coefficient × quantisation table; the inverse DCT is inside the ONNX graph, without rounding). Tiles on the 8×8 grid, no overlap. Outputs `probs` and `p_stego` = 1 − p(cover). ONNX, run with tract | score per tile, combined per file | in training now |
| **M5 LSB steganalysis** | 1 (pixels) | exact decoded samples of lossless formats (PNG, BMP, TIFF), all channels including alpha, 8 and 16 bit, palette indices for indexed pictures; chi-square, RS and sample-pair statistics, then trees (FILIAML) | score per file | planned |
| **Watermark presence** (new) | 1 (pixels) | fixed-size crops in a fixed colour space; trained on pictures marked with the open schemes against clean and platform-recompressed pictures (labels are free, the marks are generated) | "carries a learned watermark of a known family", low | to be planned in filia-detect-train |
| Third-party watermark decoders | 1 or 3 | resize and normalisation exactly as the tool's reference code does | payload bits, presence | section 3 |

Points the M6 card must fix, because the training script does not say them (**open**, for
filia-detect-train):

- how tile scores become one file score (maximum, or mean of the top k), and that the threshold is
  set **per file**, not per tile;
- pictures smaller than 256 pixels, and edge tiles;
- progressive, arithmetic-coded and 12-bit JPEGs (the host's scan walker covers sequential Huffman
  only; the guest's reader covers more);
- that the coefficient reader in the guest is the one the training used (`jpeglib`), with a test
  vector in the card: a small JPEG, its expected tensor hash and the expected score.

Every card carries such a **test vector**. `filia models install` cannot run it (no decoding on the
host), so the first analysis guest of a batch runs all test vectors and the host compares the scores.
A mismatch turns the model off with a finding-free info line.

### 4.3 Evaluation gate

The standing gates of filia-detect-train apply (PLAN.md): a model is adopted only if it shows a
benefit over the rules alone, measured as recall at a false-alarm rate of **1e-4 per file**, on CPU.

- 1e-4 needs at least 10,000 clean files to be measured at all; the planned full run uses 100,000.
  With fewer, the report must say so.
- The clean set must contain what real libraries contain: camera photos, phone videos, and above all
  **files that went through platforms** (double compression), which the JPEG research report names as
  the main source of false alarms for M6.
- Watermark decoders pass the same gate for their presence test: how often does TrustMark's BCH check
  pass, or a known payload match, on 100,000 unmarked pictures. Expected to be near zero, but it is
  measured, not assumed.
- The evaluation data for the pixel stage is FRAW, produced by the decode guests (`pixels.keep`).
  That is what makes downloaded files safe to use on the training machines: those machines only ever
  see validated raw arrays, never the original files.

### 4.4 A model never lowers a finding

- The outcome type of the pixel stage has only two forms: "add a fact" and "add a finding of at most
  `low`". There is no form that removes, lowers or replaces. The exit code is not changed by a model.
- A test for every model: the result with the model is a superset of the result without it.
- "Not detected" is shown as "nothing found by tool X", never as "clean".
- The stage is **off by default**, opt-in per scan (`[pixels] enabled`), as section 0 already says for
  steganalysis.
- A watermark is not a danger. It is information, and mostly privacy information. I propose showing
  payloads in the privacy part of the report, with the catalogue's privacy class, at `info` or `low`.

---

## 5. Threats and mitigations

| Threat | Mitigation | What remains |
|---|---|---|
| **Decoder exploit** (the CVE-2023-4863 class; libheif, libde265, ffmpeg) | decoding only in the single-use jailed guest; memory-safe decoders first; one process per file with seccomp allow-list, rlimits, no path access; C decoders as separate narrowed processes; sensor and outside evidence | a chain of decoder bug, guest kernel bug and QEMU/KVM bug. Same as the existing sandbox |
| **Forged guest output** | the host parses only FRAW and FVR; cross-checks against the static scan and the file hash; optional second decoder in a second guest; results never lower findings; incomplete runs are never clean | a compromised decode guest can show the analysis other pixels than the file holds. It gains only "nothing extra found" |
| **Bug in the FRAW or FVR parser** | tiny safe-Rust parsers, checked arithmetic, fuzzing, a confined worker process | logic bugs; no memory corruption in safe Rust |
| **Hostile numbers in valid FRAW** against numpy, OpenCV, PyTorch | the analysis guest is single-use and has no network card; inputs have fixed types and ranges; tools run per process and uid | a bug in a numeric library reachable by pixel values alone: unlikely, and contained by the VM |
| **Model file attacks: pickle** | no model is ever loaded on the host; ONNX and safetensors preferred; pickles only inside the analysis guest with `weights_only=True`; hashes pinned to the vendor's published file | a hostile vendor file that the review missed, contained in a VM without network |
| **Model file attacks: ONNX** (external-data path traversal CVE-2022-25882 and CVE-2024-27318, read out of bounds CVE-2024-27319; custom operators) | single-file models only, passed as bytes; no custom-operator library is ever registered; an allow-list of operators checked by `filia-analyze` before loading; runs in the guest | bugs in the runtime's own operators |
| **Resource exhaustion** (225,000 × 225,000 PNG bomb, pixel floods, endless video, huge frames) | streaming decode; guards on time, memory, results disk and host temp space, each a finding; the declared-pixels-to-size ratio reported before decoding; per-uid disk quota on the host work folder (review item A4) | long runs up to the time budget; the scheduler runs them last |
| **Timing and side channels** | every VM single-use, one vCPU, KSM off, no shared memory between VMs (already so); FRAW carries no time stamps; the analysis machine holds no secrets besides the samples | cross-VM CPU side channels between two samples running at the same time. Low value for an attacker |
| **Privacy** | nothing leaves the machine: no network in the analysis guest, a sink without a route out in the decode guest, outbound traffic blocked on the host; FRAW lives in FILia's work folder and is deleted after the run unless the user keeps it; the result file holds payload bits and statistics, no pixels; no payload or soft-binding lookup at any vendor | a payload can itself be personal data (an account id). It is shown locally, marked as private, and an export can leave it out |
| **Supply chain of the tools** | archive date and base image digest pinned; PyPI and source files pinned by SHA-256; licence review per entry; the image is built by the user | a hostile release at the pinned version. Contained by the guests |
| **Licence traps** | code and weights reviewed separately; non-commercial weights not in the manifest by default; GPL and LGPL programs only as separate programs in the user-built image | the owner's planned hosted service makes non-commercial weights unusable there in any case |

### What the eBPF sensor should watch during decoding

A decoder has a very small normal behaviour: read the input, compute, write the output, exit. That
makes deviations strong signals. Per decoder program, with its own cgroup and baseline:

- any `execve`, any new process or thread (the decoders run single-threaded);
- any socket call, and any frame on the wire (the capture outside the guest);
- any path opened after the start phase; any write outside the output descriptor;
- anonymous memory made executable (`mmap` or `mprotect` with execute), `memfd_create`;
- `ptrace`, `bpf`, `io_uring`, `userfaultfd`, namespaces, mounts, set-uid calls, credential changes
  (`commit_creds`, review item B2);
- fatal signals (SEGV, BUS, ILL, ABRT, SYS) and kills by the memory limit or the time limit;
- the first use of each system-call number (review item B8): for a decoder this profile is a few
  dozen calls, and any new one is worth a line;
- processes left behind (`survivors`), sensor gaps, a missing end line, a guest kernel fault.

All of these are in the "never removed by a baseline" class for the tool `decode`, except the
first-use profile, which is baselined per decoder.

---

## 6. Rollout

The plan builds on the VM sandbox prototype (`crates/filia-sandbox/vm/`, PR #17). Phases 1 to 3 can
start on the shell prototype and move to the Rust backend with it. Days are working days for one
developer or agent with review, **estimates**.

### 6.1 Phases

**Phase 0: decisions and the static step (3–5 days)**

- Section 0 entries (6.3) after the owner's decisions (6.4).
- Static signals: `c2pa.soft-binding` algorithm, watermark actions, generator hints. Import of the
  soft-binding list into the catalogue (CC-BY-4.0, attribution). Vocabulary and rules in FILia-detect.
- `filia compare`, static part: metadata and container differences, hashes per compressed sample.
- Tests: generated files with soft-binding assertions for each listed algorithm family; two generated
  copies that differ only in metadata, only in one sample, and not at all.

**Phase 1: FRAW and still images (7–10 days)**

- `filia-raw` (format, writer, host parser), fuzz target, property tests.
- `filia-decode` for PNG, GIF, BMP, TIFF, WebP, JPEG pixels and JPEG coefficients; tool `decode` in
  init; the seccomp launcher; limits; findings of section 2.4; host cross-checks.
- Tests:
  - round trip: generated pictures (`filia-testkit`) → file → guest → FRAW → equal to the source
    pixels (exact for lossless formats, within tolerance for JPEG); determinism across two VMs;
  - coefficients from the guest equal the host's scan walker on baseline JPEGs;
  - **CVE-2023-4863**: the public trigger file (`bad.webp`, generated by `craft.c` from
    <https://github.com/mistymntncop/CVE-2023-4863>; the repository has **no licence**, so the file is
    generated or fetched by the tester and never committed). Expected: the safe decoder reports a
    decode error, the current `dwebp` does not crash, no other item appears;
  - **bombs**: `spark.png` (225,000 × 225,000 pixels from 6 MB,
    <https://www.bamsoftware.com/hacks/deflate.html>) and `lottapixel.jpg` (64,250 × 64,250 declared,
    <https://hackerone.com/reports/390>), or generated equivalents: a guard stop with coverage, the
    size-ratio finding, the host stays within its temp limit;
  - a test program `decodeprobe` in the image (like `fsprobe` and `netprobe` today): it segfaults,
    calls `execve`, opens a socket, maps executable memory, writes a FRAW stream with a wrong hash,
    a wrong length and wrong dimensions. Each must give exactly its finding;
  - forged FRAW from the fuzz corpus never reaches the analysis guest.

**Phase 2: more formats, video, audio (6–9 days)**

- JPEG XL (jxl-oxide), AVIF and HEIC through the C helpers, video frames and audio through the
  narrowed ffmpeg, audio through symphonia. Frame sampling and coverage facts.
- Second decoders and the decoder comparison (`pixel:decoder-mismatch`).
- Tests: malformed HEIC files (public crash reproducers of libheif and libde265, for example from
  OSS-Fuzz, kept outside the repository; a file made for a bug fixed in the pinned version must give a
  decode error, not a crash); a truncated MP4; a video whose frame size changes mid-stream; a picture
  that two decoders render differently; a long video against the time guard.

**Phase 3: analysis guest and the first watermark decoders (6–9 days)**

- `Dockerfile.analysis`, bundling, models disk, FVR, `filia-analyze`, tool wrappers.
- invisible-watermark DWT-DCT with the two known Stable Diffusion payloads; TrustMark with the ONNX
  decoders through the user's bundle (manifest entries after the licence review).
- Tests: pictures marked by the test itself with each tool (encoders are open) are found with the
  right payload; the same pictures after JPEG re-compression and resizing (recall is recorded, not
  asserted); unmarked pictures give "not found"; a missing or altered model turns the tool off; the
  analysis guest has no network device; a tool that hangs or crashes gives its status, not silence.

**Phase 4: FILia's own models (5–8 days, plus evaluation runs)**

- Model cards, test vectors, tract in `filia-analyze`; M6 when its training run has passed the gate,
  then M5; `pixels.keep` and the FRAW export for filia-detect-train.
- Tests: the card's test vector reproduces; a result with the model contains the result without it;
  the exit code is unchanged; the evaluation at 1e-4 on at least 10,000 clean files.

**Phase 5: Meta models, pixel differential, clean copy (6–9 days)**

- Video Seal, PixelSeal and AudioSeal with PyTorch in the analysis guest; presence tests calibrated.
- `filia compare`, pixel part and the control logic of section 3.6.
- `filia sanitize` if the owner allows it (images first).
- Later in this phase: `filia models convert` (ONNX export inside a guest).

**Phase 6: open-ended**

- The watermark-presence model; the 100,000-file evaluation; scheduler classes for pixel jobs;
  decode observations as features for M8; own test uploads for the catalogue with the differential
  method.

### 6.2 What can go wrong with the schedule

- Arch's pinned Python, PyTorch and onnxruntime versions may not fit a tool's requirements. Then that
  tool needs its ONNX conversion first, or waits.
- Video Seal's dependency list is heavy; its wrapper may take longer than TrustMark's.
- The Rust backend of the VM sandbox is not written yet; the pixel stage shares its scheduler, jail
  and result handling.
- The test host is itself a VM (nested KVM); timings there are relative only.

### 6.3 Proposed entries for ARCHITECTURE section 0

| Area | Decision (proposed) |
|---|---|
| Pixels | The static checks never decode pixels. A separate **pixel stage** (off by default, Linux only, part of the sandbox) reads pixels, JPEG coefficients and audio samples |
| Where bytes are decoded | Only inside a single-use sandbox guest. The host never runs an image, video or audio decoder and never loads a model |
| What crosses | Only **FRAW** (raw arrays, fixed header, computed lengths, SHA-256) from the decode guest, and only **FVR** verdict records from the analysis guest. Both are parsed by minimal safe-Rust parsers in a confined process |
| Where analysis runs | Watermark decoders and models run in a second single-use guest (analysis image, no network card) on validated FRAW. They never see the original file |
| Tools and weights | Tool code is installed by the user's `filia sandbox build`, pinned by version and SHA-256. Weights come only through `filia models bundle` and reach the guest on a read-only models disk. No pickle is ever loaded on the host |
| Guards | No size limit. Time, memory and disk guards stop a decode and are findings; coverage is reported |
| Decoder behaviour | A decoder crash, a seccomp kill, a guard stop, a decoder disagreement and an incomplete run are findings |
| Results | Pixel results add facts and findings of at most `low`. They never lower or clear anything, and "nothing found" is never "clean" |
| Watermarks | Declared marks (C2PA soft binding) are reported statically. Payloads are shown as bits with the catalogue's privacy class. FILia never resolves a payload or a soft binding at a vendor |
| Per-recipient marks | Proven by the differential method (`filia compare`), with a control download per account |
| Clean copy, kept FRAW | only if the owner allows the exception to "identification only" (6.4) |

### 6.4 Open questions for the owner

1. **Two guests or one?** I recommend two (decode, then analyse). It costs about one more boot per
   file. Is that accepted, with batching of validated FRAW as a later option?
2. **Sources of the analysis image.** May the user-run `filia sandbox build` fetch pinned packages
   from PyPI and pinned source archives from GitHub, in addition to distribution packages? Without
   this, only what Arch packages can be used.
3. **Clean copy.** May FILia write a sanitised copy into a folder the user names (`filia sanitize`)?
   This is an exception to rule 7. The same question for keeping FRAW as training data.
4. **Video frames.** Is a sampled check with stated coverage acceptable as the default, with "all
   frames" as an option?
5. **Audio.** Audio is deferred in section 0. AudioSeal and audio samples would bring it in. Now, or
   later?
6. **Non-commercial weights.** May entries with CC-BY-NC weights (Stable Signature, the COCO
   checkpoint of Watermark Anything) appear in the manifest for users who accept that licence, given
   the planned hosted service? I recommend no.
7. **Weights without a stated licence** (InvisMark's checkpoint, the RivaGAN files inside
   invisible-watermark). I recommend leaving them out until the vendors state a licence.
8. **Severity and place of watermark findings.** Info or low? In a privacy section of the report?
9. **A vulnerable test image.** Should a test-only image with an old libwebp (before 1.3.2) exist, to
   see a real exploit trigger and to produce training data for M8? It would never be used for scans.
10. **Own test uploads.** The differential method needs two accounts per platform. Who makes the test
    posts and downloads, and for which platforms first?
11. **A Rust port of DWT-DCT.** The method is small and MIT-licensed. A port would remove Python and
    OpenCV from that path. Wanted, or is the original tool enough?

### 6.5 What I could not verify

- CPU decode times of TrustMark, Video Seal, PixelSeal, Watermark Anything and AudioSeal (the vendors
  publish GPU figures or none).
- Whether Video Seal exports to ONNX, and whether tract supports every operator of the M6 export.
- Whether the pinned Arch packages of PyTorch and onnxruntime satisfy each tool; the installed size of
  PyTorch on Arch.
- The licence of the RivaGAN weights and of InvisMark's checkpoint; whether InvisMark's public
  checkpoint is what Microsoft uses in production.
- The licence of the two bomb test files and the nature of `nso.webp` in the CVE-2023-4863 repository.
- Whether an ONNX model file can make onnxruntime load a custom-operator library without an explicit
  call (the documentation only shows explicit registration).
- Whether bit agreement across frames is a sound presence test for Video Seal on unmarked video.
- The exact number of entries in the soft-binding list (87 and 96 in my two sources).
- The pure-Rust HEVC, H.264 and Opus decoders first published in 2026: their claims are their own and
  unaudited, so the plan does not rely on them.
- Several CVE numbers and package versions in this plan come from one research pass over NVD and the
  Arch package pages on 2026-12-18. Check them again when the image recipe is pinned.

### 6.6 Sources (all accessed 2026-12-18)

- invisible-watermark: <https://github.com/ShieldMnt/invisible-watermark>; SDXL payload:
  `diffusers/pipelines/stable_diffusion_xl/watermark.py`; SD 1.x payload: CompVis
  `scripts/txt2img.py`.
- TrustMark: <https://github.com/adobe/trustmark> (README, `python/`, `rust/`, `c2pa/README.md`).
- Video Seal, PixelSeal, ChunkySeal: <https://github.com/facebookresearch/videoseal>; model card
  <https://huggingface.co/facebook/video_seal>.
- Watermark Anything: <https://github.com/facebookresearch/watermark-anything>.
- Stable Signature: <https://github.com/facebookresearch/stable_signature>.
- AudioSeal: <https://github.com/facebookresearch/audioseal>; <https://huggingface.co/facebook/audioseal>.
- InvisMark: <https://github.com/microsoft/InvisMark>.
- SynthID: <https://deepmind.google/technologies/synthid>.
- C2PA soft-binding list: <https://github.com/c2pa-org/softbinding-algorithm-list>; specification 2.2:
  <https://spec.c2pa.org/specifications/specifications/2.2/specs/C2PA_Specification.html>.
- PyTorch `torch.load`: <https://docs.pytorch.org/docs/2.6/generated/torch.load.html>.
- ONNX external data security: <https://onnx.ai/onnx/repo-docs/ExternalDataSecurity.html>; CVE records
  at `https://nvd.nist.gov/vuln/detail/<ID>`.
- ONNX Runtime API: <https://onnxruntime.ai/docs/api/python/api_summary.html>.
- Rust crates: `https://crates.io/crates/<name>` for image, png, gif, image-webp, tiff, zune-jpeg,
  jxl-oxide, rav1d, symphonia, tract-onnx, seccompiler, landlock.
- Arch packages: `https://archlinux.org/packages/extra/x86_64/<name>/` for libjpeg-turbo, libwebp,
  libheif, libde265, dav1d, libjxl, ffmpeg, onnxruntime-cpu, python-onnxruntime-cpu.
- jpeglib: <https://github.com/martinbenes1996/jpeglib>.
- CVE-2023-4863 trigger and write-up: <https://github.com/mistymntncop/CVE-2023-4863>;
  <https://blog.isosceles.com/the-webp-0day/>.
- Dangerzone: <https://github.com/freedomofpress/dangerzone>; Qubes image converter:
  <https://github.com/QubesOS/qubes-app-linux-img-converter>; Chromium "Rule of 2":
  <https://chromium.googlesource.com/chromium/src/+/main/docs/security/rule-of-2.md>.
- Local: `FILia/AGENTS.md`, `FILia/docs/ARCHITECTURE.md` section 0, `FILia/docs/SANDBOX.md`,
  `FILia/docs/ANALYSIS-HOST.md`, `FILia/crates/filia-sandbox/vm/`, `FILia/docs/research/`,
  `reports/platform-markers/provenance-ai-devices.md` and `meta.md`,
  `FILia-detect-train/docs/PLAN.md`, `train/m6_jpeg_stego.py`, `export/onnx_export.py`.
