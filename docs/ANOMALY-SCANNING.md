# FILia – Anomaly scanning of photo and video files (proposal)

Status: **proposal** on branch `anomaly-scan`. Nothing is implemented yet; the decisions at the
end are open. The duplicate scan, rescans, the web UI and the byte comparison stay as they are.

## 1. What can be dangerous in a photo or video file

Media files are opened by many programs: thumbnailers, photo managers (immich, digiKam,
Photos), metadata tools (exiftool, ImageMagick), video tools (ffmpeg). Most attacks do not
target the viewer of the picture but the **parser** that processes it. Known patterns:

| Pattern | Real examples | What it looks like in the file |
|---|---|---|
| **Disguised format**: the extension says image, the content is another format that a tool handles dangerously | ExifTool CVE-2021-22204 (DjVu annotations evaluated as Perl, exploited against GitLab via a ".jpg"); ImageMagick "ImageTragick" CVE-2016-3714 (MVG/SVG with commands, as ".jpg"/".png") | magic bytes do not match the extension (`AT&TFORM…DJVU`, `push graphic-context`, `<svg`) |
| **Payload in metadata** that a tool interprets | the immich fix of Dec 2026 (PR #34126, "RCE through exiftool when uploading files"): it stops exiftool from parsing embedded JSON metadata (`-api IgnoreGroups=JSON`); the test writes JSON into a Xiaomi maker-note field of a JPEG renamed to `.jpg` and `.mp4` | JSON, script or shell syntax inside EXIF/XMP/IPTC/comment/maker-note fields |
| **Malformed structure** that triggers a decoder bug | libwebp CVE-2023-4863 (Huffman tables, exploited in the wild); FORCEDENTRY CVE-2021-30860 (JBIG2 in a file named `.gif`); many ffmpeg/libheif CVEs | length fields that point beyond the file, impossible table sizes, chunks/boxes in wrong order, nesting too deep |
| **Appended or embedded payload** (polyglot) | "GIF89a…<?php" web shells; JPEG+ZIP/JAR polyglots; images carrying executables | data after the format's end marker (JPEG EOI, PNG IEND, GIF trailer), or `MZ`/`ELF`/`PK` signatures inside |
| **File name tricks** | ExifTool CVE-2022-23935 (a file name ending in `|` executed as a command) | shell metacharacters in file names |

A scanner cannot prove a file safe, and an unknown decoder bug (a zero-day) shows up only if
its trigger is also a structural anomaly. What it can do well: find files that are **not what
they claim to be**, that **carry data a picture does not need**, or that are **broken in ways
real cameras never produce** – which covers every row above.

## 2. Do such scanners exist?

Yes, but none does this for a photo/video library, offline, format-aware, combined with a file
inventory:

| Tool | What it does | Fit for FILia |
|---|---|---|
| **YARA / YARA-X** (VirusTotal) | Pattern-matching **rule engine**, the de-facto standard for malware and exploit signatures. Large public rulesets exist (e.g. Florian Roth's *signature-base*, Elastic, ReversingLabs), including rules for exploit files such as the ExifTool DjVu one. | **Embeddable:** `yara-x` is a pure-Rust crate (BSD-3-Clause, v1.25.0), 99 % compatible with YARA rules. It is not format-aware by itself; rules see bytes. |
| **ClamAV** | Antivirus with a signature database; `--alert-broken-media` flags malformed JPEG/PNG/GIF/TIFF headers. | External program (GPL), optional if installed; no video, no extension checks. |
| **Magika** (Google) | Deep-learning **content-type detection**, also as Rust crate (Apache-2.0, v1.1.0). | Good for "is this really a JPEG?" on unusual files; adds a model of a few MB to the binary. |
| **exiftool `-validate`** | Reports metadata structure problems of images. | External (Perl) – and exiftool itself is the attack target above; run only if the user asks. |
| **polyfile, binwalk, ImSan (ORNL), OPSWAT (commercial)** | Polyglot / embedded-file detection and sanitizing. | Research and commercial tools; ideas, not components. Research (ORNL, 2024) found existing tools often miss polyglots; image polyglots are the most common. |

## 3. Recommended approach: three layers, all read-only, opt-in

`filia scan … --inspect quick|full [--rules DIR]…` (and the same setting per watch).

**Layer 1 – built-in format checks (Rust, no rules needed).** FILia knows the structure of the
formats that matter and checks what real cameras and phones produce:

* *Type vs extension*: an own table of signatures for ~30 formats (JPEG, PNG, GIF, WebP,
  HEIC/AVIF, TIFF and RAW family (DNG, CR2/CR3, NEF, ARW), MP4/MOV/3GP, MKV/WebM, AVI, plus the
  dangerous look-alikes: DjVu, SVG, MVG, PostScript/EPS, PDF, JBIG2, ZIP/JAR, ELF/PE/Mach-O,
  shell scripts). Finding: `disguised-format` (e.g. DjVu named `.jpg`) – high severity.
* *Structure walk* per format, reading only headers: JPEG segment chain to EOI, PNG chunks
  (lengths, CRC, IEND), GIF blocks to the trailer, WebP/AVI RIFF chunk sizes, ISO-BMFF boxes
  (MP4/MOV/HEIC/AVIF: box sizes, nesting depth, known types), Matroska EBML sizes, TIFF IFD
  bounds. Findings: `length-out-of-bounds`, `bad-crc`, `nesting-too-deep`, `unknown-structure`.
* *Trailing data* after the end marker, with its own type (`trailing-zip`, `trailing-script`,
  `trailing-executable`, or just `trailing-data` with size). Known legitimate trailers are
  allowed (e.g. Samsung/Google motion-photo video after a JPEG, Apple MakerNote data).
* *Embedded signatures* of executables/archives/scripts inside metadata blocks.

**Layer 2 – metadata text checks.** Extract the text-bearing parts (EXIF strings, XMP, IPTC,
JPEG/PNG comments and text chunks, maker-note strings, MP4 `udta`/`meta` boxes) and look for
command or code syntax: shell (`$(…)`, backticks, `|` at the end, `; rm`, `curl … | sh`), Perl
`eval`/`system`/`qx`, PHP `<?php`, JavaScript/HTML `<script`, JSON blobs in fields that are not
JSON (the immich case), very long or binary values in text fields. **Why not grep every byte
for commands?** Compressed pixel and video data is close to random; short patterns occur by
chance in every large file (thousands of false alarms per TB). Restricting text patterns to the
places where text belongs (metadata, trailing data, text files) keeps them meaningful. For
non-media files (scripts, documents) the whole file is text and is checked as such.

**Layer 3 – rule files (YARA-X), optional.** `--rules DIR` loads `.yar`/`.yara` files: the
user's own or public rulesets. FILia passes what it learned in layers 1–2 as external
variables (`filia_ext`, `filia_type`, `filia_trailing`, …), so rules can be precise
("type is DjVu and extension is jpg"). A small **bundled default ruleset** covers the known
cases above. Rule sets are never downloaded by FILia (it runs offline); the user puts them in a
folder, e.g. `~/.local/share/filia/rules/`.

**Optional external engines** (off by default): ClamAV (`clamscan --alert-broken-media`) if
installed. FILia never runs exiftool, ImageMagick or ffmpeg on the files – they are what the
attacks target.

## 4. Cost and integration

* `--inspect quick` (layers 1–2): the first 50 KiB are already read for the duplicate scan
  and hold the headers and most metadata; FILia additionally reads the last 64 KiB (trailing
  data) and, for MP4/MOV/MKV, the box/element headers by seeking (a few KiB). Roughly
  +130 KiB per media file: for 300k files ≈ 40 GB of extra reads, done in the same pass.
* `--inspect full` (layer 3 on whole files): reads every byte of every inspected file once
  (≈ 1 TB). Worth it on new or changed files; rescans (`--update`) reuse findings of unchanged
  files, so later runs only inspect what changed.
* Results go into the result file (new table `findings`: file, check/rule, severity, offset,
  detail), the CLI prints a summary like the read issues, the web UI gets a **Findings** page
  (neon style, filters by severity/check/type; the byte view shows a finding's offset). An
  option `--fail-on high` returns a non-zero exit code, for use in scripts.

## 5. Safety of the scanner itself

The inspector parses hostile files by design. It is written in safe Rust (`forbid(unsafe)`),
decodes no pixels or video frames, never executes or interprets content, caps sizes, counts
and nesting depth, and its parsers get fuzz tests (cargo-fuzz) in CI. YARA-X is a memory-safe
Rust engine; rules run in its own limits (timeouts per file).

## 6. Plan

1. **A1** – type detection and extension mismatch, trailing data, embedded signatures for
   JPEG, PNG, GIF, WebP, HEIC/AVIF, TIFF/RAW, MP4/MOV; findings in report, CLI and UI.
2. **A2** – structure walks with bounds checks; metadata text extraction and the command /
   code checks; fuzz tests; a test corpus of crafted files (DjVu-as-JPG, MVG-as-PNG, PHP-in-GIF,
   JPEG+ZIP, out-of-bounds lengths, JSON in maker notes, motion photos as allowed case).
3. **A3** – YARA-X with external variables, bundled rules, `--rules DIR`, per-watch setting.
4. **A4** – Matroska/AVI, more RAW formats, rescan reuse of findings, `--fail-on`, optional ClamAV.

## 7. Decisions needed

1. Default depth: `quick` for every scan, or only on request?
2. Rules: bundled defaults + user folder (recommended), or also a documented command to fetch a
   public ruleset (still no automatic downloads)?
3. Scope: photos and videos first (recommended), or also documents (PDF, Office) and scripts?
4. ClamAV integration if installed: yes or no?
