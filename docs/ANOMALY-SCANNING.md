# FILia – Anomaly scanning of photo and video files

> **Since 0.1.5 the inspection works in five stages** (section 9): it also covers PDFs and
> archives, follows every file through its whole length without a size limit, and checks the
> files inside archives. Sections 1–8 describe how the add-on started; where they mention an
> 8 MiB budget or "photos and videos only", section 9 applies.

Status: **implemented** on branch `anomaly-scan` as an opt-in add-on (`inspect.enabled = true`
in the scan configuration, `filia inspect`, `filia rules`, `filia bench`, Findings page in the web UI;
since 0.2 every setting below is a key of the `[inspect]` table, see
[ARCHITECTURE.md §6.5](ARCHITECTURE.md#65-scan-configuration-files--02)). The rule
rules live in the repository [FILia-detect](https://github.com/bevisalabs/FILia-detect), included as
the submodule `detect/` and built into the binary ([RULES.md](RULES.md)). The duplicate scan, rescans, the web UI and the
byte comparison stay as they are. Sections 1–5 are the original evaluation; section 6 lists what
was built and where it differs from the proposal.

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

`filia scan … --inspect quick|full [--rules DIR]…` (the original proposal; as built, the
settings are the `[inspect]` keys of the scan configuration).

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
  (neon style, filters by severity/check/type; **show bytes** on a finding shows what the rule
  matched: the text, e.g. a script, with the match highlighted, its hex dump, and the file on
  disk around it, in `filia serve`). An
  option `--fail-on high` returns a non-zero exit code, for use in scripts.

## 5. Safety of the scanner itself

The inspector parses hostile files by design. It is written in safe Rust (`forbid(unsafe)`),
decodes no pixels or video frames, never executes or interprets content, caps sizes, counts
and nesting depth, and its parsers get fuzz tests (cargo-fuzz) in CI. YARA-X is a memory-safe
Rust engine; rules run in its own limits (timeouts per file).

## 6. What was built

| Part | State |
|---|---|
| Opt-in add-on | nothing runs unless `inspect.enabled = true` (scan) or `filia inspect` is used |
| Format checks | JPEG, PNG, GIF, WebP/AVI (RIFF), HEIC/AVIF/MP4/MOV/3GP/CR3 (ISO BMFF), TIFF; type detection for further formats incl. Matroska, BMP, JPEG XL |
| Legitimate trailers | Google/Samsung motion photos, Samsung `SEFT`, zero padding |
| Rules | own TOML format (see below), ruleset `filia-media` with 24 rules in 6 categories and 51 test cases, in the separate repository FILia-detect (submodule `detect/`, bundled at build time); `inspect.rules = ["PATH"]` loads a newer checkout or own rules |
| Results | stored in the `.filia` file (schema 3), CLI summary, Findings page with severity, rule and text filters, "why?" explanations, rescan reuse for unchanged files, `--fail-on` for scripts |
| Safety | no pixel decoding, no external programs, 8 MiB read budget per file, nesting and item limits, 18,000 mutated files in the tests without a panic |
| File names (0.1.3) | the name of every file, with bash parsing and Unicode checks; ruleset `filia-names` with 61 rules in 8 categories in FILia-detect ([RULES.md](RULES.md#file-names-filia-names)) |
| Parallel runs (0.1.4) | files on `performance.threads` workers (also in a scan), `performance.split_rules` spreads the rules of one file over the threads; output in path order whatever the setting; `filia bench` times every setting, checks they agree and recommends one |
| Configuration (0.2) | `[inspect]`: `enabled`, `scope` (`"media"`; `"content"`: also every file whose first bytes are a known format, whatever its extension; or `"all"`: every file by content), `rules`, `time_limit`, `open_archives`; reserved `[inspect.yara]`, `[inspect.magika]`, `[inspect.model]`; the sandbox is `[sandbox]`, phase 5 of a scan (ARCHITECTURE 6.7, SANDBOX.md); findings are reused on a rescan only with the same rulesets and settings |
| Not done | ClamAV (declined), documents and scripts (later), fuzzing with cargo-fuzz (mutation test only) |

**Own rule format instead of YARA-X.** YARA-X would add wasmtime and a large build to FILia, and
YARA rules see only bytes: they cannot ask "is there data after the end of this JPEG" without
re-implementing format parsing in the rule language. FILia's format checks already know the
structure and pass it to the rules as signals and text regions, so short TOML rules are enough.
YARA could still be added later as a second rule kind for byte signatures.

**Measured on real files.** Genuine files written by PIL, ffmpeg and ImageMagick (JPEG baseline,
progressive, with EXIF and XMP; PNG with text; GIF still and animated; WebP lossy, lossless and
animated; TIFF; BMP; AVIF; MP4 normal, fast-start, fragmented and HEVC; MOV; MKV; WebM; AVI; 3GP)
and 122 system PNG icons gave **0 findings**. Attack variants built from the same files were all
found: JPEG+ZIP, JPEG+PHP, MP4+ELF, a PNG named `.jpg`, a shell command in a PNG text chunk,
script in an MP4 comment, DjVu named `.jpg`, a file name ending in `|`.

## 7. Original plan

1. **A1** – type detection and extension mismatch, trailing data, embedded signatures for
   JPEG, PNG, GIF, WebP, HEIC/AVIF, TIFF/RAW, MP4/MOV; findings in report, CLI and UI.
2. **A2** – structure walks with bounds checks; metadata text extraction and the command /
   code checks; fuzz tests; a test corpus of crafted files (DjVu-as-JPG, MVG-as-PNG, PHP-in-GIF,
   JPEG+ZIP, out-of-bounds lengths, JSON in maker notes, motion photos as allowed case).
3. **A3** – YARA-X with external variables, bundled rules, `--rules DIR`, per-watch setting.
4. **A4** – Matroska/AVI, more RAW formats, rescan reuse of findings, `--fail-on`, optional ClamAV.

## 8. Decisions (answered)

1. **Add-on, only on request**, but easy to apply (one option).
2. **Bundled ruleset**, prepared to move to a separate git repository later (`--rules DIR`).
3. **Photos and videos first.**
4. **No ClamAV** and no antivirus scanning: FILia reports anomalies; how to examine them further
   is decided later.

## 9. Five stages (0.1.5)

The plan of 17 December 2026 (decisions: reuse open-source projects, no size limit, never skip
compressed data, models and the sandbox optional, fully offline). Scope: malicious media files
(photos, videos) and PDF; Office formats are out, audio comes later.

| Stage | What | Built from | State |
|---|---|---|---|
| 1 Identify | the real type from the content, whatever the name | FILia's own signatures (≈40 types, incl. the dangerous look-alikes), [`file-format`](https://crates.io/crates/file-format) (MIT/Apache, ≈200 types) as fallback; Magika (AI) optional later | done |
| 2 Unpack and walk (opening archives: opt-in until the sandbox) | follow the structure through the whole file; open archives, compressed streams, PDF attachments and appended data, and check each like a file on disk | `zip`, `sevenz-rust2`, `tar`, `flate2`, `bzip2` (libbz2-rs), `lzma-rust2`, `ruzstd`, `lopdf`: all pure Rust | done; RAR is recognised but not opened (finding FM-066); coded data of JPEG, PNG and H.264/HEVC checked (FM-090…092) |
| 3 Rules | signals and text become explained findings | FILia-detect TOML rules; [yara-x](https://github.com/VirusTotal/yara-x) (BSD-3) for YARA rule sets the user installs | 21 new rules: FM-060…066 archives, FM-070…079 PDF, FM-080 YARA, FM-090…092 coded data |
| 4 Tree model | flags what no rule explains | trained in FILia-detect-train on `filia features` | features done, model later |
| 5 Sandbox | opens a file with the real decoders under Linux isolation | Landlock/seccomp, gVisor | later, opt-in |

**No size limit.** The 8 MiB read budget is gone. Walks read headers and windows and follow
the structure to the end of the file: JPEG scans are walked to the real end of the image (so a
ZIP appended behind 100 KiB of other data is found; the extra images of the Multi-Picture Format
are recognised as part of the photo), GIF blocks to the trailer, TIFF directories wherever they
are. Only time and memory are guarded: one structure may hold at most 64 MiB in memory at once,
and a file, with everything inside it, may take `inspect.time_limit` (default 300 seconds) and
write `inspect.temp_limit` of unpacked data to temporary files (default `"64GiB"`). Each stop is
a finding (FM-024) that says which guard stopped it, never a silent skip. PDFs up to 64 MiB are
also parsed by lopdf; larger ones get the keyword and stream scan through the whole file and a
finding that scripts and attachments were not extracted.

**Coded data.** The checks also look inside the coded image and video data, not only at the
segments, chunks and boxes around it. JPEG: quantization and Huffman tables, frame and scan
headers are checked against what the standard allows, and the Huffman data of sequential
(baseline and extended) JPEGs is decoded block by block with constant memory, without building
the image; data that does not decode is FM-091, bytes after the last block of a scan (where no
encoder writes anything) are FM-092. Progressive and lossless scans get the table checks only.
PNG: the header values, the checksum of every chunk, and the image data inflated as one stream,
with every row filter checked and the amount compared with what the header needs; more data, or
data after the end of the zlib stream, is FM-092 (screenshots cropped by tools with the
acropalypse bug carry the uncropped image there). MP4/MOV/3GP: the H.264 decoder configuration
(`avcC`) is checked and its sequence and picture parameter sets are parsed with
[`h264-reader`](https://crates.io/crates/h264-reader) (MIT/Apache); the HEVC configuration
(`hvcC`) is checked down to every NAL unit header. Values no encoder writes are FM-090. A 24 MP
JPEG takes about 0.1 s, a 33 MB PNG about 0.3 s.

**Scope by name and content.** `inspect.scope` says which files are read:

- `"media"` (the built-in default without a configuration file): photos, videos, PDFs, archives
  and compressed files **by extension**, every other file by its name only.
- `"content"` (the default of `filia config init` and of `docs/filia.example.toml`): those, and
  every file whose first 4 KiB are a format FILia knows, whatever its name
  (`detect::known_by_content`: stage 1's own type table, which includes programs, scripts and
  markup, plus archive and compressed formats that only the `file-format` crate knows, such as
  CAB, ISO, LZH, so that their files are reported as not checked instead of passing silently).
  A JPEG with a ZIP appended called `notes.dat`, or a ZIP called `holiday.bin`, is checked
  completely, like `photo.jpg` and `backup.zip`. Deciding takes one bounded read of the first
  4 KiB, however large the file; the walks after it stream as before.
- `"all"`: every file by content, whatever it is.

Each scope has its own setting tag (`setting:scope=media`, `…=content`, `…=all`), so a rescan
never reuses findings of another scope; results without coverage (older versions) are not reused
either.

**Coverage.** Findings say what was found; coverage says where nothing could have been found.
Every inspected file gets one level:

| Level | Meaning |
|---|---|
| `full` | name and whole content checked, with every file inside it; an archive counts only when it was opened (signal `unpack:opened`) and all its files were checked |
| `partial` | content checked, but a part was not: an archive or PDF attachment that was not opened (opening off, RAR, a format FILia cannot open, more than 16 levels deep), encrypted or damaged members, an encrypted or unparsable PDF, a guard (time, temporary space, memory) that stopped the check. The reasons say which, and where (`data after the end of the JPEG image: …`) |
| `name_only` | by design: the extension is not one of a photo, video, PDF or archive (`"media"`), or the content is no format FILia knows (`"content"`) |
| `none` | the content could not be read; the name is still checked |

The levels come from the same signals as the findings FM-024, FM-061, FM-064…066 and FM-078
(which stay as they are), gathered per file over the file and everything inside it. In the JSON
report, `inspection.coverage` holds one entry per inspected file and `inspection.covered` the
counts:

```json
"covered": {"full": 2, "partial": 1, "name_only": 30, "none": 0},
"coverage": [
  {"file": 4, "level": "partial", "stages": ["name", "identify", "walk", "rules"], "content": "jpeg",
   "inside": 1, "reasons": ["data after the end of the JPEG image: the files inside the ZIP archive were not checked: …"]},
  {"file": 5, "level": "name_only", "stages": ["name", "identify", "rules"], "content": "html",
   "reasons": ["the content (text) is not a format FILia checks: only the name was checked (inspect.scope = \"all\" checks every file by content)"]}
]
```

`stages` lists the stages that ran (`name`, `identify`, `walk`, `rules`), `content` the type found
in stage 1, `inside` how many files inside it were checked. The `.filia` file keeps the coverage
(table `coverage`, schema 5). `filia scan --inspect` prints one line per scan, e.g. `Coverage: 2
files fully inspected, 1 partly, 30 by name only, 0 not inspected`, and lists files that could not
be read; `filia inspect` prints the same line and the reasons under every partly checked file, also
when it has no finding. The Findings page shows the counts.

**Archives.** Every archive or compressed file gets a finding of its own (FM-060, low), so it can
be looked at separately. Whatever was not opened gets a medium finding (FM-066): an archive while
opening is off, RAR, and a PDF that was not fully checked. A check stopped at a guard (FM-024) and
an encrypted PDF (FM-078) are medium too, so `--fail-on medium` catches every incomplete check,
and the default selection of phase 5 (`sandbox.min_severity = "medium"`) sends these files to the
sandbox. The signal `unpack:opened` records that an archive was opened; coverage uses it (see above). Opening archives and PDF attachments is **off by default**
(`inspect.open_archives = true` turns it on; decision of 17 Dec 2026): ZIP, 7z and RAR unpackers are favourite
exploit targets, so opening should run in the stage 5 sandbox first. The unpacking libraries are
memory-safe Rust and panics are caught, but that is not a sandbox. When it is on, each archive is
opened: each file inside goes through stages 1–3 again, archives
inside archives too (up to 16 levels, FM-065 beyond). Their findings carry the way in, e.g.
`in backup.tar › x/poly.jpg › data after the end of the JPEG image › payload.jpg: …`. Members
larger than 32 MiB are unpacked to a temporary file that is deleted right after its check. The
folders on a member's path are checked as names too, and names that are not valid UTF-8 are
reported. Old tar archives without the `ustar` mark are recognised by their header checksum.
Encrypted members (FM-061), decompression bombs (more than 100× and 256 MiB, FM-062, still
unpacked), paths that leave the target folder (FM-063, "Zip Slip") and damaged parts (FM-064)
are findings. Data appended after an image is opened the same way when it is a file of its own
(an archive, a document, another image or video).

**PDF.** A keyword scan in the manner of pdfid runs through the whole file and through every
compressed stream that holds PDF syntax (so object streams can't hide objects), with `#xx`
escapes decoded; lopdf then extracts the script text (searched by the code rules) and attached
files (checked as files of their own), and checks every parsed dictionary for the same
keywords, so an action in an object stream with any filter lopdf decodes is found too. Scripts
are searched whole, in overlapping parts of 1 MiB. Any JavaScript, launch, submit or import action, attached
file, Flash or XFA form is reported (FM-070…074), escapes used to hide a keyword are high
(FM-075), automatic actions and encryption are low or info.

**`filia features`** (hidden command): one JSON line per file and per file inside it, with
the facts of stages 1–2 as numbers (name statistics, every signal as a count, sizes, metadata
and trailing data, members and unpack ratio, an entropy profile in 64 KiB windows through the
whole file), format markers counted in the raw bytes in the manner of pdfid (`bytes.*`: PDF
objects, streams and action names, image, archive, executable and script signatures, with the
offset of the first and the distance of the last from the end for some), the files inside it
summed up all levels down (`inner.*`: how many, how deep, every signal, the largest trailing data
and name oddities), the rules that fire and their highest severity. The line of a file comes
after the lines of the files inside it, so a model can score one line per file.
FILia-detect-train builds its training data with it, so the models see exactly what FILia
computes. `schema` (now 2) is raised when a feature changes meaning.

**Third-party models and rule sets.** FILia bundles none (their licences stay with the user)
and downloads nothing while it scans. `filia models bundle` runs on a machine with internet
access: it shows each entry's licence and records the acceptance, downloads from the original
source only, checks the pinned SHA-256 and writes a tar. `filia models install` on the scanning
machine checks every file again and records what it installed (`installed.toml`); scans only use
files that still match it. The list is `crates/filia-models/models.toml`, compiled in, and is
maintained in FILia-detect-train, which records each entry's licence (restrictive ones are
listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md), not left out). Role `yara-rules`: YARA rule sets
(`.yar`, or a ZIP of them) compiled by yara-x at start and run on every file and every file
inside it (scanned from disk when it is one, otherwise in memory); each matching rule is
FM-080 (medium), naming the rule and the rule set. Magika (stage 1) will come the same way.
