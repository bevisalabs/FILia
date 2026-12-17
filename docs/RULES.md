# FILia rule files

The inspection add-on (`filia scan --inspect`, `filia inspect`) reports anomalies in photo and
video files. *What* counts as an anomaly is defined in rule files, not in code. FILia ships one
ruleset, `filia-media`, built into the binary
(`crates/filia-inspect/rules/media.toml`). More rule files can be loaded with `--rules`.

The rule files are self-contained on purpose: the bundled ruleset can later move to its own git
repository and be loaded from a checkout, without changing FILia.

## How a file is checked

1. **Scope:** by default only files with a photo or video extension are checked (`jpg`, `heic`,
   `png`, `mp4`, `mov`, `mkv`, …). `filia inspect --all-files` checks every file.
2. **Built-in format checks** (Rust, no rules involved) look at the file without decoding any
   pixels. They read at most 8 MiB per file (head, tail and metadata). They produce:
   - **signals**: facts such as "the content is DjVu, the name says .jpg" or "data after the
     end of the image", each with a detail text and a byte offset;
   - **regions**: pieces of text in the file where code does not belong (see below).
3. **Rules** turn signals and text matches into **findings** with a severity.

FILia never runs exiftool, ImageMagick, ffmpeg or any other program on the files, and it never
changes them.

## Format

```toml
[ruleset]
name = "my-rules"            # unique among loaded rulesets
version = "2026.12.1"
description = "What this set is for"

[[rule]]
id = "MY-001"                # unique among all loaded rules
severity = "high"            # info | low | medium | high
title = "Short title shown in lists"
description = "Why this matters; shown under 'why?' in the web page"
references = ["CVE-2021-22204"]          # optional
signals = ["disguised:djvu"]             # optional, see the list below
text = '''(?i)<\?php'''                  # optional regular expression
regions = ["metadata", "trailing"]       # optional, where `text` is searched
types = ["jpeg", "png"]                  # optional, only these detected formats
```

A rule needs `signals`, `text`, or both:

- **`signals`**: the rule fires if *any* listed signal is present. A trailing `*` matches a prefix
  (`"trailing:*"`).
- **`text`**: a regular expression ([Rust `regex` syntax](https://docs.rs/regex), applied to
  bytes; size limit 1 MiB per compiled expression). The rule fires on the first match.
- **Both:** the rule fires only if a signal is present *and* the text matches.
- **`types`**: if set, the rule only applies to files whose *content* was detected as one of
  these formats.

Errors are reported with the file and the rule id: duplicate ids, a ruleset loaded twice, a
rule with neither `signals` nor `text`, unknown regions, invalid regular expressions.

### Regions

| Region | What it contains |
|---|---|
| `metadata` | EXIF/TIFF text tags, XMP, IPTC, JPEG comments and APP segments, PNG text chunks, GIF comments, WebP EXIF/XMP, MP4/MOV text and `uuid` boxes |
| `trailing` | data after the format's end (after JPEG EOI, PNG IEND, GIF trailer, the last MP4 box, the RIFF size), except legitimate trailers |
| `content` | the first MiB of files whose content is a risky format (DjVu, SVG, MVG, PDF, script, …) |
| `name` | the file name |

The default is `metadata`, `trailing` and `content`. Compressed image and video data is never
searched: it is nearly random, and short patterns would match by chance in large files.

### Signals

| Signal | Meaning |
|---|---|
| `disguised:<type>` | the content is a risky format with a photo/video extension. `<type>`: `djvu`, `svg`, `mvg`, `xml`, `html`, `pdf`, `postscript`, `jbig2`, `executable`, `script`, `php`, `archive` |
| `mismatch` | the content is another photo/video format than the extension says (PNG named `.jpg`) |
| `unknown-type` | the content is no known format |
| `trailing:<kind>` | data after the end of the image or video. `<kind>`: `executable`, `script`, `archive`, `document`, `image`, `video`, `text`, `unknown` (zero padding up to 4 KiB is ignored) |
| `embedded:executable`, `embedded:archive` | an executable or archive signature inside metadata |
| `bounds` | a length or offset points beyond the data |
| `depth` | boxes or chunks nested too deep (more than 16 levels) |
| `crc` | a PNG text chunk with a wrong checksum |
| `truncated` | the file ends early (an interrupted copy) |
| `limit` | the file is too complex to check completely within the read budget |
| `motion-photo`, `samsung-trailer` | a legitimate trailer was recognised (Google/Samsung motion photo, Samsung `SEFT`); informational, not used by the bundled rules |

Detected content types (for `types`): `jpeg`, `png`, `gif`, `webp`, `bmp`, `tiff`, `heic`,
`avif`, `jxl`, `cr3`, `mp4`, `mov`, `3gp`, `avi`, `riff`, `matroska`, `mpeg`, plus the risky
types listed under `disguised:`.

## Loading rule files

```sh
filia rules                                # list the bundled rules
filia rules --rules ~/filia-rules          # list bundled + your own, and check them
filia inspect ~/Pictures --rules ~/filia-rules
filia scan ~/Pictures --inspect --rules ~/filia-rules -o photos.filia
filia watch add photos ~/Pictures --inspect --rules ~/filia-rules
```

`--rules` takes a folder (all `*.toml` files in it) or a single file, and can be repeated. The
bundled ruleset is always loaded. A rescan reuses the findings of unchanged files only if the
same rulesets in the same versions are loaded; otherwise every file is checked again.

## A separate rules repository (planned)

The rule files depend only on the format above and the signal names, so a repository such as
`filia-rules` can hold them:

```
filia-rules/
  media.toml          # moved from crates/filia-inspect/rules/
  documents.toml      # later: PDF and Office
```

Users then `git clone` it and pass `--rules filia-rules`. FILia itself never downloads rules:
it runs offline. Raise the `version` of a ruleset on every change so rescans notice it.
