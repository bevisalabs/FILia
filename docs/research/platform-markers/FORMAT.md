# Common format for the platform-marker research notes

Every researcher writes one file in this folder and uses exactly this structure, so the notes can be
merged into one catalogue.

**Priority (owner, 18 Dec 2026, a project rule):** all metadata is interesting, but the main interest
is whether a file carries **private information about the sender or about the account that
downloads or receives it**: account/user ids, post/message ids that resolve to a person, names,
contact data, device ids or model, GPS, per-recipient or per-download watermarks, timestamps tied
to an action. Start each file with a section **"Privacy-relevant markers first"**, ordered by how
directly they identify a person.

## Per platform: a short section
- What the platform does to uploaded / forwarded / downloaded **images** and **videos** (re-encode or
  not, "send as file" exceptions, resizing, quality, metadata stripped), with source and date.

## Marker table (one row per marker)
| id | platform | media | path | location | pattern / example | meaning | privacy | how to detect | stable since / last seen | confidence | source (URL, date) |
|---|---|---|---|---|---|---|---|---|---|---|---|

- **id**: `<platform>-<short-name>`, e.g. `meta-fbmd`.
- **path**: how the file got the marker: `upload→download`, `forward`, `send-as-file`, `app-camera`, `export`, `screenshot`.
- **location**: exact place, e.g. `JPEG APP13 IPTC 2:103 (Original Transmission Reference)`, `MP4 moov/udta/©cmt`,
  `MP4 uuid box <UUID>`, `XMP dc:…`, `EXIF 0x9286 UserComment`, `file name pattern`, `JPEG quantisation tables`,
  `encoder string (Lavf…, x264 settings)`, `C2PA manifest`, `invisible watermark in pixels`.
- **pattern / example**: a byte pattern, regex or value as precise as the sources allow; never personal data
  from real users (use placeholders).
- **how to detect**: what a static parser (no decoding of pixels) needs to check; or "needs pixel decoding" /
  "not detectable offline".
- **privacy**: `identifies-sender` · `identifies-recipient/downloader` · `identifies-post` (resolvable
  to an account) · `device/location` · `none`, plus what exactly leaks.
- **confidence**: `verified` (seen in a primary source: spec, platform docs, source code, a paper that examined
  real files) · `secondary` (blog/forum with evidence) · `unverified`.

## Also answer
- Is there an existing **public, maintained catalogue** of such markers (ExifTool tag pages, forensic tools,
  papers, GitHub lists)? Name it with licence and how current it is.
- Privacy: which markers identify a user, an account or a specific upload (must be shown carefully).
- Open questions and what could be verified with own test uploads (which exact test).
