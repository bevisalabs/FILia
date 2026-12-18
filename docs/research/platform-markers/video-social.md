# Platform markers: TikTok/CapCut, YouTube, Snapchat, X/Twitter, Pinterest, LinkedIn, Reddit

Researcher notes, written 2026-12-18. Format: `FORMAT.md` in this folder. Scope: images and videos that
these platforms deliver, plus the files their own apps write (upload copies, saved snaps, data exports).
The Meta family, the messengers and the provenance standards (C2PA, IPTC, SynthID, camera makers) are covered
in other files. Below I only note where my platforms *use* those standards.

How I worked: primary sources first (platform help and newsroom pages, ExifTool 13.69 source, FFmpeg
`movenc.c`, yt-dlp source, Google `spatial-media` spec, papers whose full text I read). No sample media
downloaded, no uploads, no accounts. "Checked" means I read the source text today. Device serial numbers,
IMEIs and user names in the sources are left out on purpose.

**The most important result.** Only two of these platforms have *published, file-level* markers I could check
in a primary source: TikTok (a 2026 paper with 30 real round trips) and Snapchat (a 2021 thesis on saved snap
videos, Android only). YouTube has one well-attested marker (the Google handler string) from a forensic vendor
and user reports. For X, Pinterest, LinkedIn and Reddit the sources describe **processing** (re-encode, strip
metadata, file naming) but **no embedded identifier**. Most rows for those platforms need our own test uploads.

---

## TikTok (including Douyin and CapCut)

**What it does to videos.** Re-encodes twice: the app writes its own upload copy, and the server
re-encodes again for download. Download files are always `.mp4` (also on iOS), `ftyp` major brand `isom`
("MP4 Base Media v1"), minor version `0.2.0`, H.264 with CABAC and 4 reference frames, about 30 fps,
rotation 0, AAC-LC stereo 44.1 kHz 16-bit at 128 kbit/s. Location and recording-device metadata are gone.
Every download carried a `Comment` = `vid:<id>`; encoder always `Lavf58.76.100`; in 10 of 30 cases also
`aigc_info` and `vid_md5`. On iOS, the saved file is named after the ID without `vid:`.
[checked: Lo Faro, Guarnera, Battiato, "Forensic Attribution of TikTok Video Provenance Through Metadata and
Re-Encoding Analysis", WDF 2026, CEUR-WS Vol-4329 paper 2, CC BY 4.0, https://ceur-ws.org/Vol-4329/paper2.pdf ,
full text read 2026-12-18; ExifTool 13.19 and MediaInfo 24.12; files from 2025]

The upload copy the app saves on the phone is different: iOS writes a JSON `Artwork` tag
(`{"data":{"product":"tiktok","editingEffectsList":[...]}}`); Android writes JSON `Information`
(`"product":"aweme"`, effect IDs) and usually a JSON `Description` with device model, OS version, import path,
an MD5, resolution and duration; a 32-hex `Copyright`; encoder `bytevehwavc` (Android) or `Lavf57.71.100`
plus vendor `FFmpeg` (iPhone). [checked: same paper]

**Download variants.** yt-dlp's TikTok extractor distinguishes `download_addr` (the in-app "Save video"
file, flagged `watermarked` when `has_watermark` is set) from `play_addr` / `play_addr_h264` /
`play_addr_bytevc1` (the playback streams, no visible watermark; `bytevc1` = ByteDance's H.265).
So a "no watermark" download is the playback stream, and may be H.265.
[checked: yt-dlp `yt_dlp/extractor/tiktok.py`, master, 2026-12-18,
https://github.com/yt-dlp/yt-dlp/blob/master/yt_dlp/extractor/tiktok.py ]
The visible watermark (TikTok logo plus the creator's @handle, moving position, end card) is pixels, not
metadata [secondary/common knowledge; the end-card detail is unverified].

**Images (Photo Mode).** No primary source found on format (JPEG/WebP/HEIC) or metadata of delivered
photo-mode images [unverified].

**AI labels and watermarks.** May 2024: TikTok reads C2PA Content Credentials on upload (images and video)
to auto-label AI content, and will attach Content Credentials to TikTok content that "will remain on content
when downloaded" [checked: https://newsroom.tiktok.com/advancing-ai-transparency-and-literacy , 2024-05-09].
November 2025: invisible watermark "that only we can read" on AI content made with TikTok tools (e.g. AI
Editor Pro) and on uploads that carry C2PA [checked: https://newsroom.tiktok.com/more-ways-to-spot-shape-and-understand-ai-content ,
2025-11-19]. The paper above found only `{"aigc_label_type":0}`, even for AI-generated uploads, and did not
report a C2PA box in downloads. So "C2PA stays on download" is a platform claim not yet seen in real files.

**Douyin / CapCut (Jianying) context.** Since 2025-09-01 Chinese law (Measures for Labelling AI-Generated
Content plus mandatory standard GB 45438-2025) requires an *implicit* label in file metadata for AI content.
The TC260 practice guide uses an XMP namespace `http://www.tc260.org.cn/ns/AIGC/1.0/` with fields `Label`,
`ContentProducer`, `ProduceID`, `ReservedCode1`, `ContentPropagator`, `PropagateID`, `ReservedCode2`; Alibaba
Cloud's guide writes the same JSON for video with the prefix `AIGC=`. [secondary: search summaries of
https://www.sidley.com/en/-/media/resource-pages/ai-monitor/20250314-china-standard-gb-454382025-labeling-method-for-content-generated-by-ai.pdf
and the TC260 guide; checked: https://help.aliyun.com/zh/sase/getting-started/aigc-video-logo-add-guide ,
page undated, read 2026-12-18]. Douyin and CapCut-China exports are the likely carriers; whether the
international TikTok/CapCut apps write it is **unverified**. The provenance researcher should own the
standard itself; FILia only needs to recognise the namespace and the `AIGC` key.

**CapCut (international).** No primary or forensic source found on what CapCut exports contain (encoder
string, JSON tags like TikTok's, C2PA) [unverified]. CapCut's own help pages talk about AI watermarks only
in general terms [checked: https://www.capcut.com/create/ai-video-watermark-meaning-rights-disclosure].

## YouTube (including Shorts)

**What it does.** Always transcodes; the original is not served. Streams are DASH (separate video and audio,
H.264/VP9/AV1). A "YouTube file" on disk is therefore normally **built by the downloader** (yt-dlp + FFmpeg
remux), so container-level writer strings name FFmpeg (`Lavf…`), not YouTube.
[checked: Magnet Forensics, "Getting to the source: Understanding metadata removal on social media",
2024-01-02, https://www.magnetforensics.com/blog/getting-to-the-source-understanding-metadata-removal-on-social-media/ —
it also states that GPS and software version are dropped and that yt-dlp gets the AVC/MP4 derivative]

**YouTube's own download features.**
- YouTube Studio: creators can download their own uploads as MP4 at 720p or 360p, up to five times a day
  [checked: https://support.google.com/youtube/answer/56100 , read 2026-12-18]. Container markers of this file:
  unverified.
- YouTube Premium offline downloads stay inside the app (encrypted) and are not user files [memory, unverified].
- Google Takeout exports of one's own channel: not checked.

**Markers.**
- `hdlr` handler name `ISO Media file produced by Google Inc. Created on: MM/DD/YYYY.` in YouTube's MP4
  streams. Because FFmpeg copies a stream's `handler_name` on remux, it survives into yt-dlp output; MediaInfo
  shows it as track "Title", ExifTool as "Handler Description". Also seen on Google Photos downloads.
  [secondary: Magnet Forensics 2024-01-02 (above); Selur forum post 2024-10-21 showing the string with
  writing library `Lavf60.4.100`, https://forum.selur.net/thread-3916.html ; further user reports 2020–2023]
- yt-dlp writes, when `--embed-metadata` is used: `title`, `date` (upload date), `description`/`synopsis`,
  **`comment` and `purl` = the video page URL**, `artist` = uploader, `genre` = tags; default file name
  `%(title)s [%(id)s].%(ext)s` (11-char YouTube ID in brackets). With `--xattrs` it writes
  `user.xdg.referrer.url` and `user.dublincore.*` extended attributes (lost when the file is copied to most
  other media). [checked: yt-dlp `postprocessor/ffmpeg.py` `_get_metadata_opts`, `postprocessor/xattrpp.py`,
  `utils/_utils.py` DEFAULT_OUTTMPL, master 2026-12-18]
- Google spherical video V1: `moov/trak/uuid` box with UUID `ffcc8263-f855-4a93-8814-587a02521fdd` holding
  `GSpherical` XMP; V2 uses `sv3d`/`st3d`/`proj` boxes. These are what *uploads* carry for 360° video (written
  by cameras or Google's Spatial Media Metadata Injector), so they are expected, harmless `uuid` content.
  [checked: https://github.com/google/spatial-media/blob/master/docs/spherical-video-rfc.md ; ExifTool
  QuickTime.pm references the same spec]
- Old Google iTunes-style atoms `gshh`, `gspm`, `gspu`, `gssd`, `gsst`, `gstd` (GoogleHostHeader … GoogleTrackDuration)
  are known to ExifTool; source is a third-party box list. Probably historical Google Video/YouTube files
  [checked that ExifTool 13.69 defines them; their current use: unverified].
- WebM streams: writing/muxing application said to be `google/video-file` [memory, unverified; no source found].

**AI and provenance.** YouTube reads C2PA 2.1+ on upload and shows "Captured with a camera" [checked:
https://support.google.com/youtube/answer/15446725]; it also carries forward C2PA AI disclosures and labels
content made with its own tools (Dream Screen) [checked: https://support.google.com/youtube/answer/15447836].
Veo-generated Shorts content gets a SynthID watermark in the pixels plus a visible label [secondary:
https://blog.youtube/news-and-events/veo-2-shorts/ (2025-02) and https://deepmind.google/blog/empowering-youtube-creators-with-generative-ai/
(2024-09-18), via search summaries]. No source says YouTube embeds C2PA in served streams [unverified].

## Snapchat

**Saved snap videos (camera inside the app, saved to the phone).** Android (Snapchat 11.15.1.34, Galaxy S9):
MP4 `ftyp` major `mp42`, compatible `isom, mp42`, 1072×1920, about 8 Mbit/s, **handler names `Snap Video`
and `Snap Audio`**. iPhone (Snapchat 11.15.0, iOS 14.4): handlers `Core Media Video` / `Core Media Audio`, no
Snapchat-specific string. Re-sending via MMS removed "Snap". [checked: A. R. Malley, "A Comparison Analysis
of Saved Snapchat Video Files on Androids vs iPhones", MSc thesis, University of Colorado Denver, 2021,
https://www.ucdenver.edu/docs/librariesprovider27/ncmf-docs/theses/malley_thesis_spring2021.pdf , full text
read; tested late 2020/early 2021 — old app versions]

**Saved snap photos.** No source on EXIF/encoder of saved photos [unverified].

**Memories export ("My Data").** ZIP with `json/memories_history.json` (fields `Date`, `Media Type`,
`Location` as `"Latitude, Longitude: <lat>, <lon>"`, `Download Link` to `app.snapchat.com/dmd/memories?...`),
and media files named `<YYYY-MM-DD>_<uuid>-main.<jpg|mp4>` with a separate transparent
`<YYYY-MM-DD>_<uuid>-overlay.png` for captions, stickers and drawings. The media themselves carry **no
date/time/location metadata**; community tools re-add EXIF/`creation_time`/GPS from the JSON.
[checked: README of https://github.com/aidandenlinger/SnapchatMemoriesCaptionAdder (MIT, archived 2026-05-06;
notes that Snapchat changed the export format afterwards) and https://github.com/Zk2u/snatch (MIT, "confirmed
working as of January 2026"); ToTheMax/Snapchat-All-Memories-Downloader README (links expire)]
Consequence for FILia: a JPEG/MP4 named `…-main.jpg` that *does* carry GPS EXIF was processed by such a tool
afterwards, not by Snapchat.

**Spotlight / Stories downloads.** No source on delivered files [unverified]. Snapchat's visible
ghost-with-sparkle mark on AI images (April 2024) is covered in the video report §1.6.

## X / Twitter

**Images.** Historical rules (developer announcement, Dec 2018 / Feb 2019, via reports): JPEG re-encoded at
quality 85 if the upload was higher; WebP converted to JPEG q85; PNG-8 kept; PNG-24/32 kept only if small
compared with its JPEG equivalent, later amended so PNGs ≤ 900 px on the long side stay PNG; transparency
filled with white from 2019-02-11 [secondary: https://piunikaweb.com/2018/12/26/twitter-changes-its-handling-of-png-images-just-weeks-after-tumblr-ban ,
https://derpibooru.org/uppers/upcoming-changes-to-png-image-support-on-twitter-aka-twitter-killed-high-quality-art ;
the original devcommunity.x.com post returned 403]. December 2019: JPEGs uploaded on the **web** are kept as
encoded (no transcode) unless they have an EXIF orientation; EXIF is still stripped; thumbnails are
re-encoded [secondary: https://techcrunch.com/2019/12/11/twitter-will-now-preserve-jpeg-quality-for-photo-uploads-on-web/].
A 2018 measurement saw q85 4:2:0 and pass-through of low-quality JPEGs with only metadata changed (see JPEG
report §2.6). Current X behaviour: **unverified**. API limits today: JPG/PNG/GIF/WEBP ≤ 5 MB, GIF ≤ 15 MB
[checked: https://docs.x.com/x-api/media/quickstart/best-practices via search summary].
File name on `pbs.twimg.com/media/` is a 15-character base64url media key, e.g. `CdqCPQ-WAAAzrHI.jpg` (2016)
[checked: Giudice et al., "A classification engine for image ballistics of social data", arXiv 1610.06347,
2016, Table II; they also found EXIF deleted and resizing above 2048 px].

**Videos.** H.264 + AAC, served as MP4 or HLS from `video.twimg.com`; no source on encoder strings or
added identifiers [unverified]. Upload guidance: AVC, 5–8 Mbit/s, ≤ 60 fps, AAC
[checked: https://help.x.com/en/using-twitter/media-studio-faqs via search summary].

**AI labels.** X shows "Made with AI" on some images; a hands-on test (last verified 2026-06-10) found the
trigger is not C2PA alone; X is not a C2PA member as of 2026-01-28 [secondary:
https://roboin.io/article/en/2026/03/24/why-x-tags-posts-as-made-with-ai-and-how-to-remove-it-testing-the-conditions/ ;
https://techcrunch.com/2026/01/28/elon-musk-teases-a-new-image-labeling-system-for-xwe-think]. Grok images
had no C2PA in that test.

## Pinterest

Reads **IPTC Digital Source Type** (`trainedAlgorithmicMedia`) in uploaded images and shows "AI modified";
also uses classifiers; rolled out globally 2025-04-30 [checked: https://help.pinterest.com/en/article/gen-ai-labels ;
https://iptc.org/news/pinterest-uses-iptc-metadata-to-signal-ai-generated-images (2025-03-10);
newsroom https://newsroom.pinterest.com/news/introducing-gen-ai-labels]. No mention of C2PA. Whether the
delivered image (`i.pinimg.com`, size variants) still carries the IPTC field, and what JPEG/WebP settings are
used: **unverified**. No embedded identifier known.

## LinkedIn

Shows the C2PA "CR" icon for images and videos signed with Content Credentials (since May 2024); clicking
shows AI use, app/device, **creator**, issuer and time [checked: https://www.linkedin.com/help/linkedin/answer/a6282984 ;
https://news.linkedin.com/2024/May/linkedin-rolls-out-c2pa-ai-generated-content-standard]. LinkedIn does not
say whether the served file keeps the manifest; a third-party API vendor says LinkedIn strips embedded
metadata on ingest [secondary: https://www.ayrshare.com/media-guidelines/linkedin]. Sources conflict →
test needed. No embedded identifier known.

## Reddit

Images on `i.redd.it`: EXIF/GPS removed in user tests; no official statement found [secondary:
https://planetofthepaul.com/?p=5068 and guides]. Previews on `preview.redd.it` are resized variants
(often WebP) addressed by a signed URL [memory, unverified]. Videos on `v.redd.it` are DASH: a video-only
`DASH_<height>.mp4` and a separate `DASH_audio.mp4` (absent for silent clips); downloaders merge them with
FFmpeg, so the merged file carries `Lavf` and no Reddit marker [secondary:
https://dev.to/hiteshm_devapp/why-your-reddit-video-downloads-have-no-sound-and-how-to-fix-it-1ila ;
yt-dlp format merging]. No AI-label or provenance programme found. No embedded identifier known.

---

## Marker table

| id | platform | media | path | location | pattern / example | meaning | how to detect | stable since / last seen | confidence | source (URL, date) |
|---|---|---|---|---|---|---|---|---|---|---|
| tiktok-vid-comment | TikTok | video | upload→download | MP4 `moov/udta/meta`: ilst `©cmt` or mdta key `comment` (FFmpeg writes mdta keys when `use_metadata_tags` is set, which the custom keys below imply); ExifTool `Comment` | `^vid:v[0-9a-z]{31}$`, e.g. `vid:v24044gl0000<20 chars>`; prefix `v24044gl0000` in all 2025 samples | TikTok video ID; links the file to one public post | parse `udta/meta` (both ilst and keys); regex | 2025 samples; paper 2026 | verified (paper, 30 cases); exact box: secondary (inferred from FFmpeg) | https://ceur-ws.org/Vol-4329/paper2.pdf (2026); FFmpeg `libavformat/movenc.c` |
| tiktok-ios-filename | TikTok | video | upload→download (iOS save) | file name | `v[0-9a-z]{31}.mp4` (= Comment without `vid:`) | iOS saved TikTok download | file name regex; cross-check with Comment | 2025 | verified (paper) | same |
| tiktok-lavf-encoder | TikTok | video | upload→download | ExifTool `Encoder` (`©too` or mdta `encoder`) | `Lavf58.76.100` | TikTok's server remux/encode | string compare; Info only, version will change | 2025 | verified (paper) | same |
| tiktok-aigc-info | TikTok | video | upload→download | MP4 mdta key `aigc_info` (ExifTool "Aigc Info") | `{"aigc_label_type":0}`; `1` presumably = AI | TikTok AI-label status | parse keys; JSON | 2025 (10/30 files) | verified (paper); meaning of 1: unverified | same |
| tiktok-vid-md5 | TikTok | video | upload→download | MP4 mdta key `vid_md5` | `[0-9a-f]{32}` | MD5 fingerprint of the video (TikTok-internal) | parse keys; 32 hex → whitelist, don't flag as hidden data | 2025 | verified (paper) | same |
| tiktok-download-profile | TikTok | video | upload→download | `ftyp` + streams | major `isom`, minor `0x200`; H.264 CABAC 4 refs ~30 fps; AAC-LC 44.1 kHz stereo 128 kbit/s; rotation 0 | TikTok download transcode profile | ftyp + avcC/esds + tkhd matrix | 2025 | verified (paper) | same |
| tiktok-upload-artwork | TikTok | video | app-camera / upload copy (iOS) | ExifTool `Artwork` (exact atom not given; likely keys/ilst) | `{"data":{"product":"tiktok","editingEffectsList":[…]}}` incl. `effectId`, `containAIGCEffect`, `prop_list` (base64) | file prepared by TikTok iOS app | parse; JSON with `"product":"tiktok"` | 2025 | verified (paper); atom: unverified | same |
| tiktok-upload-information | TikTok/Douyin code | video | app-camera / upload copy (Android) | ExifTool `Information` | JSON with `"product":"aweme"`, `met_publish_data`, `effect_list` | file prepared by TikTok Android app (aweme = Douyin backend name) | parse; JSON | 2025 | verified (paper) | same |
| tiktok-upload-description | TikTok | video | app-camera / upload copy (Android) | ExifTool `Description` | JSON array: `userDevice` (model), `system`, `importPath` (`content://media/external/video/media/<n>`), `MD5`, `videoResolution`, `isRecord`, `isCropped` | upload copy; **device model** | parse; JSON | 2025 | verified (paper) | same |
| tiktok-upload-copyright | TikTok | video | upload copy | ExifTool `Copyright` (`cprt`/`©cpy`) | `[0-9a-f]{32}` | internal hash/ID, not a licence | regex; whitelist | 2025 | verified (paper) | same |
| tiktok-bytevehwavc | TikTok | video | upload copy (Android) | ExifTool `Encoder` | `bytevehwavc` | ByteDance hardware AVC encoder | string | 2025 | verified (paper) | same |
| tiktok-bytevc1 | TikTok | video | upload→download (playback stream) | codec | H.265 stream labelled `bytevc1` by the API | ByteDance HEVC encode; "no-watermark" downloads may be HEVC | codec id in `stsd` (`hvc1`/`hev1`) + other TikTok markers | 2026 | verified (yt-dlp source) | https://github.com/yt-dlp/yt-dlp/blob/master/yt_dlp/extractor/tiktok.py (2026-12-18) |
| tiktok-visible-watermark | TikTok | video | upload→download (in-app save) | pixels | TikTok logo + @handle overlay | in-app "Save video" copy | needs pixel decoding | ongoing | secondary | yt-dlp `has_watermark` flag (same) |
| tiktok-c2pa | TikTok | image, video | export / upload→download | C2PA manifest (JUMBF APP11 / MP4 `uuid` D8FEC3D6-…) | TikTok-signed manifest | TikTok-made AI content | C2PA parser | announced 2024-05-09; **not seen** in 2025 study | unverified (platform claim only) | https://newsroom.tiktok.com/advancing-ai-transparency-and-literacy |
| tiktok-invisible-wm | TikTok | video, image | export / upload→download | invisible watermark in pixels | proprietary | TikTok AI-tool content or C2PA-tagged uploads | not detectable offline | announced 2025-11-19 | verified (announcement); algorithm unknown | https://newsroom.tiktok.com/more-ways-to-spot-shape-and-understand-ai-content |
| cn-aigc-implicit-label | Douyin / CapCut-CN (law applies to Chinese services) | image, video | export / upload→download | XMP namespace `http://www.tc260.org.cn/ns/AIGC/1.0/`; for video a metadata value starting `AIGC=` (Alibaba) | JSON keys `Label`, `ContentProducer`, `ProduceID`, `ReservedCode1`, `ContentPropagator`, `PropagateID`, `ReservedCode2` | legally required AI label in China | parse XMP / container metadata for the namespace or `AIGC` key | since 2025-09-01 | secondary (international TikTok: unverified) | Aliyun guide (read 2026-12-18); Sidley summary of GB 45438-2025 |
| youtube-google-hdlr | YouTube (also Google Photos) | video | upload→download (also survives yt-dlp remux) | MP4 `trak/mdia/hdlr` name (ExifTool HandlerDescription, MediaInfo Title) | `ISO Media file produced by Google Inc. Created on: MM/DD/YYYY.` | Google transcoder output; date = transcode date | parse `hdlr` name; regex | seen 2020–2024 | secondary | Magnet Forensics 2024-01-02; https://forum.selur.net/thread-3916.html (2024-10-21) |
| youtube-ytdlp-comment | (downloader) yt-dlp | video, audio | upload→download via yt-dlp `--embed-metadata` | `©cmt`/`purl` (MP4), `COMMENT`/`PURL` (MKV) | `https://www.youtube.com/watch?v=<11-char id>` (any site URL) | downloaded with yt-dlp from that page | parse ilst; URL regex | current | verified (source) | yt-dlp `postprocessor/ffmpeg.py` (master 2026-12-18) |
| youtube-ytdlp-filename | (downloader) yt-dlp | any | upload→download | file name | `<title> [<id>].<ext>`; YouTube id `[A-Za-z0-9_-]{11}` | yt-dlp default name | regex | current | verified (source) | yt-dlp `utils/_utils.py` DEFAULT_OUTTMPL |
| ytdlp-xattrs | (downloader) yt-dlp | any | upload→download with `--xattrs` | filesystem xattrs | `user.xdg.referrer.url`, `user.dublincore.title/date/contributor/description/format` | source page and uploader | read xattrs (often lost on copy) | current | verified (source) | yt-dlp `postprocessor/xattrpp.py` |
| google-spherical-uuid | YouTube (360° upload format) | video | export / app-camera | `moov/trak/uuid` `ffcc8263-f855-4a93-8814-587a02521fdd` (V1); `sv3d`,`st3d`,`proj` (V2) | XMP with `GSpherical:` namespace | 360°/VR video metadata | box type/UUID whitelist | 2015 → now | verified (spec) | https://github.com/google/spatial-media/blob/master/docs/spherical-video-rfc.md |
| google-ilst-gs | Google Video / old YouTube | video | upload→download (historical) | MP4 ilst atoms `gshh`,`gspm`,`gspu`,`gssd`,`gsst`,`gstd` | strings | Google host header, ping URL, start time, track duration | parse ilst | historical | verified that ExifTool defines them; current use unverified | ExifTool 13.69 `QuickTime.pm` |
| youtube-synthid | YouTube Shorts (Veo, Dream Screen) | video | export (YouTube AI tools) | invisible watermark in pixels | SynthID | Google-AI-generated | not detectable offline | 2024-09 → now | secondary | https://blog.youtube/news-and-events/veo-2-shorts/ (2025-02) |
| youtube-webm-writer | YouTube | video | upload→download (WebM streams) | Matroska `MuxingApp`/`WritingApp` | `google/video-file` | YouTube WebM | parse EBML Info | — | unverified (memory) | none found |
| snap-handler | Snapchat | video | app-camera (saved snap, Android) | MP4 `hdlr` names | `Snap Video`, `Snap Audio`; `ftyp` `mp42` / `isom,mp42` | recorded with Snapchat's in-app camera on Android | parse `hdlr` | Snapchat 11.15 (2020/21) | verified (thesis), possibly outdated | Malley 2021 thesis (UC Denver) |
| snap-memories-filename | Snapchat | image, video | export (My Data) | file name | `\d{4}-\d{2}-\d{2}_<uuid>-(main\.(jpg\|mp4)\|overlay\.png)` | Memories export; overlay is a separate PNG | file name regex; pair main+overlay | ≤ 2025 (format changed again by 2026) | secondary (tool READMEs) | SnapchatMemoriesCaptionAdder, snatch READMEs |
| snap-memories-json | Snapchat | json | export | `json/memories_history.json` | `Date`, `Media Type`, `Location` (`Latitude, Longitude: …`), `Download Link` | Memories index with **GPS** | parse JSON in archives | ≤ 2025 | secondary | same |
| snap-export-nometa | Snapchat | image, video | export | absence of EXIF/QuickTime dates/GPS | no capture metadata in `-main` files | GPS/EXIF present ⇒ added later by a tool | metadata presence check | ≤ 2026 | secondary | same |
| x-media-filename | X/Twitter | image | upload→download | file name | `[A-Za-z0-9_-]{15}\.(jpg\|png)` (from `pbs.twimg.com/media/<key>`) | X media key; links to the post | regex (weak alone) | 2016 → now | verified for 2016 | arXiv 1610.06347 (2016) |
| x-jpeg-q85 | X/Twitter | image | upload→download | JPEG quantisation tables | IJG quality 85, 4:2:0, EXIF removed | X re-encode (not for web-uploaded JPEG since 2019) | DQT match to q85 | 2018–2019 values | secondary; current unverified | piunikaweb 2018-12-26; TechCrunch 2019-12-11 |
| x-png-white | X/Twitter | image | upload→download | pixels/format | PNG→JPEG, transparency → white | X conversion | format + no alpha | 2019-02-11 → ? | secondary | same |
| pinterest-iptc-dst | Pinterest (reads) | image | upload | XMP `Iptc4xmpExt:DigitalSourceType` | `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia` | trigger for "AI modified"; kept in served file? unknown | XMP parse | 2025-02 → now | verified (reads it); retention unverified | Pinterest help; IPTC 2025-03-10 |
| linkedin-c2pa | LinkedIn (reads/displays) | image, video | upload | C2PA manifest | any valid manifest → "CR" icon with creator/issuer | provenance info; retention in served file unknown | C2PA parser | 2024-05 → now | verified (reads it); retention: conflicting sources | LinkedIn help a6282984; Ayrshare guide |
| reddit-dash-split | Reddit | video | upload→download | file names / streams | `DASH_<h>.mp4` (video only) + `DASH_audio.mp4` | v.redd.it delivery; merged files show only `Lavf` | file name; video-only MP4 | current | secondary | dev.to guide 2025 |

---

## Is there a public, maintained catalogue?

No. I found **no maintained public catalogue of platform markers**. What exists:

- **ExifTool** (Perl Artistic/GPL; 13.69 current, releases about monthly): decodes the *containers* and names
  generic tags, so TikTok's `aigc_info`/`vid_md5` appear as auto-named Keys tags, but it has **no TikTok, Snapchat,
  X, Reddit, Pinterest or LinkedIn knowledge**. Google items it knows: spherical boxes, old `gs*` ilst atoms,
  `GooglePlusUploadCode` (EXIF 0x9009, historical). Tag docs: https://exiftool.org/TagNames/QuickTime.html .
- **Papers with tables** (one-off, not maintained): Lo Faro et al. 2026 (TikTok, CC BY 4.0), Malley 2021
  (Snapchat), Giudice et al. 2016/17 (image ballistics: file names, EXIF, DQT for Facebook, Twitter, Flickr,
  Instagram, Tumblr, Google+, Imgur, WhatsApp, Telegram…), Yang et al. 2020 EVA-7K (container trees for
  YouTube, Facebook, TikTok, Weibo; dataset public), Chuman et al. 2018 (image specs).
- **Forensic vendor blogs** (Magnet Forensics, Cellebrite): anecdotal, no list.
- **Datasets** (VISION, EVA-7K, FODB, ITW-SM on Hugging Face) give real round-trip files but no marker list.

So the FILia catalogue (this folder) would be the first consolidated one. Suggest licensing it CC BY 4.0 and
dating every row, since profiles age (e.g. TikTok's `Lavf58.76.100`).

## Privacy: markers that identify a user, account or upload

Show these as "identifies the source post/person" and never send them anywhere:

- `tiktok-vid-comment`, `tiktok-ios-filename`, `tiktok-vid-md5`: identify one **specific public post** and thus
  the creator's account (lookup by ID). Not tied to the downloader's account (paper).
- TikTok upload copies (`tiktok-upload-description`): **phone model**, OS version, gallery import path, and the
  effect list; the `Copyright` hash may be a per-file ID.
- TikTok visible watermark: the creator's **@handle** in the pixels.
- yt-dlp `comment`/`purl`, `artist` (= uploader), file name `[<id>]`, xattrs: source URL and uploader name.
- `x-media-filename`: maps to a specific post on X.
- `snap-memories-json`: **GPS position** and timestamp of every memory; download links are authenticated
  per-account URLs (expire, but still account-specific).
- `snap-handler`: says only "Snapchat on Android"; low risk.
- C2PA manifests shown by LinkedIn/TikTok/YouTube can contain the **creator name** and signing certificate.
- `youtube-google-hdlr` date: transcode date only; low risk.

## Open questions and the own test uploads that settle them

Tests use own throwaway material (a synthetic test video/photo with known EXIF/XMP/IPTC, a C2PA-signed copy,
a 360° copy) and own accounts created by the owner, not by me. For every test: record app version, OS,
date, and keep `exiftool -a -G1 -s -ee`, `mediainfo --Full`, `ffprobe -show_format -show_streams` and an
MP4 box dump (e.g. `MP4Box -diso`) of input and output.

1. **TikTok 2026 re-check**: is the encoder still `Lavf58.76.100`; is `vid:` still in the comment; which atom
   holds it (ilst vs mdta keys); when do `aigc_info`/`vid_md5` appear (does an AI-labelled upload give
   `aigc_label_type:1`)? Compare in-app "Save video" (watermarked) vs the playback stream (H.264 vs `bytevc1`).
2. **TikTok C2PA on download**: upload a C2PA-signed image and video and an AI-tool clip; check whether the
   download contains a C2PA manifest (TikTok claimed this in 2024; not seen in 2025 files).
3. **TikTok Photo Mode**: format (JPEG/WebP/HEIC), DQT, metadata, any TikTok-specific tag.
4. **CapCut export** (international app, and Jianying if possible): encoder, JSON tags like TikTok's,
   C2PA, TC260 `AIGC` XMP when AI effects are used.
5. **YouTube**: Studio "Download" MP4 (720p): handler string, encoder, any `uuid`/`udta`; raw DASH segment
   vs yt-dlp merge; WebM `MuxingApp`; does a C2PA "Captured with a camera" upload keep any C2PA in what is
   served? Shorts made with Veo: anything in metadata besides SynthID?
6. **Snapchat (current app, Android and iOS)**: saved snap photo and video — `Snap Video` handler still there?
   EXIF/XMP in saved photos? New Memories export format (after 2026 change). Spotlight download.
7. **X**: JPEG upload from app vs web (pass-through or q85?), PNG with/without alpha, WebP; quantisation
   tables; does X keep C2PA/IPTC? Video: encoder string, `hdlr` names, any X-specific `udta`.
8. **Pinterest**: does the served image keep IPTC `DigitalSourceType` and C2PA? JPEG vs WebP per size variant.
9. **LinkedIn**: does the served image/video keep the C2PA manifest (conflicting sources)?
10. **Reddit**: i.redd.it vs preview.redd.it re-encode settings; `v.redd.it` DASH init segment writer strings.
11. Whether `vid_md5` equals the MD5 of any stream or file (compute on a test download).
