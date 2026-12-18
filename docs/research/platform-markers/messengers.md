# Platform markers: messengers

Scope: Telegram, Signal, iMessage, Discord, WeChat, Viber, Threema, LINE, Google Messages (RCS), Microsoft Teams, Slack. Images and videos.
Out of scope (other notes): the Meta family (WhatsApp, Messenger), TikTok/YouTube/Snapchat/X, C2PA/IPTC/SynthID/camera makers.

Research date: **2026-12-18**. I uploaded nothing and ran no clients. Findings come from three kinds of source:

- reading the current client source code;
- official help pages;
- two papers that examined real files:
  - Jeon, Heo, Kim, Kim, "Multimedia Distribution Process Tracking for Android and iOS", [arXiv 2304.03848](https://arxiv.org/abs/2304.03848), April 2023. Apps tested in late 2020: Telegram 7.2.1, Signal 4.78.5 / 3.22.0, Discord 49, WeChat 7.0.x, LINE 10.x.
  - Bertini, Sharma, Montesi, "Are Social Networks Watermarking Us or Are We (Unawarely) Watermarking Ourself?", [arXiv 2006.03903](https://arxiv.org/abs/2006.03903), June 2020, with data from 2016–17. Covers Viber and WeChat.

## Source code read (pin these when re-checking)

| Repository | Commit | Commit date |
|---|---|---|
| signalapp/Signal-Android | `a5642218c72b961f98ebc60be5b2255c04f171cb` | 2026-12-17 |
| signalapp/Signal-iOS | `8bbac7867195482f5f91d51aa5f2d93d323adeda` | 2026-12-16 |
| signalapp/Signal-Desktop | `2ad75a9dd52da7ff64b042232400183c406ed4a3` | 2026-12-17 (pins `mediabunny` 1.65.0, `blueimp-load-image` 5.16.0, libsignal-client 0.109.3) |
| signalapp/mp4san (mediasan) | `ccc2bec881a730981886b144a9660b303126c6f3` | 2026-09-17 |
| Vanilagy/mediabunny | `b9841632e89f9258e7d54039c18d239767e627ea` | 2026-12-16 (HEAD; Signal pins 1.65.0, not diffed) |
| DrKLO/Telegram (Android) | `4a0740dc2a41e53bbb563eee9dafdcf3999bb8d7` | 2026-12-08 |
| TelegramMessenger/Telegram-iOS | `4334a025cfdfcbf10ed5d98d5f07914797e7c19f` | 2026-11-30 |
| telegramdesktop/tdesktop | `00e0d90e6e80591aa371cc667f3fe1f580e6374e` | 2026-12-18 |
| desktop-app/lib_ui | `c7d3d5325c83bbfd498570c73c10da1096395204` | 2026-12-18 |
| threema-ch/threema-android | `ac6a3cb395b06c97bf4becd7aea8cf787bf719d1` | 2026-12-07 |
| threema-ch/threema-ios | `8b8afbc01367e382fd43c5a5f95ff509d85f40dd` | 2026-12-15 |

Source URLs in the tables use the form `https://github.com/<repo>/blob/<commit>/<path>`, and `<SA>`, `<SI>`, `<SD>`, `<TA>`, `<TI>`, `<TD>`, `<THA>`, `<THI>` stand for the commits above. All were read on 2026-12-18.

**Key fact for every end-to-end-encrypted messenger** (Signal, Threema, iMessage, Telegram secret chats): the server cannot re-encode, so **the file the recipient gets is the sender's client output, byte for byte**. The marker therefore identifies the *sending client and OS* (Signal-Android vs Signal-iOS vs Signal-Desktop), not just "Signal". The same probably holds for Telegram cloud chats for the main photo size (the client uploads the final JPEG; the server derives the smaller thumbnails, per [core.telegram.org/api/files](https://core.telegram.org/api/files)). That last point is **unverified**: see the open questions.

---

## Signal

### Images
All three clients decode and re-encode photos unless the original is small. Re-encoding drops all metadata.

- **Android** (`PushMediaConstraints.java`, `ImageCompressionUtil.java`):
  - `Bitmap.compress` (Skia/libjpeg-turbo, baseline, IJG tables).
  - LEVEL_1: max 1600 px, quality 70, ≤1 MiB; steps down to 1024/768/512 px if still too large.
  - LEVEL_2: 2048 px, q75, ≤1.5 MiB.
  - LEVEL_3 ("High"): 4096 px, q75, ≤3 MiB.
  - Low-memory devices: 768/512 px, q70.
  - The standard level depends on country (remote config).
  - HEIC, HEIF and AVIF become JPEG; WebP stays WebP; PNG stays PNG. GIFs and stickers are not compressed.
  - Forwarding reuses the already-uploaded bytes (`skipTransform` on a hash match in `AttachmentTable.kt`), so a forwarded photo is byte-identical to the first send.
- **iOS** (`SignalUI/Attachments/NormalizedImage.swift`, `SignalServiceKit/Util/ImageQuality.swift`):
  - Uses ImageIO (`CGImageDestination`).
  - Level one: 1600 px, ≤1 MiB. Level two (the iOS standard default): 2048 px, ≤1.5 MiB. Level three ("High"): 4096 px, ≤3 MiB. Steps down through 3072/2048/1600/1024/768/512 px.
  - **Pass-through:** an image that already fits (≤200/300/400 KiB by level, and not larger than the level's edge) is sent as is. Its metadata is stripped except TIFF/IPTC orientation; PNGs keep only critical and rendering chunks.
  - Everything else becomes JPEG (or PNG if it may have transparency).
  - **Code finding:** `compressImageToTier` computes `kCGImageDestinationLossyCompressionQuality` = 0.6 (0.55 at ≥3072 px), but `saveImage(...)` calls `CGImageDestinationAddImage(destination, image, nil)`. The quality dictionary is never passed, so **the output uses ImageIO's default quality**, not 0.6 (read from the source; needs a test).
- **Desktop** (`ts/util/scaleImageToLevel.dom.ts`):
  - Chromium canvas `toBlob`.
  - Level 1: 1600 px q0.70. Level 2: 2048 px q0.75. Level 3 (high): 4096 px q0.75.
  - Images ≤0.2/0.3/0.4 MiB are still re-encoded through the canvas at the browser's default quality ("temporary fix for a library bug").
  - EXIF is dropped by the canvas.
- **"Send as file"**: unclear on Android. `canResize()` is true for any `image/*` content type, and I did not find a document-path bypass. **Unverified.**

### Videos
- **Android** (`StreamingTranscoder.java`, `VideoConstants.kt`, `muxer/Mp4Writer.java`):
  - Transcodes unless the input is already H.264, has **no location metadata**, is within 20% of the target bitrate, and fits the size limit.
  - Default standard: 480p at 1 Mbit/s. In listed countries (calling codes 1, 61, 81, 82, 65, 31, 47, 41, 32, 385, 971, 974, 49, 33): 720p at 2.0/1.5 Mbit/s.
  - High: 720p at 4 Mbit/s. AAC audio at 128 kbit/s. HEVC encoding is possible on capable devices.
  - Muxer: Signal's own mp4parser-based `Mp4Writer`. `ftyp` major `mp42`, minor 0, compatible `isom`, `mp42`; `hdlr` type `vide`/`soun`.
  - Afterwards libsignal's **mp4san** moves `moov` before `mdat`. It keeps only `ftyp` + `moov` (+ a `free` pad) + `mdat`, and silently drops top-level `free`/`skip`/`meta`/`meco`. Any other top-level box (e.g. `uuid`) makes it fail, which suggests mp4san also rejects such input.
- **iOS** (`NormalizedVideo.swift`, `VideoTranscoding.swift`):
  - Every picked (external) video is transcoded; in-app recordings are not.
  - `AVAssetWriter` writes `.mp4` with H.264 **Baseline AutoLevel** and BT.709 colour forced.
  - level1: 640 px long edge, 1 Mbit/s. level2: 1280 px, 2.0 or 1.5 Mbit/s. High: 1280 px, 4 Mbit/s. AAC 128 kbit/s.
  - Source metadata is copied with `AVMetadataItemFilter.forSharing()`, which Apple documents as removing location and user-identifying items. Camera make, model and software may survive (test).
- **Desktop** (`ts/util/transcodeAttachment.preload.ts`, new in 2026):
  - Transcodes with **mediabunny** (WebCodecs). `Mp4OutputFormat({fastStart:'reserve'})`, constant bitrate ≤ the source bitrate, `creationTime: null`, only primary tracks.
  - mediabunny writes `ftyp isom` (minor `0x200`) with compatible brands `isom`, `avc1` (if H.264) and `mp41`.
  - Its `hdlr` names are **`MediabunnyVideoHandler` / `MediabunnySoundHandler`** (`src/isobmff/isobmff-boxes.ts` at HEAD).
  - Non-transcoded MP4s go through mp4san as well.

### File names
- **Android save**: `signal-YYYY-MM-DD-HH-mm-ss-SSS.<ext>` when the attachment has no file name (`util/SaveAttachmentUtil.kt`).
- **Desktop save**: `signal-YYYY-MM-DD-HH-mm-ss-SSS[_NNN].<ext>`. When sending a nameless attachment it uses `image-YYYY-MM-DD-HH-mm-ss-SSS…` (`ts/util/Attachment.std.ts` `getSuggestedFilename`).
- **iOS**: the transcoded video takes the source name with `.mp4`.

---

## Telegram

### Images ("photo" mode). The client produces the full-size JPEG.

**Android** (`AndroidUtilities.getPhotoSize`, `SendMessagesHelper.generatePhotoSizes`, `ImageLoader.scaleAndSaveImageInternal`):
- Standard: **1280 px, quality 80**. HD ("high quality"): **2560 px, quality 99**.
- Encoded with `Bitmap.compress`: **baseline**, because the progressive call is commented out. No EXIF.

**iOS** (`LocalMediaResources/FetchPhotoLibraryImageResource.swift`, `ImageCompression/ImageCompression.swift`, `MozjpegBinding/Sources/MozjpegBinding.mm`):
- Size: 1280 px, or 2560 px for HD.
- Encoder: **MozJPEG, quality 72, progressive (`jpeg_simple_progression`), optimised Huffman**, `JCP_FASTEST` profile, so standard IJG tables and no trellis.
- Fallback: ImageIO JPEG at 0.6.
- A JPEG-XL path exists (`.jxl`, quality 75); when it is used is unknown.

**Desktop** (`storage/localimageloader.cpp` `ComputePhotoJpegBytes`, `PhotoSideLimit`):
- Size: 1280 px, or 2560 px with "send large photos".
- **Pass-through rule:** if the source is a JPEG, is not downscaled, and is ≤ 4 bits per pixel:
  - an already progressive JPEG is **sent byte-identical, with all APPn markers including EXIF and GPS**;
  - a baseline JPEG is **losslessly re-written as progressive with all APP0–APP15 and COM markers copied** (`lib_ui/ui/image/image_prepare.cpp` `MakeProgressiveJpeg`).
- Otherwise: Qt `QImageWriter` JPEG **quality 87, progressive**.

**Server thumbnails:** the server makes the reduced sizes `s` 100, `m` 320, `x` 800, `y` 1280, `w` 2560 and the crops `a`–`d`, plus the stripped `i` ([core.telegram.org/api/files](https://core.telegram.org/api/files)). Whether the server also re-encodes or strips the full `y`/`w` size the client uploaded is **unknown**.

**Send as file:** original bytes. FILia background, consistent with the Desktop code path `SendMediaType::File`.

### Videos

**Android** (`MediaCodecVideoConvertor.java`, `video/MP4Builder.java`, `MediaController.makeVideoBitrate`):
- MediaCodec H.264 (HEVC on capable devices), or VP9/WebM for stickers.
- Bitrate caps: 6.8 Mbit/s at ≥1080, 2.6 Mbit/s at ≥720, 1.0 Mbit/s at ≥480, 0.75 Mbit/s below.
- Own mp4parser muxer:
  - `ftyp` major `isom`, minor 512, compatible `isom iso2 avc1|hvc1 mp41` (same as FFmpeg's default);
  - **`hdlr` names `VideoHandle` / `SoundHandle`** (`MP4Builder.java` l.417);
  - `mdhd` language `eng`;
  - no `udta`/`©too`.

**iOS legacy converter** (`LegacyComponents/Sources/TGMediaVideoConverter.m`):
- `AVAssetWriter` MPEG-4, H.264 **High AutoLevel, CABAC**, BT.709.
- Presets: VeryLow 480 px / 400 kbit/s, Low 640 / 700, Medium 848 / 1600, High 1280 / 3000, VeryHigh 1920 / 6600. AAC 32–64 kbit/s.
- Writes **clean-aperture offset 10/10 and pixel-aspect 3:3** (`clap`/`pasp` in the sample entry), which is unusual.
- A newer `MediaEditorVideoExport` path (`MediaEditorValues.swift`) uses H.264 High at 720×1280 / 1080×1920 without these keys. Which path is used for chat videos depends on the edit and story flags.

**Jeon 2023** (2020 apps):
- iOS output was MOV, High profile, ladder 1920×1072 / 1280×720 / 848×464 / 640×352 / 480×256.
- Android output was High@1080 or Baseline 1280×720 / 854×480 / 480×270.

**Big channels:** the server re-encodes into several qualities (`alt_documents`, core.telegram.org/api/files). The encoder of those copies is unknown.

### Stickers ([core.telegram.org/stickers](https://core.telegram.org/stickers), read 2026-12-18)

| Kind | Format | Size | Other limits |
|---|---|---|---|
| Static | PNG or WEBP | one side exactly 512 px (emoji 100×100) | – |
| Animated | `.tgs`: gzip-compressed Lottie JSON; the gzip part is from my own knowledge, the page says "Lottie-based" | 512×512 | 60 fps, ≤3 s, ≤64 KB |
| Video | WEBM VP9, **no audio** | 512 px side | ≤30 fps, ≤3 s, ≤256 KB |

### File names
- **Android save to gallery**: `IMG_yyyyMMdd_HHmmss_SSS.<ext>` / `VID_yyyyMMdd_HHmmss_SSS.mp4` in `Pictures/Telegram` or `Movies/Telegram` (`AndroidUtilities.generateFileName`). The milliseconds have a random 1–1000 ms offset.
- **Android cache**:
  - photos: `<volume_id>_<local_id>.jpg`;
  - documents: `<dc_id>_<document_id>.<ext>` (`FileLoader.getAttachFileName`).
- **Desktop "save as"**: `photo_YYYY-MM-DD_HH-MM-SS.jpg`, also `image_…`, `video_…`, `file_…` (`core/file_utilities.cpp` `filedialogDefaultName`).
- **Desktop chat export**:
  - `photos/photo_<n>@DD-MM-YYYY_HH-MM-SS.jpg` (day first!);
  - `video_files/video_<n>@DD-MM-YYYY_HH-MM-SS.<ext>`;
  - `files/file_<n>@…`, `round_video_messages/`, `stickers/`, `story_<n>@…`;
  - root folder `ChatExport_<date>` (`export/data/export_data_types.cpp`).

---

## Threema
- **Android** (`MessageServiceImpl.generateContentData`, `ConfigUtils.getPreferredImageDimensions`, `BitmapUtil`):
  - Every image is decoded and re-encoded with `Bitmap.compress` at **JPEG quality 80**. Images with transparency become PNG and the name is changed to `.png`.
  - Sizes: Small 640, Medium 1024, **Large 1600 (default)**, XLarge 2592, "Original" 65535 px. Even "Original" is re-encoded.
  - Camera shots are re-encoded at full size. "Send as file" (`TYPE_FILE`) keeps the bytes.
  - Video: Android `MediaMuxer`. Bitrates 384 kbit/s (480 px), 1.5 Mbit/s (848 px), default 2 Mbit/s.
- **iOS** (`ThreemaFramework/Utilities/MediaConverter.m`, `ProtocolDefines.h`, `Message/Sender/ImageURLSenderItemCreator.swift`):
  - ImageIO JPEG, quality **0.80** (0.81 for "high").
  - Explicitly sets **`DPIWidth = DPIHeight = 1`** and the EXIF/TIFF orientation.
  - Sizes as on Android, plus Original (no scaling).
- **File names**:
  - iOS sends images as **`image-yyyyMMdd-HHmmss-SSS.jpg`** (`FileUtility.getTemporarySendableFileName(base:"image")`). Threema file messages carry the file name to the recipient.
  - Android save/export: **`threema-yyyyMMdd-HHmmss-<apiMessageId>.<ext>`** (`FileUtil.getMediaFilenamePrefix`).

## iMessage / Apple Messages (closed)
- Sources: Apple support [116944](https://support.apple.com/en-us/116944) (5 Dec 2025) and [118433](https://support.apple.com/en-us/118433).
- HEIF/HEVC "might" be converted to JPEG/H.264 for incompatible receivers. MMS fallback compresses.
- "Send Low Quality Photo Previews" (iOS 26+; formerly Low Quality Image Mode) sends a small preview first.
- Forum tests (secondary):
  - Photos-app or picker sends keep EXIF and GPS unless the iOS 17+ Options toggle "Location" is off.
  - In-app camera and "Quick Photo" sends lose EXIF and arrive as `RenderedImage.jpg`.
  - Videos are often transcoded to 720p H.264.
- macOS store: `~/Library/Messages/Attachments/xx/yy/<GUID>/<name>`.

## Discord (closed)
- The original upload stays on `cdn.discordapp.com`. Previews come from the media proxy (`media.discordapp.net`), built on [Lilliput](https://github.com/discord/lilliput), which re-encodes to WebP/AVIF and normalises orientation.
- Discord [states](https://discord.com/blog/modern-image-formats-at-discord-supporting-webp-and-avif) that it historically stripped EXIF with piexif.
- Mobile clients compress before upload (secondary).
- Jeon 2023: iOS video came out as MOV (qt), Main@L3.1, 960×540; Android video was unchanged.
- Upload limit: 20 MiB default ([FAQ](https://support.discord.com/hc/en-us/articles/25444343291031), updated 2026-12-15).
- Names: `unknown.png` for pasted images (older clients), `image0.jpg`, `image1.jpg`… for mobile multi-uploads (secondary).
- The `ex`/`is`/`hm` URL parameters are signed-URL data, not file content.

## WeChat (closed)
- Normal sends are resized: about 1280 px (2016–17, Bertini) or 1440×1080 / 1920×1080 (2020, Jeon). The "原图 / Original" option is unchanged (Jeon).
- EXIF is reduced to a subset, mostly without GPS. The output is identical across accounts, so there is **no per-user watermark** (Bertini §5.2.4).
- Android saves as **`mmexport<13-digit Unix ms>.jpg`** (Bertini Table 3).
- Video: H.264 High@L3.1, 960×544. On iOS a QuickTime "Movie More" item; on Android a "Copyright" item (Jeon).
- Internal HEVC-based `wxgf` format (magic `77 78 67 66`) and encrypted `.dat` image cache on PC (secondary). Not normally a user-visible file.

## Viber (closed)
- Photo-quality setting: Compressed / Good / Excellent; "File" keeps the original (Viber blog, 2026-10-08, seen as a search snippet).
- 2016–17: 1280×720, JPEG quality up to 100 for small images; EXIF reduced, mostly without GPS (Bertini).
- Download name **`image-0-02-05-<65 [a-z0-9]>-V.jpg`** (Bertini Table 3, 2016–17).
- Storage: `Viber Images` / `Viber Videos` folders, newer `Pictures/Viber` (Belkasoft, secondary).

## LINE (closed)
- Standard ≈1478×1108; High ≈2365×1774; Original is unchanged (Jeon 2023; [help.line.me](https://help.line.me/line/smartphone/?contentId=20000248)).
- Video: H.264 High, 960×540; on iOS a QuickTime "Movie name" item (Jeon).
- The file-name pattern `line_<digits>.jpg` was **not found** in any source.

## Google Messages / RCS (closed)
- "HD" (optimised) vs "HD+ (original quality)" ([support.google.com/messages/answer/6159880](https://support.google.com/messages/answer/6159880)). Carriers compress MMS.
- No source found for file internals, names or video handling.

## Microsoft Teams (closed)
- Chat attachments go to the sender's OneDrive folder "Microsoft Teams Chat Files" ([Microsoft Learn](https://learn.microsoft.com/training/modules/explore-teams/7-sharepoint-onedrive)). Pasted inline images are stored in the Teams media service and shown as compressed thumbnails.
- Downloaded inline images were named **`Microsoft Teams Image.png`**, even when the data is JPEG (Tech Community, secondary; reportedly changed in the new client).

## Slack (closed)
- Strips EXIF GPS since May 2020; camera make and model were kept (TechCrunch, 2020-05-11, company statement).
- Original files up to 1 GB ([help article 201330736](https://slack.com/help/articles/201330736-Add-files-to-Slack)).
- Pasted screenshots are titled "Pasted image at YYYY-MM-DD…" (secondary).

---

## Marker table

| id | platform | media | path | location | pattern / example | meaning | how to detect | stable since / last seen | confidence | source (URL, date) |
|---|---|---|---|---|---|---|---|---|---|---|
| signal-android-jpeg | Signal (Android) | image | upload→download, forward | JPEG quantisation tables + markers + dimensions | IJG standard tables scaled to **Q70** (standard) or **Q75** (level 2/high); long edge ∈ {1600, 1024, 768, 512} (std) / {2048,…} / {4096, 3072, 2048,…}; JFIF APP0 only, no EXIF; ≤1 / 1.5 / 3 MiB | sent by Signal Android, re-encoded (any older stego/metadata gone) | parse DQT and estimate IJG quality; check APPn list and long edge; output may also be WebP/PNG | code current 2026-12-17 | verified (code); exact bytes need a test | `<SA>` app/…/mms/PushMediaConstraints.java; app/…/util/ImageCompressionUtil.java (2026-12-18) |
| signal-ios-jpeg | Signal (iOS) | image | upload→download | JPEG from Apple ImageIO | Apple ImageIO tables (default quality, see note) ; long edge ∈ {4096, 3072, 2048, 1600, 1024, 768, 512}; small originals ≤200–400 KiB pass with metadata stripped except orientation | sent by Signal iOS | DQT match against ImageIO tables; APPn set; dimensions | 2026-12-16 | verified (code); quality used is unverified (code bug: quality dict not passed) | `<SI>` SignalUI/Attachments/NormalizedImage.swift; SignalServiceKit/Util/ImageQuality.swift |
| signal-desktop-jpeg | Signal Desktop | image | upload→download | Chromium canvas JPEG | Chromium/Skia tables at Q70 / Q75 (or Q92 default for ≤0.2–0.4 MiB); long edge in {4096, 3072, 2048, 1600, 1024, 768, 512}; no EXIF | sent from Signal Desktop | DQT and quality estimate; APPn set | 2026-12-17 | verified (code); bytes need a test | `<SD>` ts/util/scaleImageToLevel.dom.ts |
| signal-android-mp4 | Signal (Android) | video | upload→download | MP4 `ftyp`, box order, `hdlr` | `ftyp` major `mp42` minor 0 compat `isom mp42`; top-level exactly `ftyp moov [free] mdat`; H.264 480p ~1 Mbit/s or 720p 1.5–4 Mbit/s, AAC 128 k | Signal Android transcode | parse top-level boxes and `ftyp`; bitrate and short edge | 2026-12-17 | verified (code) | `<SA>` lib/video/…/muxer/Mp4Writer.java; utils/VideoConstants.kt; video/StreamingTranscoder.java |
| signal-mp4san-layout | Signal (all clients) | video | upload→download | MP4 top-level layout | only `ftyp`, `moov`, optional `free` padding, `mdat`; no top-level `meta`/`free`/`skip`/`uuid` before `mdat` | file passed libsignal mp4san (fast-start remux) | top-level box list | mp4san 2026-09 | verified (code) | [signalapp/mp4san mp4san/src/lib.rs @ccc2bec8](https://github.com/signalapp/mp4san/blob/ccc2bec881a730981886b144a9660b303126c6f3/mp4san/src/lib.rs) (2026-12-18) |
| signal-ios-mp4 | Signal (iOS) | video | upload→download | MP4 from AVAssetWriter; H.264 SPS; `colr` | H.264 **Baseline**, long edge 640 or 1280, BT.709 `colr`; metadata filtered `forSharing` (no location) | Signal iOS transcode of a picked video | `stsd/avc1/avcC` profile_idc = 66; `colr` nclx 1/1/1; dimensions | 2026-12-16 | verified (code) | `<SI>` SignalUI/Attachments/VideoTranscoding.swift; NormalizedVideo.swift |
| signal-desktop-mediabunny | Signal Desktop | video | upload→download | `hdlr` name in `moov/trak/mdia/hdlr` | `MediabunnyVideoHandler`, `MediabunnySoundHandler`; `ftyp isom` minor 0x200 compat `isom avc1 mp41`; no creation time | encoded by the mediabunny library (Signal Desktop ≥ 2026 transcode; also any other mediabunny app) | read `hdlr` name strings | lib HEAD 2026-12-16; Signal pins 1.65.0 | verified (library code); applies to Signal output only if not overridden (test) | [mediabunny src/isobmff/isobmff-boxes.ts @b9841632](https://github.com/Vanilagy/mediabunny/blob/b9841632e89f9258e7d54039c18d239767e627ea/src/isobmff/isobmff-boxes.ts); `<SD>` ts/util/transcodeAttachment.preload.ts |
| signal-filename | Signal (Android, Desktop) | image, video | export (save) | file name | `^signal-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-\d{3}(_\d{3})?\.[a-z0-9]+$` | saved from Signal; time = message time | regex on name | 2026-12 | verified (code) | `<SA>` app/…/util/SaveAttachmentUtil.kt; `<SD>` ts/util/Attachment.std.ts |
| signal-desktop-send-name | Signal Desktop | image | upload→download | file name | `image-YYYY-MM-DD-HH-mm-ss-SSS.<ext>` (nameless pasted attachments) | pasted into Signal Desktop | regex | 2026-12 | verified (code) | `<SD>` ts/util/Attachment.std.ts |
| telegram-android-jpeg | Telegram (Android) | image | upload→download (photo) | JPEG tables, scan mode, dimensions | IJG tables **Q80**, **baseline**, long edge ≤1280; HD: **Q99**, ≤2560; no EXIF | sent as photo from Telegram Android | DQT quality, SOF0 vs SOF2, long edge | 2026-12-08 | verified (code); server keeps it? unverified | `<TA>` TMessagesProj/…/messenger/AndroidUtilities.java (getPhotoSize); SendMessagesHelper.java l.9406–9419; ImageLoader.java l.4255–4313 |
| telegram-ios-jpeg | Telegram (iOS) | image | upload→download (photo) | JPEG tables + progressive scan script | MozJPEG **Q72**, **progressive** (`jpeg_simple_progression`, JCP_FASTEST profile so standard IJG tables, standard libjpeg scan script), optimised Huffman; long edge ≤1280 / 2560 (HD); JFIF only | sent as photo from Telegram iOS | DQT (~Q72 IJG), SOF2, scan script = libjpeg default for 3 components | 2026-11-30 | verified (code) | `<TI>` submodules/LocalMediaResources/Sources/FetchPhotoLibraryImageResource.swift; submodules/MozjpegBinding/Sources/MozjpegBinding.mm l.425–512 |
| telegram-desktop-jpeg | Telegram Desktop | image | upload→download (photo) | JPEG | Qt `QImageWriter` **Q87 progressive**, ≤1280 / 2560 px; **or the source bytes unchanged / losslessly made progressive with all APPn+COM copied** (small JPEGs ≤4 bpp, not downscaled) | sent from Desktop; in the pass-through case **EXIF/GPS and any APPn payload may survive** | quality estimate; presence of camera EXIF in a 1280-px progressive file | 2026-12-18 | verified (code); server behaviour unverified | `<TD>` Telegram/SourceFiles/storage/localimageloader.cpp l.166–200; lib_ui ui/image/image_prepare.cpp `MakeProgressiveJpeg` @c7d3d532 |
| telegram-android-mp4-hdlr | Telegram (Android) | video | upload→download | `hdlr` names; `ftyp`; `mdhd` | `hdlr` name **`VideoHandle`** / **`SoundHandle`**; `ftyp isom` minor 512 compat `isom iso2 avc1 mp41` (or `hvc1`); `mdhd` lang `eng`; no `udta` | transcoded by Telegram Android's MP4Builder | read `hdlr` names | 2026-12-08 | verified (code) | `<TA>` TMessagesProj/…/messenger/video/MP4Builder.java l.259–265, 414–417 |
| telegram-ios-mp4-clap | Telegram (iOS) | video | upload→download | `stsd/avc1` sample entry: `clap`, `pasp`; H.264 profile | `pasp` hSpacing=3 vSpacing=3; `clap` offsets 10/10; H.264 High, CABAC; long edge 480/640/848/1280/1920 | Telegram iOS legacy converter (TGMediaVideoConverter) | parse `pasp`, `clap`; profile_idc = 100 | 2026-11-30 (legacy path; new path lacks it) | verified (code); presence in files unverified | `<TI>` submodules/LegacyComponents/Sources/TGMediaVideoConverter.m l.1299–1435 |
| telegram-video-ladder | Telegram (iOS/Android) | video | upload→download | dimensions + profile | iOS: 1920×1072, 1280×720, 848×464, 640×352, 480×256 (High); Android: 1280×720, 854×480, 480×270 Baseline, 1080p High | Telegram quality presets | dimensions | 2020 apps | verified (paper, 2020 versions) | Jeon et al. 2023, [arXiv 2304.03848](https://arxiv.org/abs/2304.03848) Tables VII–VIII |
| telegram-sticker | Telegram | image, video | upload→download, export | format + size | `.webp`/`.png` with one side = 512 (emoji 100×100); `.tgs` = gzip Lottie JSON; `.webm` VP9 no audio ≤3 s ≤256 KB 512 px | Telegram sticker / custom emoji | container sniff + size checks | spec 2022–2026 | verified (spec) | [core.telegram.org/stickers](https://core.telegram.org/stickers) (2026-12-18) |
| telegram-stripped-thumb | Telegram | image | export / cache | JPEG built from a fixed header | stripped thumbnail `i`: 3-byte payload expanded with a fixed JFIF header of quality-20-like tables (`/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDACgcHi…`) | Telegram preview thumbnail | DQT matches the fixed header | 2026-11 | verified (code) | `<TI>` MozjpegBinding.mm `getHeaderPattern`; core.telegram.org/api/files |
| telegram-android-filename | Telegram (Android) | image, video | export (save to gallery) | file name | `^IMG_\d{8}_\d{6}_\d{3}\.\w+$`, `^VID_\d{8}_\d{6}_\d{3}\.mp4$` in `Pictures/Telegram`, `Movies/Telegram` | saved from Telegram Android (collides with Android camera naming `IMG_yyyyMMdd_HHmmss`, so weak alone) | regex + folder | 2026-12 | verified (code) | `<TA>` AndroidUtilities.generateFileName; MediaController.saveFile |
| telegram-cache-filename | Telegram (Android) | image, video | export (cache copy) | file name | `^-?\d+_\d+\.(jpg|mp4|…)$` (`volume_id_local_id`, `dc_id_document_id`) | raw Telegram cache file | regex | 2026-12 | verified (code) | `<TA>` FileLoader.getAttachFileName |
| telegram-desktop-savename | Telegram Desktop | image, video | export (save as) | file name | `photo_YYYY-MM-DD_HH-MM-SS.jpg`, `video_…`, `image_…png`, `file_…` | saved from Telegram Desktop | regex | 2026-12 | verified (code) | `<TD>` core/file_utilities.cpp `filedialogDefaultName`; storage/localimageloader.cpp l.850–926 |
| telegram-desktop-export | Telegram Desktop | image, video | export (chat export) | file name + folder | `photos/photo_<n>@DD-MM-YYYY_HH-MM-SS.jpg`, `video_files/video_<n>@….mp4`, `files/file_<n>@…`, `stickers/`, `round_video_messages/` | from a Telegram chat export | regex on path | 2026-12 | verified (code) | `<TD>` export/data/export_data_types.cpp l.36–47, 1445–1490, 3575–3600 |
| threema-android-jpeg | Threema (Android) | image | upload→download | JPEG tables + dimensions | IJG **Q80**, baseline, long edge 640/1024/**1600**/2592 or original size; no EXIF | sent by Threema Android (even "Original" is re-encoded) | DQT quality + long edge | 2026-12-07 | verified (code) | `<THA>` app/…/services/MessageServiceImpl.java l.3670–3750; utils/ConfigUtils.java l.623; utils/BitmapUtil.java l.50 |
| threema-ios-jpeg | Threema (iOS) | image | upload→download | JFIF density / EXIF resolution; quality | ImageIO JPEG quality **0.80/0.81**; **DPI 1×1** (JFIF density and/or TIFF X/YResolution = 1); orientation tag set | sent by Threema iOS | read JFIF density and EXIF X/YResolution = 1 | 2026-12-15 | verified (code); written form needs a test | `<THI>` ThreemaFramework/Utilities/MediaConverter.m l.203–250; ProtocolDefines.h l.150 |
| threema-ios-filename | Threema (iOS) | image | upload→download | file name (carried in the file message) | `^image-\d{8}-\d{6}-\d{3}\.(jpg|png)$` | sent from Threema iOS; time = send time | regex | 2026-12 | verified (code) | `<THI>` FileUtility/Sources/FileUtility/FileUtility.swift l.25–171; ImageURLSenderItemCreator.swift l.109,173 |
| threema-android-filename | Threema (Android) | image, video | export (save) | file name | `^threema-\d{8}-\d{6}-[0-9a-f]{16}\.\w+$` (last part = message ID) | saved from Threema Android | regex | 2026-12 | verified (code); ID length from the protocol (8-byte message ID), not checked in this file | `<THA>` app/…/utils/FileUtil.java l.539–552 |
| wechat-mmexport | WeChat (Android) | image, video? | export (save) | file name | `^mmexport\d{13}\.(jpg|mp4)$` (Unix ms) | saved from WeChat | regex; the time can be decoded | 2016–17 (still widely seen) | verified (paper) for images; video unverified | Bertini 2020 [arXiv 2006.03903](https://arxiv.org/abs/2006.03903) Table 3 |
| wechat-resize | WeChat | image | upload→download | dimensions + reduced EXIF | long edge 1280 (2016–17) / 1440 or 1920 (2020); EXIF subset, no GPS; identical across accounts | WeChat normal (non-original) send | dimensions + EXIF tag set | 2020 | verified (paper, old) | Bertini 2020; Jeon 2023 |
| wechat-video-atom | WeChat | video | upload→download | QuickTime/MP4 metadata item | iOS: "Movie More" item; Android: "Copyright" item; H.264 High@L3.1 960×544 | WeChat video transcode | metadata keys + dimensions | 2020 | verified (paper, old) | Jeon 2023 Tables VII–VIII |
| viber-filename | Viber | image | upload→download | file name | `^image-0-02-05-[a-z0-9]{65}-V\.jpg$` | downloaded from Viber; the hash part may be per-file | regex | 2016–17 | verified (paper, old) | Bertini 2020 Table 3 |
| line-video-atom | LINE (iOS) | video | upload→download | QuickTime metadata | "Movie name" item; H.264 High@L4, 960×540 | LINE transcode | metadata + dimensions | 2020 | verified (paper, old) | Jeon 2023 |
| line-resize | LINE | image | upload→download | dimensions | standard ~1478×1108 (iOS), 1477×1108, 1706×960; high ~2365×1774 | LINE photo send | dimensions | 2020 | verified (paper, old) | Jeon 2023 |
| discord-video-ios | Discord (iOS) | video | upload→download | container | MOV (`qt  `), H.264 Main@L3.1, 960×540 | Discord iOS upload transcode | `ftyp` + profile + dimensions | 2020 | verified (paper, old) | Jeon 2023 |
| discord-filename | Discord | image | upload→download | file name | `unknown.png` (pasted, older clients); `image0.jpg`, `image1.jpg`… (mobile multi-upload) | uploaded via paste or the mobile client | name match | ~2019–2024 | secondary | Mozilla support 1362757; Discord community 360071892551 |
| discord-proxy-webp | Discord | image | upload→download (preview save) | format | WebP/AVIF from `media.discordapp.net` (orientation normalised, EXIF stripped) | saved preview, not the original | WebP/AVIF with no EXIF; Lilliput encoder traits unknown | 2024–2026 | verified (vendor blog) for re-encode; bytes unverified | [discord.com/blog/modern-image-formats…](https://discord.com/blog/modern-image-formats-at-discord-supporting-webp-and-avif) |
| imessage-renderedimage | iMessage (iOS) | image | upload→download | file name + no EXIF | `RenderedImage.jpg`, no EXIF/GPS | photo taken in the Messages camera / Quick Photo | name + empty EXIF | ~2014–2021 reports | secondary | MacRumors forums 1809515, 2255808 |
| teams-inline-name | Microsoft Teams | image | upload→download | file name | `Microsoft Teams Image.png` (also for JPEG data), may have ` (N)` suffix | inline image saved from classic Teams | name + check that the magic bytes don't match the extension | ~2019–2023 | secondary | Microsoft Tech Community 833922, 2258626 |
| slack-paste-name | Slack | image | upload→download | file name/title | `Pasted image at YYYY-MM-DD, H.MM AM.png` (locale-dependent) | pasted screenshot in Slack | regex | ~2019– | secondary | archived user posts |
| slack-gps-strip | Slack | image | upload→download | EXIF | GPS IFD missing while Make/Model present | uploaded through Slack (2020+) | EXIF IFD set | 2020-05 | secondary (company quote in press) | TechCrunch 2020-05-11 |

## Is there a public, maintained catalogue?

**No** public catalogue covers messenger markers at the level above. The closest resources:

- **ExifTool**:
  - Tag names (`hdlr` HandlerDescription, JFIF, QuickTime keys) and the `JPEGDigest`/quality composite tags that recognise some known quantisation tables.
  - Has no per-platform signatures.
  - Licence: Perl Artistic/GPL. Very active (Dec 2026).
- **JPEGsnoop**: signature database of quantisation tables, mostly cameras and editors. GPL-2.0. Stale (last push 2023).
- **Sherloq** (GPL-3.0, 2026) and **photoholmes** (Apache-2.0, 2026): analysis toolkits with no platform database.
- **Amped Authenticate "Social Media Identification"**: covers Telegram and WhatsApp file names and resolutions, but it is commercial and closed.
- **Papers and datasets**:
  - Jeon 2023: 13 messengers, values only in tables.
  - Bertini 2020: 13 platforms incl. Viber and WeChat; dataset of 8,400 images.
  - FODB (Telegram among five platforms).
  - Hofer & Böhme, "Progressive JPEGs in the Wild", IH&MMSec 2023, [doi 10.1145/3577163.3595097](https://doi.org/10.1145/3577163.3595097): notes that WhatsApp and Telegram use progressive JPEG, and that MozJPEG scan scripts help identify the source.

  All of these are snapshots, 2016–2023.

**Recommendation:** FILia's catalogue should be **its own versioned data file**, with each row pinned to a client commit as above and re-checked against client releases. The open-source clients make this cheap: a script can grep the constants quoted above.

## Privacy

- **Threema Android save name**: contains the message ID (16 hex), which identifies **one specific message**. Show it as "Threema message ID present", never as an identifier to look up.
- **Telegram cache names** (`dc_id_document_id`, `volume_id_local_id`): server object IDs. They identify a specific upload on Telegram's servers.
- **File-name timestamps** (Signal, Threema, Telegram, WeChat `mmexport<ms>`): reveal when the message was sent or saved, in local time.
- **Telegram Desktop pass-through**: small JPEGs can keep the sender's **camera EXIF including GPS**. The same applies to WeChat/LINE "Original", Signal/Telegram/Threema "send as file", and iMessage with location on. FILia should flag GPS as personal data, not as a platform marker.
- **Viber name hash** (65 chars): purpose unknown. It may be per-file or per-user. Treat it as potentially identifying until tested.
- **Discord URL parameters** (`ex`, `is`, `hm`): signed, expiring links. Not in the file, but they can appear in saved HTML or chat logs.
- **No per-user payload watermarks** were found for the E2E messengers (Signal, Threema). They cannot add server-side IDs, and the client code adds none.

## Open questions and the test that settles each

1. **Telegram server**: does the downloaded full-size photo equal the client's uploaded bytes?
   - Test: send the same photo from Android, iOS and Desktop to a test account, download it on another client, and compare hashes and DQT/SOF with the local sent file.
   - Repeat with a small progressive JPEG carrying EXIF GPS from Desktop. This tests whether the server strips the pass-through EXIF.
2. **Signal iOS JPEG quality**: is the ImageIO default actually used (the `nil` properties bug)?
   - Test: send a 3000-px photo at standard and high, then estimate the quality from the DQT.
3. **Signal Desktop mediabunny output**: are the `hdlr` names really `MediabunnyVideoHandler`, and is there a `free` reserve box?
   - Test: send a 1080p HEVC video from Desktop and parse the boxes.
4. **Signal Android "file" attachment of a JPEG**: is it compressed?
   - Test: attach a JPEG via the file picker and compare hashes.
5. **Telegram iOS video**: which exporter does a normal gallery video use today? Is `pasp 3:3` present?
6. **Telegram Android**: do `VideoHandle`/`SoundHandle` survive into the received file? Check channel `alt_documents` encoder strings.
7. **Threema iOS**: are the JFIF density 1×1 and EXIF resolution written as expected?
8. **Closed platforms** (iMessage, Discord, WeChat, Viber, LINE, Google Messages, Teams, Slack). All public data dates from 2016–2023, or there is none. For each, one test round:
   - send a JPEG and a HEIC that both carry EXIF GPS, XMP, ICC and a C2PA manifest, plus a 1080p HEVC MOV and an H.264 MP4, in the normal path and the "original/file" path;
   - record dimensions, DQT, progressive/baseline, the APPn list, file name, MP4 `ftyp`/`hdlr`/`udta`/encoder strings, and byte identity.
   - Specifically still unknown:
     - WeChat 2026 caps and whether 原图 keeps EXIF;
     - Viber's current name pattern;
     - LINE save names (`line_<digits>` not confirmed);
     - Google Messages HD cap and quality;
     - Teams/Slack re-encoding of the "original" download;
     - iMessage HEIC→JPEG conditions and which `com.apple.quicktime.*` keys survive.
9. **C2PA survival** through any messenger has not been tested anywhere. Assume it is lost on every re-encode path and kept on file paths. Verify this in the test round above.
