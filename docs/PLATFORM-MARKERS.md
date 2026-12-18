# FILia – Platform and provenance markers

> **Licence:** this page, the research notes in [research/platform-markers/](research/platform-markers/)
> and the data file FILia-detect `platforms/markers.toml` with its generated tables are licensed
> [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/legalcode) (owner, 18 Dec 2026);
> FILia's code stays AGPL-3.0-or-later. Attribution: "FILia platform-marker catalogue, bevisalabs,
> CC BY-SA 4.0". Attributions of quoted CC BY material: section 9.

What Meta, TikTok, YouTube, Snapchat, X, the messengers, AI generators, cameras, phones and
editing apps write into the images and videos they deliver, where it sits in the file, what it
tells about a person, and whether FILia can see it without decoding pixels.

This page is the readable side of one catalogue. The data, one entry per marker with a
structured location, a pattern, the privacy class, confidence, dates and sources, is
[`platforms/markers.toml`](https://github.com/bevisalabs/FILia-detect/blob/dev/platforms/markers.toml)
in FILia-detect (submodule `detect/`), checked by its `tools/validate.py`. The tables below are
generated from it with `python3 tools/markers_md.py` there; change the data, then regenerate the
tables. Catalogue version **2026.12.1**, sources read on **18 Dec 2026**.

**Status.** Catalogue only. FILia reads the metadata today but does not emit the structured
signals the entries need (section 7), so no rule uses the data yet and nothing on this page is
reported by a scan.

## The privacy rule (owner, 18 Dec 2026)

All metadata is interesting, but the **main interest is private information about the sender
or about the account that downloads or receives the file**: account or user ids, post, message
or upload ids that resolve to a person, names and contact data, device ids, GPS, per-recipient or
per-download watermarks, timestamps tied to an action (ARCHITECTURE section 0.2, AGENTS.md).

- Privacy-relevant markers come **first** (section 1), each saying **what exactly leaks and to whom
  it points**.
- Everything else is information about the file's history (which platform, app or tool touched
  it). It is **never** presented as suspicious hidden data.
- No real user's data goes into the catalogue: examples and test samples are placeholders.
- FILia never resolves an id, never fetches a remote manifest and never sends a marker anywhere
  (section 4).

## How to read the catalogue

| Field | Meaning |
|---|---|
| privacy class | `identifies-sender` (the person who made, uploaded or sent the file) · `identifies-recipient/downloader` (the account or device that received, saved or exported it) · `identifies-post` (an id the platform, or anyone with access, can resolve to one post, upload or message and so to an account) · `device/location` (device, OS, GPS, country, time) · `none` · `unknown` (payload not published). The first class listed is the main one |
| strength | `direct`: the file itself names the person, place or device · `resolvable`: an id that someone else can resolve to a person or account · `weak`: a hint (OS, client, time, country) |
| confidence | `verified`: seen in a primary source (specification, platform documentation, source code, a paper that examined real files) · `secondary`: a blog or forum with evidence · `unverified`: a claim or memory without a source we could check. ***[our classification]*** marks a privacy class this catalogue assigned: the notes on video platforms and messengers were written before the privacy rule and had no privacy column |
| seen | `first – last` evidence that the marker is written (a paper's test date, a code commit, a platform announcement), not the date we read the source. **Markers change** (encoder versions, ICC profiles, file-name schemes, quantisation tables): treat an old date as "was true then" |
| FILia can see it statically? | `yes`: one field a static parser can check · `yes, as a combination`: several properties together (tables, dimensions, box layout); a hint, never proof alone · `no: needs pixel decoding` · `no: no offline decoder` |

**149 markers**: 38 messengers, 34 video platforms, 21 Meta, 20 provenance standards, 20 AI
generators, 16 cameras, phones and apps. Main privacy class: 23 identify the sender, 6 the
recipient or downloader (all weak), 18 a post or upload, 34 a device or location, 15 unknown,
53 none. 118 verified, 26 secondary, 5 unverified.

The research notes behind every row, unchanged, are in
[research/platform-markers/](research/platform-markers/): [FORMAT](research/platform-markers/FORMAT.md),
[Meta](research/platform-markers/meta.md), [TikTok, YouTube, Snapchat, X, Pinterest, LinkedIn,
Reddit](research/platform-markers/video-social.md), [messengers](research/platform-markers/messengers.md),
[provenance, AI generators, cameras and apps](research/platform-markers/provenance-ai-devices.md).

## 1. Privacy-relevant markers

### 1.1 What matters most

1. **No marker identifies the downloading or receiving account from the file content.** None of
   the four notes found one, for any platform, messenger, generator or device. The recipient side
   shows up only in **file names the receiving client writes** (save time, a per-phone counter:
   WhatsApp `IMG-…-WA####`, Telegram, Signal, WeChat `mmexport<ms>`) and in Snapchat's data export.
   This is absence of evidence, not proof: Meta's `FBMD` value changes with the *retrieval method*
   and **nobody has compared two downloading accounts** (test 1 in section 5). Invisible
   watermarks (Meta, SynthID, Microsoft, TikTok, Video Seal) *could* carry a user or session id;
   no vendor says they do, and none can be read offline.
2. **The largest leak is the original file itself.** Every "send as file / document / original"
   path keeps the sender's camera metadata: **GPS position**, device model and capture time
   (`any-exif-gps`). Documented or reported for WhatsApp and Messenger documents, Telegram files and
   Telegram Desktop's pass-through of small JPEGs (`telegram-desktop-jpeg`, from the code), Threema
   and Signal file sending (to test), WeChat and LINE "original", iMessage with location on; Slack
   keeps make and model. Videos from iPhones carry `com.apple.quicktime.location.ISO6709`
   (`apple-qt-keys`).
3. **Names in the file.** Facebook keeps the IPTC Creator, Copyright, Credit and Source fields
   (`meta-iptc-rights-only`); C2PA CAWG identity assertions name a person or organisation and
   their **verified social-media accounts** (`cawg-identity`); signer certificates of cameras and
   newsrooms (`c2pa-signer`, `sony-c2pa`, `leica-c2pa`); Midjourney writes the **user name** and a
   Job ID (`midjourney-meta`); WhatsApp sticker packs carry a publisher name (`meta-wa-sticker-exif`);
   SEAL records a signer domain and user id (`seal-record`); yt-dlp writes the uploader's name and
   the page URL (`youtube-ytdlp-comment`, `ytdlp-xattrs`).
4. **Content the sender removed.** C2PA ingredient thumbnails can show the **un-cropped,
   un-redacted original** (`c2pa-thumbnail`); Samsung's `PhotoEditor_Re_Edit_Data` can restore the
   pre-edit image (`samsung-seft-ai`); a motion photo adds seconds of video **with audio**
   (`google-motionphoto`).
5. **Ids that resolve to a post and so to the uploader**, by the platform or by anyone: Meta's
   `FBMD` (IPTC 2:40) and the per-upload 2:103 value, Facebook video titles and CDN file names,
   TikTok's `vid:` comment and iOS file names, X media keys, Telegram cache names, Threema message
   ids, the Chinese AIGC label ids. They say nothing about who downloaded the file (TikTok: shown in
   30 round trips).
6. **Weak hints about the sender** (most of section 1.2): which client and OS encoded the file
   (Signal, Telegram and Threema each differ between Android, iOS and desktop, from their source
   code), the local time of a paste (Signal Desktop, Slack, Threema iOS names), and one country hint:
   Signal Android's default video quality is 720p instead of 480p only for senders whose phone number
   has one of 14 calling codes (`signal-android-mp4`).

**What FILia can see.** Of the 81 markers with a privacy class, 78 are visible to a static parser
(59 in one field, 19 only as a combination of properties). Three need pixel decoding: the TikTok
@handle drawn into the frames, NovelAI's alpha-channel metadata and the Adobe TrustMark payload.
The proprietary invisible watermarks (class `unknown`) cannot be read offline at all.

### 1.2 Ranked by class and strength

Ranked by class (sender, recipient or downloader, post, device or location), then by strength
(direct, resolvable, weak). "Also" names a second class.

#### identifies-sender (23)

| # | id | platform | strength | what leaks, and to whom it points | FILia can see it statically? | confidence | seen |
|---|---|---|---|---|---|---|---|
| 1 | `meta-iptc-rights-only` | facebook | direct | Kept Creator/Copyright/Credit fields are names written by the photographer or uploader | yes, as a combination (a hint, not proof) | verified | 2015 – 2019-07 |
| 2 | `meta-wa-sticker-exif` | whatsapp | direct | Pack publisher/name are free text, often a person or handle | yes | secondary | 2026 |
| 3 | `tiktok-visible-watermark` | tiktok | direct | The creator's @handle drawn into the frames of the in-app saved copy *[our classification]* | no: needs pixel decoding | secondary | 2026 |
| 4 | `linkedin-c2pa` | linkedin | direct | LinkedIn shows the manifest's creator, issuer, app/device and time; whether the served file keeps the manifest is disputed *[our classification]* | yes | verified | 2024-05 – 2026-12 |
| 5 | `c2pa-thumbnail` | c2pa | direct | Ingredient thumbnails can show the un-cropped, un-redacted original (faces, surroundings) that the sender removed (also: device/location) | yes | verified | 2021 – 2026-10 |
| 6 | `c2pa-signer` | c2pa | direct | identifies-sender when the certificate is issued to a person or newsroom (camera owners, signing services, CAWG X.509); none for vendor-level certs (OpenAI, Google LLC); device/location for per-device camera certificates (device serial may be in the cert — unverified) (also: device/location) | yes | verified | 2021 – 2026-12-18 |
| 7 | `cawg-identity` | c2pa, cawg | direct | Name of person/organisation, verified social-media accounts, website, X.509 subject | yes | verified | 2025 – 2026-12 |
| 8 | `seal-record` | seal | direct | Signer domain (d=), optional user id (uid=), info/copyright/comment text, signing time | yes | verified | 2024 – 2026-09 |
| 9 | `adobe-c2pa` | adobe-firefly, adobe-photoshop, adobe-express | direct | identifies-sender if the user opted into name/connected accounts (CAWG identity) in Photoshop/Lightroom; otherwise none | yes | secondary | 2023 – 2024-10-23 |
| 10 | `midjourney-meta` | midjourney | direct | Author = Midjourney user name, Job ID resolves to the account's job page (identifies-post), prompt text (also: identifies-post) | yes | secondary | 2024 – 2026 |
| 11 | `sony-c2pa` | sony | direct | Per-camera signing certificate (licence bought per camera/organisation); camera model, serial possibly (also: device/location) | yes | secondary | 2025-01 – 2026-12-02 |
| 12 | `leica-c2pa` | leica | direct | Device certificate, artist/copyright if set in camera (also: device/location) | yes | secondary | 2023-10 – 2026-02 |
| 13 | `signal-desktop-send-name` | signal | weak | The moment the sender pasted the image, in the sender's local time *[our classification]* | yes | verified | 2026-12-17 |
| 14 | `threema-ios-filename` | threema | weak | The moment the sender sent the image, in the sender's local time (the name travels with the file message) *[our classification]* | yes | verified | 2026-12-15 |
| 15 | `slack-paste-name` | slack | weak | The moment the sender pasted the screenshot, in the sender's local time and locale *[our classification]* | yes | secondary | 2019 – 2026 |
| 16 | `adobe-ps-xmp` | adobe-photoshop | weak | xmpMM:History/DocumentAncestors link the file to other documents of the same user; older versions write file paths (user name in path); photoshop:AuthorsPosition, dc:creator if filled | yes | verified | 2026-12 |
| 17 | `sd-a1111-parameters` | automatic1111, forge, sd-next | weak | identifies-sender weakly: prompt text, model/LoRA names, sometimes local file paths and user-specific extension settings | yes | verified | 2022 – 2026-12 |
| 18 | `sd-a1111-usercomment` | automatic1111 | weak | As sd-a1111-parameters | yes | verified | 2022 – 2026-12 |
| 19 | `sd-comfyui` | comfyui | weak | identifies-sender weakly: workflow JSON often contains local file paths (user name in path), model file names, custom node names | yes | verified | 2023 – 2026-12 |
| 20 | `sd-invokeai` | invokeai | weak | As sd-a1111-parameters | yes | verified | 2022 – 2026-12 |
| 21 | `novelai-legacy` | novelai | weak | identifies-sender weakly: prompt; Source field model; no account id known | yes | verified | 2022 – 2026-12 |
| 22 | `novelai-stealth` | novelai | weak | As novelai-legacy (prompt, settings) — hidden in pixels | no: needs pixel decoding | verified | 2023 – 2026-12 |
| 23 | `apple-content-id` | apple-ios | weak | identifies-sender indirectly: UUID links still and video and the original library item; same UUID in two shared files proves same source (also: device/location) | yes | verified | 2015 – 2025-03-11 |

#### identifies-recipient/downloader (6)

| # | id | platform | strength | what leaks, and to whom it points | FILia can see it statically? | confidence | seen |
|---|---|---|---|---|---|---|---|
| 24 | `meta-wa-fname` | whatsapp | weak | Receive date/time and a per-device counter of the receiving phone; desktop names carry the send time | yes | verified | 2016 – 2020 |
| 25 | `signal-filename` | signal | weak | Written by the client that saved the file; the time is the message time *[our classification]* | yes | verified | 2026-12-17 |
| 26 | `telegram-android-filename` | telegram | weak | The time the file was saved on the receiving phone (milliseconds randomised) *[our classification]* | yes | verified | 2026-12-08 |
| 27 | `telegram-desktop-savename` | telegram | weak | The time of the message as named by the saving Desktop client *[our classification]* | yes | verified | 2026-12-18 |
| 28 | `telegram-desktop-export` | telegram | weak | The file comes from the chat export of the exporting account; the name holds the message number and time *[our classification]* | yes | verified | 2026-12-18 |
| 29 | `wechat-mmexport` | wechat | weak | The moment the file was saved, in Unix milliseconds *[our classification]* | yes | verified | 2016 – 2017 |

#### identifies-post (18)

| # | id | platform | strength | what leaks, and to whom it points | FILia can see it statically? | confidence | seen |
|---|---|---|---|---|---|---|---|
| 30 | `youtube-ytdlp-comment` | yt-dlp | direct | The page URL of the source post (resolves to the uploader) and, in artist, the uploader's name; nothing about who downloaded it (also: identifies-sender) *[our classification]* | yes | verified | 2026-12 |
| 31 | `ytdlp-xattrs` | yt-dlp | direct | Source page URL and the uploader (dublincore contributor) in extended attributes of the file (also: identifies-sender) *[our classification]* | yes | verified | 2026-12 |
| 32 | `meta-fbmd` | facebook, instagram | resolvable | Stable Meta ID of the photo; links every copy to the Facebook/Instagram upload and so to the uploader (resolvable only by Meta). Not shown to differ per downloader (untested) | yes | verified | 2014-11 – 2026-07 |
| 33 | `meta-otr` | facebook, instagram | resolvable | Per-upload ID; ties the file to one upload event/account (resolvable only by Meta) | yes, as a combination (a hint, not proof) | verified | 2014-06 – 2019-07 |
| 34 | `meta-fname-cdn` | facebook, instagram | resolvable | Photo, album or object IDs resolvable to the post and account; pre-2012 names contain the uploader profile ID (identifies-sender) (also: identifies-sender) | yes | verified | 2012 – 2022-02 |
| 35 | `meta-fb-video-title` | facebook | resolvable | Post or video number, resolvable to the uploading account | yes | verified | 2020 – 2021 |
| 36 | `tiktok-vid-comment` | tiktok | resolvable | TikTok video id of one public post; looking it up on TikTok shows the post and the creator's account. Not tied to the downloading account (30 round trips in the 2026 paper) *[our classification]* | yes | verified | 2025 |
| 37 | `tiktok-ios-filename` | tiktok | resolvable | The same TikTok video id as the comment, in the name of an iOS-saved download; resolves to the post and the creator *[our classification]* | yes | verified | 2025 |
| 38 | `cn-aigc-implicit-label` | douyin, capcut | resolvable | ContentProducer and ContentPropagator name the services; ProduceID and PropagateID are per-item ids that the generating or posting service can resolve to the account *[our classification]* | yes | secondary | 2025-09-01 – 2026-12 |
| 39 | `youtube-ytdlp-filename` | yt-dlp | resolvable | The video id in brackets resolves to the post and the uploader *[our classification]* | yes | verified | 2026-12 |
| 40 | `x-media-filename` | x | resolvable | The X media key, which X maps to one post and its author *[our classification]* | yes | verified | 2016 |
| 41 | `telegram-cache-filename` | telegram | resolvable | Telegram server object ids (volume/local id, data centre and document id) of one upload; Telegram can resolve them *[our classification]* | yes | verified | 2026-12-08 |
| 42 | `threema-android-filename` | threema | resolvable | The id of one specific Threema message (matches the sender's and the recipient's chat), and the save time (also: identifies-recipient/downloader) *[our classification]* | yes | verified | 2026-12-07 |
| 43 | `c2pa-xmp-remote` | c2pa | resolvable | The URI points to a cloud manifest for this one asset; fetching it tells the host who opened it (FILia must never fetch it) | yes | verified | 2021 – 2026-10 |
| 44 | `c2pa-soft-binding` | c2pa | resolvable | identifies-post possible: the watermark payload is an id that resolves (via the vendor's registry) to a stored manifest, which may name the creator | yes | verified | 2024 – 2026-12-14 |
| 45 | `adobe-trustmark` | adobe | resolvable | Payload is an id that resolves to the cloud-stored manifest (may name the creator) | no: needs pixel decoding | verified | 2024 – 2026-12-14 |
| 46 | `tiktok-vid-md5` | tiktok | weak | A TikTok-internal MD5 of the video; it can link copies of the same post on TikTok's side, nothing about the downloader *[our classification]* | yes | verified | 2025 |
| 47 | `snap-memories-filename` | snapchat | weak | The date of the memory and a per-memory UUID that only Snapchat can resolve to the account *[our classification]* | yes | secondary | 2025 |

#### device/location (34)

| # | id | platform | strength | what leaks, and to whom it points | FILia can see it statically? | confidence | seen |
|---|---|---|---|---|---|---|---|
| 48 | `tiktok-upload-description` | tiktok | direct | The sender's phone model (userDevice), OS version, gallery import path with the media index, an MD5, resolution and duration *[our classification]* | yes | verified | 2025 |
| 49 | `snap-memories-json` | snapchat | direct | GPS position and time of every memory; the download links are authenticated per-account URLs of the exporting account (also: identifies-recipient/downloader) *[our classification]* | yes | secondary | 2025 |
| 50 | `telegram-desktop-jpeg` | telegram | direct | Small JPEGs from Telegram Desktop can arrive with the sender's camera EXIF: GPS position, device model, capture time, and any other APPn data (also: identifies-sender) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-18 |
| 51 | `google-motionphoto` | google-pixel, samsung, android | direct | The appended video contains seconds of extra footage and audio (people, voices) not visible in the still, and its own MP4 metadata (time, sometimes GPS) | yes | verified | 2021 – 2026-12 |
| 52 | `apple-qt-keys` | apple-ios | direct | GPS (location.ISO6709), device make/model, iOS version, lens, creation time | yes | verified | 2026-12 |
| 53 | `samsung-seft-ai` | samsung | direct | MCC_Data (country of SIM), Image_UTC_Data (time), Original_Path_Hash_Key (hash of original path), PhotoEditor_Re_Edit_Data (can restore the pre-edit image, e.g. removed objects) (also: identifies-sender) | yes | verified | 2024 – 2026-11 |
| 54 | `any-exif-gps` | any-camera | direct | the sender's position when the photo was taken (and, with Make/Model/DateTimeOriginal, the device and the time). Survives every path that delivers the original bytes: WhatsApp/Messenger document, Telegram file and Desktop small-JPEG pass-through, Threema/Signal file sending (to test), WeChat and LINE 'original', iMessage with location on; also camera make and model on Slack (also: identifies-sender) *[our classification]* | yes | verified | 2026-12-18 |
| 55 | `meta-ultrahdr` | instagram, threads | weak | Weak: HDR-capable capture device only | yes | verified | 2024-03-26 |
| 56 | `meta-wa-video-profile` | whatsapp | weak | Weak: sender OS (iOS "Core Media" vs Android) | yes, as a combination (a hint, not proof) | verified | 2019 – 2023-08 |
| 57 | `meta-wa-jpeg` | whatsapp | weak | Weak: sender used a phone (progressive) or desktop/web (baseline) | yes, as a combination (a hint, not proof) | verified | 2016 – 2023-08 |
| 58 | `tiktok-bytevehwavc` | tiktok | weak | Says the upload copy was made on Android *[our classification]* | yes | verified | 2025 |
| 59 | `snap-handler` | snapchat | weak | Says only 'recorded with Snapchat on Android' *[our classification]* | yes | verified | 2020 – 2021 |
| 60 | `signal-android-jpeg` | signal | weak | The sender used Signal on Android (and the quality level chosen) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-17 |
| 61 | `signal-ios-jpeg` | signal | weak | The sender used Signal on iOS *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-16 |
| 62 | `signal-desktop-jpeg` | signal | weak | The sender used Signal Desktop *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-17 |
| 63 | `signal-android-mp4` | signal | weak | The sender used Signal on Android; a default-quality 720p video (instead of 480p) says the sender's phone number has one of the listed calling codes (remote config by country) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-17 |
| 64 | `signal-ios-mp4` | signal | weak | The sender used Signal on iOS; camera make, model and software may survive the forSharing filter (to test) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-16 |
| 65 | `signal-desktop-mediabunny` | signal, mediabunny | weak | The sender used Signal Desktop (or another mediabunny-based app) *[our classification]* | yes | verified | 2026 – 2026-12-16 |
| 66 | `telegram-android-jpeg` | telegram | weak | The sender used Telegram on Android *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-08 |
| 67 | `telegram-ios-jpeg` | telegram | weak | The sender used Telegram on iOS *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-11-30 |
| 68 | `telegram-android-mp4-hdlr` | telegram | weak | The sender used Telegram on Android *[our classification]* | yes | verified | 2026-12-08 |
| 69 | `telegram-ios-mp4-clap` | telegram | weak | The sender used Telegram on iOS (legacy converter) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-11-30 |
| 70 | `telegram-video-ladder` | telegram | weak | The sender's OS (iOS and Android use different size ladders) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2020 |
| 71 | `threema-android-jpeg` | threema | weak | The sender used Threema on Android *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-07 |
| 72 | `threema-ios-jpeg` | threema | weak | The sender used Threema on iOS *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2026-12-15 |
| 73 | `wechat-resize` | wechat | weak | A subset of the sender's camera EXIF survives (mostly without GPS); no per-user watermark (same output for every account) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2016 – 2020 |
| 74 | `discord-video-ios` | discord | weak | The sender used Discord on iOS *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2020 |
| 75 | `discord-filename` | discord | weak | Pasted (older desktop client) or sent from the mobile client *[our classification]* | yes | secondary | 2019 – 2024 |
| 76 | `slack-gps-strip` | slack | weak | GPS is removed but the sender's camera make and model stay *[our classification]* | yes, as a combination (a hint, not proof) | secondary | 2020-05 |
| 77 | `c2pa-generator` | c2pa | weak | None for vendor tools; app name/version and OS (operating_system) of the creator; custom fields (e.g. com.&lt;vendor&gt;.assetId) may hold a per-user or per-job id | yes | verified | 2021 – 2026-10 |
| 78 | `google-pixel-c2pa` | google-pixel | weak | Device model and capture time; GPS if stds.exif is included (to verify); Google describes privacy-preserving per-device keys — unverified whether the cert identifies the device | yes | verified | 2025-09 – 2026-11-20 |
| 79 | `apple-makernote` | apple-ios | weak | Device model/camera, motion data; ImageUniqueID/PhotoIdentifier/BurstUUID link files to one device library | yes | verified | 2025-03-11 |
| 80 | `nikon-c2pa` | nikon | weak | Per-camera certificate (revoked) | yes | secondary | 2025-08 – 2025-09 |
| 81 | `gimp-xmp` | gimp | weak | device/location weakly: OS platform and GIMP version; xmpMM:History instance ids | yes | verified | 2018 – 2026-12 |

#### unknown: payload or content not published (15)

| id | platform | what could leak | FILia can see it statically? | confidence | seen |
|---|---|---|---|---|---|
| `meta-ai-invisible-wm` | meta-ai, facebook, instagram | Payload not published; could carry account or session data; not readable offline | no: no offline decoder | verified | 2023-12 – 2025-11 |
| `tiktok-upload-copyright` | tiktok | 32-hex value in Copyright; may be a per-file id (purpose unknown) *[our classification]* | yes | verified | 2025 |
| `tiktok-c2pa` | tiktok | A TikTok-signed manifest could name the creator; announced, not yet seen in downloaded files *[our classification]* | yes | unverified | 2024-05-09 |
| `tiktok-invisible-wm` | tiktok | Proprietary watermark 'that only we can read'; payload unknown *[our classification]* | no: no offline decoder | verified | 2025-11-19 |
| `google-ilst-gs` | youtube | GoogleHostHeader and GooglePingURL may have carried request or session data; historical, contents unknown *[our classification]* | yes | verified | not dated |
| `youtube-synthid` | youtube | SynthID payload is not public *[our classification]* | no: no offline decoder | secondary | 2024-09 – 2025-02 |
| `wechat-video-atom` | wechat | Contents of the 'Movie More' / 'Copyright' items not published *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2020 |
| `viber-filename` | viber | 65-character value of unknown purpose; may be per file or per user, so treat as potentially identifying *[our classification]* | yes | verified | 2016 – 2017 |
| `line-video-atom` | line | Contents of the 'Movie name' item not published (on Facebook the same item holds a post number) *[our classification]* | yes, as a combination (a hint, not proof) | verified | 2020 |
| `c2pa-text-vs` | c2pa | As for any C2PA manifest (signer, identity assertions) | yes | verified | 2026-10 |
| `google-synthid` | google, openai | Payload not public; Google does not document whether it encodes a user/session id (open question) | no: no offline decoder | verified | 2023 – 2026-12 |
| `microsoft-invismark` | microsoft | Unknown payload; may be an id resolvable by Microsoft | no: no offline decoder | verified | 2025-10-12 |
| `meta-videoseal` | meta, third-party | Depends on deployer: 256-bit payload is free-form and can encode a user/session id; open decoder reveals the bits, not their meaning | no: needs pixel decoding | verified | 2024-12 – 2026-12 |
| `kling-mark` | kling | Unknown: the content or payload is not published | unknown | unverified | not dated |
| `apple-imageplayground` | apple-image-playground | Unknown: the content or payload is not published | unknown | unverified | 2024-12 |

## 2. Markers by platform group

All tables use the same columns. "seen" is the evidence date, the sources are in the data file
and the notes.

### 2.1 Meta (Facebook, Instagram, WhatsApp, Messenger, Threads, Meta AI)

- **Facebook** re-encodes every photo (2018: 4:2:0, quality about 71–85, long side 2048 or 960;
  mozjpeg about 2018–2024, jpegli since 2024), removes all XMP and camera EXIF but **keeps the IPTC
  rights fields**, and **adds** `FBMD…` in IPTC 2:40 and a per-upload value in 2:103. Its own ICC
  profile changed on 2021-10-13 (`c2`/`FB`, 524 bytes → `uRGB`, 456 bytes). Videos are FFmpeg
  transcodes; Meta moved to upstream FFmpeg 8.0 in March 2026.
- **Instagram** also carries `FBMD`, often without 2:103; serves Display P3 or sRGB by client;
  HDR uploads since 2024 are Ultra HDR (gain map after EOI). Reels downloaded with gallery-dl or
  yt-dlp carry the *downloader's* `Lavf` string.
- **WhatsApp** re-encodes photos on the **sending** client (phone senders: progressive JPEG,
  desktop/web senders: baseline), adds a 24-byte `beam` box to every video, and names saved files
  on the **receiving** phone. "Document" sending keeps the original bytes (reported, test 5).
- **Messenger** chats are end-to-end encrypted since December 2023, so no server-side stamp is
  expected there (inference). **Threads** converts to sRGB and shares Instagram's stack.
- **Meta AI** images carry IPTC `DigitalSourceType` in XMP (not C2PA), a visible label and an
  invisible watermark.

| id | platform · media · path | location | pattern / example | meaning | privacy: what leaks | FILia can see it statically? | seen | confidence |
|---|---|---|---|---|---|---|---|---|
| `meta-fbmd` | facebook, instagram · image · upload-download | JPEG APP13 (FF ED, "Photoshop 3.0\0", 8BIM 0x0404) IPTC IIM 2:40 Special Instructions | `ASCII FBMD + 2 hex (one sample 01, a 2020 commenter saw 23 everywhere) + 4 hex count *n* + (*n*+1)×8 hex. Regex ^FBMD[0-9a-f]{2}([0-9a-f]{4})(?:[0-9a-f]{8})+$. Example layout FBMD01000a<88 hex> = 98 chars. Byte form 1C 02 28 <len16> 46 42 4D 44` | Meta-generated content/download ID. Same value after another user re-uploads the image. Not documented by Meta. Last fields differ by retrieval method (view / download / full size). Not decoded | **identifies-post (resolvable)**: Stable Meta ID of the photo; links every copy to the Facebook/Instagram upload and so to the uploader (resolvable only by Meta). Not shown to differ per downloader (untested) | yes | 2014-11 – 2026-07 | verified (presence, field); secondary (internal layout, from Krawetz plus one public 2019 sample) |
| `meta-otr` | facebook, instagram · image · upload-download | JPEG APP13 IPTC IIM 2:103 Original Transmission Reference (IPTC "Job Id"; ExifTool OriginalTransmissionReference, string ≤32) | `Text-encoded token, looks like a unique ID, <token>; exact charset/length not published` | Per-upload ID: changes with every upload, unlike FBMD | **identifies-post (resolvable)**: Per-upload ID; ties the file to one upload event/account (resolvable only by Meta) | yes, as a combination (a hint, not proof) | 2014-06 – 2019-07 | verified (IPTC test) / secondary (format) |
| `meta-iptc-rights-only` | facebook · image · upload-download | IPTC IIM + EXIF | `Only Creator, Creator Job Title, Copyright Notice, Credit Line, Source, Description Writer (IIM) and Artist/Copyright (EXIF) survive. No XMP, no camera EXIF` | Profile of Facebook's metadata whitelist | **identifies-sender (direct)**: Kept Creator/Copyright/Credit fields are names written by the photographer or uploader | yes, as a combination (a hint, not proof) | 2015 – 2019-07 | verified |
| `meta-icc-fb-c2` | facebook · image · upload-download | ICC profile in APP2 ICC_PROFILE | `524-byte sRGB-like profile, desc = c2, cprt = FB (ExifTool: Profile Copyright FB)` | Re-encoded by Facebook; points to an upload before Nov 2021 | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2012 – 2021-10 | verified (profile dump, FotoForensics, sample) |
| `meta-icc-urgb` | facebook, instagram · image · upload-download | ICC profile in APP2 | `456-byte CC0 profile sRGB-v2-micro, desc uRGB` | Facebook re-encode since 2021-10-13; few other tools use it, so a weak-to-medium Facebook signal | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2021-10-13 – 2025-08 | secondary (single analyst, consistent with forum) |
| `meta-jpeg-encoder` | facebook, instagram, threads · image · upload-download | JPEG quantisation tables, SOF2 progressive, Huffman tables | `4:2:0; QF about 71–85 (Annex K estimate, 2018); probably progressive with mozjpeg scan script and non-Annex-K (ImageMagick/Robidoux) tables; since 2024 possibly jpegli tables` | Meta server re-encode | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2018 – 2024 | verified (2018 parameters; mozjpeg/jpegli use per Meta) / unverified (which tables today) |
| `meta-size-limits` | facebook, instagram, threads, messenger · image · upload-download | image dimensions | `FB long side ≤2048 (HQ) / ≤960 (LQ) (2016–2018); iOS FB 960×720 (2020/21); IG width ≤1080 (aspect 1.91:1–4:5); Threads ≤4096×4096, sRGB; Messenger HD ≤4096, default about 2048 (2024)` | Supporting evidence only | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2016 – 2024-04 | verified (papers, Threads API) / secondary (IG help, Messenger 4K) |
| `meta-fname-cdn` | facebook, instagram · image, video · upload-download | file name pattern | `<digits>_<digits>_<digits>_n.jpg (also _o original, _s square); .mp4 analogue for video. Pre-July-2012 Facebook names had 5 fields, the 3rd being the profile ID` | Downloaded from FB/IG CDN. Fields are object/album IDs; since about 2021 the first number seems to be an offset timestamp (not confirmed) | **identifies-post + identifies-sender (resolvable)**: Photo, album or object IDs resolvable to the post and account; pre-2012 names contain the uploader profile ID (identifies-sender) | yes | 2012 – 2022-02 | verified (paper, 2016) / secondary (meaning) |
| `meta-ig-p3` | instagram · image · upload-download | ICC profile | `Display P3 profile on wide-gamut uploads served to wide-gamut clients; sRGB otherwise` | Not a marker by itself; explains a P3 profile on an IG file | **none**: (only shows the downloading client had a wide-gamut display) | yes, as a combination (a hint, not proof) | 2017-01 | secondary |
| `meta-ultrahdr` | instagram, threads · image · upload-download | MPF APP2 + XMP hdrgm: (Ultra HDR / JPEG_R) secondary gain-map JPEG appended | `Second JPEG after the primary EOI, referenced by MPF` | HDR photo; a legitimate "data after EOI". Must not be flagged as appended payload | **device/location (weak)**: Weak: HDR-capable capture device only | yes | 2024-03-26 | verified (Meta rollout) / unverified (survives download) |
| `meta-video-lavf` | facebook, instagram, messenger · video · upload-download | MP4 moov/udta/meta/ilst/©too (ffprobe encoder) + ftyp + hdlr | `ftyp isom, minor 512, compatible isom iso2 avc1 mp41; hdlr name VideoHandler/SoundHandler; ©too = Lavf56.40.101 / Lavf57.71.100 (about 2019), Lavf58.20.100 (2020/21); likely Lavf62.x after 2026 [unverified]` | FFmpeg-based Meta transcode | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2019 – 2021 | verified (papers) |
| `meta-fb-video-title` | facebook · video · upload-download | MP4 title tag ("Movie name", ©nam) | `<post/video number>` | Links file to a Facebook post | **identifies-post (resolvable)**: Post or video number, resolvable to the uploading account | yes | 2020 – 2021 | verified (one paper), exact box unverified |
| `meta-wa-beam` | whatsapp · video · upload-download, forward | MP4 top-level atom beam between ftyp and moov | `24-byte box 00 00 00 18 'beam' <16 bytes>; content not decoded. ExifTool notes "beam – 16 bytes found in an iPhone video" (not parsed)` | File went through WhatsApp (sending client). Strong, specific marker | **none**: (16-byte payload not decoded; per-file content unknown) | yes | 2019 – 2020-12 | verified (two independent studies) |
| `meta-wa-video-profile` | whatsapp · video · upload-download | ftyp + hdlr + colr + encoder settings | `ftyp mp42, minor 0 (MP4 input) / 1 (MOV input), compatible mp41 mp42 isom; colr nclx; no Lavf; iOS-sent: handler "Core Media Video", Baseline@L3.1 848×480 (2020/21); HD 720p since 2023` | WhatsApp transcode / re-wrap | **device/location (weak)**: Weak: sender OS (iOS "Core Media" vs Android) | yes, as a combination (a hint, not proof) | 2019 – 2023-08 | verified (papers) |
| `meta-wa-jpeg` | whatsapp · image · upload-download | JPEG header: APP0 JFIF 1.01, density units 0, 1×1; no APP1/EXIF; 4:2:0; SOF2 progressive (mobile sender) or SOF0 baseline (desktop/web sender) | `FF D8 FF E0 00 10 4A 46 49 46 00 01 01 00 00 01 00 01 (expected bytes for v1.01, units 0, 1×1; the thesis shows the first 12 bytes)` | WhatsApp re-encode; the SOF type tells mobile vs desktop sender | **device/location (weak)**: Weak: sender used a phone (progressive) or desktop/web (baseline) | yes, as a combination (a hint, not proof) | 2016 – 2023-08 | verified (2020) / unverified (current tables) |
| `meta-wa-fname` | whatsapp · image, video · upload-download | file name pattern | `Android IMG-YYYYMMDD-WA####.jpg (receive date + counter); video VID-YYYYMMDD-WA####.mp4 [video unverified]; Desktop/Web WhatsApp Image YYYY-MM-DD at H.MM.SS AM/PM.jpeg; Web right-click: UUID v4; iOS: 4 upper-case letters + 4 digits; extension becomes .jpeg` | Received via WhatsApp; the date is receive/send time | **identifies-recipient/downloader (weak)**: Receive date/time and a per-device counter of the receiving phone; desktop names carry the send time | yes | 2016 – 2020 | verified (image), unverified (VID) |
| `meta-wa-sticker-exif` | whatsapp · image · export, forward | WebP EXIF chunk containing JSON | `{"sticker-pack-id":"<id>","sticker-pack-name":"<name>","sticker-pack-publisher":"<publisher>","emojis":[…]}; 512×512` | WhatsApp sticker; the JSON is benign but is free text (may carry anything) | **identifies-sender (direct)**: Pack publisher/name are free text, often a person or handle | yes | 2026 | secondary |
| `meta-ai-dst` | meta-ai · image · export | XMP Iptc4xmpExt:DigitalSourceType | `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia` | Generated by Meta AI (Meta uses XMP, not C2PA) | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2024-02 – 2026-03 | verified (IPTC examined a file) |
| `meta-ai-visible` | meta-ai · image · export | visible mark in pixels, bottom left | `"Imagined with AI"-style label` | AI image | **none**: Nothing about a person: it shows which platform, app or tool processed the file | no: needs pixel decoding | 2023-12 | secondary |
| `meta-ai-invisible-wm` | meta-ai, facebook, instagram · image, video · export, upload-download | invisible watermark in pixels (Content Seal / custom; video via FFmpeg filter) | `Payload not published (research models: 32–1024 bits)` | Provenance/AI mark | **unknown**: Payload not published; could carry account or session data; not readable offline | no: no offline decoder | 2023-12 – 2025-11 | verified (Meta statements) |
| `meta-c2pa-stripped` | facebook, instagram · image, video · upload-download | absence of APP11 JUMBF / C2PA uuid box | `C2PA read on upload for "AI info", reportedly not kept in the delivered file` | Absence is normal, not suspicious | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2024 – 2026 | secondary (forums, guides); no Meta statement |

### 2.2 TikTok, YouTube, Snapchat, X, Pinterest, LinkedIn, Reddit (and yt-dlp)

- **TikTok** re-encodes twice (app upload copy, server download). Every 2025 download carried
  `vid:<id>` in the comment and `Lavf58.76.100`; a third also `aigc_info` and `vid_md5`. The app's
  own upload copy on the phone carries JSON with the **phone model**, OS version and gallery path.
  TikTok claims (2024) that C2PA stays on downloads; the 2025 study saw none.
- **YouTube** always transcodes and serves DASH; a "YouTube file" is normally built by the
  downloader, so `Lavf` names FFmpeg, not YouTube. The Google handler string survives the remux.
  yt-dlp itself can write the page URL, uploader and id into the file, its name and extended
  attributes.
- **Snapchat**: Android saves recorded snaps with `Snap Video`/`Snap Audio` handlers (2021); the
  Memories export holds GPS for every memory in a JSON file, while the media carry none.
- **X, Pinterest, LinkedIn, Reddit**: the sources describe processing (re-encode, metadata
  stripped, file naming) but **no embedded identifier**. Pinterest and LinkedIn *read* IPTC or C2PA
  on upload; whether the served files keep them is unknown or disputed.
- **Douyin, CapCut-China**: Chinese law requires an implicit AI label in the file since
  2025-09-01 (TC260 XMP namespace, `AIGC=` for video).

| id | platform · media · path | location | pattern / example | meaning | privacy: what leaks | FILia can see it statically? | seen | confidence |
|---|---|---|---|---|---|---|---|---|
| `tiktok-vid-comment` | tiktok · video · upload-download | MP4 moov/udta/meta: ilst ©cmt or mdta key comment (FFmpeg writes mdta keys when use_metadata_tags is set, which the custom keys below imply); ExifTool Comment | `^vid:v[0-9a-z]{31}$, e.g. vid:v24044gl0000<20 chars>; prefix v24044gl0000 in all 2025 samples` | TikTok video ID; links the file to one public post | **identifies-post (resolvable)** *[our classification]*: TikTok video id of one public post; looking it up on TikTok shows the post and the creator's account. Not tied to the downloading account (30 round trips in the 2026 paper) | yes | 2025 | verified (paper, 30 cases); exact box: secondary (inferred from FFmpeg) |
| `tiktok-ios-filename` | tiktok · video · upload-download | file name | `v[0-9a-z]{31}.mp4 (= Comment without vid:)` | iOS saved TikTok download | **identifies-post (resolvable)** *[our classification]*: The same TikTok video id as the comment, in the name of an iOS-saved download; resolves to the post and the creator | yes | 2025 | verified (paper) |
| `tiktok-lavf-encoder` | tiktok · video · upload-download | ExifTool Encoder (©too or mdta encoder) | `Lavf58.76.100` | TikTok's server remux/encode | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2025 | verified (paper) |
| `tiktok-aigc-info` | tiktok · video · upload-download | MP4 mdta key aigc_info (ExifTool "Aigc Info") | `{"aigc_label_type":0}; 1 presumably = AI` | TikTok AI-label status | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2025 | verified (paper); meaning of 1: unverified |
| `tiktok-vid-md5` | tiktok · video · upload-download | MP4 mdta key vid_md5 | `[0-9a-f]{32}` | MD5 fingerprint of the video (TikTok-internal) | **identifies-post (weak)** *[our classification]*: A TikTok-internal MD5 of the video; it can link copies of the same post on TikTok's side, nothing about the downloader | yes | 2025 | verified (paper) |
| `tiktok-download-profile` | tiktok · video · upload-download | ftyp + streams | `major isom, minor 0x200; H.264 CABAC 4 refs ~30 fps; AAC-LC 44.1 kHz stereo 128 kbit/s; rotation 0` | TikTok download transcode profile | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2025 | verified (paper) |
| `tiktok-upload-artwork` | tiktok · video · upload-copy | ExifTool Artwork (exact atom not given; likely keys/ilst) | `{"data":{"product":"tiktok","editingEffectsList":[…]}} incl. effectId, containAIGCEffect, prop_list (base64)` | file prepared by TikTok iOS app | **none** *[our classification]*: List of editing effects used; no person or device named (our reading of the paper) | yes | 2025 | verified (paper); atom: unverified |
| `tiktok-upload-information` | tiktok, douyin · video · upload-copy | ExifTool Information | `JSON with "product":"aweme", met_publish_data, effect_list` | file prepared by TikTok Android app (aweme = Douyin backend name) | **none** *[our classification]*: Effect list and publish data of the app; content of met_publish_data not analysed, re-check in the TikTok test | yes | 2025 | verified (paper) |
| `tiktok-upload-description` | tiktok · video · upload-copy | ExifTool Description | `JSON array: userDevice (model), system, importPath (content://media/external/video/media/<n>), MD5, videoResolution, isRecord, isCropped` | upload copy; device model | **device/location (direct)** *[our classification]*: The sender's phone model (userDevice), OS version, gallery import path with the media index, an MD5, resolution and duration | yes | 2025 | verified (paper) |
| `tiktok-upload-copyright` | tiktok · video · upload-copy | ExifTool Copyright (cprt/©cpy) | `[0-9a-f]{32}` | internal hash/ID, not a licence | **unknown** *[our classification]*: 32-hex value in Copyright; may be a per-file id (purpose unknown) | yes | 2025 | verified (paper) |
| `tiktok-bytevehwavc` | tiktok · video · upload-copy | ExifTool Encoder | `bytevehwavc` | ByteDance hardware AVC encoder | **device/location (weak)** *[our classification]*: Says the upload copy was made on Android | yes | 2025 | verified (paper) |
| `tiktok-bytevc1` | tiktok · video · upload-download | codec | `H.265 stream labelled bytevc1 by the API` | ByteDance HEVC encode; "no-watermark" downloads may be HEVC | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2026-12 | verified (yt-dlp source) |
| `tiktok-visible-watermark` | tiktok · video · upload-download | pixels | `TikTok logo + @handle overlay` | in-app "Save video" copy | **identifies-sender (direct)** *[our classification]*: The creator's @handle drawn into the frames of the in-app saved copy | no: needs pixel decoding | 2026 | secondary |
| `tiktok-c2pa` | tiktok · image, video · export, upload-download | C2PA manifest (JUMBF APP11 / MP4 uuid D8FEC3D6-…) | `TikTok-signed manifest` | TikTok-made AI content | **unknown** *[our classification]*: A TikTok-signed manifest could name the creator; announced, not yet seen in downloaded files | yes | 2024-05-09 | unverified (platform claim only) |
| `tiktok-invisible-wm` | tiktok · image, video · export, upload-download | invisible watermark in pixels | `proprietary` | TikTok AI-tool content or C2PA-tagged uploads | **unknown** *[our classification]*: Proprietary watermark 'that only we can read'; payload unknown | no: no offline decoder | 2025-11-19 | verified (announcement); algorithm unknown |
| `cn-aigc-implicit-label` | douyin, capcut · image, video · export, upload-download | XMP namespace http://www.tc260.org.cn/ns/AIGC/1.0/; for video a metadata value starting AIGC= (Alibaba) | `JSON keys Label, ContentProducer, ProduceID, ReservedCode1, ContentPropagator, PropagateID, ReservedCode2` | legally required AI label in China | **identifies-post (resolvable)** *[our classification]*: ContentProducer and ContentPropagator name the services; ProduceID and PropagateID are per-item ids that the generating or posting service can resolve to the account | yes | 2025-09-01 – 2026-12 | secondary (international TikTok: unverified) |
| `youtube-google-hdlr` | youtube, google-photos · video · upload-download | MP4 trak/mdia/hdlr name (ExifTool HandlerDescription, MediaInfo Title) | `ISO Media file produced by Google Inc. Created on: MM/DD/YYYY.` | Google transcoder output; date = transcode date | **none** *[our classification]*: Only the transcode date | yes | 2020 – 2024-10 | secondary |
| `youtube-ytdlp-comment` | yt-dlp · video, audio · upload-download | ©cmt/purl (MP4), COMMENT/PURL (MKV) | `https://www.youtube.com/watch?v=<11-char id> (any site URL)` | downloaded with yt-dlp from that page | **identifies-post + identifies-sender (direct)** *[our classification]*: The page URL of the source post (resolves to the uploader) and, in artist, the uploader's name; nothing about who downloaded it | yes | 2026-12 | verified (source) |
| `youtube-ytdlp-filename` | yt-dlp · video, audio, image · upload-download | file name | `<title> [<id>].<ext>; YouTube id [A-Za-z0-9_-]{11}` | yt-dlp default name | **identifies-post (resolvable)** *[our classification]*: The video id in brackets resolves to the post and the uploader | yes | 2026-12 | verified (source) |
| `ytdlp-xattrs` | yt-dlp · video, audio, image · upload-download | filesystem xattrs | `user.xdg.referrer.url, user.dublincore.title/date/contributor/description/format` | source page and uploader | **identifies-post + identifies-sender (direct)** *[our classification]*: Source page URL and the uploader (dublincore contributor) in extended attributes of the file | yes | 2026-12 | verified (source) |
| `google-spherical-uuid` | youtube · video · export, app-camera | moov/trak/uuid ffcc8263-f855-4a93-8814-587a02521fdd (V1); sv3d,st3d,proj (V2) | `XMP with GSpherical: namespace` | 360°/VR video metadata | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2015 – 2026-12 | verified (spec) |
| `google-ilst-gs` | youtube · video · upload-download | MP4 ilst atoms gshh,gspm,gspu,gssd,gsst,gstd | `strings` | Google host header, ping URL, start time, track duration | **unknown** *[our classification]*: GoogleHostHeader and GooglePingURL may have carried request or session data; historical, contents unknown | yes | not dated | verified that ExifTool defines them; current use unverified |
| `youtube-synthid` | youtube · video · export | invisible watermark in pixels | `SynthID` | Google-AI-generated | **unknown** *[our classification]*: SynthID payload is not public | no: no offline decoder | 2024-09 – 2025-02 | secondary |
| `youtube-webm-writer` | youtube · video · upload-download | Matroska MuxingApp/WritingApp | `google/video-file` | YouTube WebM | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | not dated | unverified (memory) |
| `snap-handler` | snapchat · video · app-camera | MP4 hdlr names | `Snap Video, Snap Audio; ftyp mp42 / isom,mp42` | recorded with Snapchat's in-app camera on Android | **device/location (weak)** *[our classification]*: Says only 'recorded with Snapchat on Android' | yes | 2020 – 2021 | verified (thesis), possibly outdated |
| `snap-memories-filename` | snapchat · image, video · export | file name | `\d{4}-\d{2}-\d{2}_<uuid>-(main\.(jpg\|mp4)\|overlay\.png)` | Memories export; overlay is a separate PNG | **identifies-post (weak)** *[our classification]*: The date of the memory and a per-memory UUID that only Snapchat can resolve to the account | yes | 2025 | secondary (tool READMEs) |
| `snap-memories-json` | snapchat · other · export | json/memories_history.json | `Date, Media Type, Location (Latitude, Longitude: …), Download Link` | Memories index with GPS | **device/location + identifies-recipient/downloader (direct)** *[our classification]*: GPS position and time of every memory; the download links are authenticated per-account URLs of the exporting account | yes | 2025 | secondary |
| `snap-export-nometa` | snapchat · image, video · export | absence of EXIF/QuickTime dates/GPS | `no capture metadata in -main files` | GPS/EXIF present ⇒ added later by a tool | **none** *[our classification]*: None; but GPS found in a -main file was added later by a tool from the JSON | yes, as a combination (a hint, not proof) | 2026-01 | secondary |
| `x-media-filename` | x · image · upload-download | file name | `[A-Za-z0-9_-]{15}\.(jpg\|png) (from pbs.twimg.com/media/<key>)` | X media key; links to the post | **identifies-post (resolvable)** *[our classification]*: The X media key, which X maps to one post and its author | yes | 2016 | verified for 2016 |
| `x-jpeg-q85` | x · image · upload-download | JPEG quantisation tables | `IJG quality 85, 4:2:0, EXIF removed` | X re-encode (not for web-uploaded JPEG since 2019) | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2018 – 2019 | secondary; current unverified |
| `x-png-white` | x · image · upload-download | pixels/format | `PNG→JPEG, transparency → white` | X conversion | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | no: needs pixel decoding | 2019-02-11 | secondary |
| `pinterest-iptc-dst` | pinterest · image · upload | XMP Iptc4xmpExt:DigitalSourceType | `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia` | trigger for "AI modified"; kept in served file? unknown | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2025-02 – 2025-04-30 | verified (reads it); retention unverified |
| `linkedin-c2pa` | linkedin · image, video · upload | C2PA manifest | `any valid manifest → "CR" icon with creator/issuer` | provenance info; retention in served file unknown | **identifies-sender (direct)** *[our classification]*: LinkedIn shows the manifest's creator, issuer, app/device and time; whether the served file keeps the manifest is disputed | yes | 2024-05 – 2026-12 | verified (reads it); retention: conflicting sources |
| `reddit-dash-split` | reddit · video · upload-download | file names / streams | `DASH_<h>.mp4 (video only) + DASH_audio.mp4` | v.redd.it delivery; merged files show only Lavf | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2025 | secondary |

### 2.3 Messengers (Signal, Telegram, Threema, iMessage, Discord, WeChat, Viber, LINE, Google Messages, Teams, Slack)

- **End-to-end encrypted messengers** (Signal, Threema, iMessage, Telegram secret chats) cannot
  re-encode on the server: the recipient gets the **sending client's output byte for byte**, so a
  marker names the sender's client and OS, not just the messenger. The open-source clients were read
  at pinned commits (listed in the note), so these rows are exact for December 2026.
- **Signal** re-encodes photos on every client (Android Q70/Q75 baseline, iOS ImageIO, Desktop
  Chromium canvas), forwards byte-identical, runs every MP4 through mp4san (only `ftyp moov [free]
  mdat` at the top level), and Desktop transcodes with mediabunny since 2026.
- **Telegram** photo mode: Android Q80 baseline, iOS MozJPEG Q72 progressive, Desktop Qt Q87
  progressive **or the original JPEG with all APPn segments** when it is small. "Send as file" keeps
  the bytes. Saved and exported files have distinctive names.
- **Threema** re-encodes even "Original" on Android (Q80); iOS sets DPI 1×1; the Android save name
  carries the **message id**.
- **Closed messengers** (iMessage, Discord, WeChat, Viber, LINE, Google Messages, Teams, Slack):
  public data is from 2016–2023 or missing; most rows are profiles and file names to re-test.

| id | platform · media · path | location | pattern / example | meaning | privacy: what leaks | FILia can see it statically? | seen | confidence |
|---|---|---|---|---|---|---|---|---|
| `signal-android-jpeg` | signal · image · upload-download, forward | JPEG quantisation tables + markers + dimensions | `IJG standard tables scaled to Q70 (standard) or Q75 (level 2/high); long edge ∈ {1600, 1024, 768, 512} (std) / {2048,…} / {4096, 3072, 2048,…}; JFIF APP0 only, no EXIF; ≤1 / 1.5 / 3 MiB` | sent by Signal Android, re-encoded (any older stego/metadata gone) | **device/location (weak)** *[our classification]*: The sender used Signal on Android (and the quality level chosen) | yes, as a combination (a hint, not proof) | 2026-12-17 | verified (code); exact bytes need a test |
| `signal-ios-jpeg` | signal · image · upload-download | JPEG from Apple ImageIO | `Apple ImageIO tables (default quality, see note) ; long edge ∈ {4096, 3072, 2048, 1600, 1024, 768, 512}; small originals ≤200–400 KiB pass with metadata stripped except orientation` | sent by Signal iOS | **device/location (weak)** *[our classification]*: The sender used Signal on iOS | yes, as a combination (a hint, not proof) | 2026-12-16 | verified (code); quality used is unverified (code bug: quality dict not passed) |
| `signal-desktop-jpeg` | signal · image · upload-download | Chromium canvas JPEG | `Chromium/Skia tables at Q70 / Q75 (or Q92 default for ≤0.2–0.4 MiB); long edge in {4096, 3072, 2048, 1600, 1024, 768, 512}; no EXIF` | sent from Signal Desktop | **device/location (weak)** *[our classification]*: The sender used Signal Desktop | yes, as a combination (a hint, not proof) | 2026-12-17 | verified (code); bytes need a test |
| `signal-android-mp4` | signal · video · upload-download | MP4 ftyp, box order, hdlr | `ftyp major mp42 minor 0 compat isom mp42; top-level exactly ftyp moov [free] mdat; H.264 480p ~1 Mbit/s or 720p 1.5–4 Mbit/s, AAC 128 k` | Signal Android transcode | **device/location (weak)** *[our classification]*: The sender used Signal on Android; a default-quality 720p video (instead of 480p) says the sender's phone number has one of the listed calling codes (remote config by country) | yes, as a combination (a hint, not proof) | 2026-12-17 | verified (code) |
| `signal-mp4san-layout` | signal · video · upload-download | MP4 top-level layout | `only ftyp, moov, optional free padding, mdat; no top-level meta/free/skip/uuid before mdat` | file passed libsignal mp4san (fast-start remux) | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2023 – 2026-09-17 | verified (code) |
| `signal-ios-mp4` | signal · video · upload-download | MP4 from AVAssetWriter; H.264 SPS; colr | `H.264 Baseline, long edge 640 or 1280, BT.709 colr; metadata filtered forSharing (no location)` | Signal iOS transcode of a picked video | **device/location (weak)** *[our classification]*: The sender used Signal on iOS; camera make, model and software may survive the forSharing filter (to test) | yes, as a combination (a hint, not proof) | 2026-12-16 | verified (code) |
| `signal-desktop-mediabunny` | signal, mediabunny · video · upload-download | hdlr name in moov/trak/mdia/hdlr | `MediabunnyVideoHandler, MediabunnySoundHandler; ftyp isom minor 0x200 compat isom avc1 mp41; no creation time` | encoded by the mediabunny library (Signal Desktop ≥ 2026 transcode; also any other mediabunny app) | **device/location (weak)** *[our classification]*: The sender used Signal Desktop (or another mediabunny-based app) | yes | 2026 – 2026-12-16 | verified (library code); applies to Signal output only if not overridden (test) |
| `signal-filename` | signal · image, video · export | file name | `^signal-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-\d{3}(_\d{3})?\.[a-z0-9]+$` | saved from Signal; time = message time | **identifies-recipient/downloader (weak)** *[our classification]*: Written by the client that saved the file; the time is the message time | yes | 2026-12-17 | verified (code) |
| `signal-desktop-send-name` | signal · image · upload-download | file name | `image-YYYY-MM-DD-HH-mm-ss-SSS.<ext> (nameless pasted attachments)` | pasted into Signal Desktop | **identifies-sender (weak)** *[our classification]*: The moment the sender pasted the image, in the sender's local time | yes | 2026-12-17 | verified (code) |
| `telegram-android-jpeg` | telegram · image · upload-download | JPEG tables, scan mode, dimensions | `IJG tables Q80, baseline, long edge ≤1280; HD: Q99, ≤2560; no EXIF` | sent as photo from Telegram Android | **device/location (weak)** *[our classification]*: The sender used Telegram on Android | yes, as a combination (a hint, not proof) | 2026-12-08 | verified (code); server keeps it? unverified |
| `telegram-ios-jpeg` | telegram · image · upload-download | JPEG tables + progressive scan script | `MozJPEG Q72, progressive (jpeg_simple_progression, JCP_FASTEST profile so standard IJG tables, standard libjpeg scan script), optimised Huffman; long edge ≤1280 / 2560 (HD); JFIF only` | sent as photo from Telegram iOS | **device/location (weak)** *[our classification]*: The sender used Telegram on iOS | yes, as a combination (a hint, not proof) | 2026-11-30 | verified (code) |
| `telegram-desktop-jpeg` | telegram · image · upload-download | JPEG | `Qt QImageWriter Q87 progressive, ≤1280 / 2560 px; or the source bytes unchanged / losslessly made progressive with all APPn+COM copied (small JPEGs ≤4 bpp, not downscaled)` | sent from Desktop; in the pass-through case EXIF/GPS and any APPn payload may survive | **device/location + identifies-sender (direct)** *[our classification]*: Small JPEGs from Telegram Desktop can arrive with the sender's camera EXIF: GPS position, device model, capture time, and any other APPn data | yes, as a combination (a hint, not proof) | 2026-12-18 | verified (code); server behaviour unverified |
| `telegram-android-mp4-hdlr` | telegram · video · upload-download | hdlr names; ftyp; mdhd | `hdlr name VideoHandle / SoundHandle; ftyp isom minor 512 compat isom iso2 avc1 mp41 (or hvc1); mdhd lang eng; no udta` | transcoded by Telegram Android's MP4Builder | **device/location (weak)** *[our classification]*: The sender used Telegram on Android | yes | 2026-12-08 | verified (code) |
| `telegram-ios-mp4-clap` | telegram · video · upload-download | stsd/avc1 sample entry: clap, pasp; H.264 profile | `pasp hSpacing=3 vSpacing=3; clap offsets 10/10; H.264 High, CABAC; long edge 480/640/848/1280/1920` | Telegram iOS legacy converter (TGMediaVideoConverter) | **device/location (weak)** *[our classification]*: The sender used Telegram on iOS (legacy converter) | yes, as a combination (a hint, not proof) | 2026-11-30 | verified (code); presence in files unverified |
| `telegram-video-ladder` | telegram · video · upload-download | dimensions + profile | `iOS: 1920×1072, 1280×720, 848×464, 640×352, 480×256 (High); Android: 1280×720, 854×480, 480×270 Baseline, 1080p High` | Telegram quality presets | **device/location (weak)** *[our classification]*: The sender's OS (iOS and Android use different size ladders) | yes, as a combination (a hint, not proof) | 2020 | verified (paper, 2020 versions) |
| `telegram-sticker` | telegram · image, video · upload-download, export | format + size | `.webp/.png with one side = 512 (emoji 100×100); .tgs = gzip Lottie JSON; .webm VP9 no audio ≤3 s ≤256 KB 512 px` | Telegram sticker / custom emoji | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2022 – 2026-12-18 | verified (spec) |
| `telegram-stripped-thumb` | telegram · image · export | JPEG built from a fixed header | `stripped thumbnail i: 3-byte payload expanded with a fixed JFIF header of quality-20-like tables (/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDACgcHi…)` | Telegram preview thumbnail | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2026-11-30 | verified (code) |
| `telegram-android-filename` | telegram · image, video · export | file name | `^IMG_\d{8}_\d{6}_\d{3}\.\w+$, ^VID_\d{8}_\d{6}_\d{3}\.mp4$ in Pictures/Telegram, Movies/Telegram` | saved from Telegram Android (collides with Android camera naming IMG_yyyyMMdd_HHmmss, so weak alone) | **identifies-recipient/downloader (weak)** *[our classification]*: The time the file was saved on the receiving phone (milliseconds randomised) | yes | 2026-12-08 | verified (code) |
| `telegram-cache-filename` | telegram · image, video · export | file name | `^-?\d+_\d+\.(jpg\|mp4\|…)$ (volume_id_local_id, dc_id_document_id)` | raw Telegram cache file | **identifies-post (resolvable)** *[our classification]*: Telegram server object ids (volume/local id, data centre and document id) of one upload; Telegram can resolve them | yes | 2026-12-08 | verified (code) |
| `telegram-desktop-savename` | telegram · image, video · export | file name | `photo_YYYY-MM-DD_HH-MM-SS.jpg, video_…, image_…png, file_…` | saved from Telegram Desktop | **identifies-recipient/downloader (weak)** *[our classification]*: The time of the message as named by the saving Desktop client | yes | 2026-12-18 | verified (code) |
| `telegram-desktop-export` | telegram · image, video · export | file name + folder | `photos/photo_<n>@DD-MM-YYYY_HH-MM-SS.jpg, video_files/video_<n>@….mp4, files/file_<n>@…, stickers/, round_video_messages/` | from a Telegram chat export | **identifies-recipient/downloader (weak)** *[our classification]*: The file comes from the chat export of the exporting account; the name holds the message number and time | yes | 2026-12-18 | verified (code) |
| `threema-android-jpeg` | threema · image · upload-download | JPEG tables + dimensions | `IJG Q80, baseline, long edge 640/1024/1600/2592 or original size; no EXIF` | sent by Threema Android (even "Original" is re-encoded) | **device/location (weak)** *[our classification]*: The sender used Threema on Android | yes, as a combination (a hint, not proof) | 2026-12-07 | verified (code) |
| `threema-ios-jpeg` | threema · image · upload-download | JFIF density / EXIF resolution; quality | `ImageIO JPEG quality 0.80/0.81; DPI 1×1 (JFIF density and/or TIFF X/YResolution = 1); orientation tag set` | sent by Threema iOS | **device/location (weak)** *[our classification]*: The sender used Threema on iOS | yes, as a combination (a hint, not proof) | 2026-12-15 | verified (code); written form needs a test |
| `threema-ios-filename` | threema · image · upload-download | file name (carried in the file message) | `^image-\d{8}-\d{6}-\d{3}\.(jpg\|png)$` | sent from Threema iOS; time = send time | **identifies-sender (weak)** *[our classification]*: The moment the sender sent the image, in the sender's local time (the name travels with the file message) | yes | 2026-12-15 | verified (code) |
| `threema-android-filename` | threema · image, video · export | file name | `^threema-\d{8}-\d{6}-[0-9a-f]{16}\.\w+$ (last part = message ID)` | saved from Threema Android | **identifies-post + identifies-recipient/downloader (resolvable)** *[our classification]*: The id of one specific Threema message (matches the sender's and the recipient's chat), and the save time | yes | 2026-12-07 | verified (code); ID length from the protocol (8-byte message ID), not checked in this file |
| `wechat-mmexport` | wechat · image, video · export | file name | `^mmexport\d{13}\.(jpg\|mp4)$ (Unix ms)` | saved from WeChat | **identifies-recipient/downloader (weak)** *[our classification]*: The moment the file was saved, in Unix milliseconds | yes | 2016 – 2017 | verified (paper) for images; video unverified |
| `wechat-resize` | wechat · image · upload-download | dimensions + reduced EXIF | `long edge 1280 (2016–17) / 1440 or 1920 (2020); EXIF subset, no GPS; identical across accounts` | WeChat normal (non-original) send | **device/location (weak)** *[our classification]*: A subset of the sender's camera EXIF survives (mostly without GPS); no per-user watermark (same output for every account) | yes, as a combination (a hint, not proof) | 2016 – 2020 | verified (paper, old) |
| `wechat-video-atom` | wechat · video · upload-download | QuickTime/MP4 metadata item | `iOS: "Movie More" item; Android: "Copyright" item; H.264 High@L3.1 960×544` | WeChat video transcode | **unknown** *[our classification]*: Contents of the 'Movie More' / 'Copyright' items not published | yes, as a combination (a hint, not proof) | 2020 | verified (paper, old) |
| `viber-filename` | viber · image · upload-download | file name | `^image-0-02-05-[a-z0-9]{65}-V\.jpg$` | downloaded from Viber; the hash part may be per-file | **unknown** *[our classification]*: 65-character value of unknown purpose; may be per file or per user, so treat as potentially identifying | yes | 2016 – 2017 | verified (paper, old) |
| `line-video-atom` | line · video · upload-download | QuickTime metadata | `"Movie name" item; H.264 High@L4, 960×540` | LINE transcode | **unknown** *[our classification]*: Contents of the 'Movie name' item not published (on Facebook the same item holds a post number) | yes, as a combination (a hint, not proof) | 2020 | verified (paper, old) |
| `line-resize` | line · image · upload-download | dimensions | `standard ~1478×1108 (iOS), 1477×1108, 1706×960; high ~2365×1774` | LINE photo send | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2020 | verified (paper, old) |
| `discord-video-ios` | discord · video · upload-download | container | `MOV (qt ), H.264 Main@L3.1, 960×540` | Discord iOS upload transcode | **device/location (weak)** *[our classification]*: The sender used Discord on iOS | yes, as a combination (a hint, not proof) | 2020 | verified (paper, old) |
| `discord-filename` | discord · image · upload-download | file name | `unknown.png (pasted, older clients); image0.jpg, image1.jpg… (mobile multi-upload)` | uploaded via paste or the mobile client | **device/location (weak)** *[our classification]*: Pasted (older desktop client) or sent from the mobile client | yes | 2019 – 2024 | secondary |
| `discord-proxy-webp` | discord · image · upload-download | format | `WebP/AVIF from media.discordapp.net (orientation normalised, EXIF stripped)` | saved preview, not the original | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes, as a combination (a hint, not proof) | 2024 – 2026 | verified (vendor blog) for re-encode; bytes unverified |
| `imessage-renderedimage` | imessage · image · upload-download | file name + no EXIF | `RenderedImage.jpg, no EXIF/GPS` | photo taken in the Messages camera / Quick Photo | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2014 – 2021 | secondary |
| `teams-inline-name` | microsoft-teams · image · upload-download | file name | `Microsoft Teams Image.png (also for JPEG data), may have (N) suffix` | inline image saved from classic Teams | **none** *[our classification]*: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2019 – 2023 | secondary |
| `slack-paste-name` | slack · image · upload-download | file name/title | `Pasted image at YYYY-MM-DD, H.MM AM.png (locale-dependent)` | pasted screenshot in Slack | **identifies-sender (weak)** *[our classification]*: The moment the sender pasted the screenshot, in the sender's local time and locale | yes | 2019 – 2026 | secondary |
| `slack-gps-strip` | slack · image · upload-download | EXIF | `GPS IFD missing while Make/Model present` | uploaded through Slack (2020+) | **device/location (weak)** *[our classification]*: GPS is removed but the sender's camera make and model stay | yes, as a combination (a hint, not proof) | 2020-05 | secondary (company quote in press) |

### 2.4 Provenance standards (C2PA, CAWG, SEAL, IPTC)

- **C2PA** (specification 2.5, October 2026) adds a signed manifest store, never changes pixels, and
  is removed by any re-encode, screenshot or most social uploads: **a missing manifest means
  nothing**. It sits in APP11 (JPEG), `caBX` (PNG), a top-level `uuid` box (MP4, MOV, HEIF, AVIF),
  a `C2PA` RIFF chunk (WebP), `C2PA_GIF`, TIFF tag `0xCD41`, a `jumb` box (JPEG XL), an ID3 `GEOB`
  frame, a PDF associated file, or remotely (XMP `dcterms:provenance`). The store holds the claim
  generator, the signer's certificate chain, assertions (actions, digital source type, ingredients,
  thumbnails, soft bindings, `stds.exif`) and, with **CAWG identity**, a named person and verified
  social accounts.
- **SEAL** is a small DNS-based alternative (rare).
- **IPTC Digital Source Type** (20 terms, CC BY 4.0) in XMP `Iptc4xmpExt:DigitalSourceType` says how
  the media was made; both `http://` and `https://` forms occur.
- EU AI Act Art. 50(2) applies from 2 August 2026: expect most EU-facing generators to write C2PA or
  IPTC metadata **plus** a pixel watermark; only the metadata is statically visible.

| id | platform · media · path | location | pattern / example | meaning | privacy: what leaks | FILia can see it statically? | seen | confidence |
|---|---|---|---|---|---|---|---|---|
| `c2pa-jpeg-app11` | c2pa · image · export, app-camera | JPEG APP11 (FFEB), contiguous segments | `payload 4A 50 En(2) Z(4) LBox 6A 75 6D 62("jumb") … jumd with UUID 63327061-0011-0010-8000-00AA00389B71; bytes 24..28 = c2pa` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-png-cabx` | c2pa · image · export, app-camera | PNG chunk caBX before IDAT | `chunk type 63 61 42 58, data = JUMBF jumb` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-bmff-uuid` | c2pa · video, image, audio · export, app-camera | top-level uuid box | `ext. type D8FEC3D6-1B0E-483C-9297-5828877EC481, FullBox, purpose manifest/original/update/merkle\0, JUMBF` | C2PA manifest store (or Merkle hashes for fragmented MP4) | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-riff-chunk` | c2pa · image, video, audio · export, app-camera | RIFF sub-chunk C2PA (last in first RIFF) | `FourCC 43 32 50 41` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-gif-appext` | c2pa · image · export, app-camera | Application Extension 21 FF 0B | `identifier C2PA_GIF, auth code 01 00 00` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-tiff-tag` | c2pa · image · export, app-camera | IFD0 tag 0xCD41 type 7 | `JUMBF bytes` | C2PA manifest store (e.g. Pixel DNG) | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-jxl-jumb` | c2pa · image · export, app-camera | top-level jumb box | `jumb superbox with c2pa store` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2024 – 2026-10 | verified |
| `c2pa-id3-geob` | c2pa · audio · export, app-camera | ID3v2 GEOB frame | `MIME application/c2pa` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-pdf-af` | c2pa · pdf · export, app-camera | embedded file in /AF | `/AFRelationship /C2PA_Manifest, subtype application/c2pa` | C2PA manifest store | **none**: Container only: what leaks depends on the manifest inside (see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator) | yes | 2021 – 2026-10 | verified |
| `c2pa-xmp-remote` | c2pa · image, video, audio, pdf · export | XMP dcterms:provenance | `URI of remote manifest` | manifest stored elsewhere (cloud) | **identifies-post (resolvable)**: The URI points to a cloud manifest for this one asset; fetching it tells the host who opened it (FILia must never fetch it) | yes | 2021 – 2026-10 | verified |
| `c2pa-text-vs` | c2pa · text · export | Unicode variation selectors U+FE00–FE0F, U+E0100–E01EF | `C2PATextManifestWrapper` | manifest hidden in text (spec "under review") | **unknown**: As for any C2PA manifest (signer, identity assertions) | yes | 2026-10 | verified |
| `c2pa-thumbnail` | c2pa · image, video · export | assertion c2pa.thumbnail.claim.jpeg/png, c2pa.thumbnail.ingredient* | `full JPEG/PNG inside JUMBF embedded-file box` | preview of the asset/ingredients — benign nested image | **identifies-sender + device/location (direct)**: Ingredient thumbnails can show the un-cropped, un-redacted original (faces, surroundings) that the sender removed | yes | 2021 – 2026-10 | verified |
| `c2pa-generator` | c2pa · image, video, audio, pdf · export, app-camera | claim claim_generator (v1) / claim_generator_info.name/version (v2); action softwareAgent | `e.g. {"name":"<tool>","version":"<x>"}` | identifies producing tool/model | **device/location (weak)**: None for vendor tools; app name/version and OS (operating_system) of the creator; custom fields (e.g. com.&lt;vendor&gt;.assetId) may hold a per-user or per-job id | yes | 2021 – 2026-10 | verified |
| `c2pa-signer` | c2pa · image, video, audio, pdf · export, app-camera | COSE x5chain leaf cert subject | `e.g. CN=Pixel Camera, O=Google LLC; CN=OpenAI Media Service, O=OpenAI OpCo, LLC` | identifies signing product/vendor | **identifies-sender + device/location (direct)**: when the certificate is issued to a person or newsroom (camera owners, signing services, CAWG X.509); none for vendor-level certs (OpenAI, Google LLC); device/location for per-device camera certificates (device serial may be in the cert — unverified) | yes | 2021 – 2026-12-18 | verified |
| `c2pa-ai-dst` | c2pa · image, video, audio · export | c2pa.actions(.v2) action digitalSourceType | `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia / compositeWithTrainedAlgorithmicMedia / compositeSynthetic` | AI-generated / AI-edited | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2022 – 2026-07-30 | verified |
| `c2pa-ai-disclosure` | c2pa · image, video, audio · export | assertion c2pa.ai-disclosure | `modelType, modelName, humanOversightLevel` | AI model disclosure | **none**: (model name only); humanOversightLevel describes the workflow, not a person | yes | 2026 – 2026-10 | verified |
| `c2pa-soft-binding` | c2pa · image, video, audio · export | assertion c2pa.soft-binding | `alg e.g. com.adobe.trustmark.Q, com.digimarc.validate.1` | a pixel watermark/fingerprint is also present | **identifies-post (resolvable)**: possible: the watermark payload is an id that resolves (via the vendor's registry) to a stored manifest, which may name the creator | yes | 2024 – 2026-12-14 | verified |
| `cawg-identity` | c2pa, cawg · image, video, audio, pdf · export | assertion cawg.identity | `signer_payload + X.509 or identity-claims-aggregation (verified social accounts)` | names the creator — personal data | **identifies-sender (direct)**: Name of person/organisation, verified social-media accounts, website, X.509 subject | yes | 2025 – 2026-12 | verified |
| `seal-record` | seal · image, video · export | EXIF 0xCEA1; XMP seal:seal; JPEG APP8/APP9 SEAL; PNG seAl; BMFF/RIFF SEAL; MKV 0x5345414C | `<seal seal="1" … s="…"/>` | SEAL signature (domain-based) | **identifies-sender (direct)**: Signer domain (d=), optional user id (uid=), info/copyright/comment text, signing time | yes | 2024 – 2026-09 | verified |
| `iptc-dst-xmp` | iptc · image, video · export | XMP Iptc4xmpExt:DigitalSourceType | `full URI http(s)://cv.iptc.org/newscodes/digitalsourcetype/<term>` | how the media was made (20 terms) | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2022 – 2026-12-18 | verified |

### 2.5 AI generators

- **OpenAI** (C2PA, signer `OpenAI Media Service`, plus SynthID), **Google** (C2PA "Google Media
  Processing Services", SynthID in all generative output, IPTC credit lines in Google Photos),
  **Adobe** (C2PA with digital source type, TrustMark soft binding), **Microsoft** (C2PA,
  InvisMark): vendor-signed, **no user field documented**.
- **Midjourney** writes the user name and a Job ID (secondary source).
- **Local Stable Diffusion tools** write the full prompt and settings into PNG text chunks or EXIF
  UserComment; ComfyUI workflows can hold **local file paths with the user name**; NovelAI hides its
  JSON in the alpha channel's least significant bits.
- Open pixel watermarks (SD 1.x, SDXL, Video Seal, TrustMark) need pixel decoding; SynthID and the
  commercial ones have no offline decoder at all.

| id | platform · media · path | location | pattern / example | meaning | privacy: what leaks | FILia can see it statically? | seen | confidence |
|---|---|---|---|---|---|---|---|---|
| `google-iptc-credit` | google-photos, pixel-studio, gemini · image · export | XMP photoshop:Credit + Iptc4xmpExt:DigitalSourceType | `Made with Google AI / Edited with Google AI + trainedAlgorithmicMedia / compositeWithTrainedAlgorithmicMedia` | Google AI generated / edited | **none**: (vendor credit line only) | yes | 2024-10 – 2026 | verified (IPTC/Google) / property name secondary |
| `google-c2pa-gmps` | gemini, vertex-ai, veo, lyria · image, video, audio · export | C2PA, signer O=Google LLC, app "Google Media Processing Services" | `—` | Gemini/Nano Banana/Veo/Lyria output | **none**: known (signed by Google LLC, no user field documented); action time = generation time of the user's request | yes | 2025 – 2026-12-18 | verified |
| `google-synthid` | google, openai · image, video, audio · export | invisible watermark in pixels/samples | `—` | Google (and OpenAI) AI output | **unknown**: Payload not public; Google does not document whether it encodes a user/session id (open question) | no: no offline decoder | 2023 – 2026-12 | verified |
| `openai-c2pa` | openai · image · export | C2PA; signer CN=OpenAI Media Service, O=OpenAI OpCo, LLC (2026); older Truepic Lens CLI in ChatGPT | `—` | ChatGPT / API image | **none**: known (signed by OpenAI; no user field documented); generation time | yes | 2024-02 – 2026-12 | verified (current) / secondary (Truepic subject) |
| `adobe-c2pa` | adobe-firefly, adobe-photoshop, adobe-express · image, video · export | C2PA signed by Adobe; digitalSourceType | `Firefly: trainedAlgorithmicMedia; generative fill: compositeWithTrainedAlgorithmicMedia` | Adobe AI output / edit | **identifies-sender (direct)**: if the user opted into name/connected accounts (CAWG identity) in Photoshop/Lightroom; otherwise none | yes | 2023 – 2024-10-23 | secondary |
| `adobe-trustmark` | adobe · image · export | invisible watermark | `soft binding com.adobe.trustmark.Q/C/P/F` | durable Content Credentials | **identifies-post (resolvable)**: Payload is an id that resolves to the cloud-stored manifest (may name the creator) | no: needs pixel decoding | 2024 – 2026-12-14 | verified |
| `microsoft-c2pa` | bing-image-creator, microsoft-designer, copilot, azure-openai · image · export | C2PA (Bing Image Creator, Designer, Copilot, Azure) | `—` | Microsoft AI image | **none**: known | yes | 2023-05 – 2026 | secondary |
| `microsoft-invismark` | microsoft · image, video · export | invisible watermark | `soft binding com.microsoft.invismark.1` | Microsoft watermark | **unknown**: payload; may be an id resolvable by Microsoft | no: no offline decoder | 2025-10-12 | verified (registration) |
| `midjourney-meta` | midjourney · image · export | PNG text / XMP Description, Author, XMP DigitalImageGUID, IPTC DST | `prompt + Job ID: <uuid>; trainedAlgorithmicMedia` | Midjourney output | **identifies-sender + identifies-post (direct)**: Author = Midjourney user name, Job ID resolves to the account's job page (identifies-post), prompt text | yes | 2024 – 2026 | secondary |
| `sd-a1111-parameters` | automatic1111, forge, sd-next · image · export | PNG tEXt key parameters | `…\nNegative prompt: …\nSteps: 20, Sampler: …, CFG scale: 7, Seed: …, Size: 512x512, Model hash: …` | A1111/Forge/SD.Next generation | **identifies-sender (weak)**: weakly: prompt text, model/LoRA names, sometimes local file paths and user-specific extension settings | yes | 2022 – 2026-12 | verified |
| `sd-a1111-usercomment` | automatic1111 · image · export | EXIF 0x9286 UserComment | `UNICODE\0 + parameters text` | A1111 generation | **identifies-sender (weak)**: As sd-a1111-parameters | yes | 2022 – 2026-12 | verified |
| `sd-comfyui` | comfyui · image · export | PNG tEXt keys prompt, workflow | `JSON node graph ("class_type": "KSampler" …)` | ComfyUI generation | **identifies-sender (weak)**: weakly: workflow JSON often contains local file paths (user name in path), model file names, custom node names | yes | 2023 – 2026-12 | verified |
| `sd-invokeai` | invokeai · image · export | PNG text invokeai_metadata (older invokeai_graph, sd-metadata, Dream) | `JSON` | InvokeAI generation | **identifies-sender (weak)**: As sd-a1111-parameters | yes | 2022 – 2026-12 | verified |
| `novelai-legacy` | novelai · image · export | PNG text Software, Description, Comment | `Software=NovelAI, Comment JSON with uc, steps, scale, seed` | NovelAI generation | **identifies-sender (weak)**: weakly: prompt; Source field model; no account id known | yes | 2022 – 2026-12 | verified |
| `novelai-stealth` | novelai · image · export | LSB of alpha channel (column-major) | `magic stealth_pngcomp / stealth_pnginfo, then length + gzip JSON` | NovelAI metadata hidden in pixels (benign LSB payload) | **identifies-sender (weak)**: As novelai-legacy (prompt, settings) — hidden in pixels | no: needs pixel decoding | 2023 – 2026-12 | verified |
| `sd-iwm-v1` | stable-diffusion · image · export | invisible watermark (DWT+DCT) | `bytes StableDiffusionV1` | SD 1.x reference script output | **none**: (constant payload) | no: needs pixel decoding | 2022 – 2026-12 | verified |
| `sd-iwm-sdxl` | stable-diffusion · image · export | invisible watermark (DWT+DCT) | `48 bits 101100111110110010010000011110111011000110011110` | SDXL (diffusers/SGM) output | **none**: (constant payload) | no: needs pixel decoding | 2023 – 2026-12 | verified |
| `meta-videoseal` | meta, third-party · video, image · export | invisible watermark | `VideoSeal 256-bit / PixelSeal` | Meta + third-party watermark | **unknown**: Depends on deployer: 256-bit payload is free-form and can encode a user/session id; open decoder reveals the bits, not their meaning | no: needs pixel decoding | 2024-12 – 2026-12 | verified |
| `kling-mark` | kling · image, video · export | "digital identity" (watermark, possibly metadata) | `—` | Kling output | **unknown**: Unknown: the content or payload is not published | unknown | not dated | unverified |
| `apple-imageplayground` | apple-image-playground · image · export | metadata (EXIF/IPTC/C2PA not stated) | `—` | Apple AI output | **unknown**: Unknown: the content or payload is not published | unknown | 2024-12 | unverified |

### 2.6 Cameras, phones and editing apps

- **Apple**: MakerNote ids (`ContentIdentifier`, `BurstUUID`, `ImageUniqueID`) link files to one
  library and pair Live Photo stills with their video; MOV keys carry **GPS**, model and iOS version.
  Apple is not a C2PA generator.
- **Google Pixel** 10 signs every JPEG with C2PA; motion photos append an MP4 after the JPEG (or an
  `mpvd` box in HEIC/AVIF); Ultra HDR appends a gain-map JPEG.
- **Samsung** writes the `SEFT` trailer (country code of the SIM, pre-edit data) and C2PA for
  Galaxy AI edits only.
- **Sony, Leica, Nikon** sign with per-camera certificates (Nikon's revoked in September 2025).
- **Photoshop, Lightroom, GIMP** leave tool names, edit histories and document ids in XMP.
- `any-exif-gps` is added by this catalogue: not a platform marker, but the most direct personal
  data that the send-as-file paths keep.

| id | platform · media · path | location | pattern / example | meaning | privacy: what leaks | FILia can see it statically? | seen | confidence |
|---|---|---|---|---|---|---|---|---|
| `google-pixel-c2pa` | google-pixel · image, video · app-camera | C2PA, CN=Pixel Camera, O=Google LLC, AL 2 | `—` | Pixel 10+ camera capture | **device/location (weak)**: Device model and capture time; GPS if stds.exif is included (to verify); Google describes privacy-preserving per-device keys — unverified whether the cert identifies the device | yes | 2025-09 – 2026-11-20 | verified |
| `google-motionphoto` | google-pixel, samsung, android · image · app-camera | XMP GCamera:MotionPhoto, Container:Directory; MP4 after EOI or mpvd box | `Camera:MotionPhoto="1", Item:Semantic="MotionPhoto", Item:Length=N` | still + short video | **device/location (direct)**: The appended video contains seconds of extra footage and audio (people, voices) not visible in the still, and its own MP4 metadata (time, sometimes GPS) | yes | 2021 – 2026-12 | verified |
| `google-ultrahdr` | android, google-pixel · image · app-camera, export | XMP hdrgm:Version="1.0"; MPF APP2; ISO 21496-1 APP2 urn:iso:std:iso:ts:21496:-1\0 | `second JPEG after EOI = gain map` | HDR gain map | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2023 – 2026-12 | verified |
| `adobe-ps-xmp` | adobe-photoshop · image · export | XMP xmp:CreatorTool, xmpMM:History, photoshop:DocumentAncestors; APP13 Photoshop 3.0\0; APP14 Adobe | `Adobe Photoshop <ver> (Windows)` | edited in Photoshop | **identifies-sender (weak)**: xmpMM:History/DocumentAncestors link the file to other documents of the same user; older versions write file paths (user name in path); photoshop:AuthorsPosition, dc:creator if filled | yes | 2026-12 | verified (ExifTool namespaces) / secondary (values) |
| `adobe-lr-crs` | adobe-lightroom, adobe-camera-raw · image · export | XMP crs:* (http://ns.adobe.com/camera-raw-settings/1.0/) | `crs:Version, crs:ProcessVersion` | Camera Raw / Lightroom development | **none**: (edit settings); lr:hierarchicalSubject keywords may contain names of people | yes | 2026-12 | verified |
| `apple-content-id` | apple-ios · image, video · app-camera | MakerNote 0x0011; MOV mdta com.apple.quicktime.content.identifier | `same UUID in both files` | Live Photo pairing | **identifies-sender + device/location (weak)**: indirectly: UUID links still and video and the original library item; same UUID in two shared files proves same source | yes | 2015 – 2025-03-11 | verified |
| `apple-qt-keys` | apple-ios · video · app-camera | moov/meta/keys + ilst | `com.apple.quicktime.make/model/software/creationdate/location.ISO6709/live-photo.*/camera.lens_model` | device, OS, location | **device/location (direct)**: GPS (location.ISO6709), device make/model, iOS version, lens, creation time | yes | 2026-12 | verified |
| `apple-makernote` | apple-ios · image · app-camera | EXIF MakerNote Apple iOS\0 | `BurstUUID, ImageUniqueID, PhotoIdentifier, AccelerationVector, ImageCaptureType, SemanticStyle` | capture details, device identifiers | **device/location (weak)**: Device model/camera, motion data; ImageUniqueID/PhotoIdentifier/BurstUUID link files to one device library | yes | 2025-03-11 | verified |
| `apple-gainmap` | apple-ios · image · app-camera | aux image + XMP HDRGainMap (http://ns.apple.com/HDRGainMap/1.0/); URN urn:com:apple:photo:2020:aux:hdrgainmap | `—` | Apple HDR gain map | **none**: Nothing about a person: it shows which platform, app or tool processed the file | yes | 2020 – 2026-12 | verified (namespace) / secondary (URN) |
| `samsung-seft-ai` | samsung · image · app-camera, export | SEFT trailer entries; C2PA on Galaxy AI edits | `PhotoEditor_Re_Edit_Data, Original_Path_Hash_Key, MCC_Data, Watermark_Info; visible label "AI-generated content"` | edit history, region (MCC), AI edit | **device/location + identifies-sender (direct)**: MCC_Data (country of SIM), Image_UTC_Data (time), Original_Path_Hash_Key (hash of original path), PhotoEditor_Re_Edit_Data (can restore the pre-edit image, e.g. removed objects) | yes | 2024 – 2026-11 | verified (trailer) / secondary (C2PA) |
| `sony-c2pa` | sony · image, video · app-camera | C2PA (+ 3D depth data in video) | `—` | Sony camera authenticity | **identifies-sender + device/location (direct)**: Per-camera signing certificate (licence bought per camera/organisation); camera model, serial possibly | yes | 2025-01 – 2026-12-02 | secondary |
| `leica-c2pa` | leica · image · app-camera | C2PA | `—` | Leica M11-P etc. | **identifies-sender + device/location (direct)**: Device certificate, artist/copyright if set in camera | yes | 2023-10 – 2026-02 | secondary |
| `nikon-c2pa` | nikon · image · app-camera | C2PA (Z6III fw 2.00) | `—` | certificates revoked 2025-09 | **device/location (weak)**: Per-camera certificate (revoked) | yes | 2025-08 – 2025-09 | secondary |
| `gimp-xmp` | gimp · image · export | EXIF Software; XMP GIMP:API/Platform/TimeStamp/Version (http://www.gimp.org/xmp/); xmpMM:History | `GIMP 3.0.x` | edited in GIMP | **device/location (weak)**: weakly: OS platform and GIMP version; xmpMM:History instance ids | yes | 2018 – 2026-12 | verified |
| `snapseed-c2pa` | snapseed · image · export | C2PA CN=Snapseed, O=Google LLC | `—` | edited in Snapseed | **none**: known | yes | 2026-08 – 2026-12-18 | verified |
| `any-exif-gps` | any-camera · image · send-as-file, app-camera, upload-download | EXIF GPS IFD (APP1 Exif in JPEG; Exif item in HEIC; eXIf chunk in PNG); also XMP exif:GPS* | `GPSLatitude, GPSLongitude, GPSAltitude, GPSTimeStamp present` | the camera's GPS position of the shot; not a platform marker, but the most direct personal data that send-as-file paths keep | **device/location + identifies-sender (direct)** *[our classification]*: the sender's position when the photo was taken (and, with Make/Model/DateTimeOriginal, the device and the time). Survives every path that delivers the original bytes: WhatsApp/Messenger document, Telegram file and Desktop small-JPEG pass-through, Threema/Signal file sending (to test), WeChat and LINE 'original', iMessage with location on; also camera make and model on Slack | yes | 2026-12-18 | verified (EXIF standard); which send paths keep it: partly unverified (test plan) |

## 3. Legitimate data FILia must not report as hidden data

These look like hidden or appended data to a structural scanner. They are normal parts of files
that cameras, phones, platforms and generators write. FILia's checks must recognise them, keep
checking their structure (lengths, nesting, what follows them), and describe them as information
(and as privacy where section 1 says so), never as a payload.

| What | Where | Why it looks suspicious | FILia today | How rules should treat it |
|---|---|---|---|---|
| C2PA manifest store | JPEG APP11 (JUMBF `jumb`, label `c2pa`), PNG `caBX`, BMFF `uuid` `d8fec3d6-…`, RIFF `C2PA`, GIF `C2PA_GIF`, TIFF `0xCD41`, JXL `jumb` | holds **complete JPEG/PNG thumbnails**, X.509 certificate chains, CBOR, COSE signatures, RFC 3161 time stamps, OCSP responses; can be large | segments, chunks and boxes are walked; the store is not recognised as C2PA | recognise the store (JUMBF description box type `63327061-…`), report "C2PA manifest present" with generator and signer as information; embedded images inside a recognised store are not "embedded" findings; an APP11 or `uuid` that claims C2PA but does not parse stays a structure finding; the thumbnail and identity assertions are privacy (section 1) |
| Multi-Picture Format extra images, Ultra HDR / ISO 21496-1 gain maps | second complete JPEG after the first EOI, indexed by MPF in APP2; XMP `hdrgm:`; Apple HDR gain map | data after the end of the image | the MPF extra images are recognised as part of the photo (ANOMALY-SCANNING section 9) | keep; data after the **last** MPF image is still checked |
| Motion photos | MP4 after the JPEG (XMP `Camera:MotionPhoto`, `Container:Directory` with `Item:Length`); top-level `mpvd` box in HEIC/AVIF; Samsung `MotionPhoto_Data` | a video appended to a photo | allowed trailer (signal `motion-photo`) | keep; check that the trailer length equals `Item:Length` and starts with `ftyp`, check the video like a file of its own; add `mpvd` to the known boxes; the video's extra footage and audio are privacy |
| Samsung `SEFT` trailer | after the JPEG, `SEFH` … `SEFT` | proprietary binary after EOI | allowed trailer (signal `samsung-trailer`) | keep; name the entries; `MCC_Data`, `PhotoEditor_Re_Edit_Data`, `Original_Path_Hash_Key` are privacy |
| WhatsApp `beam` box | 24-byte top-level box between `ftyp` and `moov` in every WhatsApp video | unknown top-level box | not named | known box, information "sent through WhatsApp"; a larger `beam` is worth a look |
| Google spherical video | `moov/trak/uuid` `ffcc8263-…` with GSpherical XMP; `sv3d`, `st3d`, `proj` | `uuid` box with XML | not named | known box, information "360° video" |
| NovelAI "stealth pnginfo" | gzip JSON in the **least significant bits of the alpha channel**, magic `stealth_pngcomp` / `stealth_pnginfo` | a real LSB payload: any LSB detector (planned model M5) flags it | not read (no pixel decoding) | when M5 or a pixel check looks at LSBs: read the magic first; if it is there, report "NovelAI generation metadata in the alpha channel" (privacy: prompt), not steganography |
| Large AI-generator text chunks | PNG `tEXt`/`iTXt` `parameters`, `prompt`, `workflow` (ComfyUI graphs up to hundreds of KB), `invokeai_metadata`, `Comment` JSON | very long text, JSON in metadata | FM-044 (info, JSON object in metadata) fires on JSON values | keep FM-044, but once the key is recognised name the tool ("ComfyUI workflow"); never a size-based finding for these keys; the text is still searched by the code rules, and local paths in it are privacy |
| JSON written by platforms | TikTok `aigc_info`, upload-copy `Artwork`/`Information`/`Description`; WhatsApp sticker EXIF; Chinese AIGC label | JSON in metadata | FM-044 (info) | as above: name the source; the TikTok `Description` (phone model) and sticker publisher are privacy |
| Photoshop document history | XMP `photoshop:DocumentAncestors`, `xmpMM:History`; APP13 `Photoshop 3.0` 8BIM; APP14 `Adobe` | can bloat XMP to megabytes of ids | normal metadata | information; never a size-based finding; document ids and paths are privacy (weak) |
| Apple MakerNote and Live Photo data | EXIF MakerNote `Apple iOS`; MOV `com.apple.quicktime.*` keys, timed metadata track | opaque binary in EXIF; an extra track | normal metadata | information; GPS and ids are privacy |
| Constant ids and hashes | TikTok `vid_md5` and upload `Copyright` (32 hex), `FBMD` | high-entropy strings | normal metadata | information or privacy as in section 1, never "encoded payload" |

## 4. What FILia does not do

- **No network, ever, for markers.** FILia never fetches a remote C2PA manifest (XMP
  `dcterms:provenance`, HTTP `Link`), never looks up a soft-binding or TrustMark id at a vendor,
  never resolves a post, video, media or message id, and never checks a certificate's revocation
  online. The offline rule forbids it (AGENTS rule 1), and **fetching would tell the host who opened
  the file and when**: a remote manifest URL is itself a per-asset beacon. FILia reports "a remote
  manifest is referenced" and shows the URL as text.
- **No invisible watermarks.** SynthID (Google, also OpenAI), Meta's production marks, TikTok's,
  Microsoft InvisMark, Digimarc, IMATAG, NexGuard and Kling have no public or offline decoder. Open
  ones (SD 1.x and SDXL `invisible-watermark`, Meta Video Seal and Pixel Seal, Adobe TrustMark) need
  pixel decoding and a model, which FILia's static checks do not do. A C2PA `c2pa.soft-binding`
  assertion can still say *that* a watermark was applied and by which algorithm; FILia can show that.
- **No visible marks.** Logos and handles drawn into frames (TikTok, Meta AI, Bing) need image
  analysis.
- **No verdict from absence.** Missing C2PA, missing EXIF or a missing platform marker means nothing
  by itself; markers are easy to strip or forge.
- **No conclusions from one weak hint.** Quantisation tables, dimensions, `Lavf` strings and box
  layouts are shared by many tools (`isom iso2 avc1 mp41` with minor version 512 and `VideoHandler`
  are FFmpeg's defaults; a downloader's remux writes its own `Lavf`). They are shown as "consistent
  with", never as "from".

## 5. Open questions and the test plan

Merged from the four notes. Every test uses **own accounts and own, licence-clean material**
created by the owner (no real user's data, no downloads of other people's media). For each run
record the app version, OS and date, keep `exiftool -a -G1 -s -ee`, `mediainfo --Full`,
`ffprobe -show_format -show_streams` and an MP4 box dump (`MP4Box -diso`) of input and output,
and run `filia inspect` on both.

**Standard test material.** A JPEG and a HEIC that both carry EXIF GPS, XMP, IPTC (Creator,
Copyright), an ICC profile and a C2PA manifest (c2patool with our own test certificate); a PNG
with transparency; a 1080p HEVC MOV and an H.264 MP4; a C2PA-signed MP4; a 360° video. All
synthetic or own photos, with placeholder names.

| # | Question | Test | Settles |
|---|---|---|---|
| 1 | **Does any platform mark the downloading account?** (the owner's main question) | Download the *same* Facebook post with the *same* method from **two different accounts**, logged out, and from two devices and IPs; compare IPTC 2:40, 2:103 and the scan data byte by byte. Repeat for an Instagram post, a Threads post, a non-E2EE Messenger photo, and WhatsApp photo, HD and document. Identical metadata and scan data rule out a per-viewer mark for that path | `meta-fbmd`, `meta-otr`, per-downloader watermarks |
| 2 | FBMD today: structure and drift | Upload one JPEG to Facebook (web, iOS, Android) and Instagram (feed, story, DM); download via "save as", the app and the CDN URL; check 2:40/2:103, the count field, whether the 8-hex groups follow file size or scan offsets; re-upload from a second account | `meta-fbmd`, `meta-otr`, `meta-icc-urgb` |
| 3 | **Send as photo vs send as file**, every messenger | Send the standard material through WhatsApp (photo, HD, document), Messenger (HD, file), Telegram (Android, iOS, Desktop; photo and file), Signal (Android file picker, iOS, Desktop), Threema, iMessage (location on/off), Discord, WeChat (normal, 原图), Viber (compressed, file), LINE (standard, original), Google Messages (HD, HD+), Teams, Slack; record dimensions, DQT, progressive or baseline, APPn list, file name, `ftyp`/`hdlr`/`udta`, byte identity, **whether GPS, XMP, ICC and C2PA survive** | `any-exif-gps`, every messenger row, C2PA survival |
| 4 | Telegram server | Is the downloaded full-size photo equal to the client's upload? Does the server strip EXIF from Desktop's pass-through? Do `VideoHandle`/`SoundHandle` and iOS `pasp 3:3` reach the recipient? Channel `alt_documents` encoder strings | `telegram-*` |
| 5 | Signal client details | iOS JPEG quality (the quality dictionary is never passed); Desktop mediabunny handler names and `free` reserve; Android file-picker JPEG compressed or not; which camera fields survive iOS `forSharing`; does mp4san reject a C2PA `uuid` box | `signal-*` |
| 6 | WhatsApp video and names | `beam` in 2026: still there, same 16 bytes for every file or per file, also on HD, Status, Channels? `VID-…-WA####` on Android? | `meta-wa-beam`, `meta-wa-fname` |
| 7 | **TikTok 2026 encoder** | Encoder still `Lavf58.76.100`? `vid:` still in the comment, in `ilst` or `mdta` keys? When do `aigc_info` and `vid_md5` appear (does an AI-labelled upload give `aigc_label_type:1`, is `vid_md5` the MD5 of a stream)? In-app "Save video" vs playback stream (H.264 vs `bytevc1`); Photo Mode format and metadata | `tiktok-*` |
| 8 | C2PA on download | Upload C2PA-signed JPEG and MP4 (and an AI-tool clip) to TikTok, YouTube, LinkedIn, Pinterest, X, Facebook, Instagram, Threads; does the served file keep the manifest or IPTC `DigitalSourceType`? (TikTok claims yes; LinkedIn sources conflict) | `tiktok-c2pa`, `linkedin-c2pa`, `pinterest-iptc-dst`, `meta-c2pa-stripped` |
| 9 | Meta video and AI | Facebook "download" and Instagram save-to-camera-roll without a remuxing downloader: current `Lavf` (62.x after FFmpeg 8.0?), `©nam`, `uuid`, `udta`; Meta AI export: C2PA now? DigitalSourceType kept after posting? | `meta-video-lavf`, `meta-fb-video-title`, `meta-ai-dst` |
| 10 | Current quantisation tables | Record the exact DQT bytes and scan scripts per platform and date (Facebook, Instagram, Threads, Messenger, WhatsApp standard and HD, X app vs web, Reddit `i.redd.it` vs `preview.redd.it`); compare with mozjpeg set 3 and jpegli | all `*-jpeg` profiles |
| 11 | YouTube | Studio "Download" MP4: handler string, encoder, `uuid`/`udta`; raw DASH vs yt-dlp merge; WebM `MuxingApp`; does a "Captured with a camera" C2PA upload keep C2PA? Veo Shorts metadata besides SynthID | `youtube-*` |
| 12 | Snapchat (current app) | Saved snap photo and video on Android and iOS (`Snap Video` handler still there? EXIF in photos?); the new Memories export format; Spotlight download | `snap-*` |
| 13 | X, Pinterest, Reddit, CapCut | X: JPEG from app vs web, PNG with and without alpha, WebP, video encoder and `hdlr`; Pinterest: JPEG vs WebP per size variant; Reddit `v.redd.it` init segment writer; CapCut (and Jianying) export: encoder, JSON tags, C2PA, TC260 `AIGC` XMP | `x-*`, `pinterest-*`, `reddit-*`, `cn-aigc-implicit-label` |
| 14 | Claim generator strings | Generate one file each with OpenAI, Google (Gemini, Vertex), Adobe Firefly and Photoshop, Microsoft Designer, Samsung Galaxy AI, Pixel camera; `c2patool --detailed`; record `claim_generator_info`, signer, assertions, whether `stds.exif` holds GPS | `c2pa-generator`, `*-c2pa` |
| 15 | Devices | Pixel 10 motion photo with C2PA (does the hash cover the appended MP4?); Samsung Galaxy AI edit (C2PA in APP11 or SEFT, entry names); Sony, Leica, Nikon samples (C2PA in RAW tag `0xCD41`, video `uuid`); Apple Image Playground and Clean Up exports | `google-*`, `samsung-seft-ai`, camera rows, `apple-imageplayground` |
| 16 | Generators without data | Midjourney download fields today and C2PA; Kling, Pika, Ideogram, Runway metadata; NovelAI magic variants (`stealth_pnginfo` vs `stealth_pngcomp`, RGB variants) | `midjourney-meta`, `kling-mark`, `novelai-stealth` |
| 17 | C2PA store sizes | Typical store size with thumbnails and ingredients, to set a sane "unusually large APP11 / `caBX`" threshold for information findings | section 3 |
| 18 | Still open without a test | Whether the EU Digital Omnibus moved the Art. 50(2) date for marketed systems; Google Messages and YouTube are C2PA conforming products, but what they do to delivered files is unknown | – |

## 6. Is there a public catalogue?

**No.** All four researchers looked and found no maintained public catalogue of platform markers;
this one is the first we know of. Partial sources:

| Source | What it has | Licence | Current? | Use for FILia |
|---|---|---|---|---|
| [ExifTool](https://exiftool.org/TagNames/) | decodes the containers (IPTC, XMP, ICC, QuickTime keys, Samsung trailer, JUMBF/C2PA, SEAL, PNG `parameters`), no platform knowledge (no Meta, TikTok or Snapchat entries; `beam` only in a comment) | Perl Artistic / GPL | 13.69, December 2026 | reference for tag names and locations; no code or text copied |
| [C2PA Conforming Products List](https://github.com/c2pa-org/conformance-public) | 422 records: certificate subject, product, assurance level, media types | CC-BY-4.0 | updated 2026-12-18 | importable with attribution: maps signer certificates to products |
| [C2PA Soft Binding Algorithm List](https://github.com/c2pa-org/softbinding-algorithm-list) | 96 watermark and fingerprint algorithm ids | CC-BY-4.0 | 2026-12-14 | importable with attribution: names the algorithm in `c2pa.soft-binding` |
| [IPTC Digital Source Type](https://cv.iptc.org/newscodes/digitalsourcetype/) | the 20 terms (and retired ones) | CC BY 4.0 | maintained | the term list for `iptc-dst-xmp` and `c2pa-ai-dst` |
| [stable-diffusion-prompt-reader](https://github.com/receyuki/stable-diffusion-prompt-reader) | parsers for A1111, ComfyUI, InvokeAI, NovelAI (with stealth), Easy Diffusion, SwarmUI, Fooocus, Draw Things | MIT | 2026-11-23 | the key list for generator metadata |
| JPEGsnoop | quantisation-table signatures, mostly cameras and editors, no platforms | GPL-2.0 | last push 2023 | idea only |
| Papers and datasets | Giudice et al. 2016, Chuman et al. 2018, Bertini et al. 2020, Xiang et al. 2021, Jeon et al. 2023, Hofer and Böhme 2023, Quinto Huamán et al. 2024, Lo Faro et al. 2026 (TikTok, CC BY 4.0); VISION, FODB, EVA-7K | various | snapshots of 2016–2025, no updates | the dated evidence behind many rows |
| Hacker Factor / FotoForensics, Amped Authenticate, vendor blogs | long-term observations (FBMD, ICC), commercial social-media identification | blog; closed | ongoing | secondary sources |

**Keeping ours current.**

- Every row carries `first_seen`, `last_seen` and `checked`. A row whose `last_seen` is more than two
  years old is a candidate for the test plan, not a fact about today.
- The open-source clients (Signal, Telegram, Threema, mediabunny, mp4san, yt-dlp, c2pa-rs) are
  pinned to commits in the messengers note. A re-check script (follow-up) can check out the next
  release, grep the constants quoted in the rows (quality values, size ladders, handler names,
  file-name formats) and list what changed; a change updates the row and its dates.
- The C2PA lists and the IPTC term list can be imported with attribution by a tool run on purpose
  online by a maintainer, never by FILia at run time.
- Platform behaviour (Meta, TikTok, X, the closed messengers) changes silently: repeat the tests in
  section 5 about once a year and after announced changes.

## 7. What FILia would need to emit (follow-up)

The catalogue cannot be used by rules yet: the rule vocabulary (`detect/schema/vocabulary.toml`)
has no signals for metadata fields, only the text regions. The `signals_needed` field of each
entry says what is missing; counted over all entries:

| Signal family FILia would emit | Markers that need it | Examples |
|---|---|---|
| C2PA: store present, claim generator name and version, signer subject (CN, O), assertion labels, action `digitalSourceType`, soft-binding `alg`, remote manifest URL | 30 | `c2pa-*`, `cawg-identity`, `openai-c2pa`, `google-pixel-c2pa` |
| File name (and parent folder) as a matched pattern | 22 (+2 folder) | `meta-wa-fname`, `tiktok-ios-filename`, `telegram-*-filename`, `threema-android-filename` |
| MP4/MOV metadata values: `udta`/`ilst` items and `mdta` keys with their values (`©cmt`, `©too`, `©nam`, `aigc_info`, `vid_md5`, `com.apple.quicktime.*`) | 19 | `tiktok-vid-comment`, `meta-fb-video-title`, `apple-qt-keys` |
| Dimensions (long edge, short edge) | 18 | messenger and Meta size profiles |
| XMP properties with namespace and value | 16 | `iptc-dst-xmp`, `meta-ai-dst`, `google-motionphoto`, `cn-aigc-implicit-label` |
| EXIF tags with values (GPS IFD present, Make, Model, Software, UserComment, MakerNote header) | 15 | `any-exif-gps`, `slack-gps-strip`, `sd-a1111-usercomment` |
| JPEG coding profile: quality estimate or table fingerprint, baseline or progressive, scan script, JFIF header fields | 12 | `signal-android-jpeg`, `telegram-ios-jpeg`, `meta-wa-jpeg` |
| MP4 sample-entry profile: `ftyp` brands and minor version, codec profile and level, `clap`, `pasp`, `colr` | 9 | `tiktok-download-profile`, `telegram-ios-mp4-clap` |
| MP4 handler names (`hdlr`) | 6 | `youtube-google-hdlr`, `snap-handler`, `telegram-android-mp4-hdlr`, `signal-desktop-mediabunny` |
| Box types and top-level order (with `uuid` extended types) | 5 | `meta-wa-beam`, `google-spherical-uuid`, `signal-mp4san-layout` |
| Known trailers with entry names (MPF images, motion photo, SEFT entries) | 5 | `samsung-seft-ai`, `google-motionphoto` (FILia already emits `motion-photo` and `samsung-trailer`) |
| PNG text chunk keys | 5 | `sd-comfyui`, `sd-a1111-parameters`, `midjourney-meta` |
| IPTC IIM datasets with values (2:40, 2:103, 2:80, 2:116) | 3 | `meta-fbmd`, `meta-otr`, `meta-iptc-rights-only` |
| ICC profile description, copyright and size | 3 | `meta-icc-urgb`, `meta-icc-fb-c2` |
| Matroska `MuxingApp`/`WritingApp` and tags; JPEG segment labels (APP8/9 `SEAL`); RIFF chunk ids; extended attributes; archive member paths; Unicode variation-selector runs | 1–3 each | `youtube-webm-writer`, `seal-record`, `ytdlp-xattrs`, `snap-memories-json`, `c2pa-text-vs` |

**Proposed order.** (1) IPTC IIM, XMP property and EXIF tag values, MP4 `udta`/`mdta` values and
`hdlr` names, and the file name: cheap, already parsed, and they cover most privacy-relevant
markers. (2) C2PA presence, claim generator and signer (c2pa-rs is MIT/Apache-2.0, AGENTS rule 6).
(3) Profiles (JPEG tables, sample entries, dimensions), only as "consistent with" information.

**A finding kind of its own.** The guideline makes privacy markers findings of their own,
shown first and explained (ARCHITECTURE 0.2), and every other marker information. The rule format
has severities (`info` … `high`) but no "privacy" or "information" kind yet; that needs a decision
in FILia-detect's format and in the result schema before the first marker rule. Until then:

- file-name markers *could* be written today as rules on the `name` region, and value patterns such
  as `^FBMD…` on the `metadata` region, but without knowing the field they sit in and with no
  privacy kind to report them under, so this is left for the follow-up;
- the data stays in `platforms/markers.toml` and does not touch the rulesets.

## 8. Where the notes disagreed, and how it was settled

No new research was needed: each case is settled by the notes' own primary sources.

- **Where `FBMD` sits.** The brief for the Meta note assumed IPTC 2:103; the IPTC test (2019) shows
  `FBMD…` in **2:40 Special Instructions** and a separate per-upload value in **2:103**. The catalogue
  has both (`meta-fbmd`, `meta-otr`).
- **`beam` or `BEAM`.** One thesis printed upper case; the second study and ExifTool's source write
  `beam`. The catalogue uses `beam`.
- **Can Meta's watermark be read offline?** The provenance note says Video Seal decodes offline with
  the published checkpoints; the Meta note says Meta's production marks cannot be read. Both hold:
  the open checkpoints read marks made with those checkpoints (several third parties use them), while
  Meta runs a "custom proprietary implementation" (Content Seal README) for Muse images and its video
  pipeline. Hence `meta-videoseal` (needs pixel decoding) and `meta-ai-invisible-wm` (no offline
  decoder).
- **Is Telegram's JPEG progressive?** Hofer and Böhme (2023) say Telegram uses progressive JPEG; the
  Android client's code writes **baseline** (the progressive call is commented out) while iOS
  (MozJPEG) and Desktop (Qt) write progressive. The catalogue keeps one row per client from the code
  (December 2026).
- **"Meta's" video profile is FFmpeg's.** `ftyp isom` with minor version 512, brands `isom iso2 avc1
  mp41` and the handler `VideoHandler` are FFmpeg defaults; Telegram Android's own muxer writes the
  same brands, and TikTok's minor version `0.2.0` is the same 512. These rows are therefore
  `static-combined` and never conclusive alone.
- **Not settled (claims against observations):** TikTok says C2PA stays on downloads, the 2025 study
  saw none (`tiktok-c2pa`, unverified); LinkedIn's help page is silent and an API vendor says it strips
  metadata (`linkedin-c2pa`). Both are in test 8.
- **Our own classification.** Privacy classes for the TikTok/YouTube/Snapchat/X/Pinterest/LinkedIn/
  Reddit and messenger rows, and the change of `c2pa-generator` from "none" to "device/location,
  weak" (the v2 claim generator can carry the creator's operating system), are this catalogue's and
  are marked as such.

## 9. Licence of the catalogue (decision, owner 18 Dec 2026)

- **The catalogue** (this page, the research notes in `research/platform-markers/`, and FILia-detect
  `platforms/markers.toml` with `platforms/LICENSE` and the tables generated from it) is licensed
  under **Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)**,
  <https://creativecommons.org/licenses/by-sa/4.0/legalcode>. Reuse needs the attribution "FILia
  platform-marker catalogue, bevisalabs, CC BY-SA 4.0" with a link, and adaptations are shared under
  the same licence. The code, rules and other documents of FILia and FILia-detect stay
  AGPL-3.0-or-later.
- **Quoted CC BY material keeps its attribution** (CC BY 4.0 material may be adapted under
  CC BY-SA 4.0):
  - TikTok values from Lo Faro, Guarnera, Battiato, "Forensic Attribution of TikTok Video Provenance
    Through Metadata and Re-Encoding Analysis", WDF 2026, CEUR-WS Vol-4329,
    <https://ceur-ws.org/Vol-4329/paper2.pdf>, CC BY 4.0;
  - C2PA Conforming Products List (<https://github.com/c2pa-org/conformance-public>) and C2PA Soft
    Binding Algorithm List (<https://github.com/c2pa-org/softbinding-algorithm-list>), c2pa-org,
    CC-BY-4.0: cited here; a later import keeps this attribution;
  - IPTC Digital Source Type vocabulary (<https://cv.iptc.org/newscodes/digitalsourcetype/>), IPTC,
    CC BY 4.0.
- **ExifTool** documentation and source (Perl Artistic / GPL) are **cited, never copied**: the
  catalogue states facts (tag ids, box names) in its own words.
