# Platform markers: Meta family (Facebook, Instagram, WhatsApp, Messenger, Threads)

Researcher notes, format per `FORMAT.md`. All sources were read on **2026-12-18** unless a different date is given.
No sample media was downloaded from any social network. Where a value comes from a published sample, any
real identifier is replaced by a placeholder (`<hex>`, `<n>`).

## Privacy-relevant markers first

Ordered by how directly the marker identifies a person. Project rule: the main question is whether a file
carries private information about the **sender** or about the **account that downloads or receives it**.

1. **Kept IPTC rights fields (Facebook)** — `identifies-sender`.
   - Facebook removes almost everything but **keeps** IIM Creator, Creator Job Title, Copyright Notice, Credit
     Line, Source and Description Writer, plus EXIF Artist and Copyright
     ([IPTC 2019-07-22](https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/)).
   - If the photographer's camera or app filled these in, the person's name survives on Facebook.
2. **Facebook/Instagram CDN file names** — `identifies-post` (old names: `identifies-sender`).
   - The `<n>_<n>_<n>_n.jpg` fields are photo, album or object IDs, resolvable to the post and account.
   - Names from before July 2012 contain the uploader's **profile ID** as the third field
     ([Hacker Factor 2022](https://hackerfactor.com/blog/index.php?/archives/948-Meta-Changes-at-Facebook.html)).
3. **Facebook video title ("Movie name")** — `identifies-post`.
   - Holds the post number ([Jeon et al. 2023](https://arxiv.org/pdf/2304.03848)), which resolves to the
     uploading account.
4. **FBMD (IPTC 2:40), Facebook and Instagram** — `identifies-post`, resolvable only by Meta.
   - **What it encodes:** unknown; Meta has never documented it. No one has decoded the hex fields. A 2020
     analysis found no Unix timestamp, user ID or Instagram account ID in plain or byte-swapped form
     ([Hacker Factor comments](https://www.hackerfactor.com/blog/index.php?/archives/726-Facebook-Tracking.html)).
   - **Per upload / account:** it stays the **same** when a second user downloads and re-uploads the image
     (IPTC 2019; Brave July 2026). So it follows the content, not the account that re-uploads it.
   - **Per download / viewer:** Krawetz saw the **last fields change with the retrieval method** (view, download,
     full size). That fits a dependence on the delivered file variant. **No published test** compared two
     different *downloading accounts*. So "per-downloader ID" is neither shown nor ruled out (open question 1).
   - Brave and IPTC treat it as a potential tracking ID. Meta "hasn't revealed" its use
     ([Brave 2026-11-12](https://brave.com/privacy-updates/40-remove-tracking-metadata/)).
5. **IPTC 2:103 Original Transmission Reference / Job Id (Facebook)** — `identifies-post` (per upload).
   - The value is **different for each upload**, including a re-upload by another user (IPTC 2019). It points to
     one specific upload event, and therefore to the uploading account, on Meta's side.
   - Whether it also differs per *download* is untested.
6. **WhatsApp file names** — `identifies-recipient/downloader` (weak).
   - Android `IMG-YYYYMMDD-WA####` gives the **receive date** and the receiving phone's media counter.
   - Desktop/Web `WhatsApp Image YYYY-MM-DD at H.MM.SS` gives the **send time**.
   - This comes from the receiving client, not from the file content.
7. **WhatsApp sticker EXIF JSON** — `identifies-sender` (free text: publisher and pack name, often a handle).
8. **Meta invisible watermarks** (Meta AI / Muse images; Meta's video watermarking, which Meta says is also
   used to "verify who posted a video first") — payload **unknown**.
   - Meta says nothing public about per-user or per-viewer payloads, and the marks cannot be read offline.
     FILia can only report "may contain an invisible Meta watermark".
   - I found **no evidence of per-viewer forensic watermarks** (IDs encoded per downloader) on Facebook,
     Instagram, Threads, Messenger or WhatsApp. That is absence of evidence, not proof.
9. **Device and OS hints** — `device/location` (weak):
   - WhatsApp JPEG progressive (phone sender) vs baseline (desktop/web sender), 2020.
   - WhatsApp iOS-sent videos carry "Core Media" handler names.
   - Meta strips camera EXIF and GPS on every re-encode path documented here (Facebook, Instagram, WhatsApp photo
     path; IPTC 2019, Giudice 2016, Risemberg 2020).
   - **Exception: WhatsApp/Messenger "document"/file sending** is reported to deliver the original bytes. Then
     the **sender's camera EXIF (device model, GPS, capture time) would survive** (unverified; open question 5).
     This is likely the most important privacy leak in the Meta family, and FILia should surface GPS and device
     data prominently on such files.

No marker found so far identifies the **downloading account** from file content alone. FBMD and 2:103 identify
the **upload** (and through Meta's records the uploader), and Meta can resolve them.

---

Correction to the brief: the `FBMD…` value sits in IPTC **2:40 Special Instructions**, not in 2:103.
IPTC **2:103 Original Transmission Reference** (IPTC Photo Metadata "Job Id") carries a *second*, separate
Facebook value that changes with every upload.

---

## Per platform

### Facebook (feed, albums, profile photos)

**Images.**
- Every uploaded photo is decoded and re-encoded, even a small high-quality JPEG. In 2018 the output was 4:2:0
  chroma subsampling with a quality factor of 71–85 chosen per image. The maximum size was 2048 px (HQ) or
  960 px (LQ). Source: Chuman, Iida, Kiya, [arXiv 1810.02062](https://arxiv.org/pdf/1810.02062) (2018, PDF read).
  The 2016 data of Giudice et al. agree: Facebook deletes EXIF and always re-compresses, LQ M>960 / HQ M>2048
  ([arXiv 1610.06347](https://arxiv.org/pdf/1610.06347), 2016, PDF read).
- Encoder. Meta's own ICIP 2024 talk says **mozjpeg was its main image encoder from about 2018 to 2024**, and
  **jpegli benchmarking and adoption** started in 2024. Meta also experimented with HEIC delivery (2019) and with
  AVIF and JPEG XL. Source: Meta, "Adopting Modern Image Codecs at Scale", [ICIP 2024 slides](https://aomedia.org/docs/ICIP-2024-Adopting-Modern-Image-Codecs-at-Scale.pdf)
  (2024, PDF read). By default, mozjpeg writes progressive JPEG with optimised scans and uses quantisation-table
  set 3 (the ImageMagick/Robidoux table), not the Annex K table. Source: `jcparam.c` line 509 and
  `README-mozilla.txt` in [mozilla/mozjpeg master](https://github.com/mozilla/mozjpeg) (read 2026-12-18).
  Meta's actual settings are not published. So "QF 71–85" is an Annex-K estimate of non-Annex-K tables
  [my inference].
- Facebook began serving progressive JPEG to its iOS app in 2015
  ([Meta Engineering 2015-01-28](https://engineering.fb.com/2015/01/28/ios/faster-photos-in-facebook-for-ios/)).
- Metadata (IPTC test, spring 2019). Facebook keeps only the rights fields: IIM Creator, Creator Job Title,
  Copyright Notice, Credit Line, Source and Description Writer, plus EXIF Artist and Copyright. All other IIM
  and EXIF fields, and **all XMP**, are removed. Facebook **adds** IIM Instructions (`FBMD…`) and IIM Job Id
  (2:103). Source: [IPTC 2019-07-22](https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/).
  An earlier test (late 2015) found the same pattern: Creator and Copyright kept, "two IIM fields contain data
  generated by Facebook" ([embeddedmetadata.org results](https://www.embeddedmetadata.org/social-media-test-results.php)).
- ICC profile. Facebook adds its own sRGB profile. Before November 2021 this was a 524-byte profile with
  description `c2` and copyright `FB`. From 2021-10-13 it is the 456-byte CC0 compact profile `uRGB`
  (sRGB-v2-micro by Clinton Ingram). Sources: [Hacker Factor 2022-02-06](https://hackerfactor.com/blog/index.php?/archives/948-Meta-Changes-at-Facebook.html),
  [skcms profile dump](https://skia.googlesource.com/skcms/+/38f22d2df48eb721e42f9dabeaa16ad35870e355/profiles/sRGB_Facebook.icc.txt),
  [Compact-ICC-Profiles readme](https://cdn.jsdelivr.net/npm/photostructure@2026.9.6/data/icc/readme.md).
- "Send as file" path: none for photos.

**Videos.**
- Always transcoded server-side (FFmpeg-based). Downloads are `isom` MP4 with compatible brands
  `isom iso2 avc1 mp41` and minor version 512. The handler name is `VideoHandler`. The FFmpeg writer tag
  `Lavf…` changes over time:
  - `Lavf57.71.100` (Facebook HD) and `Lavf56.40.101` (Facebook SD) in data from about 2019
    ([Quinto Huamán et al., arXiv 2402.06661, Table 10](https://arxiv.org/pdf/2402.06661), PDF read).
  - `Lavf58.20.100` with Baseline@L3 or Main@L3.x in 2020/21 app versions
    ([Jeon et al., arXiv 2304.03848, Tables VII/VIII](https://arxiv.org/pdf/2304.03848), 2023, PDF read).
  - Jeon et al. also saw a "Movie name" (title) tag in Facebook video downloads that "leaves information
    related to the post number".
- In March 2026 Meta moved its DASH VOD and live pipelines from an internal FFmpeg fork to upstream FFmpeg 8.0
  ([Meta Engineering 2026-03-02](https://engineering.fb.com/2026/03/02/video-engineering/ffmpeg-at-meta-media-processing-at-scale/),
  intro read; the fork detail comes from secondary summaries). So expect current `Lavf62.x` strings [unverified].
- Container metadata alone identified Facebook with F1 = 1.00 in Xiang et al.
  ([CVPRW 2021](https://openaccess.thecvf.com/content/CVPR2021W/WMF/papers/Xiang_Forensic_Analysis_of_Video_Files_Using_Metadata_CVPRW_2021_paper.pdf), PDF read).

### Instagram (feed, Reels, Stories, DMs)

**Images.**
- Always re-compressed; EXIF deleted. Long side capped at 1080 in 2016 data (Giudice et al. 2016).
- The help centre says: width 320–1080 px kept when the aspect ratio is between 1.91:1 and 4:5; wider images
  are reduced to 1080, narrower ones enlarged to 320
  ([help.instagram.com/1631821640426723](https://help.instagram.com/1631821640426723); the fetcher got only the
  page title, so the text comes from a search summary — secondary).
- **FBMD is also present on Instagram photos**: Brave, test July 2026, post
  [2026-11-12](https://brave.com/privacy-updates/40-remove-tracking-metadata/). Hacker Factor (2016 post,
  comments to 2020) saw the field on Instagram, often *without* 2:103.
- Wide colour. Since January 2017 Instagram keeps Display P3. The backend serves an sRGB or Display P3 variant
  with the matching ICC profile, chosen by a User-Agent flag
  ([Instagram Engineering, Jan 2017](https://instagram-engineering.com/bringing-wide-color-to-instagram-5a5481802d7d),
  via search summary — secondary). So a downloaded file's ICC profile depends on the requesting client.
- HDR photos on Instagram and Threads since 2024-03-26 use JPEG/R (Ultra HDR: a gain map in a second JPEG,
  MPF + XMP `hdrgm`). Sources: [Meta Engineering 2024-03-26](https://engineering.fb.com/2024/03/26/android/instagram-threads-hdr-photos/)
  and the ICIP 2024 slides ("Rollout of HDR Photos on Instagram using JPEG/R"). Whether downloads keep the gain
  map is unverified.

**Videos.**
- Always transcoded server-side.
  - DMs and downloads in Jeon et al. 2023: `isom` MP4, Baseline@L3, `Lavf58.20.100` (same string as Facebook
    and Messenger).
  - Quinto Huamán et al.: `Lavf56.40.101`, `VideoHandler`, minor version 512.
  - Reels are delivered as H.264, VP9 and AV1 (AV1 for popular Reels since 2022;
    [Meta Engineering 2023-02-21](https://engineering.fb.com/2023/02/21/video-engineering/av1-codec-facebook-instagram-reels/)).
- **Downloader caveat:** Reels come as DASH segments, so tools such as gallery-dl and yt-dlp remux them with
  their own FFmpeg. The `Lavf` string then names the *downloader*: `Lavf61.7.100` / `Lavf62.4.100` in
  [gallery-dl issue #8078](https://github.com/mikf/gallery-dl/issues/8078) (2025-08-19). No comment or
  description tags were seen there.

### WhatsApp

**Images (photo path).**
- Re-encoded on the **sending** client; EXIF removed. The output starts with a JFIF APP0: `FF D8 FF E0 00 10 4A 46
  49 46 00 01`, density 1×1 with no unit, 4:2:0.
- In 2020 tests (Risemberg, [UC Denver thesis 2020](https://www.ucdenver.edu/docs/librariesprovider27/ncmf-docs/theses/risemberg_thesis_spring2020.pdf),
  PDF read):
  - Images sent from **iPhone/Android** were **progressive** with stronger quantisation.
  - Images sent from **Windows/macOS/Web** were **baseline** with milder quantisation (same tables across the
    three desktop clients).
  - The receiving method did not change the file bytes, only the file name.
- Long side 1600 px for standard quality in 2016 and 2020/21 (Giudice et al. 2016; Jeon et al. 2023 Table VI:
  1600×1200 for 4:3 input).
- "HD" (since 2023-08) gives up to 4096 px on the long side and is still compressed
  ([MacRumors 2023-08-18](https://www.macrumors.com/2023/08/18/whatsapp-hd-photos-send-high-res-images/),
  [Notebookcheck](https://www.notebookcheck.net/WhatsApp-can-now-send-photos-and-videos-in-full-quality-without-compression.778645.0.html) — secondary).
- WhatsApp states that media "are usually compressed when shared" ([WhatsApp FAQ](https://faq.whatsapp.com/453914586839706/?cms_platform=android)).
- Quality factor for current versions: not published, not found.

**Document / send-as-file.** Up to 2 GB ([WhatsApp FAQ](https://faq.whatsapp.com/453914586839706/?cms_platform=web)).
iOS gained "Document → Choose Photo or Video" for original quality on 2023-12-04
([MacRumors](https://www.macrumors.com/2023/12/04/whatsapp-send-photos-video-original-quality/)). That files
arrive byte-identical, and that iOS keeps EXIF when it exports from the Photos library, is reported but **not
verified** in a primary source.

**Videos.**
- Processed on the sending client (Victor, [WhatsApp File Analysis, Dec 2020](https://people.duke.edu/~ng46/El-Ali/WhattsApp%20File%20Analysis%20-%20Simon%20Jerome%20Victor%202020.pdf), PDF read):
  - **Pass-through (re-wrap).** Desktop/Web uploads, and Android uploads below 720p and 64 MB, keep the
    original video and audio streams (stream hashes match). Only the container is rebuilt.
  - **Full re-encode.** Android uploads at 720p or above, or over 64 MB.
  - **Every output contained a 24-byte `BEAM` atom** that was not in the original.
  - Constant frame rate became variable.
  - All downloads of the same message were byte-identical.
- Quinto Huamán et al. (WhatsApp 2.19.20) give the root order `ftyp, beam, moov, mdat`, major brand `mp42`,
  compatible `mp41 mp42 isom`, minor version 0 (MP4/3GP input) or 1 (MOV input), and colour parameter type
  `nclx`. The handler is "Core Media Video" on iOS-sent files. There is no `Lavf` tag.
- Jeon et al.: iOS sends Baseline@L3.1, 848×480, `mp42 (mp42/isom)`; Android output was indistinguishable from
  the original in their test.
- HD video (720p) since 2023-08 (TechCrunch 2023-08-25, cited in our video report).

**Stickers.** WebP 512×512, ≤100 KB static or ≤500 KB animated
([WhatsApp/stickers Android README](https://github.com/WhatsApp/stickers/blob/main/Android/README.md)).
Third-party sticker tools write an EXIF chunk with JSON keys `sticker-pack-id`, `sticker-pack-name`,
`sticker-pack-publisher`, `emojis` ([gist](https://gist.github.com/AlenVelocity/b59f2700590e0c553e9a2778b6230dd7),
[wa-sticker-formatter](https://npmjs.com/package/wa-sticker-formatter) — secondary).

### Messenger
- Images in 2020/21: no quality option; iOS output resolution irregular. Videos: `isom` MP4, Main@L3.1 1280×720
  on iOS, `Lavf58.20.100` (Jeon et al. 2023).
- Since 2024-04-09 there is an **HD toggle** (up to 4096×4096; default around 2K) and files up to 100 MB
  ([Meta newsroom](https://about.fb.com/news/2024/04/hd-photos-shared-albums-and-more-on-messenger/);
  [TechCrunch 2024-04-09](https://techcrunch.com/2024/04/09/messenger-create-shared-albums-send-hd-photos-share-larger-files)
  — secondary).
- Messenger chats are end-to-end encrypted by default since December 2023. So the server cannot re-encode or
  stamp E2EE media, and any processing must happen on the client. Expect **no FBMD** on E2EE Messenger media
  [inference, unverified].

### Threads
- API limits ([developers.facebook.com/docs/threads/overview](https://developers.facebook.com/docs/threads/overview), no date):
  - **Images:** JPEG/PNG, ≤8 MB, scaled down above 4096×4096, scaled up below 320 px wide, **converted to sRGB**.
  - **Videos:** MOV/MP4, H.264/HEVC, 4:2:0, ≤1920 px wide, AAC ≤48 kHz.
- Threads shares Instagram's media stack (HDR rollout in the same post). FBMD on Threads downloads:
  **unverified**.

### Meta AI / generative content (Meta's use of provenance standards)
- **Meta AI images** ("Imagine", Meta AI app) carry:
  - XMP `Iptc4xmpExt:DigitalSourceType` = `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia`
    ([IPTC 2024-02-07](https://iptc.org/?p=6867); [IPTC 2026-03-18](https://iptc.org/news/ai-disclosure-on-social-media-a-work-in-progress/):
    "Meta AI uses IPTC's Digital Source Type property in the media file's XMP header". Unlike OpenAI and Google,
    Meta does not use a C2PA manifest for this).
  - A visible "Imagined with AI" mark, bottom left (TechCrunch 2023-12-06).
  - An invisible watermark ([Meta newsroom 2024-02-06](https://about.fb.com/news/2024/02/labeling-ai-generated-images-on-facebook-instagram-and-threads/)).
- **Reading on upload.** Facebook, Instagram and Threads *read* C2PA and IPTC on upload for the "AI info" label
  (renamed from "Made with AI" in July 2024;
  [TechCrunch 2024-07-01](https://techcrunch.com/2024/07/01/meta-changes-its-label-from-made-with-ai-to-ai-info-to-indicate-use-of-ai-in-photos/)).
  Meta joined the C2PA steering committee on 2024-09-05
  ([Linux Foundation](https://linuxfoundation.org/press/meta-joins-the-c2pa-steering-committee)).
- **On download:** XMP is stripped on Facebook (IPTC 2019). Removal of C2PA manifests on Facebook and Instagram
  is reported only in forums and guides (secondary). No Meta statement found.
- **Invisible watermarks.**
  - **Content Seal**: "deployed at scale for Muse Image with a custom proprietary implementation". The open
    research models (Pixel Seal, Video Seal, Watermark Anything, AudioSeal) are MIT-licensed
    ([facebookresearch/content-seal README](https://raw.githubusercontent.com/facebookresearch/content-seal/main/README.md)).
  - **Video watermarking in production**: a neural embedder run as an FFmpeg filter, used for AI-generated
    videos and for "who posted first"
    ([Meta Engineering 2025-11-04](https://engineering.fb.com/2025/11/04/video-engineering/video-invisible-watermarking-at-scale/)).
  - No public detector or key for the production marks.

---

## Marker table

| id | platform | media | path | location | pattern / example | meaning | how to detect | stable since / last seen | confidence | source (URL, date) | privacy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| meta-fbmd | Facebook, Instagram | image (JPEG) | upload→download | JPEG APP13 (`FF ED`, "Photoshop 3.0\0", 8BIM 0x0404) IPTC IIM **2:40 Special Instructions** | ASCII `FBMD` + 2 hex (one sample `01`, a 2020 commenter saw `23` everywhere) + 4 hex count *n* + (*n*+1)×8 hex. Regex `^FBMD[0-9a-f]{2}([0-9a-f]{4})(?:[0-9a-f]{8})+$`. Example layout `FBMD01000a<88 hex>` = 98 chars. Byte form `1C 02 28 <len16> 46 42 4D 44` | Meta-generated content/download ID. Same value after another user re-uploads the image. Not documented by Meta. Last fields differ by retrieval method (view / download / full size). Not decoded | Parse APP13 → IPTC record 2, dataset 40; match regex; check count field = number of 8-hex groups − 1 | Since about 2014-11-13 (Krawetz); seen on about half of FB images in Feb 2022; still present on FB and IG in Brave's July 2026 test | verified (presence, field); secondary (internal layout, from Krawetz plus one public 2019 sample) | [Hacker Factor 2016-06-24](https://www.hackerfactor.com/blog/index.php?/archives/726-Facebook-Tracking.html); [IPTC 2019-07-22](https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/); [dustri.org 2019-07-13](https://dustri.org/b/on-facebooks-pictures-watermarking.html); [Hacker Factor 2022-02-06](https://hackerfactor.com/blog/index.php?/archives/948-Meta-Changes-at-Facebook.html); [Brave 2026-11-12](https://brave.com/privacy-updates/40-remove-tracking-metadata/) | identifies-post — stable Meta ID of the photo; links every copy to the Facebook/Instagram upload and so to the uploader (resolvable only by Meta). Not shown to differ per downloader (untested) |
| meta-otr | Facebook (sometimes Instagram) | image (JPEG) | upload→download | JPEG APP13 IPTC IIM **2:103 Original Transmission Reference** (IPTC "Job Id"; ExifTool `OriginalTransmissionReference`, string ≤32) | Text-encoded token, looks like a unique ID, `<token>`; exact charset/length not published | Per-upload ID: changes with every upload, unlike FBMD | Parse IPTC 2:103; report together with 2:40 `FBMD` | Since 2014-06-12 (Krawetz); seen in 2019 (IPTC); often missing on Instagram (2020 comments) | verified (IPTC test) / secondary (format) | [Hacker Factor 2016](https://www.hackerfactor.com/blog/index.php?/archives/726-Facebook-Tracking.html); [IPTC 2019-07-22](https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/); ExifTool 13.69 `IPTC.pm` | identifies-post — per-upload ID; ties the file to one upload event/account (resolvable only by Meta) |
| meta-iptc-rights-only | Facebook | image | upload→download | IPTC IIM + EXIF | Only Creator, Creator Job Title, Copyright Notice, Credit Line, Source, Description Writer (IIM) and Artist/Copyright (EXIF) survive. No XMP, no camera EXIF | Profile of Facebook's metadata whitelist | IIM present with only these datasets + 2:40/2:103; no APP1 XMP; no camera EXIF | Tested 2015 and 2019 | verified | [IPTC 2019-07-22](https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/); [embeddedmetadata.org](https://www.embeddedmetadata.org/social-media-test-results.php) (2015 test) | identifies-sender — kept Creator/Copyright/Credit fields are names written by the photographer or uploader |
| meta-icc-fb-c2 | Facebook | image | upload→download | ICC profile in APP2 `ICC_PROFILE` | 524-byte sRGB-like profile, `desc` = `c2`, `cprt` = `FB` (ExifTool: Profile Copyright `FB`) | Re-encoded by Facebook; points to an **upload before Nov 2021** | Parse APP2 ICC; size 524, desc `c2`, cprt `FB` | About 2012?–Oct 2021 | verified (profile dump, FotoForensics, sample) | [skcms dump](https://skia.googlesource.com/skcms/+/38f22d2df48eb721e42f9dabeaa16ad35870e355/profiles/sRGB_Facebook.icc.txt); [fotoforensics ICC tutorial](https://fotoforensics.com/tutorial.php?tt=icc); [diplograph, Jan 2023](https://diplograph.net/notes/webdev/color-management/use-compact-color-profiles); [Hacker Factor 2022](https://hackerfactor.com/blog/index.php?/archives/948-Meta-Changes-at-Facebook.html) | none |
| meta-icc-urgb | Facebook (likely Instagram, unverified) | image | upload→download | ICC profile in APP2 | 456-byte CC0 profile `sRGB-v2-micro`, desc `uRGB` | Facebook re-encode since 2021-10-13; few other tools use it, so a weak-to-medium Facebook signal | ICC size 456 and desc `uRGB` (on its own, only a hint) | Since 2021-10-13; last seen Feb 2022 (source) and Aug 2025 (forum) | secondary (single analyst, consistent with forum) | [Hacker Factor 2022-02-06](https://hackerfactor.com/blog/index.php?/archives/948-Meta-Changes-at-Facebook.html); [Compact-ICC readme](https://cdn.jsdelivr.net/npm/photostructure@2026.9.6/data/icc/readme.md) | none |
| meta-jpeg-encoder | Facebook, Instagram, Threads | image | upload→download | JPEG quantisation tables, SOF2 progressive, Huffman tables | 4:2:0; QF about 71–85 (Annex K estimate, 2018); probably **progressive** with mozjpeg scan script and **non-Annex-K (ImageMagick/Robidoux) tables**; since 2024 possibly **jpegli** tables | Meta server re-encode | Compare DQT with mozjpeg set 3 scaled tables and jpegli tables; check SOF2 + scan count; 4:2:0 | 2018 values; encoder change 2024 | verified (2018 parameters; mozjpeg/jpegli use per Meta) / unverified (which tables today) | [arXiv 1810.02062](https://arxiv.org/pdf/1810.02062) (2018); [Meta ICIP 2024](https://aomedia.org/docs/ICIP-2024-Adopting-Modern-Image-Codecs-at-Scale.pdf); [mozjpeg jcparam.c](https://github.com/mozilla/mozjpeg) | none |
| meta-size-limits | FB / IG / Threads / Messenger | image | upload→download | image dimensions | FB long side ≤2048 (HQ) / ≤960 (LQ) (2016–2018); iOS FB 960×720 (2020/21); IG width ≤1080 (aspect 1.91:1–4:5); Threads ≤4096×4096, sRGB; Messenger HD ≤4096, default about 2048 (2024) | Supporting evidence only | Dimensions + other markers; never alone | Various, see source | verified (papers, Threads API) / secondary (IG help, Messenger 4K) | Giudice 2016; Chuman 2018; Jeon 2023; [Threads API](https://developers.facebook.com/docs/threads/overview); [IG help](https://help.instagram.com/1631821640426723); [Meta newsroom 2024-04](https://about.fb.com/news/2024/04/hd-photos-shared-albums-and-more-on-messenger/) | none |
| meta-fname-cdn | Facebook, Instagram | image, video | upload→download (browser save) | file name pattern | `<digits>_<digits>_<digits>_n.jpg` (also `_o` original, `_s` square); `.mp4` analogue for video. Pre-July-2012 Facebook names had 5 fields, the 3rd being the **profile ID** | Downloaded from FB/IG CDN. Fields are object/album IDs; since about 2021 the first number seems to be an offset timestamp (not confirmed) | Regex `^\d+_\d+_\d+_[nos]\.(jpe?g|mp4|webp|heic)$` (5 fields: old FB) | 2012– ; seen 2016 (Giudice), 2022 (Krawetz) | verified (paper, 2016) / secondary (meaning) | [arXiv 1610.06347 Table II](https://arxiv.org/pdf/1610.06347); [Hacker Factor 2016, 2022](https://hackerfactor.com/blog/index.php?/archives/948-Meta-Changes-at-Facebook.html) | identifies-post — photo, album or object IDs resolvable to the post and account; pre-2012 names contain the uploader profile ID (identifies-sender) |
| meta-ig-p3 | Instagram | image | upload→download | ICC profile | Display P3 profile on wide-gamut uploads served to wide-gamut clients; sRGB otherwise | Not a marker by itself; explains a P3 profile on an IG file | ICC desc "Display P3" + other IG markers | Since Jan 2017 | secondary | [Instagram Engineering 2017](https://instagram-engineering.com/bringing-wide-color-to-instagram-5a5481802d7d) | none (only shows the downloading client had a wide-gamut display) |
| meta-ultrahdr | Instagram, Threads | image | upload→download (HDR uploads) | MPF APP2 + XMP `hdrgm:` (Ultra HDR / JPEG_R) secondary gain-map JPEG appended | Second JPEG after the primary EOI, referenced by MPF | HDR photo; a legitimate "data after EOI". Must not be flagged as appended payload | Parse MPF; check the 2nd image is a gain map (XMP `hdrgm:Version`) | Since 2024-03-26 | verified (Meta rollout) / unverified (survives download) | [Meta Engineering 2024-03-26](https://engineering.fb.com/2024/03/26/android/instagram-threads-hdr-photos/); [Meta ICIP 2024](https://aomedia.org/docs/ICIP-2024-Adopting-Modern-Image-Codecs-at-Scale.pdf) | device/location — weak: HDR-capable capture device only |
| meta-video-lavf | Facebook, Instagram, Messenger | video | upload→download | MP4 `moov/udta/meta/ilst/©too` (ffprobe `encoder`) + `ftyp` + `hdlr` | `ftyp isom`, minor 512, compatible `isom iso2 avc1 mp41`; `hdlr` name `VideoHandler`/`SoundHandler`; `©too` = `Lavf56.40.101` / `Lavf57.71.100` (about 2019), `Lavf58.20.100` (2020/21); likely `Lavf62.x` after 2026 [unverified] | FFmpeg-based Meta transcode | Box parse; match brand set + handler + Lavf. **Caution:** a downloader remux writes its own Lavf (gallery-dl: Lavf61/62) | 2019–2021 data; 2025 downloader example | verified (papers) | [arXiv 2402.06661 Table 10](https://arxiv.org/pdf/2402.06661); [arXiv 2304.03848 Tables VII/VIII](https://arxiv.org/pdf/2304.03848); [gallery-dl #8078](https://github.com/mikf/gallery-dl/issues/8078) (2025-08-19) | none |
| meta-fb-video-title | Facebook | video | upload→download | MP4 title tag ("Movie name", `©nam`) | `<post/video number>` | Links file to a Facebook post | Read `©nam`; numeric only | 2020/21 app versions | verified (one paper), exact box unverified | [arXiv 2304.03848 §4.3.3](https://arxiv.org/pdf/2304.03848) | identifies-post — post or video number, resolvable to the uploading account |
| meta-wa-beam | WhatsApp | video | forward / upload→download (all send paths, incl. pass-through) | MP4 top-level atom `beam` between `ftyp` and `moov` | 24-byte box `00 00 00 18 'beam' <16 bytes>`; content not decoded. ExifTool notes "beam – 16 bytes found in an iPhone video" (not parsed) | File went through WhatsApp (sending client). Strong, specific marker | Top-level box walk; four-CC `beam` (lower case per paper and ExifTool; one thesis printed "BEAM") | Seen 2019–2020 (WhatsApp 2.19.x / 2.20.x); current state unverified | verified (two independent studies) | [Victor thesis, Dec 2020](https://people.duke.edu/~ng46/El-Ali/WhattsApp%20File%20Analysis%20-%20Simon%20Jerome%20Victor%202020.pdf); [arXiv 2402.06661](https://arxiv.org/pdf/2402.06661); ExifTool 13.69 `QuickTime.pm` comment | none (16-byte payload not decoded; per-file content unknown) |
| meta-wa-video-profile | WhatsApp | video | upload→download | `ftyp` + `hdlr` + `colr` + encoder settings | `ftyp mp42`, minor 0 (MP4 input) / 1 (MOV input), compatible `mp41 mp42 isom`; `colr nclx`; no Lavf; iOS-sent: handler "Core Media Video", Baseline@L3.1 848×480 (2020/21); HD 720p since 2023 | WhatsApp transcode / re-wrap | Box parse; combine with `beam` | 2019–2023 | verified (papers) | [arXiv 2402.06661](https://arxiv.org/pdf/2402.06661); [arXiv 2304.03848](https://arxiv.org/pdf/2304.03848) | device/location — weak: sender OS (iOS "Core Media" vs Android) |
| meta-wa-jpeg | WhatsApp | image | upload→download (photo path) | JPEG header: APP0 JFIF 1.01, density units 0, 1×1; no APP1/EXIF; 4:2:0; SOF2 progressive (mobile sender) or SOF0 baseline (desktop/web sender) | `FF D8 FF E0 00 10 4A 46 49 46 00 01 01 00 00 01 00 01` (expected bytes for v1.01, units 0, 1×1; the thesis shows the first 12 bytes) | WhatsApp re-encode; the SOF type tells mobile vs desktop sender | Header bytes + no EXIF + dimension (1600 long side standard / ≤4096 HD) | 2020 test; HD since 2023 | verified (2020) / unverified (current tables) | [Risemberg thesis 2020](https://www.ucdenver.edu/docs/librariesprovider27/ncmf-docs/theses/risemberg_thesis_spring2020.pdf); [Giudice 2016](https://arxiv.org/pdf/1610.06347); [Jeon 2023](https://arxiv.org/pdf/2304.03848) | device/location — weak: sender used a phone (progressive) or desktop/web (baseline) |
| meta-wa-fname | WhatsApp | image, video | upload→download (saved on receiver) | file name pattern | Android `IMG-YYYYMMDD-WA####.jpg` (receive date + counter); video `VID-YYYYMMDD-WA####.mp4` [video unverified]; Desktop/Web `WhatsApp Image YYYY-MM-DD at H.MM.SS AM/PM.jpeg`; Web right-click: UUID v4; iOS: 4 upper-case letters + 4 digits; extension becomes `.jpeg` | Received via WhatsApp; the date is receive/send time | Regex on name (weak: names are easy to change) | 2016, 2020 | verified (image), unverified (VID) | [Risemberg 2020](https://www.ucdenver.edu/docs/librariesprovider27/ncmf-docs/theses/risemberg_thesis_spring2020.pdf); [Giudice 2016 Table II](https://arxiv.org/pdf/1610.06347) | identifies-recipient/downloader — receive date/time and a per-device counter of the receiving phone; desktop names carry the send time |
| meta-wa-sticker-exif | WhatsApp | image (WebP sticker) | export / forward | WebP `EXIF` chunk containing JSON | `{"sticker-pack-id":"<id>","sticker-pack-name":"<name>","sticker-pack-publisher":"<publisher>","emojis":[…]}`; 512×512 | WhatsApp sticker; the JSON is benign but is free text (may carry anything) | RIFF/WebP chunk walk; EXIF chunk with JSON keys; flag oversize or non-JSON content | Unknown, still in use | secondary | [WhatsApp/stickers README](https://github.com/WhatsApp/stickers/blob/main/Android/README.md); [gist](https://gist.github.com/AlenVelocity/b59f2700590e0c553e9a2778b6230dd7) | identifies-sender — pack publisher/name are free text, often a person or handle |
| meta-ai-dst | Meta AI (Imagine, Meta AI app; shown on FB/IG/Threads) | image | export (download from Meta AI) | XMP `Iptc4xmpExt:DigitalSourceType` | `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia` | Generated by Meta AI (Meta uses XMP, not C2PA) | XMP parse | Since about Feb 2024; still in 2026 | verified (IPTC examined a file) | [IPTC 2024-02-07](https://iptc.org/?p=6867); [IPTC 2026-03-18](https://iptc.org/news/ai-disclosure-on-social-media-a-work-in-progress/) | none |
| meta-ai-visible | Meta AI | image | export | visible mark in pixels, bottom left | "Imagined with AI"-style label | AI image | needs pixel decoding (OCR/template) | Dec 2023– | secondary | [TechCrunch 2023-12-06](https://techcrunch.com/2023/12/06/meta-launches-a-standalone-ai-powered-image-generator/) | none |
| meta-ai-invisible-wm | Meta AI / Muse Image (images); Meta video pipeline (AI videos, "who posted first") | image, video | export / upload→download | invisible watermark in pixels (Content Seal / custom; video via FFmpeg filter) | Payload not published (research models: 32–1024 bits) | Provenance/AI mark | **Not detectable offline** (no public detector for the production key); open research models do not read it | Images announced Dec 2023 / Feb 2024; video Nov 2025 | verified (Meta statements) | [Meta newsroom 2024-02-06](https://about.fb.com/news/2024/02/labeling-ai-generated-images-on-facebook-instagram-and-threads/); [Meta Engineering 2025-11-04](https://engineering.fb.com/2025/11/04/video-engineering/video-invisible-watermarking-at-scale/); [content-seal README](https://raw.githubusercontent.com/facebookresearch/content-seal/main/README.md) | unknown — payload not published; could carry account or session data; not readable offline |
| meta-c2pa-stripped | Facebook, Instagram | image, video | upload→download | absence of APP11 JUMBF / C2PA `uuid` box | C2PA read on upload for "AI info", reportedly not kept in the delivered file | Absence is normal, not suspicious | — | 2024–2026 | secondary (forums, guides); no Meta statement | [TechCrunch 2024-07-01](https://techcrunch.com/2024/07/01/meta-changes-its-label-from-made-with-ai-to-ai-info-to-indicate-use-of-ai-in-photos/); [Adobe community](https://community.adobe.com/questions-712/content-credentials-and-social-media-1130519) | none |

---

## Existing public catalogues

There is **no maintained public catalogue of platform markers** for Meta (or, from what I saw, any platform).
What exists:
- **ExifTool** (Perl, GPL-1+/Artistic; 13.69 checked today). It decodes the containers (IPTC 2:40, 2:103,
  ICC desc/cprt, QuickTime boxes, JUMBF/C2PA) but has **no Meta-specific tags**: `grep` for
  Facebook/Instagram/WhatsApp/FBMD in `lib/` finds nothing. The `beam` atom is only mentioned in a comment and
  is not parsed.
- **IPTC embeddedmetadata.org social-media test results.** Tests from 2013 and 2015, plus the 2019 Facebook
  news post. Not current; no WhatsApp.
- **Hacker Factor / FotoForensics** (N. Krawetz). The best long-term observations (FBMD, 2:103, ICC change,
  file names). These are a blog, and the FotoForensics database is proprietary.
- **Papers with tables:**
  - Giudice et al. 2016 (dataset of 2,720 images, project page `iplab.dmi.unict.it`).
  - Chuman et al. 2018.
  - Jeon et al. 2023 (13 messengers, image and video tables).
  - Quinto Huamán et al. 2024 (video container features).
  - Yang et al. / Xiang et al. 2021.
  These are snapshots, mostly 2016–2021, with no update process.
- **Datasets with real platform round trips:**
  - FODB (FB/IG/WA, about 2020, no licence stated).
  - VISION (FB/WA, 2016–17, CC BY-SA 4.0).
  - Details are in our JPEG report, section 3.2.
- **JPEGsnoop** (GPL-2.0, last push 2023-08-09). It has a quantisation-signature database but no platform
  entries.

So FILia's consolidated page would be the first maintained catalogue. Each row needs a "last seen" date
because the values drift (FBMD frequency in 2022, Lavf versions, ICC profile change in 2021, encoder change
in 2024).

## Privacy

Show these markers with care:
- **FBMD (2:40)** is a stable content ID. It links every copy of a downloaded image back to Meta's records and
  survives re-uploads by other people. Show "Meta tracking ID present"; do not show the full value by default.
- **2:103** is a per-upload ID that identifies a specific upload event. Treat it like FBMD.
- **CDN file names** contain object, album or photo IDs, and in pre-2012 names the uploader's **profile ID**.
  These can be resolved to an account or post.
- **Facebook video title / "Movie name"** holds a post number, which links to the post and its author.
- **Retained IPTC rights fields** (Creator, Copyright, Credit, Source) are a person's name, kept on purpose by
  Facebook.
- **WhatsApp file names** contain the receive/send date and time and a per-device counter.
- **WhatsApp sticker EXIF** contains the publisher and pack names (free text).
- **Meta AI invisible watermark**: the payload is unknown and may include account or session data. It cannot be
  read offline, so FILia can only say "may contain".
- Low-risk markers (platform profile only): `uRGB`/`c2` ICC, `Lavf` + brand set, `beam` atom, JFIF/progressive
  header, DigitalSourceType.

## Open questions and the test uploads that would settle them

Use own test accounts with own photos and videos (licence-clean). Record app version, OS and date for each run.
1. **FBMD today.**
   - Upload the same JPEG to FB (web, iOS, Android) and IG (feed, story, DM). Download through browser "save
     as", the app's save feature, and a direct CDN URL.
   - Check whether 2:40 and 2:103 are present, the count field, and whether the 8-hex fields match file size,
     scan offsets or retrieval size. Test the hypothesis that the fields relate to progressive-scan byte
     offsets: compare with SOS positions [my hypothesis, untested].
   - Re-upload from a second account to confirm the value stays the same.
   - **Per-downloader test (main privacy question):**
     - Download the *same* post, with the *same* method, from two different accounts, logged out, and from two
       IPs/devices. Compare 2:40, 2:103 and the pixel data.
     - Pixel data: byte-diff the scan data. Identical pixel data plus identical metadata would rule out a
       per-viewer watermark for that path.
     - Repeat for an Instagram post, a Threads post, a Messenger (non-E2EE) photo, and the WhatsApp photo, HD and
       document paths.
2. **Threads, Messenger (E2EE and non-E2EE), Facebook Marketplace, WhatsApp Channels/Status:** is FBMD or
   anything else added?
3. **Current quantisation tables and scan scripts** for FB/IG/Threads/Messenger/WhatsApp (standard and HD).
   Compare with mozjpeg set 3 and jpegli. Record the exact DQT bytes as a fingerprint per platform and date.
4. **ICC today:** `uRGB` on FB and IG? Display P3 served to which clients?
5. **WhatsApp document mode:** byte-identical on Android, iOS ("Choose Photo or Video") and desktop? Is EXIF/GPS
   kept, and does iOS convert HEIC to JPEG? Same questions for Messenger file sharing (100 MB).
6. **WhatsApp `beam` atom in 2026:** still present? Same 16-byte payload for all files, or per file? On images
   (no)? Also on HD video, Status and Channels? Does a `VID-…-WA####` name appear on Android?
7. **Meta video downloads without a remuxing downloader:** use the FB "download" button and the IG app's
   save-to-camera-roll. Record the current `Lavf` version (62.x after the FFmpeg 8.0 migration?), the `©nam`
   contents, `uuid` boxes and any `udta` JSON.
8. **Meta AI exports:** is a C2PA manifest present now? Is the XMP DigitalSourceType kept after posting the
   image to FB, IG or Threads and downloading it again?
9. **C2PA passthrough:** upload a C2PA-signed JPEG and MP4 (made with c2patool and our own test certificate) to
   FB, IG, Threads, Messenger and WhatsApp (photo/HD/document). Check whether the manifest, or IPTC
   `DigitalSourceType`, survives.
10. **Instagram app-camera / "save original" files** stored on the phone: name pattern, encoder and metadata.

## Notes on confidence

- Every number from 2016–2021 papers (sizes, Lavf versions, QF ranges) is a dated snapshot. Use it as
  "consistent with Meta", never as a strict rule.
- Strong, specific offline markers: `FBMD` in 2:40, WhatsApp `beam` atom, Meta AI XMP DigitalSourceType.
- Supporting markers: ICC profile, Lavf + brand set, JFIF/progressive header, dimensions, file name.
