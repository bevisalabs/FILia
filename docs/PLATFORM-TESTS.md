# FILia – Contributed platform tests

State: 18 Dec 2026. Status: **published test list; no results yet.**

What do WhatsApp, Instagram, TikTok, Signal and the others do to a file on the way through, and
**does any of them mark the copy with who sent or who downloaded it?** That is the main question of
the platform-marker catalogue ([PLATFORM-MARKERS.md](PLATFORM-MARKERS.md), section 5) and of the
differential method of the pixel stage ([PIXEL-STAGE.md](PIXEL-STAGE.md)).

**We do not run these tests ourselves** (owner, 18 Dec 2026). This page is the list for
contributors: which files to send, through which paths, and what to record. Results come back through
the anonymous contribution path ([CONTRIBUTING-DATA.md](CONTRIBUTING-DATA.md), planned); until that
exists, keep your results locally.

**Rules for contributors.** Use only your own accounts and only the synthetic test files below. No
real photos, no real people, no real places of your own, no one else's media. Do not publish account
names, phone numbers or ids; the result records platform, path, app version, OS and date only.

## 1. The test files

Every test uses the same set, generated with open tools so that anyone can rebuild it and compare
hashes. No file contains real personal data; the GPS position and names are placeholders.

| File | Content | Carries |
|---|---|---|
| `filia-test.jpg` | 4032 × 3024 synthetic picture (gradient, fine noise, a visible label "FILia platform test v1") | EXIF (camera make/model placeholders, capture time, **GPS**), XMP (title, creator), IPTC (Creator, Copyright), an **ICC** profile (Display P3), a **C2PA** manifest |
| `filia-test.heic` | the same picture as HEIC | EXIF with GPS, XMP, ICC, C2PA |
| `filia-test.png` | 2048 × 2048 with transparency | text chunk, ICC |
| `filia-test-h264.mp4` | 1920 × 1080, 10 s, H.264, AAC stereo audio (two tones, one at 18 kHz) | `©xyz` location placeholder, title, creation time |
| `filia-test-hevc.mov` | 1920 × 1080, 10 s, HEVC (`hvc1`), AAC audio | as above |

**How to generate them (reproducible).** A script will be added to the repository (planned); the
steps, with pinned tool versions recorded next to each file's SHA-256:

1. Picture: ImageMagick with a fixed seed, for example
   `magick -seed 1 -size 4032x3024 gradient:'#1e4f8c-#e8b04a' \( -size 4032x3024 xc: +noise Gaussian -colorspace gray \) -compose softlight -composite -gravity center -pointsize 160 -annotate 0 'FILia platform test v1' base.png`.
2. JPEG and HEIC: `magick base.png -quality 92 filia-test.jpg`; `heif-enc -q 90 base.png -o filia-test.heic` (libheif).
3. ICC: embed a freely licensed Display P3 profile (for example from the Compact-ICC-Profiles project,
   pinned by SHA-256) with `exiftool "-ICC_Profile<=DisplayP3.icc"`.
4. Metadata with exiftool: `-Make=FILiaTest -Model=Synthetic -DateTimeOriginal="2026:01:01 12:00:00"
   -GPSLatitude=48.8584 -GPSLatitudeRef=N -GPSLongitude=2.2945 -GPSLongitudeRef=E
   -XMP-dc:Title="FILia platform test v1" -XMP-dc:Creator="Test Creator"
   -IPTC:By-line="Test Creator" -IPTC:CopyrightNotice="CC0 test file"`.
5. C2PA: `c2patool filia-test.jpg -m manifest.json -o filia-test.jpg -f` with the sample test
   certificate that ships with c2patool (never a real identity); same for the HEIC and the MP4.
6. PNG: `magick -seed 2 -size 2048x2048 plasma:fractal -alpha set -channel A -evaluate set 60% +channel filia-test.png`.
7. Videos: FFmpeg with deterministic output:
   `ffmpeg -f lavfi -i testsrc2=size=1920x1080:rate=30:duration=10 -f lavfi -i "sine=frequency=440:duration=10" -f lavfi -i "sine=frequency=18000:duration=10" -filter_complex "[1][2]amix=inputs=2[a]" -map 0:v -map "[a]" -c:v libx264 -preset medium -crf 20 -c:a aac -b:a 160k -fflags +bitexact -metadata title="FILia platform test v1" filia-test-h264.mp4`;
   the same with `-c:v libx265 -tag:v hvc1` for `filia-test-hevc.mov`; location with
   `exiftool -Keys:GPSCoordinates="48.8584 2.2945"`.
8. Record `sha256sum` of every file. C2PA signatures contain a time stamp, so signed files differ per
   run; contributors use the published set, or note their own hashes.

## 2. The paths

For every platform, try each path the platform offers:

- **Photo** (the default send or post), **HD** (high quality, original, "HD", 原图), **send as
  file/document**;
- **download/save** on the receiving side (app "save", web download, the CDN URL where visible);
- **forward** to a third chat or account, then save again;
- **two-account comparison** (the owner's main question): the *same* post or message downloaded with
  the *same* method by **two different accounts**, and once **logged out** where possible, from **two
  devices** (two downloads per account: A1, A2, B1, B2). "A1 = A2, B1 = B2, A ≠ B" means the copy
  follows the account.

## 3. What to record per run

For the input and every output file:

- **bytes identical?** (SHA-256 of input and output; of every two-account copy);
- dimensions, file size, file name as delivered;
- JPEG: **quantisation tables** (DQT bytes), **progressive or baseline**, chroma subsampling, list of
  APPn/COM blocks;
- **metadata blocks** present: EXIF (GPS kept?), XMP, IPTC, ICC (which profile), MakerNotes;
- **C2PA kept?** (`c2patool --detailed`), and IPTC Digital Source Type;
- Meta: **FBMD** in IPTC 2:40 and the **2:103** value (compare across accounts!);
- MP4/MOV: box list (`MP4Box -diso` or `ffprobe`), `ftyp`, `hdlr` names, `udta`/`meta`/`uuid`
  boxes, **encoder strings** (`Lavf…`, `©too`), comments (TikTok `vid:`), audio kept and its
  sample rate (does 18 kHz survive?);
- app version, OS and version, date, the path used.

Tools: `exiftool -a -G1 -s -ee`, `mediainfo --Full`, `ffprobe -show_format -show_streams`,
`MP4Box -diso`, `c2patool`, and `filia inspect` on both files.

## 4. Platforms

"Open questions" link to [PLATFORM-MARKERS.md section 5](PLATFORM-MARKERS.md#5-open-questions-and-the-test-plan)
(by number) and to the platform's group section.

| Platform | Paths to test | Open questions |
|---|---|---|
| WhatsApp | photo, HD, document; video, HD video; Status; save; forward; two accounts | 1, 3, 6, 10; [Meta](PLATFORM-MARKERS.md#21-meta-facebook-instagram-whatsapp-messenger-threads-meta-ai) |
| Instagram | feed post, story, Reel, DM photo; save to camera roll, web download; two accounts, logged out | 1, 2, 8, 9, 10; [Meta](PLATFORM-MARKERS.md#21-meta-facebook-instagram-whatsapp-messenger-threads-meta-ai) |
| Facebook | post photo (web, iOS, Android), HD, video; "save as", app download, CDN URL; two accounts, logged out (**first test**) | 1, 2, 8, 9, 10; [Meta](PLATFORM-MARKERS.md#21-meta-facebook-instagram-whatsapp-messenger-threads-meta-ai) |
| Messenger | photo, HD, file; non-E2EE and E2EE chats; save; forward; two accounts | 1, 3, 10; [Meta](PLATFORM-MARKERS.md#21-meta-facebook-instagram-whatsapp-messenger-threads-meta-ai) |
| Threads | post photo and video; download; two accounts, logged out | 1, 8, 10; [Meta](PLATFORM-MARKERS.md#21-meta-facebook-instagram-whatsapp-messenger-threads-meta-ai) |
| TikTok | video post, Photo Mode; in-app "Save video", web download; the app's upload copy on the phone; two accounts | 7, 8; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |
| Telegram | photo, HD, file; Android, iOS, Desktop; channel post; save; forward; two accounts | 3, 4; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Signal | photo (standard, high quality), file (Android file picker); Android, iOS, Desktop; save; forward | 3, 5; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Snapchat | snap photo and video, chat, Memories export, Spotlight download; Android and iOS | 12; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |
| YouTube | video and Short upload; Studio "Download"; two accounts | 8, 11; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |
| X | photo (app and web), PNG with and without alpha, video; save; DM; two accounts, logged out | 8, 10, 13; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |
| iMessage | photo, "send original" / low-quality mode, file; location on and off; save; forward | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Discord | attachment (photo, video), CDN URL vs media proxy; save; two accounts | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| WeChat | photo, 原图 (original), file; Moments post; save; forward; two accounts | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| LINE | standard, original, file; save; forward | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Viber | compressed, file; save; forward | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Threema | photo, "Original", file; Android and iOS; save | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Google Messages (RCS) | photo, HD, HD+; RCS vs MMS fallback; save | 3, 18; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Teams | chat attachment, channel post, inline image; download; two accounts | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| Slack | file upload, inline image; download; two accounts | 3; [messengers](PLATFORM-MARKERS.md#23-messengers-signal-telegram-threema-imessage-discord-wechat-viber-line-google-messages-teams-slack) |
| LinkedIn | post photo, video, document post; download; two accounts, logged out | 8; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |
| Pinterest | pin image (each size variant, JPEG vs WebP), video pin; download; two accounts, logged out | 8, 13; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |
| Reddit | image post (`i.redd.it` vs `preview.redd.it`), video (`v.redd.it`); download; two accounts, logged out | 10, 13; [TikTok and others](PLATFORM-MARKERS.md#22-tiktok-youtube-snapchat-x-pinterest-linkedin-reddit-and-yt-dlp) |

## 5. Where results go

Through the contribution bundle ([CONTRIBUTING-DATA.md](CONTRIBUTING-DATA.md), "platform test
results"), never with account names. Accepted results enter the catalogue with confidence "verified
by contributed test", the date and the path; pixel differences between the two-account copies are
analysed with `filia compare` once it exists ([PIXEL-STAGE.md](PIXEL-STAGE.md), planned, paused).
