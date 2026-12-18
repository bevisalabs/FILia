# Video steganography: techniques, detection and test data

Status: research report, 2026-12-18. No code or repository was changed.
Scope: video files (MP4/MOV/MKV/WebM; H.264, HEVC, AV1, VP9) as people receive them from TikTok,
Instagram, WhatsApp, Telegram, Signal, YouTube and Snapchat. JPEG still images are covered by the
sister report `reports/JPEG steganography techniques detection and test data.md`; this report
refers to it where methods overlap (cover art, thumbnails, DCT-domain steganalysis).

How to read the confidence marks:

- **[checked]** – I opened or searched the source during this research (December 2026).
- **[memory]** – well-known in the literature, cited from memory, link or details not re-checked.
- **[unverified]** – plausible, but I found no reliable source. Do not rely on it before testing.

---

## 0. Summary and prioritised recommendations

### The five findings that matter

1. **Almost everything that hides data in real-world video files is at container level, not codec
   level.** Public tools append data after the end, put it into unused parts of `mdat`, into
   reserved fields, extra boxes, extra tracks or metadata. All of these can be found by
   deterministic rules. Academic codec-level methods (motion vectors, prediction modes,
   coefficients) exist, but I found no public, maintained tool that people actually use, and no
   threat report of malware using them.
2. **Platform re-encoding destroys codec-level and container-level hidden data.** A video that went
   through TikTok, Instagram, YouTube, or the normal "send as video" path of a messenger was
   decoded and encoded again. Only robust watermarks survive (SynthID, TikTok's invisible
   watermark, Video Seal). They are designed to be undetectable without the owner's detector, and
   FILia cannot find them offline.
3. **The exception is "send as file / document"** (WhatsApp, Telegram, Signal) and some pass-through
   cases (one study saw WhatsApp for Android deliver a video unchanged). There the original bytes
   arrive, with any payload intact. These files are the realistic carrier, and they do *not* look
   like platform output.
4. **Platforms add their own identifiers.** TikTok downloads carry a per-video ID in the comment
   field (`vid:…`), sometimes `aigc_info` and `vid_md5`, and an FFmpeg `Lavf` tag. C2PA manifests
   sit in a `uuid` box. These are "hidden data" in the sense of the owner's question and FILia can
   report them, but they must be Info-level provenance findings, never alarms.
5. **Codec-level video steganalysis is not ready for a 1e-4 false-alarm gate.** Published detectors
   (AoSO, NPELO, MVC, deep networks) are tested with the same encoder and settings for cover and
   stego. They need a (partial) decoder, and they break on cover-source mismatch. There is no
   public benchmark dataset. Do not plan a "video M6" now.

### Recommendations for FILia (rules), in priority order

| # | Add | Why | Cost |
|---|---|---|---|
| R1 | **Sample-table coverage check**: every byte of `mdat` (and of the file) must be referenced by a sample of some track or belong to a known box. Report unreferenced regions with size, entropy and any signature inside. Same idea for Matroska (bytes outside known elements, large `Void`). | Finds tcsteg-style hidden volumes and "slack" hiding. The author of tcsteg names this as its weak point. | cheap: tables only, no decode |
| R2 | **Data after the end** of the last top-level box / EBML segment, typed by signature (ZIP, 7z, PE, script, high-entropy blob). | Finds all EOF-injection tools (OurSecret, OmniHide, BDV DataHider, Masker …). Probably already partly present; make sure it covers MOV, fragmented MP4, MKV, WebM. | cheap |
| R3 | **Stream-size accounting**: sum of sample sizes of all tracks + box overhead vs file size; declared bitrate × duration vs payload. | The one check that already exposed tcsteg files in practice (MediaInfo). | cheap |
| R4 | **Reserved fields and flags must be zero** in the common boxes (`mvhd`, `tkhd`, `mdhd`, `hdlr`, `stsd` entries, version/flags words). | Published detection of OpenPuff's MP4 mode works exactly this way. | cheap |
| R5 | **Unknown / oversized boxes**: unknown four-CCs, `uuid` boxes with a UUID not on a whitelist (C2PA, XMP, spherical video, PIFF, vendor boxes), large `free`/`skip`/`udta` with non-zero high-entropy content. | Generic catch for home-made hiding. Needs a whitelist built from real phones and platforms. | cheap |
| R6 | **Track and stream anomalies**: tracks that are disabled, have no edit-list presence, zero duration, unknown handler type, or are data/subtitle/metadata tracks with a large byte share; MKV attachments (report every attachment; flag non-font, non-image MIME types and executables); more tracks than expected. | Extra tracks and attachments are the easiest "legal" hiding place and survive remuxing. | cheap |
| R7 | **Metadata payload checks**: size and entropy of each `ilst`/`udta`/XMP/Matroska tag; long base64/hex strings; cover art (`covr`, MKV cover attachment) handed to the image pipeline, including M5/M6 when the user opted in. | Overlaps M4. Cover art is a full JPEG/PNG and can carry image stego. | cheap |
| R8 | **Bitstream walk without decoding** (see M7): NAL / OBU type census, reserved or unspecified unit types, SEI `user_data_unregistered` with unknown UUID and large size, filler units whose content is not 0xFF, bytes after the RBSP trailing bits, sample size not equal to the sum of its NAL lengths. | Finds payloads inside the elementary stream that every decoder skips. Also finds many exploit-style malformed streams. | linear scan |
| R9 | **Platform provenance, Info level**: recognise TikTok (`vid:` comment, `aigc_info`, `vid_md5`, `Lavf58.76.100`), FFmpeg/Lavf writers, C2PA `uuid` box, YouTube/Google writer strings, and name them in the report. | Answers "what did the platform add". Also turns noise into context: a file that matches a platform profile exactly has a low prior for hidden data. | cheap |
| R10 | **Profile consistency**: a file that claims a platform layout but has extra boxes, trailing data, or tracks is more suspicious than an unknown layout. | Post-download tampering breaks the fingerprint. Container forensics papers show layouts are very stable per platform and app version. | via M3 features |
| R11 | **Type mismatch**: a `.mp4` that is HTML/HTA/script/APK/PE. | The dominant real-world "malicious video" in 2024–2025 threat reports is not a video at all. Likely exists already; add test cases from the reports in section 1.8. | cheap |

### Recommendations for M7 (compressed segments)

1. **Do not feed raw NAL-unit byte entropy as the main signal.** CABAC/CAVLC output is already
   close to 8 bits per byte. An encrypted payload placed where slice data should be is not
   separable by byte statistics. What separates is *syntax position*: data in places the decoder
   does not consume.
2. **Features per unit (H.264/HEVC NAL, AV1 OBU, VP9 frame)**: unit type; size and size rank within
   the GOP; header fields (ref idc, temporal id, forbidden bit); reserved/unspecified type flag;
   SEI payload type, UUID known/unknown, payload size and entropy; filler content check; count of
   emulation-prevention bytes per kB (encrypted data inserted without escaping gives start-code
   and escape anomalies); trailing bytes after stop bit; cabac_zero_words count; parameter-set
   changes mid-stream; mismatch between sample size and NAL lengths; for AV1 `OBU_METADATA` type,
   `OBU_PADDING` size, reserved OBU types; for VP9 hidden/skippable frames in superframes.
3. **Aggregate to one row per file** (max, share, counts). A video has thousands of units. A
   per-unit false-alarm rate of 1e-4 would flag almost every long video. The gate applies per file.
4. **Training positives**: generated payload-in-NAL samples (own generator, FFmpeg bitstream
   filters), mutated parameter sets, H26Forge-style malformed streams, OSS-Fuzz reproducers.
   **Negatives**: native phone videos, the same videos after platform round trips, FFmpeg re-encodes
   with randomised settings, FATE samples as "weird but benign".
5. **Be explicit in the model card**: M7 detects "something is stored in or broken in the bitstream
   structure". It does **not** detect motion-vector, prediction-mode or coefficient steganography.
6. **Expect the rules to win.** Most of the features above are exact syntax violations. Rules R1–R8
   will probably catch them at zero false alarms. M7 earns its place only for graded cases
   (unusual SEI sizes, odd unit-size patterns). Measure this against the rules-alone baseline as
   the project rules require.

### What not to build now

- A codec-domain video steganalysis model (motion vectors, intra modes, DCT). See section 3.2.
- Detection of SynthID, TikTok or other proprietary invisible watermarks. Not possible offline.
- Audio checks, except as a note for later: an ultrasonic-band energy check is cheap and realistic
  (section 1.7).

---

## 1. Techniques: how data is hidden in video

Each subsection ends with a table: domain, survival after platform re-encoding, detectability,
public implementation and licence.

### 1.1 Container level (MP4/MOV, Matroska/WebM)

MP4/MOV is a tree of boxes (atoms). Players read `moov` (tables) and follow sample offsets into
`mdat`. Everything they do not follow is ignored. Matroska/WebM is an EBML tree with the same
property: unknown elements and `Void` elements are skipped.

Hiding places:

- **After the end** of the last box/segment (EOF injection). Sloan and Hernandez-Castro analysed
  several video stego tools and found that they all append or inject data with fixed signatures,
  detectable by simple pattern rules. Keywords of the paper: EOF injection, signature. It includes
  a signature script for OurSecret. [checked: abstract and metadata, PeerJ CS 2015,
  https://peerj.com/articles/cs-7 ; full text was not retrievable (HTTP 403), tool list beyond
  OurSecret is from memory: OmniHide Pro, BDV DataHider, Masker, StegoStick, Max File Encryption.]
- **Unreferenced space inside `mdat`.** tcsteg (Martin Fiedler, 2011) puts a TrueCrypt volume
  inside a playable MP4: a new `mdat` spans the encrypted volume and the real media, `stco` offsets
  are rewritten, the hidden-volume header stays at offset 65,536. The author lists the weaknesses
  himself: file size versus bitrate, random data from offset 65,536, a repeated copy of the first
  64 KiB of media data, and space in `mdat` not referenced by any chunk offset table. A user
  detected such files by comparing stream sizes with file size in MediaInfo. [checked:
  https://keyj.emphy.de/real-steganography-with-truecrypt/ , 2011-02-24, update 2012.] An academic
  analysis exists: Ramirez and Fernandez, "MP4 Steganography: Analyzing and Detecting TCSteg",
  2016, DOI 10.1145/2978178.2978181 [checked: abstract only]. The same layout works with VeraCrypt.
- **Reserved fields, flags and semi-redundant fields.** OpenPuff's MP4 mode changes reserved/flag
  space of several atoms instead of appending data. A published detector reads the reserved space
  of multiple atoms and reports 100% detection on 1,043 MP4 files (single study, self-reported).
  [checked: secondary listing "Steganalysis of OpenPuff through atomic concatenation of MP4 flags",
  venue not confirmed.] Capacity is tiny (bytes to kilobytes per file), which is why OpenPuff uses
  carrier chains.
- **Extra or unknown boxes**: `free`, `skip`, `wide`, `udta`, `uuid` with a private UUID, unknown
  four-CCs, oversized `stsd` extensions. Players ignore them.
- **Extra tracks and streams**: a second video track that is disabled or outside the edit list, a
  data track (`mett`, `text`, `tmcd`, `gpmd`-like), subtitle tracks (`tx3g`, WebVTT, ASS in MKV),
  timed metadata. In Matroska also **attachments** (any file with a MIME type; normally fonts and
  cover images) and `Tags`.
- **Metadata**: iTunes-style `ilst` items (comment, description, lyrics, cover art `covr`), XMP in
  a `uuid` box, QuickTime `mdta` keys, Matroska tags. Cover art is a complete JPEG or PNG and can
  itself carry image stego (see the JPEG report).
- **Polyglots**: MP4 is tolerant about what precedes or follows the box tree in practice; MOV-style
  files do not need `ftyp` first. A file can be a valid video and a valid ZIP/PDF/HTML at once.
  Tools: Mitra, truepolyglot (already in PLAN.md). The fake `.mp4` files in section 1.8 are a
  simpler variant: not a video at all.
- **Fragmented MP4 / streaming segments**: `moof`/`traf`/`trun` with unreferenced bytes in each
  fragment's `mdat`, `emsg` event boxes, `sidx` gaps.

| Item | Value |
|---|---|
| Domain | file structure |
| Survives platform re-encoding | **No.** Platforms rebuild the container. Survives "send as file" and any plain copy or remux only partly (remux drops unreferenced data, keeps tracks and often metadata). |
| Detectability | High with rules R1–R7. No model needed. Main risk is false alarms from vendor boxes and benign trailers. |
| Public implementations | tcsteg (Python script, **no licence stated** → do not copy code; re-implement the layout for sample generation). OpenPuff (closed-source freeware, Windows; crypto library LGPL) [checked: Wikipedia summary]. OurSecret, OmniHide, BDV DataHider, Masker (closed, commercial or freeware) [memory]. DeEgger Embedder (appends) [unverified]. Mitra (MIT) and truepolyglot for polyglots [memory, already used by the project]. FFmpeg/mkvtoolnix can add tracks, attachments and metadata. |

### 1.2 Bitstream syntax level (inside the elementary stream, no codec maths)

Between "container" and "codec" there is a layer most stego surveys skip, and it is the one M7
targets. H.264/HEVC streams are sequences of NAL units; AV1 streams are sequences of OBUs.

- **SEI `user_data_unregistered`** (H.264 SEI type 5, HEVC the same): a 16-byte UUID plus free
  bytes. x264 writes its version and settings there, so the type is very common and benign. Any
  size is legal. FFmpeg can insert it with the `h264_metadata` bitstream filter [memory].
- **SEI `user_data_registered_itu_t_t35`**: closed captions, HDR10+, Dolby metadata. Benign users
  exist, payload is free-form.
- **Filler data NAL units** (H.264 type 12, HEVC type 38) and `cabac_zero_words`: padding that
  should be 0xFF / 0x0000 03. Non-padding content is a clean signal.
- **Reserved and unspecified NAL types** (H.264 types 0, 16–18 and 22–31; HEVC 41–47 reserved,
  48–63 unspecified) [memory; check against the standards]. Decoders drop them.
- **Bytes after `rbsp_trailing_bits`** in a slice, or a sample whose size is larger than the sum of
  its length-prefixed NAL units.
- **AV1**: `OBU_METADATA` with unregistered types, `OBU_PADDING`, reserved OBU types, tile-list
  OBUs. **VP9**: hidden frames inside superframes, bytes after the frame, skippable frame types.
- **Redundant parameter sets** (many SPS/PPS with unused IDs) and redundant pictures.

| Item | Value |
|---|---|
| Domain | elementary-stream syntax |
| Survives platform re-encoding | **No.** Survives remuxing (MP4 ↔ MKV) because the stream is copied. |
| Detectability | High with a NAL/OBU walker (R8, M7 features). No decode needed. |
| Public implementations | No dedicated stego tool found. FFmpeg bitstream filters (`h264_metadata`, `hevc_metadata`, `filter_units`) are enough to generate samples (FFmpeg: LGPL-2.1+ or GPL depending on build; use as a tool at data-prep time only). |

### 1.3 Codec level: H.264/AVC and HEVC

These methods change encoder decisions so that the stream stays fully valid. Three stages in the
literature: plain modification, distortion-minimising (STC-coded) embedding, and
statistics-preserving embedding. Overviews: Bouzegza et al., "A comprehensive review of video
steganalysis", IET Image Processing 2022 [checked: listing]; a 2023 survey of compressed-domain
video steganography in Multimedia Tools and Applications, DOI 10.1007/s11042-023-14844-w [checked:
listing]; deep-learning steganalysis review arXiv 2308.04522 (v3 March 2024) [checked].

- **Motion vectors (MV).** The most studied domain. Message bits change the least significant bit
  or the search result of motion estimation. Early: Xu et al. 2006, Aly 2011 (TIFS). Adaptive:
  Yao et al. 2015 (distortion definition for MV stego), Cao et al. 2015 (optimised motion-estimation
  perturbation), Zhang, Cao, Zhao 2016 (MVMPLO: keeps MVs locally optimal to defeat AoSO/NPELO)
  [all memory]. Cost-assignment principles: arXiv 2209.01744 (2022) [checked: listing].
- **Intra prediction modes (IPM).** Change the 4×4/8×8 intra mode (H.264) or the 35 angular modes
  (HEVC) to carry bits. Hu et al. 2007, Yang et al. 2011, Bouchama et al. 2012 [memory].
- **Inter partition modes / CU-PU-TU structure (HEVC).** Bits choose the block partition. Several
  HEVC papers 2018–2024; a 2026 arXiv paper (2602.11547) targets CU block structure and IPM
  steganalysis with a transformer network, which shows the domain is still active [checked: listing].
- **Quantised DCT/DST residual coefficients.** ±1 changes of quantised coefficients, with
  compensation to stop intra-frame drift (Ma et al., TCSVT 2010) [memory]. This is the closest
  relative of JPEG stego; see the JPEG report for the cost-function ideas (UNIWARD/UERD style).
- **Entropy-coding level.** CAVLC codeword substitution (Xu and Wang, TIFS 2014, data hiding in
  encrypted H.264 by replacing codewords of equal length); CABAC bin-string substitution, e.g. of
  MVD sign/suffix bins, and trailing-ones sign bits [memory]. Bitrate stays the same and no full
  re-encode is needed.
- **Quantisation parameter (QP) and other syntax elements**: macroblock QP deltas, reference frame
  index, skip flags, deblocking parameters. Low capacity, little steganalysis literature [memory].

| Item | Value |
|---|---|
| Domain | encoder decisions inside a valid stream |
| Survives platform re-encoding | **No.** A new encoder makes new decisions. A robust variant must work in pixels (1.5). |
| Detectability | Medium in the lab with matched training (section 3.2); poor in the wild. Needs entropy decoding of the stream (motion vectors, modes), i.e. most of a decoder. |
| Public implementations | Very few. `OpenH264-RealTime-steg` (GitHub HassanMohamedGit, linked from a 2024 MTAP paper, DOI 10.1007/s11042-024-18651-9; OpenH264 itself is BSD-2-Clause; **licence of the stego fork not verified**) [checked: listing]. `phasm-core` (Rust crate with H.264 MV code, **GPL-3.0-only**) [checked: docs.rs source header]. `jm19.0_watermarking` (fork of the JM reference software; JM has its own ITU/ISO terms; licence unclear) [checked: listing]. MSU StegoVideo (closed, Windows, pixel/DCT domain, free for non-commercial use) [memory, unverified]. Most papers publish no code. |

### 1.4 Codec level: AV1, VP9, VVC

Very little work. One paper introduces AV1 codec-level stego by changing intra-prediction angles
("Introducing AV1 Codec-Level Video Steganography", up to 1,024 characters in a 40-second clip at
about 37.5 dB PSNR; year not confirmed) [checked: secondary listing]. I found no VP9-specific
stego or steganalysis papers and nothing usable for VVC/H.266. This matters because YouTube and
Instagram deliver VP9 and AV1: there is essentially no published steganalysis for what those
platforms serve. Same survival and detectability as 1.3.

### 1.5 Robust video stego and watermarking (survives transcoding)

To survive a platform, the data must live in the pixels (or audio), spread widely, with strong
error correction. Capacity drops from kilobits per frame to a few bits per frame or per clip.

- **Robust stego for social sharing.** Fan, Zhang and Zhao, "Robust video steganography for social
  media sharing based on principal component analysis", EURASIP J. Inf. Security 2022, DOI
  10.1186/s13635-022-00130-z: chooses robust embedding regions by PCA and pre-processes for
  different transcoders [checked: abstract]. A preprint combines adaptive quantisation index
  modulation with pseudo-noise synchronisation and tests H.264, H.265 and VP9 recompression
  [checked: listing, venue unknown]. Generative: "From Covert Hiding to Visual Editing: Robust
  Generative Video Steganography", arXiv 2401.00652 [checked: listing].
- **Deep watermarking.** Meta **Video Seal** (December 2024; code, weights and training code under
  the **MIT licence**; later models ChunkySeal and PixelSeal, December 2025)
  [checked: https://github.com/facebookresearch/videoseal , arXiv 2412.09492]. RivaGAN (in the
  `invisible-watermark` Python package, MIT) and Google's DVMark (no public code) [memory].
- **Data-as-video.** "Infinite Storage Glitch" (Rust, **GPL-3.0**, archived) stores any file as a
  visible black-and-white block pattern that survives YouTube compression [checked: listings].
  Not hidden, but it is "a payload in a video" that only pixel analysis sees.

| Item | Value |
|---|---|
| Domain | decoded pixels (and audio samples) |
| Survives platform re-encoding | **Yes, by design**, at low capacity. |
| Detectability | Low for FILia. Needs full decode and a pixel-domain model; proprietary marks need the owner's key or detector. Visible block patterns are easy but out of scope. |
| Public implementations | Video Seal (MIT), invisible-watermark/RivaGAN (MIT), Infinite Storage Glitch (GPL-3.0, tool use at data-prep only). Research code for robust stego mostly unpublished. |

### 1.6 Platform and AI watermarks, provenance, platform-added identifiers

- **C2PA / Content Credentials in video.** For MP4/MOV the manifest store is a top-level `uuid`
  box with UUID `D8FEC3D6-1B0E-483C-9297-5828877EC481`; hard binding uses a BMFF hash assertion
  (`c2pa.hash.bmff.v2` / `.v3`) that excludes the manifest box. [checked: C2PA specification 2.2,
  https://c2pa.org/specifications/specifications/2.2/specs/C2PA_Specification.html , and a Google
  header that quotes the UUID; AWS MediaConvert writes the box after `ftyp` and before `moov`.]
  The reference implementation `c2pa-rs` is MIT OR Apache-2.0 [memory], so FILia may use it; a
  simple recogniser of the box is enough for a first step. A C2PA box is large (kilobytes to
  megabytes with thumbnails and certificates). Without a whitelist entry it would look like a
  high-entropy unknown `uuid` box.
- **YouTube** shows "Captured with a camera" when an upload carries C2PA 2.1+ data from a
  supporting device (October 2024) [checked: https://support.google.com/youtube/answer/15446725].
  The served streams are re-encoded; I found no statement that YouTube embeds the manifest in what
  it serves [unverified].
- **TikTok** reads C2PA to label AI content and attaches Content Credentials that "remain on
  content when downloaded" (May 2024). In November 2025 it announced **invisible watermarks** on
  content made with its AI tools and on uploads with C2PA data, readable only by TikTok
  [checked: https://newsroom.tiktok.com/advancing-ai-transparency-and-literacy and
  https://newsroom.tiktok.com/more-ways-to-spot-shape-and-understand-ai-content ]. A July 2026
  post says over 3 billion videos were labelled using credentials, creator labels and the
  watermark [checked: search summary]. The algorithm is not public.
- **TikTok file identifiers.** A forensic study of 30 cases (Workshop on Digital Forensics 2026,
  CEUR Vol-4329, paper 2, CC BY 4.0) found in every downloaded file a `Comment` of the form
  `vid:v24044gl0000…` (a unique video ID, also used as the file name on iOS), encoder
  `Lavf58.76.100`, major brand `isom`-style "MP4 Base Media v1", AAC-LC stereo 44.1 kHz at 128
  kbit/s, and in some files `aigc_info` (`{"aigc_label_type":0}`) and `vid_md5` (32 hex digits).
  Location and device metadata of the original are gone. Files prepared for upload by the app
  carry JSON in `Artwork`/`Information`/`Description` (product "tiktok"/"aweme", device model,
  import path, an MD5) and encoder `bytevehwavc` or `Lavf57.71.100`
  [checked: https://ceur-ws.org/Vol-4329/paper2.pdf , full text read].
- **Google SynthID** is embedded in every frame of Veo videos (May 2024). Detection is through
  Google's SynthID Detector portal, which accepts MP4 according to later reports
  [checked: https://deepmind.google/blog/watermarking-ai-generated-text-and-video-with-synthid/ and
  search summaries of 2025–2026 Google posts]. No offline detector is public.
- **OpenAI Sora** videos carried C2PA metadata and a visible watermark; an independent test in 2025
  found the metadata missing in some download variants; OpenAI's help pages now describe C2PA plus
  SynthID; the Sora product is reported as ended in April 2026 [checked: search summaries only,
  treat as unverified detail].
- **Meta (Instagram, Facebook).** February 2024: invisible watermarks and IPTC/C2PA metadata for
  images from Meta AI; for video and audio Meta relied on creator disclosure at that time
  [checked: https://about.fb.com/news/2024/02/labeling-ai-generated-images-on-facebook-instagram-and-threads/].
  Video Seal is Meta's research release; I found **no source** that Instagram embeds an invisible
  per-user or per-download ID in ordinary Reels [unverified].
- **Snapchat** adds a *visible* ghost-with-sparkle watermark to AI images on export (April 2024)
  [checked: TechCrunch 2024-04-17]. Nothing found on invisible marks or video metadata [unverified].
- **Messengers.** I found no evidence that WhatsApp, Signal or Telegram embed hidden identifiers in
  the video *file*. Their traces are the transcoder's fingerprint (resolution, profile, encoder
  string, box order) and the file name pattern [unverified beyond the studies in section 2].

| Item | Value |
|---|---|
| Domain | metadata/`uuid` box (C2PA, IDs) or pixels (invisible watermarks) |
| Survives re-encoding | Metadata: no, unless the platform re-attaches it. Pixel watermarks: yes. |
| Detectability | Metadata and boxes: trivial, rule-based. Pixel watermarks: not offline. |
| Public implementations | c2pa-rs / c2patool (MIT OR Apache-2.0). Video Seal (MIT). SynthID video: none. |

### 1.7 Audio track: stego, watermarks and ultrasonic beacons

Audio is deferred in the project, so this is brief.

- **Classic audio stego** in the audio track (LSB in PCM, MP3/AAC coefficient or Huffman-table
  methods, echo hiding) does not survive platform audio re-encoding. Almost all platform video
  carries AAC-LC; PCM tracks are rare outside camera MOV files.
- **Ultrasonic beacons (owner idea).** Arp, Quiring, Wressnegger and Rieck, "Privacy Threats
  through Ultrasonic Side Channels on Mobile Devices", EuroS&P 2017: commercial systems
  (SilverPush, Lisnr, Shopkick) put signals in the **18–20 kHz** band of audio content; 234 Android
  apps were listening for SilverPush beacons; beacons were found in 4 of 35 stores, none in the
  TV streams tested [checked: summaries of
  https://vamos.mlsec.org/docs/2017a-eurosp.pdf].
  **Survival:** a beacon needs the band to exist. Audio at 44.1/48 kHz can carry it, but AAC
  encoders low-pass the signal at low and medium bitrates (often around 15–17 kHz at 96–128
  kbit/s; depends on the encoder) [memory, unverified per platform]. So beacons are most likely in
  original files and in high-bitrate re-encodes, and usually gone after a messenger.
  **Check (cheap, CPU, later):** decode the audio, take a spectrogram, compare energy in
  17.5–22 kHz with the band just below, and look for narrow tones or frequency-shift patterns that
  persist over time. Normal content has almost nothing there; cymbals and some synthetic music do,
  but broadband and short. A pure-Rust AAC decoder exists (Symphonia, MPL-2.0) [memory]. The same
  check at the low end (below 20 Hz) is possible but less useful: AAC and phone speakers remove it.
- **Audio watermarks** (Meta AudioSeal, code and weights MIT since April 2024
  [checked: https://github.com/facebookresearch/audioseal]; SynthID audio; broadcast audience
  watermarks such as Nielsen and Kantar [memory]) sit in the audible band under masking. They are
  not visible in a spectrogram check and need the vendor's detector.

| Item | Value |
|---|---|
| Survives re-encoding | Classic stego: no. Ultrasonic beacons: only if the codec keeps > 18 kHz. Watermarks: yes. |
| Detectability | Beacons: good with a band-energy rule. Others: poor without a specific detector. |

### 1.8 Malware use of video files

Two different things are called "malicious video":

**A. Exploit files against decoders and parsers** (the file is the attack):

- Stagefright, Android libstagefright MP4 parsing (`tx3g`, `covr`, `stsc` and other atoms),
  CVE-2015-1538 and siblings, 2015 [memory].
- WhatsApp **CVE-2019-11931**: stack buffer overflow when parsing the elementary stream metadata
  of a crafted MP4, possible RCE [checked: https://nvd.nist.gov/vuln/detail/CVE-2019-11931].
- WhatsApp **CVE-2022-27492**: integer underflow on a crafted video file, RCE
  [checked: https://www.whatsapp.com/security/advisories/2022/].
- Android HEVC decoder CVE-2019-2107 (crafted HEVC in MP4) [memory].
- **H26Forge** (Vasquez, Checkoway, Shacham, USENIX Security 2023, "The Most Dangerous Codec in
  the World"): a tool that writes syntactically valid but semantically hostile H.264 streams;
  found kernel memory corruption in iOS, bugs in Firefox, VLC on Windows and Android hardware
  decoders; CVE-2022-22675 (AppleAVD) was exploited in the wild. The USENIX slides say MIT licence
  [checked: https://www.usenix.org/conference/usenixsecurity23/presentation/vasquez ; the LICENSE
  file in https://github.com/h26forge/h26forge was not readable from here → verify].
- libvpx CVE-2023-5217 and dav1d CVE-2024-1580 show the same class for VP8/VP9 and AV1 [memory].

These files are not stego. They show as out-of-range syntax elements, impossible sizes, parameter
sets that contradict the container, and decode errors. They are positives for M7 and M8.

**B. Video as a disguise or carrier for a payload:**

- **Fake `.mp4` that is a script.** Lumma Stealer / ClickFix chains in 2024–2025 run
  `mshta https://…/name.mp4`; the "video" holds obfuscated JavaScript/HTA content
  [checked: Cybereason via cyberpress.org summary; Seqrite February 2025 (`kyc.mp4`); Cato Networks
  2025-05-21 (`sports.mp4`); Bitdefender on MSHTA abuse; MITRE ATT&CK T1218.005]. I could not
  confirm whether any of these were true polyglots (valid video plus script). The reports describe
  script content with a video extension.
- **EvilVideo** (ESET, July 2024): Telegram for Android up to 10.14.4 displayed an APK as a 30-second
  video preview; fixed in 10.14.5 [checked:
  https://www.welivesecurity.com/en/eset-research/cursed-tapes-exploiting-evilvideo-vulnerability-telegram-android/].
  Again a type mismatch, not a video.
- **Appended payloads and polyglots** in real video files: plausible and supported by generic
  tools, but **I found no vendor report from 2023–2026 of malware that hides its payload inside a
  real video with codec-level steganography.** Image carriers (PNG/JPEG/BMP) dominate stegomalware
  reporting. Mark this as "not found", not "does not exist".

| Item | Value |
|---|---|
| Survives re-encoding | No. Exploit files often do not even survive the platform's own ingest. They arrive by "send as file", email, web download or app-specific bugs. |
| Detectability | A: structure rules + M7 + sandbox (M8). B: type-mismatch and trailing-data rules. |
| Public implementations | H26Forge (MIT per authors' slides, verify). OSS-Fuzz/ClusterFuzz reproducers. Exploit-DB PoCs. |

---

## 2. What the platforms do to videos

Settings change with app versions, device, network and video length. Treat every number below as
"observed at the date given". The only durable way to know is to measure (section 4.4).

| Platform | Normal path: re-encode? | Observed output | Metadata / identifiers | "As file" path | Sources |
|---|---|---|---|---|---|
| **WhatsApp** | Yes, on the sending device, when the video exceeds limits. One 2023 study saw iOS re-encode to MP4 Baseline@L3.1 848×480, while the Android output "looked like the original" (pass-through in that test). HD option up to 720p since August 2023. | H.264 + AAC in MP4. | Original camera metadata is replaced by the transcoder's container [unverified in detail]. No hidden file ID known [unverified]. An iOS-specific `beam` atom is mentioned in forensic folklore [unverified, I found no source]. | "Document" sends the original bytes, up to 2 GB. | Jeon et al., arXiv 2304.03848 (2023) [checked]; TechCrunch 2023-08-25 [checked]; WhatsApp FAQ https://faq.whatsapp.com/823886715479103/ [checked: summary] |
| **Telegram** | Yes in gallery mode, on the client, with a user-selectable quality (iOS 240p–1080p, Android four levels). | H.264 in MP4; e.g. 720×1280 at about 2.6 Mbit/s Baseline in a bug report. Colour metadata is lost. | Each quality level leaves a distinct resolution/profile fingerprint. | "Send as file" transfers the original bytes. Channels serve the same file to everyone. | Jeon et al. 2023 [checked]; bugs.telegram.org reports [checked: summaries]; third-party guide [checked, weak source] |
| **Signal** | Yes, on the client. | 2023 study: iOS → MP4 Main@L3 **568×320**; Android → MP4 Baseline@L3.1 **1280×720**. A 2024 bug report shows a small video inflated by re-encoding. | Metadata handling for video not documented in a source I could check [unverified]. | Sending as a file/document is reported to keep the original [unverified, weak source]. | Jeon et al. 2023 [checked]; Signal-Android issue 13511 [checked: summary] |
| **Instagram** | Yes, server side, always. | Direct messages in the 2023 study: MP4 `avc1`, Baseline@L3, encoder string **`Lavf58.20.100`**, resolutions such as 480×270 / 640×360 (same encoder string as Facebook and Messenger). Reels delivery: H.264 first, VP9 and AV1 for popular videos (AV1 for Reels since early 2022). | Camera metadata gone; FFmpeg writer tag. No invisible per-file ID documented [unverified]. | None. In-app saves and third-party downloaders give the served stream. | Jeon et al. 2023 [checked]; Meta Engineering 2023-02-21 https://engineering.fb.com/2023/02/21/video-engineering/av1-codec-facebook-instagram-reels/ [checked: summary] |
| **TikTok** | Yes, twice: the app re-encodes before upload, the server again for download. | Download: MP4 (ISO base media v1), H.264, about 30 fps, AAC-LC stereo 44.1 kHz 128 kbit/s, rotation 0, encoder `Lavf58.76.100`. | Adds `Comment: vid:<id>`, sometimes `aigc_info` and `vid_md5`; C2PA credentials on AI content; invisible watermark on AI-tool content (from late 2025); visible logo watermark on normal in-app saves [last point memory]. Device and location metadata removed. | None. | CEUR Vol-4329 paper 2 (WDF 2026) [checked, full text]; TikTok newsroom 2024-05-09 and 2025-11-19 [checked] |
| **YouTube** | Yes, always. | H.264, VP9 and AV1 ladders served as DASH. A file "downloaded from YouTube" is normally muxed by the downloader (yt-dlp + FFmpeg), so the container shows the downloader, not YouTube. | Original metadata not carried over; writer strings name Google [anecdotal, one Wikimedia report]. C2PA is read for the "Captured with a camera" label. SynthID on Veo-generated content. | None. | YouTube Help 15446725 (2024) [checked]; VISION and EVA-7K contain real YouTube round trips |
| **Snapchat** | Yes [unverified]. | Not documented in a source I could check. | Visible watermark on AI images (2024). Video metadata unknown [unverified]. | None known. | TechCrunch 2024-04-17 [checked] |

What this means for FILia:

1. **A file that matches a platform profile is a re-encode.** Anything hidden before upload is
   gone. Only data added *after* download can be there, and adding it changes the layout.
2. **Profiles are stable enough to recognise.** Container-structure forensics does this with
   simple models: Iuliani et al., TIFS 2019 (MP4-like container analysis) [memory]; Yang et al.,
   "Efficient video integrity analysis through container characterization", IEEE JSTSP 2020, arXiv
   2101.10795 (7,000 files, decision trees on container symbols, covers Facebook, TikTok, Weibo,
   YouTube) [checked]; Xiang et al., "Forensic Analysis of Video Files Using Metadata", CVPRW 2021,
   arXiv 2105.06361 [checked: listing]; arXiv 2402.06661 (2024, smartphone MP4 container
   authentication) [checked: listing]. This is the same kind of input M3 already uses.
3. **Platform output creates false alarms** for naive rules: FFmpeg `free` boxes, `udta` with JSON
   blobs, 32-hex-digit strings in copyright/comment fields, C2PA boxes, x264 SEI strings. All of
   these need whitelist entries before any threshold is tuned.
4. **Profiles age.** Encoder strings such as `Lavf58.76.100` change when the platform updates
   FFmpeg. Use them as Info and as model features, never as a hard rule.

---

## 3. Best detection approach

### 3.1 What rules do best

Everything in 1.1, 1.2, 1.6 (metadata part) and 1.8-B is exact structure. Rules R1–R11 in the
summary cover it. Notes on false alarms, because 1e-4 is strict:

- **Unreferenced `mdat` bytes (R1)** have benign causes: padding for alignment, a leading `wide`
  or `free` box, leftovers after editing (QuickTime edits can leave orphan samples), fast-start
  rewriting, Motion Photo / Live Photo companions, vendor telemetry that is referenced by its own
  track (GoPro GPMF, Apple `mebx`, DJI subtitle tracks). Rule: ignore runs of zeros and small gaps;
  alarm only for a region above a size threshold with high entropy **or** a recognisable file
  signature. Set the size threshold from the clean corpus.
- **Trailing data (R2)**: Samsung and Google Motion Photos, some camera firmware and broken
  downloads leave benign trailers. Type the trailer before judging it (FILia already does this for
  photos).
- **Reserved fields (R4)**: some muxers write non-zero values in reserved areas by mistake. Build
  the list of (writer, field) exceptions from VISION natives before enabling medium severity.
- **SEI and filler (R8)**: x264's settings SEI is on almost every FFmpeg-made file. Caption and HDR
  SEI are common. Filler NAL units appear in constant-bitrate broadcast captures. Alarm only for
  unknown UUID plus large size, or filler with non-0xFF content.
- **Severity ladder**: Info = provenance and oddities; Low = unusual but seen in clean data; Medium
  or higher only for (a) high-entropy or typed payload in a place no decoder reads, above a size
  threshold, (b) executable/archive/script signatures inside video structure, (c) syntax that only
  an exploit would write. Only Medium and higher count against the 1e-4 budget.

### 3.2 Codec-domain steganalysis (motion vectors, modes, coefficients)

What exists:

- **MV calibration / reversion**: Cao, Zhao, Feng, "Video steganalysis exploiting motion vector
  reversion-based features", IEEE Signal Processing Letters 19(1), 2012. Re-compress the video and
  see whether MVs "revert" [checked: listing].
- **AoSO** (add-or-subtract-one): Wang, Zhao, Wang, IEEE TIFS 2014. Checks whether each MV is still
  the local optimum of SAD among its ±1 neighbours; stego MVs often are not [memory; a 2021 paper
  confirms AoSO as a standard baseline, checked].
- **NPELO**: Zhang, Cao, Zhao, IEEE TIFS 2017. Same idea with a near-perfect estimate of the
  encoder's real cost (SAD and SATD plus rate), 36 features [checked: secondary descriptions].
- **MVC** (motion-vector consistency): Zhai, Wang, Ren, IEEE TIFS 2020. 12 features, detects both
  MV and inter-partition-mode stego [checked: DBLP and secondary]. **Generalised local
  optimality**: Zhai et al., arXiv 2112.11729 [checked]. **Skipped macroblocks**: arXiv 2310.07121
  (2023) [checked]. **HEVC predicted-MV optimality**, one-dimensional feature: arXiv 2308.06464
  (2023) [checked: listing]. Coding-cost variation features: Liu et al. 2021 [checked: listing].
- **IPM steganalysis**: Zhao et al. 2015, intra prediction mode calibration (IPMC) [memory]; 2026
  transformer on CU structure and IPM for HEVC, arXiv 2602.11547 [checked: listing].
- **DCT-domain**: Wang, Cao, Zhao 2017 (centralised error detection of DCT changes) [memory].
- **Deep networks**: Huang et al. 2020, CNN on MV planes for HEVC, also quantitative; NR-CNN (noise
  residual CNN) on decoded frames, arXiv 2305.18070 [checked: listings]. The 2023–2024 review
  (arXiv 2308.04522) states that video steganalysis has few established methods and no benchmark
  datasets, and HEVC work is limited.

Why this is not a FILia model today:

1. **Cost.** Local-optimality features need the reference frames and the residual, i.e. a full
   decode plus re-doing part of motion estimation. That is seconds per second of video on a CPU,
   far outside "≤ 5% scan time". Even extracting MVs needs CABAC decoding (FFmpeg can export them;
   pure-Rust H.264/HEVC entropy decoders are not mature) [memory].
2. **Cover-source mismatch.** Features measure "this is not what encoder X with settings Y would
   have chosen". Hardware encoders in phones, x264 presets, platform encoders (ByteDance's own,
   Meta's, Google's) all choose differently. A detector trained on x264 covers calls a phone's
   hardware encoder "stego". Papers train and test on one encoder at matched bitrates.
3. **Low prior.** The realistic carriers are files that were *not* re-encoded. There the simple
   container tools are what people use. The benefit of an expensive MV detector is small.
4. **No public benchmark and almost no public stego tools**, so the detector could only be tested on
   our own simulations. Under the project rules that is not evidence.

If the owner wants it later, the honest design is: opt-in like M6, only for files that do **not**
match a platform profile, H.264 only, using the cheapest published family (MV-domain features that
do not need pixels, such as MVC or skipped-macroblock statistics), evaluated across at least five
encoders, with a release decision on real phone and platform video at 1e-4. Expect it to fail the
gate.

**Calibration by re-compression** (decode, re-encode with the same parameters, compare) is the one
generic idea that also helps elsewhere: double-compression detection tells "re-encoded by someone"
from "camera original". It needs an encoder at scan time (x264 is GPL → not in FILia; OpenH264 is
BSD-2 but baseline-oriented). Sandbox only, if ever.

### 3.3 What is realistic on a CPU, offline

| Check | Reads | Cost per file | Verdict |
|---|---|---|---|
| Box/EBML tree, sample tables, coverage, trailing data, reserved fields, tracks, metadata | `moov` and headers only | milliseconds, independent of video length | do it on every file |
| Entropy and signatures of unreferenced regions, big unknown boxes, trailers | only those regions | proportional to suspicious bytes | do it |
| NAL/OBU walk (types, sizes, SEI, filler, trailing bytes) | whole `mdat`, sequential, no decode | I/O bound; MP4 NALs are length-prefixed so only headers need parsing | do it; for multi-GB files sample GOPs and always include all non-slice units |
| Cover art and thumbnails → image pipeline | embedded image | as for images | do it; M5/M6 only if opted in |
| C2PA box recognition | one box | trivial | do it (Info) |
| C2PA signature validation | box + hashes of file | full-file hash; needs trust lists that age | optional, later |
| Audio ultrasonic band check | decode audio | about real-time/100 | later, with audio support |
| MV / IPM / DCT steganalysis | full video decode | too slow, unreliable | no |
| Real decoders in the sandbox | everything | seconds to minutes | opt-in (M8) |

### 3.4 Keeping false alarms at 1e-4

1. **Whitelist first, thresholds second.** Collect every box type, UUID, handler, SEI UUID, tag
   name and writer string seen in the clean corpus. Unknown means "not on this list".
2. **Per-file aggregation** for anything computed per segment (see M7 point 3).
3. **Platform profile as context.** Add profile match as a feature to M3/M7. Exact match lowers the
   score; a broken match raises it.
4. **Corpus size.** 1e-4 needs at least 10,000 clean videos to be measurable at all, and about
   100,000 to be stable. VISION has 1,914 videos. See section 4 for how to reach the number.
5. **Diversity over volume**: many devices, app versions, platforms and years. One phone model
   with a firmware quirk can produce thousands of identical false alarms.
6. **Separate "received via platform" from "original" in every report.** The two populations have
   different base rates and different benign oddities.
7. **Time split.** Platforms change encoders. Train on files up to a date, test on later ones, as
   PLAN.md already requires for attacks.

---

## 4. Sample data

Licence classes used below, following the binding rules given for this task:

- **training-ok**: licence allows it (permissive or CC BY / BY-SA / CC0), or we generate it ourselves.
- **eval-only**: non-commercial, research-only, no licence, or unclear.
- **no**: cannot be obtained or used lawfully in a useful way.

Note: PLAN.md records the owner's scope decision "train on any information we can get", with
"full builds" on such data produced by the user. The classes below apply to **weights that the
project ships**.

### 4.1 Clean video and real platform round trips

- **VISION** (University of Florence, 2017): 34,427 images and 1,914 videos from 35 devices of 11
  brands, native and in social versions (Facebook, YouTube, WhatsApp). The README states
  **CC BY-SA 4.0**; download by `wget -i VISION_files.txt`
  [checked: https://lesc.dinfo.unifi.it/VISION/README.txt and DOI 10.1186/s13635-017-0067-2].
  Training-ok by licence. Open point: whether share-alike reaches trained weights is legally
  unsettled; the videos show private scenes and people. The platform versions are from 2016–2017,
  so the profiles are old.
- **EVA-7K** (Yang et al. 2020): about 7,000 videos built from VISION natives: edited with FFmpeg,
  ExifTool, Premiere, Avidemux, Kdenlive, and exchanged through Facebook, TikTok, Weibo, YouTube.
  The paper says it was made available; the project page shows no licence and the data link reads
  "TBD" [checked: https://lesc.dinfo.unifi.it/papers/eva-container/]. Eval-only, on request to the
  authors.
- **FloreView** (Florence, 2023) and **SOCRatES**: newer smartphone sets for source identification
  [memory, licence not checked]. Check before use.
- **Jeon et al. 2023** (13 messengers, Android and iOS): the paper gives the per-platform
  fingerprints; I found no public dataset [checked: paper only].
- **FODB** and similar social-network forensics sets are image datasets; see the JPEG report.
- **YouTube-UGC** (Google, 2019): 1,500 twenty-second clips sampled from Creative-Commons YouTube
  uploads, with a CC BY attribution file, at https://media.withyoutube.com/ugc-dataset
  [checked: arXiv 2002.12275 and a blog mirror; confirm the licence file on the dataset page].
  Training-ok with attribution. These are original uploads, not YouTube-served transcodes.
- **Wikimedia Commons video**: free licences per file (CC BY, BY-SA, CC0, PD); mostly WebM
  (VP8/VP9, some AV1) plus source uploads. Good for MKV/WebM negatives. Training-ok with a
  per-file licence filter and attribution list [memory].
- **YFCC100M**: about 0.8 million Flickr videos with per-item CC licences, including NC variants
  [memory; access route has changed over the years, verify]. Training-ok for the CC BY / BY-SA /
  CC0 subset, eval-only for NC items. The only source here that reaches the 100,000 clean videos
  needed for a 1e-4 measurement.
- **Kinetics, YouTube-8M, similar**: lists of YouTube URLs with labels. The annotation files are
  CC BY 4.0, the videos stay under each uploader's copyright and YouTube's terms; many are deleted
  [checked: summaries; the licence scope is not clearly stated]. YouTube-8M ships features, not
  video. Eval-only at best; avoid.
- **Codec research sets**: Xiph.org/Derf test media (per-clip terms, mixed), Blender open movies
  (CC BY), UVG (CC BY-NC as far as I remember), BVI-DVC, MCL-JCV [all memory, verify]. Small,
  uncompressed or pristine. Useful only as sources for our own encodes.
- **FFmpeg FATE samples** and **OSS-Fuzz seed corpora**: strange but harmless files in every
  container and codec. No uniform licence. Already in PLAN.md as "weird but benign" negatives;
  treat as eval-only for shipped weights unless reviewed per file.
- **Own recordings and donors**: the cleanest source. PLAN.md's privacy rule (feature vectors only
  from donors) fits video well, because all recommended features are structural.

### 4.2 Stego and attack videos

- **There is no public benchmark of stego videos.** Reviews say so, and every paper builds its own
  set with private code [checked: arXiv 2308.04522; arXiv 2310.07121 uses its own x264-based sets].
  Positives must be generated.
- **StegoAppDB** is images only.
- **Real malicious samples**: MalwareBazaar / VirusTotal for the fake-`.mp4` script families
  (search by the campaign names and file names in the 2024–2025 reports); Exploit-DB and GitHub
  PoCs for Stagefright, CVE-2019-2107, CVE-2019-11931 [existence of public PoCs from memory,
  verify each]; OSS-Fuzz reproducers for FFmpeg, libvpx, dav1d, libde265, GStreamer. Handling as
  in the project rules: password-protected archives outside git, parser or sandbox only, never
  executed. Licence class: eval-only (and as training rows only as feature vectors, if the owner
  agrees).

### 4.3 Self-generation at data-prep time

A GPL or closed tool may be **used** to produce samples as long as the tool, its code and its
output's third-party content are not shipped. That holds for every tool below unless noted.

| Family | How to generate | Tool and licence |
|---|---|---|
| Trailing payloads, typed and random | own generator in `gen/` | own code |
| Unreferenced `mdat` region (tcsteg layout), with random, encrypted-volume-like and typed payloads | re-implement from the blog description; do **not** copy tcsteg.py (no licence) | own code |
| Extra boxes (`free`, `skip`, `uuid`, unknown four-CC, oversized `udta`) at every legal position | own generator | own code |
| Reserved-field payloads (OpenPuff-like) | own generator; optionally real OpenPuff output for evaluation | OpenPuff: closed freeware, Windows; check its licence text before bulk use; eval-only |
| Extra tracks, data streams, subtitles, MKV attachments | `ffmpeg -map … -c copy`, `-attach`, `mkvmerge --attach-file` | FFmpeg LGPL-2.1+/GPL; MKVToolNix GPL-2 → tool use fine |
| Metadata payloads | `ffmpeg -metadata`, exiftool, mutagen, AtomicParsley | exiftool Artistic/GPL, mutagen GPL-2+, AtomicParsley GPL-2 → tool use fine |
| SEI user data, filler, reserved NAL types, trailing bytes in samples | FFmpeg bitstream filters (`h264_metadata`, `hevc_metadata`), plus own NAL writer | FFmpeg as above; own code |
| Motion-vector / coefficient stego (evaluation of "what we cannot see") | OpenH264-RealTime-steg; phasm-core; JM-based research code | licence of the stego fork unverified; phasm-core GPL-3.0-only (tool use fine, never link); JM terms unclear → eval-only |
| Robust watermark as a benign class | Video Seal; invisible-watermark (RivaGAN) | MIT; MIT |
| Data-as-video | Infinite Storage Glitch | GPL-3.0, archived → tool use fine |
| Malformed streams | H26Forge; fuzzer-style mutation of parameter sets | MIT per authors (verify LICENSE) |
| Polyglots | Mitra, truepolyglot | as already reviewed by the project |
| Covers and re-encodes | FFmpeg with libx264 (GPL-2+), libx265 (GPL-2+), OpenH264 (BSD-2), Kvazaar (BSD-3), libvpx (BSD-3), libaom (BSD-2), SVT-AV1 (BSD-3-Clause-Clear), plus phone hardware encoders via real recordings; decoders libde265 (LGPL-3), dav1d (BSD-2) | tool use at prep time is fine for all; none of them goes into FILia [licences from memory, standard] |

Rule from PLAN.md that matters most here: many templates per family, every parameter randomised
(position, size, payload type, writer, container flavour), or the model learns the generator.

### 4.4 Realistic "platform-processed" versions

Two complementary sources. Use both.

1. **Real round trips (ground truth, small).** Send our own videos through each platform with our
   own accounts and save what arrives: WhatsApp (standard, HD, document), Telegram (each quality
   level, as file), Signal (video, file), Instagram (DM, Reel save), TikTok (in-app save with and
   without watermark), YouTube (own upload, own download), Snapchat (export). Record app version,
   OS, date and path in the corpus index. A few hundred files per platform and year is enough to
   pin the profile and to test whitelists. Check each platform's terms for automation; manual
   sending of own content is the safe route. This is the only way to get current profiles: the
   public datasets are from 2016–2020.
2. **Simulated transcodes (volume, approximate).** FFmpeg re-encodes with randomised settings
   around the documented observations: H.264 Baseline/Main/High; long edge 320–1280; CRF or
   bitrate 0.5–5 Mbit/s; AAC-LC 44.1/48 kHz at 64–128 kbit/s; `-map_metadata -1`; `faststart` on
   and off; different FFmpeg versions for the `Lavf` tag; VP9 and AV1 ladders for
   YouTube/Instagram-like delivery. This does **not** reproduce proprietary encoders (ByteDance,
   phone hardware encoders used by messengers). Use it to teach "stego does not survive" and to
   stress whitelists, not to claim a platform profile.
3. **The key experiment**: embed each stego family from 4.3 into a clean video, pass it through
   (1) and (2), and record what survives. Expected result: nothing from 1.1–1.4 survives a
   re-encode; everything survives "as file". That table is worth publishing in the docs because
   it tells users what a clean result means.

---

## 5. Datasets and tools

| Name | What | Licence | Class | Link |
|---|---|---|---|---|
| VISION | 1,914 videos + 34k images, 35 phones, native + WhatsApp/YouTube/Facebook versions | CC BY-SA 4.0 (README) | training-ok (share-alike and privacy caveats) | https://lesc.dinfo.unifi.it/VISION/ |
| EVA-7K | ~7,000 videos: VISION natives edited with 5 tools and shared via 4 platforms | none stated; link "TBD" | eval-only, ask authors | https://lesc.dinfo.unifi.it/papers/eva-container/ |
| YouTube-UGC | 1,500 CC-licensed UGC clips, 20 s | CC BY (confirm on page) | training-ok | https://media.withyoutube.com/ugc-dataset |
| Wikimedia Commons video | WebM/Ogg and source uploads | per file: CC BY, BY-SA, CC0, PD | training-ok with filter | https://commons.wikimedia.org/ |
| YFCC100M (video part) | ~0.8 M Flickr videos | per item CC incl. NC | training-ok (non-NC subset) / eval-only (NC) | verify current host |
| Kinetics / YouTube-8M | YouTube URL lists / features | annotations CC BY 4.0; videos uploader copyright | eval-only at best; avoid | https://arxiv.org/abs/1705.06950 |
| Xiph Derf, Blender films, UVG, BVI-DVC | pristine sources for own encodes | mixed: CC BY (Blender), CC BY-NC (UVG), per clip (Xiph) – verify | training-ok only where CC BY/CC0 | https://media.xiph.org/video/derf/ |
| FFmpeg FATE samples, OSS-Fuzz corpora | odd but valid files; crash reproducers | no uniform licence | eval-only (hard negatives / positives) | https://fate.ffmpeg.org/ |
| TikTok forensic study (30 cases) | documents TikTok's tags; no data release | paper CC BY 4.0 | reference only | https://ceur-ws.org/Vol-4329/paper2.pdf |
| Jeon et al. 2023 | fingerprints of 13 messengers | paper only | reference only | https://arxiv.org/abs/2304.03848 |
| Public stego-video benchmark | does not exist | – | – | – |
| MalwareBazaar / VirusTotal / Exploit-DB samples | fake `.mp4` scripts, decoder exploit PoCs | per source terms | eval-only; hostile handling rules | https://bazaar.abuse.ch/ |
| tcsteg | TrueCrypt volume inside MP4 | no licence stated | re-implement; do not copy | https://keyj.emphy.de/real-steganography-with-truecrypt/ |
| OpenPuff | closed stego tool, MP4/3GP/MPG/VOB/FLV carriers | freeware, closed (library LGPL) | eval-only sample generation | https://embeddedsw.net/OpenPuff_Steganography_Home.html |
| OurSecret, OmniHide, BDV DataHider, Masker | EOF-injection tools | closed | eval-only, if obtainable | https://peerj.com/articles/cs-7 |
| OpenH264-RealTime-steg | MV-domain stego in OpenH264 | fork licence unverified (OpenH264 BSD-2) | eval-only until verified | https://github.com/HassanMohamedGit/OpenH264-RealTime-steg |
| phasm-core | Rust stego crate with H.264 code | GPL-3.0-only | generation tool only; never a dependency | https://docs.rs/crate/phasm-core |
| H26Forge | generator of hostile H.264 streams | MIT per authors' slides (verify) | generation tool; outputs are hostile samples | https://github.com/h26forge/h26forge |
| Video Seal | robust neural video watermark, embed + detect | MIT (code and weights) | generation tool; third-party model, never bundled | https://github.com/facebookresearch/videoseal |
| invisible-watermark (RivaGAN) | robust watermark | MIT | generation tool | https://github.com/ShieldMnt/invisible-watermark |
| AudioSeal | audio watermark, embed + detect | MIT (since April 2024) | later, with audio | https://github.com/facebookresearch/audioseal |
| Infinite Storage Glitch | files as visible block-pattern video | GPL-3.0, archived | generation tool only | https://github.com/DvorakDwarf/Infinite-Storage-Glitch |
| CoFFEE | extracts H.264 macroblock types, residuals, MVs (built on JM) | AGPL-3.0 + JM terms (seen on a mirror, verify) | research tool only; not a dependency | https://github.com/IAPP-Group/CoFFEE |
| mv-extractor | MVs from H.264/MPEG-4 via FFmpeg | MIT | research tool | https://github.com/LukasBommes/mv-extractor |
| c2pa-rs / c2patool | C2PA read/validate/write | MIT OR Apache-2.0 (verify) | allowed as FILia dependency | https://github.com/contentauth/c2pa-rs |
| FFmpeg, x264, x265, MKVToolNix, exiftool, mutagen | encoders, muxers, metadata writers | LGPL/GPL, GPL-2+, GPL-2+, GPL-2, Artistic/GPL, GPL-2+ | data-prep tools only; not shipped | – |
| OpenH264, Kvazaar, libvpx, libaom, SVT-AV1, dav1d | permissive encoders/decoders | BSD-2, BSD-3, BSD-3, BSD-2, BSD-3-Clear, BSD-2 | data-prep tools; candidates if a codec is ever needed | – |

---

## 6. Open questions for the owner

1. **Round-trip harness.** May we create test accounts and send our own videos through WhatsApp,
   Telegram, Signal, Instagram, TikTok, YouTube and Snapchat to capture current profiles? This is
   the single most useful data source and the public sets are 6–9 years old.
2. **Reporting platform identifiers.** Should FILia show TikTok's `vid:` ID, `vid_md5`, C2PA signer
   and similar as Info findings ("this file is linked to a specific post")? It is a privacy
   feature for users, and it answers the earlier question about messenger-added hidden data.
3. **Licence rule versus scope decision.** PLAN.md says "train on any information we can get";
   the rules for this task say non-commercial or unclear data is evaluation-only for shipped
   weights. Which one governs M7's default build? This decides whether EVA-7K, FATE samples and
   NC video sets may be training rows.
4. **VISION share-alike.** Is CC BY-SA 4.0 training data acceptable for weights that might later be
   dual-licensed? If not, VISION moves to eval-only and clean training video must come from
   Wikimedia, YouTube-UGC, YFCC (non-NC) and own recordings.
5. **Clean-corpus size for video.** Reaching 100,000 clean videos for a stable 1e-4 number means
   YFCC100M or donors. Is a feature-only donor export for video acceptable as the main source?
6. **Scan depth on large files.** Is a full sequential NAL walk of multi-gigabyte videos acceptable
   by default, or should the default sample GOPs and `--deep` read everything?
7. **C2PA.** Recognise only (cheap), or validate signatures offline with bundled trust lists that
   age (through `filia models bundle`-style updates)?
8. **Audio.** Should the ultrasonic-band check be pulled forward as a small rule (it needs an AAC
   decoder dependency, Symphonia, MPL-2.0), or wait for audio support in general?
9. **Codec-domain steganalysis.** Confirm that it stays out of scope. If not: opt-in, H.264 only,
   non-platform files only, and accept that it will probably not pass the 1e-4 gate.
10. **Verification debt.** Items marked [unverified] or [memory] above should be checked before
    they become rules: WhatsApp/Signal metadata handling and "as file" behaviour, the `beam` atom,
    Snapchat and Instagram video metadata, AAC low-pass per platform, licences of H26Forge,
    OpenH264-RealTime-steg, CoFFEE, c2pa-rs, UVG and YFCC access, and the reserved NAL type ranges.
