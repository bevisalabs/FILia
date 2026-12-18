# Platform markers: provenance standards, AI generators, cameras/phones, editing apps

Researcher scope: cross-platform standards and producers (C2PA, IPTC, AI generators, cameras and phones,
editing apps, public catalogues). Social networks and messengers are covered in the other notes.
All web sources were accessed on **2026-12-18** unless another date is given. Source code was read at
the default branch on that day (c2pa-rs HEAD `672d3111`, ExifTool 13.69 development release of
2026-12-15 / production release 13.68).

**Note for FILia.** Most of the markers below are *legitimate embedded data*. Several of them look like
hidden data to a structural scanner unless they are recognised:

- a C2PA manifest store holds **JPEG/PNG thumbnails, X.509 certificate chains, CBOR, COSE signatures,
  RFC 3161 time-stamp tokens and OCSP responses** inside APP11/`caBX`/`uuid`/`C2PA` chunks;
- Ultra HDR / ISO 21496-1 gain maps are a **second complete JPEG after the first EOI** (MPF);
- Google/Samsung motion photos append an **MP4 after EOI** or in an `mpvd` box;
- NovelAI stores generation metadata **in the LSB of the alpha channel** ("stealth pnginfo") — a real
  LSB payload that a stego detector will flag, but it is benign;
- SD front-ends write long JSON (ComfyUI workflow graphs, up to hundreds of KB) into PNG `tEXt`;
- Samsung `SEFT` trailer, Apple MakerNote, Photoshop `photoshop:DocumentAncestors` (can be huge).

---

## 0. Privacy-relevant markers first

The project's main question: does the file reveal the **sender/creator** or the **account that
downloads/receives** it? Ordered from the most direct identification of a person to the weakest.
Values of the `privacy` column: `identifies-sender`, `identifies-recipient/downloader`, `identifies-post`
(resolvable to an account), `device/location`, `none`.

| # | marker id(s) | privacy | what exactly leaks | detectable statically? |
|---|---|---|---|---|
| 1 | `cawg-identity` | identifies-sender | person's or organisation's name, **verified social-media accounts**, web site, X.509 subject of the creator | yes (C2PA store, CBOR) |
| 2 | `c2pa-signer` (person/newsroom certs), `sony-c2pa`, `leica-c2pa`, `seal-record` | identifies-sender | certificate subject CN/O/e-mail of the signer; SEAL: signer domain and optional `uid=`; camera certificates are issued per camera/licensee | yes (DER certificate in COSE `x5chain`; SEAL text) |
| 3 | `midjourney-meta` | identifies-sender + identifies-post | `Author` = Midjourney user name; **Job ID** resolves to the job and account on midjourney.com | yes (PNG text / XMP) — secondary source |
| 4 | `adobe-c2pa` (opt-in identity), `adobe-ps-xmp` | identifies-sender | creator name/connected accounts when opted in; `xmpMM:History`/`DocumentAncestors` document ids tie files to one user; old writers store **local file paths** (user name) | yes |
| 5 | `c2pa-thumbnail` | identifies-sender / device/location | **un-cropped, un-redacted original** as ingredient thumbnail (faces, background the sender removed) | yes (image inside C2PA store) |
| 6 | `samsung-seft-ai` (`PhotoEditor_Re_Edit_Data`), `google-motionphoto` | identifies-sender / device/location | pre-edit image data (removed objects/people); motion-photo video adds seconds of footage and **audio** not in the still | yes (SEFT trailer, appended MP4) |
| 7 | `sd-comfyui`, `sd-a1111-*`, `sd-invokeai`, `novelai-*` | identifies-sender (weak) | prompts (may contain names), **local file paths with user names** in ComfyUI workflows, model/LoRA file names | yes for text chunks; NovelAI stealth needs alpha-LSB reading |
| 8 | `apple-qt-keys`, `apple-makernote`, `apple-content-id`, `google-pixel-c2pa`, `samsung-seft-ai` (`MCC_Data`) | device/location | **GPS** (`com.apple.quicktime.location.ISO6709`, EXIF GPS, possibly in C2PA `stds.exif`), device make/model/OS, capture time, SIM country (MCC), per-library ids (`ContentIdentifier`, `ImageUniqueID`, `BurstUUID`) that link several shared files to one phone | yes |
| 9 | `c2pa-xmp-remote`, `c2pa-soft-binding`, `adobe-trustmark` | identifies-post | an id/URI that resolves at the vendor to a stored manifest (which may name the creator). Fetching a remote manifest would tell the host who opened the file — FILia must **not** fetch | metadata yes; watermark payload needs pixel decoding |
| 10 | `meta-videoseal`, `google-synthid`, `microsoft-invismark`, `kling-mark` | unknown → possibly identifies-sender or identifies-recipient/downloader | watermark payloads (Video Seal: 256 free bits) **can** carry a user or session id; no vendor documents doing so. SynthID payload not public | no (pixel decoding; SynthID not at all offline) |
| — | `c2pa-generator`, `c2pa-ai-dst`, `iptc-dst-xmp`, `google-iptc-credit`, `openai-c2pa`, `google-c2pa-gmps`, `sd-iwm-*`, gain maps | none | tool/vendor, AI flag, generation time | yes |

**Per-download / per-recipient markers:** in this scope (generators, cameras, editors, standards) **no
documented marker identifies the downloader/recipient**. The only candidates are invisible watermarks whose
payload is vendor-defined (row 10) and forensic watermarking services in the soft-binding list that are built
for per-session tracing of video (NexGuard `com.nagra.nexguard.watermark.1`, castLabs
`castLabs.watermark.1.session-v1`, Verimatrix, DoveRunner — DRM/streaming, not image generators). These need
the vendor's decoder. Recipient markers from platforms and messengers are in the other researchers' notes.

---

## 1. Provenance standards

### 1.1 C2PA / Content Credentials

The current C2PA technical specification is **2.5 (October 2026)**; 2.4 was April 2026 and 2.2 May 2025
(https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html, version history
section). The reference implementation is c2pa-rs (`sdk/src/asset_handlers/*.rs`,
https://github.com/contentauth/c2pa-rs). C2PA does not alter pixels. It adds a signed **manifest store**
serialised as **JUMBF** (ISO/IEC 19566-5) at a format-specific location:

| Format | Location (spec Annex A, c2pa-rs) |
|---|---|
| JPEG | one or more **contiguous APP11 (`FF EB`)** segments in JPEG XT box format (ISO/IEC 18477-3): `CI`=`4A 50` ("JP"), `En` (2-byte box instance), `Z` (4-byte sequence no.), then the JUMBF superbox `LBox` `jumb`, `jumd` description box whose type UUID starts with `63 32 70 61` ("c2pa"). c2pa-rs identifies the C2PA store by checking payload bytes 24..28 == `c2pa`. For MPF files, the store is in the first image only. |
| PNG | ancillary private chunk **`caBX`**, before the first `IDAT` (c2pa-rs inserts it right after `IHDR`) |
| ISO BMFF (MP4, MOV, M4A, HEIF/HEIC, AVIF) | top-level **`uuid` box with extended type `D8FEC3D6-1B0E-483C-9297-5828877EC481`**, FullBox version/flags, a NUL-terminated `box_purpose` string (`manifest`, `original`, `update`, `merkle`), then the payload. Placed after `ftyp` and before the first `mdat`/next to `moov`; `update` is the last top-level box |
| RIFF (WebP, WAV, AVI) | chunk **`C2PA`**, last sub-chunk of the first RIFF chunk |
| GIF | Application Extension, identifier **`C2PA_GIF`**, auth code `01 00 00` (version), data in ≤255-byte sub-blocks |
| TIFF / DNG | IFD tag **`0xCD41`**, type 7 (UNDEFINED) |
| JPEG XL (box form) | top-level **`jumb`** box with the C2PA store; plain codestream JXL cannot carry one |
| MP3 / ID3 | **`GEOB`** frame, MIME type = JUMBF media type (`application/c2pa`) |
| SVG | `<c2pa:manifest>` element, namespace `http://c2pa.org/manifest`, base64 |
| PDF | embedded file, `/Subtype /application#2Fc2pa` (also `application/x-c2pa-manifest-store` in older writers), `/AFRelationship /C2PA_Manifest`, referenced from `/AF` |
| Unstructured text (2.5, "under review") | **Unicode variation selectors U+FE00–FE0F, U+E0100–E01EF** encode the manifest invisibly in text |
| any | **remote manifest**: XMP `dcterms:provenance` holds a URI; HTTP `Link` header |

JUMBF content-type UUIDs (c2pa-rs `sdk/src/jumbf/boxes.rs`), all of the form `xxxxxxxx-0011-0010-8000-00AA00389B71`:
`c2pa` manifest store `63327061`, `c2ma` standard manifest `63326D61`, `c2um` update manifest `6332756D`,
`c2cm` compressed manifest `6332636D`, `c2as` assertion store `63326173`, `c2cl` claim `6332636C`,
`c2cs` signature `63326373`, `json` `6A736F6E`, `cbor` `63626F72`, embedded file `40CB0C32-BB8A-489D-A70B-2AD6F47F4369`.

Labels inside the store: manifest label `urn:c2pa:<UUID>[:<generator>]` (older writers: `urn:uuid:<UUID>`),
claim `c2pa.claim.v2` (deprecated `c2pa.claim`), signature `c2pa.signature` (COSE_Sign1 with `x5chain`),
assertion store `c2pa.assertions`. Common assertions (c2pa-rs `assertions/labels.rs`): `c2pa.actions`
/`c2pa.actions.v2`, `c2pa.hash.data`, `c2pa.hash.boxes`, `c2pa.hash.bmff.v2|v3`, `c2pa.hash.collection.data`,
`c2pa.ingredient.v2|v3`, `c2pa.thumbnail.claim.jpeg|png`, `c2pa.thumbnail.ingredient.*`, `c2pa.soft-binding`,
`c2pa.time-stamp`, `c2pa.certificate-status`, `c2pa.metadata`, `c2pa.ai-disclosure` (new, §18.28), `stds.exif`,
`stds.iptc.photo-metadata`, `cawg.metadata`, `cawg.identity`. Actions: `c2pa.created`, `c2pa.opened`,
`c2pa.edited`, `c2pa.placed`, `c2pa.converted`, `c2pa.transcoded`, `c2pa.resized`, `c2pa.cropped`,
`c2pa.filtered`, `c2pa.watermarked.bound|unbound`, `c2pa.published`, `c2pa.redacted`, … (c2pa-rs `actions.rs`).

**Identifying the tool.** In v1 claims the string `claim_generator` (e.g. `"Adobe_Photoshop/25.0 adobe_c2pa/0.7 c2pa-rs/0.25"` style);
in v2 claims only `claim_generator_info` (`name`, `version`, `operating_system`, `icon`) — spec 2.2 §10.2.3.1.
Each action may carry `softwareAgent` (the generative model/tool) and `digitalSourceType`. The **signer**
is the certificate subject (`CN`, `O`) — for conforming products the C2PA Conforming Products List maps
certificate DNs to products (section 4).

**Identifying AI.** C2PA guidance v1.0 (2026-07-30, "Use of Content Credentials to identify synthetic and
non-synthetic content",
https://c2pa.org/wp-content/uploads/sites/33/2026/07/Use-of-Content-Credentials-to-Identify-Synthetic-and-Non-Synthetic-Content.pdf):
newly generated AI assets **shall** have a `c2pa.created` action with `when`, `softwareAgent` and a GenAI
`digitalSourceType` (`trainedAlgorithmicMedia`, `compositeWithTrainedAlgorithmicMedia`, `compositeSynthetic`);
human edits use `humanEdits`; optional `c2pa.ai-disclosure` with `modelType`, `modelName`, `modelIdentifier`,
`humanOversightLevel`. Spec 2.2 also defines C2PA-own `http://c2pa.org/digitalsourcetype/trainedAlgorithmicData`
and `…/empty`.

**Soft bindings.** `c2pa.soft-binding` names a watermark or fingerprint algorithm from the **C2PA Soft
Binding Algorithm List** (https://github.com/c2pa-org/softbinding-algorithm-list, CC-BY-4.0, last commit
2026-12-14; 96 entries). Watermarks listed include Digimarc `com.digimarc.validate.1`, Adobe TrustMark
`com.adobe.trustmark.Q|C|P|F`, IMATAG `com.imatag.lamark.v1`, Microsoft `com.microsoft.invismark.1`,
NexGuard, several Meta-VideoSeal/PixelSeal re-users (`com.aiwatermark.videoseal.1`, `me.reconize.videoseal.1`, …);
fingerprints include ISCC `io.iscc.v0`, Adobe `com.adobe.icn.dense`, PDQ/vPDQ. **SynthID is not in the list.**
The soft binding only says *which* algorithm; the watermark itself needs pixel decoding.

**What strips it.** Any re-encode by a tool that does not write C2PA, screenshots, most social uploads
(OpenAI help page; Google Drive help https://support.google.com/drive/answer/17560328). C2PA is by design
"remove-able"; a missing manifest means nothing.

**Related: CAWG identity** (`cawg.identity`, Creator Assertions WG, now part of DIF/C2PA; validated in
c2pa-rs `identity/identity_assertion/assertion.rs`) binds a named person/organisation or verified social
accounts to the manifest — **personal data**.

### 1.2 SEAL (Secure Evidence Attribution Label)

A small alternative signing scheme (Hacker Factor, https://github.com/hackerfactor/SEAL, WTFPL, last push
2026-09-13). Text record `<seal seal="1" … s="…"/>` with DNS-published keys. Locations (SPECIFICATION.md
"Format-specific blocks"): EXIF tag `0xCEA1`; XMP namespace `seal` (`http://ns.seal/2024/1.0/`); JPEG
**APP8 or APP9 with label `SEAL`**; PNG chunk **`seAl`** (any capitalisation accepted); ISO BMFF and RIFF
atom/chunk **`SEAL`**; Matroska ID `0x5345414C`. ExifTool reads it (XMP2.pl `%XMP::seal`, PNG.pm `seAl`,
QuickTime.pm `SEAL`). Rarely seen in the wild.

### 1.3 IPTC Digital Source Type

Controlled vocabulary `http://cv.iptc.org/newscodes/digitalsourcetype/` (CC BY 4.0, 20 terms; JSON at
`https://cv.iptc.org/newscodes/digitalsourcetype/?format=json`). Current terms: `digitalCapture`,
`computationalCapture`, `negativeFilm`, `positiveFilm`, `print`, `humanEdits`, `compositeWithTrainedAlgorithmicMedia`,
`algorithmicallyEnhanced`, `digitalCreation`, `dataDrivenMedia`, `trainedAlgorithmicMedia`, `algorithmicMedia`,
`screenCapture`, `virtualRecording`, `composite`, `compositeCapture`, `compositeSynthetic`; retired:
`minorHumanEdits` (2024-09-17), `softwareImage` (2022-06-14), `digitalArt` (2024-09-17).
Stored in **XMP `Iptc4xmpExt:DigitalSourceType`** (namespace `http://iptc.org/std/Iptc4xmpExt/2008-02-29/`)
as the full URI, and/or inside the C2PA `c2pa.actions` `digitalSourceType`. Older writers sometimes use the
`https://` form — both must be accepted (the C2PA guidance itself uses both).

### 1.4 EU AI Act / Code of Practice

Art. 50(2) AI Act (machine-readable marking of AI output) applies from **2 August 2026**; the Commission
published the final, voluntary **Code of Practice on marking and labelling AI-generated content on
10 June 2026** (https://digital-strategy.ec.europa.eu/en/news/commission-publishes-code-practice-marking-and-labelling-ai-generated-content,
updated 2026-06-12). Secondary summaries (Tech Policy Press 2026-06-24,
https://techpolicy.press/the-eus-ai-transparency-code-of-practice-explained; Jones Day 2026-06) say it asks
for **layered** marking (metadata + imperceptible watermark + other provenance/fingerprint/logging), at least
two layers, a detector made available by the provider, and no single prescribed standard; a Digital Omnibus
proposal may move the deadline for already-marketed systems to 2026-12-02 (not confirmed in a primary text).
Consequence for FILia: from 2026/27 **most EU-facing generators will write C2PA and/or IPTC metadata plus a
pixel watermark**; only the metadata part is statically detectable.

---

## 2. AI generators

**OpenAI.** Images from ChatGPT and the API (PNG, JPEG, WebP, GIF) carry **C2PA Content Credentials and a
SynthID watermark** (Google DeepMind's) — OpenAI help "C2PA in ChatGPT images",
https://help.openai.com/en/articles/8912793-c2pa-in-chatgpt-images (updated ~2026-12-12; models due for
deprecation such as gpt-image-1/1.5 excluded; video "NA" because Sora is discontinued per that page).
Signer since 2026-01 in the conformance list: **`CN=OpenAI Media Service, O=OpenAI OpCo, LLC`**. Earlier
DALL·E 3 files (2024) were signed with a Truepic-issued certificate whose subject was
"Truepic Lens CLI in ChatGPT" (Hacker Factor blog, https://hackerfactor.com/blog/index.php?archives/1037-C2PA-and-Untrusted-Certificates.html).

**Google.** Vertex AI / Gemini image models (Nano Banana, Nano Banana Pro), Veo, Gemini Omni and Lyria outputs
are signed by **Google LLC**, app named **"Google Media Processing Services"** in the credential
(https://docs.cloud.google.com/vertex-ai/generative-ai/docs/content-credentials). Conformance list
also has Pixel Studio, Google Flow, Project Genie, Pomelli, Google Photos, YouTube, Google Messages, Snapseed.
Google Photos / Pixel AI edits write **IPTC DigitalSourceType** `compositeWithTrainedAlgorithmicMedia`
(Magic Editor, Magic Eraser, Zoom Enhance) or `trainedAlgorithmicMedia` and a **Credit** line
"Edited with Google AI" / "Made with Google AI" (IPTC news 2024-10-28,
https://iptc.org/news/google-ai-transparency-based-on-iptc-standards/; Google blog 2024-10-24,
https://blog.google/products/photos/ai-editing-transparency/); Best Take / Add Me are marked as composites
(non-generative). **SynthID** (pixels, all Google GenAI images and video; >10 billion images/frames,
arXiv 2510.09263, 2025-10-10) — detection only via Google's SynthID Detector portal / Gemini app; image
detector is **not public or offline** (paper: "available only to trusted testers"; SynthID-Text is open source).

**Adobe (Firefly, Photoshop generative fill, Express).** C2PA manifest signed by Adobe, action `c2pa.created`
with `trainedAlgorithmicMedia` for Firefly output and `compositeWithTrainedAlgorithmicMedia` for generative
fill (Adobe help https://helpx.adobe.com/firefly/using/content-credentials.html, 2024-10-23; user-posted
manifest excerpt in Adobe Community). Adobe also offers **TrustMark** (open source, MIT,
https://github.com/adobe/trustmark) registered as soft binding `com.adobe.trustmark.*`; it is used for "durable
Content Credentials" — decodable offline with the open model, but only by decoding pixels. Exact
`claim_generator_info.name` strings per Adobe app are **not documented**.

**Microsoft (Bing Image Creator, Designer, Copilot, Azure OpenAI).** C2PA since 2023 (TechCrunch 2023-05-23);
Designer lets the user choose "Embed in file" (https://create.microsoft.com/en-us/learn/articles/designer-content-credentials).
Microsoft registered `com.microsoft.invismark.1` (image/video watermark) in the soft-binding list (2025-10-12).
Bing images also carry a visible "b" logo. Microsoft is **not** on the conformance list as a generator (as of
2026-12-18), so its manifests are signed under older/ITL certificates.

**Midjourney.** Official page (https://docs.midjourney.com/hc/en-us/articles/48207461163661-Content-Authenticity)
was 403 to automated fetch; search snippet says Midjourney offers `midjourney.com/verify` and that screenshots,
edits and most social sites remove its tag. Secondary sources report PNG/XMP fields: `Description`
(prompt + parameters + Job ID), `Author`, XMP `DigitalImageGUID` (Job ID), and IPTC DigitalSourceType
`trainedAlgorithmicMedia` (https://bushe.co/answers/detect-midjourney-images-from-metadata/).

**Stable Diffusion front-ends** (local tools, source code read):
- **AUTOMATIC1111** `modules/images.py`: PNG `tEXt` key **`parameters`**; JPEG/WebP **EXIF `UserComment`
  (0x9286)** with `UNICODE\0` prefix (piexif). Text format: `<prompt>\nNegative prompt: …\nSteps: N, Sampler: …, CFG scale: …, Seed: …, Size: WxH, Model hash: …`.
- **ComfyUI** `nodes.py` SaveImage: PNG `tEXt` **`prompt`** (API graph JSON) and **`workflow`** (UI graph JSON)
  plus any extra_pnginfo keys.
- **InvokeAI** `image_files_disk.py`: PNG text **`invokeai_metadata`** (older: `invokeai_graph`, `sd-metadata`, `Dream`).
- **NovelAI**: legacy PNG text `Software`=`NovelAI`, `Description`, `Comment` (JSON with `uc`, `steps`, `scale`,
  `seed`, `sampler`); current **"stealth pnginfo"**: gzip-compressed JSON in the **LSB of the alpha channel**,
  magic `stealth_pngcomp` (or `stealth_pnginfo`), read column-major
  (https://github.com/NovelAI/novelai-image-metadata `nai_meta.py`).
- Easy Diffusion, SwarmUI, Fooocus, Draw Things: own keys; the MIT-licensed
  https://github.com/receyuki/stable-diffusion-prompt-reader (pushed 2026-11-23) parses all of them and is the
  best maintained list.
- **Invisible watermarks**: the CompVis SD 1.x reference script embeds bytes **`StableDiffusionV1`** with
  `imwatermark` method `dwtDct` (`scripts/txt2img.py`); SDXL (diffusers `stable_diffusion_xl/watermark.py`)
  embeds the 48-bit message `0b101100111110110010010000011110111011000110011110` with `dwtDct`. Both decodable
  offline with the open `invisible-watermark` decoder (https://github.com/ShieldMnt/invisible-watermark, MIT) —
  needs pixel decoding, not reliable after resizing/re-encoding (library README).
- **Stability AI** hosted API / Brand Studio is on the conformance list (C2PA, 2026-08-26).

**Meta AI / Video Seal** — Meta's platform markers are covered by the Meta researcher. Relevant here: Meta's
**Video Seal / PixelSeal / AudioSeal** watermarking is open source (MIT, https://github.com/facebookresearch/videoseal,
paper arXiv 2412.09492) and decodable offline with the published checkpoints (pixel decoding); several third
parties registered it as their C2PA soft binding. **Stable Signature** roots the watermark in the latent decoder
(Meta Seal page https://facebookresearch.github.io/meta-seal).

**Runway, Luma, Amazon (Bedrock Nova), Getty/iStock generative AI** are C2PA conforming generators
(conformance list, 2026). **Kling** says it embeds a "digital identity" in every image/video and runs a public
detector (https://kling.ai/docs/ai-content-detection, contents not retrievable; secondary). No public
information found on Pika's or Ideogram's markers.

**Apple Image Playground / Clean Up** — Apple said it labels output via image metadata (AppleInsider);
whether EXIF, IPTC DST or C2PA is not confirmed by Apple. Unverified.

### Offline detectability of invisible watermarks (summary)

| Watermark | Open decoder? | Offline in FILia? |
|---|---|---|
| SynthID (Google; also OpenAI images) | No (portal / trusted testers) | No |
| invisible-watermark dwtDct (SD 1.x, SDXL) | Yes, MIT | Only with pixel decoding (DWT/DCT) — out of scope of FILia's no-pixel rule |
| Meta Video Seal / PixelSeal / Stable Signature | Yes, MIT, neural net | Needs model + pixel decoding |
| Adobe TrustMark | Yes, MIT, neural net | Needs model + pixel decoding |
| Digimarc, IMATAG, NexGuard, Microsoft InvisMark, Kling | No / proprietary | No |
| NovelAI stealth pnginfo (not a watermark, LSB metadata) | Yes (simple) | Needs PNG IDAT decompression + alpha LSB read; magic string makes it cheap to confirm |

---

## 3. Cameras, phones and editing apps

**Apple (iPhone, iPad).** HEIC/JPEG MakerNote (`Apple iOS` header): `0x0011 ContentIdentifier` (Live Photo
pairing UUID, = MOV key `com.apple.quicktime.content.identifier`), `0x000b BurstUUID`, `0x0015 ImageUniqueID`,
`0x002b PhotoIdentifier`, `0x0008 AccelerationVector`, `0x0014 ImageCaptureType`, `0x0017 LivePhotoVideoIndex`,
`0x0021 HDRHeadroom`, `0x0040–42 SemanticStyle*`, `0x002e CameraType`
(https://exiftool.org/TagNames/Apple.html, rev. 2025-03-11). MOV `moov/meta` `mdta` keys: `com.apple.quicktime.make`,
`.model`, `.software` (iOS version), `.creationdate`, `.location.ISO6709` (**GPS**), `.content.identifier`,
`.live-photo.auto`, `.live-photo.vitality-score`, `.still-image-time` (timed metadata track), `.camera.lens_model`,
`.camera.identifier`, `.full-frame-rate-playback-intent`, `.spatial.format-version`, `com.apple.photos.captureMode`
(ExifTool `QuickTime.pm` Keys table). HDR gain map: auxiliary image with XMP namespace
`http://ns.apple.com/HDRGainMap/1.0/` (ExifTool XMP.pm) and aux type URN `urn:com:apple:photo:2020:aux:hdrgainmap`
(secondary); other aux URNs for portrait matte/depth. Apple is **not** a C2PA conforming generator (2026-12-18).

**Google Pixel.** Pixel Camera adds C2PA Content Credentials to **all JPEG captures** from Pixel 10 (Google
Security blog 2025-09-10, https://security.googleblog.com/2025/09/pixel-android-trusted-images-c2pa-content-credentials.html);
conformance list: `CN=Pixel Camera, O=Google LLC`, **Assurance Level 2** (Android Key Attestation), JPEG, DNG
and MP4, list record last modified 2026-11-20; Video Boost, Pixel Recorder, Google Photos (JPEG, MOV)
also conformant. Motion Photo format 1.0 (https://developer.android.com/media/platform/motion-photo-format):
XMP `Camera:MotionPhoto=1`, `Camera:MotionPhotoVersion=1`, `Camera:MotionPhotoPresentationTimestampUs`
(namespace `http://ns.google.com/photos/1.0/camera/`), `Container:Directory` with `Item:Semantic`
`Primary`/`GainMap`/`MotionPhoto`, `Item:Mime`, `Item:Length`, `Item:Padding`; video appended after the JPEG,
or in a top-level **`mpvd`** box for HEIC/AVIF; file name pattern `…MP.(jpg|heic|avif)`; legacy
`Camera:MicroVideo*` (V1). Ultra HDR (https://developer.android.com/media/platform/hdr-image-format):
`hdrgm:Version="1.0"` (namespace `http://ns.adobe.com/hdr-gain-map/1.0/`), gain map is a second JPEG
indexed by **MPF (APP2)**; ISO 21496-1 metadata in APP2 with namespace string
`urn:iso:std:iso:ts:21496:-1\0` (libultrahdr `jpegr.cpp`).

**Samsung.** `SEFT` trailer (ExifTool `Samsung.pm` Trailer table): entries named `MotionPhoto_Data`,
`Image_UTC_Data`, `MCC_Data` (**mobile country code**), `Original_Path_Hash_Key`, `PhotoEditor_Re_Edit_Data`,
`Watermark_Info`, `Camera_Capture_Mode_Info`, `Captured_App_Info`, `Remaster_Info`, `PEg_Info`, `Auto_Enhance_Info`,
DualShot depth maps, etc.; trailer ends with `SEFT`, header `SEFH`. Galaxy S25 (One UI 7, 2025-01) adds
**C2PA to images edited with Galaxy AI** plus a visible "AI-generated content" label; unedited captures get no
C2PA (TechCrunch 2025-01-22; PetaPixel 2025-02-13). One UI 9.5 beta strings suggest the visible label can be
switched off, C2PA stays (Android Authority, 2026-11). Only "Samsung TV" is on the conformance list (2026-11-23).

**Other phones.** Xiaomi Camera / MediaEditor (HEIF, JPEG, DNG), vivo Camera/Albums/JOVI, Qualcomm
**Snapdragon 8 Elite Gen 5** (AL 2; chipset-level C2PA signing for OEM cameras) are conforming generators.

**Dedicated cameras.** Leica M11-P (2023-10, first C2PA camera; also SL3-S/Q3 variants), Sony a1/a1 II/a9 III/
a7-series via firmware + paid licence (stills 2025-01; **video C2PA from 2025-10** on a1 II, a9 III, FX3, FX30,
PXW-Z300 — Sony press release https://pro.sony/en_GB/press/video-authenticity-launch; PetaPixel 2025-10-30;
Camera Verify for stills, PetaPixel 2026-12-02), Nikon Z6III firmware 2.00 (C2PA **suspended and all certificates
revoked in 2025-09** after a signing flaw — PetaPixel 2025-09-04/22, NikonRumors 2025-09-21), Canon (news-org system
2026, details not found). None of these camera makers is on the new conformance list yet; their manifests are
signed with ITL-era or vendor certificates — validators may show them as untrusted.

**Editing apps.**
- **Photoshop/Lightroom**: XMP `xmp:CreatorTool` (`Adobe Photoshop 2x.x (Windows|Macintosh)`, `Adobe Photoshop
  Lightroom Classic …`), `xmpMM:History` (`stEvt:action`, `stEvt:softwareAgent`), `xmpMM:DocumentID/InstanceID/
  OriginalDocumentID` (`xmp.did:`/`xmp.iid:`/`adobe:docid:photoshop:`), `photoshop:DocumentAncestors`
  (bag of document IDs; known to bloat files to MB), Camera Raw settings `crs:` (`http://ns.adobe.com/camera-raw-settings/1.0/`),
  `lr:` hierarchical keywords; JPEG **APP13 `Photoshop 3.0\0` 8BIM** resources (IPTC-IIM inside) and
  **APP14 `Adobe`**. Content Credentials optional (opt-in) via C2PA.
- **GIMP** (libgimp `gimpimagemetadata.c`, libgimpbase `gimpmetadata.c`): EXIF `Software` = `GIMP <version>`
  (PACKAGE_STRING), `xmp:CreatorTool`, XMP namespace `http://www.gimp.org/xmp/` with `GIMP:API`, `GIMP:Platform`,
  `GIMP:TimeStamp`, `GIMP:Version`, `xmpMM:History` with `stEvt:softwareAgent`.
- **Snapseed**: since 2026-08 a C2PA conforming generator (`CN=Snapseed, O=Google LLC`; HEIC, JPEG, PNG). Older
  EXIF/XMP markers not verified.

---

## 4. Marker table

Path codes: `export` = written by the tool when saving/generating; `app-camera` = written at capture.

| id | platform | media | path | location | pattern / example | meaning | how to detect | stable since / last seen | confidence | source (URL, date) | privacy (what leaks) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| c2pa-jpeg-app11 | c2pa | image (JPEG, MPF) | export, app-camera | JPEG APP11 (`FFEB`), contiguous segments | payload `4A 50` `En(2)` `Z(4)` `LBox` `6A 75 6D 62`("jumb") … `jumd` with UUID `63327061-0011-0010-8000-00AA00389B71`; bytes 24..28 = `c2pa` | C2PA manifest store | parse APP11, JPEG-XT header, join segments with same `En` in `Z` order, check `jumb`/`jumd`/`c2pa` | 2021 (C2PA 1.0) – now | verified | c2pa-rs jpeg_io.rs; C2PA 2.5 §A.3.1 (2026-10) | container only: see c2pa-signer, cawg-identity, c2pa-thumbnail, c2pa-generator for what is inside |
| c2pa-png-cabx | c2pa | image (PNG) | export | PNG chunk `caBX` before IDAT | chunk type `63 61 42 58`, data = JUMBF `jumb` | C2PA manifest store | chunk walk | 2021 – now | verified | c2pa-rs png_io.rs; C2PA 2.5 §A.3.2 | container only (as c2pa-jpeg-app11) |
| c2pa-bmff-uuid | c2pa | video/image (MP4, MOV, HEIC, AVIF, M4A) | export, app-camera | top-level `uuid` box | ext. type `D8FEC3D6-1B0E-483C-9297-5828877EC481`, FullBox, purpose `manifest`/`original`/`update`/`merkle`\0, JUMBF | C2PA manifest store (or Merkle hashes for fragmented MP4) | box walk, compare UUID | 2021 – now | verified | c2pa-rs bmff_io.rs; C2PA 2.5 §A.5 | container only (as c2pa-jpeg-app11) |
| c2pa-riff-chunk | c2pa | image (WebP), AVI, WAV | export | RIFF sub-chunk `C2PA` (last in first RIFF) | FourCC `43 32 50 41` | C2PA manifest store | chunk walk | spec 1.3 – now | verified | c2pa-rs riff_io.rs; C2PA 2.5 §A.3.9 | container only (as c2pa-jpeg-app11) |
| c2pa-gif-appext | c2pa | image (GIF) | export | Application Extension `21 FF 0B` | identifier `C2PA_GIF`, auth code `01 00 00` | C2PA manifest store | block walk | – now | verified | c2pa-rs gif_io.rs; C2PA 2.5 §A.3.10 | container only (as c2pa-jpeg-app11) |
| c2pa-tiff-tag | c2pa | image (TIFF, DNG) | export, app-camera | IFD0 tag `0xCD41` type 7 | JUMBF bytes | C2PA manifest store (e.g. Pixel DNG) | IFD parse | – now | verified | c2pa-rs tiff_io.rs; C2PA 2.4 | container only (as c2pa-jpeg-app11) |
| c2pa-jxl-jumb | c2pa | image (JPEG XL box form) | export | top-level `jumb` box | `jumb` superbox with `c2pa` store | C2PA manifest store | box walk | spec 2.x – now | verified | C2PA 2.5 §A.3.11 | container only (as c2pa-jpeg-app11) |
| c2pa-id3-geob | c2pa | audio (MP3) | export | ID3v2 `GEOB` frame | MIME `application/c2pa` | C2PA manifest store | ID3 parse | – now | verified | c2pa-rs mp3_io.rs; C2PA 2.5 §A.3.5 | container only (as c2pa-jpeg-app11) |
| c2pa-pdf-af | c2pa | PDF | export | embedded file in `/AF` | `/AFRelationship /C2PA_Manifest`, subtype `application/c2pa` | C2PA manifest store | PDF object parse | – now | verified | c2pa-rs pdf_io.rs | container only (as c2pa-jpeg-app11) |
| c2pa-xmp-remote | c2pa | any with XMP | export | XMP `dcterms:provenance` | URI of remote manifest | manifest stored elsewhere (cloud) | XMP parse | – now | verified | C2PA 2.4/2.5 spec text | `identifies-post`: the URI points to a cloud manifest for this one asset; fetching it tells the host who opened it (FILia must never fetch it) |
| c2pa-text-vs | c2pa | text | export | Unicode variation selectors U+FE00–FE0F, U+E0100–E01EF | C2PATextManifestWrapper | manifest hidden in text (spec "under review") | scan for VS runs | 2.5 (2026-10) | verified | C2PA 2.5 §A.8 | as for any C2PA manifest (signer, identity assertions) |
| c2pa-thumbnail | c2pa | in manifest | export | assertion `c2pa.thumbnail.claim.jpeg/png`, `c2pa.thumbnail.ingredient*` | full JPEG/PNG inside JUMBF embedded-file box | preview of the asset/ingredients — benign nested image | inside a recognised C2PA store: do not report as hidden image | – now | verified | c2pa-rs assertions/labels.rs | `identifies-sender`/`device/location`: ingredient thumbnails can show the **un-cropped, un-redacted original** (faces, surroundings) that the sender removed |
| c2pa-generator | c2pa | any | export | claim `claim_generator` (v1) / `claim_generator_info.name/version` (v2); action `softwareAgent` | e.g. `{"name":"<tool>","version":"<x>"}` | identifies producing tool/model | CBOR decode of claim | v2 since spec 2.0 (2024) | verified | C2PA 2.2 §10.2.3.1 | `none` for vendor tools; app name/version and OS (`operating_system`) of the creator; custom fields (e.g. `com.<vendor>.assetId`) may hold a per-user or per-job id |
| c2pa-signer | c2pa | any | export | COSE `x5chain` leaf cert subject | e.g. `CN=Pixel Camera, O=Google LLC`; `CN=OpenAI Media Service, O=OpenAI OpCo, LLC` | identifies signing product/vendor | DER parse of cert in `c2pa.signature`; map via Conforming Products List | conformance program 2025 – now | verified | https://github.com/c2pa-org/conformance-public (2026-12-18) | `identifies-sender` when the certificate is issued to a person or newsroom (camera owners, signing services, CAWG X.509); `none` for vendor-level certs (OpenAI, Google LLC); `device/location` for per-device camera certificates (device serial may be in the cert — unverified) |
| c2pa-ai-dst | c2pa | any | export | `c2pa.actions(.v2)` action `digitalSourceType` | `http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia` / `compositeWithTrainedAlgorithmicMedia` / `compositeSynthetic` | AI-generated / AI-edited | CBOR decode | 1.2 – now | verified | C2PA guidance v1.0 2026-07-30 | `none` |
| c2pa-ai-disclosure | c2pa | any | export | assertion `c2pa.ai-disclosure` | `modelType`, `modelName`, `humanOversightLevel` | AI model disclosure | CBOR decode | spec 2.4/2.5 (2026) | verified | C2PA guidance v1.0 2026-07-30 | `none` (model name only); `humanOversightLevel` describes the workflow, not a person |
| c2pa-soft-binding | c2pa | any | export | assertion `c2pa.soft-binding` | `alg` e.g. `com.adobe.trustmark.Q`, `com.digimarc.validate.1` | a pixel watermark/fingerprint is also present | CBOR decode; watermark itself needs pixel decoding | 2024 – now | verified | softbinding-algorithm-list (2026-12-14) | `identifies-post` possible: the watermark payload is an id that resolves (via the vendor's registry) to a stored manifest, which may name the creator |
| cawg-identity | c2pa | any | export | assertion `cawg.identity` | signer_payload + X.509 or identity-claims-aggregation (verified social accounts) | names the creator — **personal data** | CBOR decode | 2025 – now | verified | c2pa-rs identity/assertion.rs | `identifies-sender`: name of person/organisation, verified social-media accounts, website, X.509 subject |
| seal-record | seal | image, video | export | EXIF `0xCEA1`; XMP `seal:seal`; JPEG APP8/APP9 `SEAL`; PNG `seAl`; BMFF/RIFF `SEAL`; MKV `0x5345414C` | `<seal seal="1" … s="…"/>` | SEAL signature (domain-based) | text match in those locations | 2024 – now | verified | github.com/hackerfactor/SEAL SPECIFICATION.md (2026-09) | `identifies-sender`: signer domain (`d=`), optional user id (`uid=`), `info`/`copyright`/`comment` text, signing time |
| iptc-dst-xmp | iptc | image, video | export | XMP `Iptc4xmpExt:DigitalSourceType` | full URI `http(s)://cv.iptc.org/newscodes/digitalsourcetype/<term>` | how the media was made (20 terms) | XMP parse; map term list | 2022 (AI terms 2023/2024) – now | verified | cv.iptc.org DST JSON (2026-12-18) | `none` |
| google-iptc-credit | google | image | export (Photos, Pixel Studio, Gemini) | XMP `photoshop:Credit` + `Iptc4xmpExt:DigitalSourceType` | `Made with Google AI` / `Edited with Google AI` + `trainedAlgorithmicMedia` / `compositeWithTrainedAlgorithmicMedia` | Google AI generated / edited | XMP parse | 2024-10 – now | verified (IPTC/Google) / property name secondary | iptc.org 2024-10-28; blog.google 2024-10-24 | `none` (vendor credit line only) |
| google-c2pa-gmps | google | image, video, audio | export | C2PA, signer `O=Google LLC`, app "Google Media Processing Services" | — | Gemini/Nano Banana/Veo/Lyria output | C2PA parse | 2025 – now | verified | docs.cloud.google.com content-credentials (2026-12-18) | `none` known (signed by Google LLC, no user field documented); action time = generation time of the user's request |
| google-pixel-c2pa | google | image (JPEG, DNG), video (MP4) | app-camera | C2PA, `CN=Pixel Camera, O=Google LLC`, AL 2 | — | Pixel 10+ camera capture | C2PA parse | 2025-09 – now | verified | Google security blog 2025-09-10; conformance list | `device/location`: device model and capture time; GPS if `stds.exif` is included (to verify); Google describes privacy-preserving per-device keys — unverified whether the cert identifies the device |
| google-synthid | google-synthid | image, video, audio | export | invisible watermark in pixels/samples | — | Google (and OpenAI) AI output | **not detectable offline** (portal only) | 2023 – now | verified | arXiv 2510.09263 (2025-10-10); OpenAI help (2026-12) | unknown: payload not public; Google does not document whether it encodes a user/session id (open question) |
| google-motionphoto | google | image (JPEG/HEIC/AVIF) | app-camera | XMP `GCamera:MotionPhoto`, `Container:Directory`; MP4 after EOI or `mpvd` box | `Camera:MotionPhoto="1"`, `Item:Semantic="MotionPhoto"`, `Item:Length=N` | still + short video | XMP + check trailer length = Item:Length, starts with `ftyp` | v1 (2021) – now | verified | developer.android.com motion-photo-format | `device/location`: the appended video contains seconds of extra footage and audio (people, voices) not visible in the still, and its own MP4 metadata (time, sometimes GPS) |
| google-ultrahdr | google | image (JPEG) | app-camera, export | XMP `hdrgm:Version="1.0"`; MPF APP2; ISO 21496-1 APP2 `urn:iso:std:iso:ts:21496:-1\0` | second JPEG after EOI = gain map | HDR gain map | MPF index + XMP `Item:Semantic="GainMap"` | Android 14 (2023) – now | verified | developer.android.com hdr-image-format; libultrahdr | `none` |
| openai-c2pa | openai | image (PNG, JPEG, WebP, GIF) | export | C2PA; signer `CN=OpenAI Media Service, O=OpenAI OpCo, LLC` (2026); older `Truepic Lens CLI in ChatGPT` | — | ChatGPT / API image | C2PA parse | 2024-02 – now | verified (current) / secondary (Truepic subject) | OpenAI help (2026-12); conformance list; hackerfactor.com | `none` known (signed by OpenAI; no user field documented); generation time |
| adobe-c2pa | adobe | image, video | export | C2PA signed by Adobe; `digitalSourceType` | Firefly: `trainedAlgorithmicMedia`; generative fill: `compositeWithTrainedAlgorithmicMedia` | Adobe AI output / edit | C2PA parse | 2023 – now | secondary | helpx.adobe.com (2024-10-23); Adobe Community | `identifies-sender` if the user opted into name/connected accounts (CAWG identity) in Photoshop/Lightroom; otherwise `none` |
| adobe-trustmark | adobe | image | export | invisible watermark | soft binding `com.adobe.trustmark.Q/C/P/F` | durable Content Credentials | open MIT decoder, needs pixel decoding | 2024 – now | verified | softbinding list; github.com/adobe/trustmark | `identifies-post`: payload is an id that resolves to the cloud-stored manifest (may name the creator) |
| adobe-ps-xmp | adobe | image | export | XMP `xmp:CreatorTool`, `xmpMM:History`, `photoshop:DocumentAncestors`; APP13 `Photoshop 3.0\0`; APP14 `Adobe` | `Adobe Photoshop <ver> (Windows)` | edited in Photoshop | XMP/APP parse | long-standing | verified (ExifTool namespaces) / secondary (values) | exiftool XMP.pm; c2pa-rs jpeg_io.rs | `identifies-sender`: `xmpMM:History`/`DocumentAncestors` link the file to other documents of the same user; older versions write file paths (user name in path); `photoshop:AuthorsPosition`, `dc:creator` if filled |
| adobe-lr-crs | adobe | image | export | XMP `crs:*` (`http://ns.adobe.com/camera-raw-settings/1.0/`) | `crs:Version`, `crs:ProcessVersion` | Camera Raw / Lightroom development | XMP parse | long-standing | verified | exiftool XMP.pm | `none` (edit settings); `lr:hierarchicalSubject` keywords may contain names of people |
| microsoft-c2pa | microsoft | image | export | C2PA (Bing Image Creator, Designer, Copilot, Azure) | — | Microsoft AI image | C2PA parse | 2023-05 – now | secondary | TechCrunch 2023-05-23; create.microsoft.com | `none` known |
| microsoft-invismark | microsoft | image, video | export | invisible watermark | soft binding `com.microsoft.invismark.1` | Microsoft watermark | proprietary, not offline | 2025-10 – now | verified (registration) | softbinding list | unknown payload; may be an id resolvable by Microsoft |
| midjourney-meta | midjourney | image (PNG/JPEG/WebP) | export | PNG text / XMP `Description`, `Author`, XMP `DigitalImageGUID`, IPTC DST | prompt + `Job ID: <uuid>`; `trainedAlgorithmicMedia` | Midjourney output | text/XMP parse | 2024 – ? | secondary | bushe.co; Midjourney help (search snippet) | `identifies-sender`: `Author` = Midjourney user name, Job ID resolves to the account's job page (`identifies-post`), prompt text |
| sd-a1111-parameters | stable-diffusion | image (PNG) | export | PNG `tEXt` key `parameters` | `…\nNegative prompt: …\nSteps: 20, Sampler: …, CFG scale: 7, Seed: …, Size: 512x512, Model hash: …` | A1111/Forge/SD.Next generation | chunk parse, regex `Steps: \d+, Sampler:` | 2022 – now | verified | A1111 modules/images.py | `identifies-sender` weakly: prompt text, model/LoRA names, sometimes local file paths and user-specific extension settings |
| sd-a1111-usercomment | stable-diffusion | image (JPEG, WebP) | export | EXIF `0x9286 UserComment` | `UNICODE\0` + parameters text | A1111 generation | EXIF parse | 2022 – now | verified | A1111 modules/images.py | as sd-a1111-parameters |
| sd-comfyui | stable-diffusion | image (PNG) | export | PNG `tEXt` keys `prompt`, `workflow` | JSON node graph (`"class_type": "KSampler"` …) | ComfyUI generation | chunk parse + JSON | 2023 – now | verified | ComfyUI nodes.py | `identifies-sender` weakly: workflow JSON often contains **local file paths** (user name in path), model file names, custom node names |
| sd-invokeai | stable-diffusion | image (PNG) | export | PNG text `invokeai_metadata` (older `invokeai_graph`, `sd-metadata`, `Dream`) | JSON | InvokeAI generation | chunk parse | 2022 – now | verified | InvokeAI image_files_disk.py; sd-prompt-reader | as sd-a1111-parameters |
| novelai-legacy | novelai | image (PNG) | export | PNG text `Software`, `Description`, `Comment` | `Software=NovelAI`, `Comment` JSON with `uc`, `steps`, `scale`, `seed` | NovelAI generation | chunk parse | 2022 – now | verified | A1111 images.py parser | `identifies-sender` weakly: prompt; `Source` field model; no account id known |
| novelai-stealth | novelai | image (PNG, WebP) | export | **LSB of alpha channel** (column-major) | magic `stealth_pngcomp` / `stealth_pnginfo`, then length + gzip JSON | NovelAI metadata hidden in pixels (benign LSB payload) | needs pixel (alpha) decoding; magic string confirms | 2023 – now | verified | github.com/NovelAI/novelai-image-metadata | as novelai-legacy (prompt, settings) — hidden in pixels |
| sd-iwm-v1 | stable-diffusion | image | export | invisible watermark (DWT+DCT) | bytes `StableDiffusionV1` | SD 1.x reference script output | open decoder, needs pixel decoding | 2022 – now | verified | CompVis scripts/txt2img.py | `none` (constant payload) |
| sd-iwm-sdxl | stable-diffusion | image | export | invisible watermark (DWT+DCT) | 48 bits `101100111110110010010000011110111011000110011110` | SDXL (diffusers/SGM) output | open decoder, needs pixel decoding | 2023 – now | verified | diffusers stable_diffusion_xl/watermark.py | `none` (constant payload) |
| meta-videoseal | meta | video, image | export | invisible watermark | VideoSeal 256-bit / PixelSeal | Meta + third-party watermark | open MIT model, pixel decoding | 2024-12 – now | verified | github.com/facebookresearch/videoseal; arXiv 2412.09492 | depends on deployer: 256-bit payload is free-form and **can encode a user/session id**; open decoder reveals the bits, not their meaning |
| apple-content-id | apple | image (HEIC/JPEG) + video (MOV) | app-camera | MakerNote `0x0011`; MOV `mdta` `com.apple.quicktime.content.identifier` | same UUID in both files | Live Photo pairing | MakerNote / Keys parse | iOS 9 – now | verified | exiftool Apple.html (2025-03-11); QuickTime.pm | `identifies-sender` indirectly: UUID links still and video and the original library item; same UUID in two shared files proves same source |
| apple-qt-keys | apple | video (MOV) | app-camera | `moov/meta/keys` + `ilst` | `com.apple.quicktime.make/model/software/creationdate/location.ISO6709/live-photo.*/camera.lens_model` | device, OS, **location** | Keys parse | long-standing | verified | exiftool QuickTime.pm | `device/location`: **GPS (`location.ISO6709`)**, device make/model, iOS version, lens, creation time |
| apple-makernote | apple | image | app-camera | EXIF MakerNote `Apple iOS\0` | `BurstUUID`, `ImageUniqueID`, `PhotoIdentifier`, `AccelerationVector`, `ImageCaptureType`, `SemanticStyle` | capture details, device identifiers | MakerNote parse | long-standing | verified | exiftool Apple.html | `device/location`: device model/camera, motion data; `ImageUniqueID`/`PhotoIdentifier`/`BurstUUID` link files to one device library |
| apple-gainmap | apple | image (HEIC/JPEG) | app-camera | aux image + XMP `HDRGainMap` (`http://ns.apple.com/HDRGainMap/1.0/`); URN `urn:com:apple:photo:2020:aux:hdrgainmap` | — | Apple HDR gain map | HEIF item/aux parse; JPEG MPF | iOS 14.1 – now | verified (namespace) / secondary (URN) | exiftool XMP.pm | `none` |
| samsung-seft-ai | samsung | image | app-camera, export | `SEFT` trailer entries; C2PA on Galaxy AI edits | `PhotoEditor_Re_Edit_Data`, `Original_Path_Hash_Key`, `MCC_Data`, `Watermark_Info`; visible label "AI-generated content" | edit history, region (MCC), AI edit | trailer parse (already in FILia) + C2PA | S24/S25 (2024/25) – now | verified (trailer) / secondary (C2PA) | exiftool Samsung.pm; TechCrunch 2025-01-22 | `device/location`: `MCC_Data` (country of SIM), `Image_UTC_Data` (time), `Original_Path_Hash_Key` (hash of original path), `PhotoEditor_Re_Edit_Data` (can restore the **pre-edit image**, e.g. removed objects) |
| sony-c2pa | sony | image, video (XAVC/MP4) | app-camera | C2PA (+ 3D depth data in video) | — | Sony camera authenticity | C2PA parse | stills 2025-01, video 2025-10 – now | secondary | pro.sony press; PetaPixel 2025-10-30 | `identifies-sender`/`device/location`: per-camera signing certificate (licence bought per camera/organisation); camera model, serial possibly |
| leica-c2pa | leica | image (JPEG/DNG) | app-camera | C2PA | — | Leica M11-P etc. | C2PA parse | 2023-10 – now | secondary | c2paviewer.com (2026-02) | `identifies-sender`/`device/location`: device certificate, artist/copyright if set in camera |
| nikon-c2pa | nikon | image | app-camera | C2PA (Z6III fw 2.00) | — | certificates **revoked** 2025-09 | C2PA parse + revocation | 2025-08 – suspended | secondary | PetaPixel 2025-09-22 | `device/location`: per-camera certificate (revoked) |
| gimp-xmp | gimp | image | export | EXIF `Software`; XMP `GIMP:API/Platform/TimeStamp/Version` (`http://www.gimp.org/xmp/`); `xmpMM:History` | `GIMP 3.0.x` | edited in GIMP | EXIF/XMP parse | 2.10 – now | verified | gitlab.gnome.org GIMP libgimp source | `device/location` weakly: OS platform and GIMP version; `xmpMM:History` instance ids |
| snapseed-c2pa | google | image (HEIC/JPEG/PNG) | export | C2PA `CN=Snapseed, O=Google LLC` | — | edited in Snapseed | C2PA parse | 2026-08 – now | verified | conformance list | `none` known |
| kling-mark | kling | image, video | export | "digital identity" (watermark, possibly metadata) | — | Kling output | unknown; vendor detector only | ? | unverified | kling.ai/docs/ai-content-detection | unknown |
| apple-imageplayground | apple | image | export | metadata (EXIF/IPTC/C2PA not stated) | — | Apple AI output | unknown | iOS 18.2 (2024-12) | unverified | AppleInsider forum | unknown |

---

## 5. Existing public catalogues

| Catalogue | What | Licence | Currency |
|---|---|---|---|
| **ExifTool tag documentation & source** (https://exiftool.org/TagNames/, https://github.com/exiftool/exiftool) | broadest catalogue of maker notes, XMP namespaces, QuickTime keys, Samsung trailer, C2PA/JUMBF, SEAL, PNG `parameters` | same terms as Perl (Artistic/GPL) | very current (13.69, 2026-12-15) |
| **C2PA Conforming Products List** (https://github.com/c2pa-org/conformance-public, explorer https://spec.c2pa.org/conformance-explorer/) | 422 records / 353 products: certificate DN (CN, O), product type, assurance level, media types, dates — the de-facto "known claim generators" list | CC-BY-4.0 | updated 2026-12-18 |
| **C2PA Soft Binding Algorithm List** (https://github.com/c2pa-org/softbinding-algorithm-list) | 96 registered watermark/fingerprint algorithm IDs | CC-BY-4.0 | 2026-12-14 |
| **IPTC Digital Source Type CV** (https://cv.iptc.org/newscodes/digitalsourcetype/) | AI/capture source terms | CC BY 4.0 | maintained |
| **C2PA spec + c2pa-rs / c2patool** | normative embedding locations, labels | spec CC-BY-4.0; c2pa-rs MIT/Apache-2.0 | 2.5 (2026-10) |
| **stable-diffusion-prompt-reader** (https://github.com/receyuki/stable-diffusion-prompt-reader) | parsers for A1111, ComfyUI, InvokeAI, NovelAI (incl. stealth), Easy Diffusion, SwarmUI, Fooocus, Draw Things | MIT | 2026-11-23 |

No single maintained public list combines AI generators, cameras and editing apps with their **claim
generator strings** and metadata. The conformance list covers only certified products (it lacks Adobe
Photoshop/Firefly, Microsoft, Meta, Apple, Sony, Leica, Nikon, Canon as of 2026-12-18), and it lists the
certificate subject, not `claim_generator_info.name`. FILia's catalogue would therefore be new; the
conformance list and the soft-binding list can be imported automatically (CC-BY-4.0, attribution required).

## 6. Privacy (details; see section 0 for the ranked list)

Show carefully (or only on request): `cawg.identity` (named creator, social accounts), C2PA signer certificates
of individual photographers (Sony/Leica/Nikon cameras: certificates may name the owner or organisation),
C2PA `stds.exif` / ingredient thumbnails (may contain GPS and an **un-cropped/un-redacted original thumbnail**),
Apple `com.apple.quicktime.location.ISO6709` and EXIF GPS, Apple `ContentIdentifier`/`BurstUUID`/`ImageUniqueID`
(link files to each other and to a device library), Samsung `MCC_Data` (country) and `Original_Path_Hash_Key`,
Midjourney Job ID / Author (account), SD prompts (may contain names), NovelAI stealth JSON (prompt), Photoshop
`DocumentAncestors` (IDs of other documents), Lightroom/Photoshop `xmpMM:History` (file paths in some versions).

## 7. Open questions and proposed own tests (no uploads needed)

1. **Exact `claim_generator_info.name` strings** for OpenAI, Google GMPS, Adobe Firefly/Photoshop, Microsoft,
   Samsung, Pixel — generate one file with each (account required by the user, not by us) and run
   `c2patool <file> --detailed`; record name/version and assertion list.
2. **Pixel 10 motion photo + C2PA together**: does the C2PA hash cover the appended MP4 (`c2pa.hash.data`
   exclusions) — capture a motion photo and inspect with c2patool and FILia.
3. **Midjourney field layout** (PNG/WebP/JPEG downloads): which keys, whether C2PA is present now.
4. **Apple Image Playground / Clean Up**: export and check EXIF/XMP/C2PA (`exiftool -a -G1 -XMP:all -EXIF:all`).
5. **Samsung Galaxy AI edit**: confirm C2PA location (APP11 vs SEFT entry) and the `SEFT` entry names written for AI edits.
6. **Sony/Leica/Nikon** sample files: verify C2PA location in RAW (ARW/DNG/NEF tag `0xCD41`?) and video (`uuid` box).
7. **Size statistics**: typical C2PA store size (with thumbnails/ingredients) so FILia can set a sane
   threshold for "unusually large APP11 / caBX".
8. **NovelAI stealth**: confirm magic variants (`stealth_pnginfo` uncompressed vs `stealth_pngcomp`) and the
   RGB-LSB variant (`stealth_rgbinfo`/`stealth_rgbcomp`, reported by community tools; unverified).
9. **Kling, Pika, Ideogram, Runway** metadata (Runway is C2PA conforming; others unknown).
10. Whether the Digital Omnibus deferral of Art. 50(2) (to 2026-12-02 for marketed systems) was adopted.
