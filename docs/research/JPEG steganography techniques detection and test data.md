# JPEG steganography: techniques, detection and test data

Research report for FILia and FILia-detect-train (model M6). Date: 2026-12-18.
No code or repository was changed. Video is covered by a separate report.

How to read the source marks:

- **[verified]**: I opened the source on 2026-12-18 and the claim is on the page or in the file.
- **[secondary]**: found only in a search summary, a news article or a vendor blog. Check before relying on it.
- **[background]**: from my own knowledge of the literature. Not re-checked today. The link points to where to check.
- **[unverified]**: I could not confirm it. Treat it as an open point.

---

## 0. Summary and prioritised recommendations

### The three facts that drive everything

1. **M6 as trained today detects a laboratory case.** It sees single-compressed greyscale tiles at QF 75/90/95 with three simulated academic methods. Real JPEGs are colour, mostly double-compressed, and at other qualities. Every source agrees that detectors lose most of their accuracy on images from a different source ("cover-source mismatch", CSM). Aletheia's own measurements show this: its nsF5 model gives **14.7% to 34% false alarms** on other cover sets, and accuracy on foreign sources "sometimes" falls to chance ([Aletheia README-MODELS](https://github.com/daniellerch/aletheia/blob/master/README-MODELS.md), verified). A false-alarm rate of 1e-4 is three orders of magnitude stricter than that.
2. **Images received through messengers and social networks are re-compressed.** Facebook, Instagram, WhatsApp, Telegram and Signal decode, resize and re-encode photos (details in section 2.6). This destroys almost all classic DCT steganography. In a 2015 test on Facebook, F5 failed in 20 of 20 extractions and Steghide in 17 of 20 ([arXiv 1506.02071](https://arxiv.org/pdf/1506.02071), secondary). So on platform-processed images M6 has almost nothing to find, and every alarm there is very likely false. Real stego survives where the file travels bit-exact: "send as file/document", e-mail, cloud storage, downloads, USB.
3. **Malware almost never uses DCT-domain steganography.** Reported campaigns append data after the end marker, put it in metadata, or overwrite bytes inside the file (section 1.4). I found no confirmed in-the-wild case of J-UNIWARD-style embedding. These cases belong to FILia's rules, not to M6. They are cheap, exact, and have near-zero false alarms.

### Recommendations for M6 (in order)

| # | Recommendation | Why | Effort |
|---|---|---|---|
| M1 | **Add double-compressed and platform-like covers to the cover class.** Re-compress a share of the covers a second time (first QF 60–100, second QF 70–90, with and without resize between; 4:2:0 colour pipeline before greyscale extraction; libjpeg-turbo and MozJPEG; progressive). Label them `cover`. | The dominant real-world false-alarm source. Aletheia: uncorrected, 40% of covers re-compressed at QF 80 were reported as F5 ([README-ATTACKS](https://github.com/daniellerch/aletheia/blob/master/README-ATTACKS.md), verified). | Small. Only `prep/covers.py`. |
| M2 | **Widen the quality range.** Sample QF continuously from about 60 to 98, plus non-standard quantisation tables (camera and phone tables). Do not train QF 99/100 into the CNN (see M7). | Real files are not at exactly 75/90/95. Signal uses 70 and 75, Telegram 80, Twitter 85, Facebook 71–85 (section 2.6). | Small. |
| M3 | **Add the methods conseal already has: J-MiPOD, F5, EBS, JPEG LSB (JSteg-like).** Keep J-UNIWARD, UERD, nsF5. HILL/MiPOD/S-UNIWARD/WOW are **spatial** methods and do not apply to a JPEG-domain model. Drop them from the M6 plan (they are listed in PLAN.md's generator line). | conseal 2026.11 implements EBS, F5, J-MiPOD, J-UNIWARD, nsF5, UERD and LSB for JPEG ([PyPI](https://pypi.org/project/conseal/), verified). J-MiPOD was one of the three ALASKA2 methods. | Small. `METHODS` table in `prep/stego.py`. |
| M4 | **Generate real-tool stego at prep time: Steghide, OutGuess, F5 (Java), JSteg, JPHide.** Run the tools on our own CC BY covers. Use them first for evaluation; add them to training as extra classes only if the evaluation shows M6 misses them. | These are what people actually run. Their traces differ from the simulators (Steghide swaps coefficient pairs; F5 re-encodes with its own encoder at QF 80; OutGuess corrects the histogram). | Medium. Tools are GPL/BSD and are **not shipped** (section 3.3). |
| M5 | **Report a binary "cover vs. any stego" score at FPR 1e-4, not per-class accuracy.** Calibrate the threshold on at least 100,000, better 1,000,000, clean tiles from sources **not** in training. Aggregate over several tiles per file (for example: alarm only if k of n tiles exceed the threshold). | 1e-4 needs ≥10,000 clean files just to observe one false alarm; a stable estimate needs 10–100 times more. The gate must be measured on real, mixed-source data. | Medium. |
| M6 | **Gate M6 on file provenance in FILia.** If a JPEG looks platform-processed (FBMD tag, known platform quantisation tables, typical dimensions such as 1280/1600/2048 on the long side, stripped metadata, detected double compression), either skip M6 or apply a stricter threshold and say so in the finding. | Stego rarely survives the platform; alarms there are nearly all false (fact 2). | Small on the rule side. |
| M7 | **Handle QF 99/100 with the reverse JPEG compatibility attack (RJCA) instead of the CNN.** | RJCA uses rounding errors after decompression and is close to perfect at QF 99–100, for all methods ([Butora & Fridrich, TIFS 2020, DOI 10.1109/TIFS.2019.2940904](https://doi.org/10.1109/TIFS.2019.2940904); implemented in [sealwatch](https://github.com/uibk-uncover/sealwatch), MPL-2.0, verified). Double compression breaks it, so it needs the same gate as M6. | Medium. |
| M8 | **Later: colour input (Y, Cb, Cr).** | Real tools embed in chroma too. ALASKA2 was colour. Greyscale-Y is an acceptable first version. | Larger. |
| M9 | **Be honest in the docs about expected results.** At FPR 1e-4 on mixed real images, expect good detection only for naive tools at medium to high payload (JSteg, OutGuess, F5, Steghide near capacity). Expect low recall for J-UNIWARD/UERD/J-MiPOD below about 0.3 bpnzAC. | Even the ALASKA2 winners, on matched sources, were scored by weighted AUC and not at 1e-4. | None. |

### Recommendations for FILia rules (exact checks, no model)

| # | Check | Catches | Notes |
|---|---|---|---|
| R1 | **Data after EOI (FFD9)**, with an allow-list for benign trailers: MPF/multi-picture, Motion Photo/MP4 trailer, gain maps (Ultra HDR), Samsung trailers, a few bytes of whitespace. Classify the tail: base64 (also reversed, also with a substituted alphabet such as `@` for `A`), `MZ`/PE, ZIP/RAR/7z, script text, high-entropy blob. | SteganoAmor/TA558 2024, SANS ISC June 2025, "AgentTesla in reversed base64", appendX/Camouflage-type tools. | Probably the highest-value JPEG check. FILia already has appended-payload generation in the plan. |
| R2 | **Metadata payloads**: script or `eval`/base64 in EXIF fields, oversized COM or APPn segments, unknown APPn identifiers, PHP/JS/HTML in any text field, ZIP inside a comment. | Magecart EXIF skimmer 2020, EXIF web shells. | |
| R3 | **Tool signatures**: F5's encoder comment `JPEG Encoder Copyright 1998, James R. Weeks and BioElectroMech.` with a non-libjpeg file structure; JPHide/Invisible Secrets/Camouflage markers known from Stegdetect. | F5 Java and PixelKnot-family output. | Aletheia found the F5 signature in 1800 of 1800 F5 images and 0 of 1400 covers ([README-ATTACKS](https://github.com/daniellerch/aletheia/blob/master/README-ATTACKS.md), verified). Report as "tool signature", low severity: a signature is not proof of a message. |
| R4 | **Structural anomalies**: bytes between segments, garbage inside the entropy-coded scan after the last MCU, restart-marker abuse, non-image data at a fixed offset, mismatch between declared dimensions and decoded MCU count. | RoKRAT/APT37 2025 (XOR-encoded shellcode inside a "JPEG"), polyglots. | Overlaps with FILia's existing polyglot work. |
| R5 | **Provenance tags as information, not alarms**: FBMD in IPTC "Special Instructions", C2PA/JUMBF in APP11, IPTC `DigitalSourceType` (AI-generated), known messenger quantisation tables. | Answers "where was this file?" and feeds gate M6. | Never a finding on its own. |
| R6 | **Optional exact Steghide check**: Steghide seeds its position generator with only 2^32 values. Trying all seeds proves presence without the password (CVE-2021-27211; [stegseek README](https://github.com/RickdeJager/stegseek), verified). | Steghide, with near-zero false alarms. | Minutes of CPU per file, so opt-in only. stegseek is GPL-2.0 and must not be linked or shipped; a clean-room reimplementation of the idea would be needed. Owner decision. |
| R7 | **JSteg/sequential-LSB chi-square test and F5 histogram/calibration attack** as cheap statistical pre-checks. | JSteg, old F5, naive LSB-in-DCT tools. | Both are in sealwatch (MPL-2.0) for reference. They have real false-alarm rates (Aletheia: F5 calibration 4–11.5% on covers), so use them as features or hints, not as findings at 1e-4. |

### Answers to the owner's side questions

- **"Is nobody else doing this?"** No, this exists. JPEG steganalysis is a 25-year-old research field. Open tools with trained models exist: Aletheia (MIT; EfficientNet-B0 models for Steghide, nsF5, J-UNIWARD, J-MiPOD, OutGuess) and sealwatch (MPL-2.0; SRNet, EfficientNet with pretrained weights). What does **not** exist, as far as I found, is a detector with a proven 1e-4 false-alarm rate on mixed real-world images, packaged for offline CPU scanning. That is M6's possible contribution, and it is also the hard part.
- **"Open Images might already contain stego."** Possible but negligible. The share of real stego in public Flickr photos is far below the label noise that training tolerates. A larger issue is that Open Images JPEGs were already compressed once (by camera and by Flickr); after decode, downscale and fresh compression that history is mostly gone, which is exactly why the covers look "too clean" (M1).
- **"Messengers add hidden data. Would this be found?"** Partly. Facebook and Instagram add an `FBMD…` identifier in IPTC metadata: a rule finds it with certainty (R5), M6 does not look at metadata. Invisible AI watermarks (SynthID, Meta's watermark for Meta AI images) sit in the pixels and are built to survive compression. M6 is not trained on them and should not be expected to detect them. No public detector exists for SynthID. Ordinary messenger re-compression adds no hidden payload; it only changes compression traces.

---

## 1. Latest techniques (state of the art to 2026)

### 1.1 Academic JPEG methods (content-adaptive, DCT domain)

All of these change quantised DCT coefficients by ±1. They choose positions by a cost function and (in theory) code the message with syndrome-trellis codes. Research code usually **simulates** the changes at the theoretical bound. conseal does the same: "simulates the embedding changes"; only nsF5 also embeds a real message ([PyPI conseal 2026.11, released 2026-10-31](https://pypi.org/project/conseal/), verified).

| Method | Year | Idea | Detectability | Public implementation and licence |
|---|---|---|---|---|
| nsF5 | 2007 | F5 without shrinkage, wet-paper codes. Not adaptive. | Easiest of the three in M6 today. | conseal (MPL-2.0); Aletheia; DDE lab Matlab [background: [DDE download page](https://dde.binghamton.edu/download/stego_algorithms/), page reachable, licence terms not re-read]. |
| UERD | 2015 | Cost from block energy and quantisation step. Fast. | Medium. | conseal (MPL-2.0). |
| J-UNIWARD | 2014 | Cost from wavelet-domain distortion of the decompressed image. | Hard at low payload. The standard benchmark. | conseal (MPL-2.0); DDE lab; Aletheia. |
| J-MiPOD | 2020 | Minimises the power of the optimal detector under a Gaussian model. | Similar to or harder than J-UNIWARD, especially at high QF [background: Cogranne, Giboulot, Bas, IH&MMSec 2020]. | conseal (MPL-2.0). |
| EBS | 2012 | Entropy-block cost. Older. | Easier than UERD. | conseal (MPL-2.0). |
| SI-UNIWARD and other side-informed methods | 2014+ | Use the rounding errors of the **uncompressed** original. Sender needs the RAW/PNG source. | Much harder. Aletheia's side-informed SRNet models at payload 0.10 are **at chance** (verified, README-MODELS). | DDE lab Matlab [background]. Not in conseal's method list. |
| Colour: GINA, CCFR and "spread payload over Y/Cb/Cr" | 2015–2020 | Distribute payload between luminance and chroma. ALASKA used J-UNIWARD, UERD and J-MiPOD on colour images [background: [ALASKA#2 paper, WIFS 2020](https://dblp.uni-trier.de/rec/conf/wifs/CogranneGB20.html)]. | Chroma embedding is detectable by colour-aware networks; Y-only detectors miss part of it. | conseal exposes single-channel simulators; the colour split is up to the caller (verified from the API names; no built-in colour strategy confirmed). |
| Adversarial embedding (ADV-EMB, "backpack", min-max) | 2019–2021 | Adjust costs with gradients of a detector to fool it. | Fools the targeted detector; a retrained detector recovers most of it [background]. | Research code only; licences vary. Not needed for M6 v1. |
| Batch steganography | ongoing | Spread a payload over many images. | Per-image payload becomes tiny. Single-image detectors fail by design; needs pooled analysis over a user's files [background]. | Research only. |

### 1.2 Robust steganography (built to survive re-compression)

This is the family that matters for social networks. The message must survive the platform's JPEG re-compression.

- **Dither-modulation and re-compression-aware schemes** (DMAS, GMAS and successors): [arXiv 2007.08301](https://arxiv.org/pdf/2007.08301), [arXiv 2304.13297](https://arxiv.org/pdf/2304.13297), [arXiv 2411.13819](https://arxiv.org/pdf/2411.13819) (secondary: titles and abstracts only).
- **Transport-channel matching (TCM)**: upload repeatedly until the image no longer changes, then embed ([arXiv 2211.10095](https://arxiv.org/pdf/2211.10095), secondary).
- **Errorless robust JPEG steganography** (Butora, Puteaux, Bas; IEEE TDSC 21(4), 2024; [arXiv 2211.04750](https://arxiv.org/html/2211.04750v2), verified via search summary): embeds in 64 lattices so the message is always readable after re-compression with a known quantisation table. Tested with three JPEG compressors and Slack. Follow-up with polar codes: [arXiv 2306.15246](https://arxiv.org/pdf/2306.15246).
- **Older practical robust tool: YASS.** In the multi-platform study by Ning et al. it was the most robust of the tools tested ([UMich paper](https://web.eecs.umich.edu/~harshavm/papers/cns14.pdf), secondary).
- **QIM-based robust embedding**: Aletheia has a dedicated detector ("Robust steganography (QIM)" in README-ATTACKS, verified heading).

Detectability: robust schemes pay for robustness with larger or more structured changes, so they are generally **easier** to detect than J-UNIWARD at the same payload, if the detector was trained on them [background]. Public code: mostly research repositories with no or unclear licence [unverified per repository]. None is in conseal.

A 2026 benchmark ("Stego Battlefield", SADBench, [arXiv 2605.05789](https://arxiv.org/abs/2605.05789), 2026-05-07, abstract verified) reports: in-domain detection is near-perfect, **detectors fail to transfer to new distributions**, and on social media payloads either survive minimal compression or are adapted to strong compression through simulated training.

### 1.3 Deep-learning, generative and coverless steganography

- **Encoder-decoder "deep hiding"** (HiDDeN, SteganoGAN, StegaStamp, invertible networks): work in the pixel domain and normally output PNG. Aletheia has a SteganoGAN model with 0.994 accuracy on its own data (verified), so these are easy to detect when the detector knows them. Plain JPEG compression destroys non-robust variants. Relevance for a JPEG scanner: low, except robust variants (StegaStamp-type), which behave like watermarks.
- **Generative / coverless / provably secure** (Meteor, Discop, Pulsar and diffusion-based schemes): the image is **generated** from the message, there is no cover and no modification. Recent work: "Provably Secure Covert Messaging Using Image-based Diffusion Processes" ([arXiv 2503.10063](https://arxiv.org/html/2503.10063v1), 2025, IEEE SaTML), "Plug-and-Hide" ([arXiv 2409.04878](https://arxiv.org/pdf/2409.04878v5)), a latent-diffusion scheme at AAAI 2026 ([link](https://ojs.aaai.org/index.php/AAAI/article/view/37125)), and [arXiv 2603.09348](https://arxiv.org/html/2603.09348v1) (all secondary: abstracts via search).
  **Consequence:** classic steganalysis cannot detect these in principle. The stego image is statistically a normal output of the generator. The only handle is "this is an AI-generated image", which is not evidence of a message. M6 should explicitly declare this family out of scope.
- **AI watermarks** (SynthID, Stable Signature, Meta's invisible watermark, TrustMark, C2PA "durable credentials"): technically robust steganography with a tiny fixed payload. See section 2.6.

### 1.4 Practical tools and what malware really does

**Tools people run:**

| Tool | Domain | How it embeds | Detectability | Licence (code) |
|---|---|---|---|---|
| JSteg / jsteg | DCT LSB | Replaces LSBs of coefficients (skips 0 and 1), sequentially. | Trivial: chi-square attack (Westfeld & Pfitzmann 1999) [background]. | Original: IJG-patch, old. Go reimplementation [lukechampine/jsteg](https://github.com/lukechampine/jsteg): MIT (verified via GitHub API). |
| OutGuess 0.1/0.2 | DCT LSB | Random walk, then corrects the histogram. | Detectable by blockiness/calibration ("Attacking the OutGuess", Fridrich et al. 2002) and by CNNs. Aletheia ships an OutGuess model (verified). | 4-clause BSD ("old BSD", with advertising clause) in the maintained fork [resurrecting-open-source-projects/outguess](https://github.com/resurrecting-open-source-projects/outguess) (LICENSE read, verified). Some source files carry their own licences ([provos.org](https://www.provos.org/p/outguess/)). |
| F5 (Westfeld, Java) | DCT | Decrements absolute values, matrix encoding. Always re-encodes with its own Java encoder, default QF 80. | Histogram/calibration attack; double compression; **file signature** (rule R3). Aletheia: calibration detects 28–97% depending on payload, with 4–11.5% false alarms (verified). | GPL for the F5 part; bundled encoder parts have their own terms ([matthewgao/F5-steganography `license.txt`](https://github.com/matthewgao/F5-steganography), verified). |
| Steghide 0.5.1 | DCT | Graph-theoretic exchange of coefficient pairs; preserves first-order statistics. Low capacity. | Aletheia EfficientNet-B0: 0.945 accuracy on ALASKA2, and unusually it transfers well to BOSSbase (verified). Exact detection through the 2^32 seed weakness (rule R6). | GPL-2.0 (COPYING in [StefanoDeVuono/steghide](https://github.com/StefanoDeVuono/steghide), verified). |
| JPHide / JPSeek | DCT LSB | Blowfish-driven pseudo-random LSB changes. | Stegdetect-era statistical tests; CNNs if trained. | [h3xx/jphs](https://github.com/h3xx/jphs): GPL-3.0 per GitHub (verified via API; original licence text not read). |
| PixelKnot (Android) | DCT | F5 algorithm. | As F5. | GPL-3.0 ([guardianproject/PixelKnot](https://github.com/guardianproject/PixelKnot), verified via API). |
| OpenStego | Pixel LSB | Works on PNG/BMP output, **not** JPEG. | Not relevant for M6. | GPL-2.0 (verified via API). |
| Other mobile apps (StegoAppDB set: PixelKnot, Passlok, Steganography_M, PocketStego, MobiStego and others) | mostly pixel LSB into PNG; a few JPEG | App-specific; many leave signatures or fixed embedding paths. | Often detectable by signature (Chen et al., "Tackling Android Stego Apps in the Wild", [arXiv 1808.00430](https://ar5iv.labs.arxiv.org/html/1808.00430)) [background for the app list; not re-verified]. | Varies. |
| "Append" tools (Camouflage, appendX, `cat a.jpg b.zip`), Invisible Secrets | appended data / comment | Data after EOI or in segments. | Exact rule (R1). Stegdetect lists "jsteg, jphide, invisible secrets, outguess 01.3b, F5 (header analysis), appendX and camouflage" ([launchpad.net/stegdetect](https://launchpad.net/stegdetect), secondary). | n/a |

**Malware and attack campaigns using JPEG (reported cases):**

| Case | Date | Where the data is | Source |
|---|---|---|---|
| SteganoAmor / TA558: VBS downloads a JPG that carries a base64-encoded payload; 320+ attacks; Agent Tesla, FormBook, Remcos, LokiBot, GuLoader, XWorm | April 2024 | Base64 text added to the image file (appended; per reporting, between `<<BASE64_START>>`/`<<BASE64_END>>` markers [background for the marker detail]) | [Positive Technologies report](https://global.ptsecurity.com/en/research/pt-esc-threat-intelligence/steganoamor-campaign-ta558-mass-attacking-companies-and-public-institutions-all-around-the-world/) (page not fetchable today: certificate error); [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-steganoamor-attacks-use-steganography-to-target-320-orgs-globally/), [The Hacker News](https://thehackernews.com/2024/04/ta558-hackers-weaponize-images-for-wide.html) (secondary) |
| "A JPEG With A Payload": .NET DLL as base64 after EOI, with `A` replaced by `@` | 2025-06-16 | After EOI | [SANS ISC diary 32048, Didier Stevens](https://isc.sans.edu/diary/rss/32048) (verified) |
| APT37 / RoKRAT: shellcode hidden in a JPEG ("Father.jpg") on Dropbox, XOR-encoded | 2025-08-04 | Inside the file at an offset behind valid image data | [Genians Security Center](https://www.genians.co.kr/en/blog/threat_intelligence/rokrat_shellcode_steganographic) (secondary: offsets and keys from news coverage) |
| AgentTesla: reversed base64 PE appended to JPG | undated | After image data | [OPSWAT Filescan datasheet](https://www.opswat.com/docs/filescan/datasheet/steganography-analysis) (secondary, vendor) |
| Magecart Group 9: skimmer JavaScript in the EXIF Copyright field of a favicon; stolen data sent out as an image | June 2020 | EXIF metadata | [Malwarebytes](https://www.malwarebytes.com/blog/threat-analysis/2020/06/web-skimmer-hides-within-exif-metadata-exfiltrates-credit-cards-via-image-files/) (secondary) |
| JPG with `eval`/base64 in EXIF "Model" | 2023 | EXIF metadata | [Cisco Umbrella](https://umbrella.cisco.com/blog/picture-perfect-how-jpg-exif-data-hides-malware) (secondary) |
| HP Wolf: malicious code in images hosted on archive.org; XWorm in pixel data read through a bitmap object | Jan and Sept 2025 | Appended/base64 and pixel data (not DCT) | [HP press release Jan 2025](https://www.hp.com/us-en/newsroom/press-releases/2025/hiding-in-plain-site-attackers-sneaking-malware-into-images-on-websites.html), [Sept 2025](https://www.hp.com/us-en/newsroom/press-releases/2025/hp-september-2025-threat-report.html) (secondary) |
| "Picture imperfect: the risk of malicious JPGs" | 2026-04-28 | Overview | [Barracuda blog](https://blog.barracuda.com/2026/04/28/picture-imperfect-risk-malicious-jpgs) (secondary) |
| Stegoloader, Worok, Stegano/AdGholas, Witchetty | 2015–2022 | **PNG/BMP** pixel LSB or alpha channel, not JPEG | [background]; Stegoloader-in-PNG confirmed by the Barracuda article |

**Conclusion for 1.4:** real attacks on JPEG are container tricks (append, metadata, overwrite). They are found by parsing, not by statistics. DCT-domain tools are used by people (CTF players, hobbyists, some criminal and espionage communication), not by commodity malware. I found no public report of malware using content-adaptive DCT embedding [unverified negative: absence of evidence].

---

## 2. Best detection approach

### 2.1 Current best detectors

- **Pretrained ImageNet CNNs, fine-tuned.** The ALASKA2 result. "ImageNet Pretrained CNNs for JPEG Steganalysis" (Yousfi, Butora, Khvedchenya, Fridrich; WIFS 2020; [PDF](https://janbutora.github.io/assets/pdfs/Alaska-2-Revised.pdf); abstract verified): EfficientNet, MixNet and ResNet fine-tuned from ImageNet "perform significantly better" than SRNet trained from scratch, and **removing pooling or stride in the first layers helps**. This is the "surgery" idea: keep full resolution early, because the stego signal is a weak high-frequency noise. Follow-ups: "Improving EfficientNet for JPEG steganalysis" (Yousfi et al., IH&MMSec 2021) and NVIDIA's "EfficientNet surgical modifications" (Fuji Tsang) [background]; "How to Pretrain for Steganalysis" (Butora, Yousfi, Fridrich; IH&MMSec 2021; [record](https://researchconnect.suny.edu/en/publications/how-to-pretrain-for-steganalysis/)) introduces JIN pretraining: pretrain on stego embedded in ImageNet, which beats plain ImageNet pretraining [background for the result].
  **For M6:** EfficientNet-B0 with ImageNet weights is the right family. Check two details in `train/m6_jpeg_stego.py`: (a) the stem stride (a stride-1 stem or an unpooled first stage costs CPU time but is where most of the published gain comes from), and (b) the input representation (decompressed, **non-rounded, non-clipped** pixels, or DCT coefficients; rounding to 8 bits throws signal away, especially at high QF).
- **SRNet** (Boroumand, Chen, Fridrich; TIFS 2019; [DOI](https://doi.org/10.1109/TIFS.2018.2871749)): the pre-ALASKA2 reference network. Still a good baseline. Implemented with weights in sealwatch.
- **JPEG-phase-aware and DCT-domain designs** (DCTR/GFR/PHARM features, J-XuNet, OneHot-conv, selection-channel-aware variants): exploit the 8×8 grid position. With modern CNNs the gain is small, but the lesson holds: **never break the 8×8 grid alignment**. M6 crops must start on a multiple of 8 (worth checking in `prep/covers.py`; a fresh compression after the crop guarantees it for training, but inference tiles cut from a real JPEG must be grid-aligned and taken from the coefficients, not re-compressed).
- **Rich models + FLD ensemble** (cc-JRM, DCTR, GFR, PHARM): weaker than CNNs on big data, but cheap, CPU-friendly and less data-hungry. In sealwatch with Rust backends (verified README). Useful as a sanity baseline and for small training sets.
- **Aletheia** ([repo](https://github.com/daniellerch/aletheia), MIT, last push 2026-12-09, verified): EfficientNet-B0 models on 512×512 patches for Steghide, nsF5, J-UNIWARD, J-MiPOD, OutGuess and spatial methods; structural attacks; F5 calibration; double-compression detector; EOF and metadata checks; F5 signature; **DCI** (below). Its external Octave/Matlab simulators are kept in a separate repository because of licence incompatibility ([EXTERNAL.md](https://github.com/daniellerch/aletheia/blob/master/EXTERNAL.md), verified). Its models were trained on ALASKA2/BOSSbase, so **they cannot be shipped or used to train shipped weights** under FILia's rules; using Aletheia as an external comparison in evaluation is fine.
- **sealwatch** ([repo](https://github.com/uibk-uncover/sealwatch), MPL-2.0, last push 2026-11-17, verified): chi2, SPA, WS, F5 histogram attack, RJCA, rich models, FLD ensemble, SRNet, EfficientNet with pretrained weights. Same authors as conseal. Licence fits the dependency rule for the training repo. **The training data of its pretrained weights is not stated on the README [unverified]; assume ALASKA2/BOSSbase and treat the weights as evaluation-only until checked.**

### 2.2 Targeted attacks worth having

| Target | Attack | Reliability | Use in FILia |
|---|---|---|---|
| JSteg, sequential DCT LSB | Chi-square on coefficient pairs | Very high for sequential embedding | Rule/feature (R7) |
| F5 | Histogram + calibration (crop by 4 px, re-compress, compare) | Good at payload ≥0.2; false alarms 4–11.5%; confused by double compression (Aletheia, verified) | Feature only |
| F5 Java tool | Encoder signature | 1800/1800 vs 0/1400 (Aletheia, verified) | Rule (R3) |
| OutGuess | Blockiness / calibration | Good for 0.2 at real payloads [background] | Feature or M6 class |
| Steghide | 2^32 seed search | Exact | Optional rule (R6) |
| Any method at QF 99/100 | RJCA | Near-perfect on single-compressed images [background]; fails after double compression | Rule + gate (M7) |
| Any method, QF near 100 | Newer compatibility attacks ([arXiv 2306.01317](https://arxiv.org/html/2306.01317v2), [arXiv 2402.13660](https://arxiv.org/html/2402.13660v1)) | Research | Later |

### 2.3 Unknown methods (open set)

- A multi-class model only knows its classes. Two practical options: (a) train **binary cover vs. a wide mix of stego**; breadth of methods is the best-known way to generalise to unseen ones [background]; (b) a **one-class / anomaly** score on covers only. One-class detectors in steganalysis have high false-alarm rates and are not competitive at 1e-4 [background]. Recommendation: (a). Keep the per-method head only as an explanation ("looks like nsF5"), and take the decision from 1 − P(cover).
- Train with **pairs** (cover and its stego in the same batch). It is standard practice and stops the network from learning content [background].
- Add F5, J-MiPOD, EBS and LSB from conseal, plus real tools (M3, M4). Methods with similar footprints generalise to each other (J-UNIWARD ↔ UERD ↔ J-MiPOD); non-adaptive ones (nsF5, F5, JSteg, OutGuess, Steghide) form a second group.
- Declare out of scope: generative/coverless stego, side-informed methods at low payload, batch stego, robust watermarks.

### 2.4 Cover-source mismatch, mixed qualities, double compression

What the literature says:

- CSM is the main obstacle to operational steganalysis. Systematic review: Mallet, Beneš, Cogranne, EURASIP J. Information Security 2024 ([DOI 10.1186/s13635-024-00171-6](https://link.springer.com/article/10.1186/s13635-024-00171-6); paywall redirect today, known via search summary: "even the strongest deep learning models are vulnerable").
- Two strategies: **holistic** (train on as many sources as possible) and **atomistic** (detect the source, pick a matching detector). Giboulot & Bas, EUSIPCO 2022 ([PDF](https://eurasip.org/Proceedings/Eusipco/Eusipco2022/pdfs/0001032.pdf), secondary). Data adaptation: Abecidan et al., [arXiv 2405.16961](https://arxiv.org/pdf/2405.16961) (2024) and [arXiv 2605.21523](https://arxiv.org/pdf/2605.21523) (2026) (secondary).
- The biggest mismatch factors are the **processing pipeline** (resize kernel, sharpening, denoising) and **JPEG quality / quantisation table**, more than the camera sensor [background].
- **Double compression** makes covers look like stego to detectors trained on single compression. Aletheia: nsF5 model "has high false-positive rates … recompressed covers look like F5 images" (verified).
- **DCI (Detection of Classifier Inconsistencies)**, Lerch-Hostalot & Megías: embed again into the test image and check whether two models (A: cover vs stego, B: stego vs double-stego) agree. If not, the model is not reliable for this image. DCI-SI does it for a single image (Aletheia README-MODELS, verified). This is a cheap, practical "I do not know" signal. It needs a simulator at scan time (conseal is Python; FILia would need its own nsF5/UERD-like re-embedding in Rust, which is simple for non-adaptive methods).

What to do in M6:

1. **Holistic covers** (M1, M2): random resize kernels (nearest, bilinear, bicubic, Lanczos, area), optional sharpening/denoise, QF 60–98, standard and non-standard tables, libjpeg-turbo/MozJPEG/Pillow/Android-like encoders, baseline and progressive, 4:4:4 and 4:2:0 chroma pipeline, single and double compression (aligned; also non-aligned, where a crop shifts the grid between the two compressions).
2. **Also embed into double-compressed covers.** Otherwise the network learns "double compression = cover".
3. **Atomistic gate** in FILia (M6 of the recommendations): read QF/tables, detect double compression, detect platform provenance; route to the model only where it was validated; otherwise report "not analysed" instead of a guess.
4. **Abstain option:** DCI-style consistency check or simply a calibrated "out-of-distribution" flag from the quantisation table (table never seen in training → no verdict).

### 2.5 Colour, small images, and the 1e-4 false-alarm target

- **Colour:** start with Y. Document that chroma-only embedding is missed. For a later version feed Y, Cb, Cr (the ALASKA2 winners did) and use conseal on each channel with a payload split.
- **Small images:** detectability grows with the number of usable coefficients (square-root law: secure payload grows only with √n) [background]. A 256² tile at 0.1 bpnzAC carries very little. `MIN_NZAC = 256` in `prep/stego.py` is sensible. For images smaller than one tile, pad by not analysing: report "too small". For large images, score many grid-aligned tiles and aggregate; prefer textured tiles for adaptive methods and all tiles for non-adaptive tools.
- **False-alarm rate 1e-4:**
  - Tile-level and file-level rates differ. With n tiles per file and an "any tile" rule the file-level FPR is up to n times the tile-level FPR. Fix the aggregation rule first, then calibrate at **file level**.
  - Calibrate on clean data from sources disjoint from training (other cameras, other pipelines, platform-processed sets from section 3). Report recall separately per source and take the **worst** source's threshold, or use the gate.
  - Sample size: with 100,000 clean files, 1e-4 means 10 false alarms; the 95% interval is roughly 5 to 18. That is the minimum for a meaningful number. PLAN.md's rule (≥10,000 clean files for 1e-4) allows the rate to be observed but not estimated.
  - Published steganalysis almost never reports at 1e-4. ALASKA used a weighted AUC that stresses the low-false-alarm region [background]. The only detectors with documented near-zero false alarms are the structural/compatibility ones (RJCA, signatures, seed search). Plan the product around that: **rules and exact attacks give findings; M6 gives a graded hint.**
  - The ship rule says M6 must beat the rules-alone baseline on real data. For DCT stego the rules-alone recall is 0 by construction (apart from R3/R6/R7 if they are built), so the bar is "non-zero recall on **real-tool** stego at file-level FPR 1e-4 on **real mixed** covers". That requires the real-tool evaluation set of section 3.3.

### 2.6 Images as people actually receive them (platform processing)

What each platform does to a JPEG photo, and what it means. Platforms change this often; every row needs a fresh measurement before it is used as a rule (see 3.4 for how).

| Platform | Re-compress? | Settings found | Metadata | "Untouched" path | Source and status |
|---|---|---|---|---|---|
| **Signal** | Yes, always for photos | Android: standard = max 1600 px, quality 70, ≤1 MB; level 2 = 2048 px, q 75; "high" = 4096 px, q 75, ≤3 MB; steps down through 1024/768/512 if still too big | Re-encoding strips EXIF | Send as file/document [unverified] | [Signal-Android `PushMediaConstraints.java`](https://github.com/signalapp/Signal-Android/blob/main/app/src/main/java/org/thoughtcrime/securesms/mms/PushMediaConstraints.java) (verified today). Desktop: re-encode strips EXIF ([mirror of `attachments.ts`](https://git.uninsane.org/colin/Signal-Desktop/src/commit/c58a723f4528acd8198f5665fd69c46c127a13f1/ts/util/attachments.ts), secondary). iOS values not checked. |
| **Telegram** | Yes for "photo" | Android: max side 1280 px, JPEG quality 80; a high-quality path with 2560 px exists in the code. Desktop reportedly uses MozJPEG and **skips re-compression** for a JPEG that is already progressive and ≤1280 px | Stripped by re-encode | "Send as file" keeps the file bit-exact [background]; plus the Desktop pass-through case | [Telegram Android `AndroidUtilities.getPhotoSize()` and `SendMessagesHelper.java`](https://github.com/DrKLO/Telegram/tree/master/TMessagesProj/src/main/java/org/telegram/messenger) (verified today: 1280, 2560, quality 80). Desktop behaviour: [Telegram bug tracker](https://bugs.telegram.org/c/15370) (secondary). A 2025 paper reports QF 85 and 800 px height for its Telegram path ([Springer, DOI 10.1007/s10791-025-09825-6](https://link.springer.com/article/10.1007/s10791-025-09825-6), secondary): clients differ. |
| **WhatsApp** | Yes for photos | Standard: about 1600 px long side (960×1280 or 1600×1200 reported); "HD" since Aug 2023: larger (up to about 4096–5120 px reported), still compressed. Quality factor not published. Desktop/Web and mobile clients use different compression levels | EXIF stripped | "Send as document" keeps the file bit-exact [background] | [MacRumors 2023-08-18](https://www.macrumors.com/2023/08/18/whatsapp-hd-photos-send-high-res-images/), [iDownloadBlog](https://www.idownloadblog.com/2023/08/18/send-hd-photos-whatsapp-tutorial/) (secondary); client differences: [Risemberg thesis, UC Denver 2020](https://www.ucdenver.edu/docs/librariesprovider27/ncmf-docs/theses/risemberg_thesis_spring2020.pdf) (secondary). **Exact QF, chroma subsampling, progressive: unverified.** |
| **Facebook** | Yes, every image | Decode, re-encode at **4:2:0**, QF **71–85 chosen per image**; max 2048 px (HQ) or 960 px (LQ) in 2018 | Strips most metadata; **adds `FBMD…` in IPTC "Special Instructions"**, stable across re-upload | None for photos | Chuman, Iida, Kiya, "Image Manipulation Specifications on Social Networking Services…", [arXiv 1810.02062](https://arxiv.org/pdf/1810.02062) (2018; PDF text read, verified; **values are from 2018**). FBMD: [Brave, 2026-11-12](https://brave.com/privacy-updates/40-remove-tracking-metadata/) (verified; tested July 2026) and [IPTC](https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/). Progressive output: [unverified]. |
| **Instagram** | Yes | Resize to about 1080 px width; square/centre crop in older flows; QF not published | As Facebook, including FBMD | None | FODB paper notes the crop and "metadata largely removed" ([ar5iv 2011.02241](https://ar5iv.labs.arxiv.org/html/2011.02241), verified); FBMD on Instagram: Brave (verified). **1080 px and QF: unverified today.** |
| **Twitter / X** | Conditional | 2018: re-compress to QF 85, 4:2:0, resize above 4096 px or 3 MB; **low-quality uploads (e.g. QF 60) had only metadata changed, the DCT data stayed** | EXIF stripped | The pass-through case above | Chuman et al. 2018 (verified, 2018 values); [TechCrunch 2019-12-11](https://techcrunch.com/2019/12/11/twitter-will-now-preserve-jpeg-quality-for-photo-uploads-on-web/amp) (secondary). Current X behaviour: unverified. |
| **TikTok** (photo posts) | Yes | Re-encodes all content; saved images often carry a visible watermark; delivery may be WebP/HEIC | Stripped | None | Only non-academic guides found (e.g. [fast.io](https://fast.io/resources/social-media-photo-metadata-platforms-strip/)). **Unverified.** Academic work found covers TikTok video only. |
| **Snapchat** | Yes | Screen-sized re-encode | EXIF stripped | None | Only non-academic guides. **Unverified.** |

Other hidden or added data:

- **FBMD (Meta):** IPTC IIM "Special Instructions" starting with `FBMD`, plus an "Original Transmission Reference" value. Not documented by Meta. Purpose of the second field unknown. Rule R5.
- **C2PA Content Credentials:** signed manifest in JUMBF boxes in APP11. Whether Instagram/Facebook keep it on upload is **contradictory in the sources** (several say stripped; one low-quality table says kept) [unverified]. TikTok and LinkedIn are said to read it for AI labels (secondary). FILia can parse it as provenance information.
- **IPTC `DigitalSourceType` = trainedAlgorithmicMedia:** used by Meta to label AI images ([Meta newsroom, Feb 2024](https://about.fb.com/news/2024/02/labeling-ai-generated-images/), secondary).
- **Meta invisible watermark on Meta AI images:** stated in the same Meta post; research basis "Stable Signature" ([Meta AI blog](https://ai.meta.com/blog/stable-signature-watermarking-generative-ai/)). No public detector for the production watermark [unverified].
- **SynthID (Google):** post-hoc encoder/decoder watermark in pixels, designed to survive JPEG, over ten billion images and frames marked, verification only for trusted testers/partners ([arXiv 2510.09263](https://arxiv.org/abs/2510.09263), Oct 2025; [DeepMind 2023](https://deepmind.google/discover/blog/identifying-ai-generated-images-with-synthid/); secondary).

**What this means for M6's false alarms:**

- Platform output is double-compressed, resized, 4:2:0, QF 70–85. None of this is in today's training covers (QF 75/90/95, single). Expect a strongly elevated false-alarm rate on these files until M1/M2 are done and measured on FODB/VISION-type data.
- The FODB authors measured how hard the shift is for a forensic CNN: an EfficientNet-B5 trained on originals dropped from 99.1% to **4.6–9.8%** accuracy on the five shared versions (camera identification, not steganalysis; [ar5iv 2011.02241](https://ar5iv.labs.arxiv.org/html/2011.02241), verified). Training with artificial degradations recovered 51–93%. The same remedy applies to M6.
- Watermarked AI images are a second possible false-alarm source (a real, dense, low-amplitude signal that M6 never saw). Unmeasured. Add AI-generated JPEGs with known watermarks to the clean evaluation set if a licence-clean source exists.

**Which hidden data survives a platform:**

| Hidden data | Photo path (re-compressed) | File/document path |
|---|---|---|
| Appended data after EOI | Lost | Survives |
| EXIF/COM/APPn payloads | Lost (metadata stripped) | Survives |
| JSteg, OutGuess, F5, Steghide, J-UNIWARD, UERD, nsF5 | Lost in practice (Facebook 2015: F5 0/20, Steghide 3/20, secondary) | Survives |
| Same, on Twitter-style pass-through or Telegram Desktop pass-through | May survive [based on 2018 measurements and a bug-tracker statement] | Survives |
| Robust stego (errorless/lattice, TCM, YASS, QIM) | Designed to survive | Survives |
| Robust watermarks (SynthID, Meta) | Designed to survive | Survives |
| Generative/coverless | Depends on scheme; robust variants exist | Survives |

So for a file that clearly went through a platform's photo path, the correct FILia statement is: "classic steganography is unlikely to have survived; not analysed by M6" (or analysed with a stricter threshold), not a stego alarm.

---

## 3. Sample data to verify results

Rule reminder: third-party data is never redistributed; non-commercial or unclear data is evaluation-only (`FDT_EVAL_ONLY_FAMILIES`); only clearly permissive data trains shipped weights. I am not a lawyer; the classification below is the conservative reading.

### 3.1 Benchmark stego sets

- **ALASKA2** (Kaggle 2020): 75,000 colour 512×512 JPEG covers at QF 75/90/95 with J-MiPOD, J-UNIWARD and UERD versions [background for the composition]. The official disclaimers page forbids commercial use without authorisation (search summary of [alaska.utt.fr/disclaimers.html](https://alaska.utt.fr/disclaimers.html); the site's certificate is expired today, so the text could not be re-read). Kaggle competition rules page could not be read by the fetcher. **Evaluation-only.** Note: same QFs and two of the same methods as M6, so it is the closest "matched" benchmark, and it lets M6 be compared with published numbers.
- **ALASKA v1** raw images and scripts ([alaska.utt.fr](https://alaska.utt.fr)): same terms. **Evaluation-only.**
- **BOSSbase 1.01 / BOWS2**: 10,000 greyscale 512×512 images each. No explicit licence found; the search returned nothing usable, and the DDE download page was not re-read for terms [unverified]. Long academic custom is free research use. **Evaluation-only**, as CLAUDE.md already says.
- **IStego100K** ([repo](https://github.com/YangzlTHU/IStego100K), README verified): 208,104 JPEGs 1024×1024, QF 75–95, J-UNIWARD/nsF5/UERD at 0.1–0.4, source images from Unsplash, plus a different-source test set shot on phones. No licence file; Unsplash's licence forbids compiling its photos into a competing collection. **Evaluation-only** (unclear licence). The different-source test set is a ready-made CSM test.
- **StegoAppDB** (Iowa State / CSAFE): over 810,000 cover and stego images from mobile stego apps on 24 devices, with cover–stego pairs and metadata ([arXiv 1904.09360](https://arxiv.org/pdf/1904.09360); search summary). Project statement: public, "no copyright or privacy issues" ([forensicstats.org](https://forensicstats.org/blog/portfolio/stegoappdb-a-steganography-apps-forensics-image-database/)). Portal: [data.csafe.iastate.edu/StegoDatabase](https://data.csafe.iastate.edu/StegoDatabase/) (returned 404 to the fetcher today; availability and formal terms **unverified**). Most apps output PNG; the JPEG part (PixelKnot/F5 and similar) is what M6 needs. **Evaluation-only until a written licence is seen.** This is the most realistic "real tool, real phone" set.
- **Aletheia sample images and actors** ([repo](https://github.com/daniellerch/aletheia), `sample_images/`, `actors/`): small, MIT repository, but the images come from other databases. **Evaluation-only**, smoke tests.
- **StegBench** ([Hugging Face](https://huggingface.co/datasets/dariaandone/StegBench)): built from BOSSbase, ALASKA2 and Flickr30k; own licence "to be announced" (secondary). **Not usable** until the licence exists; then evaluation-only at best.
- **LSSD** (Chaumont, [page](https://www.lirmm.fr/~chaumont/LSSD.html), [arXiv 2101.01495](https://arxiv.org/pdf/2101.01495)): large controlled JPEG base built from ALASKA, BOSS, RAISE and others. Inherits their terms. **Evaluation-only.**
- **Kaggle sets**: apart from ALASKA2, the stego sets on Kaggle are small, mostly spatial LSB/PNG, with self-declared licences of unknown provenance [unverified]. **Not recommended.**

### 3.2 Clean and platform-processed images

- **Open Images originals** (CC BY 2.0, already used): keep a **held-out, never-trained** slice as the first clean evaluation set. Also use them as the base for self-generated platform-like and real-tool data. **Training OK.**
- **FODB – Forchheim Image Database** (Hadwiger & Riess, 2020): more than 23,000 images, 143 scenes, 27 smartphones, each in **six versions: original plus Facebook, Instagram, Telegram, Twitter, WhatsApp** ([arXiv 2011.02241](https://arxiv.org/abs/2011.02241), verified). Download: [faui1-files.cs.fau.de/public/mmsec/datasets/fodb/](https://faui1-files.cs.fau.de/public/mmsec/datasets/fodb/) (TLS chain error for the fetcher today). **No licence stated** in the paper or the abstract page. **Evaluation-only** (unclear). This is the best single set for the false-alarm question in 2.6: about 19,000 platform-processed clean images with matched originals. Caveat: collected around 2020; platform settings have changed.
- **VISION** (Shullani et al., EURASIP JIS 2017): 34,427 images and 1,914 videos from 35 devices, native plus **Facebook (high and low quality) and WhatsApp** versions. Licence: **CC BY-SA 4.0** per the official [README](https://lesc.dinfo.unifi.it/VISION/README.txt) (search summary of the README; verified at that level). Share-alike is not on FILia's permissive list, and whether trained weights are a derivative work is unsettled. **Evaluation-only by default; training only after an owner decision.** Data from 2016–2017.
- **R-SMUD / V-SMUD and similar multi-share sets** (images shared up to three times through Facebook, Flickr, Twitter; Phan et al.): mentioned in the search results; licence **unverified**. Evaluation-only if obtained.
- **TrueFake** ([arXiv 2504.20658](https://arxiv.org/pdf/2504.20658), 2025): real and AI-generated images, also shared on social networks. Useful for the "AI images and watermarks as false alarms" test. Licence **unverified**.
- **RAISE, Dresden, DIV2K**: research-use terms. **Evaluation-only.** DIV2K (never JPEG-compressed) is useful as a "pristine" extreme; Aletheia saw higher F5 false alarms there (verified).
- **Own photos through real apps** (see 3.4): the only fully licence-clean and current platform data. **Training OK** (owner's own images; the platform's processing creates no third-party right in the picture [my reading, not legal advice]).

### 3.3 Self-generated stego with real tools

Principle: running a GPL program to produce data does not put the output under the GPL. The licence covers the program, not the images it writes. So generating stego images with GPL tools **at data-prep time** is compatible with FILia's rules **as long as the tool is not linked into, bundled with, or redistributed by FILia or the training repo** (install it from the distribution or build it in the prep container; do not vendor it). The generated images derive from our CC BY covers and may train shipped weights.

| Tool | Licence | OK to run at prep time? | May it be shipped/linked? | Notes for reproducibility |
|---|---|---|---|---|
| conseal 2026.11 | MPL-2.0 | Yes | Yes as a prep dependency (within the "at most MPL-2.0" rule) | Already used. Add `jmipod`, `f5`, `ebs`, `lsb`. Seeded. |
| Steghide 0.5.1 | GPL-2.0 | **Yes** | **No** | `steghide embed -cf cover.jpg -ef msg -p <pw> -sf out.jpg`. Keeps the cover's quantisation tables. Capacity is small; vary message size 5–100% of capacity. Random message bytes; fixed per-file passphrase derived from the seed. Debian package, pin the version. |
| OutGuess 0.2/0.4 | 4-clause BSD (old BSD, advertising clause) | **Yes** | Not recommended (advertising clause is not on the permissive list as written; and not needed) | `outguess -k <key> -d msg in.jpg out.jpg`. It re-encodes at its own quality (default 75): generate a **matching cover** by running the same re-encode without a message, otherwise the model learns "QF 75 double compression". |
| F5 (Westfeld Java, e.g. matthewgao mirror) | GPL for F5; bundled encoder parts under their own terms | **Yes** | **No** | Takes a decoded bitmap, writes JPEG at QF 80 by default with its own encoder. Again create matching covers (same encoder, empty message is not possible; use conseal's `f5` simulation on same-quality covers as the second variant, as Aletheia does with `f5-sim`). |
| JSteg (lukechampine/jsteg, Go) | MIT | **Yes** | Yes | `jsteg hide in.jpg msg out.jpg`. Easy positive control. |
| JPHide (h3xx/jphs) | GPL-3.0 per GitHub | **Yes** | **No** | Old C code; interactive passphrase prompt needs scripting. Lower priority. |
| PixelKnot | GPL-3.0 | Yes, but needs Android | **No** | Covered by F5; use StegoAppDB instead. |
| OpenStego | GPL-2.0 | Yes | **No** | PNG output only: **not relevant for M6**; relevant if a PNG/LSB check is ever added. |
| Aletheia simulators (`*-sim` commands) | Aletheia MIT; external Octave/Matlab code under other licences, fetched separately with a licence prompt | **Yes**, after reading each prompted licence | MIT part yes; external part **no** | Useful for SI-UNIWARD and for cross-checking conseal. The DDE-lab Matlab code has research-style terms [unverified]; outputs are fine for evaluation, and I would keep them out of training until the terms are read. |
| stegseek | GPL-2.0 | Yes (as an evaluation oracle for Steghide) | **No** | Confirms that generated Steghide files are valid. |

Reproducibility rules for the generator (fits the existing `prep/` design): seed from (cover id, tool, global seed); record tool name, version, package hash, command line, message length and resulting change rate in `stego.jsonl`; skip covers below capacity; always write the matching "tool-processed but empty" cover where the tool re-encodes; run tools in the prep container only, never on a machine that also handles hostile samples.

Realistic variants worth adding: text and compressed-archive messages (not only random bytes), embedding at full capacity (what untrained users do), colour JPEGs with the tool's native chroma handling, and embedding into double-compressed covers.

### 3.4 Self-generated platform-processed covers

1. **Simulated** (large, for training): implement the pipelines of section 2.6 in `prep/covers.py`: resize to the platform's long side, encoder and quality per platform (Signal 1600/q70 and 2048–4096/q75; Telegram 1280/q80; Facebook 2048 or 960 with QF drawn from 71–85, 4:2:0; Twitter QF 85, 4:2:0; WhatsApp about 1600 with QF drawn from a wide range until measured). Label the provenance in `covers.jsonl`.
2. **Real** (small, for evaluation and to calibrate the simulation): the owner sends a few hundred own photos through each app, as photo and as file, on Android, iOS and desktop, and saves the received files. Record app version and date. Read the quantisation tables and subsampling from the results and update the simulation. A few hundred files per platform are enough to learn the tables; they are too few to measure 1e-4, which is what FODB/VISION plus the simulation are for.

### 3.5 Real-world malicious samples

- **MalwareBazaar** ([bazaar.abuse.ch](https://bazaar.abuse.ch)): searchable by file type (`jpg`) and tags; samples from the campaigns in 1.4 (TA558/SteganoAmor loaders and their image stages) are typically available by hash from the vendor reports. I did not query it today, and a dedicated "steganography" tag is **unverified**. Terms: samples are shared for research (CC0 for the metadata per the site's past statements [unverified]); malware is not redistributed by us anyway.
- **Vendor reports with IoCs**: Positive Technologies (SteganoAmor), SANS ISC diary 32048, Genians (RoKRAT), HP Wolf Threat Insights, OPSWAT, Malwarebytes (Magecart).
- **Use:** evaluation of rules R1–R4 only. Keep in password-protected archives outside git, parse only with FILia, never execute (CLAUDE.md rule 5). They are not training data for M6: they contain no DCT steganography. For rule development, FILia's own generator (appended payloads with EICAR-like harmless content, base64 variants, EXIF injection) gives unlimited licence-clean positives.

---

## 4. Table of datasets and tools

Status: **Train** = may train shipped weights. **Eval** = evaluation-only (`FDT_EVAL_ONLY_FAMILIES`). **No** = do not use. **Tool** = software; see the column text.

| Name | What | Licence (as found) | Status | Link |
|---|---|---|---|---|
| Open Images | Flickr photos, base of M6 covers | CC BY 2.0 (images) | Train | https://storage.googleapis.com/openimages/web/index.html |
| Own photos via messengers | Current platform output | Owner's own | Train | section 3.4 |
| ALASKA2 | 75k colour JPEG covers + 3 stego methods | Non-commercial without authorisation (disclaimers page; not re-read today) | Eval | https://www.kaggle.com/competitions/alaska2-image-steganalysis , https://alaska.utt.fr |
| ALASKA v1 | RAW images + scripts | Same | Eval | https://alaska.utt.fr |
| BOSSbase 1.01 / BOWS2 | 10k greyscale images each | No explicit licence found (unverified) | Eval | https://dde.binghamton.edu/download/ |
| IStego100K | 208k JPEG cover/stego, mixed QF, DS test set | No licence file; Unsplash source | Eval | https://github.com/YangzlTHU/IStego100K |
| StegoAppDB | 810k+ images from mobile stego apps | "Public, no copyright issues" statement; formal terms unverified; portal 404 today | Eval | https://data.csafe.iastate.edu/StegoDatabase/ , https://arxiv.org/abs/1904.09360 |
| LSSD | Large controlled JPEG base | Inherits ALASKA/BOSS/RAISE terms | Eval | https://www.lirmm.fr/~chaumont/LSSD.html |
| StegBench | Mixed benchmark | Licence "to be announced" | No (for now) | https://huggingface.co/datasets/dariaandone/StegBench |
| FODB | 23k+ phone images × (original + Facebook, Instagram, Telegram, Twitter, WhatsApp) | None stated | Eval | https://faui1-files.cs.fau.de/public/mmsec/datasets/fodb/ , https://arxiv.org/abs/2011.02241 |
| VISION | 34k images, native + Facebook HQ/LQ + WhatsApp | CC BY-SA 4.0 | Eval (Train only after owner decision) | https://lesc.dinfo.unifi.it/VISION/ |
| R-SMUD / V-SMUD | Multi-share social images | Unverified | Eval if terms allow | (Phan et al.; not located today) |
| TrueFake | Real + AI images, also shared on social networks | Unverified | Eval if terms allow | https://arxiv.org/abs/2504.20658 |
| RAISE / Dresden / DIV2K | Camera RAW / research photo sets | Research-use terms | Eval | (standard sources) |
| Aletheia sample images / actors | Small labelled samples | Repo MIT; image origins mixed | Eval | https://github.com/daniellerch/aletheia |
| MalwareBazaar JPEGs, vendor IoCs | Real malicious JPEGs (appended/metadata) | Research sharing; never redistributed | Eval for rules only; never executed | https://bazaar.abuse.ch |
| conseal 2026.11 | Simulators: EBS, F5, J-MiPOD, J-UNIWARD, nsF5, UERD, LSB (+ spatial) | MPL-2.0 | Tool: dependency OK; output Train | https://github.com/uibk-uncover/conseal |
| sealwatch | chi2, SPA, WS, F5 attack, RJCA, rich models, SRNet, EfficientNet + weights | MPL-2.0 (code); weights' training data unverified | Tool: dependency OK in training repo; pretrained weights Eval | https://github.com/uibk-uncover/sealwatch |
| jpeglib | DCT read/write | MPL-2.0 | Tool: already used | https://github.com/martinbenes1996/jpeglib |
| Aletheia | Steganalysis toolbox + models | MIT (code); models trained on ALASKA2/BOSSbase | Tool: run for comparison; models Eval, never shipped | https://github.com/daniellerch/aletheia |
| Steghide | Real stego tool | GPL-2.0 | Tool: run at prep time, never ship; output Train | https://github.com/StefanoDeVuono/steghide |
| stegseek | Steghide detector/cracker | GPL-2.0 | Tool: evaluation oracle, never ship | https://github.com/RickdeJager/stegseek |
| OutGuess | Real stego tool | 4-clause BSD | Tool: run at prep time; output Train | https://github.com/resurrecting-open-source-projects/outguess |
| F5 (Westfeld) | Real stego tool | GPL + third-party parts | Tool: run at prep time, never ship; output Train | https://github.com/matthewgao/F5-steganography |
| jsteg (Go) | Real stego tool | MIT | Tool: OK; output Train | https://github.com/lukechampine/jsteg |
| JPHide/JPSeek | Real stego tool | GPL-3.0 (per GitHub) | Tool: run at prep time, never ship; output Train | https://github.com/h3xx/jphs |
| PixelKnot | Android F5 app | GPL-3.0 | Tool: not needed (use F5) | https://github.com/guardianproject/PixelKnot |
| OpenStego | PNG LSB tool | GPL-2.0 | Not relevant for JPEG | https://github.com/syvaidya/openstego |
| Stegdetect | Old detector (JSteg, JPHide, OutGuess 0.13b, F5 header, appendX, Camouflage) | Unclear ("NOASSERTION" on GitHub) | Tool: reference for signatures only | https://github.com/abeluck/stegdetect |

---

## 5. Open questions for the owner

1. **What should an M6 alarm mean?** "Someone hid a message with a stego tool" (people) or "this file carries a malicious payload" (malware)? The data says malware cases are rule territory. If the product goal is malware, M6 has low priority and R1–R4 have high priority.
2. **Platform-processed files:** skip M6, or score with a stricter threshold and a note? (Recommendation: skip and say "not analysed: re-compressed by a platform".)
3. **CC BY-SA 4.0 data (VISION) for training:** allowed or evaluation-only? Default in this report: evaluation-only.
4. **Datasets without a written licence (FODB, StegoAppDB, BOSSbase, IStego100K):** is "evaluation-only, never redistributed, results reported in aggregate" acceptable, or should the authors be asked for written permission first?
5. **Optional exact Steghide check (R6):** worth a clean-room implementation and minutes of CPU per file as an opt-in "deep" mode?
6. **File-level decision rule:** how many tiles per file, and what aggregation? This must be fixed before the 1e-4 threshold is calibrated.
7. **Own platform measurements:** can the owner send 200–500 own photos through WhatsApp, Signal, Telegram, Instagram, Facebook, TikTok and Snapchat (photo and file mode; Android, iOS, desktop)? This closes most "unverified" cells in section 2.6 and gives licence-clean evaluation data.
8. **Colour:** accept Y-only for the first shipped version, with the limitation documented?
9. **Scope statement:** agree to declare generative/coverless stego, side-informed methods, batch stego and AI watermarks as "not detected by M6" in the documentation?
10. **CPU budget per file:** the published accuracy gains come from removing early down-sampling, which multiplies inference cost. What is the budget (ms per tile, tiles per file) on the target CPU?

### Items I could not verify today (for follow-up)

- ALASKA2 exact licence wording (site certificate expired; Kaggle rules not readable by the fetcher).
- BOSSbase/BOWS2 terms; DDE-lab Matlab code terms.
- StegoAppDB portal availability, formal terms, and the exact app/format list.
- FODB licence (download page TLS error).
- Positive Technologies SteganoAmor report text (TLS error); marker strings come from memory.
- Mallet/Beneš/Cogranne 2024 CSM review full text (paywall redirect).
- WhatsApp, Instagram, TikTok, Snapchat and current X JPEG parameters; Facebook's current values (the verified ones are from 2018); progressive/baseline for every platform; iOS client values for Signal and Telegram.
- Whether Meta platforms keep or strip C2PA manifests.
- Training data and licence status of sealwatch's pretrained weights.
- All claims marked [background].
