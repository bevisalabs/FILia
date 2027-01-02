# FILia project – Roadmap and open points

The single list of open points and next steps for all three repositories: **FILia** (this one,
the main project), **FILia-detect** (rules, submodule `detect/`) and **filia-detect-train**
(models, evaluation corpus). The other two repositories keep no roadmap or open-point list of
their own; add new items here. Decisions already taken are in
[ARCHITECTURE.md](ARCHITECTURE.md) section 0, the tests in [../TESTING.md](../TESTING.md).

State: 17 Dec 2026, status lines updated 26 Dec 2026 (audio, M6 tool, stego extraction).
Sources: the code, the strategy and design reviews of 17 Dec, the sandbox design, and the
training plan.

## 1. Next steps, in order

1. **Test the VM sandbox on real hosts** (`[sandbox] engine = "vm"`, the analysis profile's
   engine; `filia` drives the scripts since 22 Dec 2026, ARCHITECTURE 0.2 and 6.7): the Android
   guest end to end through `filia` on an x86-64-v3 host (TESTING.md CV9), timings on bare metal,
   parallel phones, then the scripts' Rust port (ANALYSIS-HOST section 9). The Kata/Docker plan
   is superseded; the container back end stays for other machines. Still not run: the offline
   proof, HDD-scale scans, static checks on real files (TESTING.md parts B, D, E).
2. **Build the evaluation corpus and the detection matrix** (TESTING.md part KD; script
   `eval/matrix.py` in filia-detect-train). It decides every later step: which components stay
   (static rules, bitstream checks, YARA, sandbox, each model).
3. **Close the silent holes**, so that "no findings" means something:
   * identify every file by content, not by extension (`inspect.scope = "media"` decides by
     extension today; a JPEG+ZIP polyglot named `.dat` gets a name check only);
   * turn on `inspect.open_archives` by default once the sandbox approach is settled (decision in
     ARCHITECTURE 0.2; the VM sandbox is the candidate);
   * one notion of "not inspected": a per-file coverage field and one summary line per scan,
     instead of several medium findings with different meanings.
4. **Fill the user's bundle**: review public YARA rule sets and enter the first ones in
   `crates/filia-models/models.toml` (it lists watermark decoders but no YARA rule set yet, so
YARA runs no rules by default). Measure
   ClamAV as an optional external engine in the same matrix.
5. **Sandbox, second version**: host-side monitor instead of strace inside the guest (gVisor
   trace, guest-root tracer or audit), pinned image (base image digest, dated package snapshot),
   tool versions and image id in every report, per-program baselines of normal reads and child
   processes for media decoders, sanitizer (ASan) builds of old and current decoders from the
   OSS-Fuzz recipes, checked against CVE samples.
6. **Bitstream checks** for WebP lossless (CVE-2023-4863), JBIG2 in PDF (FORCEDENTRY) and DNG
   lossless JPEG, only where the matrix shows a miss that the sandbox does not catch.
7. **Tree model (M3) on real `filia dev features` output**, CPU only, against the rules-alone
   baseline, with grouped splits and recall at 1e-4.
8. **Later, by decision:** Windows guests on QEMU/KVM with CAPEv2 (Linux host only; the Windows
   image and licence come from the user), a Firecracker snapshot pool if the Kata VM cache is too
   slow, Magika, an optional local LLM.

## 2. Open points by repository

### FILia

| Point | Detail |
|---|---|
| Defaults for the analysis machine | `config init` now defaults to the analysis profile (FILia PR 13); open: archives opened and the sandbox selection in that profile once the Kata tests pass |
| PDF | Above 64 MiB the structured pass is skipped (keyword scan and FM-066 still run); lopdf and object streams behind non-zlib filters are not size-checked before parsing; move parsing into a confined worker |
| Temporary files | Spill files go to the default temp folder (often RAM); the budget is per file and per thread |
| `--verify` | Byte-wise check of full MD5 matches (MD5 collisions can be built on purpose) |
| Exports | `export --csv`, `filia verify report.filia`, `filia bundle verify` |
| Command line (26 Dec 2026: `index` / `scan` / `bundle`) | **Remove the deprecated aliases in 0.3.0** (`inspect`, `check`, `bench`, `features`, `models …`, `sandbox …`). Before that, give a new home to what only they do: the per-file JSON lines of `inspect --json` (the evaluation corpus, TESTING parts E, G, JB and KD, and filia-detect-train read them), `sandbox open FILE -- COMMAND` (a program of your own in the container image), `sandbox run RESULT --dry-run` (the selection only), `sandbox baseline --android DIR` (the phone's baselines from another folder). Run the steganalysis tool of PR #36 from `scan`'s setup once VM tools are part of scan results |
| Extras | Recursive folder trees, more hashers, similar-image stage |
| Licence follow-ups | `THIRD-PARTY-NOTICES` in release archives; a "Source" link in the web page for AGPL section 13; legal review of `CLA.md` before outside contributions are merged; before a hosted or paid service, work through every row of [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md) (keep it current with every new component) |
| systemd unit | Add `PrivateNetwork=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `MemoryMax=`, `TasksMax=`, `PrivateTmp=yes` |
| macOS and Windows | Scan only (decision); the sandbox commands must fail with a clear message there (TESTING.md I3) |
| Sandbox guest distributions | The VM sandbox's guests are Arch Linux, pinned to an Arch Linux Archive date. A Debian recipe is produced **only on request** (owner, 18 Dec 2026); Android (stock AOSP): Phase A done 18 Dec 2026 (go); Phase B is the **Android sub-bundle** that prepares a pinned Cuttlefish prebuilt (encryption off proven, no AOSP source build); plan in `docs/research/Android integration plan.md` |
| Single-file check | Built (`filia scan FILE`, formerly `filia check`; **Check a file** on the page, ARCHITECTURE 6.8). With engine vm one row per VM run (the phone included) since 22 Dec 2026. Open: richer VM rows (network sink, sensor, baseline counts) once the VM backend is in Rust; ClamAV is *planned*; a "stop after the running programs" button (the design's live screen) is not built; per-engine times of the static stages (they run together, so only the sandbox rows have times) |
| Platform and provenance markers | Catalogue in [PLATFORM-MARKERS.md](PLATFORM-MARKERS.md), data in FILia-detect `platforms/markers.toml` (149 markers). Open: emit the signals of its section 7 (IPTC, XMP, EXIF and MP4 metadata values, `hdlr` names, file name first; then C2PA presence, claim generator and signer); a privacy finding kind, shown first; the test uploads of its section 5 (first: two accounts downloading the same Facebook post) |
| Pixel stage and invisible watermarks ([PIXEL-STAGE.md](PIXEL-STAGE.md); decisions in ARCHITECTURE 0.2, owner 18 Dec 2026) | **Built (26 Dec 2026):** the `watermark` tool (TrustMark, invisible-watermark, Video Seal, Stable Signature) and the opt-in `steganalysis` tool (FILia's own M6 as a local bundle entry, `stego-batch.sh` for folders; raw, uncalibrated scores) in the sandbox VM, both started by hand through the VM scripts; **open:** run them from a scan and `filia check`, calibrate M6 on real photos. **Phase Q (quick start), as planned:** `filia models bundle` asks which types to include (watermark decoders, steganalysis models, provenance tools) and shows each item's licence class (permissive / non-commercial / unlicensed; non-commercial and unlicensed accepted for the investigation setup); the selected third-party tools run in the existing single-use sandbox VM on the decoded file, decoding and analysis in one guest for now. Then, the target design: **0** decisions and docs (in progress); static C2PA soft-binding signals and static `filia compare` (planned, paused). **1** FRAW, `filia-raw` host parser with fuzzing, `filia-decode` for PNG/GIF/BMP/TIFF/WebP/JPEG, exploit and bomb tests (planned, paused). **2** HEIC, AVIF, JPEG XL, video frames, audio, second decoders. **3** analysis guest and image, models disk, verdict records, DWT-DCT and TrustMark. **4** M6, then M5 in the analysis guest; opt-in FRAW export. **5** Video Seal, PixelSeal, AudioSeal; pixel part of `filia compare`; clean copy. **6** watermark-presence model, 100,000-file evaluation. Also: the test-only image with an old libwebp (public PoC files only). Still open for the owner: sampled video frames with stated coverage as default; a Rust port of DWT-DCT |
| Contributed data and platform tests | Anonymous, opt-in contribution path ([CONTRIBUTING-DATA.md](CONTRIBUTING-DATA.md), planned); owner decision: CC BY-SA 4.0 for contributed derived data or the CLA. Contributed platform test list published ([PLATFORM-TESTS.md](PLATFORM-TESTS.md)); results come back through the contribution path |
| Idea: hidden signals in the audio track of videos (owner, 17 Dec 2026) | Check the audio tracks of video files for information hidden at the edges of hearing: near-ultrasonic beacons (about 17.5–22 kHz) as used by the advertising industry for cross-device tracking (e.g. SilverPush-style "audio beacons" that an app on a phone picks up), and infrasonic or very low-frequency markers (below about 20 Hz). Possible approach: decode the audio track (a permissively licensed pure-Rust decoder such as `symphonia`), compute the energy per band over time, and flag narrowband carriers, on-off or FSK patterns and energy above or below the audible band that the rest of the track does not explain. New signals (e.g. `audio:ultrasonic-carrier`, `audio:infrasonic-marker`) go into FILia-detect's vocabulary with their rules, probably at low or medium severity. Audio is in scope for the pixel/sample stage since 18 Dec 2026 (AGENTS rule 8; [PIXEL-STAGE.md](PIXEL-STAGE.md)); open: samples and the false-alarm rate (music, camera noise, lossy codecs that cut above 16 kHz) to be measured in the evaluation corpus first |
| Audio: static checks (owner decisions 23 Dec 2026; [ANOMALY-SCANNING.md](ANOMALY-SCANNING.md) §10) | **First slice built**: audio types and extensions in scope by default; WAV/RF64/AIFF chunk walk and raw PCM counts (FM-140…143, thresholds provisional), MP3/AAC tags and frame chain, FLAC metadata and frame walk, Ogg pages and streams; rules FM-140…148, FM-153, FM-154. **Next:** calibrate the thresholds on ≥ 30,000 clean audio files (TESTING JB6); MP3 side info, ancillary data, LAME/Xing tag and CRC-16 (FM-149, FM-150); M4A/ALAC/APAC/E-AC-3 configurations (FM-151, FM-152); iTunes privacy atoms; `METADATA_BLOCK_PICTURE`; Matroska audio; AMR/CAF/APE/AU/ASF walks; cargo-fuzz targets; wire `filia-audio-analyze` (built: LSB statistics, beacons, infrasound, echo, spectrogram, own DeepSound-format implementation, generators for every positive) into the sandbox images; then the sandbox part (stegseek detection only, beacons, watermark decoders) |

### FILia-detect

| Point | Detail |
|---|---|
| End-to-end tests | Test cases feed a rule its signal; real samples per rule and an evasion set are missing (TESTING.md JB) |
| Combinations | Rules are flat "any of these signals"; `/OpenAction` plus JavaScript, or `/Launch` from `/AA`, need a combined signal or a new rule form |
| Missing signals | `/JBIG2Decode`, `/ObjStm`, `/URI`, `/AcroForm`; ZIP parser disagreements (duplicate names, central directory differs from local headers); total expansion over all members; ISO, CAB, VHD and other containers |
| YARA severity | FM-080 is always medium; let a rule set's metadata map to a severity |
| Name rules out of scope | `injection` and `secrets` are outside media plus PDF; candidates for an optional ruleset |
| Sandbox rules | FM-100…119 must be defined here (signals in the vocabulary, rules, tests), not only in Rust; FM-111…114 (VM sandbox: guest kernel fault, sensitive files read, behaviour the baseline does not know, the phone's deviations) were added on 22 Dec 2026 |
| Platform markers | `platforms/markers.toml` is data only; rules come after FILia emits the signals (PLATFORM-MARKERS.md section 7) and the rule format has a privacy / information kind |

### filia-detect-train

| Point | Detail |
|---|---|
| `features/filia_features.py` | Still says `filia features` does not exist; call the real command (`filia dev features`) |
| Release gates | Scripts report recall at 1e-3; the gate is 1e-4. Splits are random rows (only M6 groups by source). No time split, no rules-alone baseline column |
| `gen/` and `eval/matrix.py` | Not written yet |
| Stego extraction (PR #21) | Prototype `eval/extract/` ([STEGO-EXTRACTION.md](https://github.com/bevisalabs/filia-detect-train/blob/dev/docs/STEGO-EXTRACTION.md)): jsteg, Steghide header/seed, OutGuess and F5 default keys, encoder fingerprints. Next: the port into FILia (header fingerprints and jsteg in `filia-inspect`, default-key attempts with the tools themselves in the sandbox, Steghide seed search opt-in); password guessing needs an owner decision |
| Steganography and AWS | M6 has the only complete pipeline although the plan ranks it last; steganography is optional and off by default. Compare Aletheia with M6 before more GPU spend |
| Weights licence | Default build (the one for a hosted or paid service) on permissive and generated data; "full builds" on NC/ND data may be trained, tested and integrated, and are listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md) (whether to publish them: decide after comparing both) |
| Data sources | Kaggle ALASKA2 rules unread; VirusShare and VirusTotal need an access request |
| Model manifest | Record source, SHA-256, licence and `licence_class` of each candidate in FILia's `models.toml`; restrictive ones go into [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md), they are not kept out |
| Where data lives | Local disk or one S3 bucket in the training region (proposal in AWS-TRAINING.md), and who runs the GPU jobs |

## 3. Questions for the owner

1. How do files reach the analysis machine: a read-only mount of the library, or copies into an
   intake folder? (`sandbox run` reads each file from the path the scan recorded.)
2. May the defaults serve only the analysis machine, or must they stay those of a desktop
   duplicate finder?
3. Is steganography "suspicious content" in scope, or only content that can execute or exploit
   a decoder?
4. May FILia ship permissively licensed third-party rule sets in a pre-filled manifest, or must
   every entry stay user-supplied as today?
5. (Settled 22 Dec 2026: the analysis host runs the VM sandbox without Docker.)

## 4. Milestones

| Milestone | Content | State |
|---|---|---|
| M1–M5 | Duplicates, store, web UI, rescans, releases | done |
| M6 | Inspection stages 1–3, rules, models bundle, YARA | done |
| 0.2 | Configuration files, live page, manager removed, phase 5 with the sandbox | done, Kata untested |
| Evidence | Evaluation corpus, detection matrix, Kata spike | next |
| Models | M1 names, M3 structure, M7 compressed segments, M8 sandbox verdicts; M5/M6 steganography optional | after the corpus |
| Training milestones | T0 foundations (manifests, name generator, `filia dev features` for names); T1 names (M1, M2) with left-out and time-split reports; T2 structure (M3, M4) with a false-alarm run on VISION and real libraries; T3 compressed segments (M7), sandbox verdicts (M8), LSB (M5, opt-in); T4 JPEG steganography CNN (M6, opt-in); then a monthly feed of new attacks, adversarial rounds, retraining | T0 partly done |
| M7 | Recursive folders, more hashers, similar images, `--verify` | open |
