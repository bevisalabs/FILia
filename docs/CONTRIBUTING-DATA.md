# FILia – Contributing data anonymously

State: 18 Dec 2026. Status: **planned** (design only; nothing is built). Decision: owner,
18 Dec 2026 ([ARCHITECTURE.md](ARCHITECTURE.md) section 0.2, "Platform tests and contributed data").

People who scan their own files with FILia can donate what the scan learned, so the project gets
training and evaluation data for its models and test results for the platform-marker catalogue,
without FILia ever going online and without the contributor being identifiable. Code contributions
follow [CONTRIBUTING.md](../CONTRIBUTING.md) and the [CLA](../CLA.md); this page is about data.

## Principles

- **Opt-in only.** Nothing is collected unless the contributor runs the export on purpose. No
  setting turns it on for every scan.
- **FILia stays offline** (AGENTS rule 1). It writes a bundle to a local folder; the contributor
  uploads it themselves, by whatever means the project offers. FILia has no upload code.
- **No account, no tracking ids.** The bundle carries no user id, installation id, machine id, licence
  key or stable random id that could link two contributions. Timestamps are coarsened to the day.
- **Privacy-stripped by default.** What leaves is the minimum the project needs.

## What can leave, and what never does

| Content | Default |
|---|---|
| Features from `filia dev features` (the numbers the models see) | yes, if selected |
| Verdicts: rule ids, signal names, severities, tool results of the pixel stage (status, score, payload *presence*) | yes, if selected |
| FRAW tiles: small crops of validated raw pixels, coefficients or audio samples ([PIXEL-STAGE.md](PIXEL-STAGE.md)) | only if selected, per file |
| Platform test results ([PLATFORM-TESTS.md](PLATFORM-TESTS.md)): byte identity, dimensions, quantisation tables, metadata *block names*, encoder strings, box lists | yes, if selected |
| Decoded watermark payload bits | **no** by default (a payload can be an account id); only if explicitly chosen per file |
| File names, folder paths, original timestamps | **never** |
| Metadata values: EXIF, XMP, IPTC, GPS, device serials, account, post or message ids, C2PA signer names | **never** |
| Raw original files | **only if the contributor explicitly chooses a file**, after a warning that the file may hold personal data and that it is then treated as hostile on the server |

Files in the bundle get a random name per bundle; the SHA-256 of the original file is **not**
included (it would let anyone holding the file confirm who contributed it). De-duplication uses a
hash of the stripped content instead.

## The flow (planned)

1. `filia contribute RESULT --out DIR` (name to be decided) asks what to include: features, verdicts,
   FRAW tiles, platform test results, and which files.
2. **Local preview**: FILia shows **exactly** what will be written, field by field and file by file,
   in the terminal and on the local page, and the contributor can remove anything.
3. FILia writes an uncompressed tar bundle with a manifest (schema version, FILia version, what each
   entry is, the contributor's consent statement and the chosen licence) and its SHA-256.
4. The contributor uploads the bundle themselves.

## Consent and licence

The bundle carries a short consent statement the contributor confirms: the data comes from their own
files or from files they may share; they agree to its use for training and evaluating FILia's models
and for the platform-marker catalogue.

**Owner decision needed:** under which terms contributed data is accepted:

- **CC BY-SA 4.0** for contributed derived data (features, verdicts, tiles, test results), matching
  the platform-marker catalogue's licence (proposal); or
- the existing **[CLA](../CLA.md)**, extended to data, which keeps dual licensing and the hosted
  service open for models trained on it.

The choice matters for the hosted service (ARCHITECTURE section 15): CC BY-SA on the data does not
by itself restrict model weights, but the CLA route is simpler to reason about. Raw files, if any,
need the contributor's statement that they hold the rights.

## Server side (planned)

- **Never into git.** Contributions land in separate storage (for example the training bucket of
  filia-detect-train), never in a repository.
- **Malware and abuse screening.** Every bundle is treated as hostile: parsed by FILia's own validators
  (manifest schema, FRAW parser) in a confined process; raw files only inside the sandbox; known-bad
  content, spam and personal data that slipped through are rejected or removed.
- **De-duplication** by content hash of the stripped entries, so one contributor cannot weight the
  data by submitting the same thing many times.
- **Provenance per entry**: bundle hash, date (day), FILia version; no contributor identity.
- Removal on request is possible only if the contributor kept their bundle hash.

## Platform round-trip tests

Results of the contributed tests in [PLATFORM-TESTS.md](PLATFORM-TESTS.md) come back the same way: the
contributor runs FILia on the test files before and after the platform, selects "platform test
results", checks the preview and uploads the bundle. The bundle records the platform, path, app version,
OS and date, never the account names used. Accepted results enter
[PLATFORM-MARKERS.md](PLATFORM-MARKERS.md) with confidence "verified by contributed test".
