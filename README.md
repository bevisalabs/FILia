# FILia

Finds duplicate files and duplicate folders. FILia hashes the first 50 KiB of each file
with MD5 and reads the whole file only when those prefixes match. It marks each
duplicate as a **full** or **partial** match and suggests which of two overlapping
folders to keep.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## Status

Milestone 1 is implemented: the core pipeline and a CLI that writes a JSON report.
The SQLite report, the web UI and file actions come in later milestones.

## Usage

```sh
cargo build --release
./target/release/filia scan ~/Pictures /mnt/backup -o report.json --pretty
```

Options: `--prefix-size 50KiB`, `--same-size-only`, `--follow-symlinks`, `--min-size 1KiB`,
`--threads N`, `--force`, `-o -` (write to stdout), `-q`.

## Tests

```sh
cargo test                                   # whole suite, about 2 s
FILIA_FUZZ_SEEDS=500 cargo test --release randomized   # longer randomized run
```

The tests generate realistic file trees in temporary directories
(`crates/filia-testkit`):

* **Content generators:** JPEG/EXIF photos, PDFs (optionally sharing an embedded font
  larger than 50 KiB), MP3, MP4, CSV bank statements, log files, text and binaries.
  All are seeded, so every run is reproducible.
* **Copy operations that people really produce:** exact copies, folder copies,
  partial backups, interrupted downloads (truncated copies), edited documents
  (same size, one byte changed), growing logs (appended data), re-downloads
  such as `setup (1).exe`, hardlinks and symlinks.
* **A generated "home directory"** (`generate_library`) that combines all of the
  above, with known expectations about which folder should be kept.
* **A brute-force oracle** that reads every file completely and compares bytes
  directly (no hashing). Scan results are checked against it, both on the
  generated library and on randomized trees whose sizes and edit offsets
  cluster around the 50 KiB prefix boundary.

| Test file | What it covers |
|---|---|
| `filia-core/src/*` (unit) | MD5 test vectors, continuing the hash state, folder scoring rules, path heuristics |
| `filia-core/tests/file_matching.rs` | Full and partial matches, the exact prefix boundary, I/O behaviour (unique files read only up to the prefix, duplicates read exactly once), hardlinks, symlinks, non-UTF-8 names, overlapping roots, determinism |
| `filia-core/tests/folder_analysis.rs` | Superset, identical, overlap and truncated-copy folders; keep suggestions and their reasons |
| `filia-core/tests/generated_library.rs` | The realistic library and randomized trees checked against the oracle |
| `filia-cli/tests/cli.rs` | Runs the real binary: JSON report, options, stdout output, overwrite protection, error handling |
