# FILia

Finds duplicate files and duplicate folders. **Identification only:** FILia never
modifies, moves or deletes anything.

* FILia hashes the first 50 KiB of every file with MD5. Files whose prefixes match are
  compared completely, regardless of size.
* Every duplicate is marked as a **full** match (identical) or a **partial** match.
  A partial match is further classified, by full comparison, as a **truncated copy**
  (an exact beginning of a longer file, such as an interrupted download or an older
  log) or a **diverged** version (edited after the prefix).
* For folders that share files, FILia suggests which folder holds the better,
  more complete set, and says why.

Runs on Linux, macOS and Windows. It is built for scans of about 300k files / 1 TB at full read speed.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## Status

Milestone 1 is implemented: the core pipeline, folder analysis, and a CLI with
progress bars that writes a JSON report. The SQLite report and the read-only web UI
come next.

## Usage

```sh
cargo build --release
./target/release/filia scan ~/Pictures /mnt/backup -o report.json --pretty
```

Options: `--prefix-size 50KiB`, `--follow-symlinks`, `--min-size 1KiB`,
`--threads N`, `--force`, `-o -` (write to stdout), `-q`.

## Tests

```sh
cargo test                                   # whole suite, about 2 s
FILIA_FUZZ_SEEDS=500 cargo test --release randomized   # longer randomized run
FILIA_SCALE_FILES=100000 cargo test --release --test scale -- --ignored --nocapture  # throughput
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
  directly (no hashing). It checks full and partial groups, every truncation
  relation, and that each truncated file points to its longest complete version.
  Scan results are checked against it, both on the generated library and on
  randomized trees whose sizes and edit offsets cluster around the 50 KiB
  prefix boundary.

| Test file | What it covers |
|---|---|
| `filia-core/src/*` (unit) | MD5 test vectors, continuing the hash state, folder scoring rules, path heuristics |
| `filia-core/tests/file_matching.rs` | Full and partial matches, truncated vs. edited copies, the exact prefix boundary, I/O behaviour (unique files read only up to the prefix, every candidate read exactly once), hardlinks, symlinks, non-UTF-8 names, overlapping roots, determinism |
| `filia-core/tests/folder_analysis.rs` | Superset, identical, overlap, truncated-copy and edited-copy folders; keep suggestions and their reasons |
| `filia-core/tests/scale.rs` (opt-in) | Throughput on a large generated tree with planted copies and truncations |
| `filia-core/tests/generated_library.rs` | The realistic library and randomized trees checked against the oracle |
| `filia-cli/tests/cli.rs` | Runs the real binary: JSON report, options, stdout output, overwrite protection, error handling |
