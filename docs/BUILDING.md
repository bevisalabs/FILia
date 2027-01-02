# FILia – Building, testing and releasing

For people who build FILia from source or change it. Using it: [USAGE.md](USAGE.md); every
test in detail: [TESTING.md](../TESTING.md); contributing: [CONTRIBUTING.md](../CONTRIBUTING.md).

## Building

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git && cd FILia
git submodule update --init      # in an older clone: the detection rules (detect/), needed to build
cargo build --release            # one binary, the web UI is built in; no Node needed
sudo install -m755 target/release/filia /usr/local/bin/
```

Building needs Rust (≥ `rust-version` in `Cargo.toml`) and a C toolchain (`gcc`: the linker,
zstd, SQLite). For a machine without internet access (the analysis host), use the release binary,
or pack the source with every crate on an online machine (`packaging/source-bundle.sh`) and build
it there with `cargo build --release --offline --locked`:
[ANALYSIS-HOST.md section 5.1](ANALYSIS-HOST.md#51-filia-itself-on-the-analysis-host).

## Changing the UI

The UI lives in `ui/` (Svelte 5, TypeScript, Vite, Tailwind). Its build output
`ui/dist/index.html` is committed and embedded into the binary.

```sh
cd ui && npm ci --ignore-scripts
npm run dev       # http://127.0.0.1:5173; run `filia serve REPORT --port 7777 --no-open`
                  # and open its login URL once first
npm run check     # type check
npm run build     # rebuild dist/index.html, then rebuild the Rust binary
```

## README screenshots

The pictures in `docs/images/` come from a real scan of a small generated sample folder
(`ui/screenshots/sample.ts`: synthetic photos and a video, FILia's own audio positives from
`filia-audio-gen`, a JPEG with a ZIP after its end, a PDF with a script, a file named
`invoice.pdf.exe`; no third-party or personal media). To remake them after a UI change, on Linux
with Rust, Node 22+ and `script` (util-linux):

```sh
scripts/screenshots.sh      # builds the CLI, then runs ui/screenshots/readme.spec.ts
```

It writes WebP files (light theme, the findings page also dark) straight into `docs/images/`;
check them and commit the ones that changed. The spectrogram is the audio analysis that phase 5
runs in the VM, run on the host on the generated beacon file and read by the sandbox's own code
(`spectrogram_fixture` with a file name and an analysis folder). The single-file check shows the
sandbox as not available, because the capture runs without a container engine. This is not a
test: `npx playwright test` reads `playwright.config.ts`, which only runs `ui/e2e/`.

## Tests

```sh
cargo test                                   # whole suite, about 5 s
FILIA_FUZZ_SEEDS=500 cargo test --release randomized   # longer randomized run
FILIA_SCALE_FILES=100000 cargo test --release --test scale -- --ignored --nocapture  # throughput
cargo build -p filia-cli && (cd ui && npx playwright test)   # UI tests in a real browser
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
| `filia-core/tests/rescan.rs` | Rescan after renames, moves (same volume, by copy), edits (also with the mtime restored), deletions and new copies: equals a fresh scan and the oracle, every change classified, only changed data read; racy timestamps, fallbacks, dropped files, ambiguous moves |
| `filia-core/tests/exclude.rs` | Name and path patterns, `.filiaignore` per root, excluded folders never entered, invalid patterns |
| `filia-core/tests/scale.rs` (opt-in) | Throughput on a large generated tree with planted copies and truncations, then a rescan after 1 % of the files changed |
| `filia-core/tests/generated_library.rs` | The realistic library and randomized trees checked against the oracle |
| `filia-config/src/tests.rs` | Every key and its default, sizes and durations, errors with file, line, column and key, unknown keys with a suggestion or the table they belong in, errors worded for people, `version`, reserved tables, the `[sandbox]` and `[serve]` keys and their checks (engine, runtime, tools, rule patterns, memory, loopback only), the sandbox selection needing the inspection, path resolution, `--set`, precedence, hashes stable across key order and comments (with `[sandbox]`, without `[serve]`), the `config init` presets and the short file of its answers |
| `filia-sandbox/src/vm.rs`, `scripts.rs` (unit) | The VM back end: item classes and the never-removed items (kept equal to `run-one.sh`), result files with and without a baseline, Android results (`android-items.py` on synthetic input, a recorded run), scheduling by RAM, CPUs and the phone limit (no aging on it), host-check lines; the built-in scripts written read-only and refused when changed |
| `filia-sandbox/tests/vm_fake.rs` | `vm::run_until` against stand-in scripts: one argument per value (a hostile name), the cleared environment, uid slots, both sinks started and stopped, the Android run's environment and exit 3, Android not activated as FM-108 |
| `filia-sandbox/tests/vm.rs` (opt-in, `FILIA_VM_TESTS=1`, KVM) | Real VMs: fsprobe (FM-100, FM-103, FM-112), netprobe (FM-105), a hostile name (TESTING.md CV5) |
| `filia-cli/src/phase5.rs` (unit) | The sandbox selection: suspicious by severity, signals and rules, containers by their first bytes, in-scope (incomplete checks first, by content with `scope = "content"`), all files, identical copies once, earlier sandbox findings ignored; without an engine nothing is opened and the selection is recorded as `not-run`; a runner's findings and rules join the result; files beyond `max_time` are `not-reached`; the sandbox ids are not used by the bundled rules |
| `filia-web/src/live.rs` (unit) | The live state: phases, rates and ETA, findings counted with the most severe kept, the sandbox phase and the end states |
| `filia-store/tests/store.rs` | `.filia` round trip is exact (incl. non-UTF-8 names), paged queries, filters and sorting, read-only access, foreign files rejected |
| `filia-web/tests/web.rs` | Session required, Host header check, security headers and CSP, API answers, scan parameters and times on the Overview (also for results without them), a replaced result file is reopened, export page; the live page of a running scan (`/api/live`, results answered only once written) |
| `filia-cli/tests/cli.rs` | Runs the real binary: `.filia` and JSON reports, `export`, `serve`, `--set`, overwrite protection, error handling; bare `filia`, `scan` without folders, `config init` answered through a pipe (Enter takes the suggestions, asks before replacing) and without questions, `config check/show`, `./filia.toml` discovery and `--no-config`, precedence, `--update` repeating the stored configuration, `config show --from` round trip, `--rescan` with copies, pruning and the lock; phase 5 recorded in JSON and `.filia` results; `scan --serve` (URL with token, the result served until Ctrl+C, refused for JSON and non-loopback addresses) |
| `ui/e2e/live.spec.ts` | `filia scan --serve` in Chromium: a real scan of two large sparse files, watched while the comparison runs (steps, files found, bytes read growing, throughput, ETA), then the page turns into the result with the phase 5 card; the findings and duplicates of a running scan, updated by polling, and the message when the process ends |
| `ui/e2e/sets.spec.ts` | Folder sets in Chromium (server and export): set list, tile maps, selecting a tile lights up every copy and lists its locations, truncated tiles, links from folder pairs |
| `ui/e2e/ui.spec.ts` | Generates a library, scans it, and runs the same checks in Chromium against `filia serve` and the exported HTML: lists match the SQL results, filters, partial-match variants, the folder suggestion, dark mode, the scan parameters (and "not recorded" for an old result), no console errors or CSP violations |

## Publishing a release

`.github/workflows/release.yml`:

- **Release:** push a tag that matches the version in `Cargo.toml`, e.g.
  `git tag v0.1.2 && git push origin v0.1.2`, or create the release on GitHub with that tag.
- **Pre-release of a feature branch:** Actions → Release → "Run workflow", choose the branch,
  leave the tag empty. It publishes `v<version>-rc-<branch>` (e.g. `v0.1.2-rc-anomaly-scan`) from
  the branch's latest commit, marked as pre-release. Any tag `v<version>-<suffix>` works too, also
  pushed by hand. A tag is never moved: for a newer commit, run it with a tag such as
  `v0.1.2-rc-anomaly-scan.2`.
- `filia --version` shows the full version, e.g. `filia 0.1.2-rc-anomaly-scan`.
