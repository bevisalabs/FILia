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

Milestones 1–5 are implemented: the scan pipeline, folder analysis, the SQLite
result file, a read-only web UI, an offline HTML export, rescans after changes on disk,
exclude patterns, a manager for recurring scans, and release builds.

## Download

Release builds for Linux (x86_64, aarch64; static, any distribution), macOS (Apple silicon,
Intel) and Windows (x86_64) are attached to each
[GitHub release](https://github.com/mrwiora/FILia/releases), with `SHA256SUMS.txt`.
One file, no installation: unpack and run `filia`.

**Publishing** (`.github/workflows/release.yml`):
- **Release:** push a tag that matches the version in `Cargo.toml`, e.g.
  `git tag v0.1.2 && git push origin v0.1.2`, or create the release on GitHub with that tag.
- **Pre-release of a feature branch:** Actions → Release → "Run workflow", choose the branch,
  leave the tag empty. It publishes `v<version>-rc-<branch>` (e.g. `v0.1.2-rc-anomaly-scan`) from
  the branch's latest commit, marked as pre-release. Any tag `v<version>-<suffix>` works too, also
  pushed by hand. A tag is never moved: for a newer commit, run it with a tag such as
  `v0.1.2-rc-anomaly-scan.2`.
- `filia --version` shows the full version, e.g. `filia 0.1.2-rc-anomaly-scan`.

**Arch Linux:** each release also has a package for x86_64 and aarch64:

```sh
sudo pacman -U filia-bin-0.1.2-1-x86_64.pkg.tar.zst
systemctl --user enable --now filia-manager   # optional: run the manager in the background
journalctl --user -u filia-manager | grep Open:   # its login URL
```

Pre-release packages are named e.g. `filia-bin-0.1.2rc_anomaly_scan-1-x86_64.pkg.tar.zst`
(Arch versions cannot contain `-`); pacman sorts them after 0.1.1 and before 0.1.2. It installs `/usr/bin/filia`, a systemd user unit for `filia manager` (not enabled by
installing), the README and the licenses. The release also carries the `PKGBUILD` (with
checksums) and `SRCINFO`, ready for the AUR as `filia-bin`
([packaging/arch/PKGBUILD](packaging/arch/PKGBUILD)).

## Usage

```sh
git submodule update --init      # the detection rules (submodule detect/), needed to build
cargo build --release            # one binary, the web UI is built in; no Node needed
filia scan ~/Pictures /mnt/backup -o photos.filia
filia serve photos.filia         # opens the result in your browser (local only)
filia export photos.filia --html photos.html   # one offline page, opens without a server
filia export photos.filia --json photos.json --pretty
```

Scan options: `--prefix-size 50KiB`, `--follow-symlinks`, `--min-size 1KiB`,
`--threads N`, `--force`, `-q`. `-o x.json` or `-o -` writes JSON instead of a `.filia` file.

### Rescan after changes

```sh
filia scan --update photos.filia -o photos-2.filia   # same folders and excludes as before
```

Unchanged files are not read again. Renamed and moved files are recognized (by inode, or by
size + date + the first 50 KB), and the report lists what is new, modified, moved and
removed; `filia serve` shows it on a **Changes** page. `--rehash` reads everything again.
Details: [architecture, section 6.1](docs/ARCHITECTURE.md#61-rescan-after-changes-on-disk--m4).

### Watched folders and recurring scans

```sh
filia watch add photos ~/Pictures /mnt/backup/Pictures --every 1d -x '*.tmp'
filia watch add docs ~/Documents --every 6h
filia watch list            # last and next scan of every watch
filia manager               # scans on schedule and serves all results; Ctrl+C stops it
```

`filia manager` runs in the foreground: start it in a terminal, tmux, or your system's
autostart. Every scan after the first is a rescan of the previous result, so unchanged
files are not read again. The web page (http://127.0.0.1:7676, the exact login URL is
printed) shows a **Watches** page with the status and history of each watch, and each
watch's latest result. Watches are changed only on the command line (`filia watch add …
--force`, `filia watch remove`) or by editing their `.toml` file; the manager picks up
changes without a restart. `filia watch run NAME` scans one now. Watches and results live in
`~/.local/share/filia` (Linux), `~/Library/Application Support/filia` (macOS) or
`%APPDATA%\filia` (Windows); `--home DIR` or `FILIA_HOME` choose another folder.
Details: [section 6.3](docs/ARCHITECTURE.md#63-manager-watched-folders-and-recurring-scans--m5).

### Excluding files and folders

```sh
filia scan ~/ -x node_modules -x '*.tmp' -x 'Photos/cache' --exclude-from my-excludes.txt
```

A pattern without `/` matches a name at any depth; with `/` it matches a path relative to
the scan root (`**` spans folders). Excluded folders are not entered. A `.filiaignore` file
at the top of a scan root is applied automatically (`--no-ignore-file` to skip it).
Details: [section 6.2](docs/ARCHITECTURE.md#62-excluding-files-and-folders--m4).

The web page (dark or light, "neon" look) shows the overview, the duplicate groups and
**Sets**: a folder and every folder that shares files with it as scrollable tile maps,
with the suggestion which folder to keep. Selecting a file lights up all of its copies
(also when a file exists 50 times); a duplicate group opens in the same tile view. For
files that are only partly identical, block tiles show where the versions differ and a
folded hex dump shows the bytes (with `filia serve` / `filia manager`).

`filia serve` listens on `127.0.0.1` on a random port and prints a one-time login URL;
`--port`, `--bind` and `--no-open` change that. The page and the export are read-only.

### Anomalies in photos, videos, PDFs and archives (optional add-on)

FILia can check photos and videos for anomalies that can be dangerous for programs which
process them: disguised formats (a DjVu or SVG file named `.jpg`), code or commands hidden in
metadata, data appended after the end of the image, broken length fields. PDFs are checked for
active content (JavaScript, launch and submit actions, attached files, XFA forms): most PDFs have
none, and although each has legitimate uses, it is how a PDF attacks its reader, so it is
reported for review. Archives and compressed files (ZIP, 7z, tar, gzip, bzip2, xz, zstd, RAR) get
a finding of their own. With `--open-archives` they are also opened: every file inside, and
inside those, is checked the same way, and its findings say where it is (`in photos.tar ›
a/b.jpg: …`); PDF attachments too. Opening is **off by default**, because unpackers are a
favourite target of exploits and opening does not run in a sandbox yet; an archive that was not
opened gets a medium finding, so `--fail-on medium` does not pass it silently. There is no size limit;
`--time-limit SECS` (default 300) bounds the time per file and `--temp-limit GIB` (default 64) the
temporary disk space for what is unpacked from it; a file that hits either gets a finding. It only reports; it never changes files and never runs other programs on them.
Photos, videos, PDFs and archives are recognised by extension **or content** (a ZIP named
`notes.dat` is checked as an archive); other files are checked by name only (`--all-files`: by
content too). Every inspected file also gets a coverage level (fully, partly with the reasons, by
name only, not readable), in the JSON report and the `.filia` file, and each run prints one line
such as `Coverage: 120 files fully inspected, 3 partly, 800 by name only, 0 not inspected`. Details:
[docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md), rule format: [docs/RULES.md](docs/RULES.md).

```sh
filia scan ~/Pictures --inspect -o photos.filia   # duplicates + anomalies; Findings page in serve
                                                  # ("show bytes": the matched script, its hex)
filia inspect ~/Pictures                          # anomalies only, printed to the terminal
filia inspect ~/Pictures --min medium --fail-on high   # exit code 1 if a high finding exists
filia inspect ~/Pictures --benchmark              # find the fastest --threads for this machine
filia inspect ~/Downloads --open-archives --time-limit 900   # check inside archives too
filia rules                                       # list the bundled rules
filia watch add photos ~/Pictures --inspect       # recurring scans with the add-on
```

The rules come from the separate repository
[FILia-detect](https://github.com/mrwiora/FILia-detect) (submodule `detect/`) and are built into
the binary. A newer checkout, or your own rule files, load with `--rules PATH` (repeatable) on
`scan`, `inspect`, `rules` and `watch add`; a checkout replaces the bundled ruleset of the same
name. Details: [docs/RULES.md](docs/RULES.md).

#### Third-party models and YARA rule sets (optional)

FILia ships no third-party models or rule sets, so their licences stay between you and their
authors, and it never downloads anything while it scans. You fetch them yourself, once, on a
machine with internet access, and copy the bundle to the scanning machine:

```sh
filia models list                                  # what FILia can use, and what is installed
filia models bundle --out filia-models.tar         # online: shows each licence, asks to accept
                                                   # it, downloads from the original source and
                                                   # checks the SHA-256
filia models install filia-models.tar              # offline: checks every file again, installs
```

Or skip the install: `filia inspect PATHS --models filia-models.tar` (also on `scan --inspect` and
`features`) checks the bundle against the manifest and uses it for that run only, from a
temporary folder; nothing is installed. `--models DIR` uses another model folder.

`bundle` takes `--only ID` (repeatable), `--accept-licences IDS|all` for scripts, `--install` to install on the same machine, `--ca-cert FILE` for a
company proxy, and `--from-file ID=PATH` for a file you downloaded yourself (gated sources).
`--manifest FILE` uses your own list instead of the one built into FILia (same format as
[crates/filia-models/models.toml](crates/filia-models/models.toml)); `install` records it, so
scans trust only what was checked at install time. Models live in `models` in FILia's data
folder, or `--models DIR` / `$FILIA_MODELS`.

Installed YARA rule sets (role `yara-rules`, `.yar` files or a ZIP of them) are run by the
built-in [yara-x](https://github.com/VirusTotal/yara-x) engine on every inspected file and every
file inside it; a match is finding FM-080. Without installed rule sets nothing changes. The
built-in manifest is still empty: no rule set has finished the licence review yet.

Files are inspected in parallel: `--threads N` (default: number of CPUs) on `inspect` and
`scan --inspect`, and `--split-rules` also spreads the rules of one file over the threads, for
folders where a few large files take most of the time. Every setting finds the same, in the
same order. `filia inspect PATHS --benchmark [--rounds 3]` times each setting on your files,
checks that all agree, and prints the recommended flags.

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

## Tests

```sh
cargo test                                   # whole suite, about 2 s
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
| `filia-manager/tests/manager.rs` | Watch files, runs as rescans with history and pruning of old results, failed runs, locking against parallel scans, the scheduler, the kept token |
| `filia-store/tests/store.rs` | `.filia` round trip is exact (incl. non-UTF-8 names), paged queries, filters and sorting, read-only access, foreign files rejected |
| `filia-web/tests/web.rs` | Session required, Host header check, security headers and CSP, API answers, export page |
| `filia-cli/tests/cli.rs` | Runs the real binary: `.filia` and JSON reports, `export`, `serve`, options, overwrite protection, error handling |
| `ui/e2e/sets.spec.ts` | Folder sets in Chromium (server and export): set list, tile maps, selecting a tile lights up every copy and lists its locations, truncated tiles, links from folder pairs |
| `ui/e2e/manager.spec.ts` | `filia manager` in Chromium: Watches page, browsing a watch's result, deep links |
| `ui/e2e/ui.spec.ts` | Generates a library, scans it, and runs the same checks in Chromium against `filia serve` and the exported HTML: lists match the SQL results, filters, partial-match variants, the folder suggestion, dark mode, no console errors or CSP violations |

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
