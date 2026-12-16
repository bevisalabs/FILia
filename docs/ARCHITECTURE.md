# FILia – Architectural Proposal

FILia is an offline tool that finds duplicate files and duplicate folders.
A Rust CLI does the scanning. It writes a self-contained result file that you can
browse and manage in a modern web UI, served by the same binary.

Status: **M1 implemented** (core pipeline, JSON report, test suite); M2+ proposed. Library versions were checked on 2026-12-16.

---

## 1. Goals and constraints

| Requirement | How the design handles it |
|---|---|
| Find duplicate files | A staged pipeline: size → MD5 of the first 50 KiB → MD5 of the full file |
| Fast | Most files are ruled out after reading at most 50 KiB. The full file is read only when the prefix matches |
| Mark partial and full matches | `Full` = whole content equal. `Partial` = first 50 KiB equal, rest differs |
| Folder analysis | Any folder that holds a duplicate gets all of its files hashed. Folders are compared as sets, and FILia suggests which one to keep |
| Runs as a CLI, result browsable as a web page | `filia scan` writes `report.filia`. `filia serve` opens it in the browser. `filia export --html` writes a single offline HTML file |
| Rust | Everything except the UI is Rust. The UI is compiled to static files and embedded in the binary |
| Offline, ready to use | One static binary with all UI assets embedded. No CDN, no web fonts, no network calls |
| Easy to extend | A Cargo workspace with small crates, trait-based extension points, and a versioned result schema |
| Secure | Localhost only, a session token, strict CSP, read-only by default, deletes go to the trash after a re-check, `forbid(unsafe_code)` |

---

## 2. High-level overview

```
                    ┌──────────────────────────── filia (single binary) ───────────────────────────┐
                    │                                                                              │
  filia scan  ───►  │  filia-cli ──► filia-core (pipeline) ──► filia-store (SQLite: report.filia)  │
                    │                    │                              ▲                           │
                    │                    └── progress events ──► CLI    │                           │
                    │                                                   │                           │
  filia serve ───►  │  filia-web (axum, 127.0.0.1) ── JSON API ─────────┘                           │
                    │       └── embedded UI assets (Svelte build via rust-embed)                    │
                    │                                                                              │
  filia export ──►  │  filia-store ──► JSON / CSV / self-contained HTML (UI + data inlined)         │
                    └──────────────────────────────────────────────────────────────────────────────┘
```

### Why one binary that serves the UI, plus a static HTML export?

* **Serving the page:** axum (on tokio) runs inside the same binary. It is very
  small, already in the Rust stack, and needs no Node or Python at runtime. The
  UI build is embedded with `rust-embed`, so the binary alone is enough.
* **"The resulting file shall be browsable as a web page":** `filia export --html`
  writes **one** `.html` file with the UI and the data inlined (built with
  `vite-plugin-singlefile`). It opens from `file://` with no server and works fully
  offline. It is read-only, which suits archiving or sharing a result.
* **Managing results** (mark to keep, move to trash, ignore) needs a backend,
  so `filia serve` is the interactive mode. Both modes use the same UI code. The
  UI detects whether an API is available and enables the actions only if it is.

---

## 3. Repository layout (Cargo workspace)

```
filia/
├── Cargo.toml                 # workspace, shared lints, profile.release (lto, codegen-units=1)
├── crates/
│   ├── filia-core/            # pure library: walking, hashing, grouping, folder analysis
│   │   ├── walk.rs            #   parallel file system walk, filters, hardlink detection
│   │   ├── hash/              #   ContentHasher trait + md5 (default), blake3, xxh3
│   │   ├── pipeline/          #   Stage trait + stages: Size, Prefix, Full, FolderExpand
│   │   ├── folder.rs          #   folder set comparison and scoring
│   │   ├── model.rs           #   FileEntry, DupGroup, MatchKind, FolderPair, Suggestion
│   │   └── events.rs          #   progress / event channel (no UI dependency)
│   ├── filia-store/           # SQLite schema + migrations, read/write API, exports
│   ├── filia-web/             # axum server, REST API, auth token, embedded assets
│   └── filia-cli/             # clap commands: scan, serve, export, verify; progress bars
├── ui/                        # Svelte 5 + TypeScript + Vite + Tailwind 4
│   ├── src/lib/api.ts         #   one data-source interface: HTTP API or inlined JSON
│   ├── src/routes/...         #   Overview, File groups, Folder pairs, Actions log
│   └── dist/                  #   build output, embedded by filia-web (not committed)
├── docs/
└── xtask/                     # `cargo xtask dist`: builds the UI, then the release binary
```

`filia-core` does no I/O apart from reading the scanned files. It has no knowledge
of SQLite, HTTP, or the terminal. That keeps it testable, and other front-ends
(a TUI, a GUI, a daemon) can reuse it later.

---

## 4. Duplicate detection pipeline

Each stage narrows the candidate set. A file moves to the next stage only if it
still has a possible partner.

```
 Walk ──► Stage 0: metadata ──► Stage 1: prefix MD5 (≤50 KiB) ──► Stage 2: full MD5 ──► Stage 3: folder expansion
```

### Stage 0 – Walk and metadata (no content reads)
* Parallel walk with `jwalk` (rayon-based). Collects path, size, mtime, and (dev, inode).
* **Hardlinks** (same dev and inode) are recorded as hardlinks and never hashed twice.
* **Symlinks** are not followed by default (prevents loops and escaping the scan root). Use `--follow-symlinks` to change this.
* Filters: `--exclude <glob>`, `--min-size`, `--skip-hidden`, and `.filiaignore` files (gitignore syntax, from the `ignore` crate).
* Empty files are reported separately. They are trivially identical and are not real duplicates.

### Stage 1 – Prefix hash (first 50 KiB, as requested)
* Read `min(size, 50 KiB)` bytes and compute their MD5. The block size is configurable with `--prefix-size`.
* Group files by `prefix_md5`.
* **Partial-match detection works across different file sizes.** A truncated
  copy or an interrupted download has a different size from the original but
  the same prefix, so stage 1 runs on *all* files, not only on files of equal
  size. This catches the "folders that partly match" case.
  * Fast mode, `--same-size-only`: first group by size and hash only the size
    collisions. This is much faster on huge trees, but it skips partial
    detection across different sizes.
* Implementation detail: the MD5 context is **kept after the prefix** (the
  `md-5` hasher is `Clone`). The prefix digest comes from a cloned context, and
  stage 2 continues hashing from byte 50 KiB. **No byte is read twice.**

### Stage 2 – Full hash (only for prefix collisions)
* Runs only inside a prefix group, and only for members with **equal size**. Files of different sizes can't be fully identical.
* Files ≤ 50 KiB already have their full hash after stage 1, so they need no second read.
* Streamed with a 1 MiB buffer. `memmap2` is optional for very large files on SSDs.
* Result per pair or group:

| `MatchKind` | Meaning |
|---|---|
| `Full` | Same size and same full MD5 (optionally confirmed byte by byte, see §8) |
| `Partial` | Same 50 KiB prefix, but a different size or a different full hash |
| `Hardlink` | Same inode: one file stored once, so deleting one copy saves nothing |

### Stage 3 – Folder expansion
For every folder that contains at least one `Full` or `Partial` file:
1. Hash **all remaining files in that folder** (prefix first, then full when needed). This meets the requirement to "check the rest of the same folder".
2. Compute the folder's **content set**: a multiset of full hashes, with the relative paths kept as secondary information.
3. Build **folder pairs** from the folders that share at least one hash. An inverted index (hash → folders) avoids comparing every folder with every other folder.
4. Classify and score each pair (see §5). Optionally run this recursively, so a parent folder is compared as the union of its subtree (`--recursive-folders`).

### Concurrency and I/O
* CPU-bound hashing runs on a `rayon` pool. The walk is parallel as well.
* I/O parallelism is configurable: `--threads`, and `--io-mode hdd|ssd`. On HDDs too
  many parallel reads cause seek thrashing, so the `hdd` mode limits concurrent
  reads per device and processes files in inode order.
* An **incremental cache** (`~/.cache/filia/cache.db`, keyed by dev, inode, size, mtime)
  stores hashes, so a rescan reads only files that changed.
* Memory: entries are kept compact (paths are interned in an arena). Results go to
  SQLite in batches, so millions of files are no problem.

---

## 5. Folder comparison and "which folder is better"

For a pair of folders A and B (comparing content sets, ignoring names):

| Relation | Condition |
|---|---|
| `Identical` | Same content multiset |
| `Superset` / `Subset` | One folder contains every file of the other |
| `Overlap` | Some files in common, some unique on both sides. Reported with Jaccard similarity |

**Suggestion score.** This is a pluggable `FolderScorer` trait. The default
scorer applies these criteria in order, and the first one that separates the two
folders decides:
1. **Completeness:** a superset beats a subset. For an overlap, the folder with more unique files wins.
2. **Fewer partial files:** where A has the full version of a file and B only a `Partial` (truncated) one, A gets the point. Within a prefix group, the longer file is treated as the more complete one.
3. Total unique bytes.
4. Newer mtime of the files that differ (a configurable rule).
5. Path heuristics, as a tie-breaker only: paths such as `backup`, `copy`, `Kopie`, `old`, `tmp`, or ` (1)` count less.

Each suggestion comes with a **plain-language reason**. For example:
*"Keep `/data/Photos2021` – contains all 412 files of `/old/Photos` plus 37 more;
3 files in `/old/Photos` are truncated copies."* The UI shows the reason, so you can
see why a folder was chosen.

---

## 6. Result file: `report.filia` (SQLite)

Why SQLite (`rusqlite` with the `bundled` feature, so there is no system dependency):
* Handles millions of rows. The UI pages through results and does not load them all at once.
* One portable file. Easy to query with other tools, and easy to migrate.
* The same file holds the **decisions** you make in the UI (keep, trash, ignore), so your work is saved.

Tables (schema version stored in `meta`):

```
meta(key, value)                        -- schema_version, tool version, scan args, timestamps, roots
files(id, path BLOB, size, mtime, dev, inode, prefix_md5, full_md5, folder_id)
folders(id, path BLOB, parent_id, file_count, total_bytes)
dup_groups(id, kind, prefix_md5, full_md5, size, wasted_bytes)
dup_members(group_id, file_id)
folder_pairs(id, a_id, b_id, relation, jaccard, common, only_a, only_b, partial_ab, suggested_keep, reason)
decisions(id, target_kind, target_id, action, status, created_at, error)
```

Paths are stored as raw bytes (`OsStr`), so file names that are not valid UTF-8 are
kept exactly. The UI shows them with a lossy conversion.

Exports: `filia export --format json|csv|html`.

---

## 7. Web UI

**Stack:** Svelte 5 + TypeScript + Vite + Tailwind CSS 4, with `@tanstack/svelte-virtual`
for virtualized lists.
Svelte compiles to small vanilla JS (tens of KB), with no runtime framework and
no CDN. It suits a lightweight, fast, offline bundle. Fonts come from the system font stack.

Views:
1. **Overview:** scanned roots, file count, number of duplicate groups, reclaimable space, largest wins first.
2. **File groups:** a virtualized table with filters (Full / Partial / Hardlink, size, path, extension). Expand a group to see its members and the byte position where a partial match diverges.
3. **Folder pairs:** side-by-side comparison of A and B: common files, only in A, only in B, partials. The suggestion and its reason are highlighted, and you can accept or override it.
4. **Actions:** a queue of planned operations with a dry-run preview. Executed only after you confirm. Every action is logged.

Additional details: light and dark themes, keyboard navigation, URL-addressable state
(filters live in the query string), and a "read-only" badge when the page was opened from a static export.

---

## 8. Security

**File system and scanning**
* The scan opens files read-only and never writes into the scanned trees.
* Symlinks are not followed by default. Scanning never leaves the scan roots.
* `#![forbid(unsafe_code)]` in all crates except the optional mmap path. That path is behind a feature flag and documented.
* **MD5 caveat:** MD5 is fast and fine for accidental duplicates, but collisions can be
  constructed on purpose. Two safeguards:
  `--verify` compares `Full` matches byte by byte (cheap, because it runs only on confirmed groups), and
  **every destructive action re-checks the content right before it runs**. The
  hash algorithm can be swapped (`--hash blake3|xxh3`) through the `ContentHasher` trait.

**Web server**
* Binds to `127.0.0.1` only, on a random port by default. A non-loopback bind needs `--bind` plus a warning.
* A random **session token** (256 bit) is passed in the opened URL. The API requires it as a header (`Authorization`) or a SameSite=Strict cookie. This blocks CSRF from other browser tabs.
* A **Host header check** prevents DNS-rebinding attacks.
* Strict **CSP** (`default-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'`), plus `X-Content-Type-Options` and `Referrer-Policy`, via `tower-http`.
* **Read-only by default.** Actions need `filia serve --allow-actions`.
* Actions accept **only file IDs from the report**, never raw paths from the client. This prevents path injection.
* Deletion uses the OS trash (`trash` crate) by default. Permanent delete needs a separate flag.
* Before each action, FILia checks the file's size, mtime, and hash again (protection against TOCTOU). It never deletes the last remaining copy of a group.
* Svelte escapes all output by default, and `{@html}` is forbidden by a lint rule, so file names can't inject markup.

**Supply chain**
* `Cargo.lock` and `package-lock.json` are committed. CI runs `cargo deny` (advisories, licenses, sources) and `cargo audit`.
* `npm ci --ignore-scripts`. Dependencies are kept to a minimum.

---

## 9. Extension points

| Trait / mechanism | Purpose | Example extensions |
|---|---|---|
| `ContentHasher` | Hash algorithm | md5 (default), blake3, xxh3, SHA-256 |
| `Stage` | Pipeline step: `fn run(&self, candidates, ctx) -> candidates` | Perceptual image hashing (similar photos), audio fingerprinting |
| `FolderScorer` | Folder suggestion strategy | "prefer newest", "prefer path under /archive" |
| `ReportSink` / exporters | Output formats | JSON, CSV, HTML, future formats |
| `Action` | Operations on results | trash, move, replace with hardlink or reflink |
| `meta.schema_version` + migrations | Forward-compatible result files | |
| Event channel | Progress and logging, independent of the front-end | CLI bars, a web live view of a running scan, a future TUI |

---

## 10. CLI sketch

```
filia scan <PATH>... [-o report.filia] [--prefix-size 50KiB] [--same-size-only]
           [--exclude GLOB]... [--min-size N] [--follow-symlinks] [--threads N]
           [--io-mode ssd|hdd] [--verify] [--hash md5|blake3|xxh3] [--no-cache]
filia serve  report.filia [--port N] [--no-open] [--allow-actions]
filia export report.filia --format html|json|csv -o out.html
filia verify report.filia          # re-check that the report still matches the disk
```

---

## 11. Libraries (latest stable as of 2026-12-16)

**Rust** (toolchain 1.97, edition 2024)

| Crate | Version | Use |
|---|---|---|
| clap (derive) | 4.6.10 | CLI |
| md-5 | 0.11.0 | Default hash (RustCrypto) |
| blake3 / xxhash-rust | 1.8.9 / 0.8.21 | Optional hashers |
| rayon | 1.12.0 | Parallel hashing |
| jwalk / ignore | 0.9.0 / 0.4.35 | Parallel walk, ignore files |
| rusqlite (bundled) | 0.44.0 | Result file and cache |
| axum / tokio / tower-http | 0.8.9 / 1.54.2 / 0.7.1 | Local web server, security headers |
| rust-embed | 8.14.0 | UI assets embedded in the binary |
| serde / serde_json | 1.0.230 / 1.0.157 | API and exports |
| indicatif | 0.18.6 | Progress bars |
| trash | 5.4.2 | Safe delete |
| memmap2 | 0.9.12 | Optional mmap reads |
| thiserror / anyhow / tracing | 2.0.21 / 1.0.105 / 0.1.45 | Errors (lib / bin), logging |

**UI** (Node 22 at build time only, not needed at runtime)

| Package | Version |
|---|---|
| svelte | 5.61.1 |
| @sveltejs/vite-plugin-svelte | 7.3.3 |
| vite | 8.4.4 |
| typescript | 7.0.2 |
| tailwindcss | 4.3.5 |
| @tanstack/svelte-virtual | 3.14.2 |
| vite-plugin-singlefile | 2.3.4 |

Renovate or Dependabot keeps these current, and CI gates updates with `cargo deny`.

---

## 12. Build, test, and delivery

* `cargo xtask dist` runs `npm ci && npm run build` in `ui/`, then `cargo build --release`
  with the assets embedded. The result is a single binary per platform (Linux musl, macOS, Windows).
* Tests: unit tests per stage; property tests (identical files are always found, and a
  file truncated after more than 50 KiB is always reported `Partial`); golden tests on
  generated fixture trees; criterion benchmarks for the pipeline; Playwright smoke tests for the UI.
* CI runs fmt, clippy (`-D warnings`), tests, cargo-deny, and a UI type-check, lint, and build.

---

## 13. Implementation milestones

1. **M1 – Core:** walk, prefix and full MD5 stages, `MatchKind`, a JSON dump. Tests and benchmarks.
2. **M2 – Store and CLI:** SQLite report, progress bars, incremental cache.
3. **M3 – Folder analysis:** expansion, pair classification, scorer, reasons.
4. **M4 – Web UI (read-only):** `filia serve`, overview, groups, folder comparison, static HTML export.
5. **M5 – Actions:** trash, move, hardlink, with re-verification, dry run, and action log.
6. **M6 – Extras:** recursive folder trees, more hashers, similar-image stage.

---

## 14. Open questions

1. Partial matches across **different file sizes** (truncated copies) are on by default. This costs one ≤ 50 KiB read per file. Should `--same-size-only` (faster, but misses truncated copies) be the default instead?
2. Should the UI be able to **delete or move** files (M5), or should it stay a read-only viewer?
3. Target platforms: Linux only, or Windows and macOS too (this affects trash and the path handling in testing)?
4. Typical data size (number of files, HDD or SSD, network shares)? This decides the default I/O mode.
