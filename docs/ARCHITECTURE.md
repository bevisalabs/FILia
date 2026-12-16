# FILia – Architectural Proposal

FILia is an offline tool that finds duplicate files and duplicate folders.
A Rust CLI does the scanning. It writes a self-contained result file that you can
browse in a modern web UI, served by the same binary.

**Scope: identification only.** FILia reads and reports. It never deletes, moves or
modifies files. File actions are out of scope for now.

**Targets:** Linux (required), macOS and Windows. Sizing target: about 300,000 files
and 1 TB per scan, reading at full speed (no I/O throttling).

Status: **M1 implemented** (core pipeline, folder analysis, JSON report, CLI with progress bars, test suite). M2+ proposed. Library versions were checked on 2026-12-16.

---

## 1. Goals and constraints

| Requirement | How the design handles it |
|---|---|
| Find duplicate files | A staged pipeline: MD5 of the first 50 KiB of **every** file (no size pre-filter) → full MD5 comparison of all files whose prefixes match |
| Fast | Most files are ruled out after reading at most 50 KiB. The full file is read only when the prefix matches |
| Mark partial and full matches | `Full` = whole content equal. `Partial` = first 50 KiB equal, rest differs. A partial version is further classified by full comparison as either a **truncated copy** (exact beginning of a longer file) or **diverged** (edited after the prefix) |
| Folder analysis | Every file is prefix-hashed, so the rest of any folder holding a duplicate is already checked. Folders are compared as sets, and FILia suggests which one to keep |
| Runs as a CLI, result browsable as a web page | `filia scan` writes `report.filia`. `filia serve` opens it in the browser. `filia export --html` writes a single offline HTML file |
| Rust | Everything except the UI is Rust. The UI is compiled to static files and embedded in the binary |
| Offline, ready to use | One static binary with all UI assets embedded. No CDN, no web fonts, no network calls |
| Easy to extend | A Cargo workspace with small crates, trait-based extension points, and a versioned result schema |
| Secure | Read-only by design, localhost only, a session token, strict CSP, `forbid(unsafe_code)` |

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
* **Browsing large results** (300k files) works best with paging and server-side
  filtering, so `filia serve` is the interactive mode. It serves read-only queries
  on the report. Both modes use the same UI code.

---

## 3. Repository layout (Cargo workspace)

```
filia/
├── Cargo.toml                 # workspace, shared lints, profile.release (lto, codegen-units=1)
├── crates/
│   ├── filia-core/            # pure library: walking, hashing, grouping, folder analysis
│   │   ├── walk.rs            #   parallel file system walk, hardlink detection   [M1]
│   │   ├── hash.rs            #   ContentHasher trait + md5 (default)             [M1]
│   │   ├── scan.rs            #   pipeline: prefix, full comparison, grouping      [M1]
│   │   ├── folder.rs          #   folder set comparison and scoring               [M1]
│   │   ├── model.rs           #   FileEntry, DupGroup, Variant, FolderPair        [M1]
│   │   └── progress.rs        #   progress events (no UI dependency)              [M1]
│   ├── filia-testkit/         # realistic test data generators + byte-wise oracle [M1]
│   ├── filia-store/           # SQLite schema + migrations, read/write API, exports
│   ├── filia-web/             # axum server, REST API, auth token, embedded assets
│   └── filia-cli/             # clap commands: scan [M1], serve, export, verify; progress bars
├── ui/                        # Svelte 5 + TypeScript + Vite + Tailwind 4
│   ├── src/lib/api.ts         #   one data-source interface: HTTP API or inlined JSON
│   ├── src/routes/...         #   Overview, File groups, Folder pairs
│   └── dist/                  #   build output, embedded by filia-web (not committed)
├── docs/
└── xtask/                     # `cargo xtask dist`: builds the UI, then the release binary
```

`filia-core` does no I/O apart from reading the scanned files. It has no knowledge
of SQLite, HTTP, or the terminal. That keeps it testable, and other front-ends
(a TUI, a GUI, a daemon) can reuse it later.

---

## 4. Duplicate detection pipeline

```
 Stage 0: walk + metadata ──► Stage 1: prefix MD5 of every file ──► Stage 2: full comparison ──► Stage 3: folders
```

### Stage 0 – Walk and metadata (no content reads)
* Parallel walk with `jwalk` (rayon-based). Collects path, size, mtime, and (dev, inode) on Unix.
* **Hardlinks** (same dev and inode) are recorded as hardlinks and read only once. Windows has no stable
  inode API in std, so there hardlinks are resolved with `same-file` handles, among files whose prefixes match only.
  Hardlinks always share content, so none is missed.
* **Symlinks** are not followed by default (prevents loops and escaping the scan root). Use `--follow-symlinks` to change this.
* Filters: `--min-size` [M1]. Planned: `--exclude <glob>` and `.filiaignore` files.
* Empty files are reported separately. They are trivially identical and are not real duplicates.

### Stage 1 – Prefix hash of every file (first 50 KiB)
* **No size check upfront** (by decision): every non-empty file gets `MD5(first min(size, 50 KiB) bytes)`.
  For 300k files that is at most 15 GB of reads, mostly small random reads.
  This is what makes truncated copies findable.
* The size is configurable with `--prefix-size`.
* The MD5 context is **kept after the prefix** (the `md-5` hasher is `Clone`). The prefix digest comes
  from a clone, and stage 2 continues from byte 50 KiB. **No byte is read twice.**
* Files ≤ 50 KiB are complete after this stage.

### Stage 2 – Full comparison inside prefix groups
* Every file longer than the prefix that shares its prefix with another file is hashed **to the end**,
  regardless of size.
* **Truncation proof in the same pass:** while hashing file *L*, the engine takes a digest snapshot
  at the size of every shorter member of its prefix group (cloned MD5 state). A shorter file *S* is a
  **truncated copy** of *L* exactly when `MD5(S) == MD5(L[0..len(S)])`. So one sequential read per
  candidate file proves both identity and truncation.
* Largest files are scheduled first, so all threads stay busy until the end. Each thread reads with a 2 MiB buffer.

| Result | Meaning |
|---|---|
| `Full` group | Identical content (same size and same full MD5), at least two inodes |
| `Partial` group | Same 50 KiB prefix, at least two distinct contents. It lists **variants**: distinct contents with their files |
| Variant `prefix_of` | This variant is an exact beginning of those longer variants, i.e. a **truncated copy**. If empty, the variant **diverges** (edited after the prefix) |
| File `truncated_of` | Per-file shortcut: points to the longest complete version |
| `Hardlink` group | Same inode: one file stored once, so it saves nothing |

### Stage 3 – Folders
Every file is prefix-hashed, so any folder that holds a duplicate has all of its other files checked already.
1. Compute each folder's **content multiset** (full groups as keys, unique files as singletons).
2. Build **folder pairs** only from folders that share a full or partial group (an inverted index, never all pairs of folders).
3. Classify and score each pair (see §5). Planned: recursive folder trees (`--recursive-folders`).

### Concurrency, I/O and scale (300k files / 1 TB)
* Reading runs **at full speed**: a `rayon` pool with one worker per CPU (`--threads` to override), and no HDD throttling.
* Cost model:
  * Stage 1 reads ≤ 50 KiB per file.
  * Stage 2 reads only files whose prefixes match, each exactly once.
  * Data without duplicates costs about 15 GB of reads, not 1 TB.
* The CLI shows live progress per phase: files, bytes, throughput and ETA.
* Memory: about 300 B per file (path, metadata, digests, kept hash state), so about 100 MB for 300k files.
* Planned: an **incremental cache** (keyed by dev, inode, size and mtime) so a rescan reads only files that changed.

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
2. **More complete versions:** where B holds a *proven* truncated copy of a file that A has completely, A gets the point. Diverged (edited) versions are not counted as more or less complete.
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

Tables (schema version stored in `meta`):

```
meta(key, value)                        -- schema_version, tool version, scan args, timestamps, roots
files(id, path BLOB, size, mtime, dev, inode, prefix_md5, full_md5, folder_id)
folders(id, path BLOB, parent_id, file_count, total_bytes)
files(... , truncated_of)
dup_groups(id, kind, prefix_md5, full_md5, size, reclaimable_bytes)
dup_members(group_id, file_id, variant)
variants(group_id, idx, size, full_md5) ; variant_prefix_of(group_id, shorter_idx, longer_idx)
folder_pairs(id, a_id, b_id, relation, jaccard, common, only_a, only_b, partial_only_a, partial_only_b, a_more_complete, b_more_complete, keep_folder, reason)
```

Paths are stored as raw bytes (`OsStr`), so file names that are not valid UTF-8 are
kept exactly. The UI shows them with a lossy conversion.

M1 writes the same model as JSON (`filia scan -o report.json`). Exports: `filia export --format json|csv|html`.

---

## 7. Web UI

**Stack:** Svelte 5 + TypeScript + Vite + Tailwind CSS 4, with `@tanstack/svelte-virtual`
for virtualized lists.
Svelte compiles to small vanilla JS (tens of KB), with no runtime framework and
no CDN. It suits a lightweight, fast, offline bundle. Fonts come from the system font stack.

Views:
1. **Overview:** scanned roots, file count, number of duplicate groups, reclaimable space, largest wins first.
2. **File groups:** a virtualized table with filters (Full / Partial / truncated / diverged / Hardlink, size, path, extension). Expand a partial group to see its variants and which ones are truncated copies of which.
3. **Folder pairs:** side-by-side comparison of A and B: common files, only in A, only in B, truncated and diverged versions. The suggestion and its reason are highlighted.

Additional details: light and dark themes, keyboard navigation, URL-addressable state
(filters live in the query string), and a "read-only" badge when the page was opened from a static export.

---

## 8. Security

**File system and scanning**
* The scan opens files read-only and never writes into the scanned trees.
* Symlinks are not followed by default. Scanning never leaves the scan roots.
* No write, delete or move code exists in the tool. The only file FILia writes is its own report (atomically, via a temp file plus rename, and it refuses to overwrite one without `--force`).
* `#![forbid(unsafe_code)]` in all crates.
* Files that change during the scan (size differs from the walk) are reported as errors, not as results.
* **MD5 caveat:** MD5 is fast and fine for accidental duplicates, but collisions can be
  constructed on purpose. Planned: `--verify` compares `Full` matches byte by byte (cheap, because it runs only on
  confirmed groups). The hash algorithm can be swapped through the `ContentHasher` trait.

**Web server**
* Binds to `127.0.0.1` only, on a random port by default. A non-loopback bind needs `--bind` plus a warning.
* A random **session token** (256 bit) is passed in the opened URL. The API requires it as a header (`Authorization`) or a SameSite=Strict cookie. This blocks CSRF from other browser tabs.
* A **Host header check** prevents DNS-rebinding attacks.
* Strict **CSP** (`default-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'`), plus `X-Content-Type-Options` and `Referrer-Policy`, via `tower-http`.
* **Read-only API:** GET endpoints only. They query the report and never touch the scanned files.
* Svelte escapes all output by default, and `{@html}` is forbidden by a lint rule, so file names can't inject markup.

**Supply chain**
* `Cargo.lock` and `package-lock.json` are committed. CI runs `cargo deny` (advisories, licenses, sources) and `cargo audit`.
* `npm ci --ignore-scripts`. Dependencies are kept to a minimum.

---

## 9. Extension points

| Trait / mechanism | Purpose | Example extensions |
|---|---|---|
| `ContentHasher` | Hash algorithm | md5 (default), blake3, xxh3, SHA-256 |
| Pipeline stage | Additional matching step after stage 2 | Perceptual image hashing (similar photos), audio fingerprinting |
| `FolderScorer` | Folder suggestion strategy | "prefer newest", "prefer path under /archive" |
| `ReportSink` / exporters | Output formats | JSON, CSV, HTML, future formats |
| `meta.schema_version` + migrations | Forward-compatible result files | |
| `Progress` trait | Progress events, independent of the front-end | CLI bars [M1], a web live view of a running scan, a future TUI |

---

## 10. CLI sketch

```
filia scan <PATH>... [-o report.json|-] [--force] [--prefix-size 50KiB] [--min-size N]
           [--follow-symlinks] [--threads N] [--pretty] [-q]                       # M1
           [--exclude GLOB]... [--verify] [--hash md5|blake3|xxh3] [--no-cache]    # planned
filia serve  report.filia [--port N] [--no-open]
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
| same-file / dunce | 1.0.6 / 1.0.5 | Windows hardlink identity, non-verbatim Windows paths |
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
* Tests (M1, see README): seeded generators of realistic files and trees; a brute-force oracle that
  compares bytes directly; randomized trees around the 50 KiB boundary; CLI end-to-end tests; an opt-in
  scale test (`tests/scale.rs`). Planned: Playwright smoke tests for the UI.
* CI runs fmt, clippy (`-D warnings`) and tests on Linux, macOS and Windows. Planned: cargo-deny and the UI build.

---

## 13. Implementation milestones

1. **M1 – Core (done):** walk, prefix and full comparison with truncation proof, folder analysis and suggestions, JSON report, CLI with progress, test suite.
2. **M2 – Store:** SQLite report, incremental cache, `--exclude` / `.filiaignore`, `--verify`.
3. **M3 – Web UI (read-only):** `filia serve`, overview, groups, folder comparison, static HTML export.
4. **M4 – Extras:** recursive folder trees, more hashers, similar-image stage.

Out of scope for now: deleting, moving or linking files.

---

## 14. Decisions

1. **No size pre-filter.** Every file's prefix is hashed. Truncated copies are identified by full comparison (stage 2).
2. **No file actions.** FILia is identification only.
3. **Platforms:** Linux is required. macOS and Windows are supported (CI on all three).
4. **Scale:** about 300k files and 1 TB, reading at full speed with no throttling.
