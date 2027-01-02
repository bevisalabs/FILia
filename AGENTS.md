# Notes for AI agents working on FILia

FILia is the **main project**. It holds the architecture, the test plan, the open points and the
roadmap for itself and its two sister repositories,
[FILia-detect](https://github.com/bevisalabs/FILia-detect) (detection rules, submodule `detect/`)
and [filia-detect-train](https://github.com/bevisalabs/filia-detect-train) (models, evaluation
corpus). Those keep only a README, a short `AGENTS.md`, the licence and the CLA. Do not start a
second architecture, test plan or to-do list there; change the documents here.

Read this first, then:

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): section 0 holds the binding rules and key
  decisions, section 16 the sister repositories;
* [TESTING.md](TESTING.md): every test of all three repositories, with commands and expected
  results, in the order to run them (parts A–I FILia, J FILia-detect, K filia-detect-train);
* [docs/ROADMAP.md](docs/ROADMAP.md): open points and next steps of all three.

## Rules you must never break

These are the owner's standing rules. A change that breaks one is wrong, even if every test passes.

1. **Offline at runtime.** `index`, `scan`, `serve`, `export`, `rules`, `dev`, `bundle install`,
   `bundle check` (and the deprecated `inspect`, `check`, `bench`, `features`, `models install`,
   `sandbox open|run`) and the web page make **no network connection** and load nothing from
   outside the binary, the result file and the user's own folders. No CDN, no web fonts, no
   telemetry, no update check, no model or rule download during a scan. Only one command may use
   the network, and only because the user runs it on purpose on an online machine:
   `filia bundle prepare` (models: cargo feature `download`; sandbox: `bundle.sh` or the container
   image), and until 0.3.0 its deprecated aliases `filia models bundle` and `filia sandbox build`.
   A build with `--no-default-features --features yara` must contain no network client at all.
2. **Never ship third-party models, rule sets or tools.** Third-party models and YARA rule sets
   reach a scanner only through the user-run `filia bundle prepare` (online, licence accepted by
   the user, SHA-256 checked) and `filia bundle install` or `inspect.models = "bundle.tar"`
   (offline). Do not add model files, weights, `.yar` sets, `unrar` or other binaries to the
   repository, to `include_bytes!`, to release archives or to the sandbox image you publish.
   The sandbox image is built by the user (`filia bundle prepare`) from distribution packages and,
   for the pixel stage's tools, from PyPI or GitHub sources pinned by version and SHA-256
   (owner, 18 Dec 2026).
3. **Models are optional.** Duplicate finding, the static checks and the rules must work fully
   with no model installed. A model may add a low-severity finding; it never removes or lowers
   a rule finding and never changes the exit code on its own. A model is adopted only after the
   evaluation in filia-detect-train shows a benefit over the rules alone.
4. **No size limits.** Never skip or truncate a file because it is large. Stream through it,
   guard with time (`inspect.time_limit`), memory caps on single structures and temporary disk
   space (`inspect.temp_limit`), and report every guard that stops a check as a finding.
5. **Never skip compressed or archive formats.** Every archive or compressed file gets its own
   finding (container warning). A check that could not look inside (archive not opened, RAR,
   encrypted member, PDF not fully parsed, guard stop, sandbox not run) is a finding of at
   least `medium`, never silence. Opening archives goes on by default once the sandbox is
   settled (ARCHITECTURE section 0).
6. **Reuse open-source offline projects** before writing a parser or engine of our own (yara-x,
   the archive crates, lopdf, Kata Containers, CAPE later). Write the glue, the rules and the
   explanations.
7. **Identification only.** FILia never deletes, moves, renames or modifies the scanned files and
   never writes into the scanned trees. Its only output is its own result file (atomic rename).
   Two exceptions (owner, 18 Dec 2026), both off by default: a clean re-encoded copy that the host
   writes from validated FRAW into FILia's own output folder (never into a scanned tree, never
   replacing the original), and FRAW kept as training data on the user's explicit opt-in
   ([docs/PIXEL-STAGE.md](docs/PIXEL-STAGE.md)).
8. **Scope is media plus PDF**, and archives as containers of those. Office documents are out of
   scope. **Audio is media**: its content is checked by default by the static stage (tags,
   chunks, frames, pages, and the raw bytes of uncompressed WAV/AIFF samples counted on the host,
   never decoded; owner, 23 Dec 2026), and by the pixel/sample stage later (AudioSeal, beacons,
   audio tracks of videos; owner, 18 Dec 2026).
9. **Platforms.** Linux is required. Duplicate finding and the static scan must keep working on
   macOS and Windows. The sandbox (`filia-sandbox`, phase 5, `filia bundle`, and later the
   Windows VMs it drives) is **Linux-only**: do not port it, and do not add macOS- or
   Windows-specific sandbox code. On those platforms it must fail with a clear message.
10. **Security of the tool itself:** `#![forbid(unsafe_code)]` in every crate (the sandbox
   sensor's kernel side is C, `crates/filia-sensor/bpf/`, so no Rust crate needs `unsafe`); the
   web server binds to loopback, needs the session token, sends the strict CSP and is GET only,
   **except the single-file upload `POST /api/check`** (owner, 18 Dec 2026): it also needs the
   token in the `X-Filia-Token` header and a matching `Origin`, takes one file per request,
   streams it into FILia's own work folder (never into a scanned tree; no size limit, a temp
   space guard is a finding), and the file is opened only by FILia's parsers and inside the
   sandbox, then deleted unless the user keeps the result; no other endpoint writes. Every
   attacker-controlled string (file names, archive member names, metadata, sandbox output)
   goes through the escaping helper (`visible()`) before it reaches a terminal; the UI never
   uses `{@html}`.
11. **Licences never block testing or integrating** (owner, 23 Dec 2026). Any third-party tool,
   library, model, weight file or dataset may be tested, evaluated and integrated, whatever its
   licence (GPL, AGPL, non-commercial, unlicensed, proprietary freeware). Do not refuse, defer or
   rewrite ("clean room") work because of a licence. Instead, record the licence where the
   component is used (manifest, recipe, model card) and, if it is a problem for a hosted or paid
   service, add a row to [docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md) in the
   same change. This rule governs FILia-detect and filia-detect-train too. Rule 2 (never ship
   third-party models, rule sets or binaries) still applies.
12. **No Windows tools in the toolchain** (owner, 23 Dec 2026), not even under Wine or in a
   Windows VM: no Windows-only program is used to build, test, generate test data, analyse, train
   or run CI in any of the three repositories. Where a Windows-only tool would be needed (for
   example a steganography tool to produce positives), write the format in our own code instead
   (e.g. FILia's own DeepSound-format generator). A future Windows **guest** in the sandbox, which
   opens a suspicious file to see how Windows programs react to it, is an analysis target, not a
   toolchain tool; it needs its own owner decision. This rule governs FILia-detect and
   filia-detect-train too.

## Build

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git   # detect/ is a submodule
git submodule update --init                    # if you cloned without it
cargo build --release                          # single binary target/release/filia, UI embedded
cargo build --release --no-default-features --features yara   # the offline-only build (no downloader)
```

Rust: the stable toolchain (edition 2024, `rust-version` in `Cargo.toml`). Node 22 is needed only
to change the UI: `cd ui && npm ci --ignore-scripts && npm run build`. `ui/dist/index.html` is
committed and embedded; if you change anything under `ui/src`, rebuild it and commit the new
bundle, or CI fails.

## Test

The short version (what CI runs on every pull request and every push to `dev` and `main`):

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all
(cd ui && npm ci --ignore-scripts && npm run check && npm run build && git diff --exit-code -- dist/index.html)
cargo build -p filia-cli && (cd ui && npx playwright install chromium && npx playwright test)
```

Everything else (sandbox on Kata/KVM, the VM pool, HDD-scale scans, offline proof, models,
evaluation corpus, packaging) is in [TESTING.md](TESTING.md), in the order to run it. When you
run a test from there, write the result into the report template at the end of TESTING.md.

Re-run only what failed while you fix it. Run the full suite again before you commit.

## How to work

- **Branches:** work on a branch (`agent/<date>-<topic>` or the branch you were given), open a pull
  request against `dev`. Never push to `dev` or `main` directly, never force-push a shared branch.
- **Platform and provenance markers** (what Meta, TikTok, messengers, AI generators, cameras and apps
  write into files): all of it is worth recording, but the **main interest is private information
  about the sender or the account that downloads or receives a file** (ids resolving to a person or an
  upload, names, contact data, device ids, GPS, per-recipient watermarks). Research and catalogue
  entries name what leaks and to whom it points, privacy-relevant markers first; the catalogue is
  [docs/PLATFORM-MARKERS.md](docs/PLATFORM-MARKERS.md) (ARCHITECTURE section 0.2).
- **The VM sandbox** (`[sandbox] engine = "vm"`) is `crates/filia-sandbox/src/vm.rs` driving the
  scripts of `vm/` and `android-spike/`, which `build.rs` builds into the binary. A script change
  is a change of what `filia` runs: keep the result files (`RESULT_DIR`, `android-run.sh` OUT),
  the item vocabulary (`vm.rs` classes, the `NEVER` list) and docs/ANALYSIS-HOST.md 6.2
  (environment, uid slots, exit codes) in step, and never let a file name reach a shell.
- **Record decisions** in `docs/ARCHITECTURE.md` (and the feature's own doc). If you change a
  default, a rule id, a key in the configuration or the result schema, say so in the PR.
- **User documentation:** the README stays short and welcoming (pitch, first steps, feedback).
  Commands, configuration keys and their details go into `docs/USAGE.md`; layers, rule counts
  and blind spots into `docs/DETECTION.md`; building, the UI, tests and releases into
  `docs/BUILDING.md`.
- **Configuration:** every setting lives in the TOML configuration (`filia-config`);
  `docs/filia.example.toml` is generated from the same text as `filia config init --full`, and
  a test checks that they match. A new key needs a default that equals the old behaviour, a
  validation, an entry in the template, and a decision whether it counts in `config.sha256`.
- **Result schema:** raise `meta.schema_version` for an incompatible change and keep older
  result files readable.
- **Rules and rule ids** belong to FILia-detect. FILia produces signals, regions and types; new
  ones go into `detect/schema/vocabulary.toml` (in FILia-detect, with `since`) and the rule
  files there. Never hard-code a finding with a new id in Rust without a matching rule there.
- **Tests come with every change**, on generated realistic data (`filia-testkit`), checked
  against the byte-wise oracle where duplicates are involved.
- **Dependencies:** the latest stable version, checked before adding; `Cargo.lock` and
  `ui/package-lock.json` are committed; `npm ci --ignore-scripts`.

## Licence

AGPL-3.0-or-later ([LICENSE](LICENSE)); the owner plans dual licensing and a hosted service
(ARCHITECTURE section 15). Prefer permissive dependencies (MIT, Apache-2.0, BSD, ISC, Zlib,
MPL-2.0), because they keep dual licensing simple. A GPL, AGPL or otherwise restricted crate,
npm package, tool or model may still be tested and integrated (rule 11); list it in
[docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md) with what has to happen
before a hosted or paid service. Outside contributions need the [CLA](CLA.md).

## What not to do

- Do not add a network call, a downloader, a CDN link, a font URL or an "update check" to any
  path a scan, the web page or the export uses. Do not make a test depend on the internet
  (the `models` tests use a local HTTP server).
- Do not commit or bundle third-party models, weights, YARA sets, sample malware, `unrar` or
  other binaries. An entry in `crates/filia-models/models.toml` needs its original source, SHA-256,
  licence and `licence_class` recorded; a restrictive licence is no reason to leave it out
  (rule 11), it goes into [docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md).
- Do not add a size cut-off, a "skip files over N bytes", or a silent skip of a format.
- Do not lower the severity of a "not inspected" finding below `medium`, and never let a quiet
  sandbox run lower or clear a static finding.
- Do not run hostile samples outside the sandbox, and never with `sandbox.allow_shared_kernel = true` on a
  machine that matters. Keep samples outside the repository, in password-protected archives.
- Do not disable, skip or mark tests `#[ignore]` to get a green run. Opt-in tests that need a
  KVM host, a container engine or an HDD are already gated by environment variables; see
  TESTING.md.
- Do not change files under `detect/` here; change FILia-detect and update the submodule.
- Do not add code that writes, moves or deletes the user's files.
