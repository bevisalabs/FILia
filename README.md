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

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and the key decisions,
[TESTING.md](TESTING.md) for every test, [docs/ROADMAP.md](docs/ROADMAP.md) for the open points,
and [AGENTS.md](AGENTS.md) for AI agents. These cover the two sister repositories as well:
[FILia-detect](https://github.com/mrwiora/FILia-detect) (the detection rules) and
[filia-detect-train](https://github.com/mrwiora/filia-detect-train) (models and evaluation).

## Status

Milestones 1–5 are implemented: the scan pipeline, folder analysis, the SQLite
result file, a read-only web UI, an offline HTML export, rescans after changes on disk,
exclude patterns, recurring scans, and release builds. Since 0.2 every setting of a scan lives in
a [configuration file](#configuration-file); recurring scans run from the operating system's
scheduler.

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
sudo pacman -U filia-bin-0.2.0-1-x86_64.pkg.tar.zst
systemctl --user enable --now filia-scan@photos.timer   # optional: see "Recurring scans"
```

Pre-release packages are named e.g. `filia-bin-0.1.2rc_anomaly_scan-1-x86_64.pkg.tar.zst`
(Arch versions cannot contain `-`); pacman sorts them after 0.1.1 and before 0.1.2. It installs `/usr/bin/filia`, the systemd user units `filia-scan@.service` and
`filia-scan@.timer` (not enabled by installing), the README, the example configuration and the
licenses. The release also carries the `PKGBUILD` (with
checksums) and `SRCINFO`, ready for the AUR as `filia-bin`
([packaging/arch/PKGBUILD](packaging/arch/PKGBUILD)).

## Usage

**Quick start**

```sh
filia                            # how to start
filia scan ~/Pictures            # scan a folder now: duplicates (read-only)
filia scan ~/Pictures --serve    # the same, and follow it live in the browser
filia config init                # set up a scan once: 4 questions, Enter takes the suggestions
filia scan                       # then: runs ./filia.toml
```

`filia config init` in a terminal asks:

```text
Setting up a FILia scan: 4 questions. Enter takes the suggestion in [brackets].

1. Which folders should FILia scan? Duplicates are found across all of them.
   One folder per line; an empty line when done.
   Folder [~/Pictures, ~/Videos]:
2. What should FILia look for?
   1  duplicates only (fastest; the desktop duplicate finder)
   2  duplicates, and hidden content in photos, videos, PDFs and archives (archives not unpacked)
   3  duplicates, and hidden content in every file, archives unpacked
   4  analysis machine: every file identified by content, archives unpacked, then archives, PDFs and media opened in a sandbox VM (Docker with Kata Containers) (recommended)
   Choice [4]:
3. Where should the result go? A name alone puts it next to the configuration file.
   File [filia-report.filia]:
4. Show every scan live in the browser? `filia scan --serve` does it for one scan.
   (Say no if the operating system's scheduler will run this configuration.)
   Live page [y/N]

Wrote filia.toml.
The sandbox (phase 5) is on: once on this machine, `filia sandbox check` shows whether it can run (Docker with Kata Containers) and `filia sandbox build` makes its image. …
Next: filia scan   (or filia scan --serve to follow it in the browser)
```

The suggestion is the **`analysis` profile**: FILia is meant to run on a dedicated analysis
machine, which can afford to read every file, unpack archives and open what is in scope with the
real programs in a VM. It writes:

```toml
[inspect]
enabled = true
scope = "content"          # every file identified by content, whatever its extension
open_archives = true
time_limit = "5m"
temp_limit = "64GiB"
[inspect.yara]
enabled = true
[sandbox]
enabled = true
select = "in-scope"        # every archive, PDF and media file in scope; incomplete checks first
max_time = "8h"            # what was not reached is listed in the result
engine = "docker"
runtime = "kata"           # Kata Containers, a VM per run; without it the sandbox does not run
allow_shared_kernel = false
parallel = 0               # min(CPUs / 2, memory / 3 GiB)
[serve]
enabled = false
```

On a desktop, choose `1` (`--preset duplicates`: the duplicate finder, as without a file), `2`
or `3`. Without a configuration file `filia scan` keeps the conservative built-in defaults
(duplicates only). Preparing an analysis machine in one step (`filia kit` / `filia setup`:
engine, Kata Containers, the image) is planned; today it is `filia sandbox check` and
`filia sandbox build`.

The suggested folders are the current folder, or, when it is the home folder, the picture and
video folders there. It writes a short `filia.toml` with these answers; every other setting keeps
its default (`filia config show` lists them all). Without a terminal, or with `--yes`,
`--preset`, `--full` or folders on the command line, it asks nothing:
`filia config init ~/Pictures /mnt/backup --preset duplicates -o photos.toml`.

**Building and other commands**

```sh
git submodule update --init      # the detection rules (submodule detect/), needed to build
cargo build --release            # one binary, the web UI is built in; no Node needed
filia scan ~/Pictures /mnt/backup -o photos.filia
filia scan ~/Pictures /mnt/backup -o photos.filia --serve   # the same, and live in the browser
filia serve photos.filia         # opens the result in your browser (local only)
filia export photos.filia --html photos.html   # one offline page, opens without a server
filia export photos.filia --json photos.json --pretty
```

The command line takes only what changes from one run to the next: the folders (`PATHS`),
`-o FILE` (`x.json` or `-` writes JSON instead of a `.filia` file), `--update`/`--rescan`,
`--rehash`, `--serve`, `--force` and `-q`. Every other setting is a key of the configuration file;
`--set KEY=VALUE` changes one for a single run:

```sh
filia scan ~/Pictures --set scan.min_size=1KiB --set scan.follow_symlinks=true
filia scan ~/Pictures --set inspect.enabled=true -o photos.filia   # with the anomaly add-on
```

### Configuration file

```sh
filia config init                       # asks 4 questions, writes a short ./filia.toml
filia config init ~/Pictures -o photos.toml          # no questions; --preset analysis|duplicates|inspect|thorough
filia config init --full -o all.toml    # every key, commented, with its default
filia config check photos.toml          # every check that is possible without scanning
filia config show photos.toml           # the effective configuration, and where it comes from
filia scan -c photos.toml               # run it
filia scan                              # uses ./filia.toml when there is one
```

The file is TOML ([docs/filia.example.toml](docs/filia.example.toml) is what `filia config
init --full` writes). It starts with `version = 1`; every other key is optional. The presets
change `[inspect]` and `[sandbox]`: `analysis` (the suggestion, see above) reads every file
identified by content, unpacks archives and runs the sandbox on what is in scope; `duplicates`
is FILia without a file; `inspect` adds the checks of photos, videos, PDFs and archives without
unpacking archives; `thorough` checks every file and unpacks archives.

| Table | Keys (default) |
|---|---|
| `[scan]` | `paths` (`[]`), `exclude` (`[]`), `exclude_from` (`[]`), `ignore_files` (`true`), `follow_symlinks` (`false`), `min_size` (`0`), `prefix_size` (`"50KiB"`) |
| `[output]` | `file` (`"filia-report.filia"`), `keep` (`1`, for `--rescan`), `json_pretty` (`false`) |
| `[inspect]` | `enabled` (`false`), `scope` (`"media"`, `"content"` or `"all"`), `rules` (`[]`), `models` / `models_manifest` (unset: the installed models), `time_limit` (`"5m"`; `0` = none), `open_archives` (`false`), `temp_limit` (`"64GiB"`: temporary disk space per file while unpacking; `0` = none) |
| `[inspect.yara]` | YARA rule sets installed with [`filia models`](#third-party-models-and-yara-rule-sets-optional): `enabled` (`true`), `rulesets` (`[]` = every installed one) |
| `[sandbox]` | phase 5, see [below](#sandbox-phase-5-optional-after-the-static-scan): `enabled` (`false`), `select` (`"suspicious"`, `"containers"`, `"in-scope"` or `"all"`), `min_severity` (`"medium"`), `also_rules` (`[]`), `also_signals` (archives and incomplete checks), `max_time` (`0` = no limit), `engine` (`"auto"`), `runtime` (`"auto"`), `allow_shared_kernel` (`false`), `tools` (`[]`), `timeout` (`"5m"`), `memory` (`"2g"`), `disk` (`"20GiB"`), `parallel` (`0`) |
| `[serve]` | the live page of `scan --serve`: `enabled` (`false`), `bind` (`"127.0.0.1"`, loopback only), `port` (`0` = any free port), `open` (`true`: open the browser); the single-file check: `check_dir` (`""` = `filia-check` in the system's temporary folder), `check_keep` (`false`), `check_reserve` (`"1GiB"`) |
| `[performance]` | `threads` (`0` = number of CPUs), `split_rules` (`false`) |

Sizes are bytes or `"4KiB"`, `"1M"` (binary units); durations are seconds or `"90s"`, `"5m"`,
`"1h"`. Relative paths are resolved against the file's folder, and `~/` is expanded. The tables
`[inspect.magika]` and `[inspect.model]` are reserved for later add-ons (the Magika model, stage
4): they parse, but anything but their defaults is refused for now.

**Which configuration is used:** `-c FILE`; otherwise `./filia.toml` in the current folder if
there is one (the scan says so on stderr; `--no-config` ignores it); otherwise, for `--update`
and `--rescan`, the configuration stored in the previous result; otherwise the built-in
defaults. On top of that come `--set` overrides, then `PATHS` and `-o`. Lists are replaced, never
merged. An unknown key, a wrong type or a missing folder is an error that names the file, line,
column and key, e.g. `photos.toml:9:1: unknown key `scan.exlude` (did you mean
`scan.exclude`?)`.

Every result stores the fully resolved configuration, its SHA-256 and where it came from.
`filia serve` shows it on the Overview page (**Scan parameters**), together with when the scan
started and finished; `filia config show --from photos.filia > again.toml` reproduces the scan.

### Rescan after changes

```sh
filia scan --update photos.filia -o photos-2.filia   # repeats the stored configuration
filia scan -c photos.toml --rescan                   # rescans output.file in place
```

Unchanged files are not read again. Renamed and moved files are recognized (by inode, or by
size + date + the first 50 KB), and the report lists what is new, modified, moved and
removed; `filia serve` shows it on a **Changes** page. `--rehash` reads everything again.
Without `-c` (and without `./filia.toml`), `--update` repeats the configuration stored in the
previous result: the same folders, excludes and inspection settings. A changed setting is
reported, and inspection results are reused only when the inspection settings are the same.
Results of FILia 0.1 have no stored configuration; for them the folders and excludes are
repeated and everything else comes from the defaults.

`--rescan` uses `output.file` as the previous result (a full scan if it does not exist yet),
takes the lock `<output>.lock` (a second run at the same time stops with "busy"), and replaces
the file in one rename. With `output.keep = N` the previous results are kept as
`<name>.<UTC time>.filia` up to N files in all.
Details: [architecture, section 6.1](docs/ARCHITECTURE.md#61-rescan-after-changes-on-disk--m4).

### Recurring scans

FILia has no scheduler of its own: the operating system's scheduler runs
`filia scan -c FILE --rescan`, and `filia serve FILE.filia` shows the latest result (it opens
the new file by itself after each rescan).

* **systemd** (Linux; the units are in [packaging/systemd](packaging/systemd) and in the Arch
  package):

  ```sh
  filia config init ~/Pictures -o ~/.config/filia/photos.toml   # then set output.file, output.keep
  systemctl --user enable --now filia-scan@photos.timer               # daily; journalctl --user -u filia-scan@photos
  ```

* **cron:** `0 3 * * * filia scan -c ~/.config/filia/photos.toml --rescan -q`
* **launchd** (macOS): a LaunchAgent with `ProgramArguments` `filia scan -c
  /Users/me/.config/filia/photos.toml --rescan -q` and a `StartCalendarInterval`.
* **Task Scheduler** (Windows): `schtasks /Create /SC DAILY /ST 03:00 /TN "FILia photos" /TR
  "C:\Tools\filia.exe scan -c C:\Users\me\photos.toml --rescan -q"`

Details: [section 6.3](docs/ARCHITECTURE.md#63-recurring-scans).

### Excluding files and folders

```toml
[scan]
exclude = ["node_modules", "*.tmp", "Photos/cache"]
exclude_from = ["my-excludes.txt"]
```

or for one run: `filia scan ~/ --set 'scan.exclude=["node_modules", "*.tmp"]'`.
A pattern without `/` matches a name at any depth; with `/` it matches a path relative to
the scan root (`**` spans folders). Excluded folders are not entered. A `.filiaignore` file
at the top of a scan root is applied automatically (`scan.ignore_files = false` to skip it).
Details: [section 6.2](docs/ARCHITECTURE.md#62-excluding-files-and-folders--m4).

The web page (dark or light, "neon" look) shows the overview, the duplicate groups and
**Sets**: a folder and every folder that shares files with it as scrollable tile maps,
with the suggestion which folder to keep. Selecting a file lights up all of its copies
(also when a file exists 50 times); a duplicate group opens in the same tile view. For
files that are only partly identical, block tiles show where the versions differ and a
folded hex dump shows the bytes (with `filia serve`).

`filia serve` listens on `127.0.0.1` on a random port and prints a one-time login URL;
`--port`, `--bind` and `--no-open` change that. The page and the export are read-only.

### Watching a scan in the browser: `scan --serve`

```sh
filia scan ~/Pictures -o photos.filia --serve       # or serve.enabled = true in the configuration
```

The terminal shows the progress as always. `--serve` also starts the local web server at the
start of the scan and prints its URL (with the session token, also with `-q`), and opens the
browser (`serve.open = false` not to). The page shows the scan live, updated every second: each
step with its progress, files and bytes, throughput and ETA, the files found and read, the
duplicates once the candidates are compared, the inspection's findings as they are found (most
severe first), and phase 5. When the result file is written, the same page turns into the normal
result view. **After the scan, FILia keeps serving the result until Ctrl+C** (it prints the URL
again); the result file is complete at that point, so stopping it loses nothing. If the scan
fails, it stops with the error, as without `--serve`.

The same rules as `filia serve` apply: loopback only (`serve.bind` must be `127.0.0.1` or `::1`;
use `filia serve --bind` afterwards to show a result elsewhere), a random 256-bit token in the
URL that becomes an `HttpOnly; SameSite=Strict` cookie, the `Host` check and the strict CSP. Nothing
is fetched from the network. `--serve` needs a `.filia` result file (not `.json` or `-`).
`serve.enabled = true` in a file that a timer runs with `--rescan` would keep the timer's job
running until it is stopped: use `--serve` on the command line for runs you watch.

### Anomalies in photos, videos, PDFs and archives (optional add-on)

FILia can check photos and videos for anomalies that can be dangerous for programs which
process them: disguised formats (a DjVu or SVG file named `.jpg`), code or commands hidden in
metadata, data appended after the end of the image, broken length fields. PDFs are checked for
active content (JavaScript, launch and submit actions, attached files, XFA forms): most PDFs have
none, and although each has legitimate uses, it is how a PDF attacks its reader, so it is
reported for review. Archives and compressed files (ZIP, 7z, tar, gzip, bzip2, xz, zstd, RAR) get
a finding of their own. With `inspect.open_archives = true` they are also opened: every file inside, and
inside those, is checked the same way, and its findings say where it is (`in photos.tar ›
a/b.jpg: …`); PDF attachments too. Opening is **off by default**, because unpackers are a
favourite target of exploits and opening does not run in a sandbox yet; an archive that was not
opened gets a medium finding, so `--fail-on medium` does not pass it silently. There is no size limit;
`inspect.time_limit` (default 5 minutes) bounds the time per file and `inspect.temp_limit`
(default `"64GiB"`) the temporary disk space for what is unpacked from it; a file that hits either
gets a finding. It only reports; it never changes files and never runs other programs on them.
With `inspect.scope = "media"` (the built-in default) photos, videos, PDFs and archives are
recognised by extension and other files are checked by name only; `"content"` (the default of
`config init`) also reads every file whose first bytes are a known format (a ZIP named
`notes.dat` is checked as an archive); `"all"` reads every file. Every inspected file also gets a coverage
level (fully, partly with the reasons, by name only, not readable), in the JSON report and the
`.filia` file, and each run prints one line such as
`Coverage: 120 files fully inspected, 3 partly, 800 by name only, 0 not inspected`. Details:
[docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md), rule format: [docs/RULES.md](docs/RULES.md).

```sh
filia scan ~/Pictures --set inspect.enabled=true -o photos.filia   # duplicates + anomalies;
                                  # Findings page in serve ("show bytes": the matched script, its hex)
filia inspect ~/Pictures                          # anomalies only, printed to the terminal
filia inspect ~/Pictures --min medium --fail-on high   # exit code 1 if a high finding exists
filia inspect ~/Pictures --json                   # one JSON line per file with findings
filia inspect ~/Downloads --set inspect.open_archives=true --set inspect.time_limit=15m
filia bench ~/Pictures                            # the fastest thread settings for this machine
filia rules list                                  # list the bundled rules
filia rules test detect/                          # run the FILia-detect test cases
```

`inspect`, `bench`, `rules` and the scan read the same `[inspect]` and `[performance]` tables
(from `-c`, `./filia.toml` or `--set`), so `filia inspect` and a scan with
`inspect.enabled = true` check the same way. `inspect.scope = "all"` checks every file by
content, not only photos, videos, PDFs and archives.

The rules come from the separate repository
[FILia-detect](https://github.com/mrwiora/FILia-detect) (submodule `detect/`) and are built into
the binary. A newer checkout, or your own rule files, load with `inspect.rules = ["PATH", …]`;
a checkout replaces the bundled ruleset of the same name. Details: [docs/RULES.md](docs/RULES.md).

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

Or skip the install: `inspect.models = "filia-models.tar"` in the configuration (or
`--set inspect.models=filia-models.tar` on `scan`, `inspect` and `features`) checks the bundle
against the manifest and uses it for that run only, from a temporary folder; nothing is
installed. A folder there is used as another model folder; `inspect.models_manifest` checks a
bundle against your own manifest. Both are part of the stored configuration of a result.

`bundle` takes `--only ID` (repeatable), `--accept-licences IDS|all` for scripts, `--install` to install on the same machine, `--ca-cert FILE` for a
company proxy, and `--from-file ID=PATH` for a file you downloaded yourself (gated sources).
`--manifest FILE` uses your own list instead of the one built into FILia (same format as
[crates/filia-models/models.toml](crates/filia-models/models.toml)); `install` records it, so
scans trust only what was checked at install time. Models live in `models` in FILia's data
folder, or `--models DIR` / `$FILIA_MODELS`.

Installed YARA rule sets (role `yara-rules`, `.yar` files or a ZIP of them) are run by the
built-in [yara-x](https://github.com/VirusTotal/yara-x) engine on every inspected file and every
file inside it; a match is finding FM-080. Without installed rule sets nothing changes. The scan
setting is `[inspect.yara]`: `enabled` (default `true`) and `rulesets` (installed ids to use;
`[]` = every installed one; a named set that is missing or changed stops the scan before it
starts). The engine is the cargo feature `yara` (on by default). The built-in manifest is still
empty: no rule set has finished the licence review yet.

Files are inspected in parallel: `performance.threads` (default: number of CPUs), and
`performance.split_rules = true` also spreads the rules of one file over the threads, for
folders where a few large files take most of the time. Every setting finds the same, in the
same order. `filia bench PATHS [--rounds 3]` times each setting on your files, checks that all
agree, and prints the recommended `[performance]` keys.

### Sandbox (phase 5, optional, after the static scan)

The static checks never run the files. The sandbox (`filia-sandbox`, [docs/SANDBOX.md](docs/SANDBOX.md))
opens files with the real programs (unzip, 7-Zip, bsdtar, unrar, poppler; ffmpeg, ImageMagick,
ExifTool, djpeg for photos, videos and audio) in throw-away VMs or containers without network
(docker or podman; Kata Containers for a VM per run), then the files it extracted the same way,
and reports what opening them tried to change, start or connect to: files changed outside the
target folder or in a fake home folder, links out of it, programs started, network attempts,
crashes (findings FM-100 … FM-110, rule set `filia-sandbox`). In a scan it is phase 5, after the
static scan, on a selection of the files. Linux only: on macOS and Windows FILia finds
duplicates and runs the static checks, and the sandbox says it needs Linux.

```toml
[sandbox]
enabled = true
select = "suspicious"        # or "containers", "in-scope", "all"
min_severity = "medium"      # suspicious: a static finding at least this severe, or one raised by
also_signals = ["*:archive", "container:*", "unpack:*", "pdf:embedded-file", "pdf:uninspected"]
max_time = "8h"              # time budget; files not reached are listed; 0 = no limit
```

`"in-scope"` takes every archive, PDF and media file the inspection reads by content, those whose
static check was incomplete (archive not opened, PDF not fully read) first, then the flagged ones.
`"containers"` takes archives, compressed files and PDFs (by their first bytes), `"all"` every
file. Identical copies and hardlinks are opened once. `engine`, `runtime` (`"auto"`: Kata
Containers if there, else gVisor), `allow_shared_kernel`, `tools`, `timeout`, `memory`, `disk`
and `parallel` set up the runs.

Once per analysis machine: `filia sandbox check` (engine, runtimes, image, and whether phase 5
can run with your settings) and `filia sandbox build` (the image; the only step that needs the
network). If the sandbox cannot run during a scan (no engine, no image, no VM runtime), the
static result is still written, it says that the dynamic check did not run and why (the
**Sandbox (phase 5)** card, `sandbox` in the JSON report), and the exit status is 1.

```sh
filia sandbox open suspicious.zip invoice.rar --fail-on high   # one-off, same [sandbox] settings
filia sandbox run scan.filia --dry-run      # phase 5 on an earlier result: what it would open
filia sandbox run scan.filia                # ... and run it, adding the findings to the result
```

### Checking one file with every engine

```sh
filia check suspicious.jpg                  # one row per engine, the findings, the verdict
filia check suspicious.jpg --json -o r.filia  # the whole result as JSON; keep it as a .filia
filia check suspicious.jpg --serve          # the same in the browser, live; more files can be checked there
```

One file goes through the whole investigation tree: name checks, content type and structure,
bitstream checks, YARA (if you installed rule sets), and the sandbox with every program for its
type (if it can run here; `--no-sandbox` leaves it out). The result has one row per engine, and an
engine that did not run says why (*not installed*, *not available*, *off*, *not for this type*,
*planned*): only an engine that ran and found nothing counts as clean, and a quiet sandbox never
lowers a static finding. The result is a normal `.filia` file with one file.

`filia serve` (and `filia scan --serve`) offer the same on the page: **Check a file** takes one
file (drop it or choose it), follows each engine live and then shows the file like a file of a
scan, with its findings and the bytes behind them; **Save as .filia** keeps the result. The upload
is the only thing the page can send: only on a loopback address, with the session and a token in a
header that other web sites cannot set, into FILia's own work folder (`serve.check_dir`, never
inside a scanned folder), with no size limit but at least `serve.check_reserve` (1 GiB) left free;
the file is deleted after the check and the result when the server stops (`serve.check_keep =
true` keeps both).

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
| `filia-cli/src/phase5.rs` (unit) | The sandbox selection: suspicious by severity, signals and rules, containers by their first bytes, in-scope (incomplete checks first, by content with `scope = "content"`), all files, identical copies once, earlier sandbox findings ignored; without an engine nothing is opened and the selection is recorded as `not-run`; a runner's findings and rules join the result; files beyond `max_time` are `not-reached`; the sandbox ids are not used by the bundled rules |
| `filia-web/src/live.rs` (unit) | The live state: phases, rates and ETA, findings counted with the most severe kept, the sandbox phase and the end states |
| `filia-store/tests/store.rs` | `.filia` round trip is exact (incl. non-UTF-8 names), paged queries, filters and sorting, read-only access, foreign files rejected |
| `filia-web/tests/web.rs` | Session required, Host header check, security headers and CSP, API answers, scan parameters and times on the Overview (also for results without them), a replaced result file is reopened, export page; the live page of a running scan (`/api/live`, results answered only once written) |
| `filia-cli/tests/cli.rs` | Runs the real binary: `.filia` and JSON reports, `export`, `serve`, `--set`, overwrite protection, error handling; bare `filia`, `scan` without folders, `config init` answered through a pipe (Enter takes the suggestions, asks before replacing) and without questions, `config check/show`, `./filia.toml` discovery and `--no-config`, precedence, `--update` repeating the stored configuration, `config show --from` round trip, `--rescan` with copies, pruning and the lock; phase 5 recorded in JSON and `.filia` results; `scan --serve` (URL with token, the result served until Ctrl+C, refused for JSON and non-loopback addresses) |
| `ui/e2e/live.spec.ts` | `filia scan --serve` in Chromium: a real scan of two large sparse files, watched while the comparison runs (steps, files found, bytes read growing, throughput, ETA), then the page turns into the result with the phase 5 card; the findings and duplicates of a running scan, updated by polling, and the message when the process ends |
| `ui/e2e/sets.spec.ts` | Folder sets in Chromium (server and export): set list, tile maps, selecting a tile lights up every copy and lists its locations, truncated tiles, links from folder pairs |
| `ui/e2e/ui.spec.ts` | Generates a library, scans it, and runs the same checks in Chromium against `filia serve` and the exported HTML: lists match the SQL results, filters, partial-match variants, the folder suggestion, dark mode, the scan parameters (and "not recorded" for an old result), no console errors or CSP violations |

## License

AGPL-3.0-or-later ([LICENSE](LICENSE)): the GNU Affero General Public License, version 3 or (at
your option) any later version. Until 17 Dec 2026 FILia was MIT OR Apache-2.0. The project owner
plans to offer FILia under other terms as well (dual licensing, for example for a hosted
media-analysis service); contributions are therefore accepted only under the
[contributor licence agreement](CLA.md) (a draft that still needs legal review), see
[CONTRIBUTING.md](CONTRIBUTING.md).
