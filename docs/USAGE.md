# FILia – Usage

The full command reference. The short version is in the [README](../README.md). Rule of thumb:
checksums → `filia index`; analysis → `filia scan`; preparing and installing a machine →
`filia bundle`.

Contents: [Download](#download) · [Commands](#commands) ·
[One file, every engine](#checking-one-file-with-every-engine) ·
[Photos, videos, PDFs and archives](#checks-of-photos-videos-pdfs-and-archives) ·
[Models and YARA](#third-party-models-and-yara-rule-sets-optional) ·
[Sandbox](#sandbox-phase-5-optional-after-the-static-scan) ·
[Live page](#watching-a-scan-in-the-browser-scan---serve) ·
[Configuration file](#configuration-file) · [Rescans](#rescan-after-changes) ·
[Recurring scans](#recurring-scans) · [Excludes](#excluding-files-and-folders) ·
[Duplicates](#duplicate-files-and-folders) · [Experimental extras](#experimental-extras)

Building from source, the UI, tests and releases: [BUILDING.md](BUILDING.md).

## Download

Release builds for Linux (x86_64, aarch64; static, any distribution), macOS (Apple silicon,
Intel) and Windows (x86_64) are attached to each
[GitHub release](https://github.com/bevisalabs/FILia/releases), with `SHA256SUMS.txt`.
One file, no installation: unpack and run `filia`.

**Arch Linux:** each release also has a package for x86_64 and aarch64:

```sh
sudo pacman -U filia-bin-0.2.0-1-x86_64.pkg.tar.zst
systemctl --user enable --now filia-scan@photos.timer   # optional: see "Recurring scans"
```

Pre-release packages are named e.g. `filia-bin-0.1.2rc_anomaly_scan-1-x86_64.pkg.tar.zst`
(Arch versions cannot contain `-`); pacman sorts them after 0.1.1 and before 0.1.2. It installs `/usr/bin/filia`, the systemd user units `filia-scan@.service` and
`filia-scan@.timer` (not enabled by installing), the README, this usage guide, the example configuration and the
licenses. The release also carries the `PKGBUILD` (with
checksums) and `SRCINFO`, ready for the AUR as `filia-bin`
([packaging/arch/PKGBUILD](../packaging/arch/PKGBUILD)).

## Commands

**Three jobs, three commands** (owner decision, 26 Dec 2026): checksums → `filia index`;
analysis → `filia scan`; preparing and installing a machine → `filia bundle`. **What a scan
analyses is defined by the setup** (the profile in `filia.toml`: `[inspect]`, `[sandbox]`,
`[bundle]`), not by the command: the same `filia scan` checks one file or a whole tree.

| Command | What it does |
|---|---|
| `filia index PATH…` | checksums: every file's path, size, time and hashes, and the duplicates, into a result file; no content analysis (fast) |
| `filia scan PATH…` | everything the setup selects (without a setup: every static check, no sandbox), plus the index, in one result file; one file: a table with one row per engine |
| `filia bundle prepare` | online: one installation bundle with exactly what the setup selects (sandbox sub-bundles, watermark runtime, models, YARA rule sets) |
| `filia bundle install BUNDLE` | offline: checks every hash, installs everything read-only, learns the baselines, activates Android |
| `filia bundle check` | whether this machine can run what the setup selects |
| `filia config init\|show\|check`, `filia serve`, `filia export`, `filia rules` | the setup, the result in the browser, exports, the rules |

**Quick start**

```sh
filia                            # how to start
filia scan suspicious.jpg        # one file through every engine: names, structure, YARA, sandbox (if set up)
filia scan ~/Downloads           # a folder: every static check, the findings and duplicates in one result
filia index ~/Pictures           # only checksums and duplicates
filia config init                # the setup, once: 4 questions, Enter takes the suggestions
filia scan                       # then: runs ./filia.toml (the suggestion: everything, with the sandbox)
filia scan ~/Downloads --serve   # follow a scan live in the browser
```

`filia config init` in a terminal asks:

```text
Setting up a FILia scan: 4 questions. Enter takes the suggestion in [brackets].

1. Which folders should FILia scan? Duplicates are found across all of them.
   One folder per line; an empty line when done.
   Folder [~/Pictures, ~/Videos]:
2. What should `filia scan` look for? (the profile; `filia index` always writes only the checksums)
   1  duplicates only: checksums, no content analysis (fastest; the desktop duplicate finder)
   2  static: duplicates, and hidden content in photos, videos, audio, PDFs and archives (archives not unpacked; what `filia scan` does without a setup)
   3  thorough: duplicates, and hidden content in every file, archives unpacked
   4  analysis machine: every file identified by content, archives unpacked, then archives, PDFs and media opened in single-use KVM VMs (the VM sandbox) (recommended)
   Choice [4]:
3. Where should the result go? A name alone puts it next to the configuration file.
   File [filia-report.filia]:
4. Show every scan live in the browser? `filia scan --serve` does it for one scan.
   (Say no if the operating system's scheduler will run this configuration.)
   Live page [y/N]

Wrote filia.toml.
The sandbox (phase 5) is on, engine "vm": prepare the installation bundle once on an online machine (`filia bundle prepare`) and install it here (`filia bundle install BUNDLE`: checked, read-only, baselines learned); `filia bundle check` shows whether everything can run. …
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
engine = "vm"              # FILia's own KVM VMs (no Docker); or "docker"/"podman"
guests = ["linux"]         # + "android" (x86-64-v3 CPU); install: filia bundle install
parallel = 0               # VMs at the same time; 0 = as RAM and CPUs allow
[serve]
enabled = false
```

On a desktop, choose `1` (`--preset duplicates`: the duplicate finder), `2` (`--preset static`,
the built-in profile: what `filia scan` does without a file) or `3`. Preparing an analysis
machine: `setup-analysis-host.sh` (packages, user, KVM, hardening;
[ANALYSIS-HOST.md](ANALYSIS-HOST.md)), then `filia bundle install` and `filia bundle
check` (see the sandbox section below).

The suggested folders are the current folder, or, when it is the home folder, the picture and
video folders there. It writes a short `filia.toml` with these answers; every other setting keeps
its default (`filia config show` lists them all). Without a terminal, or with `--yes`,
`--preset`, `--full` or folders on the command line, it asks nothing:
`filia config init ~/Pictures /mnt/backup --preset duplicates -o photos.toml`.

## Other commands

```sh
filia scan ~/Pictures /mnt/backup -o photos.filia
filia scan ~/Pictures /mnt/backup -o photos.filia --serve   # the same, and live in the browser
filia index ~/Pictures /mnt/backup -o photos.filia          # checksums and duplicates only
filia serve photos.filia         # opens the result in your browser (local only)
filia export photos.filia --html photos.html   # one offline page, opens without a server
filia export photos.filia --json photos.json --pretty
```

Building from source, and a source bundle for a machine without internet access:
[BUILDING.md](BUILDING.md).

The command line takes only what changes from one run to the next and how the result is
shown: the folders (`PATHS`), `-o FILE` (`x.json` or `-` writes JSON instead of a `.filia`
file), `--update`/`--rescan`, `--rehash`, `--serve`, `--force`, `-q`, and for `scan` `--json`,
`--fail-on SEVERITY` and `--min-severity SEVERITY`. What is analysed is a key of the
configuration file; `--set KEY=VALUE` changes one for a single run:

```sh
filia scan ~/Pictures --set scan.min_size=1KiB --set scan.follow_symlinks=true
filia scan ~/Pictures --set inspect.open_archives=true -o photos.filia   # archives unpacked too
filia scan ~/Downloads --fail-on high -q        # exit status 1 if a high finding exists
filia scan ~/Downloads --json > result.json     # the whole result as JSON
```

**Old command names** (deprecated 26 Dec 2026, removed in FILia 0.3.0): they still work, are
hidden from the help, print which new command to use, and then do what they did.

| Old | New |
|---|---|
| `filia inspect PATH…` | `filia scan PATH…` (static checks on by default; with a setup: its `[inspect]`); `inspect --json` → `scan --json-lines` (the same lines, no result file unless `-o`) |
| `filia check FILE [--no-sandbox]` | `filia scan FILE` (the sandbox as the setup says) |
| `filia scan` with a duplicates-only setup or `--set inspect.enabled=false` | unchanged; or `filia index` |
| `filia sandbox build` | `filia bundle prepare` |
| `filia sandbox install`, `activate`, `baseline [--android DIR]` | `filia bundle install` (installs, learns the baselines, activates Android; after a reboot the first scan that needs Android activates it); again later: `filia bundle baseline [--android DIR]` |
| `filia sandbox check` | `filia bundle check` |
| `filia sandbox open FILE…`, `filia sandbox run RESULT` | `filia scan FILE` / `filia scan --update RESULT` with `[sandbox] enabled = true`; `sandbox open -- COMMAND` → `filia dev sandbox-run FILE… -- COMMAND`; `sandbox run --dry-run` → `filia scan --update RESULT --dry-run` |
| `filia sandbox scripts`, `clean` | `filia bundle scripts`, `filia bundle clean` (`--models [IDS]`: remove installed models) |
| `filia models list`, `bundle`, `install` | `filia bundle list`, `filia bundle prepare`, `filia bundle install` |
| `filia bench`, `filia features` | `filia dev bench`, `filia dev features` (developer tools, hidden) |

## Checking one file with every engine

```sh
filia scan suspicious.jpg                   # one row per engine, the findings, the verdict
filia scan suspicious.jpg --json -o r.filia # the whole result as JSON; keep it as a .filia
filia scan suspicious.jpg --serve           # the same in the browser, live; more files can be checked there
```

One file goes through the whole investigation tree: name checks, content type and structure,
bitstream checks, YARA (if you installed rule sets), and, if the setup has `[sandbox] enabled =
true`, the sandbox with every program for its type (a sandbox the setup asks for that cannot run
here is shown as such and makes the exit status 1, as in a scan of a folder). The result has one row per engine, and an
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

## Checks of photos, videos, PDFs and archives

FILia can check photos and videos for anomalies that can be dangerous for programs which
process them: disguised formats (a DjVu or SVG file named `.jpg`), code or commands hidden in
metadata, data appended after the end of the image, broken length fields; audio files (WAV, RF64,
AIFF, MP3, AAC, M4A, FLAC, Ogg) are walked the same way, with checks of their own for data hidden
in samples, filler and streams (see the layer table above). PDFs are checked for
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
With `inspect.scope = "media"` (the built-in default) photos, videos, audio, PDFs and archives are
recognised by extension and other files are checked by name only; `"content"` (the default of
`config init`) also reads every file whose first bytes are a known format (a ZIP named
`notes.dat` is checked as an archive); `"all"` reads every file. Every inspected file also gets a coverage
level (fully, partly with the reasons, by name only, not readable), in the JSON report and the
`.filia` file, and each run prints one line such as
`Coverage: 120 files fully inspected, 3 partly, 800 by name only, 0 not inspected`. Details:
[ANOMALY-SCANNING.md](ANOMALY-SCANNING.md), rule format: [RULES.md](RULES.md).

```sh
filia scan ~/Pictures -o photos.filia             # duplicates + anomalies;
                                  # Findings page in serve ("show bytes": the matched script, its hex)
filia scan ~/Pictures --min-severity low --fail-on high   # list down to low; exit code 1 if a high finding exists
filia scan ~/Downloads --set inspect.open_archives=true --set inspect.time_limit=15m
filia dev bench ~/Pictures                        # the fastest thread settings for this machine
filia rules list                                  # list the bundled rules
filia rules test detect/                          # run the FILia-detect test cases
```

`scan`, `rules` and `dev bench` read the same `[inspect]` and `[performance]` tables (from `-c`,
`./filia.toml` or `--set`). `inspect.enabled = false` turns the static checks off (what `filia
index` always does); `inspect.scope = "all"` checks every file by content, not only photos,
videos, PDFs and archives.

The rules come from the separate repository
[FILia-detect](https://github.com/bevisalabs/FILia-detect) (submodule `detect/`) and are built into
the binary. A newer checkout, or your own rule files, load with `inspect.rules = ["PATH", …]`;
a checkout replaces the bundled ruleset of the same name. Details: [RULES.md](RULES.md).

### Third-party models and YARA rule sets (optional)

FILia ships no third-party models or rule sets, so their licences stay between you and their
authors, and it never downloads anything while it scans. You fetch them yourself, once, on a
machine with internet access, as part of the installation bundle, and copy it to the scanning
machine:

```sh
filia bundle list                                  # what FILia can use, and what is installed
filia bundle prepare --out DIR                     # online: what the setup selects (below); shows
                                                   # each licence, asks to accept it, downloads from
                                                   # the original source and checks the SHA-256
filia bundle install DIR/filia-bundle-V.tar        # offline: checks every file again, installs
```

Which entries go in comes from the setup: the YARA rule sets of `[inspect.yara]` (the named
`rulesets`, or every `yara-rules` entry of the manifest), the watermark decoders when the VM
sandbox has a `watermark` runtime, and `[bundle] models = ["ID", …]`; `--only IDS` and `--types
TYPES` add more for one run. A bundle can also be used without installing:
`inspect.models = "filia-bundle-V.tar"` in the configuration (or
`--set inspect.models=filia-bundle-V.tar` on `scan` and `dev features`) checks every part of the
installation bundle against its `SHA256SUMS`, the files of its models part against the built-in
list and the bundle's `manifest-extra.toml`, and uses them for that run only, from a temporary
folder; nothing is installed. The models part alone (`filia-models.tar`, or a bundle of the old
`filia models bundle`) works the same way, checked against the manifest. A folder there is used
as another model folder; `inspect.models_manifest` checks a model bundle against your own
manifest, and with an installation bundle requires its entries of your own to be in it. Both are part of the stored configuration of a result.

`bundle prepare` asks for each licence. Every entry has a licence class: `permissive`,
`non-commercial` or `unlicensed`. The last two are offered for your own investigation (owner
decision, 18 Dec 2026), shown with a warning, and must never be used in a paid or hosted service
(they are listed in [HOSTED-SERVICE-LICENCES.md](HOSTED-SERVICE-LICENCES.md)).
`filia bundle list` shows type (e.g. `watermark-decoder`, `steganalysis`, `yara-rules`) and
class. `bundle prepare` takes `--accept-licences IDS|all` for scripts, `--ca-cert FILE` for a
company proxy, and `--from-file ID=PATH` for a file you downloaded yourself (gated sources).
An entry of your own manifest may name a file next to the manifest instead of a URL
(`url = "file:model.onnx"`; `filia bundle fill MANIFEST` writes its `sha256` and `bytes`): it is
bundled without network, checked the same way.
**Manifests of your own add to the built-in list** (owner decision, 1 Jan 2027):
`[bundle] manifests = ["FILE", …]` (or `--manifest FILE`, repeatable; same format as
[crates/filia-models/models.toml](../crates/filia-models/models.toml)) come after the built-in
entries; `[bundle] builtin = false` (or `--no-builtin`) leaves the built-in list out, as the old
single `manifest` key did (which is now read as a one-element `manifests`; `config check` says
so). Every entry records its **origin**: `builtin`, or the manifest file with its SHA-256. The
same id twice with the same content is one entry; with other content it is an error naming both
origins; a `file:` path is relative to the manifest that lists it. `bundle prepare` writes the
entries of your own that it bundles into `manifest-extra.toml` inside the bundle (covered by
`SHA256SUMS`, with the FILia version), so **`bundle install` needs no manifest**: built-in
entries are checked against the list compiled into it, the others against that verified
`manifest-extra.toml`, whose licences it shows with their origin and asks you to confirm
(`--accept-extra` for scripts). With `[bundle] manifests` (or `--manifest`) on the machine that
scans, the bundle's own entries must match them (strict). The installed list (`installed.toml`)
keeps each origin; a later bundle adds to it, `filia bundle clean --models [IDS]` removes
entries; `filia bundle list` and `bundle check` show the origin. Models live in `models` in
FILia's data folder, or `--models DIR` / `$FILIA_MODELS`. Use a release build for real bundles
(`cargo build --release`): a debug build hashes a bundle of several GiB far more slowly (the
hashing crates are optimised in debug builds too, but the rest is not).

The bundle is one tar, `filia-bundle-V.tar`, with one hash list (`SHA256SUMS`) over its parts
(the models, `filia-sandbox-vm-V.tar`, `filia-sandbox-android-V.tar`, `android-samples.tar`); `prepare` prints the
SHA-256 of the whole file and writes it to `filia-bundle-V.tar.sha256`, `install` prints it again
to compare. `install` checks every part before it installs anything: an unknown or unlisted
member, a missing part or a wrong hash stops it with nothing installed.

**One file to carry: `--kit`.** `filia bundle prepare --kit` (Linux) writes `filia-kit-V.tar`
instead: the bundle, the `filia` that made it, the setup (without this machine's folders), a run
script and a README. On the machine that scans, as the user who will scan:

```sh
sha256sum filia-kit-V.tar            # the same hash as prepare printed (.sha256 file)
tar -xf filia-kit-V.tar && cd filia-kit-V
./run.sh                             # checks the files and the machine; shows what it would change and
                                     # asks before it uses sudo; installs the bundle (once)
./run.sh /path/to/files              # scans; results in results/
./run.sh --view                      # the newest result in the browser
```

With Android the bundle also carries the benign **sample files the phone's baselines are learned
from** (`--android-samples DIR`, default `~/.local/share/filia/android-samples`). They are copied as
they are: put no private files there. `install` adds the missing ones to that folder on the other
machine and never replaces one. The baselines themselves do not travel: they belong to a snapshot
that only restores on the QEMU and CPU that took it, so each machine learns its own once.
An older FILia refuses a bundle with this part; the kit brings the matching one.

Installed YARA rule sets (role `yara-rules`, `.yar` files or a ZIP of them) are run by the
built-in [yara-x](https://github.com/VirusTotal/yara-x) engine on every inspected file and every
file inside it; a match is finding FM-080. Without installed rule sets nothing changes. The scan
setting is `[inspect.yara]`: `enabled` (default `true`) and `rulesets` (installed ids to use;
`[]` = every installed one; a named set that is missing or changed stops the scan before it
starts). The engine is the cargo feature `yara` (on by default). The built-in manifest lists no
YARA rule set yet; use your own manifest (`[bundle] manifests`).

### Quick start: watermark detectors

The built-in manifest lists a first set of open watermark decoders (type `watermark-decoder`):
Adobe TrustMark (four ONNX decoders, MIT), invisible-watermark (the DWT-DCT marks of Stable
Diffusion 1.x, 2.x and SDXL, MIT), Meta Video Seal 1.0 (MIT) and the Stable Signature extractor
(CC-BY-NC-4.0, class `non-commercial`). They run only inside the sandbox VM (`watermark` tool,
Linux analysis host), never on the host:

```sh
filia bundle prepare --skip-sandbox --types watermark-decoder --out DIR   # online; asks for each licence
filia bundle install DIR/filia-bundle-V.tar                    # on the analysis host, offline
crates/filia-sandbox/vm/run-one.sh photo.jpg watermark jpg     # one JSON line per detector
```

(With `[sandbox] watermark = "onnx"` or `"full"` and the VM sandbox on, `bundle prepare` adds the
decoders by itself, together with the Linux sub-bundle that carries the runtime.)

A detected watermark is neutral information while only its presence is known; a decoded payload
is shown with its bits and rated by what it reveals. Details, the image build and the results on
marked and unmarked test images: [SANDBOX.md](SANDBOX.md#quick-start-watermark-detectors).

### Test the M6 steganalysis model on your photos (opt-in, experimental)

FILia's own JPEG steganalysis model (M6, from filia-detect-train) is not in the built-in manifest:
you bundle the exported `model.onnx` as a **local entry** (`url = "file:model.onnx"`, relative to
the manifest; no network needed, SHA-256 and size checked, licence accepted as for any entry) with
the template in [models/m6/](../models/m6/), and run it in the sandbox VM only when you ask for it:

```sh
cp -r models/m6 ~/m6 && cp /path/to/model.onnx ~/m6/        # the template and your model
filia bundle fill ~/m6/manifest.toml                         # fills in sha256 and bytes
filia bundle prepare --skip-sandbox --manifest ~/m6/manifest.toml --types steganalysis --out m6
filia bundle install m6/filia-bundle-V.tar     # analysis host, offline: the entry travels in the bundle
VERSION=<v> CPUS=2 UIDSLOT=2000 "$(filia bundle scripts)/vm/stego-batch.sh" ~/Pictures/test /tmp/m6-out
sort -t, -k12 -g -r /tmp/m6-out/summary.csv | head            # already sorted: highest S_local first
```

Per photo: S_spread (mean tile logit), S_local (mean of the 3 best non-overlapping tiles), a method
guess (J-UNIWARD, UERD, nsF5), a payload bin, a heatmap and the CPU time; `report.html` shows the
heatmaps over the photos. **Raw, uncalibrated scores**: a high one means statistical traces typical
of steganography, never a found message; expect false alarms on recompressed photos. Details,
image build and caveats: [PIXEL-STAGE.md](PIXEL-STAGE.md#test-the-m6-model-on-your-photos-steganalysis-opt-in).

Files are inspected in parallel: `performance.threads` (default: number of CPUs), and
`performance.split_rules = true` also spreads the rules of one file over the threads, for
folders where a few large files take most of the time. Every setting finds the same, in the
same order. `filia dev bench PATHS [--rounds 3]` times each setting on your files, checks that all
agree, and prints the recommended `[performance]` keys.

## Sandbox (phase 5, optional, after the static scan)

The static checks never run the files. The sandbox (`filia-sandbox`, [SANDBOX.md](SANDBOX.md))
opens files with the real programs (unzip, 7-Zip, bsdtar, unrar, poppler; ffmpeg, ImageMagick,
ExifTool, djpeg, headless browsers for photos, videos, audio and PDFs) and reports what opening
them tried to change, start or connect to: files changed outside the target folder or in the
home folder, links out of it, programs started, network use, crashes, kernel faults (findings
FM-100 … FM-114, rule set `filia-sandbox`). In a scan it is phase 5, after the static scan, on a
selection of the files. Linux only: on macOS and Windows FILia finds duplicates and runs the
static checks, and the sandbox says it needs Linux.

Two back ends, `[sandbox] engine`:

* **`"vm"` (the analysis host; the `analysis` profile's choice):** a fresh, single-use KVM VM per
  program run, QEMU jailed (a uid of its own, systemd scope, bubblewrap, seccomp), an eBPF sensor
  in the guest, the network always on but only into a sink VM, the scratch disk read back from
  outside, and a baseline per program and file type, so only what harmless files never cause
  becomes a finding; with `guests = ["linux", "android"]` also a stock Android phone. No
  container engine, **no Docker** on the analysis host. The scripts that drive the VMs are built
  into `filia`; the guest images are sub-bundles you build online and install offline.
* **`"auto"`, `"podman"`, `"docker"`:** a throw-away container per program run without network,
  with Kata Containers (a VM per run) or gVisor if installed (`runtime`, `allow_shared_kernel`,
  `memory`, `disk`).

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
file. Identical copies and hardlinks are opened once. `engine`, `guests`, `tools`, `timeout`,
`parallel` (and for containers `runtime`, `allow_shared_kernel`, `memory`, `disk`) set up the runs.

**Analyses in the VM** (engine `"vm"`; owner, 26 Dec 2026: the setup decides what a scan runs):
`[sandbox] analyses = ["watermark", "steganalysis", "audio"]`, or `["auto"]` (the `analysis`
profile) for every one the installed image and models can run. Each runs in its own fresh VM on
the selected files it reads, besides the programs:

| Analysis | On | Needs | Finding |
|---|---|---|---|
| `watermark` | photos, videos | `watermark = "onnx"` or `"full"`, installed watermark decoders | FM-115 (info): scheme, rating and payload bits of a mark whose check passed |
| `steganalysis` | JPEGs | the watermark runtime, an installed steganalysis model (FILia's own M6 as a local entry: `[bundle] manifests`) | FM-116, at most low, "experimental, uncalibrated"; S_spread, S_local, method guess and heatmap kept in the result |
| `audio` | WAV, AIFF, MP3, FLAC, Ogg, Opus, M4A, AAC, and **every audio stream of a video** (MP4/MOV/3GP, MKV/WebM, AVI, MPEG-TS, FLV, WMV, Ogg video), each taken out with ffmpeg in the VM | an image bundled since 26 Dec 2026 (the analyser is built into it) | FM-117 (DeepSound payload: medium; LSB: low, not on lossy codecs; echo: info), FM-118 (beacons: low, infrasound: info; privacy); for a video the finding names the stream (index, codec, language) |

`filia bundle prepare` puts in what they need, `filia bundle check` says which can run; one named
in the setup that cannot run is a warning in the scan, `"auto"` just leaves it out. The reports
come back through the parser jail (`wm-report.py`, `stego-report.py`, `audio-report.py`) and are
checked again in Rust before they become findings. The audio analysis' **spectrogram** of each
file or stream leaves the VM only as raw levels (numbers, never an image file); the host draws the
PNG and the `.filia` result keeps it inside (its `artifacts` table; a JSON result: next to it,
`r.json.d/`). `filia serve` and `filia export --html` show each one in the sandbox panel and beside
FM-117/FM-118: labelled with the stream, time left to right, 0 Hz up to the Nyquist frequency,
the 17.5–22 kHz beacon band marked.

**The phone, in the background** (engine `"vm"`, `guests = ["linux", "android"]`; owner, 2 Jan
2027: "on every file, on by default, running in the background; the other results shall be
already available"). `filia config init` selects the phone in the `analysis` profile when an
Android sub-bundle is installed. The phone then opens **every file in scope of a type it opens**
(photos, videos, audio, PDFs, zips; not only the files `select` picked for the rest), one at a
time, about 35 s per file:

1. `filia scan` runs the static checks, the Linux VMs and the analyses (within `max_time`),
   **writes the result, prints the summary and ends**; its exit status (`--fail-on`) covers the
   findings known then. The page of `filia serve RESULT` shows everything already.
2. The phone goes on in the background (a `filia` worker in a process group of its own, holding
   the result's lock, output in `RESULT.android.log`). It opens the files with findings first
   (most severe first), then by type (PDFs and zips, videos, the rarer image formats, JPEG and
   PNG, audio), and **adds each file's findings to the result** as it finishes (one SQLite
   transaction per file). The sandbox panel of the page shows "Android: N of M files done" and
   each file's state (pending, done) and refreshes itself.

```sh
filia scan --status r.filia    # Android: 12 of 28 files done, running; 3 findings from the phone
filia scan --wait r.filia --fail-on high   # wait for it; then the exit status over every finding
filia scan --stop r.filia      # stop it: the file being opened stays pending ("paused")
filia scan --resume r.filia    # go on where it stopped (in the foreground)
filia scan ~/Downloads --wait-android      # all in one: result first, then the phone, then the exit status
```

`[sandbox] android_max_time` is the phone's own time budget (default `0`, no limit); `max_time`
covers only the rest. Files the phone did not reach stay **pending**: `--resume`, or the next
`--rescan`/`--update`, goes on with them, and takes over what the phone already opened for files
that did not change (same path and unchanged, moved, or the same checksum). `--wait` and
`--resume` end with exit status 1 if the phase is still unfinished. A JSON result (`-o r.json`,
`-o -`) is written once, so there the phone runs before it is written. A scan into a result whose
phone phase still runs is refused (`--stop` or `--wait` first). The worker ends with its VM if it
is killed (the VMs get TERM, `setpriv --pdeathsig`); if the machine or your session ends
(`loginctl enable-linger` keeps user processes after logout), `--status` says "paused" and
`--resume` goes on. When the phone is selected but cannot run (not installed, not activated),
each of its files gets an FM-108 finding, as before.

Once per analysis host (engine `"vm"`; [ANALYSIS-HOST.md](ANALYSIS-HOST.md) has the
prerequisites and every step):

```sh
# online machine, in a clone of FILia, with the same filia.toml (Docker or Podman there);
# with --kit: one file with everything, then only ./run.sh on the analysis host (above)
filia bundle prepare --source . --out ~/bundles       # filia-bundle-V.tar: the sub-bundles of the selection (+ models)
# analysis host, offline
sudo "$(filia bundle scripts)/vm/setup-analysis-host.sh" --role analysis   # dry run; then --apply
filia bundle install filia-bundle-V.tar               # checked, read-only; Linux baseline learned,
                                                      # Android activated and its baselines learned
filia bundle check                                    # host, bundles, baselines, sink: phase 5 ready?
```

**One machine for everything** (experimenting with harmless or public test files on a spare
machine or a VM with nested KVM; **real malware only on a dedicated bare-metal host**,
[ANALYSIS-HOST.md section 1.1](ANALYSIS-HOST.md#11-the-machine)). About 30 GB of disk, 8 GB RAM,
Docker for the guest images (about 10 minutes):

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git && cd FILia
cargo build --release && sudo install -m755 target/release/filia /usr/local/bin/   # Rust + gcc
sudo "$(filia bundle scripts)/vm/setup-analysis-host.sh" --role both --user "$USER"   # dry run: read it, then add --apply; log in anew
filia config init --yes                       # ./filia.toml: the analysis profile, [sandbox] engine = "vm"
filia bundle prepare --source . --out ~/bundles   # online: the guest images (Docker) and what else the setup selects
filia bundle install ~/bundles/filia-bundle-0.2.0.tar   # checked, read-only; learns the baseline (15–30 min)
filia bundle check                            # host, image, baseline: "Phase 5: ready"
filia scan some.zip                           # one file: every engine, the VM sandbox included
filia scan ~/Downloads                        # a folder: the static checks, then phase 5
```

(Run the `filia` commands in the folder with that `filia.toml`, or pass `-c` to it.)

Sub-bundles built before go in with `bundle prepare --sub-bundles DIR` (no rebuild), and
`--skip-sandbox` leaves them out (e.g. a bundle with new models only);
`bundle install --no-baseline` leaves the baseline for later. Android's templates and snapshot
live in a RAM folder that is gone after a reboot: the first scan that needs the phone activates
it again by itself (the same script and checks as `install-android.sh --activate`, said on
stderr). The snapshot is also kept on disk (about 2.6 GB next to the image), so this takes about
a minute and the phone's baselines stay valid; only another image, QEMU or CPU, or a snapshot that
no longer restores, needs a new one and about 45 minutes of learning. `filia bundle check` shows
the state of both. With containers: `filia bundle check`
(engine, runtimes, image) and `filia bundle prepare` (builds the image on this machine; the only
step that needs the network). If the sandbox cannot run during a scan (no
sub-bundle, no engine, no image, no VM runtime), the static result is still written, it says that
the dynamic check did not run and why (the **Sandbox (phase 5)** card, `sandbox` in the JSON
report), and the exit status is 1.

```sh
filia scan suspicious.zip --fail-on high    # one file with the setup's [sandbox] (enabled = true)
filia scan --update scan.filia -o new.filia # an earlier result again, now with the sandbox of the setup
```

## Watching a scan in the browser: `scan --serve`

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

## Configuration file

```sh
filia config init                       # asks 4 questions, writes a short ./filia.toml
filia config init ~/Pictures -o photos.toml          # no questions; --preset analysis|duplicates|static|thorough
filia config init --full -o all.toml    # every key, commented, with its default
filia config check photos.toml          # every check that is possible without scanning
filia config show photos.toml           # the effective configuration, and where it comes from
filia scan -c photos.toml               # run it
filia scan                              # uses ./filia.toml when there is one
```

The file is TOML ([filia.example.toml](filia.example.toml) is what `filia config
init --full` writes). It starts with `version = 1`; every other key is optional. The profiles
(`--preset`) define the layers `filia scan` runs, through `[inspect]` and `[sandbox]`:
`analysis` (the suggestion, see above) reads every file identified by content, unpacks archives
and runs the sandbox on what is in scope; `static` is FILia without a file: the checks of photos,
videos, audio, PDFs and archives without unpacking archives (called `inspect` before 26 Dec
2026; the old name still works); `thorough` checks every file and unpacks archives;
`duplicates` writes only checksums and duplicates. `filia config check` warns about a file
without `inspect.enabled`: before 26 Dec 2026 that meant duplicates only, now it means the static
checks.

| Table | Keys (default) |
|---|---|
| `[scan]` | `paths` (`[]`), `exclude` (`[]`), `exclude_from` (`[]`), `ignore_files` (`true`), `follow_symlinks` (`false`), `min_size` (`0`), `prefix_size` (`"50KiB"`) |
| `[output]` | `file` (`"filia-report.filia"`), `keep` (`1`, for `--rescan`), `json_pretty` (`false`) |
| `[inspect]` | `enabled` (`true`; `false`: checksums and duplicates only), `scope` (`"media"`, `"content"` or `"all"`), `rules` (`[]`), `models` / `models_manifest` (unset: the installed models), `time_limit` (`"5m"`; `0` = none), `open_archives` (`false`), `temp_limit` (`"64GiB"`: temporary disk space per file while unpacking; `0` = none) |
| `[inspect.yara]` | YARA rule sets installed with [`filia bundle install`](#third-party-models-and-yara-rule-sets-optional): `enabled` (`true`), `rulesets` (`[]` = every installed one) |
| `[sandbox]` | phase 5, see [below](#sandbox-phase-5-optional-after-the-static-scan): `enabled` (`false`), `select` (`"suspicious"`, `"containers"`, `"in-scope"` or `"all"`), `min_severity` (`"medium"`), `also_rules` (`[]`), `also_signals` (archives and incomplete checks), `max_time` (`0` = no limit), `engine` (`"auto"`; `"vm"` for the VM sandbox), `runtime` (`"auto"`), `allow_shared_kernel` (`false`), `memory` (`"2g"`), `disk` (`"20GiB"`), `tools` (`[]`), `timeout` (`"5m"`), `parallel` (`0`), `guests` (`["linux"]`), `watermark` (`"off"`), `vm_version` (`""`: the newest installed), `vm_scripts` (`""`: built in), `android_quiet` (`"standard"`; `"short"`: each phase of the phone analysis ends after 0.75 s without reads instead of 2 s) |
| `[serve]` | the live page of `scan --serve`: `enabled` (`false`), `bind` (`"127.0.0.1"`, loopback only), `port` (`0` = any free port), `open` (`true`: open the browser); the single-file check: `check_dir` (`""` = `filia-check` in the system's temporary folder), `check_keep` (`false`), `check_reserve` (`"1GiB"`) |
| `[performance]` | `threads` (`0` = number of CPUs), `split_rules` (`false`), `sandbox_warmup` (`true`: each Linux VM run restored from a snapshot taken at the batch's start), `sandbox_warmup_every` (`0`: one warm-up per batch), `sandbox_phone_snapshot` (`"new"`: a new phone snapshot at every activation; `"kept"`), `sandbox_phones` (`0`: as RAM and CPUs allow, at most 3) |
| `[bundle]` | what `filia bundle prepare` adds besides what `[inspect]` and `[sandbox]` select: `models` (`[]`, manifest ids), `manifest` (`""`: the one built into FILia); not part of the result hash |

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

## Rescan after changes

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
Details: [architecture, section 6.1](ARCHITECTURE.md#61-rescan-after-changes-on-disk--m4).

## Recurring scans

FILia has no scheduler of its own: the operating system's scheduler runs
`filia scan -c FILE --rescan`, and `filia serve FILE.filia` shows the latest result (it opens
the new file by itself after each rescan).

* **systemd** (Linux; the units are in [packaging/systemd](../packaging/systemd) and in the Arch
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

Details: [section 6.3](ARCHITECTURE.md#63-recurring-scans).

## Excluding files and folders

```toml
[scan]
exclude = ["node_modules", "*.tmp", "Photos/cache"]
exclude_from = ["my-excludes.txt"]
```

or for one run: `filia scan ~/ --set 'scan.exclude=["node_modules", "*.tmp"]'`.
A pattern without `/` matches a name at any depth; with `/` it matches a path relative to
the scan root (`**` spans folders). Excluded folders are not entered. A `.filiaignore` file
at the top of a scan root is applied automatically (`scan.ignore_files = false` to skip it).
Details: [section 6.2](ARCHITECTURE.md#62-excluding-files-and-folders--m4).

## Duplicate files and folders

A side function, on by default (without a configuration file `filia scan` does only this):

* FILia hashes the first 50 KiB of every file with MD5. Files whose prefixes match are
  compared completely, regardless of size.
* Every duplicate is marked as a **full** match (identical) or a **partial** match.
  A partial match is further classified, by full comparison, as a **truncated copy**
  (an exact beginning of a longer file, such as an interrupted download or an older
  log) or a **diverged** version (edited after the prefix).
* For folders that share files, FILia suggests which folder holds the better,
  more complete set, and says why.

```sh
filia scan ~/Pictures /mnt/backup -o photos.filia   # duplicates (read-only)
filia serve photos.filia                            # the result in the browser
```

The web page (dark or light, "neon" look) shows the overview, the duplicate groups and
**Sets**: a folder and every folder that shares files with it as scrollable tile maps,
with the suggestion which folder to keep. Selecting a file lights up all of its copies
(also when a file exists 50 times); a duplicate group opens in the same tile view. For
files that are only partly identical, block tiles show where the versions differ and a
folded hex dump shows the bytes (with `filia serve`).

`filia serve` listens on `127.0.0.1` on a random port and prints a one-time login URL;
`--port`, `--bind` and `--no-open` change that. The page and the export are read-only.

## Experimental extras

Help us test them; reports of either outcome are welcome.

* **Android guest**: a stock Android phone opens each file too. Needs an x86-64-v3 CPU (Intel
  Haswell, AMD Zen or newer), 32 GB RAM, `setup-analysis-host.sh --android` and
  `--set 'sandbox.guests=["linux","android"]'`; it has run end to end through `filia` on one nested test host (23 Dec 2026).
  Reports of either outcome are very welcome.
* **Models and watermark decoders**: third-party detectors you fetch yourself with
  `filia bundle prepare` and install offline with `filia bundle install`
  ([above](#third-party-models-and-yara-rule-sets-optional),
  [watermark quick start](SANDBOX.md#quick-start-watermark-detectors)); FILia's own M6 JPEG
  steganalysis model can be tried opt-in in the sandbox VM
  ([above](#test-the-m6-steganalysis-model-on-your-photos-opt-in-experimental)): raw,
  uncalibrated scores.
* **Audio sample analysis**: `cargo run --release -p filia-audio --bin filia-audio-analyze -- FILE
  --png spec.png` prints LSB statistics, beacons, infrasound, echo and DeepSound facts as JSON
  (prototype; it decodes the file, so use harmless files or a machine you do not mind until it is
  in the sandbox image, [ANOMALY-SCANNING.md](ANOMALY-SCANNING.md#10-audio-static-checks-02)).
