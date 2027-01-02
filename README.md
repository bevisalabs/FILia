# FILia

**Finds malicious and hidden content in photos, videos, audio, PDFs and archives, offline.**

FILia checks every file in layers: its name, its structure, and, on a Linux analysis machine,
what happens when real programs open it in a throw-away virtual machine. Each finding comes
with an explanation. FILia only identifies: it never modifies, moves or deletes your files, and
a scan never touches the network. Nothing leaves your machine.

It is for anyone who has files they cannot fully trust (downloads, attachments, a collection
of photos and videos from many sources) and wants to know what is inside, on a normal desktop
or on a dedicated analysis machine. As a side job it also finds duplicate files and folders.

## What it finds

| What | Examples | Where it runs |
|---|---|---|
| Disguised files | `invoice.pdf.exe`, right-to-left tricks, shell commands in file names, a script named `.jpg` | any OS |
| Broken or double files | data hidden after the end of an image or video, a file that is two formats at once, broken length fields, code in metadata | any OS |
| Hidden data in audio | text or noise where the sound should be, traces of known hiding tools, data between frames | any OS |
| Active PDFs | JavaScript, actions that start programs, attached files | any OS |
| Archives | every archive is reported; optionally unpacked and everything inside checked | any OS |
| Your own YARA rules | rule sets you install yourself | any OS |
| What opening does | files changed, programs started, network use, crashes, when real programs (unzip, 7-Zip, ffmpeg, ImageMagick, PDF viewers, …) open the file in a single-use VM | Linux analysis machine (KVM) |
| Extras (experimental) | a stock Android phone opening the file, invisible watermarks, JPEG steganography, hidden data in audio samples | Linux analysis machine |

The checks on any OS never decode pixels or sound; whatever needs a real decoder runs in the
sandbox. `filia scan FILE` shows one row per engine, a bit like an online multi-scanner, but
entirely on your machine. Details, rule counts and the blind spots: [docs/DETECTION.md](docs/DETECTION.md).

## Try it in 5 minutes

**Status: early and experimental, expect rough edges.** Solid and tested in CI on Linux and
Windows: the name and structure checks, PDF and archive findings, YARA, the result file and its
web page. New, thresholds still provisional: the audio checks. Prototype: the VM sandbox (tested
on one development host). Experimental: the Android guest and the analyses in the VM.

Download the binary for Linux, macOS or Windows from the
[releases](https://github.com/bevisalabs/FILia/releases) (one file, no installation; an Arch
package is there too). The commands below are those of FILia 0.2; until 0.2.0 is released,
[build it from source](docs/BUILDING.md#building) (Rust and gcc, a few minutes).

```sh
filia scan ~/Downloads/some-photo.jpg    # one file through every engine, one row each
filia scan ~/Pictures --serve            # a folder: every check, the result in your browser
filia index ~/Pictures                   # only checksums and duplicates (fast, no analysis)
```

The rule of thumb: checksums → `filia index`, analysis → `filia scan`, preparing and installing
an analysis machine → `filia bundle`. What a scan checks is set once with `filia config init`
(four questions). Every command, the configuration file, rescans, recurring scans, excludes and
exports: [docs/USAGE.md](docs/USAGE.md).

## Set up an analysis machine

The sandbox needs Linux with KVM: a spare machine, or a VM with nested KVM for harmless test
files. **Real malware only on a dedicated bare-metal host**
([docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md#11-the-machine)). About 30 GB of disk and 8 GB
RAM; Docker on the online machine that builds the guest images. The analysis machine itself can
stay offline.

```sh
# online machine, in a clone of FILia
filia config init --yes                            # ./filia.toml: the analysis profile
filia bundle prepare --source . --out ~/bundles    # builds the installation bundle, prints its SHA-256

# copy filia-bundle-0.2.0.tar and filia.toml over, compare the SHA-256, then offline:
sudo "$(filia bundle scripts)/vm/setup-analysis-host.sh" --role analysis   # dry run; read it, then --apply
filia bundle install filia-bundle-0.2.0.tar        # checked, read-only; learns the baseline (15–30 min)
filia bundle check                                 # "Phase 5: ready"?
filia scan ~/Downloads                             # static checks, then the VM sandbox
```

Run the `filia` commands in the folder with the same `filia.toml`, or pass `-c FILE`. To try it
all on one machine, see the [sandbox section of docs/USAGE.md](docs/USAGE.md#sandbox-phase-5-optional-after-the-static-scan).
An Android guest (x86-64-v3 CPU, 32 GB RAM) is optional. Every step, the prerequisites and the hardening:
[docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md) and [docs/SANDBOX.md](docs/SANDBOX.md).

## Tell us what FILia misses

The most useful thing you can send us is what FILia got wrong or could not see: a hidden payload
it missed, a false alarm on an ordinary file, a file it could not open or explain, a platform or
app marker it does not know ([docs/PLATFORM-MARKERS.md](docs/PLATFORM-MARKERS.md),
[docs/PLATFORM-TESTS.md](docs/PLATFORM-TESTS.md)), or a setup that failed on your distribution.
Open an [issue](https://github.com/bevisalabs/FILia/issues/new/choose): there is a form for
each. Feedback needs no CLA (only code contributions do, [CONTRIBUTING.md](CONTRIBUTING.md)).

**Keep it safe:** never attach personal photos or real malware to a public issue. Send the
SHA-256, the finding ids and FILia's output instead (the terminal lines or an excerpt of
`filia export --json`; **reports contain file names and paths: redact them**), a public link to
a known sample, or a small file you made yourself that shows the same thing. Contributing real
samples or scan data: [docs/CONTRIBUTING-DATA.md](docs/CONTRIBUTING-DATA.md). A security
problem in FILia itself (a sandbox escape, a way to make a scan write or reach the network):
report it privately, see [SECURITY.md](SECURITY.md).

## Documentation

* [docs/USAGE.md](docs/USAGE.md): every command, the configuration file, rescans, recurring
  scans, excludes, duplicates, the web page and exports, models and YARA rule sets
* [docs/DETECTION.md](docs/DETECTION.md): the layers in detail, and what FILia does not see yet
* [docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md): the static checks;
  [docs/RULES.md](docs/RULES.md): the rule format
* [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md) and [docs/SANDBOX.md](docs/SANDBOX.md): the
  analysis machine and the VM sandbox
* [docs/PIXEL-STAGE.md](docs/PIXEL-STAGE.md): watermarks, steganalysis, decoded pixels and sound
* [docs/PLATFORM-MARKERS.md](docs/PLATFORM-MARKERS.md): what platforms and apps leave in files
* [docs/BUILDING.md](docs/BUILDING.md): building, the UI, tests and releases;
  [TESTING.md](TESTING.md): every test
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the design and key decisions;
  [docs/ROADMAP.md](docs/ROADMAP.md): the open points; [docs/research/](docs/research/): background
* [AGENTS.md](AGENTS.md): rules for AI agents working on FILia

Sister repositories: [FILia-detect](https://github.com/bevisalabs/FILia-detect) (the detection
rules, built into FILia) and [filia-detect-train](https://github.com/bevisalabs/filia-detect-train)
(models and evaluation).

## Licence

AGPL-3.0-or-later ([LICENSE](LICENSE)); until 17 Dec 2026 FILia was MIT OR Apache-2.0. The owner
plans to offer FILia under other terms as well (for example for a hosted service), so code
contributions are accepted under the [contributor licence agreement](CLA.md) (a draft that still
needs legal review), see [CONTRIBUTING.md](CONTRIBUTING.md). Third-party components keep their own
licences. A licence never stops us from testing or integrating a component
([AGENTS.md](AGENTS.md) rule 11); the ones that are a problem for a hosted or paid service (non-commercial or
unlicensed weights and data, GPL programs in the sandbox image, unRAR, codec patents, the
Android prebuilts) are listed in
[docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md).
