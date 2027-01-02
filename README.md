# FILia

**Find what's hidden in your photos, videos, audio, PDFs and archives — offline, nothing leaves
your machine.**

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/findings-dark.webp">
    <img src="docs/images/findings.webp" width="880" alt="FILia's findings page after a scan of a sample folder: high, medium and low findings such as a ZIP archive hidden after the end of cat.jpg, a script that runs when statement.pdf opens, a program named invoice.pdf.exe, and text where the sound of a WAV file should be. Each row names the file, the rule and what was found.">
  </picture>
  <br><sub>All screenshots: a real scan of a small sample folder made by FILia's own test generators
  (<a href="docs/BUILDING.md#readme-screenshots">how to remake them</a>).</sub>
</p>

You point FILia at a folder. It looks at every file, tells you in plain words what does not
belong there, and shows you the bytes behind each finding. It never changes, moves or deletes
your files, and a scan never touches the network.

## Why people use it

- 🔍 **It looks inside, not just at the name.** A photo with an archive glued to its end, a PDF
  that runs a script, a song whose samples are really text: FILia reads the structure of each
  file and says what it found, and why it matters.
- 🔒 **Private by design.** One program, no account, no upload, no cloud. It runs the same on a
  laptop with the Wi-Fi off.
- 🧪 **Honest results.** A check that could not look inside a file is a finding too, never silence.
  Every finding comes with an explanation you can read without being a forensics expert.
- 🗂️ **Duplicates as a bonus.** The same scan finds identical files and folders, so you can tidy
  up while you are at it.

## See it in action

<table>
  <tr>
    <td width="50%"><img src="docs/images/scan-live.webp" alt="The live page of filia scan --serve while it runs: step 3 of 5, comparing two large identical disk images, with a progress bar, throughput, ETA and the count of files found."></td>
    <td width="50%"><img src="docs/images/scan-overview.webp" alt="The scan overview when the scan is done: files and bytes scanned, findings by severity, identical groups and the space they take."></td>
  </tr>
  <tr>
    <td><b>Watch a scan live.</b> <code>filia scan FOLDER --serve</code> opens a page that shows every step as it runs.</td>
    <td><b>Get the overview.</b> When it's done, the same page becomes the result: findings by severity, duplicates, what was checked.</td>
  </tr>
  <tr>
    <td><img src="docs/images/finding-explained.webp" alt="One finding opened: data after the end of the JPEG cat.jpg, with the rule's explanation and a hex view of the file where the JPEG ends (FF D9) and the ZIP archive starts (PK signature, the name secret-notes.txt)."></td>
    <td><img src="docs/images/check-file.webp" alt="The single-file check in the web page: cat.jpg through every engine, one row each. The structure and archive checks report findings; YARA, models and the sandbox show as not installed or not available on this machine, never as clean."></td>
  </tr>
  <tr>
    <td><b>Understand each finding.</b> Open it to see the explanation and the exact bytes.</td>
    <td><b>Check one file.</b> Drop a file on the page (or run <code>filia scan FILE</code>): one row per engine, like an online multi-scanner, but on your machine.</td>
  </tr>
</table>

<details>
<summary>More: the terminal, and a spectrogram from the analysis machine</summary>
<br>
<img src="docs/images/terminal-scan-file.webp" width="760" alt="A terminal running filia scan Downloads/cat.jpg: one line per engine with its result, then the three findings with their severity.">
<br><br>
<img src="docs/images/spectrogram.webp" width="880" alt="A low finding about a tracking signal in shop-jingle.wav (near-ultrasonic carriers in an FSK pattern), opened to show the spectrogram of the sound: short bright dashes high in the marked beacon band, 17.5 to 22 kHz.">
<p>The spectrogram comes from the audio analysis that the sandbox runs on a Linux analysis
machine. For this picture it ran on FILia's own generated beacon file.</p>
</details>

## Try it in 5 minutes

**Status: early, expect rough edges.**

- **Solid**, tested in CI on Linux and Windows: the name and structure checks, PDF and archive
  findings, YARA, duplicates, the result file and its web page.
- **New**, thresholds still provisional: the audio checks.
- **Prototype:** the VM sandbox (tested on one development host).
- **Experimental:** the Android guest (it opens every file in the background, after the rest of
  the scan has written its result: `filia scan --status RESULT`) and the analyses in the VM.

The [releases](https://github.com/bevisalabs/FILia/releases) have a single binary for Linux,
macOS and Windows (and an Arch package), but the latest one, v0.1.1, predates the commands below.
Until 0.2.0 is out, [build from source](docs/BUILDING.md#building): you need Rust and gcc, and
it takes a few minutes.

```sh
git clone --recurse-submodules https://github.com/bevisalabs/FILia.git && cd FILia
cargo build --release                    # one binary: target/release/filia
```

Then:

```sh
filia scan ~/Downloads/some-photo.jpg    # one file through every engine, one row each
filia scan ~/Pictures --serve            # a folder: every check, the result in your browser
filia index ~/Pictures                   # only checksums and duplicates (fast, no analysis)
```

Rule of thumb: checksums → `filia index`, analysis → `filia scan`, preparing and installing an
analysis machine → `filia bundle`. `filia config init` asks four questions and sets what a scan
checks. Every command, the configuration file, rescans, recurring scans, excludes and exports:
[docs/USAGE.md](docs/USAGE.md).

## What it finds

| What | For example | Where it runs |
|---|---|---|
| Disguised files | `invoice.pdf.exe`, right-to-left tricks, shell commands in file names, a script named `.jpg` | any OS |
| Broken or double files | data hidden after the end of an image or video, a file that is two formats at once, code in metadata | any OS |
| Hidden data in audio | text or noise where the sound should be, traces of known hiding tools, data between frames | any OS |
| Active PDFs | scripts, actions that start programs, attached files | any OS |
| Archives | every archive is reported; optionally unpacked and everything inside checked | any OS |
| Your own YARA rules | rule sets you install yourself | any OS |
| What opening does | files changed, programs started, network use, crashes, when real programs (unzip, 7-Zip, ffmpeg, ImageMagick, PDF viewers, …) open the file in a single-use VM | Linux analysis machine |
| Extras (experimental) | a stock Android phone opening the file, invisible watermarks, tracking tones, hidden data in JPEGs and audio samples | Linux analysis machine |

The checks on any OS never decode pixels or sound; whatever needs a real decoder runs in the
sandbox. The layers in detail, rule counts and what FILia does not see yet:
[docs/DETECTION.md](docs/DETECTION.md).

## Set up an analysis machine

For the deepest look, FILia opens suspicious files in a throw-away VM and watches what happens.
That needs Linux with KVM: a spare machine, or a VM with nested KVM for harmless test files.
**Real malware only on a dedicated bare-metal host.** Plan for about 30 GB of disk and 8 GB of
RAM. An online machine with Docker builds an installation bundle (`filia bundle prepare`); the
analysis machine installs it and can stay offline (`filia bundle install`, then `filia bundle
check`). With `--kit` that is one file to carry, with a run script in it: unpack, `./run.sh`.

Step by step: [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md); the sandbox itself:
[docs/SANDBOX.md](docs/SANDBOX.md); trying it all on one machine:
[docs/USAGE.md](docs/USAGE.md#sandbox-phase-5-optional-after-the-static-scan).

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
samples or scan data: [docs/CONTRIBUTING-DATA.md](docs/CONTRIBUTING-DATA.md). A security problem
in FILia itself (a sandbox escape, a way to make a scan write or reach the network): report it
privately, see [SECURITY.md](SECURITY.md).

## Documentation

| | |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | every command, the configuration, rescans, excludes, duplicates, the web page, exports, models and YARA |
| [docs/DETECTION.md](docs/DETECTION.md) | the layers in detail, and what FILia does not see yet |
| [docs/ANALYSIS-HOST.md](docs/ANALYSIS-HOST.md), [docs/SANDBOX.md](docs/SANDBOX.md) | the analysis machine and the VM sandbox |
| [docs/ANOMALY-SCANNING.md](docs/ANOMALY-SCANNING.md), [docs/RULES.md](docs/RULES.md) | the static checks, the rule format |
| [docs/PIXEL-STAGE.md](docs/PIXEL-STAGE.md), [docs/PLATFORM-MARKERS.md](docs/PLATFORM-MARKERS.md) | watermarks and decoded media; what platforms and apps leave in files |
| [docs/BUILDING.md](docs/BUILDING.md), [TESTING.md](TESTING.md) | building, the UI, tests, releases and these screenshots; every test |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ROADMAP.md](docs/ROADMAP.md), [docs/research/](docs/research/) | the design and key decisions, open points, background |
| [AGENTS.md](AGENTS.md) | rules for AI agents working on FILia |

Sister repositories: [FILia-detect](https://github.com/bevisalabs/FILia-detect) (the detection
rules, built into FILia) and [filia-detect-train](https://github.com/bevisalabs/filia-detect-train)
(models and evaluation).

## Licence

AGPL-3.0-or-later ([LICENSE](LICENSE)); until 17 Dec 2026 FILia was MIT OR Apache-2.0. Code
contributions are accepted under the [contributor licence agreement](CLA.md) (a draft that still
needs legal review), because the owner plans to offer FILia under other terms as well, for
example for a hosted service; see [CONTRIBUTING.md](CONTRIBUTING.md). Third-party components keep
their own licences; the ones that matter for a hosted or paid service are listed in
[docs/HOSTED-SERVICE-LICENCES.md](docs/HOSTED-SERVICE-LICENCES.md).
