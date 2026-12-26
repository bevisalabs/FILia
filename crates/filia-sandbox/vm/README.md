# FILia sandbox VMs (prototype)

Single-use KVM guests for `filia sandbox`, driven directly (no Docker, no Kata at run time).
Setup, procedure, measurements and open points: [docs/ANALYSIS-HOST.md](../../../docs/ANALYSIS-HOST.md).

| File | Where | What |
|---|---|---|
| `bundle-image.sh` | bundle host (online) | builds the sample and sink images from Arch Linux packages (pinned archive date) into one bundle tar |
| `install-image.sh` | analysis host (offline) | checks and installs a bundle |
| `setup-analysis-host.sh` | either (root) | installs packages and sets up the user, /dev/kvm, modules, sysctl, firewall; dry run unless `--apply` |
| `host-check.sh` | analysis host | checks KVM, tools and host hardening |
| `seccomp-deny.py` | analysis host | writes the extra seccomp filter for QEMU, the helpers and the parser jail |
| `jail-selftest.sh` | analysis host | proves in half a second that the filter denies what it says (28 calls) and that a jailed program still works |
| `run-one.sh` | analysis host | opens one file with one program in a fresh, jailed VM |
| `net-report.sh` | analysis host | summarises a network run: both captures, the sink's logs, scans |
| `trace-report.sh` | analysis host | summarises the eBPF sensor's events (`filia-sensor`), checks its integrity |
| `scratch-report.sh` | analysis host | lists every write of the run from the scratch disk (debugfs, jailed, no mount) |
| `baseline.sh` | analysis host | records what each program always does on harmless files |
| `sink-pool.sh` | analysis host | the shared sink: start, stop, status, maintain (recycling), send |
| `pcap-slice.py` | analysis host | cuts one run's time window out of the shared sink's capture |
| `vmlib.sh` | analysis host | the jail and launch of one VM, shared by run-one.sh and sink-pool.sh |
| `jail.sh` | analysis host | the parser jail (`parse_jail`) for every host program that reads run or sink data; the reports re-run themselves in it |
| `scheduler.py` | analysis host | prototype: runs many files' jobs within CPU, RAM, sink and disk budgets, cheap jobs and small files first, live status |
| `Dockerfile`, `mkinitcpio-filia.conf`, `init` | (in the image) | the guest recipe (with a build stage for the eBPF sensor, `../../filia-sensor`), its initramfs and its PID 1; the program scripts come from `../src/image/` |
| `Dockerfile.sink`, `sink`, `catchall.py` | (in the sink image) | the sink VM of network runs: one namespace per slot, answers every name, address and port, logs it |
| `netprobe`, `fsprobe` | (in the image) | **test programs** that behave like a sample phoning home and scanning, or changing files |
| `mkbenign` | (in the image) | makes the harmless files of the baseline |
| `wm-detect`, `wm-requirements.txt` | (in the image) | tool `watermark`: runs the installed watermark decoders (`filia models`, read-only models disk) on the input, one JSON line each; its Python runtime pinned by version and SHA-256 (quick start, docs/SANDBOX.md) |
| `wm-report.py` | analysis host | summarises the detectors' lines of a `watermark` run, in the parser jail |
| `stego-detect` | (in the image) | tool `steganalysis` (opt-in): FILia's own M6 JPEG model on every 256-px tile (grid + shifted passes), one JSON line per model with S_spread, S_local, method, payload bin, heatmap (docs/PIXEL-STAGE.md) |
| `stego-report.py` | analysis host | checks and summarises a `steganalysis` run's lines (text heatmap), in the parser jail |
| `stego-batch.sh`, `stego-summary.py` | analysis host | every JPEG below a folder, one VM each; `summary.csv`/`.json` sorted by S_local, `report.html` with heatmaps |
