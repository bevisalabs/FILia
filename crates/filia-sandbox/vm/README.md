# FILia sandbox VMs (prototype)

Single-use KVM guests for `filia sandbox`, driven directly (no Docker, no Kata at run time).
Setup, procedure, measurements and open points: [docs/ANALYSIS-HOST.md](../../../docs/ANALYSIS-HOST.md).

| File | Where | What |
|---|---|---|
| `bundle-image.sh` | bundle host (online) | builds the guest image from Ubuntu packages into one bundle tar |
| `install-image.sh` | analysis host (offline) | checks and installs a bundle |
| `setup-analysis-host.sh` | either (root) | installs packages and sets up the user, /dev/kvm, modules, sysctl, firewall; dry run unless `--apply` |
| `host-check.sh` | analysis host | checks KVM, tools and host hardening |
| `seccomp-deny.py` | analysis host | writes the extra seccomp filter for QEMU |
| `run-one.sh` | analysis host | opens one file with one program in a fresh, jailed VM |
| `net-report.sh` | analysis host | summarises a network run: both captures, the sink's logs, scans |
| `Dockerfile`, `init` | (in the image) | the guest recipe and its PID 1; the program scripts come from `../src/image/` |
| `sink`, `catchall.py` | (in the image) | the sink VM of network runs: answers every name, address and port, logs it |
| `netprobe` | (in the image) | a **test program** that behaves like a sample phoning home and scanning |
