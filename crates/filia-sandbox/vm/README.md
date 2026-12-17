# FILia sandbox VMs (prototype)

Single-use KVM guests for `filia sandbox`, driven directly (no Docker, no Kata at run time).
Setup, procedure, measurements and open points: [docs/ANALYSIS-HOST.md](../../../docs/ANALYSIS-HOST.md).

| File | Where | What |
|---|---|---|
| `bundle-image.sh` | bundle host (online) | builds the guest image from Ubuntu packages into one bundle tar |
| `install-image.sh` | analysis host (offline) | checks and installs a bundle |
| `host-check.sh` | analysis host | checks KVM, tools and host hardening |
| `run-one.sh` | analysis host | opens one file with one program in a fresh, jailed VM |
| `Dockerfile`, `init` | (in the image) | the guest recipe and its PID 1; the program scripts come from `../src/image/` |
