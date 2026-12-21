#!/bin/bash
# The Android sub-bundle (ARCHITECTURE 0.2, "Sandbox bundles and the Android guest"): run by the
# researcher who selected Android ([sandbox] guests), on their own ONLINE machine. FILia ships
# this recipe, never the image. Result: an uncompressed tar the analysis host installs offline
# with install-android.sh.
#   bundle-android.sh [VERSION] [OUTDIR]       -> OUTDIR/filia-sandbox-android-VERSION.tar
# Steps, each checked (data in FILIA_ANDROID_WORK, default ~/.cache/filia-android; a step whose
# output is there already is redone, so the bundle always matches this recipe):
#   1. fetch.sh: the pinned Cuttlefish prebuilt (PREBUILT-MANIFEST), unless cf/ is unpacked;
#   2. prepare-image.sh: SHA-256 against PREBUILT-MANIFEST, encryption off, vbmeta;
#   3. helper/build-helper.sh: the helper app (dex, from open-source build tools);
#   4. spike.sh season: the phone variant booted once in Cuttlefish (runner container,
#      --network none), preconfigured, saved (modem on, Bluetooth off, keymint/gatekeeper in
#      the guest);
#   5. vb-prepare.sh: the own launcher's read-only templates;
#   6. the bundle: templates, the three Cuttlefish host programs the launcher runs (sensors and
#      modem simulator, vhost_device_vsock) with exactly the libraries they need, the instance
#      config and SIM profile, the helper, MANIFEST and SHA256SUMS.
# The snapshot is NOT in the bundle: it restores only into the QEMU and machine it was taken
# with, so install-android.sh takes it on the analysis host.
# Needs: an x86-64-v3 CPU and /dev/kvm (step 4 boots the phone), docker with the runner image
# filia-android-cf-runner:latest (runner/build-runner.sh), python3, qemu-img, bsdtar, curl.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
V=${1:-dev}; OUTDIR=${2:-.}
case $V in *[!A-Za-z0-9._-]*|'') echo "bad version: $V" >&2; exit 2 ;; esac
export FILIA_ANDROID_WORK="${FILIA_ANDROID_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/filia-android}"
K=$FILIA_ANDROID_WORK; mkdir -p "$K"
IMG=${IMG:-filia-android-cf-runner:latest}
log() { echo "[$(date +%T)] $*"; }

# preflight: everything the steps need, before an hour of work starts
"$HERE/cpu-check.sh"
[ -e /dev/kvm ] || { echo "no /dev/kvm: the season step boots the phone" >&2; exit 1; }
for c in docker python3 qemu-img bsdtar curl sha256sum readelf; do
  command -v "$c" >/dev/null || { echo "missing: $c" >&2; exit 1; }; done
docker image inspect "$IMG" >/dev/null 2>&1 || { echo "missing the runner image $IMG (runner/build-runner.sh)" >&2; exit 1; }

log "1/6 prebuilt"; [ -d "$K/cf/bin" ] || "$HERE/fetch.sh"
log "2/6 prepared image"; "$HERE/prepare-image.sh" | tail -3
log "3/6 helper"; "$HERE/helper/build-helper.sh" | tail -1
DEX="$HERE/tools/filia-helper.dex"; [ -s "$DEX" ] || { echo "helper not built" >&2; exit 1; }

log "4/6 season (phone variant, about 5 min)"
S="$K/seasoned/bundle-$V"; rm -rf "$S"
CF="$K/cf-filia" SEASON="$S" BT_OFF=1 LAUNCH_EXTRA="--userdata_format=ext4 --data_policy=always_create \
--blank_data_image_mb=4096 --enable_host_bluetooth=false \
--secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock" "$HERE/spike.sh" season >/dev/null
[ -s "$S/state.tar" ] || { echo "season failed: see the newest report in $K/results" >&2; exit 1; }

log "5/6 templates"
ST="$K/stage-$V"; rm -rf "$ST"; mkdir -p "$ST"
CF="$K/cf-filia" "$HERE/vb-prepare.sh" "$S" "$ST/vbfull" | tail -2

log "6/6 bundle"
B="$ST/b"; mkdir -p "$B/vb" "$B/cf-host/bin" "$B/cf-host/lib64" "$B/cf-host/etc" "$B/helper"
for f in os-seasoned.raw persistent-seasoned.raw sdcard.raw pflash.img bootloader.qemu SHA256SUMS; do
  cp --sparse=always "$ST/vbfull/$f" "$B/vb/$f"; done
# from the saved state only what the launcher reads: the instance config and the modem's files
for f in work/cuttlefish/assembly/cuttlefish_config.json work/cuttlefish/instances/cvd-1/iccprofile_for_sim0.xml \
         work/cuttlefish/instances/cvd-1/modem_nvram.json; do
  [ -f "$ST/vbfull/state/$f" ] || { echo "missing in the saved state: $f" >&2; exit 1; }
  mkdir -p "$B/vb/state/$(dirname "$f")"; cp "$ST/vbfull/state/$f" "$B/vb/state/$f"; done
# the host programs and the libraries they load (their NEEDED entries, followed recursively;
# readelf only, nothing of them is run here)
CFH="$K/cf-filia"
python3 -I - "$CFH" "$B/cf-host" sensors_simulator modem_simulator vhost_device_vsock <<'EOF'
import os, re, shutil, subprocess, sys
src, dst, progs = sys.argv[1], sys.argv[2], sys.argv[3:]
def needed(path):
    out = subprocess.run(["readelf", "-d", path], capture_output=True, text=True, check=True).stdout
    return re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", out)
todo = [os.path.join(src, "bin", p) for p in progs]; seen = set(); libs = set()
while todo:
    p = todo.pop()
    if p in seen: continue
    seen.add(p)
    for n in needed(p):
        q = os.path.join(src, "lib64", n)
        if os.path.isfile(q):            # else a system library (libc, libm, ...)
            libs.add(n); todo.append(q)
for p in progs: shutil.copy2(os.path.join(src, "bin", p), os.path.join(dst, "bin", p))
for n in sorted(libs): shutil.copy2(os.path.join(src, "lib64", n), os.path.join(dst, "lib64", n))
print(f"host programs: {len(progs)}, their libraries: {len(libs)}")
EOF
cp -r "$CFH/etc/modem_simulator" "$B/cf-host/etc/"
cp "$DEX" "$B/helper/filia-helper.dex"
{ echo "filia-sandbox-android $V"
  echo "built $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -m)"
  echo "needs x86-64-v3 (Intel Haswell+, AMD Excavator/Zen+), KVM, QEMU with virtio-gpu-pci"
  grep -E '^(branch|target|build):' "$HERE/PREBUILT-MANIFEST"
  sed -n '3,4p' "$K/cf-filia/FILIA-PREPARED"
  grep -E '^(launch flags|preconfigured):' "$S/SEASON.txt"
  echo "helper $(sha256sum "$DEX" | cut -d' ' -f1)"
  echo "recipe $(cd "$HERE" && cat bundle-android.sh fetch.sh prepare-image.sh spike.sh vb-prepare.sh PREBUILT-MANIFEST \
      tools/fbe-off.py tools/cdisk2raw.py helper/build-helper.sh helper/org/filia/Helper.java | sha256sum | cut -d' ' -f1)"
} > "$B/MANIFEST"
(cd "$B" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)
mkdir -p "$OUTDIR"; OUT=$OUTDIR/filia-sandbox-android-$V.tar
(cd "$B" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort) > "$ST/members"
tar -cSf "$OUT.part" -C "$B" --owner=0 --group=0 --numeric-owner --no-recursion -T "$ST/members"
mv "$OUT.part" "$OUT"; rm -rf "$ST"
log "bundle: $OUT ($(du -h "$OUT" | cut -f1) on disk, $(du -h --apparent-size "$OUT" | cut -f1) apparent)"
echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)   (compare on the analysis host before installing)"
