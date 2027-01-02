#!/bin/sh
# Bundles the FILia sandbox VM images (prototype). Run on an ONLINE machine
# (the bundle host); the analysis host stays offline and installs the
# result with install-image.sh. Like `filia models bundle`, this is the one
# step that needs the network.
#   bundle-image.sh [VERSION] [OUTDIR]      -> OUTDIR/filia-sandbox-vm-VERSION.tar
# The bundle is an uncompressed tar of eight files:
#   rootfs.ext4   the sample VMs' read-only root (Dockerfile: the programs)
#   vmlinuz       its kernel           initrd       its initramfs
#   sink.ext4     the sink VM's read-only root (Dockerfile.sink: network only)
#   sink-vmlinuz  its kernel           sink-initrd  its initramfs
#   MANIFEST      version, build date, archive date, kernels, recipe hash,
#                 every package of both images
#   SHA256SUMS    of the seven files above
# Every recipe leaves its kernel at /boot/filia-vmlinuz and its initramfs at
# /boot/filia-initrd.img; the recipes pin their package sources (Arch: one
# day of the Arch Linux Archive).
# Needs: docker or podman (only as a build tool), e2fsprogs >= 1.47.1, tar.
# No root needed. Nothing third-party is bundled with FILia itself: the user
# builds this from distribution packages on their own machine.
# Needs the network: Docker Hub (archlinux:base), archive.archlinux.org, and
# for the watermark detectors' runtime PyPI and download.pytorch.org (every
# file pinned by SHA-256 in wm-requirements.txt; WM_TORCH=0 builds without torch,
# WM=0 without the watermark runtime at all and without that network access).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
V=${1:-dev}; OUTDIR=${2:-.}
case $V in *[!A-Za-z0-9._-]*|'') echo "bad version: $V" >&2; exit 2 ;; esac
ENGINE=${FILIA_SANDBOX_ENGINE:-$(command -v podman >/dev/null && echo podman || echo docker)}
T=$(mktemp -d); CTS=""
trap 'rm -rf "$T"; for c in $CTS; do $ENGINE rm -f "$c" >/dev/null 2>&1 || true; done' EXIT

# Build context: the recipes, init and sink files from here, the program
# scripts shared with the container image from ../src/image.
mkdir "$T/ctx" "$T/b"
cp "$HERE/Dockerfile" "$HERE/Dockerfile.sink" "$HERE/mkinitcpio-filia.conf" "$HERE/init" "$HERE/sink" "$HERE/catchall.py" "$HERE/netprobe" "$HERE/fsprobe" "$HERE/mkbenign" "$HERE/wm-detect" "$HERE/stego-detect" "$HERE/audio-one" "$HERE/wm-requirements.txt" "$T/ctx/"
# the audio analyser's source (filia-audio, built in the recipe's build stage; the binary alone
# goes into the image): a workspace of its own with the two crates it needs and the lock file
"$HERE/audio-workspace.sh" "$HERE/../../.." "$T/ctx/filia-audio-ws"
# the eBPF sensor's source (built in the recipe's build stage) and the lock file
mkdir "$T/ctx/filia-sensor"
cp -r "$HERE/../../filia-sensor/Cargo.toml" "$HERE/../../filia-sensor/src" "$HERE/../../filia-sensor/bpf" "$T/ctx/filia-sensor/"
cp "$HERE/../../../Cargo.lock" "$T/ctx/Cargo.lock"
for f in run launch contents open-one; do cp "$HERE/../src/image/$f" "$T/ctx/"; done
# the VMs open files with every viewer of a type (vm/open-one), the container
# image with its smaller set (../src/image/open-one)
cp "$HERE/open-one" "$T/ctx/open-one"

# image NAME DOCKERFILE PREFIX: build, export, kernel and initramfs out, ext4 from the tar
image() {
  tag=filia-sandbox-vm-$1:$V; ct=filia-vm-export-$1-$$; CTS="$CTS $ct"
  $ENGINE build --pull -q --build-arg WM="${WM:-1}" --build-arg WM_TORCH="${WM_TORCH:-1}" -f "$T/ctx/$2" -t "$tag" "$T/ctx" >/dev/null
  $ENGINE create --name "$ct" "$tag" /bin/true >/dev/null
  $ENGINE export "$ct" >"$T/$1.tar"
  mkdir -p "$T/k-$1"
  tar -xf "$T/$1.tar" -C "$T/k-$1" boot/filia-vmlinuz boot/filia-initrd.img \
    || { echo "the $1 image has no /boot/filia-vmlinuz and /boot/filia-initrd.img" >&2; exit 1; }
  cp "$T/k-$1/boot/filia-vmlinuz" "$T/b/${3}vmlinuz"; cp "$T/k-$1/boot/filia-initrd.img" "$T/b/${3}initrd"
  root=rootfs.ext4; [ -z "$3" ] || root=${3%-}.ext4
  size=$(( $(stat -c %s "$T/$1.tar") / 1048576 * 12 / 10 + 64 ))M
  # a UTF-8 locale: mkfs.ext4 refuses a tar with names outside ASCII in the C locale (LANG unset:
  # ssh, cron), and Python 3.14's venv makes a program called U+1D70B "thon"
  LC_ALL=C.UTF-8 mkfs.ext4 -q -F -L "filia-$1" -O ^has_journal -d "$T/$1.tar" "$T/b/$root" "$size"
  rm -f "$T/$1.tar"
  { printf 'image-%s kernel %s archive %s\n' "$1" \
      "$($ENGINE run --rm --network=none "$tag" sh -c 'ls /usr/lib/modules 2>/dev/null || ls /lib/modules')" \
      "$($ENGINE run --rm --network=none "$tag" cat /etc/filia-archive-date 2>/dev/null || echo -)"; } >>"$T/kernels"
  { echo "packages-$1:"
    $ENGINE run --rm --network=none "$tag" sh -c 'if command -v pacman >/dev/null; then pacman -Q; else dpkg-query -W -f "\${Package} \${Version}\n"; fi' | sed 's/^/  /'
  } >>"$T/packages"
}
: >"$T/kernels"; : >"$T/packages"
image sample Dockerfile ""
image sink Dockerfile.sink sink-

{
  echo "filia-sandbox-vm $V"
  echo "built $(date -u +%Y-%m-%dT%H:%M:%SZ) with $($ENGINE --version | head -1)"
  cat "$T/kernels"
  # the selection it was built for (bundle.sh, [sandbox] watermark): full, onnx (no PyTorch), none
  echo "watermark $($ENGINE run --rm --network=none filia-sandbox-vm-sample:$V cat /opt/filia/wm/runtime)"
  # the opt-in steganalysis tool (stego-detect in the wm venv): its version, or none
  echo "steganalysis $($ENGINE run --rm --network=none filia-sandbox-vm-sample:$V sh -c 'cat /opt/filia/wm/steganalysis 2>/dev/null || echo none')"
  # the audio analysis tool (filia-audio-analyze, built from this source): its version, or none
  echo "audio $($ENGINE run --rm --network=none filia-sandbox-vm-sample:$V sh -c 'cat /opt/filia/audio-version 2>/dev/null || echo none')"
  echo "recipe $(cd "$T/ctx" && (cat Dockerfile Dockerfile.sink mkinitcpio-filia.conf init sink catchall.py netprobe fsprobe mkbenign wm-detect stego-detect audio-one wm-requirements.txt run launch contents open-one filia-sensor/Cargo.toml filia-sensor/src/main.rs filia-sensor/bpf/sensor.bpf.c Cargo.lock && find filia-audio-ws -type f | LC_ALL=C sort | xargs cat) | sha256sum | cut -d' ' -f1)"
  cat "$T/packages"
} >"$T/b/MANIFEST"
(cd "$T/b" && sha256sum rootfs.ext4 vmlinuz initrd sink.ext4 sink-vmlinuz sink-initrd MANIFEST >SHA256SUMS)

mkdir -p "$OUTDIR"; OUT=$OUTDIR/filia-sandbox-vm-$V.tar
tar -cf "$OUT.part" -C "$T/b" --owner=0 --group=0 --numeric-owner rootfs.ext4 vmlinuz initrd sink.ext4 sink-vmlinuz sink-initrd MANIFEST SHA256SUMS
mv "$OUT.part" "$OUT"
echo "bundle: $OUT"
echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)   (compare on the analysis host before installing)"
