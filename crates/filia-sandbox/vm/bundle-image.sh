#!/bin/sh
# Bundles the FILia sandbox VM images (prototype). Run on an ONLINE machine
# (the bundle host); the analysis host stays offline and installs the
# result with install-image.sh. Like `filia models bundle`, this is the one
# step that needs the network.
#   bundle-image.sh [VERSION] [OUTDIR]      -> OUTDIR/filia-sandbox-vm-VERSION.tar
# The bundle is an uncompressed tar of six files:
#   rootfs.ext4   the sample VMs' read-only root (Dockerfile: the programs)
#   vmlinuz       its kernel
#   sink.ext4     the sink VM's read-only root (Dockerfile.sink: network only)
#   sink-vmlinuz  its kernel
#   MANIFEST      version, build date, kernels, recipe hash, every package
#   SHA256SUMS    of the five files above
# Needs: docker or podman (only as a build tool), e2fsprogs >= 1.47.1, tar.
# No root needed. Nothing third-party is bundled with FILia itself: the user
# builds this from distribution packages on their own machine.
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
cp "$HERE/Dockerfile" "$HERE/Dockerfile.sink" "$HERE/init" "$HERE/sink" "$HERE/catchall.py" "$HERE/netprobe" "$T/ctx/"
for f in run launch contents open-one; do cp "$HERE/../src/image/$f" "$T/ctx/"; done

# image NAME DOCKERFILE ROOTFS KERNEL: build, export, kernel out, ext4 from the tar
image() {
  tag=filia-sandbox-vm-$1:$V; ct=filia-vm-export-$1-$$; CTS="$CTS $ct"
  $ENGINE build --pull -q -f "$T/ctx/$2" -t "$tag" "$T/ctx" >/dev/null
  $ENGINE create --name "$ct" "$tag" /bin/true >/dev/null
  $ENGINE export "$ct" >"$T/$1.tar"
  k=$(tar -tf "$T/$1.tar" | grep -E '^boot/vmlinuz-[0-9]' | sort -V | tail -1)
  [ -n "$k" ] || { echo "no kernel in the $1 image" >&2; exit 1; }
  mkdir -p "$T/k-$1"; tar -xf "$T/$1.tar" -C "$T/k-$1" "$k"; cp "$T/k-$1/$k" "$T/b/$4"
  size=$(( $(stat -c %s "$T/$1.tar") / 1048576 * 12 / 10 + 64 ))M
  mkfs.ext4 -q -F -L "filia-$1" -O ^has_journal -d "$T/$1.tar" "$T/b/$3" "$size"
  rm -f "$T/$1.tar"
  echo "kernel-$1 ${k#boot/vmlinuz-}" >>"$T/kernels"
  { echo "packages-$1:"; $ENGINE run --rm --network=none "$tag" dpkg-query -W -f '  ${Package} ${Version}\n'; } >>"$T/packages"
}
: >"$T/kernels"; : >"$T/packages"
image sample Dockerfile rootfs.ext4 vmlinuz
image sink Dockerfile.sink sink.ext4 sink-vmlinuz

{
  echo "filia-sandbox-vm $V"
  echo "built $(date -u +%Y-%m-%dT%H:%M:%SZ) with $($ENGINE --version | head -1)"
  cat "$T/kernels"
  echo "recipe $(cd "$T/ctx" && cat Dockerfile Dockerfile.sink init sink catchall.py netprobe run launch contents open-one | sha256sum | cut -d' ' -f1)"
  cat "$T/packages"
} >"$T/b/MANIFEST"
(cd "$T/b" && sha256sum rootfs.ext4 vmlinuz sink.ext4 sink-vmlinuz MANIFEST >SHA256SUMS)

mkdir -p "$OUTDIR"; OUT=$OUTDIR/filia-sandbox-vm-$V.tar
tar -cf "$OUT.part" -C "$T/b" --owner=0 --group=0 --numeric-owner rootfs.ext4 vmlinuz sink.ext4 sink-vmlinuz MANIFEST SHA256SUMS
mv "$OUT.part" "$OUT"
echo "bundle: $OUT"
echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)   (compare on the analysis host before installing)"
