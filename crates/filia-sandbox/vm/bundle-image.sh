#!/bin/sh
# Bundles the FILia sandbox VM image (prototype). Run on an ONLINE machine
# (the bundle host); the analysis host stays offline and installs the
# result with install-image.sh. Like `filia models bundle`, this is the one
# step that needs the network.
#   bundle-image.sh [VERSION] [OUTDIR]      -> OUTDIR/filia-sandbox-vm-VERSION.tar
# The bundle is an uncompressed tar of four files:
#   rootfs.ext4  read-only root file system, built from Ubuntu 24.04 packages
#   vmlinuz      the Ubuntu kernel of the same image
#   MANIFEST     version, build date, kernel, recipe hash, every package and version
#   SHA256SUMS   of the three files above
# Needs: docker or podman (only as a build tool), e2fsprogs >= 1.47.1, tar.
# No root needed. Nothing third-party is bundled with FILia itself: the user
# builds this from distribution packages on their own machine.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
V=${1:-dev}; OUTDIR=${2:-.}
case $V in *[!A-Za-z0-9._-]*|'') echo "bad version: $V" >&2; exit 2 ;; esac
ENGINE=${FILIA_SANDBOX_ENGINE:-$(command -v podman >/dev/null && echo podman || echo docker)}
TAG=filia-sandbox-vm:$V; CT=filia-vm-export-$$
T=$(mktemp -d); trap 'rm -rf "$T"; $ENGINE rm -f "$CT" >/dev/null 2>&1 || true' EXIT

# Build context: the VM recipe and init from here, the program scripts shared
# with the container image from ../src/image.
mkdir "$T/ctx"; cp "$HERE/Dockerfile" "$HERE/init" "$HERE/sink" "$HERE/catchall.py" "$HERE/netprobe" "$T/ctx/"
for f in run launch contents open-one; do cp "$HERE/../src/image/$f" "$T/ctx/"; done
$ENGINE build --pull -q -t "$TAG" "$T/ctx" >/dev/null
$ENGINE create --name "$CT" "$TAG" /bin/true >/dev/null
$ENGINE export "$CT" >"$T/root.tar"

K=$(tar -tf "$T/root.tar" | grep -E '^boot/vmlinuz-[0-9]' | sort -V | tail -1)
[ -n "$K" ] || { echo "no kernel in the image" >&2; exit 1; }
mkdir "$T/b"; tar -xf "$T/root.tar" -C "$T" "$K"; cp "$T/$K" "$T/b/vmlinuz"

SIZE=$(( $(stat -c %s "$T/root.tar") / 1048576 * 12 / 10 + 64 ))M
mkfs.ext4 -q -F -L filia-root -O ^has_journal -d "$T/root.tar" "$T/b/rootfs.ext4" "$SIZE"

{
  echo "filia-sandbox-vm $V"
  echo "built $(date -u +%Y-%m-%dT%H:%M:%SZ) with $($ENGINE --version | head -1)"
  echo "kernel ${K#boot/vmlinuz-}"
  echo "recipe $(cd "$T/ctx" && cat Dockerfile init sink catchall.py netprobe run launch contents open-one | sha256sum | cut -d' ' -f1)"
  echo "packages:"
  $ENGINE run --rm --network=none "$TAG" dpkg-query -W -f '  ${Package} ${Version}\n'
} >"$T/b/MANIFEST"
(cd "$T/b" && sha256sum rootfs.ext4 vmlinuz MANIFEST >SHA256SUMS)

mkdir -p "$OUTDIR"; OUT=$OUTDIR/filia-sandbox-vm-$V.tar
tar -cf "$OUT.part" -C "$T/b" --owner=0 --group=0 --numeric-owner rootfs.ext4 vmlinuz MANIFEST SHA256SUMS
mv "$OUT.part" "$OUT"
echo "bundle: $OUT"
echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)   (compare on the analysis host before installing)"
