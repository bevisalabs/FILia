#!/bin/sh
# The sandbox bundle step (online, on the researcher's machine): builds the sub-bundles selected
# for analysis, and only those (ARCHITECTURE 0.2, "Sandbox bundles and the Android guest").
#   bundle.sh [--guests linux,android] [--watermark off|onnx|full] [--version V] [--out DIR]
# The selection is the one in the configuration ([sandbox] guests and watermark; `filia sandbox
# build` prints this command for it):
#   linux     the Linux VM sub-bundle (vm/bundle-image.sh): sample VM and the sink VM
#   android   the Android sub-bundle (android-spike/bundle-android.sh); its network runs go into
#             the Linux sub-bundle's sink, so android always builds linux too
#   --watermark  the watermark detectors' runtime in the Linux image: off (none, no PyPI or
#             PyTorch download), onnx (without PyTorch, -0.9 GiB), full (+1.5 GiB)
# Output: DIR/filia-sandbox-vm-V.tar and/or DIR/filia-sandbox-android-V.tar, and how to install
# each on the (offline) analysis host.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
GUESTS=linux; WMSEL=off; V=dev; OUT=.
while [ $# -gt 0 ]; do
  case $1 in
    --guests) GUESTS=${2:?}; shift 2 ;;
    --watermark) WMSEL=${2:?}; shift 2 ;;
    --version) V=${2:?}; shift 2 ;;
    --out) OUT=${2:?}; shift 2 ;;
    *) echo "usage: bundle.sh [--guests linux,android] [--watermark off|onnx|full] [--version V] [--out DIR]" >&2; exit 2 ;;
  esac
done
case $V in *[!A-Za-z0-9._-]*|'') echo "bad version: $V" >&2; exit 2 ;; esac
linux=0; android=0
for g in $(echo "$GUESTS" | tr ',' ' '); do
  case $g in
    linux) linux=1 ;;
    android) android=1 ;;
    *) echo "unknown guest: $g (linux, android)" >&2; exit 2 ;;
  esac
done
[ $linux = 1 ] || [ $android = 1 ] || { echo "no guest selected" >&2; exit 2; }
if [ $android = 1 ] && [ $linux = 0 ]; then
  echo "android: its network runs need the sink of the Linux sub-bundle, so that is built too"; linux=1
fi
case $WMSEL in
  off) WM=0; WM_TORCH=0 ;;
  onnx) WM=1; WM_TORCH=0 ;;
  full) WM=1; WM_TORCH=1 ;;
  *) echo "--watermark off, onnx or full" >&2; exit 2 ;;
esac
# fail early: Android's steps need this CPU, before the Linux image takes its time
[ $android = 0 ] || "$HERE/android-spike/cpu-check.sh"
echo "bundle $V: linux$( [ $android = 1 ] && echo ', android') (watermark runtime: $WMSEL)"
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
if [ $linux = 1 ]; then
  WM=$WM WM_TORCH=$WM_TORCH "$HERE/vm/bundle-image.sh" "$V" "$OUT"
fi
if [ $android = 1 ]; then
  "$HERE/android-spike/bundle-android.sh" "$V" "$OUT"
fi
echo
echo "On the analysis host (offline), compare the sha256 above, then:"
[ $linux = 0 ] || echo "  crates/filia-sandbox/vm/install-image.sh filia-sandbox-vm-$V.tar"
[ $android = 0 ] || echo "  crates/filia-sandbox/android-spike/install-android.sh filia-sandbox-android-$V.tar   (after the Linux one: it needs its sink)"
