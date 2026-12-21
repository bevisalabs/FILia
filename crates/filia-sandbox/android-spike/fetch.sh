#!/bin/bash
# Fetch the pinned Cuttlefish prebuilts (PREBUILT-MANIFEST: build 17174557) into
# $FILIA_ANDROID_WORK/artifacts (default: next to this script). Re-runnable (curl -C -); the
# SHA-256 of each file is checked by prepare-image.sh against PREBUILT-MANIFEST.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
A="${FILIA_ANDROID_WORK:-$HERE}/artifacts"; mkdir -p "$A"; cd "$A"
grep -oE 'https://ci\.android\.com/builds/submitted/17174557/[^ ]+/raw/[^ ]+' "$HERE/PREBUILT-MANIFEST" | while read -r u; do
  curl -sSfL --retry 5 -C - --limit-rate 40M -o "${u##*/}" "$u"
done
echo DONE
