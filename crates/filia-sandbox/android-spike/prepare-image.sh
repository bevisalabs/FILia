#!/bin/bash
# Prototype of the Android sub-bundle's preparation step (ARCHITECTURE 0.2, "Sandbox bundles
# and the Android guest"): turn the fetched Cuttlefish prebuilt into FILia's prepared image.
# Runs on the user's machine; FILia ships only this recipe, never the image.
#
#   ./fetch.sh && ./prepare-image.sh          -> cf/ (as downloaded) and cf-filia/ (prepared)
#
# Steps, each checked:
#   1. the downloads match the SHA-256 in artifacts/MANIFEST (PREBUILT-MANIFEST);
#   2. cf/ = the image zip and the host package unpacked (once);
#   3. cf-filia/ = hardlinks of cf/ (unchanged files are never edited in place), with
#      - super.img: userdata encryption off (tools/fbe-off.py: fileencryption= and
#        keydirectory= replaced in place on the vendor fstab lines, same length);
#      - vbmeta.img: verity and verification disabled (avbtool --flags 3), the original
#        rollback index and descriptors kept (the patched vendor blocks no longer match);
#   4. cf-filia/FILIA-PREPARED: what was done, with the SHA-256 of the inputs and outputs.
# Needs: python3, docker (the runner image filia-android-cf-runner:latest, for avbtool).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# data in FILIA_ANDROID_WORK (default: here); the pins always come from this recipe's PREBUILT-MANIFEST
K="${FILIA_ANDROID_WORK:-$HERE}"; A="$K/artifacts"; CF="$K/cf"; OUT="$K/cf-filia"; M="$HERE/PREBUILT-MANIFEST"
IMG="${IMG:-filia-android-cf-runner:latest}"

zip=$(ls "$A"/aosp_cf_x86_64_only_phone-img-*.zip 2>/dev/null | head -1 || true)
if [ ! -d "$CF/bin" ]; then
  [ -n "$zip" ] && [ -f "$A/cvd-host_package.tar.gz" ] || { echo "run ./fetch.sh first" >&2; exit 1; }
  for f in "$zip" "$A/cvd-host_package.tar.gz"; do
    want=$(awk -v n="$(basename "$f")" '$1==n {print $3}' "$M")
    have=$(sha256sum "$f" | cut -d' ' -f1)
    [ -n "$want" ] && [ "$want" = "$have" ] || { echo "SHA-256 mismatch or not in MANIFEST: $f" >&2; exit 1; }
    echo "ok $(basename "$f") $have"
  done
  mkdir -p "$CF"; (cd "$CF" && bsdtar -xf "$zip" && tar -xzf "$A/cvd-host_package.tar.gz")
fi

rm -rf "$OUT"; mkdir "$OUT"; cp -al "$CF/." "$OUT/"
rm "$OUT/super.img" "$OUT/vbmeta.img"
python3 -I "$HERE/tools/fbe-off.py" "$CF/super.img" "$OUT/super.img" > "$OUT/fbe-off.log"
tail -1 "$OUT/fbe-off.log"

rb=$(docker run --rm --network none -u "$(id -u)" -v "$CF":/cf:ro --entrypoint sh "$IMG" -c \
  '/cf/bin/avbtool info_image --image /cf/vbmeta.img' | awk '/^Rollback Index:/ {print $3}')
docker run --rm --network none -u "$(id -u)" -v "$CF":/cf:ro -v "$OUT":/o --entrypoint sh "$IMG" -c \
  "/cf/bin/avbtool make_vbmeta_image --flags 3 --rollback_index $rb --padding_size 4096 \
     --include_descriptors_from_image /cf/vbmeta.img --output /o/vbmeta.img &&
   /cf/bin/avbtool info_image --image /o/vbmeta.img | grep -E '^(Flags|Rollback Index):'"

{ echo "FILia prepared Android image ($(date -u +%FT%TZ))"
  grep -E '^(branch|target|build):' "$M" || true
  echo "userdata encryption: off (tools/fbe-off.py, $(tail -1 "$OUT/fbe-off.log"))"
  echo "vbmeta: flags 3 (verity and verification disabled), rollback index $rb"
  echo "launch with: --userdata_format=ext4 --data_policy=always_create (the prebuilt userdata.img is f2fs)"
  (cd "$CF" && sha256sum super.img vbmeta.img | sed 's/^/in  /')
  (cd "$OUT" && sha256sum super.img vbmeta.img | sed 's/^/out /'); } > "$OUT/FILIA-PREPARED"
cat "$OUT/FILIA-PREPARED"
