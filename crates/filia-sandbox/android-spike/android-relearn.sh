#!/bin/bash
# Learn every Android baseline again for the current snapshot: each benign file in SAMPLES is run
# N times (android-run.sh LEARN=1) and its items become the baseline of its type. A new snapshot
# needs this: baselines are kept per snapshot (which install-android.sh keeps over a reboot).
#   android-relearn.sh [SAMPLES] [N]
# SAMPLES: benign files only, default ~/.local/share/filia/android-samples (the researcher's own
# set; more and more varied files make a better baseline); N runs per file, default 2.
# Env: FILIA_ANDROID (an activated Android sub-bundle), SINK_VERSION (Linux sub-bundle for the
# sink, default the newest installed), ANDROID_BASELINE as android-run.sh.
# The baselines of the snapshot are replaced, not added to: runs of an older snapshot never mix in.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; VMDIR="$(cd "$HERE/../vm" && pwd)"
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/filia
SAMPLES=${1:-$DATA/android-samples}; N=${2:-2}
case $N in ''|*[!0-9]*|0) echo "N: a number of runs per file" >&2; exit 2 ;; esac
[ -n "${FILIA_ANDROID:-}" ] || { echo "set FILIA_ANDROID to the installed Android sub-bundle" >&2; exit 2; }
. "$HERE/tools/android-env.sh"
. "$HERE/tools/android-snapshot.sh"   # items_version
[ -f "$VB/snap/SHA256SUMS" ] || { echo "not activated: no snapshot in $VB (install-android.sh --activate $FILIA_ANDROID)" >&2; exit 2; }
[ -d "$SAMPLES" ] || { echo "no sample folder $SAMPLES" >&2; exit 2; }
snapid=$(baseline_id "$VB")   # (the baselines' id: VB/BASEID, tools/android-snapshot.sh)
ROOT="${ANDROID_BASELINE:-$DATA/android-baseline}"

# the types the phone's analysis knows (tools/android-analyze.sh), aliases as android-run.sh
files=(); skipped=()
while IFS= read -r -d '' f; do
  e=$(echo "${f##*.}" | tr 'A-Z' 'a-z')
  case $e in
    png|jpg|jpeg|webp|heic|heif|avif|gif|mp4|m4v|mkv|webm|3gp|mp3|flac|ogg|opus|wav|m4a|pdf|zip) files+=("$f") ;;
    *) skipped+=("$(basename "$f")") ;;
  esac
done < <(find "$SAMPLES" -maxdepth 1 -type f -print0 | sort -z)
[ ${#files[@]} -gt 0 ] || { echo "no sample of a known type in $SAMPLES" >&2; exit 2; }
[ ${#skipped[@]} = 0 ] || echo "skipped (type not analysed on the phone): ${skipped[*]}" | cat -v

SV=${SINK_VERSION:-$(ls -t "$DATA/vm" 2>/dev/null | while read -r v; do [ -f "$DATA/vm/$v/sink.ext4" ] && echo "$v" && break; done)}
[ -n "$SV" ] || { echo "no Linux sub-bundle installed (its sink)" >&2; exit 1; }
SD=$(mktemp -d "${TMPDIR:-/tmp}/filia-sink-relearn.XXXXXX"); rmdir "$SD"
export FILIA_SINK_DIR=$SD NET=sink MOBILE=1 SINK_SOCK=$SD/sock/slot0.sock
trap '"$HERE/own-qemu.sh" stop >/dev/null 2>&1 || true; VERSION='"$SV"' "$VMDIR/sink-pool.sh" stop >/dev/null 2>&1 || true' EXIT
# the sink of Android runs: uid slot 65001 (vmlib.sh)
VERSION=$SV SINK_UIDSLOT=65001 SINK_SAMPLE_IPS=192.168.144.2 "$VMDIR/sink-pool.sh" start 1 | tail -1

rm -rf "${ROOT:?}/$snapid"
echo "learning ${#files[@]} files x $N runs into $ROOT/$snapid"
t0=$(date +%s)
"$HERE/android-baseline.sh" "$N" "${files[@]}" | grep -vE '^baseline ' || true
# only now: without this file the baselines count as unfinished and are learned again
n=$(find "$ROOT/$snapid" -path '*/runs/*.items' | wc -l)
[ "$n" -gt 0 ] || { echo "no run succeeded: nothing learned" >&2; exit 1; }
{ echo "learned $(date -u +%FT%TZ)"; echo "items $(items_version)"; echo "runs $n of $(( ${#files[@]} * N ))"; } >"$ROOT/$snapid/INFO"
echo "learned in $(( $(date +%s) - t0 )) s:"
for d in "$ROOT/$snapid"/*/; do
  ty=$(basename "$d")
  printf '  %-5s %2d runs, %3d always, %3d sometimes\n' "$ty" "$(ls "$d/runs" | wc -l)" "$(wc -l < "$d/always")" "$(wc -l < "$d/sometimes")"
done
