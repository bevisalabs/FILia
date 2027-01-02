#!/bin/sh
# Records what each program always does on ordinary files (prototype), so
# that a run's report shows only what differs: the network traffic, files
# written, programs started, calls made by the program itself on a harmless
# file of the same type. Run once per installed image, on the analysis host.
#   baseline.sh [REPEAT]          (default 2 runs per program and file)
# Env: VERSION/IMG as run-one.sh; BASELINE (default "$IMG.baseline");
#      PARALLEL (runs at a time, default 4; uid slots 100..999, see vmlib.sh).
# The harmless files are made in a VM by the image's own programs (tool
# mkbenign: video, audio, images, PDF, and zip/tar/7z/gz of them), so the
# analysis host needs no media tools. Their item lists are merged per
# program and file type into BASELINE/TOOL-TYPE.items. More and real
# harmless files (the evaluation corpus) make it better: add them to
# BASELINE/samples and run it again.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPEAT=${1:-2}; PARALLEL=${PARALLEL:-4}
. "$HERE/vmlib.sh"
check_image
BL=${BASELINE:-$IMG.baseline}
mkdir -p "$BL/samples" "$BL/runs"
export FILIA_IMG_CHECKED=1

if [ -z "$(ls -A "$BL/samples")" ]; then
  echo "making harmless files (mkbenign) ..."
  T=$(mktemp -d)
  # in a uid slot of its own, as every run (/dev/kvm 0660: the caller may not open it)
  UIDSLOT=${MKBENIGN_UIDSLOT:-99} OUTDIR=$T "$HERE/run-one.sh" /etc/hostname mkbenign >"$BL/mkbenign.log" 2>&1
  find "$T/out" -maxdepth 1 -type f -exec mv {} "$BL/samples/" \;
  rm -rf "$T"
fi
# the files were made in a VM: their names are guest-chosen (escaped)
echo "samples: $(ls "$BL/samples" | tr '\n' ' ' | cat -v)"

# the programs FILia runs per type (as the sandbox does)
tools() {
  case $1 in
    zip) echo unzip 7z bsdtar ;;
    tar|gz|bz2|xz|zst) echo bsdtar 7z ;;
    7z) echo 7z bsdtar ;;
    rar) echo unrar bsdtar ;;
    *) echo open ;;
  esac
}
jobs=$BL/jobs; : >"$jobs"; n=0
for f in "$BL"/samples/*; do
  type=${f##*.}
  for t in $(tools "$type"); do
    r=1; while [ $r -le "$REPEAT" ]; do
      n=$((n + 1)); echo "$n $t $type $f" >>"$jobs"; r=$((r + 1))
    done
  done
done
echo "$(wc -l <"$jobs") runs, $PARALLEL at a time ..."
# shellcheck disable=SC2016
xargs -P "$PARALLEL" -L 1 sh -c '
  # uid slots 100..999 (vmlib.sh): 100 + 2n, wrapping; PARALLEL runs never meet in one
  slot=$((100 + 2 * ($0 % 450)))
  out="'"$BL"'/runs/$1-$2-$0"
  # a run that did not finish (a VM that hung at boot, a full host) saw only part of what the
  # program does: once more, or its type is left with half a baseline
  for try in 1 2; do
    rm -f "$out.items"
    UIDSLOT=$slot ITEMS_TO="$out.items" "'"$HERE"'/run-one.sh" "$3" "$1" "$2" >"$out.log" 2>&1 || { [ $try = 1 ] || echo "run $0 ($1 on $2) failed" >&2; continue; }
    grep -q "^run-incomplete" "$out.items" || break
    [ $try = 1 ] && echo "run $0 ($1 on $2) incomplete: once more" >&2 || echo "run $0 ($1 on $2) incomplete twice: see $out.log" >&2
  done
' <"$jobs"

for f in "$BL"/runs/*.items; do
  [ -e "$f" ] || continue
  k=$(basename "$f" .items); k=${k%-*}
  cat "$f" >>"$BL/$k.items.tmp"
done
# the baseline is a template like the image: the caller's, read-only once
# made (runs only read it; made writable again here only to be replaced)
for f in "$BL"/*.items.tmp; do
  [ ! -e "${f%.tmp}" ] || chmod u+w "${f%.tmp}"
  sort -u "$f" >"${f%.tmp}"; rm -f "$f"; chmod 0444 "${f%.tmp}"
done
[ ! -e "$BL/INFO" ] || chmod u+w "$BL/INFO"
{ echo "baseline of $(head -1 "$IMG/MANIFEST")"; date -u +"made %Y-%m-%dT%H:%M:%SZ"; echo "repeat $REPEAT"; } >"$BL/INFO"
chmod 0444 "$BL/INFO"
echo "baseline: $BL"
for f in "$BL"/*.items; do printf '  %-16s %3d items\n' "$(basename "$f" .items)" "$(wc -l <"$f")"; done
