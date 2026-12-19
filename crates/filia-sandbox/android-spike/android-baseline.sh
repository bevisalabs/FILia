#!/bin/bash
# Learn the Android baseline from benign files: each file is run N times (fresh restore each),
# its items go into the baseline of its type (android-run.sh LEARN=1). Only benign files!
#   android-baseline.sh N FILE...
# Env as android-run.sh. The first run of the batch checks the templates' hashes; the rest skip it.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
N=$1; shift
case $N in ''|*[!0-9]*) echo "usage: android-baseline.sh N FILE..." >&2; exit 2 ;; esac
first=1
for f in "$@"; do
  for i in $(seq 1 "$N"); do
    [ $first = 1 ] || export FILIA_IMG_CHECKED=1
    LEARN=1 "$HERE/android-run.sh" "$f" || echo "run of $f failed" >&2
    first=0
  done
done
