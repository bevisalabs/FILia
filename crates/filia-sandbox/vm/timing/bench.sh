#!/bin/sh
# Timing study (2 Jan 2027, report "Scan acceleration"): REPS run-one.sh runs one after another,
# with per-phase timestamps and the sensor trace kept, into OUTDIR/LABEL/.
#   timing/bench.sh OUTDIR LABEL REPS SAMPLE TOOL TYPE [VAR=value...]
# Then: timing/phases.py OUTDIR/LABEL ...  (medians per phase, guest steps, viewers)
# Slots 2901.. (run-one.sh runs started by hand, vmlib.sh). Use a shared sink pool of your own
# (FILIA_SINK_DIR, SINK_UIDSLOT) if FILia's own may be in use.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
O=$1; L=$2; N=$3; F=$4; T=$5; TY=$6; shift 6
mkdir -p "$O/$L"
i=1; while [ "$i" -le "$N" ]; do
  o=$O/$L/$i; rm -f "$o.ph"
  s=$(date +%s.%N)
  env FILIA_PHASES="$o.ph" FILIA_TRACE_COPY="$o.trace" UIDSLOT=$((2900 + i)) "$@" nice -n 5 "$HERE/run-one.sh" "$F" "$T" "$TY" >"$o.log" 2>&1
  echo "$L $i rc=$? wall=$(awk -v a="$s" -v b="$(date +%s.%N)" 'BEGIN{printf "%.2f", b-a}')"
  i=$((i + 1))
done
