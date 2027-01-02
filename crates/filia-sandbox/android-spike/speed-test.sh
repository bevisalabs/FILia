#!/bin/bash
# Android speed tests (timing study, 2 Jan 2027; report "Scan acceleration"): where a phone run's
# time goes, whether shorter quiet periods lose items, and whether two or three phones can run at
# once. Harmless files only (the android-samples of the baseline). Nothing in the installation is
# changed: own sink pool, own run folders, baselines read only.
#
#   speed-test.sh OUT [FILES...]      (default FILES: up to 8 of ~/.local/share/filia/android-samples)
#
# Env: FILIA_ANDROID (default: the newest ~/.local/share/filia/android/*), FILIA_ANDROID_VB
#      (/run/filia-vb), PHONES (the parallel test's phone counts, default "2 3"), TESTS
#      (default "t1 t2 t3": t1 sequential as today, t2 sequential with a short quiet period,
#      t3 phones in parallel).
# Output in OUT: per run its folder (items, new, status, analysis.txt with TIMING lines, phases),
# mem-*.txt (free -m every second), and summary.txt.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; VMDIR="$(cd "$HERE/../vm" && pwd)"
OUT=${1:?usage: speed-test.sh OUT [FILES...]}; shift
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/filia
export FILIA_ANDROID=${FILIA_ANDROID:-$(ls -d "$DATA"/android/* 2>/dev/null | sort -V | tail -1)}
[ -f "$FILIA_ANDROID/MANIFEST" ] || { echo "no installed Android sub-bundle (FILIA_ANDROID)" >&2; exit 2; }
_v=$(awk 'NR == 1 {print $2}' "$FILIA_ANDROID/MANIFEST")
# the run folders beside the activated templates (in the RAM folder, as FILia's own runs)
VBDIR=${FILIA_ANDROID_VB:-/run/filia-vb}/android-$_v
[ -d "$VBDIR" ] || { echo "not activated: $VBDIR" >&2; exit 2; }
export ANDROID_BASELINE=${ANDROID_BASELINE:-$DATA/android-baseline}
FILES=("$@")
if [ ${#FILES[@]} -eq 0 ]; then
  mapfile -t FILES < <(find "$DATA/android-samples" -maxdepth 1 -type f | sort | awk 'NR % 3 == 1' | head -8)
fi
[ ${#FILES[@]} -gt 0 ] || { echo "no files" >&2; exit 2; }
TESTS=${TESTS:-t1 t2 t3}; PHONES=${PHONES:-2 3}
maxp=1; for p in $PHONES; do [ "$p" -gt "$maxp" ] && maxp=$p; done
# own sink pool for the phones (slot per phone), like FILia's Android sink but not shared with it
export FILIA_SINK_DIR=${TMPDIR:-/tmp}/filia-sink-android-speed-$(id -u)
SINKENV=(SINK_UIDSLOT=65003 SINK_SAMPLE_IPS=192.168.144.2)
env "${SINKENV[@]}" "$VMDIR/sink-pool.sh" start "$maxp" || exit 1
trap 'env "${SINKENV[@]}" "$VMDIR/sink-pool.sh" stop >/dev/null 2>&1; kill $MEMPID 2>/dev/null' EXIT
MEMPID=""
memlog() { while :; do echo "$(date +%s) $(free -m | awk '/^Mem:/ {print $3, $7}')"; sleep 1; done > "$1" & MEMPID=$!; }

# one run: LANE (0..) LABEL FILE [env...]
run1() {
  local lane=$1 label=$2 f=$3; shift 3
  local d="$OUT/$label/$(basename "$f")"; mkdir -p "$d"
  local t0; t0=$(date +%s.%N)
  env FILIA_PHASES="$d/phases" SLOT=$((41 + lane)) RUN="$VBDIR/run-speed$lane" \
      SINK_SLOT="$lane" SINK_SOCK="$FILIA_SINK_DIR/sock/slot$lane.sock" NET=sink MOBILE=1 \
      FILIA_IMG_CHECKED="${FILIA_IMG_CHECKED:-0}" "$@" \
      "$HERE/android-run.sh" "$f" "$d" > "$d/log" 2>&1
  echo "$label $(basename "$f") lane=$lane rc=$? wall=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b - a}')" | tee -a "$OUT/runs.txt"
}
# a sequential pass: LABEL [env...]
seqpass() {
  local label=$1; shift; local t0; t0=$(date +%s.%N)
  memlog "$OUT/mem-$label.txt"
  for f in "${FILES[@]}"; do run1 0 "$label" "$f" "$@"; done
  kill $MEMPID; MEMPID=""
  echo "PASS $label: ${#FILES[@]} files in $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b - a}') s" | tee -a "$OUT/summary.txt"
}
# a parallel pass: N phones, the files dealt round-robin to the lanes
parpass() {
  local n=$1 label="p$1"; local t0; t0=$(date +%s.%N)
  memlog "$OUT/mem-$label.txt"
  local lane
  for ((lane = 0; lane < n; lane++)); do
    ( i=0; for f in "${FILES[@]}"; do [ $((i % n)) -eq "$lane" ] && run1 "$lane" "$label" "$f"; i=$((i + 1)); done ) &
  done
  wait
  kill $MEMPID; MEMPID=""
  echo "PASS $label: ${#FILES[@]} files on $n phones in $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b - a}') s, peak used RAM $(awk 'm < $2 {m = $2} END {print m}' "$OUT/mem-$label.txt") MiB, lowest available $(awk 'NR == 1 || m > $3 {m = $3} END {print m}' "$OUT/mem-$label.txt") MiB" | tee -a "$OUT/summary.txt"
}

echo "files: ${#FILES[@]}; bundle $FILIA_ANDROID; $(nproc) CPUs; $(free -g | awk '/^Mem:/ {print $2}') GiB" | tee "$OUT/summary.txt"
for t in $TESTS; do case $t in
  t1) seqpass t1 ;;
  t2) seqpass t2 SETTLE_STEP=0.25 SETTLE_SAME=3 ;;
  t3) for n in $PHONES; do parpass "$n"; done ;;
esac; done

# per step medians (android-run.sh phases) and per analysis phase (TIMING lines)
python3 -I - "$OUT" <<'PY' | tee -a "$OUT/summary.txt"
import sys, os, glob, statistics as st
out = sys.argv[1]
for label in sorted(d for d in os.listdir(out) if os.path.isdir(os.path.join(out, d)) and not d.startswith("run-")):
    steps, timing, items = {}, {}, {}
    for d in glob.glob(os.path.join(out, label, "*")):
        try:
            ph = [l.split() for l in open(os.path.join(d, "phases"))]
        except OSError:
            continue
        for (a, ta), (b, tb) in zip(ph, ph[1:]):
            steps.setdefault(b, []).append(float(tb) - float(ta))
        for l in open(os.path.join(d, "analysis.txt"), errors="replace"):
            p = l.split()
            if len(p) == 6 and p[0] == "TIMING":
                timing.setdefault(p[1] + " command", []).append(float(p[3]))
                timing.setdefault(p[1] + " settle", []).append(float(p[5]))
        try:
            items[os.path.basename(d)] = set(open(os.path.join(d, "items")).read().split("\n")) - {""}
        except OSError:
            pass
    print(f"== {label}: {len(items)} runs")
    for k, v in steps.items():
        print(f"  step {k:12s} median {st.median(v):6.2f} s  max {max(v):6.2f}")
    for k, v in sorted(timing.items()):
        print(f"  analysis {k:20s} median {st.median(v):6.2f} s  max {max(v):6.2f}")
    if label != "t1" and os.path.isdir(os.path.join(out, "t1")):
        lost = gained = 0
        for f, s in items.items():
            try:
                ref = set(open(os.path.join(out, "t1", f, "items")).read().split("\n")) - {""}
            except OSError:
                continue
            lost += len(ref - s); gained += len(s - ref)
        print(f"  items vs t1: {lost} missing, {gained} extra (over all files; compare with t1's own run-to-run noise)")
PY
