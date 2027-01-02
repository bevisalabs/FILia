#!/bin/bash
# One Android run of one file with the own launcher (own-qemu.sh), its items, and the comparison
# with the baseline of its file type: what this file made the phone do that benign files of the
# same type never do ("new"), and what benign files always do that this one did not ("missing").
#
#   android-run.sh FILE [OUTDIR]          run, items, comparison (exit 0; 3 if anything deviates)
#   LEARN=1 android-run.sh FILE [OUTDIR]  run and add its items to the baseline (benign files only)
#
# OUTDIR keeps the run's result for programs (FILia's VM runner): items, new, missing, background
# (one item per line) and status ("key value" lines: baseline yes|no, type, snapshot, run, items,
# new, missing, background, runs (the baseline's learning runs)). Without a baseline "new" holds
# every item. Exit: 0 nothing deviates, 3 something deviates (or no baseline), 1 the run failed,
# 2 a usage or setup error (docs/ANALYSIS-HOST.md, "Scripts: environment and exit codes").
#
# The baseline is per snapshot (its SHA256SUMS) and per file type (extension):
#   $ANDROID_BASELINE/<snapshot id>/<type>/runs/*.items, always, sometimes
# (default ~/.local/share/filia/android-baseline). Items: see tools/android-items.py.
# Env as own-qemu.sh (VB, NET, MOBILE, SINK_SOCK, CF_HOST, ...), plus FILIA_SINK_DIR (the sink
# pool, slot 0: reset per run, its logs cut to the run) and FILIA_IMG_CHECKED.
set -uo pipefail
# FILIA_PHASES=FILE: append "name epoch-seconds" per step (timing study, 2 Jan 2027)
ph() { [ -z "${FILIA_PHASES:-}" ] || echo "$1 $(date +%s.%N)" >>"$FILIA_PHASES"; }
ph start
HERE="$(cd "$(dirname "$0")" && pwd)"; VMDIR="$(cd "$HERE/../vm" && pwd)"
F=$1; OUT=${2:-}; AUTO=0
[ -n "$OUT" ] || { OUT=$(mktemp -d "${TMPDIR:-/tmp}/filia-android-run.XXXXXX"); AUTO=1; }
. "$HERE/tools/android-env.sh"   # FILIA_ANDROID: VB, CF_HOST, HELPER_DEX of an installed bundle
VB="${VB:-${FILIA_ANDROID_VB:-/run/filia-vb}/spike}"; export VB
[ -f "$F" ] || { echo "no file $F" >&2; exit 2; }
[ -f "$VB/snap/SHA256SUMS" ] || { echo "no snapshot in $VB/snap (own-qemu.sh snapshot)" >&2; exit 2; }
mkdir -p "$OUT"; umask 077
name=$(basename "$F"); type=$(echo "${name##*.}" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9'); [ -n "$type" ] || type=none
# one baseline per way the phone opens a file: extensions it treats alike share it
# (tools/android-analyze.sh gives them the same MIME type)
case $type in jpeg) type=jpg ;; heif) type=heic ;; m4v) type=mp4 ;; opus) type=ogg ;; esac
# the baselines' id: VB/BASEID (install-android.sh: image, machine, QEMU, CPU; a new snapshot at
# every activation keeps it), else the snapshot's id
if [ -f "$VB/BASEID" ]; then snapid=$(tr -cd '0-9a-f' <"$VB/BASEID" | cut -c1-16); else snapid=$(sha256sum "$VB/snap/SHA256SUMS" | cut -c1-16); fi
BASE="${ANDROID_BASELINE:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/android-baseline}/$snapid/$type"
run="r$(date +%s%N | tail -c 13)"

# a clean sink slot for this run; its log lines then carry this run id
# SINK_SLOT (default 0): the sink slot of this run, for phones in parallel (with SINK_SOCK of
# that slot, and RUN/SLOT of their own for own-qemu.sh; timing study, 2 Jan 2027)
SINK_SLOT=${SINK_SLOT:-0}; case $SINK_SLOT in ''|*[!0-9]*) echo "SINK_SLOT: a number" >&2; exit 2 ;; esac
[ -n "${FILIA_SINK_DIR:-}" ] && "$VMDIR/sink-pool.sh" send reset "$SINK_SLOT" "$run" >/dev/null 2>&1
ph sink_reset

SNAP=1 SAMPLE="$F" "$HERE/own-qemu.sh" start > "$OUT/start.txt" 2>&1 || { cat -v "$OUT/start.txt" >&2; exit 1; }
ph restore
# the marker before the sample arrives: processes, time, files are compared against it
"$HERE/own-qemu.sh" sh 'T=/data/local/tmp; date +%s > $T/filia-t0; ps -A -o NAME | sed -E "s/[0-9]+/N/g" | sort -u > $T/filia-ps0; touch $T/filia-mark' >/dev/null
ph marker
"$HERE/own-qemu.sh" analyze > "$OUT/analysis.txt" 2>&1
ph analyze
# the delivered file's name in the guest, as own-qemu.sh start makes it: "sample" and the extension
ext=$(printf '%s' "$name" | tr -d '\n' | sed -n 's/.*\.\([A-Za-z0-9]\{1,8\}\)$/\1/p' | tr 'A-Z' 'a-z')
"$HERE/own-qemu.sh" sh "N='sample${ext:+.$ext}'; $(cat "$HERE/tools/android-items-guest.sh")" > "$OUT/guest.txt" 2>&1
ph guest_items
"$HERE/own-qemu.sh" stop
ph stop
sleep 1   # the sink flushes its last log lines
ph flush

# the items, parsed in FILia's parser jail (every input was written by the guest or the sink)
. "$VMDIR/jail.sh"
: > "$OUT/items"
S="${FILIA_SINK_DIR:-/nonexistent}/io"
b=(); for f in dns.log tcp.log; do [ -f "$S/$f" ] && b+=(--ro-bind "$S/$f" "/in/$f") || b+=(--ro-bind /dev/null "/in/$f"); done
parse_jail --ro-bind "$HERE/tools/android-items.py" /items.py --ro-bind "$OUT/analysis.txt" /in/a.txt \
  --ro-bind "$OUT/guest.txt" /in/g.txt "${b[@]}" --bind "$OUT/items" /out \
  -- /usr/bin/python3 -I /items.py /in/a.txt /in/g.txt /in/dns.log /in/tcp.log "$run" /out "$SINK_SLOT" \
  || echo "items-unreadable parse-rc-$?" >> "$OUT/items"
ph parse

ph end
if [ "${LEARN:-0}" = 1 ]; then
  mkdir -p "$BASE/runs"; cp "$OUT/items" "$BASE/runs/$run.items"; chmod 0444 "$BASE/runs/$run.items"
  n=$(ls "$BASE/runs" | wc -l)
  # always: in every run; sometimes: in at least one, not in all
  cat "$BASE/runs"/*.items | sort | uniq -c | awk -v n="$n" '$1 == n {sub(/^ *[0-9]+ /, ""); print}' > "$BASE/always"
  cat "$BASE/runs"/*.items | sort | uniq -c | awk -v n="$n" '$1 <  n {sub(/^ *[0-9]+ /, ""); print}' > "$BASE/sometimes"
  echo "baseline $type ($snapid): $n runs, $(wc -l < "$BASE/always") always, $(wc -l < "$BASE/sometimes") sometimes; this run $(wc -l < "$OUT/items") items"
  # a learning run's folder made here is not needed afterwards: its items are in the baseline
  # (every learning run left one behind: 160 folders after two relearns, 23 Dec 2026)
  [ "$AUTO" = 1 ] && rm -rf "$OUT"
  exit 0
fi

# status KEY VALUE...: the run's result for programs, written once at the end
status() {
  { echo "baseline $1"; echo "type $type"; echo "snapshot $snapid"; echo "run $run"
    for f in items new missing background; do echo "$f $(cat "$OUT/$f" 2>/dev/null | wc -l)"; done
    echo "runs $(find "$BASE/runs" -name '*.items' 2>/dev/null | wc -l)"; } > "$OUT/status.part" && mv "$OUT/status.part" "$OUT/status"
}
echo "== $name ($type), run $run: $(wc -l < "$OUT/items") items; analysis: $OUT/analysis.txt"
if [ ! -s "$BASE/always" ] && [ ! -s "$BASE/sometimes" ]; then
  cp "$OUT/items" "$OUT/new"; : > "$OUT/missing"; : > "$OUT/background"; status no
  echo "  no baseline for $type ($snapid): all items are shown"; sed 's/^/  /' "$OUT/items" | cat -v; exit 3
fi
sort -u "$BASE/always" "$BASE/sometimes" > "$OUT/known"
grep -vE '^(#|$)' "$HERE/tools/android-background.txt" | sort -u > "$OUT/bgknown"
comm -23 "$OUT/items" "$OUT/known" | comm -23 - "$OUT/bgknown" > "$OUT/new"
comm -23 "$OUT/items" "$OUT/known" | comm -12 - "$OUT/bgknown" > "$OUT/background"
# missing: only what belongs to the file's own path (who read it, the outcome of each phase, its
# traces under /data/media); the phone's timer-driven services (a daemon, a settings cache) are in
# "always" by chance after few learning runs, and their absence says nothing about the file
# (nor does that of what it does on its own, android-background.txt)
comm -23 "$BASE/always" "$OUT/items" | comm -23 - "$OUT/bgknown" | grep -E '^(reader|result|helper|mediaid) |^file /data/media/' > "$OUT/missing"
echo "  baseline: $(ls "$BASE/runs" | wc -l) benign runs of $type"
echo "  new this time ($(wc -l < "$OUT/new")): what benign $type files never made the phone do"; sed 's/^/    + /' "$OUT/new" | cat -v
[ -s "$OUT/background" ] && echo "  background ($(wc -l < "$OUT/background")): what the phone does on its own (tools/android-background.txt)" && sed 's/^/    . /' "$OUT/background" | cat -v
echo "  missing ($(wc -l < "$OUT/missing")): what opening benign $type files always does, this one did not"; sed 's/^/    - /' "$OUT/missing" | cat -v
status yes
[ -s "$OUT/new" ] || [ -s "$OUT/missing" ] && exit 3
exit 0
