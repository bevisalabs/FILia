#!/bin/sh
# Runs FILia's own M6 steganalysis model (tool "steganalysis", opt-in,
# EXPERIMENTAL and UNCALIBRATED) on every JPEG below a folder, each file in a
# fresh single-use VM (run-one.sh), and writes a summary sorted by score.
#   stego-batch.sh DIR OUTDIR
# OUTDIR gets summary.csv and summary.json (one row per file: path, size,
# QF estimate, tiles, S_spread, S_local, method guess, payload bin, time;
# highest S_local first), report.html (the table and a heatmap per file,
# offline, no script), and runs/ (each run's report) and json/.
# Files that are not JPEGs (by their first bytes, not their name) are listed
# as "not-jpeg" and not run; nothing in DIR is written, moved or deleted.
# Env:
#   VERSION, MODELS, CPUS, TIMEOUT, MEM   passed to run-one.sh
#                    (CPUS default 2 here: a 12-MP photo is ~600 tiles)
#   JOBS=n           files at the same time (default 1; each VM takes CPUS vCPUs)
#   UIDSLOT=n        QEMU as host uids of their own: the runs take the slots
#                    n .. n+JOBS-1, each held by a lock while a run uses it
#                    ($TMPDIR/filia-stego-slots-UID, shared by every batch of
#                    this user), so parallel runs never share a uid. Use the
#                    range ANALYSIS-HOST 6.2 keeps for this script: 2000-2999
#   MODE=container   development only, never with hostile files: the same
#                    stego-detect in a container of the image (IMAGE, default
#                    filia-sandbox-vm-sample:$VERSION; --network=none, read-only,
#                    no capabilities) instead of a VM per file
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
MODE=${MODE:-vm}; JOBS=${JOBS:-1}

# take_slot: the first free slot of UIDSLOT .. UIDSLOT+JOBS-1 (a lock on fd 6,
# held until this file's run ends; waits while another batch holds them all)
take_slot() {
  d=${TMPDIR:-/tmp}/filia-stego-slots-$(id -u)
  mkdir -p "$d"
  if [ -L "$d" ] || [ "$(stat -c %u "$d")" != "$(id -u)" ]; then echo "$d: not this user's" >&2; exit 2; fi
  chmod 0700 "$d"
  while :; do
    k=0
    while [ "$k" -lt "$JOBS" ]; do
      s=$((UIDSLOT + k))
      exec 6>"$d/$s.lock"
      if flock -n 6; then UIDSLOT=$s; export UIDSLOT; return 0; fi
      exec 6>&-; k=$((k + 1))
    done
    sleep 1
  done
}

# one FILE N: one file (stego-batch.sh calls itself through xargs with STEGO_BATCH_ONE=N)
one() {
  f=$1; n=$2
  printf '%s' "$f" >"$OUT/json/$n.path"
  stat -L -c %s "$f" >"$OUT/json/$n.size" 2>/dev/null || echo 0 >"$OUT/json/$n.size"
  if [ "$(head -c 3 "$f" | od -An -tx1 | tr -d ' \n')" != ffd8ff ]; then
    echo not-jpeg >"$OUT/json/$n.skip"; return 0
  fi
  if [ "$MODE" = vm ]; then
    [ -z "${UIDSLOT:-}" ] || take_slot
    STEGO_JSON="$OUT/json/$n.json" "$HERE/run-one.sh" "$f" steganalysis jpg >"$OUT/runs/$n.log" 2>&1 \
      || echo "run-one.sh failed: see runs/$n.log" >"$OUT/json/$n.skip"
  else
    IMAGE=${IMAGE:-filia-sandbox-vm-sample:${VERSION:-dev}}
    t=$(mktemp -d "${TMPDIR:-/tmp}/filia-stego.XXXXXX")
    cp "$f" "$t/input.jpg"; chmod 0644 "$t/input.jpg"; chmod 0755 "$t"
    docker run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
      --pids-limit=256 --memory=3g --cpus="$CPUS" -u 1000:1000 --tmpfs /tmp \
      --mount "type=bind,src=$t,dst=/in,readonly" --mount "type=bind,src=$MODELS,dst=/sandbox/models,readonly" \
      "$IMAGE" /opt/filia/stego-detect /in/input.jpg /sandbox/models >"$t/out.log" 2>/dev/null || true
    python3 -I "$HERE/stego-report.py" "$t/out.log" "$t/items" "$OUT/json/$n.json" >"$OUT/runs/$n.log"
    rm -rf "$t"
  fi
}
if [ -n "${STEGO_BATCH_ONE:-}" ]; then
  umask 077; one "$1" "$STEGO_BATCH_ONE"; exit 0
fi

[ $# -eq 2 ] || { echo "usage: stego-batch.sh DIR OUTDIR" >&2; exit 2; }
DIR=$1; OUT=$2
[ -d "$DIR" ] || { echo "not a folder: $DIR" >&2; exit 2; }
DIR=$(cd "$DIR" && pwd)   # absolute paths in the summary
case $MODE in vm|container) ;; *) echo "MODE: vm or container" >&2; exit 2 ;; esac
case $JOBS in ''|*[!0-9]*|0) echo "JOBS: a number >= 1" >&2; exit 2 ;; esac
case ${UIDSLOT:-1} in *[!0-9]*) echo "UIDSLOT: a number" >&2; exit 2 ;; esac
CPUS=${CPUS:-2}
MODELS=${MODELS:-${FILIA_MODELS:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/models}}
if ! { [ -f "$MODELS/installed.toml" ] && grep -q 'm6-jpeg-stego' "$MODELS/installed.toml"; }; then
  echo "no M6 model installed in $MODELS (models/m6/manifest.toml: filia models fill, bundle, install)" >&2; exit 2
fi
umask 077
mkdir -p "$OUT/runs" "$OUT/json"
OUT=$(cd "$OUT" && pwd)
export MODE OUT MODELS CPUS JOBS

# every regular file, symlinks not followed, numbered in a stable order
find "$DIR" -type f -print0 | sort -z >"$OUT/files.list"
total=$(tr -cd '\0' <"$OUT/files.list" | wc -c)
echo "stego-batch: $total file(s) below $DIR, mode $MODE, $JOBS at a time, $CPUS vCPU(s) each"
echo "EXPERIMENTAL, UNCALIBRATED model: raw scores, no threshold; a high score is a statistical trace, never proof"
# each file with its number, handed to this script again (STEGO_BATCH_ONE=N)
python3 -I -c '
import sys
data = open(sys.argv[1], "rb").read().split(b"\0")
for n, p in enumerate((p for p in data if p), 1):
    sys.stdout.buffer.write(str(n).encode() + b"\0" + p + b"\0")
' "$OUT/files.list" | xargs -0 -n 2 -P "$JOBS" sh -c '
  STEGO_BATCH_ONE=$1 "$0" "$2" || echo "  file $1: failed" >&2
  echo "  $1 of '"$total"' done"
' "$HERE/stego-batch.sh"
python3 -I "$HERE/stego-summary.py" "$OUT"
