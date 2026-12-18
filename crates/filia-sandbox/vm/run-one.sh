#!/bin/sh
# Opens one file with one program in a fresh, single-use VM (prototype).
#   run-one.sh SAMPLE TOOL [TYPE]      TOOL: bsdtar 7z unzip unrar open probe
#                                            netprobe (a test program)
# Env:
#   VERSION            installed image (default dev); IMG overrides the folder
#   MACHINE            microvm (default) or q35
#   MEM, TIMEOUT       guest MiB (1024; 2560 for "open"), time limit in s (300)
#   UIDSLOT=n          run QEMU as a host uid of its own: subordinate uid
#                      base+n-1 (needs /etc/subuid, newuidmap). Without it
#                      QEMU runs as the calling user.
#   LIMITS=0           no systemd scope (memory, tasks, CPU caps)
#   VIEW=usr           QEMU sees all of /usr (default: only its binary,
#                      libraries and firmware)
#   NET                the sample VM always has a network card that leads only
#                      to a sink VM: every DNS name, address and port answers
#                      there; the wire is recorded on both ends and
#                      summarised (net-report.sh). NET=0 (no card at all) is
#                      for diagnosing only.
#   TRACE=strace       the old trace (strace as the program's user) instead of
#                      the eBPF sensor (root in the guest, invisible to it)
#   BASELINE=DIR       what each program always does (baseline.sh); default
#                      the installed image's folder + ".baseline". The report
#                      shows only what is not in it.
#   ITEMS_TO=FILE      also write the run's behaviour items there (baseline.sh)
#   OUTDIR=DIR         also unpack the results (the extraction folder) there
#   SINK=shared|own    with NET=1: the shared sink of sink-pool.sh (default
#                      when it runs), or a sink VM of this run's own (the
#                      strongest isolation, one more boot per run)
#   FILIA_IMG_CHECKED=1  image hashes already checked by the batch
#   DEBUG=1            kernel log also on a serial port (debug.log)
#   KEEP=1             keep the work folder
#
# The jail is vmlib.sh (layers 1-5); inside, the program runs as an
# unprivileged user under strace. The host never mounts a disk the guest
# wrote: the results disk is read as a tar stream, the scratch disk is kept
# for a user-space reader (later).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SAMPLE=$1; TOOL=$2; TYPE=${3:-bin}
# "open" runs every viewer of a type, headless browsers included: 2.5 GiB
[ "$TOOL" = open ] && MEM=${MEM:-2560}
MEM=${MEM:-1024}; TIMEOUT=${TIMEOUT:-300}
. "$HERE/vmlib.sh"
[ -f "$SAMPLE" ] || { echo "not a regular file: $SAMPLE" >&2; exit 2; }
check_image
[ -n "${UIDSLOT:-}" ] && { check_slot "$UIDSLOT"; echo "== QEMU runs as host uid $(host_uid "$UIDSLOT") (slot $UIDSLOT)"; }

W=$(mktemp -d "${TMPDIR:-/tmp}/filia-vm.XXXXXX")
RUN=$(basename "$W" | tr -cd 'A-Za-z0-9')
SINK_PID=""
stop_sink() { [ -z "$SINK_PID" ] || { kill "$SINK_PID" 2>/dev/null || true; wait "$SINK_PID" 2>/dev/null || true; SINK_PID=""; }; }
# (files a VM uid owns can still be removed: the folder is the caller's)
cleanup() { stop_sink; [ "${KEEP:-0}" = 1 ] || rm -rf "$W"; }
trap cleanup EXIT

# --- the run's files ---------------------------------------------------------
LEN=$(stat -L -c %s "$SAMPLE")
# The sample as a read-only raw disk; QEMU wants whole sectors, so a padded
# copy for the prototype (the Rust version streams it through a pipe/NBD).
cp "$SAMPLE" "$W/sample.raw"; truncate -s %512 "$W/sample.raw"
[ "$LEN" -gt 0 ] || truncate -s 512 "$W/sample.raw"
chmod 0444 "$W/sample.raw"
truncate -s 20G "$W/scratch.ext4"; mkfs.ext4 -q -F -O ^has_journal "$W/scratch.ext4"
truncate -s 20G "$W/results.raw"
for f in control trace output debug; do : >"$W/$f.log"; done
prepare_dir "$W"
if [ -n "${UIDSLOT:-}" ]; then
  # the VM's uid owns its writable files; the caller (inner 0) keeps read
  # access through the group
  mapped sh -c "chown $UIDSLOT:0 '$W'/scratch.ext4 '$W'/results.raw '$W'/*.log \
    && chmod 0660 '$W'/scratch.ext4 '$W'/results.raw '$W'/*.log"
  chmod 0755 "$W"
fi

# --- the network (NET=1) -------------------------------------------------------
NET=${NET:-1}
if [ "$NET" = 1 ]; then
  POOL=${FILIA_SINK_DIR:-${TMPDIR:-/tmp}/filia-sink-$(id -un)}
  # the shared sink is alive: its process runs and its heartbeat (every 2 s) is fresh
  pool_alive() {
    [ -f "$POOL/pid" ] && kill -0 "$(cat "$POOL/pid")" 2>/dev/null \
      && [ $(( $(date +%s) - $(stat -c %Y "$POOL/control.log") )) -le 6 ]
  }
  if [ -z "${SINK:-}" ]; then pool_alive && SINK=shared || SINK=own; fi
  # the sample's end of the wire: a folder the sample VM writes its capture
  # into (setgid: files belong to the caller's group, which every VM keeps)
  mkdir -m 2770 "$W/net"
  case $SINK in
    shared)
      pool_alive || { echo "no shared sink running (sink-pool.sh start)" >&2; exit 2; }
      "$HERE/sink-pool.sh" maintain
      # a free slot, held for the whole run (fd 8)
      slots=$(cat "$POOL/slots"); SS=""
      while [ -z "$SS" ]; do
        i=0; while [ "$i" -lt "$slots" ]; do
          exec 8>"$POOL/slot$i.lock"
          if flock -n 8; then SS=$i; break; fi
          i=$((i + 1))
        done
        [ -n "$SS" ] || sleep 0.1
      done
      # a fresh network namespace and services in that slot, for this run
      "$HERE/sink-pool.sh" send reset "$SS" "$RUN"
      i=0; until grep -q "^FILIA:slot $SS ready $RUN" "$POOL/control.log"; do
        i=$((i + 1)); [ $i -lt 200 ] || { echo "sink slot $SS did not reset" >&2; echo "sink slot $SS did not reset" >"$POOL/recycle"; exit 1; }
        sleep 0.05
      done
      WIRE=$POOL/slot$SS.sock
      echo "== network: shared sink, slot $SS, run $RUN" ;;
    own)
      SS=0; RUN=boot
      for f in control dns tcp; do : >"$W/net/sink-$f.log"; done
      SSLOT=""; [ -n "${UIDSLOT:-}" ] && SSLOT=$((UIDSLOT + 1))
      [ -n "$SSLOT" ] && mapped sh -c "chown $SSLOT:0 '$W'/net/*.log && chmod 0660 '$W'/net/*.log"
      BINDS="--bind $W/net /vm/net"
      APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 filia.role=sink filia.slots=1"
      DEVS="-device $SER $(console 0 net/sink-control.log) $(console 1 net/sink-dns.log) $(console 2 net/sink-tcp.log) \
-netdev stream,id=n0,server=on,addr.type=unix,addr.path=/vm/net/wire.sock \
-object filter-dump,id=d0,netdev=n0,file=/vm/net/sink.pcap \
-device $NETDEV,netdev=n0,mac=52:54:00:00:03:00"
      # exec: $! is the timeout process, and stopping it ends the chain to QEMU
      (EXEC=exec launch "$W" "$SSLOT" "$IMG/sink.ext4" "$IMG/sink-vmlinuz" "$IMG/sink-initrd" 384 $((TIMEOUT + 60))) \
        >"$W/net/sink-qemu.log" 2>&1 &
      SINK_PID=$!
      i=0; until grep -q '^FILIA:sink ready' "$W/net/sink-control.log" 2>/dev/null; do
        grep -q '^FILIA:error' "$W/net/sink-control.log" 2>/dev/null && { echo "sink VM failed:" >&2; grep -a '^FILIA:error' "$W/net/sink-control.log" >&2; exit 1; }
        i=$((i + 1))
        if [ $i -ge 300 ] || ! kill -0 "$SINK_PID" 2>/dev/null; then
          echo "sink VM did not come up:" >&2; cat "$W/net/sink-qemu.log" "$W/net/sink-control.log" >&2; exit 1
        fi
        sleep 0.05
      done
      WIRE=$W/net/wire.sock
      echo "== network: own sink VM" ;;
    *) echo "SINK: shared or own" >&2; exit 2 ;;
  esac
fi

# --- the sample VM -------------------------------------------------------------
BINDS="--ro-bind $W/sample.raw /vm/sample.raw --bind $W/scratch.ext4 /vm/scratch.ext4 \
--bind $W/results.raw /vm/results.raw --bind $W/control.log /vm/control.log \
--bind $W/trace.log /vm/trace.log --bind $W/output.log /vm/output.log --bind $W/debug.log /vm/debug.log"
APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 \
filia.len=$LEN filia.type=$TYPE filia.tool=$TOOL filia.timeout=$TIMEOUT"
[ -n "${DEBUG:-}" ] && APPEND="$APPEND console=ttyS0"
[ -n "${TRACE:-}" ] && APPEND="$APPEND filia.trace=$TRACE"
DEVS="$(disk sample /vm/sample.raw on) $(disk scratch /vm/scratch.ext4 off) $(disk results /vm/results.raw off) \
-device $SER $(console 0 control.log) $(console 1 trace.log) $(console 2 output.log)"
if [ "$NET" = 1 ]; then
  BINDS="$BINDS --bind $W/net /vm/net --bind $WIRE /vm/net/wire.sock"
  APPEND="$APPEND filia.net=1"
  DEVS="$DEVS -netdev stream,id=n0,server=off,addr.type=unix,addr.path=/vm/net/wire.sock \
-object filter-dump,id=d0,netdev=n0,file=/vm/net/sample.pcap \
-device $NETDEV,netdev=n0,mac=52:54:00:12:34:56"
fi
T0=$(date +%s.%N)
set +e
launch "$W" "${UIDSLOT:-}" "$IMG/rootfs.ext4" "$IMG/vmlinuz" "$IMG/initrd" "$MEM" $((TIMEOUT + 60))
RC=$?
set -e
T1=$(date +%s.%N)

# --- the sink's side of this run -------------------------------------------------
if [ "$NET" = 1 ]; then
  if [ "$SINK" = shared ]; then
    sleep 0.2   # the sink logs a connection when it closes
    grep -a "^s$SS $RUN " "$POOL/dns.log" >"$W/net/sink-dns.log" || true
    grep -a "^FILIA-TCP s$SS $RUN " "$POOL/tcp.log" >"$W/net/sink-tcp.log" || true
    python3 -I "$HERE/pcap-slice.py" "$POOL/slot$SS.pcap" "$W/net/sink.pcap" "$T0" "$(awk "BEGIN{printf \"%.3f\", $T1 + 0.5}")" >/dev/null
    ( flock 9; echo $(( $(cat "$POOL/runs") + 1 )) >"$POOL/runs" ) 9>"$POOL/runs.lock"
  else
    stop_sink
  fi
fi

echo "== qemu exit $RC, wall $(awk "BEGIN{printf \"%.2f\", $T1 - $T0}") s ($MACHINE, ${MEM} MiB)"
echo "== control (kernel messages and FILIA: lines from init)"
tr -d '\r' <"$W/control.log" | head -20 | cat -v
echo "== program output (escaped, first 20 lines)"
head -20 "$W/output.log" | cat -v
echo "== results (tar listing)"
tar -tvf "$W/results.raw" 2>&1 | head -20 | cat -v
if [ -n "${OUTDIR:-}" ]; then
  mkdir -p "$OUTDIR" && tar -xf "$W/results.raw" -C "$OUTDIR" --no-same-owner --no-same-permissions 2>/dev/null || true
fi

# --- what the run did: sensor, scratch disk, network; then the baseline ---------
: >"$W/items.trace"; : >"$W/items.net"
if [ "${TRACE:-}" = strace ]; then
  echo "== trace: strace, $(wc -l <"$W/trace.log") lines (not summarised)"
else
  echo "== sensor (trace-report.sh)"
  "$HERE/trace-report.sh" "$W/trace.log" "$W/items.trace"
fi
echo "== written in the VM outside the extraction folder (scratch-report.sh)"
"$HERE/scratch-report.sh" "$W/scratch.ext4" "$W/items.fs"
if [ "$NET" = 1 ]; then
  echo "== network (net-report.sh: both ends of the wire and the sink's logs)"
  "$HERE/net-report.sh" "$W/net" "$W/items.net" | tee "$W/net/report.txt"
  # an anomaly retires the shared sink (sink-pool.sh maintain recycles it)
  if [ "$SINK" = shared ] && grep -q '^  WIRE:' "$W/net/report.txt"; then
    echo "run $RUN: the two captures differ" >"$POOL/recycle"
  fi
fi
cat "$W/items.trace" "$W/items.fs" "$W/items.net" | sort -u >"$W/items"
[ -n "${ITEMS_TO:-}" ] && cp "$W/items" "$ITEMS_TO"
BL=${BASELINE:-$IMG.baseline}/$TOOL-$TYPE.items
if [ -f "$BL" ]; then
  comm -23 "$W/items" "$BL" >"$W/items.new"
  echo "== new this time: $(wc -l <"$W/items.new") (and $(comm -12 "$W/items" "$BL" | wc -l) that $TOOL always shows on a $TYPE file)"
  cat -v "$W/items.new" | sed 's/^/  /'
else
  echo "== no baseline for $TOOL on $TYPE ($BL): all $(wc -l <"$W/items") items are shown above (baseline.sh)"
fi
[ -n "${DEBUG:-}" ] && { echo "== debug (serial, last 15 lines)"; tail -15 "$W/debug.log" | cat -v; }
[ "${KEEP:-0}" = 1 ] && echo "kept: $W"
exit 0
