#!/bin/sh
# The shared sink VM of network runs (prototype): one jailed, long-running
# sink that serves SLOTS sample VMs at a time, so a network run does not wait
# for a sink to boot.
#   sink-pool.sh start [SLOTS]   start it (default 4 slots), wait until ready
#   sink-pool.sh stop            stop it and remove its folder
#   sink-pool.sh status          alive?, slots, runs, age (exit 1 if not alive)
#   sink-pool.sh maintain        recycle it when due, if no slot is in use
#   sink-pool.sh send CMD...     send a command line to the sink (reset SLOT RUN)
# Env: FILIA_SINK_DIR (its folder, default ${TMPDIR:-/tmp}/filia-sink-$USER;
#      not under /run/user: the sink's uid must be able to reach it),
#      SINK_UIDSLOT (its host uid slot, default 65000; empty: the caller's uid),
#      SINK_MAX_RUNS (500), SINK_MAX_AGE (s, 3600), VERSION/IMG as run-one.sh.
#
# Why sharing is acceptable (docs/ANALYSIS-HOST.md section 7): the verdict
# of a run comes from the capture written by that run's own sample QEMU;
# the sink only answers and adds detail. Each slot is its own network card
# and namespace in the sink, reset before every run, so samples never see
# each other or what an earlier sample left. The sink is recycled after
# SINK_MAX_RUNS runs or SINK_MAX_AGE seconds, and as soon as a run flags an
# anomaly (the file "recycle" in its folder).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
STATE=${FILIA_SINK_DIR:-${TMPDIR:-/tmp}/filia-sink-$(id -un)}
SLOT=${SINK_UIDSLOT-65000}
MAX_RUNS=${SINK_MAX_RUNS:-500}; MAX_AGE=${SINK_MAX_AGE:-3600}

alive() {
  [ -f "$STATE/pid" ] && kill -0 "$(cat "$STATE/pid")" 2>/dev/null || return 1
  # the heartbeat comes every 2 s
  [ $(( $(date +%s) - $(stat -c %Y "$STATE/control.log") )) -le 6 ]
}
send() {
  python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
s.sendall((" ".join(sys.argv[2:]) + "\n").encode()); s.close()' "$STATE/ctl.sock" "$@"
}

start() {
  slots=${1:-4}
  case $slots in ''|*[!0-9]*) echo "SLOTS: a number" >&2; exit 2;; esac
  [ "$slots" -ge 1 ] && [ "$slots" -le 20 ] || { echo "SLOTS: 1..20" >&2; exit 2; }
  if alive; then echo "sink already running: $STATE"; return 0; fi
  . "$HERE/vmlib.sh"   # only here: it costs ~0.1 s
  check_image
  [ -n "$SLOT" ] && check_slot "$SLOT"
  stop_quiet
  [ ! -e "$STATE" ] || { echo "$STATE exists and is not ours: remove it" >&2; exit 2; }
  mkdir -m 2770 "$STATE"
  prepare_dir "$STATE"
  for f in control dns tcp; do : >"$STATE/$f.log"; done
  echo "$slots" >"$STATE/slots"; echo 0 >"$STATE/runs"; date +%s >"$STATE/started"
  [ -n "$SLOT" ] && mapped sh -c "chown $SLOT:0 '$STATE'/control.log '$STATE'/dns.log '$STATE'/tcp.log && chmod 0660 '$STATE'/*.log"
  mem=$((256 + 64 * slots))
  BINDS="--bind $STATE /vm/state"
  APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 filia.role=sink filia.slots=$slots"
  DEVS="-device $SER $(console 0 state/control.log) $(console 1 state/dns.log) $(console 2 state/tcp.log) \
-chardev socket,id=c3,path=/vm/state/ctl.sock,server=on,wait=off -device virtconsole,chardev=c3,nr=3"
  i=0; while [ "$i" -lt "$slots" ]; do
    DEVS="$DEVS -netdev stream,id=n$i,server=on,addr.type=unix,addr.path=/vm/state/slot$i.sock \
-object filter-dump,id=d$i,netdev=n$i,file=/vm/state/slot$i.pcap \
-device $NETDEV,netdev=n$i,mac=$(printf '52:54:00:00:03:%02x' "$i")"
    i=$((i + 1))
  done
  # detached: it outlives this script; the hard limit is its maximum age
  (EXEC=exec launch "$STATE" "$SLOT" "$IMG/sink.ext4" "$IMG/sink-vmlinuz" "$IMG/sink-initrd" "$mem" $((MAX_AGE + 300))) \
    >"$STATE/qemu.log" 2>&1 </dev/null &
  echo $! >"$STATE/pid"
  i=0; until grep -q '^FILIA:sink ready' "$STATE/control.log"; do
    grep -q '^FILIA:error' "$STATE/control.log" && { echo "sink failed:" >&2; grep -a '^FILIA:error' "$STATE/control.log" >&2; stop_quiet; exit 1; }
    i=$((i + 1))
    if [ $i -ge 300 ] || ! kill -0 "$(cat "$STATE/pid")" 2>/dev/null; then
      echo "sink did not come up:" >&2; cat "$STATE/qemu.log" "$STATE/control.log" >&2; stop_quiet; exit 1
    fi
    sleep 0.05
  done
  echo "sink running: $slots slots, $STATE$( [ -n "$SLOT" ] && echo ", host uid $(host_uid "$SLOT")")"
}
stop_quiet() {
  [ -d "$STATE" ] && [ ! -L "$STATE" ] && [ "$(stat -c %u "$STATE")" = "$(id -u)" ] || return 0
  if [ -f "$STATE/pid" ]; then
    p=$(cat "$STATE/pid"); kill "$p" 2>/dev/null || true
    i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
  fi
  rm -rf "$STATE"
}
status() {
  if alive; then
    echo "alive: $(cat "$STATE/slots") slots, $(cat "$STATE/runs") runs, $(( $(date +%s) - $(cat "$STATE/started") )) s old$( [ -e "$STATE/recycle" ] && echo ', recycle requested')"
  else echo "not running"; return 1; fi
}
maintain() {
  alive || return 0
  age=$(( $(date +%s) - $(cat "$STATE/started") )); runs=$(cat "$STATE/runs")
  [ "$runs" -ge "$MAX_RUNS" ] || [ "$age" -ge "$MAX_AGE" ] || [ -e "$STATE/recycle" ] || return 0
  # only when no slot is in use: hold every slot lock while recycling
  slots=$(cat "$STATE/slots"); i=0; fd=20
  while [ "$i" -lt "$slots" ]; do
    eval "exec $fd>\"$STATE/slot$i.lock\""
    flock -n "$fd" || { echo "recycle due, slot $i in use: later" >&2; return 0; }
    i=$((i + 1)); fd=$((fd + 1))
  done
  echo "recycling the sink (runs $runs, age $age s$( [ -e "$STATE/recycle" ] && echo ", $(cat "$STATE/recycle")"))" >&2
  stop_quiet; start "$slots" >&2
}

case ${1:-} in
  start) start "${2:-4}" ;;
  stop) stop_quiet ;;
  status) status ;;
  maintain) maintain ;;
  send) shift; send "$@" ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
