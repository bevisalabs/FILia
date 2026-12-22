#!/bin/sh
# The shared sink VM of network runs (prototype): one jailed, long-running
# sink that serves SLOTS sample VMs at a time, so a network run does not wait
# for a sink to boot.
#   sink-pool.sh start [SLOTS]   start it (default 4 slots), wait until ready
#   sink-pool.sh stop            stop it and remove its folder
#   sink-pool.sh stop-idle       the same, unless a run uses it now (then it is left running
#                                until its maximum age; for a batch that started it, filia)
#   sink-pool.sh status          alive?, slots, runs, age (exit 1 if not alive)
#   sink-pool.sh maintain        recycle it when due, if no slot is in use
#   sink-pool.sh send CMD...     send a command line to the sink (reset SLOT RUN)
# Env: FILIA_SINK_DIR (its folder, default ${TMPDIR:-/tmp}/filia-sink-$USER;
#      not under /run/user: the sink's uid must be able to reach it),
#      SINK_UIDSLOT (its host uid slot, default 65000, the Linux runs' sink; 65001 for
#      the Android runs' sink; empty: the caller's uid; vmlib.sh lists all slots),
#      SINK_MAX_RUNS (500), SINK_MAX_AGE (s, 3600), VERSION/IMG as run-one.sh,
#      SINK_SAMPLE_IPS (extra sample addresses per slot, comma list).
#
# Layout (the sink QEMU never gets a folder it can write to that the host
# trusts; review 18 Dec 2026, A1):
#   STATE/        the caller's (0711): pid, slots, runs, started, recycle,
#                 locks, the seccomp filter and mount points. Never in a jail.
#   STATE/io/     the caller's (0711): control.log dns.log tcp.log slotN.pcap,
#                 made here and owned by the sink's uid (0600, read for the
#                 caller by ACL), each bound into the jail on its own: the sink
#                 can write them but cannot create, rename or replace files.
#   STATE/sock/   sockets only (the sink's uid may create them there by ACL);
#                 the host only connect()s to ctl.sock; a run's sample uid gets
#                 rw on its slot's socket by ACL for the run.
#
# Why sharing is acceptable (docs/ANALYSIS-HOST.md section 7): the verdict
# of a run comes from the capture written by that run's own sample QEMU;
# the sink only answers and adds detail. Each slot is its own network card
# and namespace in the sink, reset before every run. The sink is recycled
# after SINK_MAX_RUNS runs or SINK_MAX_AGE seconds, and as soon as a run
# flags an anomaly (STATE/recycle).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
STATE=${FILIA_SINK_DIR:-${TMPDIR:-/tmp}/filia-sink-$(id -un)}
SLOT=${SINK_UIDSLOT-65000}
MAX_RUNS=${SINK_MAX_RUNS:-500}; MAX_AGE=${SINK_MAX_AGE:-3600}
. "$HERE/vmlib.sh"
# the pool's own files (pid, slots, runs, locks, the filter) are the caller's
# alone; STATE, io/ and sock/ stay 0711 because the sink's uid and each run's
# sample uid must pass through them, and every file in them that a VM uses is
# granted on its own (io files: the sink's uid; sockets: by ACL)
umask 077

# a number from a file only the caller can write (never shell arithmetic on
# anything a VM can write)
num() { v=$(head -c 20 "$1" 2>/dev/null | tr -cd 0-9); echo "${v:-0}"; }
ours() { [ -d "$STATE" ] && [ ! -L "$STATE" ] && [ "$(stat -c %u "$STATE")" = "$(id -u)" ]; }

alive() {
  ours && [ -f "$STATE/ready" ] && [ -f "$STATE/pid" ] && kill -0 "$(num "$STATE/pid")" 2>/dev/null || return 1
  # draining: due for recycling, no new runs (they take a sink of their own)
  [ ! -e "$STATE/draining" ] || return 1
  # the heartbeat comes every 2 s
  [ $(( $(date +%s) - $(stat -c %Y "$STATE/io/control.log") )) -le 6 ]
}
send() {
  python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
s.sendall((" ".join(sys.argv[2:]) + "\n").encode()); s.close()' "$STATE/sock/ctl.sock" "$@"
}

start() {
  slots=${1:-4}
  case $slots in ''|*[!0-9]*) echo "SLOTS: a number" >&2; exit 2;; esac
  [ "$slots" -ge 1 ] && [ "$slots" -le 20 ] || { echo "SLOTS: 1..20" >&2; exit 2; }
  if alive; then echo "sink already running: $STATE"; return 0; fi
  check_image; check_limits
  [ -n "$SLOT" ] && check_slot "$SLOT"
  stop_quiet
  [ ! -e "$STATE" ] || { echo "$STATE exists and is not ours: remove it" >&2; exit 2; }
  mkdir -m 0711 "$STATE" "$STATE/io" "$STATE/sock"
  prepare_dir "$STATE"
  echo "$slots" >"$STATE/slots"; echo 0 >"$STATE/runs"; date +%s >"$STATE/started"
  io="control.log dns.log tcp.log"
  i=0; while [ "$i" -lt "$slots" ]; do io="$io slot$i.pcap"; i=$((i + 1)); done
  BINDS=""
  for f in $io; do : >"$STATE/io/$f"; BINDS="$BINDS --bind $STATE/io/$f /vm/io/$f"; done
  BINDS="$BINDS --bind $STATE/sock /vm/sock"
  if [ -n "$SLOT" ]; then
    # shellcheck disable=SC2046
    slot_files "$SLOT" $(for f in $io; do echo "$STATE/io/$f"; done)
    mapped setfacl -m "u:$SLOT:rwx" "$STATE/sock"
  fi
  mem=$((256 + 64 * slots))
  APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 filia.role=sink filia.slots=$slots"
  # SINK_SAMPLE_IPS: more sample addresses per slot (comma list), e.g. 192.168.144.2 for an
  # Android guest's mobile link (its gateway and DNS server are then the sink)
  case ${SINK_SAMPLE_IPS:-} in '') ;; *[!0-9.,]*) echo "SINK_SAMPLE_IPS: IPv4 addresses, comma-separated" >&2; exit 2 ;;
    *) APPEND="$APPEND filia.sample_ips=$SINK_SAMPLE_IPS" ;; esac
  DEVS="-device $SER $(console 0 io/control.log) $(console 1 io/dns.log) $(console 2 io/tcp.log) \
-chardev socket,id=c3,path=/vm/sock/ctl.sock,server=on,wait=off -device virtconsole,chardev=c3,nr=3"
  i=0; while [ "$i" -lt "$slots" ]; do
    DEVS="$DEVS -netdev stream,id=n$i,server=on,addr.type=unix,addr.path=/vm/sock/slot$i.sock \
-object filter-dump,id=d$i,netdev=n$i,file=/vm/io/slot$i.pcap \
-device $NETDEV,netdev=n$i,mac=$(printf '52:54:00:00:03:%02x' "$i")"
    i=$((i + 1))
  done
  # detached: it outlives this script; the hard limit is its maximum age
  (exec 19>&- 7>&- 8>&-; DETACH=1 EXEC=exec launch "$STATE" "$SLOT" "$IMG/sink.ext4" "$IMG/sink-vmlinuz" "$IMG/sink-initrd" "$mem" $((MAX_AGE + 300))) \
    >"$STATE/qemu.log" 2>&1 </dev/null &
  echo $! >"$STATE/pid"
  i=0; until grep -q '^FILIA:sink ready' "$STATE/io/control.log"; do
    grep -q '^FILIA:error' "$STATE/io/control.log" && { echo "sink failed:" >&2; grep -a '^FILIA:error' "$STATE/io/control.log" | cat -v >&2; stop_quiet; exit 1; }
    i=$((i + 1))
    if [ $i -ge 300 ] || ! kill -0 "$(num "$STATE/pid")" 2>/dev/null; then
      echo "sink did not come up:" >&2; cat -v "$STATE/qemu.log" "$STATE/io/control.log" >&2; stop_quiet; exit 1
    fi
    sleep 0.05
  done
  # the host may connect to the control socket (the sink's uid made it)
  [ -n "$SLOT" ] && sock_acl u:0:rw "$STATE/sock/ctl.sock"
  # runs use the pool only from here on (everything set up, ACL included)
  date +%s >"$STATE/ready"
  echo "sink running: $slots slots, $STATE$( [ -n "$SLOT" ] && echo ", host uid $(host_uid "$SLOT")")"
}
stop_quiet() {
  ours || return 0
  if [ -f "$STATE/pid" ]; then
    p=$(num "$STATE/pid"); [ "$p" -gt 1 ] && kill "$p" 2>/dev/null || true
    i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
  fi
  # files a VM uid owns are removed as the caller via the mapping
  mapped rm -rf "$STATE" 2>/dev/null || rm -rf "$STATE"
}
status() {
  if alive; then
    echo "alive: $(num "$STATE/slots") slots, $(num "$STATE/runs") runs, $(( $(date +%s) - $(num "$STATE/started") )) s old$( [ -e "$STATE/recycle" ] && echo ', recycle requested')"
  else echo "not running"; return 1; fi
}
maintain() {
  ours || return 0
  # a pool that died (or reached its hard limit): remove it
  if ! { [ -f "$STATE/pid" ] && kill -0 "$(num "$STATE/pid")" 2>/dev/null; }; then
    exec 19>"$STATE.lock"; flock -x -n 19 || return 0
    slots=$(num "$STATE/slots"); echo "the sink is gone: starting a new one" >&2
    stop_quiet; start "${slots:-4}" >&2; exec 19>&-; return 0
  fi
  age=$(( $(date +%s) - $(num "$STATE/started") )); runs=$(num "$STATE/runs")
  [ "$runs" -ge "$MAX_RUNS" ] || [ "$age" -ge "$MAX_AGE" ] || [ -e "$STATE/recycle" ] || return 0
  # only when no run uses the pool: runs hold "$STATE.lock" shared for their
  # whole run (a lock beside the folder: it survives the recycling)
  exec 19>"$STATE.lock"
  if ! flock -x -n 19; then
    # under constant load the lock is never free: stop taking new runs, the
    # ones in progress finish, and the next maintain recycles (drain)
    [ -e "$STATE/draining" ] || { date +%s >"$STATE/draining"; echo "recycle due: draining (no new runs on this sink)" >&2; }
    return 0
  fi
  slots=$(num "$STATE/slots")
  echo "recycling the sink (runs $runs, age $age s$( [ -e "$STATE/recycle" ] && echo ", $(head -c 200 "$STATE/recycle" | cat -v)"))" >&2
  stop_quiet; start "$slots" >&2
  exec 19>&-
  return 0
}

case ${1:-} in
  start) start "${2:-4}" ;;
  stop) stop_quiet ;;
  stop-idle)
    # runs hold "$STATE.lock" shared for their whole run (run-one.sh)
    if ours; then
      exec 9>"$STATE.lock"
      if flock -x -n 9; then stop_quiet; else echo "in use by another run: left running (it ends at its maximum age)"; fi
    fi ;;
  status) status ;;
  maintain) maintain ;;
  send) shift; send "$@" ;;
  *) sed -n '2,11p' "$0"; exit 2 ;;
esac
