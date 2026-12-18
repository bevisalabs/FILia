#!/bin/sh
# Summarises the eBPF sensor's events of one run (prototype).
#   trace-report.sh TRACE.log ITEMS-OUT
# TRACE.log: "SEQ NSECS PID UID COMM EVENT DETAILS" lines, "FILIA-HB SEQ"
# heartbeats, "FILIA-SENSOR ready|end" (sensor.bt). Writes one item per line
# to ITEMS-OUT for the baseline (paths normalised: /proc/<pid>, numbers and
# random names), and prints the findings plus the sensor's integrity: start
# and end seen, sequence without gaps, a heartbeat at least every 3 s.
# The lines come from the guest: everything shown is escaped (cat -v).
set -eu
TR=$1; OUT=$2
tr -d '\r' <"$TR" | awk -v out="$OUT" '
  function norm(p) {
    gsub(/\/proc\/[0-9]+\//, "/proc/#/", p)
    gsub(/[A-Za-z0-9_]*[0-9][A-Za-z0-9_]*/, "#", p)      # tokens with digits: pids, random names
    return p
  }
  function item(s) { items[s]++ }
  function hex(h,   i, c, v) {                         # "0x241" -> 577 (POSIX awk, no strtonum)
    h = tolower(h); sub(/^0x/, "", h); v = 0
    for (i = 1; i <= length(h); i++) { c = index("0123456789abcdef", substr(h, i, 1)) - 1; v = v * 16 + c }
    return v
  }
  function bit(v, b) { return int(v / b) % 2 }
  /^FILIA-SENSOR ready/ { ready = 1; next }
  /^FILIA-SENSOR end/   { ended = 1; next }
  /^FILIA-HB / { hb++; next }
  $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
    seq = $1 + 0; n++
    if (last && seq != last + 1) gaps += seq - last - 1
    last = seq
    if (!first_ns) first_ns = $2; last_ns = $2
    ev = $6; comm = $5
    if (ev == "exec")      { item("exec " $7) }
    else if (ev == "connect" && $7 == "inet") { item("net-connect " $8) }
    else if (ev == "connect") { item("net-connect family-" $9) }
    else if (ev == "sendto")  { item("net-sendto " $8) }
    else if (ev == "socket")  { item("net-socket " $7 "/" $8) }
    else if (ev == "bind" || ev == "listen") { item("net-" ev) }
    else if (ev == "call")    { c = $7; sub(/.*sys_enter_/, "", c); item("call " c) }
    else if (ev == "signal")  { item("crash signal-" $7 " " comm) }
    else if (ev == "kill")    { item("kill signal-" $8) }
    else if (ev == "mprotect-exec" || ev == "mmap-anon-exec") { item("exec-memory " comm) }
    else if (ev == "symlink" || ev == "hardlink") { p = $7; if (p !~ /^\/sandbox\/out\//) item("link " norm(p) " -> " $9) }
    else if (ev == "setid-mode") { item("setid " norm($8)) }
    else if (ev == "rename" || ev == "unlink") { p = $7; if (p !~ /^\/sandbox\/out\// && p !~ /^[^\/]/) item(ev " " norm(p)) }
    else if (ev == "open") {
      fl = hex($7); p = $8
      if (p == "") next                                     # the sensor could not read the path
      sens = (p ~ /^\/etc\/(shadow|gshadow|sudoers)/ || p ~ /^\/root/ || p ~ /\.ssh\// || p ~ /^\/proc\/[0-9]+\/mem/ || p ~ /^\/proc\/kcore/ || p ~ /^\/dev\/(mem|kmem|kvm|vd)/ || p ~ /^\/sys\/kernel\//)
      if (sens) item("open-sensitive " norm(p))
      else if (fl % 4 || bit(fl, 64) || bit(fl, 512)) {    # O_WRONLY/O_RDWR, O_CREAT, O_TRUNC
        if (p !~ /^\/sandbox\/out\// && p !~ /^[^\/]/ && p !~ /^\/dev\/(null|tty|pts)/) item("open-write " norm(p))
      }
    }
  }
  END {
    for (s in items) print s > out
    secs = (last_ns - first_ns) / 1e9
    printf "sensor: %s, %d events, %d heartbeats", (ready ? "ready" : "NOT READY"), n, hb
    printf "%s%s\n", (ended ? ", ended" : ", NO END"), (gaps ? ", " gaps " EVENTS MISSING" : ", no gaps")
    if (!ready || !ended || gaps || (secs > 3 && hb < secs / 3)) print "  TRACE: the sensor was stopped, silenced or lost events (monitor tampered)"
  }
'
sort -o "$OUT" "$OUT"
if [ -s "$OUT" ]; then cat -v "$OUT" | sed 's/^/  /'; else echo "  no events beyond normal reads"; fi
