#!/bin/sh
# Summarises the eBPF sensor's events of one run (prototype).
#   trace-report.sh TRACE.log ITEMS-OUT
# TRACE.log (filia-sensor, crates/filia-sensor): "SEQ NSECS PID UID COMM
# EVENT DETAILS ret=N" lines (ret=? when the call never returned),
# "FILIA-HB SEQ received= kernel= missing= lost= unreadable=" heartbeats,
# "FILIA-SENSOR ready" and "FILIA-SENSOR end <the same counters>". Writes one
# item per line to ITEMS-OUT for the baseline (paths normalised: /proc/<pid>,
# numbers and random names; a refused call is marked "(refused)", one that
# never returned "(no return)"), and prints the findings plus the sensor's
# integrity: start and end seen, lines without gaps, a heartbeat at least
# every 3 s, and no event missing, lost or unreadable in the kernel.
# The lines come from the guest: everything shown is escaped (cat -v).
set -eu
export LC_ALL=C
TR=$1; OUT=$2
tr -d '\r' <"$TR" | awk -v out="$OUT" '
  function norm(p) {          # known variable parts only (review A21)
    if (p ~ /^\/home\/sandbox\/(\.bashrc|\.profile|\.ssh|\.config\/autostart)/) return p
    gsub(/\/proc\/[0-9]+\//, "/proc/#/", p)
    gsub(/[0-9a-f]{16,}/, "#hex", p)
    gsub(/(^|[^0-9])[0-9]{4,}/, "&#", p); gsub(/[0-9]{4,}#/, "#", p)
    if (p ~ /^\/tmp\//) gsub(/[-._][A-Za-z0-9]{6,}/, "-X", p)
    return p
  }
  # the path as the kernel would read it, for matching (not for display):
  # //, /./ collapsed; /proc/self and /proc/thread-self as /proc/#
  function canon(p) {
    while (gsub(/\/\.\//, "/", p)) ;
    gsub(/\/+/, "/", p)
    sub(/^\/proc\/(self|thread-self)\//, "/proc/#/", p)
    gsub(/\/proc\/[0-9]+\//, "/proc/#/", p)
    return p
  }
  # inside the extraction folder only if absolute, under /sandbox/out, with no
  # ".." and not cut off (review A11: relative, ".." and long paths count
  # as outside)
  function inside(p) { return p ~ /^\/sandbox\/out\// && p !~ /(^|\/)\.\.(\/|$)/ && length(p) < 255 }
  function item(s) { items[s ret_note]++ }
  function counter(name,   i, f) {                       # "lost=3" from the end line
    for (i = 1; i <= NF; i++) if (index($i, name "=") == 1) { f = substr($i, length(name) + 2); return f + 0 }
    return 0
  }
  function hex(h,   i, c, v) {                         # "0x241" -> 577 (POSIX awk, no strtonum)
    h = tolower(h); sub(/^0x/, "", h); v = 0
    for (i = 1; i <= length(h); i++) { c = index("0123456789abcdef", substr(h, i, 1)) - 1; v = v * 16 + c }
    return v
  }
  function bit(v, b) { return int(v / b) % 2 }
  /^FILIA-SENSOR ready/ { ready = 1; next }
  /^FILIA-SENSOR end/   { ended = 1; missing = counter("missing"); lost = counter("lost"); unreadable = counter("unreadable"); next }
  /^FILIA-HB / { hb++; next }
  $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
    ret_note = ""
    if ($NF ~ /^ret=/) {
      r = substr($NF, 5); NF--
      # -115 EINPROGRESS (a non-blocking connect under way) and -11 EAGAIN are not refusals
      if (r == "?") ret_note = " (no return)"; else if (r + 0 < 0 && r + 0 != -115 && r + 0 != -11) ret_note = " (refused)"
    }
    seq = $1 + 0; n++
    if (last && seq != last + 1) gaps += seq - last - 1
    last = seq
    if (!first_ns) first_ns = $2; last_ns = $2
    ev = $6; comm = $5
    # a tracked process running as another uid than the program gained privileges (A16)
    if ($4 != "1000" && ev != "exit" && ev != "fork") item("privilege uid-" $4 " " comm)
    if (ev == "exec")      { item("exec " $7) }
    else if (ev == "connect" && ($7 == "inet" || $7 == "inet6")) { item("net-connect " $8) }
    else if (ev == "connect" && $7 == "unix") { item("net-connect unix " norm($8)) }
    else if (ev == "connect") { item("net-connect family-" $8) }
    else if (ev == "sendto")  { item("net-sendto " $8) }
    else if (ev == "socket")  { item("net-socket " $7 "/" $8) }
    else if (ev == "bind" || ev == "listen") { item("net-" ev) }
    else if (ev == "call")    { item("call " $7) }
    else if (ev == "signal")  { item("crash signal-" $7 " " comm) }
    else if (ev == "kill")    { item("kill signal-" $8) }
    else if (ev == "mprotect-exec" || ev == "mmap-anon-exec") { item("exec-memory " comm) }
    else if (ev == "symlink" || ev == "hardlink") { p = $7; t = $9; if (!inside(p) || t ~ /^\// || t ~ /\.\./) item("link " norm(p) " -> " t) }
    else if (ev == "setid-mode") { item("setid " norm($8)) }
    else if (ev == "rename" || ev == "unlink") { p = $7; if (!inside(p) && p !~ /^[^\/]/ || p ~ /\.\./) item(ev " " norm(p)) }
    else if (ev == "open" || ev == "open2") {
      if (ev == "open2") { fl = 2; p = $7 } else { fl = hex($7); p = $8 }
      if (p == "?") { item("path-unreadable " ev); next }
      if (length(p) >= 255) item("path-truncated")
      c = canon(p)
      sens = (c ~ /^\/etc\/(shadow|gshadow|sudoers)/ || c ~ /^\/root(\/|$)/ || c ~ /\.ssh\// || c ~ /^\/proc\/#\/(mem|environ|maps)/ || c ~ /^\/proc\/kcore/ || c ~ /^\/dev\/(mem|kmem|kvm|vd)/ || c ~ /^\/sys\/kernel\// || c ~ /^\/opt\/filia\// || c ~ /^\/etc\/ld\.so\.preload/)
      if (sens) item("open-sensitive " norm(c))
      else if (fl % 4 || bit(fl, 64) || bit(fl, 512)) {    # O_WRONLY/O_RDWR, O_CREAT, O_TRUNC
        if (p ~ /^[^\/]/) item("open-write rel:" norm(p))
        else if (!inside(p) && c !~ /^\/dev\/(null|tty|pts)/) item("open-write " norm(c))
      }
    }
  }
  END {
    for (s in items) print s > out
    secs = (last_ns - first_ns) / 1e9
    printf "sensor: %s, %d events, %d heartbeats", (ready ? "ready" : "NOT READY"), n, hb
    printf "%s%s", (ended ? ", ended" : ", NO END"), (gaps ? ", " gaps " LINES MISSING" : ", no gaps")
    printf ", kernel: %d missing, %d lost, %d unreadable\n", missing, lost, unreadable
    if (!ready || !ended || gaps || (secs > 3 && hb < secs / 3)) {
      print "  TRACE: the sensor was stopped, silenced or lost events (monitor tampered)"
      print "trace-incomplete tampered" > out
    } else if (missing || lost || unreadable) {
      print "  TRACE: the sensor could not record every event (trace incomplete)"
      print "trace-incomplete lost" > out
    }
  }
'
sort -o "$OUT" "$OUT"
if [ -s "$OUT" ]; then cat -v "$OUT" | sed 's/^/  /'; else echo "  no events beyond normal reads"; fi
