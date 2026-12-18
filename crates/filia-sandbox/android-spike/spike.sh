#!/bin/bash
# FILia Android spike, Phase A (reports/Android integration plan.md, A.2.1-A.2.9).
#
#   ./spike.sh [STEP...]       STEP: precheck boot matrix resources parallel daemons
#                              avx2 triggers crash observe disk network all
#                              (default: precheck; "all" = everything in plan order)
#
# Everything runs in throwaway containers of the runner image
# (filia-android-cf-runner:latest, see runner/) with --network none: the guest
# never reaches the internet. Each invocation writes results/<timestamp>/report.md
# plus raw files. Re-runnable; a trap stops the device and removes the container.
#
# Environment (defaults):
#   NET=slirp        slirp: QEMU/crosvm user-mode net, needs NO host change.
#                    tap: Cuttlefish's taps/bridge/dnsmasq in the container's
#                    netns; needs /dev/net/tun (loads the tun module: README).
#   VSOCK=user       user: vhost-user-vsock (user space, no kernel vhost).
#                    kernel: /dev/vhost-vsock (loads vhost_vsock: README).
#   VMM=qemu_cli CPUS=4 MEM=4096   base configuration
#   BOOT_N=10 MATRIX_N=3           boots per config (A.2.1)
#   BOOT_TIMEOUT=1200              seconds per boot (nested, no VMCS shadowing)
#   DOCKER_CPUS=6                  CPU cap of a runner container
#   NET_MINUTES=10                 A.2.9 capture length
#   OLD_CF=, WEBP_POC=             optional: unpacked pre-2023-10 build + PoC file (A.2.6)
#   KEEP=0                         1: keep the device and container after the last step
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CF="$HERE/cf"
IMG="${IMG:-filia-android-cf-runner:latest}"
NET="${NET:-slirp}"; VSOCK="${VSOCK:-user}"
VMM="${VMM:-qemu_cli}"; CPUS="${CPUS:-4}"; MEM="${MEM:-4096}"
BOOT_N="${BOOT_N:-10}"; MATRIX_N="${MATRIX_N:-3}"; BOOT_TIMEOUT="${BOOT_TIMEOUT:-1200}"
DOCKER_CPUS="${DOCKER_CPUS:-6}"; NET_MINUTES="${NET_MINUTES:-10}"; KEEP="${KEEP:-0}"
OLD_CF="${OLD_CF:-}"; WEBP_POC="${WEBP_POC:-}"
RUN_ID="$(date +%Y%m%d-%H%M%S)"
OUT="$HERE/results/$RUN_ID"; REPORT="$OUT/report.md"
C="filia-android-cf-$RUN_ID"
mkdir -p "$OUT/home" "$OUT/qemu" "$OUT/raw"
SERIAL=""

log() { printf '[%s] %s\n' "$(date +%T)" "$*" | tee -a "$OUT/spike.log" >&2; }
rep() { printf '%s\n' "$*" >> "$REPORT"; }
code() { rep '```'; cat >> "$REPORT"; rep '```'; }

# ---------------------------------------------------------------- container
start_container() {
  local dev=(--device /dev/kvm) caps=() env=(-e CF_HOST_RESOURCES=0)
  if [ "$NET" = tap ]; then
    dev+=(--device /dev/net/tun --device /dev/vhost-net); caps+=(--cap-add NET_ADMIN --cap-add NET_RAW)
    env=(-e CF_HOST_RESOURCES=1 --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1)
  fi
  [ "$VSOCK" = kernel ] && dev+=(--device /dev/vhost-vsock)
  docker rm -f "$C" >/dev/null 2>&1
  docker run -d --name "$C" --network none --cpus "$DOCKER_CPUS" --shm-size 1g \
    "${dev[@]}" "${caps[@]}" "${env[@]}" ${DOCKER_EXTRA:-} \
    -v "$CF":/cf:ro -v "$HERE/qemu-wrap":/opt/qemu-wrap:ro -v "$HERE/samples":/samples:ro \
    -v "$HERE/tools":/tools:ro -v "$OUT":/out -v "$OUT/home":/work \
    ${OLD_CF:+-v "$OLD_CF":/oldcf:ro} "$IMG" >/dev/null || { log "docker run failed"; exit 1; }
  sleep 2
  docker ps --filter "name=^$C\$" --format '{{.Status}}' | grep -q Up || { docker logs "$C" >&2; log "container not up"; exit 1; }
  # writable host-tools dir: cvd replaces some host-package tools by symlinks to the
  # deb's versions (etc/debian_substitution_marker); /cf itself stays read-only
  docker exec -u cvd "$C" sh -c 'rm -rf /work/hostout && mkdir -p /work/hostout && cp -as /cf/. /work/hostout/ &&
    for f in /cf/*.img /cf/*.txt; do [ "$(stat -c %s "$f")" -lt 200000000 ] && cp --remove-destination "$f" /work/hostout/; done; true'
  # super.img (2 GB): a hardlink, made on the host side (assemble_cvd puts a lock file next to
  # it, so it must sit in a writable dir); the disk step replaces it by a real copy
  ln -f "$CF/super.img" "$OUT/home/hostout/super.img"
}
# via a non-exec'ing bash: launch_cvd reads /proc/<ppid>/exe, which must be inside the container
x()  { docker exec -u cvd -e HOME=/work -e ANDROID_HOST_OUT=/work/hostout -e ANDROID_PRODUCT_OUT=/cf -w /work "$C" bash -c '"$@"; rc=$?; exit $rc' _ "$@"; }
xr() { docker exec -u root "$C" "$@"; }
adb() { x timeout 120 /cf/bin/adb ${SERIAL:+-s "$SERIAL"} "$@"; }
sh_() { adb shell "$*"; }

cleanup() {
  local rc=$?
  docker ps --format '{{.Names}}' | grep -qx "$C" && xr chown -R "$(id -u):$(id -g)" /out >/dev/null 2>&1
  if [ "$KEEP" != 1 ] && docker ps -a --format '{{.Names}}' | grep -qx "$C"; then
    log "cleanup: stop_cvd, remove container $C"
    x timeout 120 /work/hostout/bin/stop_cvd >/dev/null 2>&1
    docker rm -f "$C" >/dev/null 2>&1
  fi
  # the per-run home holds GB of disk images and the 4 GiB guest-RAM file (qemu.mem); keep logs only
  find "$OUT/home" -xdev -type f -size +10M -delete 2>/dev/null
  log "report: $REPORT (exit $rc)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --------------------------------------------------------------- launch_cvd
HELP=""   # filled once in main (has_flag runs in subshells too)
has_flag() { grep -q "<name>$1</name>" <<<"$HELP"; }
base_flags() {
  local f=(--daemon --resume=false)
  has_flag report_anonymous_usage_stats && f+=(--report_anonymous_usage_stats=n)
  has_flag start_webrtc && f+=(--start_webrtc=false)
  has_flag vhost_user_vsock && f+=(--vhost_user_vsock=$([ "$VSOCK" = user ] && echo true || echo false))
  has_flag device_external_network && f+=(--device_external_network="$NET")
  has_flag vhost_net && f+=(--vhost_net=false)
  has_flag qemu_binary_dir && f+=(--qemu_binary_dir=/opt/qemu-wrap)
  has_flag system_image_dir && f+=(--system_image_dir=/work/hostout)
  printf '%s\n' "${f[@]}"
}
# boot LABEL VMM CPUS MEM [extra flags...] -> prints seconds, sets BOOT_RC
BOOT_RC=1
boot() {
  local label="$1" vmm="$2" cpus="$3" mem="$4"; shift 4
  local flags; mapfile -t flags < <(base_flags)
  local t0 t1 lg="$OUT/raw/launch-$label-$(date +%H%M%S).log"
  x timeout 120 /work/hostout/bin/stop_cvd >/dev/null 2>&1
  t0=$(date +%s.%N)
  timeout "$BOOT_TIMEOUT" docker exec -u cvd -e HOME=/work -e ANDROID_HOST_OUT=/work/hostout -e ANDROID_PRODUCT_OUT=/cf -w /work "$C" \
    bash -c '"$@"; rc=$?; exit $rc' _ /work/hostout/bin/launch_cvd "${flags[@]}" --vm_manager="$vmm" --cpus="$cpus" --memory_mb="$mem" "$@" </dev/null >"$lg" 2>&1
  BOOT_RC=$?
  if [ $BOOT_RC = 0 ]; then
    SERIAL="$(x /cf/bin/adb devices 2>/dev/null | awk 'NR>1 && $2=="device"{print $1; exit}')"
    local left=$(( BOOT_TIMEOUT + ${t0%.*} - $(date +%s) )) ok=0
    while [ $left -gt 0 ]; do
      [ "$(sh_ getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { ok=1; break; }
      sleep 5; left=$((left-5))
      [ -n "$SERIAL" ] || SERIAL="$(x /cf/bin/adb devices 2>/dev/null | awk 'NR>1 && $2=="device"{print $1; exit}')"
    done
    [ $ok = 1 ] || BOOT_RC=99
  fi
  t1=$(date +%s.%N)
  grep -iE 'illegal instruction|SIGILL|signal 4\b' "$lg" >> "$OUT/raw/sigill.txt" 2>/dev/null
  awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f\n", b-a}'
}
stop_dev() { x timeout 180 /work/hostout/bin/stop_cvd >/dev/null 2>&1 || xr pkill -9 -f 'run_cvd|qemu-system|crosvm' ; SERIAL=""; }
guest_ok() { [ "$(timeout 30 docker exec -u cvd -e HOME=/work "$C" /cf/bin/adb ${SERIAL:+-s "$SERIAL"} shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; }
vmm_pid() { xr pgrep -f 'qemu-system-x86_64|crosvm run' | head -1; }
mem_of() { # pid -> "rss_kb pss_kb"
  xr sh -c "awk '/^VmRSS/{r=\$2} END{printf \"%s \", r}' /proc/$1/status; awk '/^Pss:/{print \$2}' /proc/$1/smaps_rollup"
}
host_ps() { xr ps -eo pid,ppid,rss,etimes,comm,args --sort=-rss; }
note_load() { rep "Host load at $(date +%T): $(cut -d' ' -f1-3 /proc/loadavg), free MiB: $(free -m | awk '/Mem:/{print $7}') (other work runs on this machine; timings are nested and disturbed)"; }

# ---------------------------------------------------------------- steps
step_precheck() {
  rep "## Precheck"; note_load
  rep "CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2-); movbe/bmi2/avx2 present: $(for f in movbe bmi2 avx2; do grep -qw $f /proc/cpuinfo && printf '%s=yes ' $f || printf '%s=NO ' $f; done)"
  { echo "host: $(uname -r), $(nproc) vCPU, avx2: $(grep -c avx2 /proc/cpuinfo) cpus with avx2"
    for d in /dev/kvm /dev/vhost-vsock /dev/vhost-net /dev/net/tun; do ls -l $d 2>&1; done
    for m in kvm_intel tun vhost vhost_net vhost_vsock bridge; do printf 'module %-12s %s\n' $m "$([ -d /sys/module/$m ] && echo loaded || echo not-loaded)"; done
    echo "nested: $(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null)"
  } | code
  rep "Inside the runner:"
  { xr sh -c 'id cvd; ls -l /dev/kvm /dev/net/tun /dev/vhost-* 2>&1; dpkg -l cuttlefish-base cuttlefish-user | tail -2'
    x sh -c 'test -r /dev/kvm -a -w /dev/kvm && echo "kvm: rw ok for cvd" || echo "kvm: NO ACCESS"'
    x python3 -c 'import fcntl,os; f=os.open("/dev/kvm",os.O_RDWR); print("KVM_GET_API_VERSION =", fcntl.ioctl(f,0xAE00))'
  } 2>&1 | code
  printf '%s\n' "$HELP" > "$OUT/raw/assemble_run_cvd-helpxml.xml"
  rep "Flags used: \`$(base_flags | tr '\n' ' ')\` (all flags: raw/assemble_run_cvd-helpxml.xml; \`launch_cvd --help\` itself fails in cvd 1.60.2 with an XML parse error)"
}

step_boot() {   # A.2.1 base config BOOT_N times + crosvm BOOT_N times
  rep "## A.2.1 Boot timing"; note_load
  ensure_csv; local vmm
  for vmm in qemu_cli crosvm; do
    for i in $(seq 1 "$BOOT_N"); do boot_and_record "$vmm-${CPUS}c-${MEM}m" "$vmm" "$CPUS" "$MEM" "$i"; done
  done
  summarize_boots
}
ensure_csv() { [ -s "$OUT/boots.csv" ] || echo "label,vmm,cpus,mem,iter,rc,seconds,vmm_rss_kb,vmm_pss_kb" > "$OUT/boots.csv"; }
boot_and_record() {
  local label="$1" vmm="$2" cpus="$3" mem="$4" i="$5"; shift 5
  log "boot $label #$i"
  local s; s=$(boot "$label" "$vmm" "$cpus" "$mem" "$@")
  local p m="- -"; p=$(vmm_pid); [ -n "$p" ] && m=$(mem_of "$p")
  echo "$label,$vmm,$cpus,$mem,$i,$BOOT_RC,$s,${m% *},${m#* }" >> "$OUT/boots.csv"
  log "  rc=$BOOT_RC ${s}s rss/pss=$m"
  stop_dev
}
summarize_boots() {
  python3 -I - "$OUT/boots.csv" >> "$REPORT" <<'PY'
import csv, sys, statistics as st
rows = list(csv.DictReader(open(sys.argv[1])))
print("| config | n | ok | first (s) | median (s) | worst (s) | VMM RSS median (MiB) |\n|---|---|---|---|---|---|---|")
for lab in dict.fromkeys(r["label"] for r in rows):
    rs = [r for r in rows if r["label"] == lab]; ok = [r for r in rs if r["rc"] == "0"]
    t = [float(r["seconds"]) for r in ok]; m = [int(r["vmm_rss_kb"]) / 1024 for r in ok if r["vmm_rss_kb"].isdigit()]
    f = lambda v: f"{v:.0f}" if v is not None else "-"
    print(f"| {lab} | {len(rs)} | {len(ok)} | {f(float(rs[0]['seconds']) if rs[0]['rc']=='0' else None)} | "
          f"{f(st.median(t) if t else None)} | {f(max(t) if t else None)} | {f(st.median(m) if m else None)} |")
PY
}

step_matrix() {  # A.2.1 other vCPU / RAM points, MATRIX_N each
  rep "## A.2.1 Matrix (2/4 vCPU x 3/4 GiB, both VMMs)"; note_load
  ensure_csv
  local vmm c m i
  for vmm in qemu_cli crosvm; do for c in 2 4; do for m in 3072 4096; do
    [ "$c-$m" = "$CPUS-$MEM" ] && [ "$(grep -c "^$vmm-${c}c-${m}m," "$OUT/boots.csv")" -gt 0 ] && continue
    for i in $(seq 1 "$MATRIX_N"); do boot_and_record "$vmm-${c}c-${m}m" "$vmm" "$c" "$m" "$i"; done
  done; done; done
  summarize_boots
}

step_resources() {   # A.2.2 + A.2.3 (one booted device)
  rep "## A.2.2 / A.2.3 Resources, QEMU command line, devices, host daemons"; note_load
  local s; s=$(boot res "$VMM" "$CPUS" "$MEM"); rep "boot rc=$BOOT_RC in ${s}s"
  [ $BOOT_RC = 0 ] || { rep "boot failed: see raw/launch-res-*.log"; stop_dev; return; }
  sleep 60   # let first-boot work settle
  host_ps > "$OUT/raw/host-ps.txt"
  rep "Host-side processes in the runner (RSS KiB), after boot + 60 s:"; head -40 "$OUT/raw/host-ps.txt" | code
  local p; p=$(vmm_pid); rep "VMM pid $p: RSS/PSS KiB $(mem_of "$p")"
  rep "Total RSS of all runner processes (MiB): $(awk 'NR>1{s+=$3} END{printf "%.0f", s/1024}' "$OUT/raw/host-ps.txt")"
  rep "Disk use of the instance (allocated):"; x du -sh /work/cuttlefish /work/cuttlefish_runtime /work/cuttlefish_assembly 2>&1 | code
  xr cat /proc/"$p"/cmdline | tr '\0' '\n' > "$OUT/raw/vmm-cmdline.txt"
  rep "VMM command line (one arg per line): raw/vmm-cmdline.txt; wrapper copies in qemu/. Devices:"
  grep -A1 -E '^-(device|drive|netdev|chardev|object|blockdev)$' "$OUT/raw/vmm-cmdline.txt" | grep -vE '^-|^--$' | sort | uniq -c | code
  x cat /work/cuttlefish_runtime/launcher.log > "$OUT/raw/launcher-res.log" 2>/dev/null
  stop_dev
}

step_parallel() {    # A.2.2 two instances
  rep "## A.2.2 Two instances in parallel"; note_load
  local s; s=$(boot par "$VMM" "$CPUS" "$MEM" --num_instances=2)
  rep "boot of 2 instances rc=$BOOT_RC in ${s}s"
  host_ps > "$OUT/raw/host-ps-2inst.txt"
  rep "VMM processes (RSS KiB):"; grep -E 'qemu-system|crosvm' "$OUT/raw/host-ps-2inst.txt" | awk '{print $1, $3}' | code
  rep "adb devices:"; x /cf/bin/adb devices | code
  x du -sh /work/cuttlefish 2>&1 | code
  stop_dev
}

DAEMONS="metrics tombstone_receiver logcat_receiver kernel_log_monitor console_forwarder log_tee socket_vsock_proxy modem_simulator wmediumd openwrt webRTC secure_env netsimd process_restarter"
step_daemons() {     # A.2.3: stop each host daemon one at a time
  rep "## A.2.3 Host daemons: kill one at a time after boot"; note_load
  rep "| daemon | running | guest after kill+60 s | VMM alive |"; rep "|---|---|---|---|"
  local d s up=0
  for d in $DAEMONS; do
    if [ $up = 0 ]; then s=$(boot daemons "$VMM" "$CPUS" "$MEM"); [ $BOOT_RC = 0 ] || { rep "| (boot failed rc=$BOOT_RC) | | | |"; return; }; up=1
      host_ps > "$OUT/raw/host-ps-daemons.txt"; fi
    local pids; pids=$(xr pgrep -x "$d" | tr '\n' ' ')
    [ -n "$pids" ] || pids=$(xr pgrep -f "/$d( |$)" | tr '\n' ' ')
    [ "$d" = openwrt ] && pids=$(xr pgrep -f 'crosvm.*openwrt' | tr '\n' ' ')
    if [ -z "$pids" ]; then rep "| $d | no | - | - |"; continue; fi
    xr kill -TERM $pids; sleep 60
    local g v; guest_ok && g=ok || g=FAILED; [ -n "$(vmm_pid)" ] && v=yes || v=NO
    rep "| $d | yes ($pids) | $g | $v |"
    if [ $g != ok ] || [ $v != yes ]; then stop_dev; up=0; fi
  done
  stop_dev
  rep ""; rep "### Launch-time disable flags (one boot each)"
  rep "| flags | rc | seconds |"; rep "|---|---|---|"
  local v
  for v in "--enable_modem_simulator=false" "--secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock" \
           "--enable_wifi=false" "--enable_minimal_mode=true" "--enable_kernel_log=false" \
           "--enable_modem_simulator=false --enable_wifi=false --enable_minimal_mode=true --enable_host_bluetooth=false --enable_audio=false --secure_hals=guest_keymint_insecure,guest_gatekeeper_insecure,oemlock"; do
    local ok=1 fl nm; for fl in $v; do nm="${fl#--}"; nm="${nm%%=*}"; has_flag "$nm" || ok=0; done
    [ $ok = 1 ] || { rep "| \`$v\` | flag missing | - |"; continue; }
    # shellcheck disable=SC2086
    s=$(boot dis "$VMM" "$CPUS" "$MEM" $v); rep "| \`$v\` | $BOOT_RC | $s |"
    [ $BOOT_RC = 0 ] && xr ps -eo comm --no-headers | sort -u | tr '\n' ' ' > "$OUT/raw/procs-$(echo "$v" | md5sum | cut -c1-8).txt"
    stop_dev
  done
}

step_avx2() {        # A.2.4
  rep "## A.2.4 AVX2 (host CPU has none)"
  rep "Every host binary with --help (rc 132 = SIGILL):"
  x sh -c 'for b in /cf/bin/*; do [ -f "$b" ] && [ -x "$b" ] || continue; timeout 10 "$b" --help >/dev/null 2>&1 </dev/null; rc=$?; [ $rc = 132 ] && echo "SIGILL $b"; done; echo done' | code
  rep "SIGILL / illegal instruction lines from launch logs so far:"; (cat "$OUT/raw/sigill.txt" 2>/dev/null; x sh -c "grep -rhiE 'illegal instruction|SIGILL' /work/cuttlefish_runtime/ 2>/dev/null | head -20") | code
}

ensure_up() { guest_ok && return 0; local s; s=$(boot "${1:-dev}" "$VMM" "$CPUS" "$MEM"); [ $BOOT_RC = 0 ]; }

SAMPLES="sample.png:image/png sample.webp:image/webp sample.heic:image/heic sample.avif:image/avif sample_exif.jpg:image/jpeg sample_h264.mp4:video/mp4 sample_hevc.mp4:video/mp4 sample_vp9.mkv:video/x-matroska sample.mp3:audio/mpeg sample.flac:audio/flac sample.pdf:application/pdf sample.zip:application/zip"
step_triggers() {    # A.2.5
  rep "## A.2.5 Triggers"; note_load
  ensure_up trig || { rep "boot failed"; return; }
  adb root >/dev/null; sleep 5; SERIAL="$(x /cf/bin/adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')"
  rep "strace in guest: $(sh_ 'which strace || echo none' | tr -d '\r'); perfetto: $(sh_ 'which perfetto || echo none' | tr -d '\r')"
  cat > "$OUT/raw/perfetto.cfg" <<'EOF'
buffers { size_kb: 65536 fill_policy: RING_BUFFER }
data_sources { config { name: "linux.ftrace" ftrace_config {
  ftrace_events: "raw_syscalls/sys_enter" ftrace_events: "raw_syscalls/sys_exit"
  ftrace_events: "sched/sched_process_exec" ftrace_events: "sched/sched_process_fork" ftrace_events: "sched/sched_process_exit"
  ftrace_events: "android_fs/android_fs_dataread_start" ftrace_events: "android_fs/android_fs_datawrite_start" } } }
data_sources { config { name: "linux.process_stats" process_stats_config { scan_all_processes_on_start: true } } }
duration_ms: 30000
EOF
  adb push /out/raw/perfetto.cfg /data/local/tmp/perfetto.cfg >/dev/null 2>&1
  rep "| file | scan_file | media id | VIEW handler(s) | am start | processes that opened it | avc denials |"
  rep "|---|---|---|---|---|---|---|"
  local e n mime p id h st opened avc
  for e in $SAMPLES; do
    n="${e%%:*}"; mime="${e#*:}"; p="/storage/emulated/0/Download/$n"
    [ -f "$HERE/samples/$n" ] || { rep "| $n | missing | | | | | |"; continue; }
    sh_ 'logcat -c; logcat -b crash -c' >/dev/null 2>&1
    adb push "/samples/$n" /sdcard/Download/ >/dev/null 2>&1
    # who opens it: poll toybox lsof as root for ~25 s in the background; perfetto 30 s
    sh_ "rm -f /data/local/tmp/lsof.txt; nohup sh -c 'for i in \$(seq 1 100); do lsof 2>/dev/null | grep -F $n >> /data/local/tmp/lsof.txt; sleep 0.25; done' </dev/null >/dev/null 2>&1 &" >/dev/null
    sh_ "cat /data/local/tmp/perfetto.cfg | perfetto --background --txt -c - -o /data/misc/perfetto-traces/$n.pftrace" >/dev/null 2>&1
    st=$(sh_ "content call --uri content://media/external/file --method scan_file --arg '$p'" 2>&1 | tr -d '\r' | head -c 120)
    sleep 5
    id=$(sh_ "content query --uri content://media/external/file --projection _id --where \"_display_name='$n'\"" 2>/dev/null | tr -d '\r' | grep -oE '_id=[0-9]+' | head -1 | cut -d= -f2)
    h=$(sh_ "cmd package query-activities --brief -a android.intent.action.VIEW -t '$mime' -d content://media/external/file/${id:-0}" 2>/dev/null | tr -d '\r' | grep '/' | tr '\n' ' ')
    local am; am=$(sh_ "am start -W -a android.intent.action.VIEW -t '$mime' --grant-read-uri-permission -d content://media/external/file/${id:-0}" 2>&1 | tr -d '\r' | grep -E 'Status|Activity|Error' | tr '\n' ' ' | head -c 160)
    sleep 15; sh_ 'input keyevent KEYCODE_HOME' >/dev/null 2>&1; sleep 6
    opened=$(sh_ 'cat /data/local/tmp/lsof.txt 2>/dev/null' | awk '{print $1}' | sort -u | tr '\n' ' ')
    sh_ 'logcat -d -b all' > "$OUT/raw/logcat-$n.txt" 2>&1
    avc=$(grep -c 'avc:  *denied' "$OUT/raw/logcat-$n.txt")
    adb pull "/data/misc/perfetto-traces/$n.pftrace" "/out/raw/" >/dev/null 2>&1
    rep "| $n | ${st:-?} | ${id:-none} | ${h:-none} | ${am:-?} | ${opened:-none seen} | $avc |"
  done
  rep ""; rep "Logcat per file in raw/logcat-*.txt, perfetto traces raw/*.pftrace (open in ui.perfetto.dev or trace_processor)."
  rep "Parser hints in logcat (extractor/codec/ImageDecoder/pdf):"
  grep -hoE '(MediaProvider|ModernMediaScanner|MediaExtractor|[A-Za-z]*Extractor|Codec2|C2[A-Za-z]+|CCodec|ImageDecoder|HeifDecoder|SkCodec|pdfium|PdfRenderer|Documents[A-Za-z]*)' "$OUT"/raw/logcat-sample* 2>/dev/null | sort | uniq -c | sort -rn | head -30 | code
}

step_crash() {       # A.2.6
  rep "## A.2.6 Crash pipeline"; note_load
  ensure_up crash || { rep "boot failed"; return; }
  adb root >/dev/null; sleep 5; SERIAL="$(x /cf/bin/adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')"
  sh_ 'logcat -b crash -c; ls /data/tombstones' > "$OUT/raw/tombstones-before.txt" 2>&1
  local p; p=$(sh_ 'pidof media.extractor' | tr -d '\r')
  rep "media.extractor pid: ${p:-none}"
  [ -n "$p" ] && sh_ "kill -SEGV $p"; sleep 20
  rep "Tombstones after kill -SEGV:"; sh_ 'ls -l /data/tombstones' 2>&1 | code
  rep "crash buffer:"; sh_ 'logcat -d -b crash' 2>&1 | head -40 | code
  rep "dropbox:"; sh_ 'dumpsys dropbox | grep -iE "TOMBSTONE|crash" | tail -5' 2>&1 | code
  rep "media.extractor restarted as pid: $(sh_ 'pidof media.extractor' | tr -d '\r')"
  stop_dev
  if [ -n "$OLD_CF" ] && [ -f "$WEBP_POC" ]; then
    rep "### WebP PoC on the old build"
    local s; s=$(boot poc "$VMM" "$CPUS" "$MEM" --system_image_dir=/oldcf); rep "boot rc=$BOOT_RC ${s}s"
    if [ $BOOT_RC = 0 ]; then
      adb root >/dev/null; sleep 5
      docker cp "$WEBP_POC" "$C:/tmp/poc.webp"; adb push /tmp/poc.webp /sdcard/Download/poc.webp >/dev/null
      sh_ "content call --uri content://media/external/file --method scan_file --arg /storage/emulated/0/Download/poc.webp" >/dev/null 2>&1; sleep 30
      sh_ 'ls -l /data/tombstones; logcat -d -b crash | head -60' 2>&1 | code
    fi
    stop_dev
  else rep "WebP PoC: skipped (no OLD_CF/WEBP_POC; no pre-2023-10 build found, see artifacts/MANIFEST)."; fi
}

step_observe() {     # A.2.7
  rep "## A.2.7 Observation"; note_load
  ensure_up obs || { rep "boot failed"; return; }
  rep "adb root: $(adb root 2>&1 | tr -d '\r')"; sleep 5; SERIAL="$(x /cf/bin/adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')"
  sh_ 'id; getenforce; uname -a; ls -l /sys/kernel/btf/vmlinux; ls /sys/kernel/tracing/events/raw_syscalls; ls /sys/kernel/tracing/events/syscalls 2>&1 | head -3; ls /sys/kernel/tracing/events | wc -l; which bpftool strace perfetto simpleperf; ls /sys/fs/bpf | head; grep -c avx2 /proc/cpuinfo; grep -m1 flags /proc/cpuinfo' 2>&1 | code
  adb push /tools/bpf-probe /data/local/tmp/bpf-probe >/dev/null 2>&1
  rep "bpf-probe (minimal BPF tracepoint prog + array map on raw_syscalls/sys_enter), enforcing:"
  sh_ 'chmod 755 /data/local/tmp/bpf-probe; /data/local/tmp/bpf-probe; echo rc=$?' 2>&1 | code
  rep "same with setenforce 0:"
  sh_ 'setenforce 0; /data/local/tmp/bpf-probe; echo rc=$?; setenforce 1; getenforce' 2>&1 | code
  rep "avc denials so far (logcat + dmesg):"; sh_ 'logcat -d -b all | grep -c "avc:  *denied"; dmesg | grep -c "avc:  *denied"' 2>&1 | code
  stop_dev
}

step_disk() {        # A.2.8
  rep "## A.2.8 Disk and FBE"; note_load
  local fmt
  for fmt in f2fs ext4; do
    rep "### userdata $fmt (use_overlay=false so writes reach the image file)"
    # without overlay the guest writes into the disk files: give it a private super.img
    [ "$(stat -c %h "$OUT/home/hostout/super.img")" -gt 1 ] && cp --remove-destination "$CF/super.img" "$OUT/home/hostout/super.img"
    local extra=(--use_overlay=false --data_policy=always_create --blank_data_image_mb=8192)
    has_flag userdata_format && extra+=(--userdata_format=$fmt)
    local s; s=$(boot "disk-$fmt" "$VMM" "$CPUS" "$MEM" "${extra[@]}"); rep "boot rc=$BOOT_RC ${s}s"
    [ $BOOT_RC = 0 ] || continue
    adb root >/dev/null; sleep 5; SERIAL="$(x /cf/bin/adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')"
    sh_ 'getprop ro.crypto.state; getprop ro.crypto.type; getprop ro.crypto.metadata.enabled; grep " /data " /proc/mounts; for f in /vendor/etc/fstab.* /odm/etc/fstab.*; do [ -f $f ] && grep -H userdata $f; done; getprop ro.boot.fstab_suffix' 2>&1 | code
    adb push /samples/sample.png /sdcard/Download/FILIA_MARKER.png >/dev/null
    sh_ 'echo FILIA_PLAINTEXT_MARKER > /data/local/tmp/FILIA_MARKER.txt; sync' >/dev/null
    stop_dev
    local img; img=$(x sh -c "grep -oE '\"[^\"]*(userdata|data)[^\"]*\\.img\"' /work/cuttlefish_runtime/cuttlefish_config.json 2>/dev/null | tr -d '\"' | sort -u")
    rep "data image candidates: $img"
    local i; for i in $img; do x test -f "$i" || continue
      rep "#### $i: $(x file -b "$i")"
      if x file -b "$i" | grep -qi ext4; then
        { x dumpe2fs -h "$i" 2>/dev/null | grep -E 'features|Filesystem state'
          x debugfs -c -R 'ls -l /' "$i" 2>&1 | head -30
          x debugfs -c -R 'ls -l /local/tmp' "$i" 2>&1 | head -10
          x debugfs -c -R 'ls -l /media/0/Download' "$i" 2>&1 | head -10; } | code
        rep "plaintext marker visible: $(x sh -c "grep -c FILIA_PLAINTEXT_MARKER '$i'" 2>/dev/null)"
      elif x file -b "$i" | grep -qi f2fs; then
        { x dump.f2fs -d 1 "$i" 2>&1 | grep -iE 'feature|encrypt|casefold' | head; x fsck.f2fs --dry-run -t "$i" 2>&1 | head -60; } | code
        rep "plaintext marker visible: $(x sh -c "grep -c FILIA_PLAINTEXT_MARKER '$i'" 2>/dev/null)"
      fi
    done
  done
  rep "Rust ext4 reader: not available yet (FILia backend step 0.1); compare when it exists."
}

step_network() {     # A.2.9 phase 1 (no answers); phase 2 (FILia sink) is manual, see README
  rep "## A.2.9 Network, ${NET_MINUTES} min without answers (container --network none, NET=$NET)"; note_load
  if [ "$NET" = slirp ]; then
    [ "$VMM" = qemu_cli ] || { rep "slirp capture needs VMM=qemu_cli (filter-dump)"; return; }
    touch "$OUT/qemu/pcap.on"
  fi
  local s; s=$(boot net "$VMM" "$CPUS" "$MEM"); rep "boot rc=$BOOT_RC ${s}s"
  [ $BOOT_RC = 0 ] || { rm -f "$OUT/qemu/pcap.on"; return; }
  if [ "$NET" = tap ]; then
    xr sh -c "timeout $((NET_MINUTES*60)) tcpdump -i any -nn -w /out/raw/net-nosink.pcap >/dev/null 2>&1; chown $(id -u):$(id -g) /out/raw/net-nosink.pcap"
  else sleep $((NET_MINUTES*60)); fi
  stop_dev; rm -f "$OUT/qemu/pcap.on"
  rep "Captures: raw/net-nosink.pcap (tap) or qemu/hostnet*.pcap (slirp). Destinations:"
  local f; for f in "$OUT"/raw/net-nosink.pcap "$OUT"/qemu/hostnet*.pcap; do [ -s "$f" ] || continue
    local g="/out/${f#"$OUT"/}"
    rep "$(basename "$f"):"; xr tcpdump -nn -r "$g" 2>/dev/null | awk '{print $3" > "$5}' | sed 's/\.[0-9]*\( >\)/\1/; s/:$//' | sort | uniq -c | sort -rn | head -25 | code
    xr tcpdump -nn -r "$g" port 53 2>/dev/null | grep -oE '(A|AAAA)\? [^ ]+' | sort | uniq -c | sort -rn | head -20 | code
  done
}

# ---------------------------------------------------------------- CPU gate
# Cuttlefish x86_64 userland needs MOVBE (silvermont, Android <=14) or x86-64-v3
# (Android 17: MOVBE, BMI2, AVX2). Without them first-stage init traps (invalid
# opcode) and the guest boot-loops (first attempt 18 Dec 2026 on a Sandy Bridge).
cpu_gate() {
  local miss=""; for fl in movbe bmi2 avx2; do grep -qw "$fl" /proc/cpuinfo || miss+="$fl "; done
  if [ -n "$miss" ] && [ "${FORCE_CPU:-0}" != 1 ]; then
    log "host CPU lacks: $miss-> prebuilt Cuttlefish guests cannot boot (init traps). Steps that boot are skipped; FORCE_CPU=1 to try anyway."
    rep "**CPU gate:** host lacks \`$miss\`; boot steps skipped (FORCE_CPU=1 overrides)."; return 1
  fi
}

# ---------------------------------------------------------------- main
[ -d "$CF/bin" ] || { echo "missing $CF (unpack artifacts first, README)"; exit 1; }
docker image inspect "$IMG" >/dev/null 2>&1 || { echo "missing image $IMG (runner/build-runner.sh)"; exit 1; }
STEPS=("$@"); [ ${#STEPS[@]} -gt 0 ] || STEPS=(precheck)
[ "${STEPS[0]}" = all ] && STEPS=(precheck boot matrix resources parallel daemons avx2 triggers crash observe disk network)
{ echo "# FILia Android spike report $RUN_ID"; echo; echo "build: $(head -4 "$HERE/artifacts/MANIFEST" | tail -2 | tr -s ' ' | tr '\n' ' ')"
  echo "config: NET=$NET VSOCK=$VSOCK VMM=$VMM CPUS=$CPUS MEM=$MEM BOOT_N=$BOOT_N MATRIX_N=$MATRIX_N BOOT_TIMEOUT=$BOOT_TIMEOUT DOCKER_CPUS=$DOCKER_CPUS steps: ${STEPS[*]}"; echo; } > "$REPORT"
start_container
HELP="$(x sh -c '/cf/bin/assemble_cvd --helpxml; /cf/bin/run_cvd --helpxml' 2>/dev/null)"
for s in "${STEPS[@]}"; do
  declare -F "step_$s" >/dev/null || { log "unknown step $s"; continue; }
  case "$s" in precheck|avx2) ;; *) cpu_gate || continue ;; esac
  log "step $s"; "step_$s"; rep ""
done
