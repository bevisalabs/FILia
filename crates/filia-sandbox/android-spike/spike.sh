#!/bin/bash
# FILia Android spike, Phase A (reports/Android integration plan.md, A.2.1-A.2.9).
#
#   ./spike.sh [STEP...]       STEP: precheck netproof boot matrix resources parallel daemons
#                              avx2 triggers crash observe disk network netsink season phone up all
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
#   DOCKER_CPUS=10                 CPU cap of a runner container (6 starved 4 vCPUs: soft lockups)
#   NET_MINUTES=10                 A.2.9 capture length
#   OLD_CF=, WEBP_POC=             optional: unpacked pre-2023-10 build + PoC file (A.2.6)
#   KEEP=0                         1: keep the device and container after the last step
#   RAM=1 RAM_SIZE=24g             per-run files (guest RAM, images, state) on tmpfs in the
#                                  container (cap per mount; only what is used counts); RAM=0: on disk
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# the data (downloads, images, saved states, results, samples): FILIA_ANDROID_WORK, default here
K="${FILIA_ANDROID_WORK:-$HERE}"
CF="${CF:-$K/cf}"   # CF=…/cf-filia: a prepared image (tools/fbe-off.py + vbmeta with verification off)
IMG="${IMG:-filia-android-cf-runner:latest}"
NET="${NET:-slirp}"; VSOCK="${VSOCK:-user}"
VMM="${VMM:-qemu_cli}"; CPUS="${CPUS:-4}"; MEM="${MEM:-4096}"
BOOT_N="${BOOT_N:-10}"; MATRIX_N="${MATRIX_N:-3}"; BOOT_TIMEOUT="${BOOT_TIMEOUT:-1200}"
RAM="${RAM:-1}"; RAM_SIZE="${RAM_SIZE:-24g}"
SEASON="${SEASON:-$K/seasoned/default}"   # saved, preconfigured state (season step)
DOCKER_CPUS="${DOCKER_CPUS:-10}"; NET_MINUTES="${NET_MINUTES:-10}"; KEEP="${KEEP:-0}"
OLD_CF="${OLD_CF:-}"; WEBP_POC="${WEBP_POC:-}"
RUN_ID="$(date +%Y%m%d-%H%M%S)"
OUT="$K/results/$RUN_ID"; REPORT="$OUT/report.md"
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
  # RAM=1 (default): every per-run file in RAM. /work (HOME, the writable host-tools
  # tree) and /var/tmp/cvd (Cuttlefish's instance state: guest RAM file qemu.mem,
  # overlay and data images, sockets) are tmpfs inside the container, so the guest RAM
  # is shared memory, not a file on disk with dirty-page writeback. The read-only
  # images in cf/ stay in the page cache. RAM=0: the old layout on disk ($OUT/home).
  local work=(-v "$OUT/home":/work)
  [ "$RAM" = 1 ] && work=(--tmpfs "/work:rw,exec,size=$RAM_SIZE,uid=$(id -u),gid=$(id -g),mode=0755"
                          --tmpfs "/var/tmp/cvd:rw,exec,size=$RAM_SIZE,mode=1777")
  # --init: PID 1 must reap the VMMs that stop_cvd leaves behind (zombies otherwise)
  docker run -d --init --name "$C" --network none --cpus "$DOCKER_CPUS" --shm-size 1g \
    "${dev[@]}" "${caps[@]}" "${env[@]}" ${DOCKER_EXTRA:-} \
    -v "$CF":/cf:ro -v "$HERE/qemu-wrap":/opt/qemu-wrap:ro -v "$K/samples":/samples:ro \
    -v "$HERE/tools":/tools:ro -v "$OUT":/out "${work[@]}" \
    ${OLD_CF:+-v "$OLD_CF":/oldcf:ro} "$IMG" >/dev/null || { log "docker run failed"; exit 1; }
  sleep 2
  docker ps --filter "name=^$C\$" --format '{{.Status}}' | grep -q Up || { docker logs "$C" >&2; log "container not up"; exit 1; }
  # writable host-tools dir: cvd replaces some host-package tools by symlinks to the
  # deb's versions (etc/debian_substitution_marker); /cf itself stays read-only
  docker exec -u cvd "$C" sh -c 'rm -rf /work/hostout && mkdir -p /work/hostout && cp -as /cf/. /work/hostout/ &&
    for f in /cf/*.img /cf/*.txt; do [ "$(stat -c %s "$f")" -lt 200000000 ] && cp --remove-destination "$f" /work/hostout/; done; true'
  # super.img: assemble_cvd resolves links and puts super.img.lock next to the real file,
  # so it must sit in a writable dir. RAM=1: a sparse copy into the tmpfs (its allocated
  # size in RAM); RAM=0: a hardlink in the home on disk.
  if [ "$RAM" = 1 ]; then docker exec -u cvd "$C" cp --sparse=always --remove-destination /cf/super.img /work/hostout/super.img
  else ln -f "$CF/super.img" "$OUT/home/hostout/super.img"; fi
  # SEASON_RESTORE=1: start from the saved state of the season step (SEASON dir): Android's
  # data as left after preconfiguration; launches then use --resume=true
  if [ "${SEASON_RESTORE:-0}" = 1 ]; then
    [ -f "$SEASON/state.tar" ] || { log "no saved state in $SEASON (run the season step)"; exit 1; }
    local t0; t0=$(date +%s.%N)
    docker exec -i -u root "$C" sh -c 'cd / && tar -xSpf -' < "$SEASON/state.tar" || { log "restore failed"; exit 1; }
    RESUME=true
    log "restored $SEASON/state.tar in $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}') s"
  fi
}
# via a non-exec'ing bash: launch_cvd reads /proc/<ppid>/exe, which must be inside the container
x()  { docker exec -u cvd -e HOME=/work -e ANDROID_HOST_OUT=/work/hostout -e ANDROID_PRODUCT_OUT=/cf -w /work "$C" bash -c '"$@"; rc=$?; exit $rc' _ "$@"; }
xr() { docker exec -u root "$C" "$@"; }
adb() { x timeout 120 /cf/bin/adb ${SERIAL:+-s "$SERIAL"} "$@"; }
sh_() { adb shell "$*"; }
# adb root restarts adbd: wait until the shell is root again (no fixed sleep)
become_root() {
  adb root >/dev/null 2>&1; local i
  for i in $(seq 1 30); do
    reattach; [ "$(sh_ 'id -u' 2>/dev/null | tr -d '\r')" = 0 ] && return 0; sleep 1
  done
}
# Cuttlefish (cvd 1.60) does not attach the container's adb server by itself: the
# device listens on 127.0.0.1:6520 (+N per instance) through socket_vsock_proxy.
# Re-run after every boot and after `adb root` (adbd restarts, the TCP link drops).
reattach() {
  local n="${1:-1}" i
  for i in $(seq 0 $((n-1))); do x timeout 30 /cf/bin/adb connect "127.0.0.1:$((6520+i))" >/dev/null 2>&1; done
  SERIAL="127.0.0.1:6520"
  x timeout 60 /cf/bin/adb -s "$SERIAL" wait-for-device >/dev/null 2>&1
}

cleanup() {
  local rc=$?
  docker ps --format '{{.Names}}' | grep -qx "$C" && xr chown -R "$(id -u):$(id -g)" /out >/dev/null 2>&1
  if [ "$KEEP" != 1 ] && docker ps -a --format '{{.Names}}' | grep -qx "$C"; then
    log "cleanup: stop_cvd, remove container $C"
    x timeout 120 /work/hostout/bin/stop_cvd >/dev/null 2>&1
    # RAM=1: the instance files live in the container's tmpfs; keep the small ones (logs, config)
    [ "$RAM" = 1 ] && xr sh -c 'find /var/tmp/cvd /work -xdev -type f -size -10M \( -name "*.log" -o -name "*.json" -o -name "*.txt" \) 2>/dev/null | tar -cf - -T - 2>/dev/null' | tar -xf - -C "$OUT/home" 2>/dev/null
    docker rm -f "$C" >/dev/null 2>&1
  fi
  docker rm -f "$C-proof" "$C-hostcap" >/dev/null 2>&1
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
  local f=(--daemon --resume="${RESUME:-false}")
  has_flag report_anonymous_usage_stats && f+=(--report_anonymous_usage_stats=n)
  has_flag start_webrtc && f+=(--start_webrtc=false)
  has_flag vhost_user_vsock && f+=(--vhost_user_vsock=$([ "$VSOCK" = user ] && echo true || echo false))
  has_flag device_external_network && f+=(--device_external_network="$NET")
  has_flag vhost_net && f+=(--vhost_net=false)
  has_flag qemu_binary_dir && f+=(--qemu_binary_dir=/opt/qemu-wrap)
  has_flag system_image_dir && f+=(--system_image_dir=/work/hostout)
  # LAUNCH_EXTRA: more launch_cvd flags for every boot (e.g. crosvm network settings)
  # shellcheck disable=SC2206
  [ -n "${LAUNCH_EXTRA:-}" ] && f+=($LAUNCH_EXTRA)
  printf '%s\n' "${f[@]}"
}
# boot LABEL VMM CPUS MEM [extra flags...] -> sets BOOT_RC, BOOT_S (seconds) and SERIAL.
# Call it directly, never as $(boot ...): a subshell would lose all three.
BOOT_RC=1; BOOT_S=0
boot() {
  local label="$1" vmm="$2" cpus="$3" mem="$4"; shift 4
  local flags; mapfile -t flags < <(base_flags)
  local t0 t1 lg="$OUT/raw/launch-$label-$(date +%H%M%S).log"
  ensure_stopped
  t0=$(date +%s.%N)
  timeout "$BOOT_TIMEOUT" docker exec -u cvd -e HOME=/work -e ANDROID_HOST_OUT=/work/hostout -e ANDROID_PRODUCT_OUT=/cf -w /work "$C" \
    bash -c '"$@"; rc=$?; exit $rc' _ /work/hostout/bin/launch_cvd "${flags[@]}" --vm_manager="$vmm" --cpus="$cpus" --memory_mb="$mem" "$@" </dev/null >"$lg" 2>&1
  BOOT_RC=$?
  if [ $BOOT_RC = 0 ]; then
    reattach "$(grep -oE -- '--num_instances=[0-9]+' <<<"$*" | cut -d= -f2)"
    local left=$(( BOOT_TIMEOUT + ${t0%.*} - $(date +%s) )) ok=0
    while [ $left -gt 0 ]; do
      [ "$(sh_ getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { ok=1; break; }
      sleep 1; left=$((left-1))
      [ $((left % 30)) = 0 ] && reattach
    done
    [ $ok = 1 ] || BOOT_RC=99
  fi
  t1=$(date +%s.%N)
  grep -iE 'illegal instruction|SIGILL|signal 4\b' "$lg" >> "$OUT/raw/sigill.txt" 2>/dev/null
  BOOT_S=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')
}
# stop_cvd can return while the previous VMM still exits; a launch then fails at once
# (rc 255 in 0.2 s, seen once in the boot series): wait until no VMM is left
ensure_stopped() {
  # a launch that hit BOOT_TIMEOUT leaves launch_cvd/cvd behind, holding the group lock
  xr pkill -9 -f 'launch_cvd|/cvd (start|create)' 2>/dev/null
  x timeout 120 /work/hostout/bin/stop_cvd >/dev/null 2>&1
  local i; for i in $(seq 1 30); do [ -z "$(vmm_pid)" ] && return 0; sleep 2; done
  xr pkill -9 -f 'run_cvd|qemu-system|crosvm'; sleep 3
}
stop_dev() { x /cf/bin/adb disconnect >/dev/null 2>&1; x timeout 180 /work/hostout/bin/stop_cvd >/dev/null 2>&1 || xr pkill -9 -f 'run_cvd|qemu-system|crosvm' ; SERIAL=""; }
guest_ok() { [ "$(timeout 30 docker exec -u cvd -e HOME=/work "$C" /cf/bin/adb ${SERIAL:+-s "$SERIAL"} shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; }
# the VMM process that holds the guest RAM: the qemu/crosvm process with the largest RSS
# (crosvm runs as several processes; "crosvm run" never appears in Cuttlefish's command line)
vmm_pid() { xr ps -eo pid,rss,args --sort=-rss | awk '$3 ~ /(qemu-system-x86_64|crosvm)$/ {print $1; exit}'; }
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
ensure_csv() { [ -s "$OUT/boots.csv" ] || echo "label,vmm,cpus,mem,iter,rc,seconds,vmm_rss_kb,vmm_pss_kb,ss_crashes" > "$OUT/boots.csv"; }
boot_and_record() {
  local label="$1" vmm="$2" cpus="$3" mem="$4" i="$5"; shift 5
  log "boot $label #$i"
  local s; boot "$label" "$vmm" "$cpus" "$mem" "$@"; s=$BOOT_S
  local p m="- -" ssc=-; p=$(vmm_pid); [ -n "$p" ] && m=$(mem_of "$p")
  # system_server restarts during boot (nested KVM: init timeouts under CPU starvation)
  [ $BOOT_RC = 0 ] && ssc=$(sh_ 'logcat -d -b crash' 2>/dev/null | grep -c 'FATAL EXCEPTION IN SYSTEM PROCESS')
  echo "$label,$vmm,$cpus,$mem,$i,$BOOT_RC,$s,${m% *},${m#* },$ssc" >> "$OUT/boots.csv"
  log "  rc=$BOOT_RC ${s}s rss/pss=$m system_server crashes=$ssc"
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
  # MATRIX_VMMS (default both); MATRIX_SKIP_BASE=1 skips the CPUS/MEM point (measured by "boot")
  for vmm in ${MATRIX_VMMS:-qemu_cli crosvm}; do for c in 2 4; do for m in 3072 4096; do
    [ "$c-$m" = "$CPUS-$MEM" ] && { [ "${MATRIX_SKIP_BASE:-0}" = 1 ] || [ "$(grep -c "^$vmm-${c}c-${m}m," "$OUT/boots.csv")" -gt 0 ]; } && continue
    for i in $(seq 1 "$MATRIX_N"); do boot_and_record "$vmm-${c}c-${m}m" "$vmm" "$c" "$m" "$i"; done
  done; done; done
  summarize_boots
}

step_resources() {   # A.2.2 + A.2.3 (one booted device)
  rep "## A.2.2 / A.2.3 Resources, QEMU command line, devices, host daemons"; note_load
  local s; boot res "$VMM" "$CPUS" "$MEM"; s=$BOOT_S; rep "boot rc=$BOOT_RC in ${s}s"
  [ $BOOT_RC = 0 ] || { rep "boot failed: see raw/launch-res-*.log"; stop_dev; return; }
  sleep 60   # let first-boot work settle
  host_ps > "$OUT/raw/host-ps.txt"
  rep "Host-side processes in the runner (RSS KiB), after boot + 60 s:"; head -40 "$OUT/raw/host-ps.txt" | code
  local p; p=$(vmm_pid); rep "VMM pid $p: RSS/PSS KiB $(mem_of "$p")"
  rep "Total RSS of all runner processes (MiB): $(awk 'NR>1{s+=$3} END{printf "%.0f", s/1024}' "$OUT/raw/host-ps.txt")"
  rep "Largest processes, RSS split (KiB):"; xr sh -c 'for p in $(ps -eo pid,rss --sort=-rss --no-headers | head -6 | awk "{print \$1}"); do printf "%s %s " $p "$(cat /proc/$p/comm)"; grep -E "^(VmRSS|RssAnon|RssFile|RssShmem)" /proc/$p/status | tr -s " \t" " " | tr "\n" " "; echo; done' | code
  rep "Runner cgroup: $(xr sh -c 'echo current=$(cat /sys/fs/cgroup/memory.current); grep -E "^(anon|file|shmem|file_mapped|file_dirty) " /sys/fs/cgroup/memory.stat | tr "\n" " "')"
  rep "Per-run files (allocated; RAM=$RAM: tmpfs in RAM if 1):"; xr sh -c 'du -sh /var/tmp/cvd /work 2>/dev/null; df -h /var/tmp/cvd /work | tail -2' 2>&1 | code
  xr cat /proc/"$p"/cmdline | tr '\0' '\n' > "$OUT/raw/vmm-cmdline.txt"
  rep "VMM command line (one arg per line): raw/vmm-cmdline.txt; wrapper copies in qemu/. Devices:"
  grep -A1 -E '^-(device|drive|netdev|chardev|object|blockdev)$' "$OUT/raw/vmm-cmdline.txt" | grep -vE '^-|^--$' | sort | uniq -c | code
  x cat /work/cuttlefish_runtime/launcher.log > "$OUT/raw/launcher-res.log" 2>/dev/null
  stop_dev
}

step_parallel() {    # A.2.2 two instances
  rep "## A.2.2 Two instances in parallel"; note_load
  local s; boot par "$VMM" "$CPUS" "$MEM" --num_instances=2 --system_image_dir=/work/hostout,/work/hostout; s=$BOOT_S
  rep "boot of 2 instances rc=$BOOT_RC in ${s}s"
  host_ps > "$OUT/raw/host-ps-2inst.txt"
  rep "VMM processes (RSS KiB, largest first):"; awk '$5 ~ /^(qemu-system|crosvm|block)/ && $3 > 0 {print $1, $3, $5}' "$OUT/raw/host-ps-2inst.txt" | head -12 | code
  rep "Runner cgroup (both instances): $(xr sh -c 'echo current=$(cat /sys/fs/cgroup/memory.current); grep -E "^(anon|file|file_dirty) " /sys/fs/cgroup/memory.stat | tr "\n" " "')"
  rep "adb devices:"; x /cf/bin/adb devices | code
  x du -sh /work/cuttlefish 2>&1 | code
  stop_dev
}

DAEMONS="metrics tombstone_receiver logcat_receiver kernel_log_monitor console_forwarder log_tee socket_vsock_proxy modem_simulator wmediumd openwrt webRTC secure_env netsimd process_restarter"
step_daemons() {     # A.2.3: stop each host daemon one at a time
  rep "## A.2.3 Host daemons: kill one at a time after boot"; note_load
  rep "| daemon | running | guest after kill+60 s | VMM alive |"; rep "|---|---|---|---|"
  local d s up=0
  # DAEMON_KILLS=0: only the launch-time flags. Killing one daemon always tears the whole
  # device down (run_cvd's process monitor treats every monitored process as critical).
  [ "${DAEMON_KILLS:-1}" = 1 ] || { rep "| (kill loop skipped: DAEMON_KILLS=0) | | | |"; DAEMONS=""; }
  for d in $DAEMONS; do
    if [ $up = 0 ]; then boot daemons "$VMM" "$CPUS" "$MEM"; s=$BOOT_S; [ $BOOT_RC = 0 ] || { rep "| (boot failed rc=$BOOT_RC) | | | |"; return; }; up=1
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
    boot dis "$VMM" "$CPUS" "$MEM" $v; s=$BOOT_S; rep "| \`$v\` | $BOOT_RC | $s |"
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

ensure_up() { guest_ok && return 0; local s; boot "${1:-dev}" "$VMM" "$CPUS" "$MEM"; s=$BOOT_S; [ $BOOT_RC = 0 ]; }

SAMPLES="${SAMPLES:-sample.png:image/png sample.webp:image/webp sample.heic:image/heic sample.avif:image/avif sample_exif.jpg:image/jpeg sample_h264.mp4:video/mp4 sample_hevc.mp4:video/mp4 sample_vp9.mkv:video/x-matroska sample.mp3:audio/mpeg sample.flac:audio/flac sample.pdf:application/pdf sample.zip:application/zip}"
step_triggers() {    # A.2.5
  rep "## A.2.5 Triggers"; note_load
  ensure_up trig || { rep "boot failed"; return; }
  become_root
  # Who reads each file: kprobes with BTF-typed arguments (CONFIG_PROBE_EVENTS_BTF_ARGS)
  # on vfs_read, vfs_iter_read and do_mmap, filtered on the file name, in a private
  # tracing instance that records the tgid. This also sees parsers that only get an fd
  # over binder (media.extractor, codecs), which never open the path themselves.
  # (A perfetto capture with android_fs events does not work here: no android_fs
  # tracepoints in this kernel, and adb push leaves the data in the page cache.)
  sh_ 'cd /sys/kernel/tracing && for p in vfs_read:rd vfs_iter_read:ird do_mmap:mm; do echo "p:fsp/${p#*:} ${p%:*} name=file->f_path.dentry->d_name.name:string" >> kprobe_events; done
       mkdir -p instances/fsp && cd instances/fsp && echo 1 > options/record-tgid && echo 8192 > buffer_size_kb
       for f in events/fsp/*/filter; do echo "name ~ \"sample*\"" > $f; done; cat ../../kprobe_events' > "$OUT/raw/kprobes.txt" 2>&1
  rep "kprobes: $(tr -d '\r' < "$OUT/raw/kprobes.txt" | tr '\n' ';')"
  # the helper (helper/, built by helper/build-helper.sh into tools/filia-helper.dex): every
  # parser API that fits the type, run with app_process as root, no UI (PdfRenderer for PDFs)
  local helper=0; [ -f "$HERE/tools/filia-helper.dex" ] && adb push /tools/filia-helper.dex /data/local/tmp/ >/dev/null 2>&1 && helper=1
  rep "helper: $([ $helper = 1 ] && echo "tools/filia-helper.dex ($(sha256sum "$HERE/tools/filia-helper.dex" | cut -c1-12))" || echo "not built (helper/build-helper.sh)")"
  rep "| file | media id | scan: readers | thumbnail: URI result, readers | VIEW handler(s) | VIEW: am start, readers | helper: result, readers | avc |"
  rep "|---|---|---|---|---|---|---|---|"
  local e n mime p id h am th tu avc
  for e in $SAMPLES; do
    n="${e%%:*}"; mime="${e#*:}"; p="/storage/emulated/0/Download/$n"
    [ -f "$K/samples/$n" ] || { rep "| $n | missing | | | | | |"; continue; }
    sh_ 'logcat -c; logcat -b crash -c' >/dev/null 2>&1
    adb push "/samples/$n" /sdcard/Download/ >/dev/null 2>&1
    # phase 1: media scan
    trace_on
    sh_ "content call --uri content://media/external/file --method scan_file --arg '$p'" >/dev/null 2>&1
    settle 20; trace_off "$n" scan
    local k; for k in $(seq 1 30); do   # the scan can take a while on a nested guest
      id=$(sh_ "content query --uri content://media/external/file --projection _id --where \"_display_name='$n'\"" 2>/dev/null | tr -d '\r' | grep -oE '_id=[0-9]+' | head -1 | cut -d= -f2)
      [ -n "$id" ] && break; sleep 1; done
    # phase 2: thumbnail through MediaProvider (what a gallery or file manager triggers)
    case "$mime" in image/*) tu="images/media/$id/thumbnail" ;; video/*) tu="video/media/$id/thumbnail" ;;
                    audio/*) tu="audio/media/$id/albumart" ;; *) tu="" ;; esac
    th="-"
    if [ -n "$tu" ] && [ -n "$id" ]; then
      trace_on
      th=$(sh_ "content read --uri content://media/external/$tu > /data/local/tmp/thumb.bin; echo rc=\$? bytes=\$(stat -c %s /data/local/tmp/thumb.bin)" 2>&1 | tr -d '\r' | tail -1)
      settle 10; trace_off "$n" thumb
    fi
    # phase 3: VIEW intent
    h=$(sh_ "cmd package query-activities --brief -a android.intent.action.VIEW -t '$mime' -d content://media/external/file/${id:-0}" 2>/dev/null | tr -d '\r' | grep '/' | sed 's/^ *//' | tr '\n' ' ')
    trace_on
    am=$(sh_ "am start -W -a android.intent.action.VIEW -t '$mime' --grant-read-uri-permission -d content://media/external/file/${id:-0}" 2>&1 | tr -d '\r' | grep -E 'Status|Error' | tr '\n' ' ' | head -c 80)
    settle 20 3; trace_off "$n" view   # playback can start a moment after the activity
    sh_ 'input keyevent KEYCODE_HOME' >/dev/null 2>&1
    # phase 4: the helper (what an app does with the file)
    local hl="-"
    if [ $helper = 1 ]; then
      trace_on
      hl=$(sh_ "CLASSPATH=/data/local/tmp/filia-helper.dex app_process /system/bin org.filia.Helper all '$p'" 2>&1 | tr -d '\r' | grep -E 'FILIA-HELPER|Exception' | sed 's/FILIA-HELPER //' | tr '\n' ';' | head -c 300)
      settle 10; trace_off "$n" helper
    fi
    sh_ 'logcat -d -b all' > "$OUT/raw/logcat-$n.txt" 2>&1
    avc=$(grep -c 'avc:  *denied' "$OUT/raw/logcat-$n.txt")
    rep "| $n | ${id:-none} | $(readers "$n" scan) | ${tu:+$th, }$( [ -n "$tu" ] && readers "$n" thumb) | ${h:-none} | ${am:-?} $(readers "$n" view) | ${hl:--}$( [ $helper = 1 ] && echo ", $(readers "$n" helper)") | $avc |"
  done
  sh_ 'cd /sys/kernel/tracing; rmdir instances/fsp; echo > kprobe_events' >/dev/null 2>&1
  rep ""; rep "Readers = processes (tgid -> name) that read or mmapped the file in that phase, with event counts; raw traces in raw/trace-<file>-<phase>.txt, logcat in raw/logcat-<file>.txt."
  rep "Parser hints in logcat (extractor/codec/ImageDecoder/pdf):"
  grep -hoE '(MediaProvider|ModernMediaScanner|MediaExtractor|[A-Za-z]*Extractor|Codec2|C2[A-Za-z]+|CCodec|ImageDecoder|HeifDecoder|SkCodec|pdfium|PdfRenderer|Documents[A-Za-z]*)' "$OUT"/raw/logcat-sample* 2>/dev/null | sort | uniq -c | sort -rn | head -30 | code
}
# phases end when the trace is quiet, not after fixed sleeps:
# settle MAX [QUIET]: return once the trace line count is unchanged for QUIET checks (1 s apart)
settle() {
  local max=$1 quiet=${2:-2} last=-1 same=0 t=0 n
  while [ $t -lt "$max" ]; do
    n=$(sh_ 'wc -l < /sys/kernel/tracing/instances/fsp/trace' 2>/dev/null | tr -d '\r ')
    if [ "$n" = "$last" ]; then same=$((same + 1)); [ $same -ge "$quiet" ] && return 0; else same=0; last=$n; fi
    sleep 1; t=$((t + 1))
  done
}
trace_on()  { sh_ 'cd /sys/kernel/tracing/instances/fsp && echo > trace && echo 1 > events/fsp/enable' >/dev/null 2>&1; }
trace_off() { # file phase
  sh_ 'cd /sys/kernel/tracing/instances/fsp && echo 0 > events/fsp/enable && cat trace' 2>/dev/null | tr -d '\r' > "$OUT/raw/trace-$1-$2.txt"
  sh_ 'ps -A -o PID,NAME' 2>/dev/null | tr -d '\r' > "$OUT/raw/ps-$1-$2.txt"
}
readers() { # file phase -> "proc(n) proc(n)"
  [ -f "$OUT/raw/trace-$1-$2.txt" ] || { echo "not run"; return; }
  # also record which threads (comm) read the file per process, for odd attributions
  awk 'match($0,/^ *(.+)-[0-9]+ +\( *([0-9]+)\)/,m){print m[2], m[1]}' "$OUT/raw/trace-$1-$2.txt" 2>/dev/null | sort | uniq -c > "$OUT/raw/threads-$1-$2.txt"
  python3 -I - "$OUT/raw/trace-$1-$2.txt" "$OUT/raw/ps-$1-$2.txt" <<'PY'
import re, sys, collections
names = {}
for l in open(sys.argv[2], errors="replace"):
    f = l.split(None, 1)
    if len(f) == 2 and f[0].isdigit(): names[f[0]] = f[1].strip()
c = collections.Counter()
for l in open(sys.argv[1], errors="replace"):
    m = re.match(r'\s*(.+?)-(\d+)\s+\(\s*(\d+|-+)\)\s+\[', l)
    if not m: continue
    comm, tid, tgid = m.groups()
    c[names.get(tgid, names.get(tid, comm + "*"))] += 1
c.pop("toybox", None); c.pop("sh", None)   # our own adb push/cat helpers
print(" ".join(f"{k}({v})" for k, v in c.most_common(8)) or "none")
PY
}

step_crash() {       # A.2.6
  rep "## A.2.6 Crash pipeline"; note_load
  ensure_up crash || { rep "boot failed"; return; }
  become_root
  sh_ 'logcat -b crash -c; ls /data/tombstones' > "$OUT/raw/tombstones-before.txt" 2>&1
  local p t k; p=$(sh_ 'pidof media.extractor' | tr -d '\r')
  rep "media.extractor pid: ${p:-none}"
  # control: a plain process, then the media parser process; poll up to 120 s each
  # (crash_dump is slow on a nested guest)
  for t in control media.extractor; do
    if [ $t = control ]; then sh_ 'sleep 300 </dev/null >/dev/null 2>&1 & echo $! > /data/local/tmp/ctl.pid' >/dev/null
      k=$(sh_ 'cat /data/local/tmp/ctl.pid' | tr -d '\r'); else k=$p; fi
    [ -n "$k" ] || continue
    sh_ "kill -SEGV $k"; local w=0
    while [ $w -lt 120 ]; do sleep 1; w=$((w+1))
      [ "$(sh_ 'ls /data/tombstones | grep -c tombstone_' | tr -d '\r')" -gt "$([ $t = control ] && echo 0 || echo "${ntomb:-0}")" ] && break; done
    ntomb=$(sh_ 'ls /data/tombstones | grep -c tombstone_' | tr -d '\r')
    rep "kill -SEGV $t (pid $k): tombstones after ${w}s: $ntomb"
  done
  rep "Tombstones:"; sh_ 'ls -l /data/tombstones' 2>&1 | code
  rep "First lines of the newest tombstone:"; sh_ 'f=$(ls -t /data/tombstones/tombstone_* 2>/dev/null | grep -v pb | head -1); [ -n "$f" ] && head -12 "$f"' 2>&1 | code
  rep "crash buffer:"; sh_ 'logcat -d -b crash' 2>&1 | head -30 | code
  rep "crash_dump / DEBUG lines in logcat:"; sh_ 'logcat -d -b all | grep -E "crash_dump|DEBUG  |tombstoned" | head -20' 2>&1 | code
  rep "dropbox:"; sh_ 'dumpsys dropbox | grep -iE "TOMBSTONE|crash|native" | tail -5' 2>&1 | code
  local np=""; for w in $(seq 1 30); do np=$(sh_ 'pidof media.extractor' | tr -d '\r'); [ -n "$np" ] && [ "$np" != "$p" ] && break; sleep 1; done
  rep "media.extractor running again as pid: $np (after ${w} s)"
  stop_dev
  if [ -n "$OLD_CF" ] && [ -f "$WEBP_POC" ]; then
    rep "### WebP PoC on the old build"
    local s; boot poc "$VMM" "$CPUS" "$MEM" --system_image_dir=/oldcf; s=$BOOT_S; rep "boot rc=$BOOT_RC ${s}s"
    if [ $BOOT_RC = 0 ]; then
      adb root >/dev/null; sleep 5
      docker cp "$WEBP_POC" "$C:/tmp/poc.webp"; adb push /tmp/poc.webp /sdcard/Download/poc.webp >/dev/null
      sh_ "content call --uri content://media/external/file --method scan_file --arg /storage/emulated/0/Download/poc.webp" >/dev/null 2>&1; sleep 30
      sh_ 'ls -l /data/tombstones; logcat -d -b crash | head -60' 2>&1 | code
    fi
    stop_dev
  else rep "WebP PoC: skipped (no OLD_CF/WEBP_POC; no pre-2023-10 build found, see artifacts/MANIFEST)."; fi
}

step_up() {          # boot, root, leave it running (with KEEP=1: interactive work)
  ensure_up up || { rep "boot failed"; return; }; become_root
  rep "device up as $SERIAL in container $C (KEEP=$KEEP)"
}

step_observe() {     # A.2.7
  rep "## A.2.7 Observation"; note_load
  ensure_up obs || { rep "boot failed"; return; }
  become_root; rep "adb root: $(sh_ 'id -u' | tr -d '\r' | sed 's/^0$/root (uid 0)/')"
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
  # The outside view of the disk is the raw userdata partition below Android's dm layer
  # (metadata encryption, dm-default-key). It is read as root inside the guest: no host
  # mount, and --use_overlay=false (to read the image file on the host) fails with crosvm
  # ("failed to lock file") and cannot follow an overlay boot in the same home.
  local fmt s raw dm
  # DISK_FORMATS (default "f2fs ext4"); DISK_EXTRA: more launch flags, e.g. --use_overlay=false
  # (only as the first launch in a container), so the host can read the data image file itself
  for fmt in ${DISK_FORMATS:-f2fs ext4}; do
    rep "### userdata $fmt"
    # shellcheck disable=SC2206
    local extra=(--data_policy=always_create --blank_data_image_mb=2048 ${DISK_EXTRA:-})
    has_flag userdata_format && extra+=(--userdata_format=$fmt)
    boot "disk-$fmt" "$VMM" "$CPUS" "$MEM" "${extra[@]}"; s=$BOOT_S; rep "boot rc=$BOOT_RC ${s}s"
    [ $BOOT_RC = 0 ] || continue
    become_root
    sh_ 'echo "ro.crypto.state=$(getprop ro.crypto.state) ro.crypto.type=$(getprop ro.crypto.type) metadata=$(getprop ro.crypto.metadata.enabled) fstab_suffix=$(getprop ro.boot.fstab_suffix)"
         grep " /data " /proc/mounts; for f in /vendor/etc/fstab.* /odm/etc/fstab.*; do [ -f $f ] && grep -H "/data " $f; done
         echo "userdata partition: $(readlink -f /dev/block/by-name/userdata)"; dmctl list devices 2>/dev/null | head; dmctl table userdata 2>/dev/null | sed "s/[0-9a-f]\{32,\}/<key>/g"' 2>&1 | tr -d '\r' | code
    raw=$(sh_ 'readlink -f /dev/block/by-name/userdata' | tr -d '\r')
    dm=$(sh_ 'grep " /data " /proc/mounts | cut -d" " -f1' | tr -d '\r')
    adb push /samples/sample.png /sdcard/Download/FILIA_MARKER.png >/dev/null
    sh_ 'for i in $(seq 1 64); do echo FILIA_PLAINTEXT_MARKER; done > /data/local/tmp/FILIA_MARKER.txt; sync; echo 3 > /proc/sys/vm/drop_caches' >/dev/null
    rep "plaintext marker (64 lines in /data/local/tmp, file name FILIA_MARKER in Download) found:"
    { echo "decrypted /data device $dm (control):"; sh_ "grep -a -o -e FILIA_PLAINTEXT_MARKER -e FILIA_MARKER.png $dm | sort | uniq -c"
      echo "raw partition $raw (outside view):"; sh_ "grep -a -o -e FILIA_PLAINTEXT_MARKER -e FILIA_MARKER.png $raw | sort | uniq -c; echo end"; } 2>&1 | tr -d '\r' | code
    # a tombstone to look for from outside
    sh_ 'sleep 300 </dev/null >/dev/null 2>&1 & p=$!; sleep 1; kill -SEGV $p; for i in $(seq 1 30); do ls /data/tombstones | grep -q tombstone_ && break; sleep 1; done; sync' >/dev/null 2>&1
    local crypt; crypt=$(sh_ 'getprop ro.crypto.state' | tr -d '\r')
    if [ "$crypt" != encrypted ] && [ "$fmt" = ext4 ]; then
      # outside view 1: the raw partition, pulled through the guest, read with debugfs on the host side
      x sh -c "/cf/bin/adb -s $SERIAL exec-out 'dd if=$raw bs=4M 2>/dev/null' > /work/userdata-$fmt.raw"
      rep "Outside view of the raw partition ($(x sh -c "du -h /work/userdata-$fmt.raw | cut -f1"), pulled through the guest), \`debugfs -c\` on the host side:"
      x sh -c "f=/work/userdata-$fmt.raw; dumpe2fs -h \$f 2>/dev/null | grep -E 'volume name|features|state'; for d in /media/0/Download /tombstones /local/tmp; do echo \"== ls \$d\"; debugfs -c -R \"ls -l \$d\" \$f 2>/dev/null | head -8; done; echo '== cat /local/tmp/FILIA_MARKER.txt'; debugfs -c -R 'cat /local/tmp/FILIA_MARKER.txt' \$f 2>/dev/null | head -2; rm -f \$f" 2>&1 | code
    fi
    adb exec-out "dd if=$raw bs=1M count=16 2>/dev/null" > "$OUT/raw/userdata-$fmt-head16M.bin" 2>/dev/null
    rep "First 16 MiB of the raw partition, read on the host:"
    { echo "file: $(file -b "$OUT/raw/userdata-$fmt-head16M.bin")"
      echo "entropy (bits/byte): $(python3 -I -c 'import math,sys,collections; d=open(sys.argv[1],"rb").read(); c=collections.Counter(d); print(round(-sum(v/len(d)*math.log2(v/len(d)) for v in c.values()),3) if d else "-")' "$OUT/raw/userdata-$fmt-head16M.bin")"
      x sh -c "dumpe2fs -h /out/raw/userdata-$fmt-head16M.bin 2>&1 | head -3; debugfs -c -R 'ls -l /' /out/raw/userdata-$fmt-head16M.bin 2>&1 | head -5"; } | code
    # outside view 2 (DISK_EXTRA=--use_overlay=false): the data image file on the host, after shutdown
    if [ "$crypt" != encrypted ] && [ "$fmt" = ext4 ] && grep -q -- '--use_overlay=false' <<<"${DISK_EXTRA:-}"; then
      stop_dev
      local img; img=$(xr sh -c "find /var/tmp/cvd /work -xdev -type f \( -name 'userdata.img' -o -name 'data.img' \) -size +100M 2>/dev/null | head -1")
      rep "Data image file on the host after shutdown: ${img:-none found}"
      [ -n "$img" ] && xr sh -c "file -b '$img'; debugfs -c -R 'ls -l /media/0/Download' '$img' 2>/dev/null | head -6; debugfs -c -R 'ls -l /tombstones' '$img' 2>/dev/null | head -5; debugfs -c -R 'cat /local/tmp/FILIA_MARKER.txt' '$img' 2>/dev/null | head -1" 2>&1 | code
    fi
  done
  rep "Rust ext4 reader: not available yet (FILia backend step 0.1); compare when it exists."
}

# Proof that the guest has no path to the internet (owner rule), before any trigger.
# A host-network container of the runner image runs tcpdump on every host interface
# (-i any: the real NIC and all Docker bridges; no sudo, nothing changed on the host).
# Positive control: the host itself reaches $PROOF_CTRL; the guest then tries ICMP,
# TCP and UDP to $PROOF_DST and a DNS name; the capture must hold no packet to them.
PROOF_CTRL="${PROOF_CTRL:-1.0.0.1}"; PROOF_DST="${PROOF_DST:-9.9.9.10 149.112.112.10}"; PROOF_DST6="${PROOF_DST6:-2620:fe::10}"
capture_start() { # name filter
  docker rm -f "$C-$1" >/dev/null 2>&1
  docker run -d --name "$C-$1" --network host --cap-add NET_RAW --cap-add NET_ADMIN \
    -v "$OUT":/out --entrypoint tcpdump "$IMG" -i any -nn -U -Z root -w "/out/raw/$1.pcap" "$2" >/dev/null
  sleep 3
}
capture_stop() { docker stop -t 2 "$C-$1" >/dev/null 2>&1; docker logs "$C-$1" > "$OUT/raw/$1.log" 2>&1; docker rm -f "$C-$1" >/dev/null 2>&1; }
pcap_read() { docker run --rm --network none -v "$OUT":/out:ro --entrypoint tcpdump "$IMG" -nn -r "/out/raw/$1" "${@:2}" 2>/dev/null; }
step_netproof() {
  rep "## No path to the internet (proof before the first trigger)"; note_load
  ensure_up proof || { rep "boot failed"; return; }
  become_root
  rep "Runner container network (docker --network none):"; xr ip -br addr 2>&1 | code
  rep "VMM netdevs (from the wrapper log):"; grep -ohE -- '-netdev [^ ]+' "$OUT"/qemu/cmdline-*.txt 2>/dev/null | sort -u | code
  rep "Guest view:"; sh_ 'ip -br addr; ip route show table all | grep -v "^local\|^broadcast\|fe80\|ff00" | head -20; getprop | grep -iE "net.dns|dhcp" | head' 2>&1 | code
  local f="host $PROOF_CTRL or host $PROOF_DST6"; for d in $PROOF_DST; do f="$f or host $d"; done
  capture_start proof "$f or tcp port 853"
  curl -s -o /dev/null --max-time 5 "https://$PROOF_CTRL/" ; rep "host control: curl https://$PROOF_CTRL rc=$?"
  { for d in $PROOF_DST; do
      sh_ "echo '# $d'; ping -c 2 -W 2 $d >/tmp/p 2>&1; echo ping rc=\$?; tail -2 /tmp/p;
           toybox nc -w 5 $d 443 </dev/null; echo tcp443 rc=\$?; toybox nc -w 5 $d 80 </dev/null; echo tcp80 rc=\$?;
           echo x | toybox nc -u -w 3 $d 53; echo udp53 rc=\$?"
    done
    sh_ "ping -c 1 -W 3 dns.google 2>&1 | head -2; toybox nc -w 5 10.0.2.2 22 </dev/null; echo slirp-host:22 rc=\$?"
    # IPv6: slirp sends router advertisements (fec0::/64), so the guest has a v6 default route
    sh_ "echo '# IPv6 $PROOF_DST6'; ping6 -c 2 -W 2 $PROOF_DST6 >/tmp/p 2>&1; echo ping6 rc=\$?; tail -1 /tmp/p;
         toybox nc -6 -w 5 $PROOF_DST6 443 </dev/null; echo tcp6-443 rc=\$?; toybox nc -6 -w 5 fec0::2 22 </dev/null; echo slirp6-host:22 rc=\$?"
  } 2>&1 | tr -d '\r' | code
  sleep 5; capture_stop proof
  rep "Capture on all host interfaces (filter: control, test addresses, port 853), packets per address:"
  { echo "control $PROOF_CTRL: $(pcap_read proof.pcap host "$PROOF_CTRL" | wc -l) packets (must be > 0)"
    for d in $PROOF_DST; do echo "guest target $d: $(pcap_read proof.pcap host "$d" | wc -l) packets (must be 0)"; done
    echo "guest target $PROOF_DST6: $(pcap_read proof.pcap host "$PROOF_DST6" | wc -l) packets (must be 0)"
    echo "tcp/853: $(pcap_read proof.pcap tcp port 853 | wc -l) packets"; } | tee "$OUT/raw/proof-summary.txt" | code
}

# A.2.9 phase 2: Android's Ethernet (hostnet2/eth2) through a QEMU hub to one slot of
# FILia's sink (vm/sink-pool.sh) plus tools/dhcp1.py (one DHCP lease, the sink has no
# DHCP). Needs SINK_DIR (the pool folder) and the slot socket mounted into the runner:
#   DOCKER_EXTRA="-v $SINK_DIR/sock/slot0.sock:/sink/slot.sock" ./spike.sh netsink
# The other two cards stay user-mode with restrict=on. The host capture (-i any,
# DNS/NTP/DoT) must not contain any name the guest asked the sink for.
step_netsink() {
  rep "## A.2.9 Network, ${NET_MINUTES} min with FILia's sink (Ethernet via QEMU hub to the sink slot; DHCP from tools/dhcp1.py)"; note_load
  [ "$VMM" = qemu_cli ] || { rep "needs VMM=qemu_cli (hub, filter-dump)"; return; }
  xr test -S /sink/slot.sock || { rep "no sink socket at /sink/slot.sock (DOCKER_EXTRA, see above): skipped"; return; }
  [ -n "${SINK_DIR:-}" ] && [ -f "$SINK_DIR/io/dns.log" ] || { rep "SINK_DIR not set or not a sink folder: skipped"; return; }
  stop_dev
  echo hostnet2 > "$OUT/qemu/sink.on"; touch "$OUT/qemu/pcap.on"
  docker exec -d -u cvd "$C" python3 -I /tools/dhcp1.py /out/qemu/dhcp.sock /out/qemu/q-dhcp.sock /out/raw/dhcp.log
  local s0; s0=$(wc -c < "$SINK_DIR/io/dns.log"); local t0; t0=$(wc -c < "$SINK_DIR/io/tcp.log")
  capture_start hostcap "port 53 or port 853 or port 123 or port 5353"
  boot netsink "$VMM" "$CPUS" "$MEM"; rep "boot rc=$BOOT_RC ${BOOT_S}s"
  if [ $BOOT_RC = 0 ]; then
    become_root
    sh_ 'ip -br addr show eth2; ip route show table all | grep eth2 | head; dumpsys connectivity | grep -E "NetworkAgentInfo|VALIDATED|PARTIAL|CAPTIVE" | head -8' 2>&1 | tr -d '\r' > "$OUT/raw/netsink-guest.txt"
    rep "Guest Ethernet after boot:"; head -20 "$OUT/raw/netsink-guest.txt" | code
    sleep $((NET_MINUTES*60))
    sh_ 'dumpsys connectivity | grep -E "NetworkAgentInfo|VALIDATED|PARTIAL|CAPTIVE|PrivateDns" | head -12' 2>&1 | tr -d '\r' >> "$OUT/raw/netsink-guest.txt"
  fi
  stop_dev; rm -f "$OUT/qemu/pcap.on" "$OUT/qemu/sink.on"; capture_stop hostcap
  xr pkill -f dhcp1.py
  tail -c +$((s0+1)) "$SINK_DIR/io/dns.log" > "$OUT/raw/sink-dns.log"; tail -c +$((t0+1)) "$SINK_DIR/io/tcp.log" > "$OUT/raw/sink-tcp.log"
  cp "$SINK_DIR/io/slot0.pcap" "$OUT/raw/sink-slot0.pcap" 2>/dev/null
  rep "DHCP responder:"; head -10 "$OUT/raw/dhcp.log" 2>/dev/null | code
  rep "DNS names the guest asked the sink (count, name):"
  grep -aoE 'query\[[A-Z0-9]+\] [^ ]+' "$OUT/raw/sink-dns.log" | awk '{print $1, $2}' | sort | uniq -c | sort -rn | head -40 | tee "$OUT/raw/sink-names.txt" | code
  rep "TCP connections the sink's catch-all received (target, first bytes escaped by the sink):"
  grep -a 'FILIA' "$OUT/raw/sink-tcp.log" | cut -c1-220 | head -40 | code
  local f; for f in "$OUT"/qemu/hostnet2-*.pcap; do [ -s "$f" ] || continue
    rep "Sample end of the wire ($(basename "$f")), destinations (src > dst, count):"
    pcap_read "../qemu/$(basename "$f")" | awk '{print $3" > "$5}' | sed 's/\.[0-9]*\( >\)/\1/; s/:$//' | sort | uniq -c | sort -rn | head -30 | code
  done
  rep "Sink end of the wire (slot0.pcap) frames: $(pcap_read sink-slot0.pcap | wc -l); sample end: $(for f in "$OUT"/qemu/hostnet2-*.pcap; do pcap_read "../qemu/$(basename "$f")"; done | wc -l)"
  rep "Host capture (all interfaces, DNS/DoT/NTP/mDNS, $(pcap_read hostcap.pcap | wc -l) packets): names the guest asked that appear on the host wire:"
  local n hits=0; for n in $(awk '{print $3}' "$OUT/raw/sink-names.txt" | sort -u); do
    pcap_read hostcap.pcap | grep -qF " $n." && { echo "LEAK? $n"; hits=$((hits+1)); }; done > "$OUT/raw/host-leaks.txt"
  rep "$hits (must be 0)"; [ -s "$OUT/raw/host-leaks.txt" ] && code < "$OUT/raw/host-leaks.txt"
}

# The phone scenario (owner, 18 Dec 2026: preconfigured, near a real phone; a simulated mobile
# connection that catches every attempt). The modem simulator stays on and presents an LTE
# data connection; its card (hostnet0) is wired straight to a sink slot, and the RIL address
# is Android's own (see PHONE_FLAGS below).
# Ethernet (hostnet2) and hostnet1 are dead (link up, nothing behind it): a phone has no
# Ethernet. Android's own defaults stay (Private DNS automatic, captive portal, NTP).
# Timeline: boot, PHONE_IDLE min idle, the trigger step (all samples), idle until
# PHONE_MINUTES. Needs SINK_DIR and the slot socket as for netsink.
# Android keeps its own carrier defaults (192.168.144.2/30, gateway .1, DNS 8.8.8.8): overriding
# them does not work (--extra_bootconfig_args ":=" lines land before Cuttlefish's defaults and the
# kernel rejects the whole bootconfig, Android falls into recovery; androidboot.* on the kernel
# command line lose against the bootconfig). The sink adapts instead: start it with
# SINK_SAMPLE_IPS=192.168.144.2, so it is the gateway and catches DNS to 8.8.8.8.
PHONE_FLAGS=()
preconfigure() {   # light, realistic settings; Android's network defaults stay
  sh_ 'setprop persist.sys.timezone Europe/Berlin; settings put system screen_off_timeout 1800000; svc power stayon true
       settings put global auto_time 1; settings get global private_dns_mode; settings get global captive_portal_mode' 2>&1 | tr -d '\r' > "$OUT/raw/preconfigure.txt"
  # BT_OFF=1 (the own launcher has no host Bluetooth: the HAL would crash-loop): Bluetooth off
  [ "${BT_OFF:-0}" = 1 ] && sh_ 'cmd bluetooth_manager disable; settings put global bluetooth_on 0' >/dev/null 2>&1
  # the helper stays on the phone (the saved state carries it)
  [ -f "$HERE/tools/filia-helper.dex" ] && adb push /tools/filia-helper.dex /data/local/tmp/ >/dev/null 2>&1
}
# Wi-Fi: Cuttlefish's virt_wifi (wlan0 on top of the card ro.vendor.virtwifi.port, eth2 =
# hostnet2). The image's setup_wifi runs too early at boot (Cuttlefish's own TODO
# b/202731768) and leaves no wlan0, so the runner repeats it, as a phone switches its radio
# on; then Wi-Fi on and connected to the simulated access point "VirtWifi" (open). Polls.
wifi_on() {
  sh_ 'p=$(getprop ro.vendor.virtwifi.port); [ -e /sys/class/net/wlan0 ] || /apex/com.google.cf.wifi/bin/setup_wifi --interface=$p >/dev/null 2>&1
       cmd wifi set-wifi-enabled enabled
       for i in $(seq 1 30); do cmd wifi status | grep -q "Wifi is enabled" && break; sleep 1; done
       cmd wifi status | grep -q "connected to" || cmd wifi connect-network VirtWifi open >/dev/null 2>&1
       for i in $(seq 1 45); do cmd wifi status | grep -q "connected to" && ip -4 addr show wlan0 | grep -q inet && break; sleep 1; done
       cmd wifi status | grep -E "connected|enabled" | head -2; ip -br addr show wlan0' 2>&1 | tr -d '\r'
}
leak_check() {     # names the guest asked the sink for, looked up in the host capture
  local n hits=0; for n in $(awk '{print $3}' "$OUT/raw/sink-names.txt" | sort -u); do
    pcap_read hostcap.pcap | grep -qF " $n." && { echo "LEAK? $n"; hits=$((hits+1)); }; done > "$OUT/raw/host-leaks.txt"
  rep "Host capture (all interfaces, DNS/DoT/NTP/mDNS, $(pcap_read hostcap.pcap | wc -l) packets): names the guest asked that appear on the host wire: $hits (must be 0)"
  [ -s "$OUT/raw/host-leaks.txt" ] && code < "$OUT/raw/host-leaks.txt"
}
# Saving the preconfigured phone (owner, 18 Dec 2026): fresh boot (start with
# --data_policy=always_create), preconfigure, Wi-Fi on and the access point saved (hostnet2
# keeps QEMU's DHCP here, restrict=on), let it settle, stop cleanly, and keep the whole
# (the *_fifo_vm FIFOs to the host daemons must stay in it: --resume does not recreate them,
# and without the sensors FIFOs system_server waits for sensorservice forever)
# per-run state (/work without the read-only host tree and the guest-RAM file, /var/tmp/cvd)
# as a sparse tar in SEASON. SEASON_RESTORE=1 starts later runs from it (--resume=true).
step_season() {
  rep "## Season: preconfigure once and save the state ($SEASON)"; note_load
  ensure_stopped
  boot season "$VMM" "$CPUS" "$MEM"; rep "boot rc=$BOOT_RC ${BOOT_S}s"
  [ $BOOT_RC = 0 ] || return
  become_root; preconfigure
  rep "Wi-Fi:"; wifi_on | code
  local t; for t in $(seq 1 120); do   # first-boot work (dexopt, package scan) quiet?
    [ "$(sh_ 'cut -d" " -f1 /proc/loadavg' | tr -d '\r' | cut -d. -f1)" -lt 2 ] && break; sleep 2; done
  rep "settled after $((t*2)) s more (load < 2)"
  sh_ 'sync' >/dev/null
  x timeout 180 /work/hostout/bin/stop_cvd >/dev/null 2>&1; ensure_stopped
  mkdir -p "$SEASON"
  local t0; t0=$(date +%s)
  xr sh -c 'cd / && tar -cSf - --exclude=work/hostout --exclude="*/internal/qemu.mem" --exclude="*.sock" var/tmp/cvd work' > "$SEASON/state.tar"
  { echo "FILia seasoned Android state ($(date -u +%FT%TZ))"; echo "image: $CF"; [ -f "$CF/FILIA-PREPARED" ] && sed -n 2,4p "$CF/FILIA-PREPARED"
    echo "launch flags: $(base_flags | tr '\n' ' ') (VMM=$VMM CPUS=$CPUS MEM=$MEM)"
    echo "preconfigured: time zone Europe/Berlin, screen stays on, auto time, Wi-Fi on + VirtWifi saved, helper in /data/local/tmp"
    sha256sum "$SEASON/state.tar"; } > "$SEASON/SEASON.txt"
  rep "saved in $(( $(date +%s) - t0 )) s: $(du -h --apparent-size "$SEASON/state.tar" | cut -f1) apparent, $(du -h "$SEASON/state.tar" | cut -f1) on disk"
  code < "$SEASON/SEASON.txt"
}

step_phone() {
  local total="${PHONE_MINUTES:-20}" idle="${PHONE_IDLE:-5}"
  rep "## Phone scenario: LTE (modem simulator) to FILia's sink, ${total} min, triggers after ${idle} min"; note_load
  [ "$VMM" = qemu_cli ] || { rep "needs VMM=qemu_cli (netdev map, filter-dump)"; return; }
  xr test -S /sink/slot.sock || { rep "no sink socket at /sink/slot.sock: skipped"; return; }
  [ -n "${SINK_DIR:-}" ] && [ -f "$SINK_DIR/io/dns.log" ] || { rep "SINK_DIR not set: skipped"; return; }
  stop_dev
  # mobile (hostnet0) and Wi-Fi (hostnet2, virt_wifi) on one hub with the sink and DHCP;
  # PHONE_NET=mobile: the mobile link alone, Wi-Fi card dead
  if [ "${PHONE_NET:-both}" = mobile ]; then printf 'hostnet0=sink\nhostnet1=dead\nhostnet2=dead\n' > "$OUT/qemu/net.map"
  else printf 'hostnet0=hub\nhostnet1=dead\nhostnet2=hub\n' > "$OUT/qemu/net.map"
    docker exec -d -u cvd "$C" python3 -I /tools/dhcp1.py /out/qemu/dhcp.sock /out/qemu/q-dhcp.sock /out/raw/dhcp.log; fi
  touch "$OUT/qemu/pcap.on"
  local s0 t0 start; s0=$(wc -c < "$SINK_DIR/io/dns.log"); t0=$(wc -c < "$SINK_DIR/io/tcp.log")
  capture_start hostcap "port 53 or port 853 or port 123 or port 5353"
  boot phone "$VMM" "$CPUS" "$MEM" ${PHONE_FLAGS[@]+"${PHONE_FLAGS[@]}"}; rep "boot rc=$BOOT_RC ${BOOT_S}s"
  if [ $BOOT_RC = 0 ]; then
    start=$(date +%s)
    become_root
    if [ "${SEASON_RESTORE:-0}" = 1 ]; then rep "Started from the saved state $SEASON (no preconfiguration needed)"
    else preconfigure; rep "Preconfiguration (private_dns_mode, captive_portal_mode as found):"; code < "$OUT/raw/preconfigure.txt"; fi
    [ "${PHONE_NET:-both}" = mobile ] || { rep "Wi-Fi:"; wifi_on | code; }
    sh_ 'ip -br addr | grep -vE "DOWN|^lo|dummy"; ip route show table all | grep -E "default|10.0.2" | head -6; getprop gsm.operator.alpha; getprop gsm.network.type; getprop ro.boot.ril_ipaddr; getprop ro.boot.ril_dns' 2>&1 | tr -d '\r' > "$OUT/raw/phone-guest.txt"
    rep "Guest network after boot:"; code < "$OUT/raw/phone-guest.txt"
    sleep $(( idle*60 - ($(date +%s) - start) > 0 ? idle*60 - ($(date +%s) - start) : 0 ))
    echo "$(date +%s) triggers start" >> "$OUT/raw/phone-timeline.txt"
    [ "${PHONE_TRIGGERS:-1}" = 1 ] && step_triggers
    echo "$(date +%s) triggers end" >> "$OUT/raw/phone-timeline.txt"
    local left=$(( total*60 - ($(date +%s) - start) )); [ $left -gt 0 ] && sleep $left
    rep "After ${total} min:"
    { sh_ 'dumpsys connectivity | grep -E "^  NetworkAgentInfo" | grep -oE "ni\{[^}]*\}|created=[^ ]*|Policies : [A-Z_&]*" | paste - - - '
      # dropbox survives the trigger step's logcat -c
      echo "system_server crashes (dropbox): $(sh_ 'dumpsys dropbox' | grep -c 'system_server_crash')"
      sh_ 'dumpsys dropbox --print system_server_crash' | grep -E 'Lost network stack|Exception' | head -3
      sh_ 'cmd wifi status | grep -E "connected|enabled" | head -2' 
      echo "uptime: $(sh_ 'cut -d" " -f1 /proc/uptime' | tr -d '\r') s"; } 2>&1 | tr -d '\r' | code
    sh_ 'logcat -d -b all' > "$OUT/raw/logcat-phone-end.txt" 2>&1
  fi
  stop_dev; rm -f "$OUT/qemu/pcap.on" "$OUT/qemu/net.map"; capture_stop hostcap
  tail -c +$((s0+1)) "$SINK_DIR/io/dns.log" > "$OUT/raw/sink-dns.log"; tail -c +$((t0+1)) "$SINK_DIR/io/tcp.log" > "$OUT/raw/sink-tcp.log"
  cp "$SINK_DIR/io/slot0.pcap" "$OUT/raw/sink-slot0.pcap" 2>/dev/null
  rep "DNS names the guest asked the sink (count, name):"
  grep -aoE 'query\[[A-Z0-9]+\] [^ ]+' "$OUT/raw/sink-dns.log" | awk '{print $1, $2}' | sort | uniq -c | sort -rn | head -40 | tee "$OUT/raw/sink-names.txt" | code
  rep "TCP connections to the sink's catch-all, by target (count):"
  grep -aoE 'to=[0-9.]+:[0-9]+' "$OUT/raw/sink-tcp.log" | sort | uniq -c | sort -rn | head -20 | code
  rep "First request line per HTTP connection (decoded):"
  grep -aoE 'first=[0-9a-f]+' "$OUT/raw/sink-tcp.log" | cut -d= -f2 | python3 -I -c 'import sys,collections
c=collections.Counter()
for h in sys.stdin:
    b=bytes.fromhex(h.strip()[:200] if len(h.strip())%2==0 else h.strip()[:199])
    l=b.split(b"\r\n")[0]
    c[l.decode("latin1") if l[:4] in (b"GET ",b"POST",b"HEAD",b"PUT ",b"CONN") else ("TLS ClientHello" if b[:2]==b"\x16\x03" else "other")]+=1
for k,v in c.most_common(15): print(v, k)' | code
  local f; for f in "$OUT"/qemu/hostnet0-*.pcap; do [ -s "$f" ] || continue
    rep "Sample end of the wire, LTE card ($(basename "$f")), destinations (src > dst, count):"
    pcap_read "../qemu/$(basename "$f")" | awk '{print $3" > "$5}' | sed 's/\.[0-9]*\( >\)/\1/; s/:$//' | sort | uniq -c | sort -rn | head -25 | code
  done
  for f in "$OUT"/qemu/hostnet2-*.pcap; do [ -s "$f" ] || continue
    rep "Sample end of the wire, Wi-Fi card ($(basename "$f")), destinations (src > dst, count):"
    pcap_read "../qemu/$(basename "$f")" | awk '{print $3" > "$5}' | sed 's/\.[0-9]*\( >\)/\1/; s/:$//' | sort | uniq -c | sort -rn | head -20 | code
  done
  [ -f "$OUT/raw/dhcp.log" ] && { rep "DHCP (Wi-Fi):"; head -5 "$OUT/raw/dhcp.log" | code; }
  xr pkill -f dhcp1.py 2>/dev/null
  leak_check
}

step_network() {     # A.2.9 phase 1 (no answers); phase 2 (FILia sink) is manual, see README
  rep "## A.2.9 Network, ${NET_MINUTES} min without answers (container --network none, NET=$NET)"; note_load
  if [ "$NET" = slirp ]; then
    [ "$VMM" = qemu_cli ] || { rep "slirp capture needs VMM=qemu_cli (filter-dump)"; return; }
    touch "$OUT/qemu/pcap.on"
  fi
  local s; boot net "$VMM" "$CPUS" "$MEM"; s=$BOOT_S; rep "boot rc=$BOOT_RC ${s}s"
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
[ "${STEPS[0]}" = all ] && STEPS=(precheck netproof boot matrix resources parallel daemons avx2 triggers crash observe disk network netsink)
{ echo "# FILia Android spike report $RUN_ID"; echo; echo "build: $(head -4 "$HERE/PREBUILT-MANIFEST" | tail -2 | tr -s ' ' | tr '\n' ' ')"
  echo "config: NET=$NET VSOCK=$VSOCK VMM=$VMM CPUS=$CPUS MEM=$MEM BOOT_N=$BOOT_N MATRIX_N=$MATRIX_N BOOT_TIMEOUT=$BOOT_TIMEOUT DOCKER_CPUS=$DOCKER_CPUS RAM=$RAM LAUNCH_EXTRA=${LAUNCH_EXTRA:-} steps: ${STEPS[*]}"; echo; } > "$REPORT"
start_container
HELP="$(x sh -c '/cf/bin/assemble_cvd --helpxml; /cf/bin/run_cvd --helpxml' 2>/dev/null)"
for s in "${STEPS[@]}"; do
  declare -F "step_$s" >/dev/null || { log "unknown step $s"; continue; }
  case "$s" in precheck|avx2) ;; *) cpu_gate || continue ;; esac
  log "step $s"; "step_$s"; rep ""
done
