#!/bin/bash
# FILia's own launcher for the Android guest (variant B prototype; plan B.4): plain QEMU on the
# host, no launch_cvd/run_cvd, no container, no vsock, no adb. Cuttlefish is used only offline
# (bundle step) to assemble and season the disks (vb-prepare.sh turns them into raw templates).
#
#   own-qemu.sh start    boot from the seasoned disks (read-only) with per-run overlays in RAM
#   own-qemu.sh sh CMD   run CMD as root on the console shell; output escaped (guest-controlled)
#   own-qemu.sh deliver  copy the sample (SAMPLE= at start: a read-only ext4 disk) into Download
#   own-qemu.sh analyze  deliver, then scan, thumbnail, VIEW and helper with readers per phase
#   own-qemu.sh wifi     switch Wi-Fi on and connect to the simulated access point (NET=sink)
#   own-qemu.sh snapshot pause the booted, idle phone and keep RAM + disks as templates ($VB/snap)
#   own-qemu.sh stop     power off and stop the helpers
#   own-qemu.sh machine  print what a snapshot taken now would depend on (machine, QEMU)
# SNAP=1 start: restore the snapshot instead of booting (then fresh entropy and the current time).
#
# JAIL=1 (default): FILia's jail of the Linux VM sandbox (../vm/vmlib.sh), for QEMU and for every
# host helper that reads guest data:
#   QEMU      a subordinate uid (SLOT), a systemd user scope (CPU = CPUS x 100%, memory = guest
#             + 768 MiB, tasks), bubblewrap (all namespaces incl. network, no capabilities, only
#             QEMU, its libraries and the virtio-gpu modules, /dev/kvm and this run's files),
#             FILia's seccomp filter, QEMU's -sandbox, VT-x hidden from the guest, no core dumps;
#   helpers   (console relay and console client, oemlock responder, DHCP responder, Cuttlefish's
#             sensors_simulator, modem_simulator and vhost_device_vsock) a subordinate uid of their
#             own (HSLOT, default SLOT + 1000: neither the caller's nor QEMU's), no groups, a
#             systemd scope each (HELPER_MEM MiB, default 256: measured peak 9 MiB; 64 tasks; one CPU), the run's time
#             limit, bubblewrap without network, no capabilities, FILia's seccomp filter, /usr
#             read-only, and only the helpers' dir ($RUN/vm/h) writable: not QEMU's disks, not its
#             control socket (QMP).
# Per-run files are in $RUN/vm (ACL: the caller and the VM's uid only); what QEMU and the helpers
# share (sockets, FIFOs, the helpers' logs and Cuttlefish instance dir) is in $RUN/vm/h; the
# templates are read-only.
#
# Review of 19 Dec 2026 (docs/research/Fable review 2026-12-19 ...): the helpers parse guest data
# (the modem simulator is a C++ AT-command parser fed by the guest's RIL) and ran as the CALLER'S
# uid with the caller's groups, outside any memory, CPU or time limit, with QEMU's whole run dir
# writable, QMP socket included (S1). The machine also carried devices the phone never uses (S4):
# see "the machine" in start().
#
# Env: VB (templates in RAM, default $FILIA_ANDROID_VB/spike, FILIA_ANDROID_VB default /run/filia-vb;
#      with FILIA_ANDROID: $FILIA_ANDROID_VB/android-<version>), RUN (default $VB/run), CPUS (4), MEM
#      (4096), NET (dead | sink: Wi-Fi card on a hub with SINK_SOCK and tools/dhcp1.py), SLOT (40),
#      QEMU (default the host's; needs virtio-gpu-pci, Arch: qemu-hw-display-virtio-gpu-pci),
#      QEMU_SHARE (firmware dir of another QEMU), CF_HOST (Cuttlefish host package: the sensors
#      and modem simulators, vsock backend), MOBILE (1: the mobile link, seasoned "phone" variant),
#      SAMPLE, HELPER_DEX (tools/filia-helper.dex), BOOT_TIMEOUT (600), JAIL (1), HSLOT, HELPER_MEM,
#      RUN_LIMIT (the VM's and the helpers' hard time limit, 3600 s), MEM_SLACK (scope memory above the guest
#      RAM, 768 MiB; for a start that will take a snapshot: MEM + 768, because the RAM file written
#      to tmpfs is charged to the VM's scope).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; VMDIR="$(cd "$HERE/../vm" && pwd)"
. "$HERE/tools/android-env.sh"   # FILIA_ANDROID: VB, CF_HOST, HELPER_DEX of an installed bundle
VB="${VB:-${FILIA_ANDROID_VB:-/run/filia-vb}/spike}"; RUN="${RUN:-$VB/run}"; W="$RUN/vm"; H="$W/h"
# The device set of the machine below. A snapshot restores only into the machine it was taken
# from: "snapshot" records this number and the QEMU version, "SNAP=1 start" compares them.
DEVSET=2
CPUS="${CPUS:-4}"; MEM="${MEM:-4096}"; NET="${NET:-dead}"; BOOT_TIMEOUT="${BOOT_TIMEOUT:-600}"
JAIL="${JAIL:-1}"; SLOT="${SLOT:-40}"; HSLOT="${HSLOT:-$((SLOT + 1000))}"
_q="${QEMU:-/usr/bin/qemu-system-x86_64}"
if [ "$JAIL" = 1 ]; then
  # shellcheck source=../vm/vmlib.sh
  . "$VMDIR/vmlib.sh"            # U G SUB SUBG GROUPMAP SETGROUPS check_slot host_uid mapped sock_acl
  check_slot "$SLOT"; VUID=$(host_uid "$SLOT")
  check_slot "$HSLOT"; HUID=$(host_uid "$HSLOT")
  [ "$HSLOT" != "$SLOT" ] || { echo "HSLOT must differ from SLOT" >&2; exit 2; }
fi
QEMU="$_q"

# --- jails ------------------------------------------------------------------------------------
# what QEMU may see: the binary, its libraries, the virtio-gpu modules and their libraries,
# the firmware dir; every library at its real path, the loader's names as links (as vmlib.sh)
qemu_view() {
  local mods="" m libs v
  for m in /usr/lib/qemu/hw-display-virtio-gpu.so /usr/lib/qemu/hw-display-virtio-gpu-pci.so; do
    [ "$QEMU" = /usr/bin/qemu-system-x86_64 ] && [ -f "$m" ] && mods="$mods $m"; done
  # shellcheck disable=SC2086
  libs=$(for b in "$QEMU" $mods; do ldd "$b"; done | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u)
  v="--ro-bind $QEMU $QEMU"
  [ -d /usr/share/qemu ] && v="$v --ro-bind /usr/share/qemu /usr/share/qemu"
  [ -n "${QEMU_SHARE:-}" ] && v="$v --ro-bind $QEMU_SHARE $QEMU_SHARE"
  for m in $mods; do v="$v --ro-bind $m $m"; done
  # shellcheck disable=SC2086
  v="$v $({ printf '%s\n' $libs; echo --; readlink -f $libs; } | awk '
    $0 == "--" { half = 1; next }
    !half { name[++n] = $0; next }
    { r = $0; l = name[++m]; printf " --ro-bind %s %s", r, r
      if (l ~ /^\/lib(64)?\//) l = "/usr" l
      if (l != r) printf " --symlink %s %s", r, l }')"
  echo "$v"
}
grant() { [ "$JAIL" = 1 ] && setfacl -m "u:$VUID:rw,m::rw" "$@"; true; }   # the VM uid may use these files
# helper CMD...: a host helper that reads guest data, jailed (or plain with JAIL=0). As QEMU's
# jail (vmlib.sh launch): a systemd scope, a hard time limit, a user namespace mapping the
# subordinate range, the tools (and Cuttlefish's host package) bind-mounted read-only to places
# the helpers' uid can reach (it has no access to the caller's home), the switch to that uid with
# no groups, then bubblewrap. Only $H is writable.
HSCOPE=""
helper() {
  if [ "$JAIL" != 1 ]; then "$@"; return; fi
  local extra=() mnt=("$HERE/tools" "$RUN/hm/tools") scope=()
  [ -n "${CF_HOST:-}" ] && { mnt+=("$CF_HOST" "$RUN/hm/cf"); extra+=(--ro-bind "$RUN/hm/cf" "$CF_HOST"); }
  [ -n "$HSCOPE" ] || { systemd-run --user --scope --quiet true 2>/dev/null && HSCOPE=1 || HSCOPE=0; }
  # --expand-environment=no: systemd-run would otherwise expand ${VAR} inside the arguments (a
  # console command such as "${f##*/}" came out empty)
  [ "$HSCOPE" = 1 ] && scope=(systemd-run --user --scope --quiet --collect --expand-environment=no -p "MemoryMax=${HELPER_MEM:-256}M"
    -p MemorySwapMax=0 -p TasksMax=64 -p CPUQuota=100%)
  # shellcheck disable=SC2016
  "${scope[@]}" timeout -s KILL "${RUN_LIMIT:-3600}" \
    unshare --user --mount --propagation private --map-users="0:$U:1" --map-users="1:${SUB%:*}:${SUB#*:}" \
    --map-groups="0:$G:1" --map-groups="1:${SUBG%:*}:${SUBG#*:}" --setgroups allow -- \
    sh -c 'umask 007; while [ "$1" != -- ]; do mount --bind -o ro "$1" "$2" && mount -o remount,bind,ro "$2" || exit 1; shift 2; done; shift; exec "$@"' \
    filia-binds "${mnt[@]}" -- \
    setpriv --reuid="$HSLOT" --regid="$HSLOT" --clear-groups -- \
    bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv --setenv LC_ALL C \
    --setenv CUTTLEFISH_CONFIG_FILE "$H/cuttlefish_config.json" --setenv CUTTLEFISH_INSTANCE 1 \
    --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --dev /dev --proc /proc --tmpfs /tmp --bind "$H" "$H" --ro-bind "$RUN/hm/tools" "$HERE/tools" \
    "${extra[@]}" --seccomp 9 -- "$@" 9<"$RUN/deny.bpf"
}
run_qemu() {  # QEMU args...
  if [ "$JAIL" != 1 ]; then ulimit -c 0; "$QEMU" "$@"; return; fi
  # QEMU's own seccomp filter (-sandbox) is required in the jail: a QEMU built without it (the
  # Cuttlefish host package's) only with ALLOW_NO_QEMU_SANDBOX=1, for tests (FILia's filter stays)
  QSANDBOX=on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny
  local probe; probe=$("$QEMU" -machine none -display none -nodefaults -no-user-config -sandbox on -version 2>&1)
  if grep -q 'not enabled\|no option group' <<<"$probe"; then
    [ "${ALLOW_NO_QEMU_SANDBOX:-0}" = 1 ] || { echo "$QEMU has no -sandbox support: use the host's QEMU (ALLOW_NO_QEMU_SANDBOX=1 for tests)" >&2; exit 2; }
    echo "warning: $QEMU without -sandbox (test only)" >&2; QSANDBOX=""
  fi
  local view binds=(--bind "$W" "$W") f scope=()
  view=$(qemu_view)
  for f in os-seasoned.raw persistent-seasoned.raw sdcard.raw bootloader.qemu; do binds+=(--ro-bind "$VB/$f" "$VB/$f"); done
  [ "${SNAP:-0}" = 1 ] && binds+=(--ro-bind "$VB/snap" "$VB/snap")
  [ -n "${SINK_SOCK:-}" ] && binds+=(--bind "$SINK_SOCK" "$SINK_SOCK")
  systemd-run --user --scope --quiet true 2>/dev/null && scope=(systemd-run --user --scope --quiet --collect --expand-environment=no
    -p "MemoryMax=$((MEM + ${MEM_SLACK:-768}))M" -p MemorySwapMax=0 -p TasksMax=256 -p "CPUQuota=$((CPUS * 100))%")
  ulimit -c 0
  # shellcheck disable=SC2086
  # no exec: this subshell stays bwrap's parent for the VM's lifetime (--die-with-parent would
  # otherwise end the VM when "own-qemu.sh start" returns)
  # a hard limit for the whole VM (RUN_LIMIT seconds; as run-one.sh): KILL, no grace
  "${scope[@]}" timeout -s KILL "${RUN_LIMIT:-3600}" unshare --user --map-users="0:$U:1" --map-users="1:${SUB%:*}:${SUB#*:}" \
    --map-groups="0:$G:1" --map-groups="1:${SUBG%:*}:${SUBG#*:}" $GROUPMAP --setgroups allow -- \
    setpriv --reuid="$SLOT" --regid="$SLOT" $SETGROUPS -- \
    bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
      $view --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
      --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /tmp "${binds[@]}" --seccomp 9 -- \
      "$QEMU" ${QSANDBOX:+-sandbox "$QSANDBOX"} "$@" \
    9<"$RUN/deny.bpf"
}
wait_for() { local i; for i in $(seq 1 100); do [ -e "$1" ] && return 0; sleep 0.05; done; echo "missing $1" >&2; return 1; }

# --- start ------------------------------------------------------------------------------------
start() {
  # the templates and the snapshot are the caller's alone and match their SHA256SUMS
  # (vb-prepare.sh, snapshot): vmlib.sh check_templates. Ownership and modes on every start; the
  # hashes (20 GB, in parallel) once, then only when a stamp of the files' size, times and
  # inode no longer matches (FILIA_IMG_CHECKED=1 skips the hashing, as run-one.sh)
  if [ "$JAIL" = 1 ]; then
    check_templates "$VB"; [ "${SNAP:-0}" = 1 ] && check_templates "$VB/snap"
  elif [ "${FILIA_IMG_CHECKED:-0}" != 1 ]; then
    local sums; for sums in "$VB/SHA256SUMS" $([ "${SNAP:-0}" = 1 ] && echo "$VB/snap/SHA256SUMS"); do
      [ -f "$sums" ] || { echo "no $sums: templates unchecked (vb-prepare.sh / snapshot write it)" >&2; exit 2; }
      (cd "$(dirname "$sums")" && sha256sum --quiet -c "$(basename "$sums")") || { echo "template hash mismatch: $sums" >&2; exit 2; }
    done
  fi
  # a snapshot restores only into the machine and the QEMU it was taken from: say so here
  # instead of failing in the middle of the restore
  if [ "${SNAP:-0}" = 1 ]; then
    [ -f "$VB/snap/vm.mig" ] || { echo "no snapshot in $VB/snap (own-qemu.sh snapshot)" >&2; exit 2; }
    local want; want="devset=$DEVSET qemu=$("$QEMU" --version | head -1)"
    grep -qxF "$want" "$VB/snap/SNAP.txt" 2>/dev/null || {
      echo "the snapshot in $VB/snap is of another machine or QEMU: take a new one (own-qemu.sh snapshot)" >&2
      echo "  wanted: $want" >&2; echo "  found:  $(grep '^devset=' "$VB/snap/SNAP.txt" 2>/dev/null | cat -v)" >&2; exit 2; }
  fi
  [ -e "$RUN/qemu.pid" ] && stop
  rm -rf "$RUN" 2>/dev/null || { [ "$JAIL" = 1 ] && mapped rm -rf "$RUN"; }
  mkdir -p "$W" "$RUN/hm/tools" "$RUN/hm/cf"; chmod 0711 "$RUN" "$RUN/hm"; chmod 0700 "$W"
  # the VM and helper uids reach their run folder only through $VB's parents: each needs search
  # (x) for others (0711 lists nothing). A 0700 parent, e.g. a tmpfs mounted mode=0700, made the
  # jailed helpers fail later with "Permission denied" and a missing console socket.
  if [ "$JAIL" = 1 ]; then local p=$RUN
    while p=$(dirname "$p"); [ "$p" != / ]; do
      [ "$(( 0$(stat -c %a "$p") & 01 ))" = 1 ] && continue
      echo "start: $p is not searchable by the VM uids (mode $(stat -c %a "$p")): chmod o+x it (0711 lists nothing)" >&2; exit 2
    done
  fi
  python3 -I "$VMDIR/seccomp-deny.py" "$RUN/deny.bpf" >/dev/null; chmod 0444 "$RUN/deny.bpf"
  if [ "$JAIL" = 1 ]; then   # the VM uid: this dir only; default ACL so the caller keeps access
    setfacl -m "u:$VUID:rwx,d:u:$VUID:rwx,d:u:$U:rwx,m::rwx,d:m::rwx" "$W"
    # the helpers' uid: through $W into $H only, where QEMU's uid and the caller may use what
    # the helpers make (sockets, FIFOs, logs) by the default ACL
    mkdir "$H"; chmod 0700 "$H"
    setfacl -m "u:$HUID:x" "$W"
    setfacl -m "u:$HUID:rwx,u:$VUID:rwx,d:u:$HUID:rwx,d:u:$VUID:rwx,d:u:$U:rwx,m::rwx,d:m::rwx" "$H"
    # the sink's slot socket: made by the sink's QEMU (its own uid when the pool has one), so
    # the grant goes through the mapping and on the socket itself, never through a link
    if [ -n "${SINK_SOCK:-}" ]; then
      [ -S "$SINK_SOCK" ] || { echo "NET=sink needs SINK_SOCK (a sink slot socket)" >&2; exit 2; }
      sock_acl "u:$SLOT:rw" "$SINK_SOCK" || exit 2
    fi
  else mkdir "$H"; fi
  # per-run overlays on the read-only templates (never written): the seasoned disks, or with
  # SNAP=1 the disks of the snapshot (taken by "own-qemu.sh snapshot" on a booted, idle phone)
  if [ "${SNAP:-0}" = 1 ]; then
    local d; for d in os persistent sdcard; do qemu-img create -q -f qcow2 -b "$VB/snap/$d.qcow2" -F qcow2 "$W/$d.qcow2"; done
    cp "$VB/snap/pflash.img" "$VB/snap/pstore" "$VB/snap/access-kregistry" "$VB/snap/hwcomposer-pmem" "$W/"
  else
    qemu-img create -q -f qcow2 -b "$VB/os-seasoned.raw" -F raw "$W/os.qcow2"
    qemu-img create -q -f qcow2 -b "$VB/persistent-seasoned.raw" -F raw "$W/persistent.qcow2"
    qemu-img create -q -f qcow2 -b "$VB/sdcard.raw" -F raw "$W/sdcard.qcow2"
    cp "$VB/pflash.img" "$W/pflash.img"
    for f in pstore access-kregistry hwcomposer-pmem; do truncate -s 2M "$W/$f"; done
  fi
  for f in kernel.log logcat.log serial.log wifi.pcap qemu.out; do : > "$W/$f"; done
  grant "$W"/*.qcow2 "$W/pflash.img" "$W/pstore" "$W/access-kregistry" "$W/hwcomposer-pmem" \
    "$W/kernel.log" "$W/logcat.log" "$W/serial.log" "$W/wifi.pcap"
  local cons=() i
  cons+=(-chardev "file,id=hvc0,path=$W/kernel.log" -device virtconsole,bus=virtio-serial.0,chardev=hvc0)
  # hvc1 = the console shell: tools/conrelay.py keeps it connected from the start (an unconnected
  # socket gives the shell end-of-file and it exits); commands go to $H/console.sock
  helper python3 -I "$HERE/tools/conrelay.py" "$H/console-guest.sock" "$H/console.sock" "$H/console.log" </dev/null >>"$W/helpers.log" 2>&1 & echo $! > "$RUN/conrelay.pid"
  wait_for "$H/console-guest.sock" || exit 1
  cons+=(-chardev "socket,id=hvc1,path=$H/console-guest.sock,server=off" -device virtconsole,bus=virtio-serial.0,chardev=hvc1)
  # hvc18/19 = sensors control/data: Cuttlefish's sensors_simulator answers (tools/sensors-sim.py)
  # Cuttlefish's host tools (sensors, modem, vsock) read its instance config and log into the
  # instance dir named there: a copy with those paths moved into the run dir and the host package
  local cfg="${CF_CONFIG:-$VB/state/work/cuttlefish/assembly/cuttlefish_config.json}"
  if [ -n "${CF_HOST:-}" ] && [ -f "$cfg" ]; then
    sed -E "s#/var/tmp/cvd/[0-9]+/[0-9]+/artifacts/host_tools#$CF_HOST#g; s#/var/tmp/cvd/[0-9]+/[0-9]+/home#$H/cfhome#g; s#\"/work/#\"$H/cfhome/#g" "$cfg" > "$H/cuttlefish_config.json"
    mkdir -p "$H/cfhome/cuttlefish/instances/cvd-1/logs" "$H/cfhome/cuttlefish/instances/cvd-1/internal"
  fi
  # MOBILE=1: the mobile link. RIL -> vsock host port 9600 -> vhost_device_vsock (user space,
  # Cuttlefish's) -> Unix socket vm.vsock_9600 -> modem_simulator; both jailed like the others
  local vsock=()
  if [ "${MOBILE:-0}" = 1 ]; then
    [ -x "${CF_HOST:-}/bin/vhost_device_vsock" ] && [ -x "$CF_HOST/bin/modem_simulator" ] || { echo "MOBILE=1 needs CF_HOST (vhost_device_vsock, modem_simulator)" >&2; exit 2; }
    # the SIM profile and the modem's state, as assembled into the instance dir
    local f; for f in iccprofile_for_sim0.xml modem_nvram.json; do
      [ -f "$VB/state/work/cuttlefish/instances/cvd-1/$f" ] && cp "$VB/state/work/cuttlefish/instances/cvd-1/$f" "$H/cfhome/cuttlefish/instances/cvd-1/"; done
    # copies carry their source's mode into the ACL mask: the helpers' uid writes the modem state
    [ "$JAIL" = 1 ] && setfacl -R -m "u:$HUID:rwX,m::rwX" "$H/cfhome" "$H/cuttlefish_config.json"
    helper python3 -I "$HERE/tools/modem-sim.py" "$CF_HOST/bin/modem_simulator" "$H/vm.vsock" 9600 </dev/null >>"$W/modem.log" 2>&1 & echo $! > "$RUN/modem.pid"
    wait_for "$H/vm.vsock_9600" || exit 1
    helper "$CF_HOST/bin/vhost_device_vsock" --vm "guest-cid=3,socket=$H/vhost-vsock.sock,uds-path=$H/vm.vsock" </dev/null >>"$W/vsock.log" 2>&1 & echo $! > "$RUN/vsock.pid"
    wait_for "$H/vhost-vsock.sock" || exit 1
    # vhost-user vsock blocks migration: a snapshot is taken without the device (snapshot unplugs
    # it) and a restore plugs it in again after "cont" (the guest's RIL reconnects); a fixed slot
    # (1e.0), so the other devices keep their PCI addresses (the snapshot's RAM blocks are named
    # after them)
    vsock=(-chardev "socket,id=char_vsock,path=$H/vhost-vsock.sock")
    [ "${SNAP:-0}" = 1 ] || vsock+=(-device vhost-user-vsock-pci-non-transitional,chardev=char_vsock,id=vsock0,addr=1e.0)
  fi
  local sim="${CF_HOST:-}/bin/sensors_simulator"
  if [ -x "$sim" ] && [ -f "$H/cuttlefish_config.json" ]; then
    if [ "$JAIL" = 1 ]; then helper python3 -I "$HERE/tools/sensors-sim.py" "$sim" "$H/sensors" > "$W/sensors.log" 2>&1 & echo $! > "$RUN/sensors.pid"
    else CUTTLEFISH_CONFIG_FILE="$H/cuttlefish_config.json" CUTTLEFISH_INSTANCE=1 \
           python3 -I "$HERE/tools/sensors-sim.py" "$sim" "$H/sensors" > "$W/sensors.log" 2>&1 & echo $! > "$RUN/sensors.pid"; fi
    wait_for "$H/sensors_data.out" || exit 1
  fi
  cons+=(-chardev "file,id=hvc2,path=$W/logcat.log" -device virtconsole,bus=virtio-serial.0,chardev=hvc2)
  # hvc10 = oemlock (U-Boot's AVB asks whether the device is locked): tools/oemlock.py answers
  helper python3 -I "$HERE/tools/oemlock.py" "$H/oemlock.sock" "$H/oemlock.log" </dev/null >>"$W/helpers.log" 2>&1 & echo $! > "$RUN/oemlock.pid"
  wait_for "$H/oemlock.sock" || exit 1
  for i in $(seq 3 30); do
    if [ "$i" = 10 ]; then cons+=(-chardev "socket,id=hvc10,path=$H/oemlock.sock,server=off" -device virtconsole,bus=virtio-serial.0,chardev=hvc10)
    elif [ "$i" = 18 ] && [ -p "$H/sensors_control.in" ]; then cons+=(-chardev "pipe,id=hvc18,path=$H/sensors_control" -device virtconsole,bus=virtio-serial.0,chardev=hvc18)
    elif [ "$i" = 19 ] && [ -p "$H/sensors_data.in" ]; then cons+=(-chardev "pipe,id=hvc19,path=$H/sensors_data" -device virtconsole,bus=virtio-serial.0,chardev=hvc19)
    else cons+=(-chardev "null,id=hvc$i" -device "virtconsole,bus=virtio-serial.0,chardev=hvc$i"); fi
  done
  local net=(-netdev hubport,id=hostnet1,hubid=21) mob=20
  # with NET=sink and MOBILE=1 the mobile card joins the Wi-Fi card's hub (sink + DHCP); the sink
  # needs SINK_SAMPLE_IPS=192.168.144.2 (Android keeps the carrier's address)
  [ "$NET" = sink ] && [ "${MOBILE:-0}" = 1 ] && mob=7
  net+=(-netdev hubport,id=hostnet0,hubid=$mob)
  if [ "$NET" = sink ]; then
    [ -S "${SINK_SOCK:-}" ] || { echo "NET=sink needs SINK_SOCK (a sink slot socket)" >&2; exit 2; }
    helper python3 -I "$HERE/tools/dhcp1.py" "$H/dhcp.sock" "$H/q-dhcp.sock" "$H/dhcp.log" </dev/null >>"$W/helpers.log" 2>&1 & echo $! > "$RUN/dhcp.pid"
    wait_for "$H/dhcp.sock" || exit 1
    net+=(-netdev hubport,id=hostnet2,hubid=7
          -netdev "stream,id=sinkn,server=off,addr.type=unix,addr.path=$SINK_SOCK" -netdev hubport,id=hpsink,hubid=7,netdev=sinkn
          -netdev "dgram,id=dhcpn,local.type=unix,local.path=$H/q-dhcp.sock,remote.type=unix,remote.path=$H/dhcp.sock" -netdev hubport,id=hpdhcp,hubid=7,netdev=dhcpn
          -object "filter-dump,id=fd2,netdev=hostnet2,file=$W/wifi.pcap")
  else net+=(-netdev hubport,id=hostnet2,hubid=22); fi
  # The machine. Review of 19 Dec 2026 (S4): every emulated device is code in the QEMU process
  # that the guest can drive. Taken out, because the phone works without them (measured: boot,
  # LTE, Wi-Fi, all analysis phases): the AC97 sound card and the xHCI USB controller (both
  # emulated legacy hardware with a long list of past CVEs; no audio back end and no USB device
  # were attached), the balloon, and the virtio mouse and keyboard (no input ever came from the
  # host; the analysis injects key events inside the guest). The guest also gets no PMU (as the
  # Linux sample VM: KVM's PMU emulation is host kernel attack surface and a side-channel
  # tool). Every device has a fixed PCI address, so the guest's names (boot_devices 04.0 and
  # 05.0, eth0..eth2) do not depend on what is plugged in or left out.
  local cpu=host; [ "$JAIL" = 1 ] && cpu=host,vmx=off,svm=off,pmu=off   # no VT-x of its own, no PMU
  # shellcheck disable=SC2054
  local args=(-name guest=filia-android,debug-threads=on
    -machine pc,nvdimm=on,usb=off,dump-guest-core=off,memory-backend=vm_ram -accel kvm -cpu "$cpu"
    -object "memory-backend-memfd,id=vm_ram,size=${MEM}M,share=on"
    -m "size=${MEM}M,maxmem=$((MEM + 22))M,slots=2" -overcommit mem-lock=off -smp "$CPUS,cores=$CPUS,threads=1"
    -no-user-config -nodefaults -no-shutdown -rtc base=utc -boot strict=on -display none
    -chardev "socket,id=mon,path=$W/qmp.sock,server=on,wait=off" -mon chardev=mon,mode=control
    -device virtio-gpu-pci,id=gpu0,addr=02.0,xres=720,yres=1348
    -chardev "file,id=serial0,path=$W/serial.log" -serial chardev:serial0
    -device virtio-serial-pci-non-transitional,max_ports=31,id=virtio-serial,addr=03.0 "${cons[@]}"
    -drive "if=none,id=d0,file=$W/os.qcow2,format=qcow2,cache=unsafe" -device virtio-blk-pci-non-transitional,drive=d0,id=virtio-disk0,bootindex=1,addr=04.0
    -drive "if=none,id=d1,file=$W/persistent.qcow2,format=qcow2,cache=unsafe" -device virtio-blk-pci-non-transitional,drive=d1,id=virtio-disk1,addr=05.0
    -drive "if=none,id=d2,file=$W/sdcard.qcow2,format=qcow2,cache=unsafe" -device virtio-blk-pci-non-transitional,drive=d2,id=virtio-disk2,addr=06.0
    -object "memory-backend-file,id=objpmem0,share=on,mem-path=$W/pstore,size=2097152" -device nvdimm,memdev=objpmem0,id=ramoops
    -object "memory-backend-file,id=objpmem1,share=on,mem-path=$W/access-kregistry,size=2097152" -device virtio-pmem-pci,disable-legacy=on,memdev=objpmem1,id=pmem0,addr=07.0
    -object "memory-backend-file,id=objpmem2,share=on,mem-path=$W/hwcomposer-pmem,size=2097152" -device virtio-pmem-pci,disable-legacy=on,memdev=objpmem2,id=pmem1,addr=08.0
    -object rng-random,id=objrng0,filename=/dev/urandom -device virtio-rng-pci-non-transitional,rng=objrng0,id=rng0,max-bytes=1024,period=2000,addr=09.0
    "${net[@]}" "${vsock[@]}"
    -device virtio-net-pci-non-transitional,netdev=hostnet0,id=net0,mac=00:1a:11:e0:cf:00,addr=0d.0
    -device virtio-net-pci-non-transitional,netdev=hostnet1,id=net1,mac=00:1a:11:e1:cf:00,addr=0e.0
    -device virtio-net-pci-non-transitional,netdev=hostnet2,id=net2,mac=00:1a:11:e2:cf:00,addr=0f.0
    -drive "if=pflash,format=raw,readonly=on,file=$VB/bootloader.qemu" -drive "if=pflash,format=raw,file=$W/pflash.img")
  [ -n "${QEMU_SHARE:-}" ] && args+=(-L "$QEMU_SHARE")
  # the tool disk: FILia's tools (in-guest analysis, helper) and, with SAMPLE, the file to open; a
  # read-only ext4 disk hot-plugged once the phone is up (the device set stays the snapshot's; any
  # sample size); nothing reaches the guest through a guest service
  mkdir -p "$RUN/sample.d/.filia"
  cp "$HERE/tools/android-analyze.sh" "$RUN/sample.d/.filia/analyze.sh"
  local dex="${HELPER_DEX:-$HERE/tools/filia-helper.dex}"
  [ -f "$dex" ] && cp "$dex" "$RUN/sample.d/.filia/helper.dex"
  # The sample's name is the attacker's (rule 10): it would reach the guest's root shell inside
  # quotes (analyze, android-analyze.sh) and this terminal. In the guest the file is called
  # "sample" plus its extension reduced to [a-z0-9] (the analysis picks the MIME type by it).
  if [ -n "${SAMPLE:-}" ]; then
    [ -f "$SAMPLE" ] || { printf 'not a regular file: %s\n' "$SAMPLE" | cat -v >&2; exit 2; }
    local ext; ext=$(printf '%s' "${SAMPLE##*/}" | tr -d '\n' | sed -n 's/.*\.\([A-Za-z0-9]\{1,8\}\)$/\1/p' | tr 'A-Z' 'a-z')
    cp -- "$SAMPLE" "$RUN/sample.d/sample${ext:+.$ext}"; : > "$RUN/has-sample"
  fi
  local sz; sz=$(( $(du -sb "$RUN/sample.d" | cut -f1) * 2 / 1048576 + 16 ))
  mkfs.ext4 -q -F -L filia-sample -O ^has_journal -d "$RUN/sample.d" "$W/sample.ext4" "${sz}M"
  chmod 0444 "$W/sample.ext4"; [ "$JAIL" = 1 ] && setfacl -m "u:$VUID:r" "$W/sample.ext4"
  [ "${SNAP:-0}" = 1 ] && args+=(-incoming defer)
  printf '%q ' "$QEMU" "${args[@]}" > "$RUN/cmdline.txt"
  local t0; t0=$(date +%s.%N)
  ( run_qemu "${args[@]}" ) > "$W/qemu.out" 2>&1 & echo $! > "$RUN/qemu.pid"
  # the sockets QEMU creates belong to the VM uid: the caller gets rw on QMP and the helpers' uid
  # on the DHCP responder's return socket, by ACL set as namespace root over the subordinate
  # range (vmlib's sock_acl: on the socket itself, never through a link); nobody else does
  if [ "$JAIL" = 1 ]; then
    wait_for "$W/qmp.sock" && sock_acl "u:0:rw" "$W/qmp.sock"
    [ "$NET" = sink ] && wait_for "$H/q-dhcp.sock" && sock_acl "u:$HSLOT:rw,u:0:rw" "$H/q-dhcp.sock"
  fi
  # a phone has no Ethernet: the third card (eth1, a dead hub port) gets its link down, or
  # Android shows an Ethernet network as connected
  wait_for "$W/qmp.sock" && python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"set_link","arguments":{"name":"net1","up":false}}' >/dev/null 2>&1
  if [ "${SNAP:-0}" = 1 ]; then   # restore the snapshot's RAM (mapped-ram file in RAM), then run
    wait_for "$W/qmp.sock" || exit 1
    local m; m=$(python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" \
      '{"execute":"migrate-set-capabilities","arguments":{"capabilities":[{"capability":"mapped-ram","state":true}]}}' \
      "{\"execute\":\"migrate-incoming\",\"arguments\":{\"uri\":\"file:$VB/snap/vm.mig\"}}" \
      wait-migration '{"execute":"cont"}' 2>&1) || { echo "restore failed: $m" >&2; cat -v "$W/qemu.out" >&2; exit 1; }
    # identical runs are a fingerprint: fresh entropy for the guest's pool and the current time
    # (virtio-rng keeps feeding host entropy as well). Review of 19 Dec 2026 (S5): this reaches
    # the kernel's input pool at once, but its generator (CRNG) takes it up only at its next
    # reseed, up to 60 s later; until then restored phones draw related random numbers. The
    # clean fix is a VM generation ID (QEMU -device vmgenid: the kernel reseeds at once when it
    # changes), but this guest kernel (android17 6.18 GKI) has no CONFIG_VMGENID: tried, the
    # device appears (QEMUVGID) and no driver binds. Open: RNDRESEEDCRNG from the helper.
    "$0" sh "echo $(head -c 256 /dev/urandom | od -An -tx1 | tr -d ' \n') | xxd -r -p > /dev/urandom; date @$(date +%s) >/dev/null" >/dev/null 2>&1
  fi
  # boot completed = sys.boot_completed over the console (no Cuttlefish kernel-log monitor)
  i=0
  until [ "$(CON_TIMEOUT=8 timeout 10 "$0" sh 'getprop sys.boot_completed' 2>/dev/null | tr -d '\r\n ')" = 1 ]; do
    kill -0 "$(cat "$RUN/qemu.pid")" 2>/dev/null || { echo "QEMU exited:" >&2; cat -v "$W/qemu.out" >&2; exit 1; }
    i=$((i + 1)); [ $i -gt $((BOOT_TIMEOUT / 2)) ] && { echo "boot timeout" >&2; exit 1; }
    sleep 2
  done
  echo "$([ "${SNAP:-0}" = 1 ] && echo "restored and running" || echo "boot completed") in $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}') s ($([ "$JAIL" = 1 ] && echo "jailed, VM uid $VUID" || echo "not jailed"))"
  if [ "${SNAP:-0}" = 1 ] && [ "${MOBILE:-0}" = 1 ]; then
    python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" \
      '{"execute":"device_add","arguments":{"driver":"vhost-user-vsock-pci-non-transitional","chardev":"char_vsock","id":"vsock0","addr":"1e.0"}}' >/dev/null \
      && echo "vsock plugged (mobile link)" || echo "vsock hot-plug failed" >&2
  fi
  if [ -f "$W/sample.ext4" ]; then   # the tool disk (with the sample, if any)
    python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" \
      "{\"execute\":\"blockdev-add\",\"arguments\":{\"driver\":\"raw\",\"node-name\":\"sample\",\"read-only\":true,\"file\":{\"driver\":\"file\",\"filename\":\"$W/sample.ext4\",\"read-only\":true}}}" \
      '{"execute":"device_add","arguments":{"driver":"virtio-blk-pci-non-transitional","drive":"sample","id":"virtio-disk3"}}' >/dev/null \
      && echo "tool disk plugged$([ -n "${SAMPLE:-}" ] && printf ' (sample: %s)' "${SAMPLE##*/}" | cat -v)" || echo "tool disk hot-plug failed" >&2
  fi
}

# --- console ----------------------------------------------------------------------------------
# run a command as root on the console shell; the output is the guest's (attacker-controlled):
# every byte outside printable ASCII, newline and tab is printed escaped (AGENTS.md rule 10)
sh_() {
  # the console parser reads guest output: jailed like the other helpers when a jail is set up
  local j=(); [ "$JAIL" = 1 ] && [ -f "$RUN/deny.bpf" ] && j=(helper)
  # CON_TIMEOUT: the client's own deadline (s). It must be its own: a timeout around "$0" sh ends
  # only the calling shell, the jailed client (its helper chain) lived on with the console and the
  # caller's pipe, and the boot poll waited 10 min for a command sent before the console shell
  # was up (first end-to-end run through filia, 22 Dec 2026)
  "${j[@]}" python3 -I - "$H/console.sock" "$*" "${CON_TIMEOUT:-600}" <<'PY'
import re, socket, sys, time, uuid
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(1)
tag = uuid.uuid4().hex[:8]
cmd = sys.argv[2].replace("'", "'\\''")
# the console shell starts before init exports the class path (derive_classpath): load it, or
# every Java tool (app_process, content, cmd ...) aborts in ART
env = "while read -r e k v; do [ \"$e\" = export ] && export \"$k=$v\"; done < /data/system/environ/classpath 2>/dev/null; "
# markers are printed by the command, not echoed: match them only at the start of a line
# a newline before the end marker (output without a final newline would hide the marker, and the
# reader waited for its timeout); exactly that newline is removed again below
s.sendall(f"\necho B{tag}E; su 0 sh -c '{env}{cmd}' 2>&1; r=$?; echo; echo E{tag}-$r\n".encode())
# The guest decides how much it prints: this reader keeps at most LIMIT bytes (review of 19 Dec
# 2026, S6: it grew without bound for up to 10 minutes and searched the whole buffer after
# every read). A command that prints more is cut and reported, never silently.
LIMIT = 16 << 20
buf = b""; t = time.time(); end = None; txt = ""
limit = float(sys.argv[3]) if len(sys.argv) > 3 else 600
while time.time() - t < limit:
    try:
        d = s.recv(65536)
    except socket.timeout:
        continue
    if not d:
        break
    buf += d
    if len(buf) > LIMIT:
        sys.stdout.write("GUARD console-output-limit: the command printed more than 16 MiB; cut\n")
        sys.exit(125)
    if f"E{tag}-".encode() not in buf[-(len(d) + 64):]:
        continue
    txt = buf.decode("latin-1").replace("\r", "")
    end = re.search(rf"(?m)^E{tag}-(\d+)$", txt)
    if end:
        break
beg = re.search(rf"(?m)^B{tag}E$", txt)
if not (beg and end):
    sys.exit(124)
out = txt[beg.end() + 1:end.start()]
out = out[:-1] if out.endswith("\n") else out
sys.stdout.write("".join(c if c in "\n\t" or 32 <= ord(c) < 127 else f"\\x{ord(c):02x}" for c in out))
sys.exit(int(end.group(1)))
PY
}

stop() {
  if [ -f "$RUN/qemu.pid" ]; then
    python3 -I -c 'import socket,sys,json
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(4096)
for c in ({"execute":"qmp_capabilities"},{"execute":"quit"}): s.sendall(json.dumps(c).encode()); s.recv(4096)' "$W/qmp.sock" 2>/dev/null
    local p; p=$(cat "$RUN/qemu.pid"); for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
    pkill -KILL -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; rm -f "$RUN/qemu.pid"
  fi
  # every process of this run (QEMU, the helpers and their bubblewraps) names the run dir in its
  # arguments: end them all (killing an outer bwrap alone leaves the inner one running)
  pkill -TERM -f -- "$W/" 2>/dev/null; sleep 0.5; pkill -KILL -f -- "$W/" 2>/dev/null
  rm -f "$RUN"/*.pid
}

# snapshot: pause the running, idle phone, save its RAM (mapped-ram: only touched pages, in RAM)
# and keep the disks of that moment as read-only templates in $VB/snap (SNAP=1 start restores)
snapshot() {
  local t0; t0=$(date +%s.%N)
  # A snapshot becomes the template of every later run. One taken after a sample was in the
  # guest would carry whatever that sample did into all of them, and its disks would be read
  # here (qemu-img rebase) after a possibly hostile guest and QEMU wrote them: refused (review
  # of 19 Dec 2026, S7). Take snapshots from a start without SAMPLE.
  [ ! -e "$RUN/has-sample" ] || { echo "snapshot: this run got a sample: refused (start without SAMPLE)" >&2; exit 2; }
  # the tool disk is plugged per run, never part of a snapshot
  if python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"query-block"}' | grep -q '"sample"'; then
    python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"device_del","arguments":{"id":"virtio-disk3"}}' >/dev/null
    local k; for k in $(seq 1 50); do python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"query-pci"}' | grep -q '"virtio-disk3"' || break; sleep 0.2; done
    python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"blockdev-del","arguments":{"node-name":"sample"}}' >/dev/null 2>&1
    echo "tool disk unplugged for the snapshot"
  fi
  # the vhost-user vsock device (mobile link) cannot be migrated: unplug it first
  if python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"query-pci"}' | grep -q vsock; then
    python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"device_del","arguments":{"id":"vsock0"}}' >/dev/null
    local i; for i in $(seq 1 50); do python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"query-pci"}' | grep -q vsock || break; sleep 0.2; done
    echo "vsock unplugged for the snapshot"
  fi
  python3 -I "$HERE/tools/qmp.py" "$W/qmp.sock" '{"execute":"stop"}' \
    '{"execute":"migrate-set-capabilities","arguments":{"capabilities":[{"capability":"mapped-ram","state":true}]}}' \
    "{\"execute\":\"migrate\",\"arguments\":{\"uri\":\"file:$W/vm.mig\"}}" wait-migration | tail -1 || exit 1
  stop
  rm -rf "$VB/snap.new"; mkdir -p "$VB/snap.new"
  mv "$W/vm.mig" "$W/os.qcow2" "$W/persistent.qcow2" "$W/sdcard.qcow2" "$W/pflash.img" \
     "$W/pstore" "$W/access-kregistry" "$W/hwcomposer-pmem" "$VB/snap.new/"
  # a phone restored from an earlier snapshot has overlays on that snapshot's disks: rebase them
  # (safe mode: everything taken from the old snapshot is copied in) onto the seasoned templates
  # before the old snapshot goes, so no snapshot ever depends on its predecessor
  local d b; for d in os:os-seasoned.raw persistent:persistent-seasoned.raw sdcard:sdcard.raw; do
    b=${d#*:}; d=${d%%:*}
    qemu-img rebase -q -f qcow2 -b "$VB/$b" -F raw "$VB/snap.new/$d.qcow2" || { echo "snapshot: rebase of $d failed: not saved" >&2; exit 1; }
  done
  { echo "snapshot $(date -u +%FT%TZ) NET=$NET CPUS=$CPUS MEM=$MEM QEMU=$QEMU"
    echo "devset=$DEVSET qemu=$("$QEMU" --version | head -1)"; } > "$VB/snap.new/SNAP.txt"
  # templates belong to the caller and are read-only: no VM uid may change them (runs also get
  # them read-only in the jail); the RAM file was written by the VM uid
  if [ "$JAIL" = 1 ]; then mapped chown 0:0 "$VB/snap.new/vm.mig" || { echo "snapshot: cannot take over vm.mig (quota?): not saved" >&2; exit 1; }; fi
  (cd "$VB/snap.new" && sha256sum SNAP.txt vm.mig os.qcow2 persistent.qcow2 sdcard.qcow2 pflash.img pstore access-kregistry hwcomposer-pmem > SHA256SUMS) \
    || { echo "snapshot: hashing failed: not saved" >&2; exit 1; }
  setfacl -b "$VB/snap.new"/*; chmod 0444 "$VB/snap.new"/*; chmod 0755 "$VB/snap.new"
  rm -rf "$VB/snap"; mv "$VB/snap.new" "$VB/snap"
  echo "snapshot saved in $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}') s: $(du -sh "$VB/snap" | cut -f1) ($(du -sh --apparent-size "$VB/snap/vm.mig" | cut -f1) RAM file apparent)"
}

deliver() {
  sh_ 'd=""; for i in $(seq 1 20); do for b in /dev/block/vd?; do blkid "$b" 2>/dev/null | grep -q "LABEL=\"filia-sample\"" && d=$b; done; [ -n "$d" ] && break; sleep 0.5; done
       [ -n "$d" ] || { echo "no sample disk"; exit 1; }
       mkdir -p /mnt/filia-sample && mount -t ext4 -o ro,nosuid,nodev,noexec "$d" /mnt/filia-sample &&
       cp /mnt/filia-sample/.filia/analyze.sh /data/local/tmp/filia-analyze.sh 2>/dev/null;
       [ -f /mnt/filia-sample/.filia/helper.dex ] && cp /mnt/filia-sample/.filia/helper.dex /data/local/tmp/filia-helper.dex;
       for f in /mnt/filia-sample/*; do [ -f "$f" ] && cp "$f" /storage/emulated/0/Download/ && echo "/storage/emulated/0/Download/${f##*/}"; done; echo tools;
       umount /mnt/filia-sample'
}
# analyze: deliver the sample, then the in-guest analysis (tools/android-analyze.sh: scan,
# thumbnail, VIEW, helper; readers per phase), one console call per file
analyze() {
  # what "deliver" printed came from the guest: only a plain path goes back into its root shell
  # SETTLE_STEP / SETTLE_SAME: how long a phase must be quiet (android-analyze.sh; numbers only)
  local st=""
  [[ ${SETTLE_STEP:-} =~ ^[0-9]+(\.[0-9]+)?$ ]] && st="SETTLE_STEP=$SETTLE_STEP"
  [[ ${SETTLE_SAME:-} =~ ^[0-9]+$ ]] && st="$st SETTLE_SAME=$SETTLE_SAME"
  local p; set -f; for p in $(deliver); do
    if [[ $p =~ ^/storage/emulated/0/Download/[A-Za-z0-9._-]+$ ]]; then sh_ "$st sh /data/local/tmp/filia-analyze.sh '$p'"
    elif [ "$p" != tools ]; then echo "$p"; fi
  done; set +f
}
wifi() {
  sh_ 'p=$(getprop ro.vendor.virtwifi.port); [ -e /sys/class/net/wlan0 ] || /apex/com.google.cf.wifi/bin/setup_wifi --interface=$p >/dev/null 2>&1
       cmd wifi set-wifi-enabled enabled
       for i in $(seq 1 30); do cmd wifi status | grep -q "Wifi is enabled" && break; sleep 1; done
       cmd wifi status | grep -q "connected to" || cmd wifi connect-network VirtWifi open >/dev/null 2>&1
       for i in $(seq 1 45); do cmd wifi status | grep -q "connected to" && ip -4 addr show wlan0 | grep -q inet && break; sleep 1; done
       cmd wifi status | grep -E "connected" | head -1; ip -br addr show wlan0
       # a phone has no Ethernet (the stale eth2 network from before virt_wifi took the card)
       CLASSPATH=/data/local/tmp/filia-helper.dex app_process /system/bin org.filia.Helper ethernet-off
       # its entry for eth2 survives the rename (no removal event for that name): a dummy eth2
       # created and deleted gives the Ethernet service its removal, and the stale network ends
       ip link add eth2 type dummy 2>/dev/null && ip link del eth2'
}

case "${1:-}" in
  machine) echo "machine devset=$DEVSET cpus=$CPUS mem=$MEM jail=$JAIL"; echo "qemu $QEMU $("$QEMU" --version | head -1)" ;;
  start) start ;;
  deliver) deliver ;;
  analyze) analyze ;;
  wifi) wifi ;;
  sh) shift; sh_ "$@" ;;
  snapshot) snapshot ;;
  stop) stop ;;
  *) echo "usage: own-qemu.sh start | sh CMD | deliver | wifi | snapshot | stop | machine" >&2; exit 2 ;;
esac
