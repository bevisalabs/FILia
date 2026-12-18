#!/bin/bash
# FILia's own launcher for the Android guest (variant B prototype; plan B.4): plain QEMU on the
# host, no launch_cvd/run_cvd, no Cuttlefish host process, no container, no vsock, no adb.
# Cuttlefish is used only offline (bundle step) to assemble the disks, which are then converted
# to raw (tools/cdisk2raw.py) and seasoned once (season step, overlay folded in).
#
#   own-qemu.sh start   boot from the seasoned disks (read-only) with a per-run overlay in RAM
#   own-qemu.sh sh CMD  run CMD as root on the console shell (androidboot.console=hvc1), print output
#   own-qemu.sh deliver copy the sample (SAMPLE= at start: a read-only ext4 disk) into Download
#   own-qemu.sh wifi    switch Wi-Fi on and connect to the simulated access point (NET=sink)
#   own-qemu.sh stop    power off (QMP quit)
#
# Env: VB (work dir in RAM, default /dev/shm/filia-vb: os-seasoned.raw, persistent-seasoned.raw,
#      sdcard.raw, pflash.img, bootloader.qemu), RUN (per-run dir, default $VB/run),
#      CPUS (4), MEM (4096), NET (dead | sink: Wi-Fi card to $SINK_SOCK via a hub with
#      tools/dhcp1.py, mobile card dead: no modem without Cuttlefish), BOOT_TIMEOUT (600).
# The guest has no network path except, with NET=sink, the sink's Unix socket.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VB="${VB:-/dev/shm/filia-vb}"; RUN="${RUN:-$VB/run}"
CPUS="${CPUS:-4}"; MEM="${MEM:-4096}"; NET="${NET:-dead}"; BOOT_TIMEOUT="${BOOT_TIMEOUT:-600}"
QEMU="${QEMU:-qemu-system-x86_64}"   # needs virtio-gpu (Arch: qemu-hw-display-virtio-gpu)

start() {
  rm -rf "$RUN"; mkdir -p "$RUN"
  # per-run overlays on the read-only seasoned disks (the seasoned state is never written)
  qemu-img create -q -f qcow2 -b "$VB/os-seasoned.raw" -F raw "$RUN/os.qcow2"
  qemu-img create -q -f qcow2 -b "$VB/persistent-seasoned.raw" -F raw "$RUN/persistent.qcow2"
  qemu-img create -q -f qcow2 -b "$VB/sdcard.raw" -F raw "$RUN/sdcard.qcow2"
  cp "$VB/pflash.img" "$RUN/pflash.img"
  for f in pstore access-kregistry hwcomposer-pmem; do truncate -s 2M "$RUN/$f"; done
  local cons=() i
  cons+=(-chardev "file,id=hvc0,path=$RUN/kernel.log" -device virtconsole,bus=virtio-serial.0,chardev=hvc0)
  # hvc1 = the console shell: tools/conrelay.py keeps it connected from the start (an unconnected
  # socket gives the shell end-of-file and it exits); commands go to $RUN/console.sock
  python3 -I "$HERE/tools/conrelay.py" "$RUN/console-guest.sock" "$RUN/console.sock" "$RUN/console.log" & echo $! > "$RUN/conrelay.pid"
  for i in $(seq 1 50); do [ -S "$RUN/console-guest.sock" ] && break; sleep 0.1; done
  cons+=(-chardev "socket,id=hvc1,path=$RUN/console-guest.sock,server=off" -device virtconsole,bus=virtio-serial.0,chardev=hvc1)
  # hvc18/19 = sensors control/data: Cuttlefish's sensors_simulator (tools/sensors-sim.py) answers
  SENSORS_SIM="${SENSORS_SIM:-${CF_HOST:-}/bin/sensors_simulator}"   # CF_HOST: Cuttlefish host package dir
  if [ -x "$SENSORS_SIM" ]; then
    # it reads Cuttlefish's instance config (CF_CONFIG: the assembled cuttlefish_config.json) and
    # logs into the instance dir named there: a copy with those paths moved into the run dir
    local cfg="${CF_CONFIG:-$VB/state/work/cuttlefish/assembly/cuttlefish_config.json}"
    sed -E "s#/var/tmp/cvd/[0-9]+/[0-9]+/home#$RUN/cfhome#g; s#\"/work/#\"$RUN/cfhome/#g" "$cfg" > "$RUN/cuttlefish_config.json"
    mkdir -p "$RUN/cfhome/cuttlefish/instances/cvd-1/logs" "$RUN/cfhome/cuttlefish/instances/cvd-1/internal"
    CUTTLEFISH_CONFIG_FILE="$RUN/cuttlefish_config.json" CUTTLEFISH_INSTANCE=1 \
      python3 -I "$HERE/tools/sensors-sim.py" "$SENSORS_SIM" "$RUN/sensors" > "$RUN/sensors.log" 2>&1 & echo $! > "$RUN/sensors.pid"
    for i in $(seq 1 50); do [ -p "$RUN/sensors_data.out" ] && break; sleep 0.1; done
  fi
  cons+=(-chardev "file,id=hvc2,path=$RUN/logcat.log" -device virtconsole,bus=virtio-serial.0,chardev=hvc2)
  # hvc10 = oemlock (U-Boot's AVB asks whether the device is locked): tools/oemlock.py answers
  python3 -I "$HERE/tools/oemlock.py" "$RUN/oemlock.sock" "$RUN/oemlock.log" & echo $! > "$RUN/oemlock.pid"
  for i in $(seq 1 50); do [ -S "$RUN/oemlock.sock" ] && break; sleep 0.1; done
  for i in $(seq 3 30); do
    if [ "$i" = 10 ]; then cons+=(-chardev "socket,id=hvc10,path=$RUN/oemlock.sock,server=off" -device virtconsole,bus=virtio-serial.0,chardev=hvc10)
    elif [ "$i" = 18 ] && [ -p "$RUN/sensors_control.in" ]; then cons+=(-chardev "pipe,id=hvc18,path=$RUN/sensors_control" -device virtconsole,bus=virtio-serial.0,chardev=hvc18)
    elif [ "$i" = 19 ] && [ -p "$RUN/sensors_data.in" ]; then cons+=(-chardev "pipe,id=hvc19,path=$RUN/sensors_data" -device virtconsole,bus=virtio-serial.0,chardev=hvc19)
    else cons+=(-chardev "null,id=hvc$i" -device "virtconsole,bus=virtio-serial.0,chardev=hvc$i"); fi
  done
  local net=(-netdev hubport,id=hostnet0,hubid=20 -netdev hubport,id=hostnet1,hubid=21)
  if [ "$NET" = sink ]; then
    [ -S "${SINK_SOCK:-}" ] || { echo "NET=sink needs SINK_SOCK (a sink slot socket)" >&2; exit 2; }
    python3 -I "$HERE/tools/dhcp1.py" "$RUN/dhcp.sock" "$RUN/q-dhcp.sock" "$RUN/dhcp.log" & echo $! > "$RUN/dhcp.pid"
    net+=(-netdev hubport,id=hostnet2,hubid=7
          -netdev "stream,id=sinkn,server=off,addr.type=unix,addr.path=$SINK_SOCK" -netdev hubport,id=hpsink,hubid=7,netdev=sinkn
          -netdev "dgram,id=dhcpn,local.type=unix,local.path=$RUN/q-dhcp.sock,remote.type=unix,remote.path=$RUN/dhcp.sock" -netdev hubport,id=hpdhcp,hubid=7,netdev=dhcpn
          -object "filter-dump,id=fd2,netdev=hostnet2,file=$RUN/wifi.pcap")
  else net+=(-netdev hubport,id=hostnet2,hubid=22); fi
  # shellcheck disable=SC2054
  local args=(-name guest=filia-android,debug-threads=on
    -machine pc,nvdimm=on,usb=off,dump-guest-core=off,memory-backend=vm_ram -accel kvm -cpu host
    -object "memory-backend-memfd,id=vm_ram,size=${MEM}M,share=on"
    -m "size=${MEM}M,maxmem=$((MEM + 22))M,slots=2" -overcommit mem-lock=off -smp "$CPUS,cores=$CPUS,threads=1"
    -no-user-config -nodefaults -no-shutdown -rtc base=utc -boot strict=on -display none
    -chardev "socket,id=mon,path=$RUN/qmp.sock,server=on,wait=off" -mon chardev=mon,mode=control
    -device virtio-gpu-pci,id=gpu0,addr=02.0,xres=720,yres=1348
    -chardev "file,id=serial0,path=$RUN/serial.log" -serial chardev:serial0
    -device virtio-serial-pci-non-transitional,max_ports=31,id=virtio-serial "${cons[@]}"
    -drive "if=none,id=d0,file=$RUN/os.qcow2,format=qcow2,cache=unsafe" -device virtio-blk-pci-non-transitional,drive=d0,id=virtio-disk0,bootindex=1
    -drive "if=none,id=d1,file=$RUN/persistent.qcow2,format=qcow2,cache=unsafe" -device virtio-blk-pci-non-transitional,drive=d1,id=virtio-disk1
    -drive "if=none,id=d2,file=$RUN/sdcard.qcow2,format=qcow2,cache=unsafe" -device virtio-blk-pci-non-transitional,drive=d2,id=virtio-disk2
    -object "memory-backend-file,id=objpmem0,share=on,mem-path=$RUN/pstore,size=2097152" -device nvdimm,memdev=objpmem0,id=ramoops
    -object "memory-backend-file,id=objpmem1,share=on,mem-path=$RUN/access-kregistry,size=2097152" -device virtio-pmem-pci,disable-legacy=on,memdev=objpmem1,id=pmem0
    -object "memory-backend-file,id=objpmem2,share=on,mem-path=$RUN/hwcomposer-pmem,size=2097152" -device virtio-pmem-pci,disable-legacy=on,memdev=objpmem2,id=pmem1
    -object rng-random,id=objrng0,filename=/dev/urandom -device virtio-rng-pci-non-transitional,rng=objrng0,id=rng0,max-bytes=1024,period=2000
    -device virtio-mouse-pci,disable-legacy=on -device virtio-keyboard-pci,disable-legacy=on
    -device virtio-balloon-pci-non-transitional,id=balloon0
    "${net[@]}"
    -device virtio-net-pci-non-transitional,netdev=hostnet0,id=net0,mac=00:1a:11:e0:cf:00
    -device virtio-net-pci-non-transitional,netdev=hostnet1,id=net1,mac=00:1a:11:e1:cf:00
    -device virtio-net-pci-non-transitional,netdev=hostnet2,id=net2,mac=00:1a:11:e2:cf:00
    -device AC97,audiodev=audio_none -audiodev driver=none,id=audio_none -device qemu-xhci,id=xhci
    -drive "if=pflash,format=raw,readonly=on,file=$VB/bootloader.qemu" -drive "if=pflash,format=raw,file=$RUN/pflash.img")
  # QEMU_SHARE: firmware/ROM dir of the QEMU used (the host package's QEMU needs its own)
  [ -n "${QEMU_SHARE:-}" ] && args+=(-L "$QEMU_SHARE")
  # SAMPLE: the file to open, as a read-only ext4 disk (vdd), never pushed through a guest service
  if [ -n "${SAMPLE:-}" ]; then
    mkdir -p "$RUN/sample.d"; cp "$SAMPLE" "$RUN/sample.d/"
    local sz; sz=$(( $(stat -c %s "$SAMPLE") * 2 / 1048576 + 16 ))
    mkfs.ext4 -q -F -L filia-sample -O ^has_journal -d "$RUN/sample.d" "$RUN/sample.ext4" "${sz}M"
    args+=(-drive "if=none,id=d3,file=$RUN/sample.ext4,format=raw,readonly=on" -device virtio-blk-pci-non-transitional,drive=d3,id=virtio-disk3)
  fi
  printf '%q ' "$QEMU" "${args[@]}" > "$RUN/cmdline.txt"
  local t0; t0=$(date +%s.%N)
  "$QEMU" "${args[@]}" > "$RUN/qemu.out" 2>&1 & echo $! > "$RUN/qemu.pid"
  # boot completed = sys.boot_completed over the console (no Cuttlefish kernel-log monitor)
  local i=0
  until [ "$(timeout 10 bash -c "RUN='$RUN' '$0' sh 'getprop sys.boot_completed'" 2>/dev/null | tr -d '\r\n ')" = 1 ]; do
    kill -0 "$(cat "$RUN/qemu.pid")" 2>/dev/null || { echo "QEMU exited:" >&2; cat "$RUN/qemu.out" >&2; exit 1; }
    i=$((i + 1)); [ $i -gt $((BOOT_TIMEOUT / 2)) ] && { echo "boot timeout" >&2; exit 1; }
    sleep 2
  done
  echo "boot completed in $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}') s (QEMU pid $(cat "$RUN/qemu.pid"))"
}

# run a command on the console shell (user shell; su to root on userdebug), output between markers
sh_() {
  python3 -I - "$RUN/console.sock" "$*" <<'PY'
import re, socket, sys, time, uuid
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(1)
tag = uuid.uuid4().hex[:8]
cmd = sys.argv[2].replace("'", "'\\''")
# markers are printed by the command, not echoed: match them only at the start of a line
# the console shell starts before init exports the class path (derive_classpath): load it, or
# every Java tool (app_process, content, cmd ... ) aborts in ART
env = "while read -r e k v; do [ \"$e\" = export ] && export \"$k=$v\"; done < /data/system/environ/classpath 2>/dev/null; "
s.sendall(f"\necho B{tag}E; su 0 sh -c '{env}{cmd}' 2>&1; echo E{tag}-$?\n".encode())
buf = b""; t = time.time(); end = None
while time.time() - t < 600:
    try:
        d = s.recv(65536)
        if d: buf += d
    except socket.timeout:
        pass
    txt = buf.decode(errors="replace").replace("\r", "")
    end = re.search(rf"(?m)^E{tag}-(\d+)$", txt)
    if end:
        break
beg = re.search(rf"(?m)^B{tag}E$", txt)
if not (beg and end):
    sys.exit(124)
sys.stdout.write(txt[beg.end() + 1:end.start()])
sys.exit(int(end.group(1)))
PY
}

stop() {
  [ -f "$RUN/qemu.pid" ] || return 0
  python3 -I -c 'import socket,sys,json
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(4096)
for c in ({"execute":"qmp_capabilities"},{"execute":"quit"}): s.sendall(json.dumps(c).encode()); s.recv(4096)' "$RUN/qmp.sock" 2>/dev/null
  local p; p=$(cat "$RUN/qemu.pid"); for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
  kill -9 "$p" 2>/dev/null
  for f in dhcp oemlock conrelay sensors; do [ -f "$RUN/$f.pid" ] && pkill -P "$(cat "$RUN/$f.pid")" 2>/dev/null; [ -f "$RUN/$f.pid" ] && kill "$(cat "$RUN/$f.pid")" 2>/dev/null; done
  rm -f "$RUN/qemu.pid"
}

deliver() {
  sh_ 'mkdir -p /mnt/filia-sample && mount -t ext4 -o ro,nosuid,nodev,noexec /dev/block/vdd /mnt/filia-sample &&
       for f in /mnt/filia-sample/*; do [ -f "$f" ] && cp "$f" /storage/emulated/0/Download/ && echo "/storage/emulated/0/Download/${f##*/}"; done;
       umount /mnt/filia-sample'
}
wifi() {
  sh_ 'p=$(getprop ro.vendor.virtwifi.port); [ -e /sys/class/net/wlan0 ] || /apex/com.google.cf.wifi/bin/setup_wifi --interface=$p >/dev/null 2>&1
       cmd wifi set-wifi-enabled enabled
       for i in $(seq 1 30); do cmd wifi status | grep -q "Wifi is enabled" && break; sleep 1; done
       cmd wifi status | grep -q "connected to" || cmd wifi connect-network VirtWifi open >/dev/null 2>&1
       for i in $(seq 1 45); do cmd wifi status | grep -q "connected to" && ip -4 addr show wlan0 | grep -q inet && break; sleep 1; done
       cmd wifi status | grep -E "connected" | head -1; ip -br addr show wlan0'
}

case "${1:-}" in
  start) start ;;
  deliver) deliver ;;
  wifi) wifi ;;
  sh) shift; sh_ "$@" ;;
  stop) stop ;;
  *) echo "usage: own-qemu.sh start | sh CMD | stop" >&2; exit 2 ;;
esac
