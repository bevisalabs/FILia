#!/bin/sh
# Opens one file with one program in a fresh, single-use VM (prototype).
#   run-one.sh SAMPLE TOOL [TYPE]      TOOL: bsdtar 7z unzip unrar open probe
# Env:
#   VERSION            installed image (default dev); IMG overrides the folder
#   MACHINE            microvm (default) or q35
#   MEM, TIMEOUT       guest MiB (1024), program time limit in s (300)
#   UIDSLOT=n          run QEMU as a host uid of its own: subordinate uid
#                      base+n (needs /etc/subuid, newuidmap; n in 1..65535).
#                      Without it QEMU runs as the calling user.
#   LIMITS=0           no systemd scope (memory, tasks, CPU caps)
#   VIEW=usr           QEMU sees all of /usr (default: only its binary,
#                      libraries and firmware)
#   NET=1              give the sample VM a network card that leads only to a
#                      sink VM (sink): every DNS name, address and port answers
#                      there; both ends of the wire are recorded as pcap and
#                      summarised (dns, tcp, arp, udp, scan). Without NET the
#                      VM has no network card at all.
#   FILIA_IMG_CHECKED=1  image hashes already checked by the batch
#   DEBUG=1            kernel log also on a serial port (debug.log)
#   KEEP=1             keep the work folder
#
# Layers, outside in:
#  1. a systemd user scope: memory (no swap), tasks and CPU capped.
#  2. with UIDSLOT: a user namespace mapping a subordinate uid range, and a
#     switch to the VM's own uid in it, so VMs never share a host uid.
#  3. bubblewrap: QEMU in new user, mount, pid, ipc, uts, cgroup and network
#     namespaces, no capabilities, no_new_privs, a new session, killed with
#     this script; it sees only QEMU itself, /dev/kvm, the image and sample
#     (read-only) and its own work files; plus
#     FILia's own seccomp filter (seccomp-deny.py): no io_uring, no
#     namespaces, no bpf/perf/userfaultfd/keyrings/modules/ptrace, sockets
#     AF_UNIX only.
#  4. QEMU's own seccomp filter (-sandbox on, everything denied it allows).
#  5. a minimal machine: microvm, no default devices, no network card, no
#     USB, no display, VT-x hidden; four virtio disks, three virtio consoles.
#  6. inside, the program runs as an unprivileged user under strace.
# The host never mounts a disk the guest wrote: the results disk is read as
# a tar stream, the scratch disk is kept for a user-space reader (later).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SAMPLE=$1; TOOL=$2; TYPE=${3:-bin}
IMG=${IMG:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/vm/${VERSION:-dev}}
MACHINE=${MACHINE:-microvm}; MEM=${MEM:-1024}; TIMEOUT=${TIMEOUT:-300}
QEMU=/usr/bin/qemu-system-x86_64
[ -f "$SAMPLE" ] || { echo "not a regular file: $SAMPLE" >&2; exit 2; }
# The image hashes are checked once per batch: a batch sets FILIA_IMG_CHECKED=1
# after checking (hashing the 900 MB root costs ~5 s, more than a run).
if [ "${FILIA_IMG_CHECKED:-0}" != 1 ]; then
  (cd "$IMG" && sha256sum --quiet -c SHA256SUMS) || { echo "image changed or missing: $IMG" >&2; exit 2; }
fi

W=$(mktemp -d "${TMPDIR:-/tmp}/filia-vm.XXXXXX")
# (files a VM uid owns can still be removed: the folder is the caller's)
cleanup() { [ "${KEEP:-0}" = 1 ] || rm -rf "$W"; }
trap cleanup EXIT

# --- 2. the uid mapping (only with UIDSLOT) -------------------------------
mapped() { "$@"; }
if [ -n "${UIDSLOT:-}" ]; then
  case $UIDSLOT in ''|*[!0-9]*) echo "UIDSLOT: a number" >&2; exit 2;; esac
  ME=$(id -un); U=$(id -u); G=$(id -g)
  SUB=$(awk -F: -v u="$ME" -v id="$U" '$1==u||$1==id {print $2":"$3; exit}' /etc/subuid)
  SUBG=$(awk -F: -v u="$ME" -v id="$U" '$1==u||$1==id {print $2":"$3; exit}' /etc/subgid)
  [ -n "$SUB" ] && [ -n "$SUBG" ] || { echo "no /etc/subuid or /etc/subgid range for $ME" >&2; exit 2; }
  [ "$UIDSLOT" -ge 1 ] && [ "$UIDSLOT" -lt "${SUB#*:}" ] || { echo "UIDSLOT out of range 1..$((${SUB#*:} - 1))" >&2; exit 2; }
  # inner 0 = the calling user, inner 1.. = the subordinate range
  mapped() {
    unshare --user --map-users="0:$U:1" --map-users="1:${SUB%:*}:${SUB#*:}" \
      --map-groups="0:$G:1" --map-groups="1:${SUBG%:*}:${SUBG#*:}" --setgroups allow -- "$@"
  }
  echo "== QEMU runs as host uid $(( ${SUB%:*} + UIDSLOT - 1 )) (slot $UIDSLOT)"
fi

LEN=$(stat -L -c %s "$SAMPLE")
# The sample as a read-only raw disk; QEMU wants whole sectors, so a padded
# copy for the prototype (the Rust version streams it through a pipe/NBD).
cp "$SAMPLE" "$W/sample.raw"; truncate -s %512 "$W/sample.raw"
[ "$LEN" -gt 0 ] || truncate -s 512 "$W/sample.raw"
truncate -s 20G "$W/scratch.ext4"; mkfs.ext4 -q -F -O ^has_journal "$W/scratch.ext4"
truncate -s 20G "$W/results.raw"
for f in control trace output debug; do : >"$W/$f.log"; done
if [ "${NET:-0}" = 1 ]; then
  # the wire: a Unix socket in a folder both VMs can reach (setgid: the
  # socket and the captures belong to the caller's group, which both keep)
  mkdir -m 2770 "$W/net"
  for f in sink-control sink-dns sink-tcp; do : >"$W/net/$f.log"; done
fi
python3 -I "$HERE/seccomp-deny.py" "$W/deny.bpf" >/dev/null
chmod 0444 "$W/sample.raw" "$W/deny.bpf"
if [ -n "${UIDSLOT:-}" ]; then
  # the VM's uid owns its writable files; the calling user (inner 0) keeps
  # read access through the group
  mapped sh -c "chown $UIDSLOT:0 '$W'/scratch.ext4 '$W'/results.raw '$W'/*.log \
    && chmod 0660 '$W'/scratch.ext4 '$W'/results.raw '$W'/*.log"
  # the sink VM runs as the next slot
  [ "${NET:-0}" = 1 ] && mapped sh -c "chown $((UIDSLOT + 1)):0 '$W'/net/*.log && chmod 0660 '$W'/net/*.log"
  chmod 0755 "$W"
fi

SAMPLE_APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 \
filia.len=$LEN filia.type=$TYPE filia.tool=$TOOL filia.timeout=$TIMEOUT"
ISA=off; [ -n "${DEBUG:-}" ] && ISA=on
case $MACHINE in
  q35) M="-machine q35,accel=kvm"; BLK=virtio-blk-pci; SER=virtio-serial-pci; NETDEV=virtio-net-pci ;;
  # microvm must keep its option ROMs: they load the kernel given with -kernel
  microvm) M="-machine microvm,accel=kvm,pit=off,pic=off,isa-serial=$ISA,rtc=on"
           BLK=virtio-blk-device; SER=virtio-serial-device; NETDEV=virtio-net-device ;;
  *) echo "MACHINE: q35 or microvm" >&2; exit 2 ;;
esac
DBG=""
[ -n "${DEBUG:-}" ] && { SAMPLE_APPEND="$SAMPLE_APPEND console=ttyS0"; DBG="-serial file:/vm/debug.log"; }
disk() { # id file ro
  echo "-blockdev driver=file,node-name=$1f,filename=$2,read-only=$3,aio=threads \
-blockdev driver=raw,node-name=$1,file=$1f,read-only=$3 -device $BLK,drive=$1"
}

# --- 3. what QEMU may see -------------------------------------------------
if [ "${VIEW:-narrow}" = usr ]; then
  ROOTVIEW="--ro-bind /usr /usr"
else
  ROOTVIEW="--ro-bind $QEMU $QEMU --ro-bind /usr/share/qemu /usr/share/qemu"
  # every library at its real path; the names the loader asks for as links
  # to it, with /lib and /lib64 spelt as /usr/lib and /usr/lib64 (the
  # sandbox's /lib and /lib64 are links to those)
  for l in $(ldd "$QEMU" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}'); do
    r=$(readlink -f "$l"); ROOTVIEW="$ROOTVIEW --ro-bind $r $r"
    case $l in /lib/*|/lib64/*) l=/usr$l ;; esac
    [ "$l" = "$r" ] || ROOTVIEW="$ROOTVIEW --symlink $r $l"
  done
fi

# --- 1. the resource limits -----------------------------------------------
SCOPE=""
if [ "${LIMITS:-1}" = 1 ]; then
  if systemd-run --user --scope --quiet true 2>/dev/null; then
    SCOPE="systemd-run --user --scope --quiet --collect -p MemoryMax=$((MEM + 512))M -p MemorySwapMax=0 -p TasksMax=64 -p CPUQuota=100%"
  else
    echo "== warning: no systemd user scope, running without memory/task/CPU caps" >&2
  fi
fi

# --- one VM, jailed --------------------------------------------------------
# launch SLOT: starts one VM with the globals BINDS (extra bubblewrap binds),
# APPEND (kernel command line) and DEVS (its own QEMU devices). SLOT is the
# VM's UIDSLOT (empty: the caller's uid). Image and kernel: the VM's uid has
# no access to the caller's home, so with a slot the mapping's own mount
# namespace binds them into the work folder (read-only), and only then
# switches to the VM's uid. The seccomp filter is fd 9. (Paths must not
# contain spaces: checked below.)
case "$W$IMG" in *[[:space:]]*) echo "work or image path with spaces: $W $IMG" >&2; exit 2;; esac
: >"$W/rootfs.ext4"; : >"$W/vmlinuz"
launch() {
  slot=$1; rsrc=$IMG/rootfs.ext4; ksrc=$IMG/vmlinuz; pre=""
  if [ -n "$slot" ]; then
    rsrc=$W/rootfs.ext4; ksrc=$W/vmlinuz
    pre="unshare --user --mount --propagation private --map-users=0:$U:1 --map-users=1:${SUB%:*}:${SUB#*:} \
--map-groups=0:$G:1 --map-groups=1:${SUBG%:*}:${SUBG#*:} --setgroups allow -- \
sh -c 'umask 007; mount --bind -o ro \"\$1\" \"\$2\" && mount -o remount,bind,ro \"\$2\" && mount --bind -o ro \"\$3\" \"\$4\" && mount -o remount,bind,ro \"\$4\" && shift 4 && exec \"\$@\"' filia-binds \
$IMG/rootfs.ext4 $W/rootfs.ext4 $IMG/vmlinuz $W/vmlinuz \
setpriv --reuid=$slot --regid=$slot --keep-groups --"
  fi
  # shellcheck disable=SC2086
  eval "set -- $pre"
  # shellcheck disable=SC2086
  ${EXEC:-} timeout -s KILL $((TIMEOUT + 60)) $SCOPE "$@" \
    bwrap \
    --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
    $ROOTVIEW --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /tmp \
    --ro-bind "$rsrc" /vm/rootfs.ext4 --ro-bind "$ksrc" /vm/vmlinuz $BINDS \
    --seccomp 9 \
    -- $QEMU \
      -nodefaults -no-user-config -display none -nic none -no-reboot \
      -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
      $DBG $M -cpu host,vmx=off,svm=off -smp 1 -m "$MEM" \
      -kernel /vm/vmlinuz -append "$APPEND" \
      $(disk root /vm/rootfs.ext4 on) $DEVS \
    9<"$W/deny.bpf"
}
console() { # nr file: one virtio console writing into /vm/FILE
  echo "-chardev file,id=c$1,path=/vm/$2 -device virtconsole,chardev=c$1,nr=$1"
}

# --- the sink VM (NET=1) -----------------------------------------------------
SINK=""
if [ "${NET:-0}" = 1 ]; then
  SSLOT=""; [ -n "${UIDSLOT:-}" ] && SSLOT=$((UIDSLOT + 1))
  BINDS="--bind $W/net /vm/net"
  APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 filia.role=sink"
  DEVS="-device $SER $(console 0 net/sink-control.log) $(console 1 net/sink-dns.log) $(console 2 net/sink-tcp.log) \
-netdev stream,id=n0,server=on,addr.type=unix,addr.path=/vm/net/wire.sock \
-object filter-dump,id=d0,netdev=n0,file=/vm/net/sink.pcap \
-device $NETDEV,netdev=n0,mac=52:54:00:00:02:01"
  # exec: $! is then the timeout process itself, and stopping it ends the
  # whole chain down to QEMU (bubblewrap --die-with-parent)
  (EXEC=exec launch "$SSLOT") >"$W/net/sink-qemu.log" 2>&1 &
  SINK=$!
  # the sample starts when the sink answers (its services are up)
  i=0; until grep -q '^FILIA:sink ready' "$W/net/sink-control.log" 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 300 ] || { echo "sink VM did not come up:" >&2; cat "$W/net/sink-qemu.log" "$W/net/sink-control.log" >&2; exit 1; }
    kill -0 $SINK 2>/dev/null || { echo "sink VM ended:" >&2; cat "$W/net/sink-qemu.log" "$W/net/sink-control.log" >&2; exit 1; }
    sleep 0.05
  done
fi
stop_sink() { [ -z "$SINK" ] || { kill $SINK 2>/dev/null || true; wait $SINK 2>/dev/null || true; SINK=""; }; }
trap 'stop_sink; cleanup' EXIT

# --- the sample VM -----------------------------------------------------------
BINDS="--ro-bind $W/sample.raw /vm/sample.raw --bind $W/scratch.ext4 /vm/scratch.ext4 \
--bind $W/results.raw /vm/results.raw --bind $W/control.log /vm/control.log \
--bind $W/trace.log /vm/trace.log --bind $W/output.log /vm/output.log --bind $W/debug.log /vm/debug.log"
APPEND=$SAMPLE_APPEND
DEVS="$(disk sample /vm/sample.raw on) $(disk scratch /vm/scratch.ext4 off) $(disk results /vm/results.raw off) \
-device $SER $(console 0 control.log) $(console 1 trace.log) $(console 2 output.log)"
if [ "${NET:-0}" = 1 ]; then
  BINDS="$BINDS --bind $W/net /vm/net"
  APPEND="$APPEND filia.net=1"
  DEVS="$DEVS -netdev stream,id=n0,server=off,addr.type=unix,addr.path=/vm/net/wire.sock \
-object filter-dump,id=d0,netdev=n0,file=/vm/net/sample.pcap \
-device $NETDEV,netdev=n0,mac=52:54:00:12:34:56"
fi
T0=$(date +%s.%N)
set +e
launch "${UIDSLOT:-}"
RC=$?
set -e
T1=$(date +%s.%N)
stop_sink

echo "== qemu exit $RC, wall $(awk "BEGIN{printf \"%.2f\", $T1 - $T0}") s ($MACHINE, ${MEM} MiB)"
echo "== control (kernel messages and FILIA: lines from init)"
tr -d '\r' <"$W/control.log" | head -20 | cat -v
echo "== program output (escaped, first 20 lines)"
head -20 "$W/output.log" | cat -v
echo "== trace: $(wc -l <"$W/trace.log") lines (escaped, last 5)"
tail -5 "$W/trace.log" | cut -c1-200 | cat -v
echo "== results (tar listing)"
tar -tvf "$W/results.raw" 2>&1 | head -20 | cat -v
if [ "${NET:-0}" = 1 ]; then
  echo "== network (net-report.sh: both captures and the sink's logs)"
  "$HERE/net-report.sh" "$W/net"
fi
[ -n "${DEBUG:-}" ] && { echo "== debug (serial, last 15 lines)"; tail -15 "$W/debug.log" | cat -v; }
[ "${KEEP:-0}" = 1 ] && echo "kept: $W"
exit 0
