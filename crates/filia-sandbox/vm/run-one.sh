#!/bin/sh
# Opens one file with one program in a fresh, single-use VM (prototype).
#   run-one.sh SAMPLE TOOL [TYPE]      TOOL: bsdtar 7z unzip unrar open probe
# Env: FILIA_IMG_CHECKED=1 (hashes already checked by the batch), VERSION (installed image, default dev), IMG (image folder), MACHINE (q35|microvm), MEM (MiB), TIMEOUT (s),
#      KEEP=1 keeps the work folder (console log, disks) for inspection.
#
# Layers, outside in:
#  1. bubblewrap: QEMU in new user, mount, pid, ipc, uts, cgroup and network
#     namespaces, no capabilities, a new session, dies with this script; it
#     sees only /usr, /dev/kvm, the image (read-only), the sample
#     (read-only) and its own work folder.
#  2. QEMU's seccomp filter (-sandbox on, everything denied that it allows).
#  3. A minimal machine: no default devices, no network card, no USB,
#     no display; four virtio disks and one virtio console.
#  4. Inside, the program runs as an unprivileged user under strace.
# The host never mounts a disk the guest wrote: the results disk is read as
# a tar stream, the scratch disk is kept for a user-space reader (later).
set -eu
SAMPLE=$1; TOOL=$2; TYPE=${3:-bin}
IMG=${IMG:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/vm/${VERSION:-dev}}
MACHINE=${MACHINE:-microvm}; MEM=${MEM:-1024}; TIMEOUT=${TIMEOUT:-300}
[ -f "$SAMPLE" ] || { echo "not a regular file: $SAMPLE" >&2; exit 2; }
# The image hashes are checked once per batch: a batch sets FILIA_IMG_CHECKED=1
# after checking (hashing the 900 MB root costs ~5 s, more than a run).
if [ "${FILIA_IMG_CHECKED:-0}" != 1 ]; then
  (cd "$IMG" && sha256sum --quiet -c SHA256SUMS) || { echo "image changed or missing: $IMG" >&2; exit 2; }
fi

W=$(mktemp -d "${TMPDIR:-/tmp}/filia-vm.XXXXXX")
[ "${KEEP:-0}" = 1 ] || trap 'rm -rf "$W"' EXIT
LEN=$(stat -L -c %s "$SAMPLE")
# The sample as a read-only raw disk; QEMU wants whole sectors, so a padded
# copy for the prototype (the Rust version streams it through a pipe/NBD).
cp "$SAMPLE" "$W/sample.raw"; truncate -s %512 "$W/sample.raw"
[ "$LEN" -gt 0 ] || truncate -s 512 "$W/sample.raw"
truncate -s 20G "$W/scratch.ext4"; mkfs.ext4 -q -F -O ^has_journal "$W/scratch.ext4"
truncate -s 20G "$W/results.raw"
: >"$W/control.log"; : >"$W/trace.log"; : >"$W/output.log"

APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 \
filia.len=$LEN filia.type=$TYPE filia.tool=$TOOL filia.timeout=$TIMEOUT"
ISA=off; [ -n "${DEBUG:-}" ] && ISA=on
case $MACHINE in
  q35) M="-machine q35,accel=kvm"; BLK=virtio-blk-pci; SER=virtio-serial-pci ;;
  microvm) M="-machine microvm,accel=kvm,pit=off,pic=off,isa-serial=$ISA,rtc=on"
           BLK=virtio-blk-device; SER=virtio-serial-device ;;
  *) echo "MACHINE: q35 or microvm" >&2; exit 2 ;;
esac
disk() { # id file ro
  echo "-blockdev driver=file,node-name=$1f,filename=$2,read-only=$3,aio=threads \
-blockdev driver=raw,node-name=$1,file=$1f,read-only=$3 -device $BLK,drive=$1"
}

# DEBUG=1: the kernel log also goes to a serial port, kept as debug.log.
DBG=""; : >"$W/debug.log"
if [ -n "${DEBUG:-}" ]; then
  APPEND="$APPEND console=ttyS0"; DBG="-serial file:/vm/debug.log"
fi
T0=$(date +%s.%N)
set +e
# shellcheck disable=SC2046,SC2086
timeout -s KILL $((TIMEOUT + 60)) bwrap \
  --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
  --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /tmp \
  --ro-bind "$IMG/rootfs.ext4" /vm/rootfs.ext4 --ro-bind "$IMG/vmlinuz" /vm/vmlinuz \
  --ro-bind "$W/sample.raw" /vm/sample.raw \
  --bind "$W/scratch.ext4" /vm/scratch.ext4 --bind "$W/results.raw" /vm/results.raw \
  --bind "$W/control.log" /vm/control.log --bind "$W/trace.log" /vm/trace.log \
  --bind "$W/output.log" /vm/output.log --bind "$W/debug.log" /vm/debug.log \
  -- /usr/bin/qemu-system-x86_64 \
    -nodefaults -no-user-config -display none -nic none -no-reboot \
    -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
    $DBG $M -cpu host,vmx=off,svm=off -smp 1 -m "$MEM" \
    -kernel /vm/vmlinuz -append "$APPEND" \
    $(disk root /vm/rootfs.ext4 on) $(disk sample /vm/sample.raw on) \
    $(disk scratch /vm/scratch.ext4 off) $(disk results /vm/results.raw off) \
    -device $SER \
    -chardev file,id=c0,path=/vm/control.log -device virtconsole,chardev=c0,nr=0 \
    -chardev file,id=c1,path=/vm/trace.log -device virtconsole,chardev=c1,nr=1 \
    -chardev file,id=c2,path=/vm/output.log -device virtconsole,chardev=c2,nr=2
RC=$?
set -e
T1=$(date +%s.%N)

echo "== qemu exit $RC, wall $(awk "BEGIN{printf \"%.2f\", $T1 - $T0}") s ($MACHINE, ${MEM} MiB)"
echo "== control (kernel messages and FILIA: lines from init)"
tr -d '\r' <"$W/control.log" | head -20 | cat -v
echo "== program output (escaped, first 20 lines)"
head -20 "$W/output.log" | cat -v
echo "== trace: $(wc -l <"$W/trace.log") lines (escaped, last 5)"
tail -5 "$W/trace.log" | cut -c1-200 | cat -v
echo "== results (tar listing)"
tar -tvf "$W/results.raw" 2>&1 | head -20 | cat -v
[ -n "${DEBUG:-}" ] && { echo "== debug (serial, last 15 lines)"; tail -15 "$W/debug.log" | cat -v; }
[ "${KEEP:-0}" = 1 ] && echo "kept: $W"
exit 0
