#!/bin/sh
# The warm-up of the Linux sample VMs: boot one sample VM as far as it goes without a file
# (kernel, init's first steps), take a snapshot of it while it waits, and keep the snapshot for
# the runs of this analyser start. run-one.sh (FILIA_WARM_DIR) then restores each run from it
# instead of booting: a fresh QEMU, fresh disks and a fresh params disk per run; the restored VM
# is used once and discarded, as a booted one.
#   warmup.sh CLASSDIR MEM CPUS
# CLASSDIR must not exist; its parent must be the caller's alone (0700). It gets snap.mig (the
# RAM, mapped-ram; read-only), META (what it belongs to: vmlib.sh warm_meta) and, last, READY.
# Env: VERSION/IMG, UIDSLOT (the warm-up VM's uid slot), MACHINE (microvm only), LIMITS,
# FILIA_IMG_CHECKED, as run-one.sh. Exit 0 ready, 1 failed, 2 usage.
#
# When (docs/ANALYSIS-HOST.md, "Warm-up"): FILia warms up at the start of every sandbox batch
# (each phase 5 of a scan, each scan of `filia scan --serve`, `filia sandbox`), in the batch's
# own work folder, removed at its end, and again after [performance] sandbox_warmup_every runs.
# A snapshot is never shipped, kept across batches or shared between hosts, so nothing in it is
# known before the analyser starts.
#
# What a snapshot fixes for the runs restored from it (the price of the ~2 s saved per run): the
# guest kernel's address layout (KASLR), its early heap and stack layout and whatever init did
# before "warm". Not fixed: the random number generator (the params disk brings 32 bytes of the
# host's entropy and init forces the kernel to reseed, RNDRESEEDCRNG, which also mixes in the
# CPU's RDRAND/RDSEED), the clock (set from the params disk), the sample, scratch and results
# disks, the network (the sink slot is reset per run), the uid slot and the jail. The guest
# kernel no longer parses the sample disk's partition table: it scanned only the empty warm-up
# disk, and the cached blocks are dropped.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CLASSDIR=$1; MEM=$2; CPUS=$3
case $MEM$CPUS in ''|*[!0-9]*) echo "MEM, CPUS: numbers" >&2; exit 2 ;; esac
VM_CPUS=$CPUS
. "$HERE/vmlib.sh"
[ "$MACHINE" = microvm ] || { echo "warm-up: microvm only" >&2; exit 2; }
[ ! -e "$CLASSDIR" ] || { echo "warm-up: $CLASSDIR exists" >&2; exit 2; }
P=$(dirname "$CLASSDIR")
[ -d "$P" ] && [ ! -L "$P" ] && [ "$(stat -c %u "$P")" = "$(id -u)" ] && [ "$(stat -c %a "$P")" = 700 ] \
  || { echo "warm-up: $P must be the caller's folder, mode 0700" >&2; exit 2; }
umask 077
check_image; check_limits
[ -z "${UIDSLOT:-}" ] || check_slot "$UIDSLOT"
HARDEN=$HARDEN_DEFAULT

W=$(mktemp -d "${TMPDIR:-/tmp}/filia-warm.XXXXXX")
VM_PID=""
cleanup() {
  [ -z "$VM_PID" ] || { kill "$VM_PID" 2>/dev/null || true; wait "$VM_PID" 2>/dev/null || true; }
  mapped rm -rf "$W" 2>/dev/null || rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 129' HUP; trap 'exit 143' TERM

# the disks, as a run has them (same sizes): never read by the guest before the snapshot
truncate -s "$WARM_SAMPLE_MAX" "$W/sample.raw"; truncate -s 20G "$W/scratch.ext4" "$W/results.raw"
truncate -s 4096 "$W/params.raw"
for f in control trace output debug; do : >"$W/$f.log"; done; : >"$W/sample.pcap"
chmod 0400 "$W/sample.raw" "$W/params.raw"
prepare_dir "$W"
mkdir -m 0700 "$W/q"
FILES="$W/scratch.ext4 $W/results.raw $W/control.log $W/trace.log $W/output.log $W/debug.log $W/sample.pcap"
if [ -n "${UIDSLOT:-}" ]; then
  setfacl -m "u:$(host_uid "$UIDSLOT"):x" "$W"
  setfacl -m "u:$(host_uid "$UIDSLOT"):r" "$W/sample.raw" "$W/params.raw"
  # shellcheck disable=SC2086
  slot_files "$UIDSLOT" $FILES
  mapped setfacl -m "u:$UIDSLOT:rwx" "$W/q"
fi
BINDS="--ro-bind $W/sample.raw /vm/sample.raw --bind $W/scratch.ext4 /vm/scratch.ext4 \
--bind $W/results.raw /vm/results.raw --ro-bind $W/params.raw /vm/params.raw \
--bind $W/control.log /vm/control.log --bind $W/trace.log /vm/trace.log --bind $W/output.log /vm/output.log \
--bind $W/debug.log /vm/debug.log --bind $W/sample.pcap /vm/sample.pcap --bind $W/q /vm/q"
APPEND=$(warm_append)
# the card's backend during the warm-up: a socket of its own that nothing connects to
DEVS=$(warm_devs "stream,id=n0,server=on,addr.type=unix,addr.path=/vm/q/net.sock")
QEXTRA=$WARM_QEXTRA
T0=$(date +%s.%N)
(EXEC=exec launch "$W" "${UIDSLOT:-}" "$IMG/rootfs.ext4" "$IMG/vmlinuz" "$IMG/initrd" "$MEM" 300) 2>"$W/qemu.err" &
VM_PID=$!
i=0; until grep -aq '^FILIA:warm' "$W/control.log" 2>/dev/null; do
  i=$((i + 1))
  if [ $i -ge 2400 ] || ! kill -0 "$VM_PID" 2>/dev/null; then
    echo "warm-up VM did not come up:" >&2; head -c 2000 "$W/qemu.err" "$W/control.log" | cat -v >&2; exit 1
  fi
  sleep 0.05
done
T1=$(date +%s.%N)
[ -z "${UIDSLOT:-}" ] || sock_acl "u:0:rw" "$W/q/qmp.sock"
python3 -I "$HERE/../android-spike/tools/qmp.py" "$W/q/qmp.sock" '{"execute":"stop"}' \
  '{"execute":"migrate-set-capabilities","arguments":{"capabilities":[{"capability":"mapped-ram","state":true}]}}' \
  '{"execute":"migrate","arguments":{"uri":"file:/vm/q/snap.mig"}}' wait-migration '{"execute":"quit"}' >/dev/null \
  || { echo "warm-up: snapshot failed" >&2; exit 1; }
wait "$VM_PID" 2>/dev/null || true; VM_PID=""
# the file the VM's uid wrote becomes the caller's: a regular file, read-only
[ -z "${UIDSLOT:-}" ] || mapped chown -h 0:0 "$W/q/snap.mig"
[ -f "$W/q/snap.mig" ] && [ ! -L "$W/q/snap.mig" ] && [ "$(stat -c %u "$W/q/snap.mig")" = "$(id -u)" ] \
  || { echo "warm-up: no snapshot file" >&2; exit 1; }
# 0444 inside the caller's 0700 folder, as the image: a run's VM uid reads it through the bind
# that launch makes as the caller (mapped mount namespace), never by path
chmod 0444 "$W/q/snap.mig"
mkdir -m 0700 "$CLASSDIR"
mv "$W/q/snap.mig" "$CLASSDIR/snap.mig"
warm_meta "$MEM" "$CPUS" >"$CLASSDIR/META"
: >"$CLASSDIR/READY"
echo "warm-up $MEM MiB, $CPUS vCPU: boot $(awk -v a="$T0" -v b="$T1" 'BEGIN{printf "%.2f", b-a}') s, snapshot $(awk -v a="$T1" -v b="$(date +%s.%N)" 'BEGIN{printf "%.2f", b-a}') s, $(du -m "$CLASSDIR/snap.mig" | cut -f1) MiB"
