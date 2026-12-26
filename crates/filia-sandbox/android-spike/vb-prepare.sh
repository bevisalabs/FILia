#!/bin/bash
# Prepare the own launcher's work dir (own-qemu.sh) from a saved state of the season step:
#   vb-prepare.sh SEASON_DIR [VB]        (VB default $FILIA_ANDROID_VB/spike: in RAM; FILIA_ANDROID_VB default /run/filia-vb)
# - unpack SEASON_DIR/state.tar (Cuttlefish's per-run state after preconfiguration);
# - os and persistent composite disks -> raw (tools/cdisk2raw.py; Android sparse images such as
#   super.img are expanded), the saved overlays folded in (qemu-img rebase -u + convert):
#   os-seasoned.raw, persistent-seasoned.raw (read-only templates; runs use qcow2 overlays);
# - bootconfig: androidboot.serialconsole=0 replaced IN PLACE by androidboot.console=hvc1 (the
#   AVB footer behind the bootconfig records its length, so it cannot grow): init then runs the
#   userdebug console shell on hvc1, FILia's control channel without adb;
# - sdcard.raw, pflash.img, bootloader.qemu next to them.
# Needs: python3, qemu-img; the prepared image dir CF (default cf-filia next to this script).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SEASON=$1; VB=${2:-${FILIA_ANDROID_VB:-/run/filia-vb}/spike}; CF=${CF:-${FILIA_ANDROID_WORK:-$HERE}/cf-filia}
[ -f "$SEASON/state.tar" ] || { echo "no $SEASON/state.tar" >&2; exit 1; }
[ -d "$CF/bin" ] || { echo "no prepared image dir $CF (prepare-image.sh)" >&2; exit 1; }
rm -rf "$VB"; mkdir -p "$VB/state"
tar -xSf "$SEASON/state.tar" -C "$VB/state" 2>/dev/null || true
I="$VB/state/work/cuttlefish/instances/cvd-1"
grp=$(ls "$VB/state/var/tmp/cvd/1000" | grep -E '^[0-9]+$' | head -1)
MAP=("/work/hostout=$CF" "/var/tmp/cvd/1000/$grp/home=$VB/state/work")
python3 -I "$HERE/tools/cdisk2raw.py" "$I/os_composite.img" "$VB/os-base.raw" "${MAP[@]}" | tail -1
python3 -I "$HERE/tools/cdisk2raw.py" "$I/persistent_composite.img" "$VB/persistent-base.raw" "${MAP[@]}" | tail -1
for d in os:overlay.img persistent:persistent_composite_overlay.img; do
  n=${d%%:*}; o=${d#*:}
  cp --sparse=always "$I/$o" "$VB/$n-ovl.qcow2"
  qemu-img rebase -u -b "$VB/$n-base.raw" -F raw "$VB/$n-ovl.qcow2"
  qemu-img convert -O raw -S 64k "$VB/$n-ovl.qcow2" "$VB/$n-seasoned.raw"
  rm -f "$VB/$n-ovl.qcow2" "$VB/$n-base.raw"
done
python3 -I - "$VB/persistent-seasoned.raw" <<'EOF'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read())
old, new = b"androidboot.serialconsole=0\n", b"androidboot.console=hvc1 ##\n"
assert len(old) == len(new) and b.count(old) == 1, "bootconfig line not found once"
i = b.find(old); b[i:i + len(old)] = new
open(p, "wb").write(b); print("bootconfig: androidboot.console=hvc1")
EOF
cp --sparse=always "$I/sdcard.img" "$VB/sdcard.raw"; cp "$I/pflash.img" "$VB/pflash.img"
cp "$CF/etc/bootloader_x86_64/bootloader.qemu" "$VB/"
(cd "$VB" && sha256sum os-seasoned.raw persistent-seasoned.raw sdcard.raw pflash.img bootloader.qemu > SHA256SUMS)
chmod 0444 "$VB"/*.raw "$VB/pflash.img" "$VB/bootloader.qemu" "$VB/SHA256SUMS"
du -sh "$VB"/*.raw; echo "ready: $VB"
