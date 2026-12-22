#!/bin/bash
# Installs the Android sub-bundle on the analysis host (offline), and activates it.
#   install-android.sh filia-sandbox-android-<version>.tar [DEST]   install, then activate
#   install-android.sh --activate DEST                              activate again (after a reboot)
# Install: only the expected member names and types (regular files, folders) are extracted,
# every file is checked against the bundle's SHA256SUMS (and nothing unlisted may be there),
# the CPU must be x86-64-v3, and the folder is made read-only:
#   DEST (default ~/.local/share/filia/android/<version>).
# Activate: the templates are copied into the RAM folder FILIA_ANDROID_VB (default /run/filia-vb,
# a tmpfs of the caller's, see the README; it is gone after a reboot) as android-<version>/, the
# phone is booted once with its Wi-Fi and mobile link into a sink and saved as the snapshot every
# run restores (it restores only into this QEMU and machine, so it is made here, not bundled).
# The sink comes from the Linux sub-bundle (SINK_VERSION, default: the newest one installed in
# ~/.local/share/filia/vm). Then the baselines of every type are learned again for the new
# snapshot from ~/.local/share/filia/android-samples (ANDROID_SAMPLES; RELEARN=0 skips it).
# Afterwards: FILIA_ANDROID=DEST ./own-qemu.sh / android-run.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; VMDIR="$(cd "$HERE/../vm" && pwd)"
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/filia

activate() {
  local D=$1 V
  V=$(awk 'NR == 1 && $1 == "filia-sandbox-android" {print $2}' "$D/MANIFEST" 2>/dev/null)
  [ -n "$V" ] || { echo "not an installed Android sub-bundle: $D" >&2; exit 2; }
  "$HERE/cpu-check.sh"
  grep -q '"virtio-gpu-pci"' <<<"$(qemu-system-x86_64 -device help 2>/dev/null)" \
    || { echo "the host QEMU has no virtio-gpu-pci (Arch: qemu-hw-display-virtio-gpu-pci)" >&2; exit 1; }
  local R=${FILIA_ANDROID_VB:-/run/filia-vb}
  [ -d "$R" ] && [ -O "$R" ] || { echo "no RAM folder $R of yours: sudo crates/filia-sandbox/vm/setup-analysis-host.sh --android --user $(id -un) --apply (a tmpfs mounted at every boot); once by hand: sudo mount -t tmpfs -o size=14G,mode=0711,uid=$(id -u),gid=$(id -g),nosuid,nodev tmpfs $R" >&2; exit 1; }
  local VB=$R/android-$V
  if [ -d "$VB" ]; then chmod -R u+w "$VB" 2>/dev/null || true; rm -rf "$VB"; fi
  mkdir -p "$VB"; chmod 0711 "$VB"
  cp -a --sparse=always "$D/vb/." "$VB/"; chmod 0711 "$VB"   # (cp -a gave it the bundle's 0555)
  chmod 0444 "$VB"/*.raw "$VB"/*.img "$VB"/bootloader.qemu "$VB"/SHA256SUMS
  echo "templates: $VB ($(du -sh "$VB" | cut -f1) in RAM)"

  local SV=${SINK_VERSION:-$(ls -t "$DATA/vm" 2>/dev/null | while read -r v; do [ -f "$DATA/vm/$v/sink.ext4" ] && echo "$v" && break; done)}
  [ -n "$SV" ] || { echo "no Linux sub-bundle installed (its sink catches the phone's network): bundle and install it first" >&2; exit 1; }
  local SD; SD=$(mktemp -d "${TMPDIR:-/tmp}/filia-sink-activate.XXXXXX"); rmdir "$SD"
  export FILIA_SINK_DIR=$SD
  trap 'VB='"$VB"' FILIA_ANDROID='"$D"' "$HERE/own-qemu.sh" stop >/dev/null 2>&1 || true; VERSION='"$SV"' "$VMDIR/sink-pool.sh" stop >/dev/null 2>&1 || true' EXIT
  # the sink of Android runs: uid slot 65001, never the Linux runs' shared sink (65000, vmlib.sh)
  VERSION=$SV SINK_UIDSLOT=65001 SINK_SAMPLE_IPS=192.168.144.2 "$VMDIR/sink-pool.sh" start 1 | tail -1
  export FILIA_ANDROID=$D VB NET=sink MOBILE=1 SINK_SOCK=$SD/sock/slot0.sock
  MEM_SLACK=4864 "$HERE/own-qemu.sh" start | grep -v warning
  "$HERE/own-qemu.sh" deliver >/dev/null
  "$HERE/own-qemu.sh" wifi | tail -1
  # first-boot work done (dexopt, package scan), and both links up, before the state is saved
  local nets
  nets=$("$HERE/own-qemu.sh" sh 'for i in $(seq 1 90); do [ "$(cut -d" " -f1 /proc/loadavg | cut -d. -f1)" -lt 2 ] && break; sleep 2; done
    for i in $(seq 1 30); do n=$(dumpsys connectivity | grep -E "^  NetworkAgentInfo" | grep -oE "ni[{](WIFI|MOBILE)" | sort -u | wc -l); [ "$n" = 2 ] && break; sleep 1; done
    dumpsys connectivity | grep -E "^  NetworkAgentInfo" | grep -oE "ni[{][A-Za-z]+" | sort -u | tr "\n" " "')
  echo "networks: $nets"
  case $nets in *MOBILE*WIFI*|*WIFI*MOBILE*) ;; *) echo "the phone is not on Wi-Fi and mobile: not saved" >&2; exit 1 ;; esac
  case $nets in *ETHERNET*) echo "the phone still has Ethernet: not saved" >&2; exit 1 ;; esac
  "$HERE/own-qemu.sh" snapshot | tail -1
  echo "activated: FILIA_ANDROID=$D (templates and snapshot in $VB)"
  # a new snapshot needs new baselines: relearned from the researcher's benign samples, if any
  local SM=${ANDROID_SAMPLES:-$DATA/android-samples}
  if [ "${RELEARN:-1}" = 1 ] && [ -d "$SM" ]; then
    "$VMDIR/sink-pool.sh" stop >/dev/null 2>&1 || true; trap - EXIT
    SINK_VERSION=$SV "$HERE/android-relearn.sh" "$SM"
  else
    echo "baselines: none for this snapshot yet (android-relearn.sh SAMPLES)"
  fi
}

if [ "${1:-}" = --activate ]; then activate "${2:?DEST}"; exit 0; fi

B=$1
NAME=$(basename "$B" .tar)
case $NAME in filia-sandbox-android-*) V=${NAME#filia-sandbox-android-} ;; *) echo "not an Android bundle name: $B" >&2; exit 2 ;; esac
case $V in *[!A-Za-z0-9._-]*|'') echo "bad version: $V" >&2; exit 2 ;; esac
DEST=${2:-$DATA/android/$V}
"$HERE/cpu-check.sh"
[ ! -e "$DEST" ] || { echo "already installed: $DEST (remove it first: chmod -R u+w, rm -rf)" >&2; exit 1; }

# members: names from a fixed set, regular files and folders only (no links, devices, ..)
bad=$(tar -tvf "$B" | awk '{t = substr($1, 1, 1); if (t != "-" && t != "d") print}
  ' ; tar -tf "$B" | grep -vxE '(MANIFEST|SHA256SUMS|helper/?|helper/filia-helper\.dex|vb/?|vb/(os-seasoned|persistent-seasoned|sdcard)\.raw|vb/(pflash\.img|bootloader\.qemu|SHA256SUMS)|vb/state(/work(/cuttlefish(/assembly(/cuttlefish_config\.json)?|/instances(/cvd-1(/(iccprofile_for_sim0\.xml|modem_nvram\.json))?)?)?)?)?/?|cf-host/?|cf-host/(bin|lib64|etc)/?|cf-host/bin/(sensors_simulator|modem_simulator|vhost_device_vsock)|cf-host/lib64/[A-Za-z0-9._+-]+\.so|cf-host/etc/modem_simulator(/[A-Za-z0-9._-]+)*/?)' || true)
[ -z "$bad" ] || { echo "unexpected bundle members:" >&2; printf '%s\n' "$bad" | cat -v >&2; exit 1; }

T=$DEST.part; rm -rf "$T"; mkdir -p "$T"
tar -xSf "$B" -C "$T" --no-same-owner --no-same-permissions
# every file listed and matching; nothing unlisted
(cd "$T" && sha256sum --quiet -c SHA256SUMS) || { rm -rf "$T"; echo "checksum mismatch" >&2; exit 1; }
extra=$(cd "$T" && comm -13 <(awk '{print $2}' SHA256SUMS | LC_ALL=C sort) <(find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort))
[ -z "$extra" ] || { rm -rf "$T"; echo "files not in SHA256SUMS:" >&2; printf '%s\n' "$extra" | cat -v >&2; exit 1; }
[ "$(awk 'NR == 1 {print $1, $2}' "$T/MANIFEST")" = "filia-sandbox-android $V" ] || { rm -rf "$T"; echo "MANIFEST is not of $V" >&2; exit 1; }
find "$T" -type f -exec chmod 0444 {} +; chmod 0555 "$T"/cf-host/bin/*
find "$T" -type d -exec chmod 0555 {} +
mkdir -p "$(dirname "$DEST")"; mv "$T" "$DEST"
echo "installed $V: $DEST"; sed -n '2,6p' "$DEST/MANIFEST"
[ "${NO_ACTIVATE:-0}" = 1 ] || activate "$DEST"
