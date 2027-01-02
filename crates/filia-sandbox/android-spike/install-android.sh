#!/bin/bash
# Installs the Android sub-bundle on the analysis host (offline), and activates it.
#   install-android.sh filia-sandbox-android-<version>.tar [DEST]   install, then activate
#   install-android.sh --activate DEST                              activate again (after a reboot)
#   install-android.sh --status DEST                                is the kept snapshot current?
# Install: only the expected member names and types (regular files, folders) are extracted,
# every file is checked against the bundle's SHA256SUMS (and nothing unlisted may be there),
# the CPU must be x86-64-v3, and the folder is made read-only:
#   DEST (default ~/.local/share/filia/android/<version>).
# Activate: the templates are copied into the RAM folder FILIA_ANDROID_VB (default /run/filia-vb,
# a tmpfs of the caller's, see the README; it is gone after a reboot) as android-<version>/, the
# phone is booted once with its Wi-Fi and mobile link into a sink and saved as the snapshot every
# run restores (it restores only into this QEMU and machine, so it is made here, not bundled).
# The snapshot is also kept on disk (DEST.snapshot, read-only, tools/android-snapshot.sh). After a
# reboot it is copied back, its hashes are checked and a restore is tried (phone up, both links)
# instead of booting: the baselines learned for it stay valid. A new snapshot is taken, and the
# baselines are learned again, only if the kept one is missing or belongs to another image,
# machine, QEMU or CPU, or if its hashes or the restore fail (RENEW=1: always).
# ANDROID_SNAPSHOT=new (the default since 2 Jan 2027, the owner's warm-up rule): a new snapshot
# at every activation (every analyser start: after each reboot, or `filia bundle activate`), so no
# snapshot is reused across analyser starts and none is kept on disk; the baselines stay, keyed
# by image, RAM folder, machine, QEMU and CPU (VB/BASEID), not by the snapshot.
# ANDROID_SNAPSHOT=kept: the kept snapshot as described above.
# The sink comes from the Linux sub-bundle (SINK_VERSION, default: the newest one installed in
# ~/.local/share/filia/vm). The baselines of every type are learned for a new snapshot (or if
# they are unfinished or of another version) from ~/.local/share/filia/android-samples
# (ANDROID_SAMPLES; RELEARN=0 skips it).
# Afterwards: FILIA_ANDROID=DEST ./own-qemu.sh / android-run.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; VMDIR="$(cd "$HERE/../vm" && pwd)"
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/filia
. "$HERE/tools/android-snapshot.sh"

# the kept snapshot and the baselines, for "filia bundle check" (hashes are checked when activating)
status() {
  local D=$1 V VB why id
  V=$(awk 'NR == 1 && $1 == "filia-sandbox-android" {print $2}' "$D/MANIFEST" 2>/dev/null)
  [ -n "$V" ] || { echo "not an installed Android sub-bundle: $D" >&2; exit 2; }
  VB=${FILIA_ANDROID_VB:-/run/filia-vb}/android-$V; export FILIA_ANDROID=$D VB
  if [ "${ANDROID_SNAPSHOT:-new}" = new ]; then
    # a new snapshot at every activation: current is the active one, if any
    id=$(snap_id "$VB/snap"); why=""
    [ -n "$id" ] || why="not activated (a new snapshot is taken at the next activation)"
  else
    why=$(kept_why "$D.snapshot" "$D" "$VB")
    id=$(snap_id "$D.snapshot/snap"); [ ! -f "$VB/snap/SHA256SUMS" ] || id=$(snap_id "$VB/snap")
    if [ -z "$why" ] && [ "$id" != "$(snap_id "$D.snapshot/snap")" ]; then why="the active snapshot is another one"; fi
  fi
  [ -n "$why" ] && echo "snapshot not-current $why" || echo "snapshot current $id"
  [ -n "$id" ] || return 0
  [ ! -f "$VB/BASEID" ] || id=$(baseline_id "$VB")
  why=$(baselines_why "${ANDROID_BASELINE:-$DATA/android-baseline}" "$id")
  [ -n "$why" ] && echo "baselines not-current $why" || echo "baselines current $(sed -n 's/^learned //p' "${ANDROID_BASELINE:-$DATA/android-baseline}/$id/INFO")"
}

# the networks the phone is on, once both links are up (or after 30 s)
networks() {
  "$HERE/own-qemu.sh" sh 'for i in $(seq 1 30); do n=$(dumpsys connectivity | grep -E "^  NetworkAgentInfo" | grep -oE "ni[{](WIFI|MOBILE)" | sort -u | wc -l); [ "$n" = 2 ] && break; sleep 1; done
    dumpsys connectivity | grep -E "^  NetworkAgentInfo" | grep -oE "ni[{][A-Za-z]+" | sort -u | tr "\n" " "'
}
networks_ok() {
  case $1 in *MOBILE*WIFI*|*WIFI*MOBILE*) ;; *) echo "the phone is not on Wi-Fi and mobile"; return 1 ;; esac
  case $1 in *ETHERNET*) echo "the phone still has Ethernet"; return 1 ;; esac
}
# restore_test LOG: one restore as every run does it (templates and snapshot hashed by "start")
restore_test() {
  local nets ok=0
  SNAP=1 "$HERE/own-qemu.sh" start >"$1" 2>&1 && nets=$(networks) && networks_ok "$nets" >>"$1" && ok=1
  "$HERE/own-qemu.sh" stop >/dev/null 2>&1 || true
  [ "$ok" = 1 ]
}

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
  local K=$D.snapshot why t0 mode=${ANDROID_SNAPSHOT:-new}; t0=$(date +%s)
  case $mode in new|kept) ;; *) echo "ANDROID_SNAPSHOT: new or kept" >&2; exit 2 ;; esac
  if [ "${RENEW:-0}" = 1 ]; then why="asked for (RENEW=1)"
  elif [ "$mode" = new ]; then why="one at every analyser start (ANDROID_SNAPSHOT=new)"
  else why=$(kept_why "$K" "$D" "$VB"); fi
  if [ -z "$why" ]; then
    echo "the snapshot kept on disk fits this host and image: restoring it"
    local L; L=$(mktemp "${TMPDIR:-/tmp}/filia-restore-test.XXXXXX")
    if ! restore_kept "$K" "$VB"; then why="the kept snapshot could not be copied back or its hashes do not match"
    # twice: a busy host must not cost a new snapshot and all baselines
    elif ! restore_test "$L" && ! restore_test "$L"; then why="the restore test failed: $(tail -1 "$L" | cut -c1-200 | cat -v)"; rm -rf "$VB/snap"; fi
    rm -f "$L"
  fi
  if [ -z "$why" ]; then
    echo "activated: FILIA_ANDROID=$D (snapshot $(snap_id "$VB/snap") from disk, hashes checked, restore tried, $(( $(date +%s) - t0 )) s)"
  else
    echo "a new snapshot: $why"
    new_snapshot
    echo "activated: FILIA_ANDROID=$D (templates and a new snapshot $(snap_id "$VB/snap") in $VB)"
    if [ "$mode" = kept ]; then keep_snapshot "$K" "$D" "$VB" || true; else drop_kept "$K"; fi
  fi
  base_id "$D" "$VB" >"$VB/BASEID"; chmod 0444 "$VB/BASEID"
  baselines "$D" "$SV"
}

# boot the phone once, bring up both links, save the state (the environment of activate)
new_snapshot() {
  MEM_SLACK=4864 "$HERE/own-qemu.sh" start | grep -v warning
  "$HERE/own-qemu.sh" deliver >/dev/null
  "$HERE/own-qemu.sh" wifi | tail -1
  # first-boot work done (dexopt, package scan), and both links up, before the state is saved
  "$HERE/own-qemu.sh" sh 'for i in $(seq 1 90); do [ "$(cut -d" " -f1 /proc/loadavg | cut -d. -f1)" -lt 2 ] && break; sleep 2; done' >/dev/null
  local nets; nets=$(networks)
  echo "networks: $nets"
  networks_ok "$nets" >&2 || { echo "snapshot not saved" >&2; exit 1; }
  "$HERE/own-qemu.sh" snapshot | tail -1
}

# the baselines of the active snapshot: learned from the researcher's benign samples, if they are
# not there, unfinished or of another version
baselines() {
  local D=$1 SV=$2 id why BR=${ANDROID_BASELINE:-$DATA/android-baseline} old
  id=$(baseline_id "$VB")
  # baselines learned before the id changed from the snapshot's to VB/BASEID: taken over once
  old=$(snap_id "$VB/snap")
  if [ ! -d "$BR/$id" ] && [ -n "$old" ] && [ -d "$BR/$old" ]; then cp -a "$BR/$old" "$BR/$id" && echo "baselines: those of snapshot $old taken over as $id"; fi
  why=$(baselines_why "$BR" "$id")
  if [ -z "$why" ]; then echo "baselines: current for snapshot $id ($(sed -n 's/^learned //p' "$BR/$id/INFO")): not learned again"; return; fi
  echo "baselines: $why"
  local SM=${ANDROID_SAMPLES:-$DATA/android-samples}
  if [ "${RELEARN:-1}" = 1 ] && [ -d "$SM" ]; then
    "$VMDIR/sink-pool.sh" stop >/dev/null 2>&1 || true; trap - EXIT
    SINK_VERSION=$SV "$HERE/android-relearn.sh" "$SM"
  else
    echo "baselines: none for this snapshot yet (android-relearn.sh SAMPLES)"
  fi
}

if [ "${1:-}" = --status ]; then status "${2:?DEST}"; exit 0; fi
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
