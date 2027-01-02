# Sourced by install-android.sh: the phone's snapshot kept on disk, so that it and the baselines
# learned for it outlive a reboot (the RAM folder does not).
#
# KEPT = <installed Android sub-bundle>.snapshot (next to it, the caller's own, read-only):
#   KEY     what the snapshot belongs to: "name value" lines (snap_key), and its id
#   snap/   the snapshot's files and their SHA256SUMS, as own-qemu.sh snapshot wrote them
# The id of a snapshot is the first 16 characters of the SHA-256 of its SHA256SUMS: the
# baselines are kept under it (android-run.sh). A snapshot restores only into the machine, the
# QEMU and the CPU it was taken on, and its disks name their templates by path: whatever of this
# differs is found here before anything is copied; what cannot be read off is found by the
# restore test of the activation.
SNAP_FILES="SNAP.txt vm.mig os.qcow2 persistent.qcow2 sdcard.qcow2 pflash.img pstore access-kregistry hwcomposer-pmem"

snap_id() { [ ! -f "$1/SHA256SUMS" ] || sha256sum "$1/SHA256SUMS" | cut -c1-16; }   # nothing without one

# The baselines' id (warm-up, 2 Jan 2027): a new snapshot is taken at every analyser start (each
# activation; ANDROID_SNAPSHOT=new), so the baselines belong to what makes the phone behave as it
# does, not to one snapshot: the image, the RAM folder, the machine, QEMU, the CPU and its flags
# (snap_key). It is written to VB/BASEID when the phone is activated; runs and learning read it
# from there (without it: the snapshot's id, as before).
base_id() { snap_key "$1" "$2" | sha256sum | cut -c1-16; }
baseline_id() { if [ -f "$1/BASEID" ]; then tr -cd '0-9a-f' <"$1/BASEID" | cut -c1-16; else snap_id "$1/snap"; fi; }

# snap_key BUNDLE VB: what a snapshot of this bundle, taken here and now, belongs to
snap_key() {
  echo "format 1"
  echo "bundle $(sha256sum "$1/SHA256SUMS" | cut -d' ' -f1)"
  echo "templates $2"
  "$HERE/own-qemu.sh" machine
  awk -F': *' '$1 ~ /^model name/ && !m { m = 1; print "cpu " $2 }' /proc/cpuinfo
  echo "cpuflags $(awk -F': *' '$1 ~ /^flags/ {print $2; exit}' /proc/cpuinfo | tr ' ' '\n' | sed '/^$/d' | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')"
}

# kept_why KEPT BUNDLE VB: nothing if the kept snapshot fits this host and bundle; else why not
kept_why() {
  local K=$1 now f n a b
  [ -d "$K/snap" ] && [ -f "$K/KEY" ] || { echo "no snapshot is kept on disk"; return; }
  # the caller's alone (the restored phone is trusted as the template of every run)
  for f in "$K" "$K/KEY" "$K/snap" "$K/snap/SHA256SUMS" $(printf "$K/snap/%s " $SNAP_FILES); do
    [ -e "$f" ] && [ ! -L "$f" ] || { echo "the kept snapshot is incomplete (${f##*/})"; return; }
    [ -O "$f" ] && [ $(( 0$(stat -c %a "$f") & 022 )) = 0 ] || { echo "the kept snapshot is not $(id -un)'s alone (${f##*/})"; return; }
  done
  [ "$(awk '{print $2}' "$K/snap/SHA256SUMS" | tr '\n' ' ')" = "$SNAP_FILES " ] || { echo "the kept snapshot lists other files"; return; }
  [ "$(sed -n 's/^snapshot //p' "$K/KEY")" = "$(snap_id "$K/snap")" ] || { echo "the kept snapshot's id does not match its files' list"; return; }
  now=$(snap_key "$2" "$3")
  for n in format bundle templates machine qemu cpu cpuflags; do
    a=$(sed -n "s/^$n //p" "$K/KEY"); b=$(sed -n "s/^$n //p" <<<"$now")
    [ "$a" != "$b" ] || continue
    case $n in
      bundle) echo "another Android image" ;;
      machine) echo "another virtual machine (was $a, now $b)" ;;
      qemu) echo "another QEMU (was $a, now $b)" ;;
      cpu) echo "another CPU (was $a, now $b)" ;;
      cpuflags) echo "other CPU flags:$(comm -3 <(tr ' ' '\n' <<<"$a" | LC_ALL=C sort) <(tr ' ' '\n' <<<"$b" | LC_ALL=C sort) | awk -F'\t' 'NF == 1 {printf " -%s", $1} NF == 2 {printf " +%s", $2}' | cut -c1-200)" ;;
      templates) echo "another RAM folder (was $a, now $b)" ;;
      *) echo "another format of the kept snapshot" ;;
    esac
    return
  done
}

# keep_snapshot KEPT BUNDLE VB: copy the RAM folder's snapshot to disk, complete or not at all
keep_snapshot() {
  local K=$1 P=$1.part need free
  need=$(du -s -B1M "$3/snap" | cut -f1); free=$(df -B1M --output=avail "$(dirname "$K")" | tail -1 | tr -d ' ')
  drop_kept "$K"; drop_kept "$P"
  [ "$free" -gt $((need + 1024)) ] || { echo "snapshot NOT kept on disk: it needs $need MiB and 1 GiB to spare, $free MiB are free: the next reboot needs a new snapshot and new baselines" >&2; return 1; }
  mkdir -p "$P/snap" && chmod 0700 "$P" \
    && (cd "$3/snap" && cp --sparse=always $SNAP_FILES SHA256SUMS "$P/snap/") \
    && (cd "$P/snap" && hash_all) \
    && { snap_key "$2" "$3"; echo "snapshot $(snap_id "$P/snap")"; } >"$P/KEY" \
    && chmod 0444 "$P/KEY" "$P/snap"/* && chmod 0555 "$P/snap" && mv "$P" "$K" && chmod 0555 "$K" \
    || { drop_kept "$P"; echo "snapshot NOT kept on disk (copy or hash failed): the next reboot needs a new snapshot and new baselines" >&2; return 1; }
  echo "snapshot $(snap_id "$K/snap") kept on disk: $K ($need MiB)"
}
drop_kept() { [ ! -d "$1" ] || { chmod -R u+w "$1"; rm -rf "$1"; }; }
# every file of SHA256SUMS in this folder, in parallel
hash_all() { xargs -d '\n' -P "$(nproc)" -n 1 sh -c 'printf "%s\n" "$1" | sha256sum --quiet -c -' filia-hash <SHA256SUMS; }

# restore_kept KEPT VB: the kept snapshot back into the RAM folder, every hash checked there
restore_kept() {
  rm -rf "$2/snap" "$2/snap.new"; mkdir -p "$2/snap.new"
  (cd "$1/snap" && cp --sparse=always $SNAP_FILES SHA256SUMS "$2/snap.new/") && (cd "$2/snap.new" && hash_all) \
    && [ "$(sed -n 's/^snapshot //p' "$1/KEY")" = "$(snap_id "$2/snap.new")" ] \
    || { rm -rf "$2/snap.new"; return 1; }
  chmod 0444 "$2/snap.new"/*; chmod 0755 "$2/snap.new"; mv "$2/snap.new" "$2/snap"
}

# what makes a run's items: a baseline made by other versions of these does not compare
items_version() { cat "$HERE/tools/android-analyze.sh" "$HERE/tools/android-items-guest.sh" "$HERE/tools/android-items.py" | sha256sum | cut -c1-16; }
# baselines_why ROOT SNAPID: nothing if the baselines of this snapshot are complete and current
baselines_why() {
  local I=$1/$2/INFO
  [ -d "$1/$2" ] || { echo "none learned for snapshot $2"; return; }
  [ -f "$I" ] || { echo "the learning did not finish"; return; }
  [ "$(sed -n 's/^items //p' "$I")" = "$(items_version)" ] || echo "learned by another version of FILia's phone analysis"
}
