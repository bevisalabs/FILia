#!/bin/sh
# Lists what a run wrote anywhere in its VM (prototype): every write lands on
# the scratch disk as the overlay's upper layer (init mounts / read-only
# with upper = scratch:/upper), so the upper tree is exactly the run's
# changes: new and changed files, new links, and whiteouts (deletions).
#   scratch-report.sh SCRATCH.ext4 ITEMS-OUT
# The host kernel never mounts the disk: debugfs (e2fsprogs, user space,
# read-only "catastrophic" mode) reads it inside bubblewrap with FILia's
# seccomp filter. Prints the findings and writes one item per line to
# ITEMS-OUT ("fs-write PATH", "fs-delete PATH", "fs-link PATH -> TARGET",
# "fs-canary PATH", "fs-home PATH", "fs-tmp PATH") for the baseline.
set -eu
IMG=$1; OUT=$2; HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
python3 -I "$HERE/seccomp-deny.py" "$T/deny.bpf" >/dev/null
# the walk, inside the jail: breadth first, one "ls -p" per directory;
# -p prints /inode/mode/uid/gid/name/size/ per entry
cat >"$T/walk.sh" <<'WALK'
d() { debugfs -c -R "$1" /s.ext4 2>/dev/null; }
q=/upper
while [ -n "$q" ]; do
  dir=${q%%
*}; case $q in *"
"*) q=${q#*
} ;; *) q="" ;; esac
  d "ls -p \"$dir\"" | while IFS=/ read -r _ ino mode uid gid name size _; do
    case $name in ""|.|..) continue ;; esac
    mode=${mode#0}; mode=${mode#0}
    p=$dir/$name
    printf 'E\t%s\t%s\t%s\t%s\n' "$mode" "$uid" "$size" "$p"
    # file type from the octal mode: 4xxxx directory (also 41777 with the
    # sticky bit), 12xxxx symlink, 2xxxx character device (whiteout if 0:0)
    case $mode in
      4????) echo "$p" >>/tmp/dirs ;;
      12????) printf 'L\t%s\t%s\n' "$p" "$(d "stat \"$p\"" | sed -n 's/^Fast link dest: "\(.*\)"$/\1/p' | head -1)" ;;
    esac
  done
  if [ -s /tmp/dirs ]; then q=$(printf '%s\n%s' "$q" "$(cat /tmp/dirs)" | sed '/^$/d'); : >/tmp/dirs; fi
  # opaque directories: replaced as a whole (everything below the lower one is gone)
  d "ea_get \"$dir\" trusted.overlay.opaque" | grep -q '^y' && printf 'O\t%s\n' "$dir"
done
WALK
bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
  --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --symlink usr/bin /sbin --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$IMG" /s.ext4 --ro-bind "$T/walk.sh" /walk.sh --seccomp 9 \
  -- /bin/sh /walk.sh 9<"$T/deny.bpf" >"$T/raw" 2>/dev/null || true

# classify (paths relative to /, without the /upper prefix)
: >"$OUT"
awk -F'\t' '
  function rel(p) {          # relative to /, numbers and random names normalised (as trace-report.sh)
    sub(/^\/upper\/?/, "", p)
    gsub(/[A-Za-z0-9_]*[0-9][A-Za-z0-9_]*/, "#", p)
    return p
  }
  $1 == "E" {
    p = rel($5); mode = $2
    if (p ~ /^sandbox\/out(\/|$)/ || p == "sandbox" || p == "sandbox/in" || p ~ /^sandbox\/in\/input\./) next
    if (p == "etc" || p == "etc/resolv.conf" || p == "etc/hosts") next            # init
    if (mode ~ /^4[0-7][0-7][0-7][0-7]$/) next                                     # directories: their entries tell
    if (mode ~ /^2[0-7][0-7][0-7][0-7]$/ && $4 == "0") { print "fs-delete " p; next }   # whiteout 0:0
    if (p ~ /^home\/sandbox\/(\.bashrc|\.profile|\.ssh\/|\.config\/autostart\/|\.local\/bin\/|Desktop\/|AppData\/)/) { print "fs-canary " p; next }
    if (p ~ /^home\/sandbox\//) { print "fs-home " p; next }
    if (p ~ /^tmp\//) { print "fs-tmp " p; next }
    print "fs-write " p
  }
  $1 == "L" { p = rel($2); if (p !~ /^sandbox\/out\//) print "fs-link " p " -> " $3 }
  $1 == "O" { p = rel($2); if (p != "" && p !~ /^sandbox\/out/) print "fs-opaque " p }
' "$T/raw" | sort -u >"$OUT"
n_out=$(awk -F'\t' '$1 == "E" && $5 ~ /^\/upper\/sandbox\/out\// && $2 !~ /^4[0-7][0-7][0-7][0-7]$/' "$T/raw" | wc -l)
echo "extraction folder: $n_out entries"
if [ -s "$OUT" ]; then cat -v "$OUT" | sed 's/^/  /'; else echo "  nothing written outside the extraction folder"; fi
