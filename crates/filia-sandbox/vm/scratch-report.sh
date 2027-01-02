#!/bin/sh
# Lists what a run wrote anywhere in its VM (prototype): every write lands on
# the scratch disk as the overlay's upper layer (init mounts / read-only
# with upper = scratch:/upper), so the upper tree is exactly the run's
# changes: new and changed files, new links, and whiteouts (deletions).
#   scratch-report.sh SCRATCH.ext4 ITEMS-OUT [TYPE]
# The host kernel never mounts the disk: debugfs (e2fsprogs, user space,
# read-only "catastrophic" mode) reads it in the parser jail (jail.sh), and so
# does the classification below (its awk parses names the guest chose): the
# whole report re-runs itself there. Prints the findings and writes one item per line to
# ITEMS-OUT ("fs-write PATH", "fs-delete PATH", "fs-link PATH -> TARGET",
# "fs-canary PATH", "fs-home PATH", "fs-tmp PATH") for the baseline.
set -eu
export LC_ALL=C
IMG=$1; OUT=$2; TYPE=${3:-}; HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/jail.sh"
if ! in_jail; then
  jailed_report scratch-report.sh scratch-unreadable "$OUT" --ro-bind "$HERE/scratch-report.sh" /report.sh \
    --ro-bind "$HERE/jail.sh" /jail.sh --ro-bind "$IMG" /s.ext4 -- /bin/sh /report.sh /s.ext4 /out "$TYPE"
  exit 0
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# the walk, inside the jail: breadth first, one "ls -p" per directory;
# -p prints /inode/mode/uid/gid/name/size/ per entry
cat >"$T/walk.sh" <<'WALK'
d() { debugfs -c -R "$1" /s.ext4 2>/dev/null; }
: >/tmp/q; echo /upper >/tmp/q
# breadth first over a queue file; one "ls -p" per directory. A valid entry
# line is "/ino/mode/uid/gid/name/size/": exactly 7 slashes (names cannot
# contain "/"). A name with a newline breaks into lines that are not: the
# directory is then reported (X) and not trusted; a name with control
# characters, quotes or backslashes is reported and never walked into.
while [ -s /tmp/q ]; do
  dir=$(head -n 1 /tmp/q); sed -i 1d /tmp/q
  d "ls -p \"$dir\"" | awk -v dir="$dir" '
    /^[[:space:]]*$/ { next }                       # debugfs ends with an empty line
    { n = gsub(/\//, "/") }
    n != 7 || $0 !~ /^\/.*\/$/ { odd = 1; next }
    { split($0, f, "/"); ino = f[2]; mode = f[3]; uid = f[4]; gid = f[5]; name = f[6]; size = f[7]
      if (name == "." || name == "..") next
      if (ino !~ /^[0-9]+$/ || uid !~ /^[0-9]+$/ || size !~ /^[0-9]*$/) { odd = 1; next }
      sub(/^0+/, "", mode)
      p = dir "/" name
      if (name ~ /[^[:print:]]|["\\]/) { print "X\t" p; next }
      print "E\t" mode "\t" uid "\t" size "\t" p
      if (mode ~ /^4[0-7][0-7][0-7][0-7]$/) print p >> "/tmp/q"
      if (mode ~ /^12[0-7][0-7][0-7][0-7]$/) print "L?\t" p }
    END { if (odd) print "X\t" dir }'
  # opaque directories: replaced as a whole (everything below the lower one is gone)
  d "ea_get \"$dir\" trusted.overlay.opaque" | grep -q '^y' && printf 'O\t%s\n' "$dir"
done >/tmp/raw0
# symlink targets (fast links in the inode; longer ones: "slow link")
while IFS= read -r line; do
  case $line in
    "L?	"*) p=${line#L?	}
            t=$(d "stat \"$p\"" | sed -n 's/^Fast link dest: "\(.*\)"$/\1/p' | head -1)
            printf 'L\t%s\t%s\n' "$p" "${t:-(slow link)}" ;;
    *) printf '%s\n' "$line" ;;
  esac
done </tmp/raw0
exit 0
WALK
# (the walk reads /s.ext4: the jail binds the disk there)
RC=0
timeout -s KILL 120 /bin/sh "$T/walk.sh" >"$T/raw" 2>/dev/null || RC=$?

# classify (paths relative to /, without the /upper prefix)
: >"$OUT"
awk -F'\t' -v type="$TYPE" '
  # The patterns below as strings, without intervals ("{6}", "{8,}"): POSIX awk before 2024
  # need not know them, and mawk (the default awk of Debian) gets them wrong: "[0-9a-f]{8,}" in
  # gsub hid single letters ("Downloads" came out as "Downloa#hexs"). rep(s, n): s n times.
  function rep(s, n,   r) { r = ""; while (n-- > 0) r = r s; return r }
  function patterns() {
    R_AN6 = rep("[A-Za-z0-9]", 6); R_AN6P = R_AN6 "[A-Za-z0-9]*"
    R_B64U8 = rep("[A-Za-z0-9_-]", 8)
    R_GWEN = "/xdg-run/gwenview" rep("[A-Za-z]", 5) "[A-Za-z]?"
    R_HEX8P = rep("[0-9a-f]", 8) "[0-9a-f]*"
    R_UUID = rep("[0-9a-fA-F]", 8) "-" rep("[0-9a-fA-F]", 4) "-" rep("[0-9a-fA-F]", 4) "-" rep("[0-9a-fA-F]", 4) "-" rep("[0-9a-fA-F]", 12)
    R_DIG4P = rep("[0-9]", 4) "[0-9]*"
  }
  BEGIN { patterns() }
  # Names that programs of the image make up at random, each by its own fixed pattern and only in
  # the folder where that program puts it (the same function in trace-report.sh and
  # scratch-report.sh; a test compares them). First, before the rules for numbers and hex cut a
  # random name into pieces. What stays visible: the folder, the fixed part and the extension.
  function made_up(p) {
    # mktemp in open-one: the link the viewers get; Chromium: "download" of what it cannot show
    gsub("filia-open\\." R_AN6, "filia-open.X", p)
    gsub("org\\.chromium\\.Chromium\\." R_AN6, "org.chromium.Chromium.X", p)
    # Firefox: eight characters of base64url, the extension of the file, ".part" while it loads
    if (p ~ "^/?home/sandbox/Downloads/" R_B64U8 "\\.[a-z0-9]+(\\.part)?$")
      sub("/" R_B64U8 "\\.", "/X.", p)
    # KDE: the local socket of a program for its helper processes
    gsub(R_GWEN, "/xdg-run/gwenviewX", p)
    # the number of an open file (GLib and KDE save through /proc/self/fd/N); 0 to 2 are fixed
    gsub(/\/proc\/self\/fd\/([3-9]|[0-9][0-9]+)/, "/proc/self/fd/#", p)
    return p
  }
  function rel(p) {          # relative to /, known variable parts normalised (as trace-report.sh)
    sub(/^\/upper\/?/, "", p)
    if (p ~ /^home\/sandbox\/(\.bashrc|\.profile|\.ssh|\.config\/autostart)/) return p   # never in canaries
    p = made_up(p)
    gsub(/\/proc\/[0-9]+\//, "/proc/#/", p)
    gsub("\\." R_AN6 "(\\.|/|$)", ".XXXXXX&", p); gsub("\\.XXXXXX\\." R_AN6, ".XXXXXX", p)
    gsub(R_UUID, "#uuid", p)
    own = (p ~ /^tmp\// || p ~ /^home\/sandbox\/\.(cache|local\/share)\//)      # random names
    if (own) gsub("[-._]" R_AN6P, "-X", p)
    gsub(R_HEX8P, "#hex", p)
    gsub("(^|[^0-9])" R_DIG4P, "&#", p); gsub(R_DIG4P "#", "#", p)
    if (own) {
      gsub(/[a-z]+[A-Z][A-Za-z]*[a-z][A-Za-z]*/, "X", p)
    }
    return p
  }
  function oct(m,   i, v) { v = 0; for (i = 1; i <= length(m); i++) v = v * 8 + substr(m, i, 1); return v }
  $1 == "X" { x = $2; sub(/^\/upper\/?/, "", x); print "fs-odd-name " x; next }
  $1 == "E" {
    raw = $5; sub(/^\/upper\/?/, "", raw); p = rel($5); mode = $2
    if (type != "" && raw == "sandbox/in/input." type) seen = 1
    if (raw ~ /^sandbox\/out(\/|$)/ || raw == "sandbox" || raw == "sandbox/in" || raw ~ /^sandbox\/in\/input\./) next
    if (raw == "etc" || raw == "etc/resolv.conf" || raw == "etc/hosts") next            # init
    if (mode ~ /^4[0-7][0-7][0-7][0-7]$/) next                                          # directories: their entries tell
    if (mode ~ /^2[0-7][0-7][0-7][0-7]$/ && $4 == "0") { print "fs-delete " p; next }   # whiteout 0:0
    m = oct(mode)
    if (int(m / 2048) % 2 || int(m / 1024) % 2) print "fs-setid " p                     # 04000 / 02000
    if ($3 == "0") print "fs-root-owned " p
    if (raw ~ /^home\/sandbox\/(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.ssh\/|\.gnupg\/|\.config\/(autostart|systemd|environment\.d)\/|\.local\/bin\/|\.local\/share\/applications\/|\.config\/mimeapps\.list|Desktop\/|AppData\/)/) { print "fs-canary " p; next }
    if (raw ~ /^home\/sandbox\//) { print "fs-home " p; next }
    if (raw ~ /^tmp\//) { print "fs-tmp " p; next }
    print "fs-write " p
  }
  $1 == "L" { p = rel($2); t = made_up($3); if ($2 ~ /\/SingletonLock$/) sub(/-[0-9]+$/, "-#", t); gsub(R_DIG4P, "#", t); gsub(/\+[0-9]+/, "+#", t); if ($2 !~ /^\/upper\/sandbox\/out\//) print "fs-link " p " -> " t }
  $1 == "O" { p = rel($2); if (p != "" && p !~ /^sandbox\/out/) print "fs-opaque " p }
  END { if (type != "" && !seen) print "scratch-unreadable no-control-file" }
' "$T/raw" >"$T/items"
# (not piped into sort: a failing awk, e.g. none in the jail where it is a link through /etc, must
# end this report as unreadable, never as "nothing written")
sort -u "$T/items" >"$OUT"
[ "$RC" = 0 ] || echo "scratch-unreadable walk-rc-$RC" >>"$OUT"
n_out=$(awk -F'\t' '$1 == "E" && $5 ~ /^\/upper\/sandbox\/out\// && $2 !~ /^4[0-7][0-7][0-7][0-7]$/' "$T/raw" | wc -l)
echo "extraction folder: $n_out entries"
if [ -s "$OUT" ]; then cat -v "$OUT" | sed 's/^/  /'; else echo "  nothing written outside the extraction folder"; fi
