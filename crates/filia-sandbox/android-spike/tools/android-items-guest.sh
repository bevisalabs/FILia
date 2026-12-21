# FILia: the in-guest items of one Android run (android-run.sh sends this through the console
# after the analysis, with N=<sample name> in front). Everything since the marker that
# android-run.sh set before the sample arrived (/data/local/tmp/filia-mark, -t0, -ps0):
#   proc NAME        a process name that was not running before (digits as N)
#   file PATH        a file written under /data (digits as N, long hex as H), FILia's own and the
#                    delivered sample excluded
#   crash NAME       a native crash in the crash buffer
#   tombstone new    a new tombstone
#   avc PERM SCONTEXT TCONTEXT TCLASS   an SELinux denial
# One item per line; android-items.py normalises and checks them (they come from the guest).
T=/data/local/tmp
ps -A -o NAME 2>/dev/null | sed -E 's/[0-9]+/N/g' | sort -u > $T/filia-ps1
comm -13 $T/filia-ps0 $T/filia-ps1 | sed 's/^/proc /'
find /data -xdev -newer $T/filia-mark -type f 2>/dev/null | grep -vE "^$T/filia-|/$N\$" \
  | sed -E 's/[0-9a-f]{16,}/H/g; s/[0-9]+/N/g' | sort -u | sed 's/^/file /'
logcat -d -b crash 2>/dev/null | grep -oE '>>> [^ ]+ <<<' | awk '{print "crash", $2}' | sort -u
[ -n "$(find /data/tombstones -newer $T/filia-mark -name 'tombstone_[0-9]*' ! -name '*.pb' 2>/dev/null)" ] && echo "tombstone new"
logcat -d -b all -T "$(cat $T/filia-t0).000" 2>/dev/null \
  | sed -nE 's/.*avc: +denied +\{ ([^}]+) \}.*scontext=([^ ]+) tcontext=([^ ]+) tclass=([^ ]+).*/avc \1 \2 \3 \4/p' | sort -u
true
