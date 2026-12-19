# The parser jail (prototype), sourced by vmlib.sh and by the report scripts
# (trace-report.sh, scratch-report.sh, net-report.sh). Needs VMDIR or HERE
# (this folder).
#
# Threat: every file a run leaves behind was written by a hostile guest (the
# sample VM's consoles and disks) or by a sink that a sample may have taken
# over (section 7 of docs/ANALYSIS-HOST.md). A host program that parses it
# (tcpdump, debugfs, tar, Python, awk programs) is attack surface on the host,
# with the caller's rights. So every such parser runs here: new user, mount,
# pid, ipc, uts, cgroup and network namespaces (--unshare-all), no
# capabilities, no_new_privs, a new session, killed with its parent, FILia's
# seccomp filter (seccomp-deny.py), /usr read-only, an empty /tmp, and only
# the files bound by the caller (inputs read-only, each output file on its
# own: never a folder the host later trusts).
#
# parse_jail BINDS... -- CMD...: CMD in the jail. FILIA_IN_JAIL=1 is set
# inside, so a report script started here runs its tools directly (a second
# bubblewrap inside the jail is not possible: the filter denies namespaces).
# The filter is the same for every jail of a run: run-one.sh names the one it
# made (FILIA_DENY_BPF, the caller's own 0400 file in the run folder) and the
# six jails of a run reuse it instead of starting Python six times to write
# it again (review of 19 Dec 2026, P3; without the variable: as before).
parse_jail() {
  pj=$(mktemp -d)
  if [ -n "${FILIA_DENY_BPF:-}" ] && [ -f "$FILIA_DENY_BPF" ] && [ ! -L "$FILIA_DENY_BPF" ] && [ -O "$FILIA_DENY_BPF" ]; then
    cp "$FILIA_DENY_BPF" "$pj/deny.bpf"
  else
    python3 -I "${VMDIR:-$HERE}/seccomp-deny.py" "$pj/deny.bpf" >/dev/null
  fi
  # shellcheck disable=SC2068
  bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
    --setenv LC_ALL C --setenv PATH /usr/bin --setenv FILIA_IN_JAIL 1 \
    --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --symlink usr/bin /sbin --dev /dev --proc /proc --tmpfs /tmp --chdir / --seccomp 9 "$@" 9<"$pj/deny.bpf" && rc=0 || rc=$?
  # (&& || above: under set -e a failing bwrap must not skip the clean-up)
  rm -rf "$pj"; return $rc
}

# in_jail: true inside parse_jail (the report scripts then run their tools
# directly). The variable alone is not trusted: the process must also be under
# a seccomp filter with no_new_privs, as bubblewrap leaves it.
in_jail() {
  [ "${FILIA_IN_JAIL:-0}" = 1 ] && grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status \
    && grep -q '^Seccomp:[[:space:]]*2' /proc/self/status
}

# jailed_report NAME FAILITEM ITEMS-OUT BINDS... -- CMD...: a report script
# re-run in the parser jail with its items file bound as /out. What it prints
# is escaped once more on the host (cat -v leaves the ASCII it already
# escaped unchanged). A report that fails in the jail is never silent: its
# FAILITEM ("trace-incomplete", "scratch-unreadable", "net-unreadable":
# items no baseline removes) is added with the exit code.
jailed_report() {
  jr_name=$1; jr_fail=$2; jr_out=$3; shift 3
  jr_t=$(mktemp -d); : >"$jr_t/items"
  { parse_jail --bind "$jr_t/items" /out "$@" && echo 0 >"$jr_t/rc" || echo $? >"$jr_t/rc"; } | cat -v
  jr_rc=$(tr -cd 0-9 <"$jr_t/rc")
  cat "$jr_t/items" >"$jr_out"
  if [ "${jr_rc:-1}" != 0 ]; then
    echo "  REPORT: $jr_name failed in the parser jail (exit ${jr_rc:-?}): not inspected"
    echo "$jr_fail report-rc-${jr_rc:-x}" >>"$jr_out"
  fi
  rm -rf "$jr_t"
  return 0
}
