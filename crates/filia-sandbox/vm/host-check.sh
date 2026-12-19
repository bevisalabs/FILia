#!/bin/sh
# Checks an analysis host for the FILia VM sandbox (docs/ANALYSIS-HOST.md).
# Prints one line per check: OK, WARN (works, weaker) or FAIL (fix first).
# Runs as a normal user; reads only /proc, /sys and PATH.
fail=0
ok()   { printf 'OK    %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
bad()  { printf 'FAIL  %s\n' "$*"; fail=1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)" = Linux ] && ok "Linux $(uname -r)" || bad "not Linux: the sandbox is Linux-only"
[ "$(uname -m)" = x86_64 ] && ok "x86_64" || warn "$(uname -m): only x86_64 is tested"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ok "/dev/kvm usable by this process"
elif [ -e /dev/kvm ] && id -Gn | tr ' ' '\n' | grep -qx kvm; then bad "/dev/kvm not usable although in group kvm"
elif [ -e /dev/kvm ] && getent group kvm | cut -d: -f4 | tr ',' '\n' | grep -qx "$(id -un)"; then bad "/dev/kvm: $(id -un) was added to group kvm, but this session started before: log in anew"
else bad "/dev/kvm missing or not usable (firmware VT-x/AMD-V, kvm module, group kvm)"; fi
case $(stat -c %a /dev/kvm 2>/dev/null) in 666) warn "/dev/kvm is world-writable (0666): restrict to group kvm";; esac
grep -qwE 'vmx|svm' /proc/cpuinfo && ok "CPU virtualization extensions" || bad "no vmx/svm in /proc/cpuinfo"
if grep -qw hypervisor /proc/cpuinfo; then
  warn "this host is itself a VM (nested KVM): fine for functional tests, not for timings or live malware"
else ok "bare metal"; fi
for m in kvm_intel kvm_amd; do
  f=/sys/module/$m/parameters/nested
  [ -r "$f" ] && case $(cat "$f") in Y|1) warn "$m nested=on: guests could start their own VMs (set $m.nested=0)";; *) ok "$m nested=off";; esac
done
extra=$(id -Gn | tr ' ' '\n' | grep -vxE "$(id -gn)|kvm" | tr '\n' ' ')
[ -z "$extra" ] && ok "user $(id -un): groups $(id -Gn)" || warn "user $(id -un) is also in: $extra- every QEMU inherits them; run FILia as a user in group kvm only"
for t in qemu-system-x86_64 bwrap mkfs.ext4 sha256sum timeout tar python3 unshare setpriv newuidmap newgidmap tcpdump setfacl debugfs; do
  have "$t" && ok "$t: $(command -v "$t")" || bad "$t missing"
done
have qemu-system-x86_64 && ok "$(qemu-system-x86_64 --version | head -1)"
have bwrap && ok "bubblewrap $(bwrap --version | cut -d' ' -f2)"
v=$(mkfs.ext4 -V 2>&1 | head -1 | sed -n 's/^mke2fs \([0-9.]*\).*/\1/p')
[ -n "$v" ] && [ "$(printf '%s\n1.47.1\n' "$v" | sort -V | head -1)" = 1.47.1 ] && ok "e2fsprogs $v (can also bundle images)" || ok "e2fsprogs ${v:-?} (enough here; bundling an image needs >= 1.47.1)"
systemd-run --user --scope --quiet true 2>/dev/null && ok "systemd user scopes (memory, task and CPU caps per VM)" || warn "no systemd user scope: VMs run without memory/task/CPU caps (LIMITS=0)"
kg=$(getent group kvm | cut -d: -f3)
if [ -n "$kg" ] && awk -F: -v u="$(id -un)" -v i="$(id -u)" -v g="$kg" '($1==u||$1==i) && $2==g {f=1} END {exit !f}' /etc/subgid 2>/dev/null; then
  ok "/etc/subgid maps group kvm ($kg): VM processes hold only kvm, none of the caller's groups"
elif [ "$(stat -c %a /dev/kvm 2>/dev/null | cut -c3)" = 6 ]; then
  ok "/etc/subgid has no kvm line, but /dev/kvm is open to all: VM processes hold no group at all (vmlib.sh)"
else
  warn "/etc/subgid has no line $(id -un):$kg:1: VM processes keep the caller's groups (setup-analysis-host.sh adds it)"
fi
sh "$(dirname "$0")/jail-selftest.sh" 2>&1 | sed 's/^\(OK\|FAIL\) */\1  /' | grep -q '^OK' \
  && ok "seccomp filter and jail (jail-selftest.sh)" || bad "jail-selftest.sh failed: run it for the details"
t=$(stat -f -c %T "${TMPDIR:-/tmp}" 2>/dev/null)
[ "$t" = tmpfs ] && warn "TMPDIR (${TMPDIR:-/tmp}) is a tmpfs: the runs' disks are held in RAM and count against the VM's memory cap; set TMPDIR to a real disk (NVMe)" || ok "TMPDIR on ${t:-?}"
for f in /etc/subuid /etc/subgid; do
  r=$(awk -F: -v u="$(id -un)" -v i="$(id -u)" '$1==u||$1==i {print $2":"$3; exit}' "$f" 2>/dev/null)
  [ -n "$r" ] && ok "$f: $r (one host uid per VM)" || warn "no $f range for $(id -un): VMs share the host uid (setup-analysis-host.sh adds one)"
done
bwrap --unshare-all --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 /usr/bin/true 2>/dev/null \
  && ok "unprivileged user namespaces work (bubblewrap)" || bad "bubblewrap cannot create namespaces (kernel.unprivileged_userns_clone, AppArmor userns restriction)"
smt=$(cat /sys/devices/system/cpu/smt/control 2>/dev/null)
case $smt in on) warn "SMT on: turn off for untrusted guests (nosmt)";; off|forceoff) ok "SMT $smt";; *) warn "SMT control: ${smt:-unknown}";; esac
ksm=$(cat /sys/kernel/mm/ksm/run 2>/dev/null)
[ "$ksm" = 1 ] && warn "KSM on: turn off (memory dedup side channels)" || ok "KSM off"
[ -z "$(swapon --noheadings 2>/dev/null)" ] && ok "no swap" || warn "swap on: guest memory may reach disk"
for f in /sys/devices/system/cpu/vulnerabilities/*; do
  case $(cat "$f") in Vulnerable*) warn "CPU $(basename "$f"): $(cat "$f")";; esac
done
lsmod 2>/dev/null | grep -q '^vhost_net' && warn "vhost_net loaded: not used by FILia, blacklist it" || ok "vhost_net not loaded"
lsmod 2>/dev/null | grep -q '^vhost_vsock' && warn "vhost_vsock loaded: not used by FILia, blacklist it" || ok "vhost_vsock not loaded"
[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ] && warn "ip_forward=1 (Docker sets it): a dedicated host should not route" || ok "ip_forward=0"
exit $fail
