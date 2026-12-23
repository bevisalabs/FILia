#!/bin/sh
# Checks an analysis host for the FILia VM sandbox (docs/ANALYSIS-HOST.md).
# Prints one line per check: OK, WARN (works, weaker) or FAIL (fix first).
# Runs as a normal user; reads only /proc, /sys and PATH.
#   host-check.sh [--android]
# --android adds the Android guest's checks (x86-64-v3, QEMU's virtio-gpu-pci, qemu-img, the RAM
# folder FILIA_ANDROID_VB, default /run/filia-vb, RAM, subordinate ids); they also run on their
# own when an Android sub-bundle is installed (${XDG_DATA_HOME:-~/.local/share}/filia/android/*).
# Output contract (filia sandbox check parses it): every check line starts with "OK    ",
# "WARN  " or "FAIL  "; exit status 1 on any FAIL, 0 otherwise.
ANDROID=0
case ${1:-} in
  --android) ANDROID=1 ;;
  '') for m in "${XDG_DATA_HOME:-$HOME/.local/share}"/filia/android/*/MANIFEST; do
        [ -f "$m" ] && ANDROID=1 && break; done ;;
  *) echo "usage: host-check.sh [--android]" >&2; exit 2 ;;
esac
fail=0
ok()   { printf 'OK    %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
bad()  { printf 'FAIL  %s\n' "$*"; fail=1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)" = Linux ] && ok "Linux $(uname -r)" || bad "not Linux: the sandbox is Linux-only"
[ "$(uname -m)" = x86_64 ] && ok "x86_64" || warn "$(uname -m): only x86_64 is tested"
# the kvm line of /etc/subgid (USER:<kvm gid>:1): the VM uids then hold group kvm themselves
# (vmlib.sh), so the caller needs no access to /dev/kvm (and is better not in group kvm)
kg=$(getent group kvm | cut -d: -f3)
kvmline=0; [ -n "$kg" ] && awk -F: -v u="$(id -un)" -v i="$(id -u)" -v g="$kg" '($1==u||$1==i) && $2==g {f=1} END {exit !f}' /etc/subgid 2>/dev/null && kvmline=1
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ok "/dev/kvm usable by this process"
elif [ -e /dev/kvm ] && [ $kvmline = 1 ] && [ "$(stat -c %G /dev/kvm)" = kvm ] && [ "$(stat -c %a /dev/kvm | cut -c2)" = 6 ]; then
  ok "/dev/kvm $(stat -c %a /dev/kvm) group kvm: only the VM uids open it (kvm line in /etc/subgid); $(id -un) cannot, as intended"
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
if [ -z "$extra" ]; then ok "user $(id -un): groups $(id -Gn)"
elif [ $kvmline = 1 ]; then
  # the VM processes drop them (vmlib.sh: --groups=kvm); FILia itself and its parsers still hold them
  warn "user $(id -un) is also in: $extra- the VMs do not inherit them (kvm line), but FILia itself runs with them; run it as a user without them"
else warn "user $(id -un) is also in: $extra- every QEMU inherits them; add the kvm line to /etc/subgid (setup-analysis-host.sh), or run FILia as a user in group kvm only"; fi
for t in qemu-system-x86_64 bwrap mkfs.ext4 sha256sum timeout tar python3 unshare setpriv newuidmap newgidmap tcpdump setfacl debugfs; do
  have "$t" && ok "$t: $(command -v "$t")" || bad "$t missing"
done
have qemu-system-x86_64 && ok "$(qemu-system-x86_64 --version | head -1)"
have bwrap && ok "bubblewrap $(bwrap --version | cut -d' ' -f2)"
v=$(mkfs.ext4 -V 2>&1 | head -1 | sed -n 's/^mke2fs \([0-9.]*\).*/\1/p')
[ -n "$v" ] && [ "$(printf '%s\n1.47.1\n' "$v" | sort -V | head -1)" = 1.47.1 ] && ok "e2fsprogs $v (can also bundle images)" || ok "e2fsprogs ${v:-?} (enough here; bundling an image needs >= 1.47.1)"
systemd-run --user --scope --quiet true 2>/dev/null && ok "systemd user scopes (memory, task and CPU caps per VM)" || warn "no systemd user scope: VMs run without memory/task/CPU caps (LIMITS=0)"
if [ $kvmline = 1 ]; then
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
if [ "$ANDROID" = 1 ]; then
  # the Android guest (android-spike/install-android.sh, own-qemu.sh)
  miss=""   # x86-64-v3, as android-spike/cpu-check.sh
  for f in avx avx2 bmi1 bmi2 f16c fma abm movbe xsave; do grep -qw "$f" /proc/cpuinfo || miss="$miss $f"; done
  [ -z "$miss" ] && ok "Android: x86-64-v3 CPU" \
    || bad "Android: this CPU is not x86-64-v3 (missing:$miss): Android guests need Intel Haswell+ or AMD Excavator/Zen+"
  if have qemu-system-x86_64 && qemu-system-x86_64 -device help 2>/dev/null | grep -q '"virtio-gpu-pci"'; then
    ok "Android: QEMU has virtio-gpu-pci"
  else bad "Android: QEMU has no virtio-gpu-pci device (Arch: qemu-hw-display-virtio-gpu-pci; Debian: qemu-system-common; Fedora: qemu-device-display-virtio-gpu-pci)"; fi
  have qemu-img && ok "Android: qemu-img: $(command -v qemu-img)" || bad "Android: qemu-img missing (per-run overlays)"
  R=${FILIA_ANDROID_VB:-/run/filia-vb}
  if [ ! -d "$R" ]; then
    bad "Android: no RAM folder $R (setup-analysis-host.sh --android mounts it at every boot)"
  else
    [ "$(stat -f -c %T "$R")" = tmpfs ] && ok "Android: RAM folder $R is a tmpfs" \
      || warn "Android: RAM folder $R is not a tmpfs: templates and snapshot are read from disk (slower restores)"
    [ "$(stat -c %u "$R")" = "$(id -u)" ] && ok "Android: RAM folder $R is $(id -un)'s" || bad "Android: RAM folder $R is not $(id -un)'s (owner $(stat -c %U "$R"))"
    m=$(stat -c %a "$R")
    [ $(( 0$m & 01 )) = 1 ] && ok "Android: RAM folder mode $m (the VM and helper uids can pass through)" \
      || bad "Android: RAM folder mode $m: the VM and helper uids must pass through it (0711)"
    [ $(( 0$m & 022 )) = 0 ] || bad "Android: RAM folder mode $m: writable by others"
    sz=$(df -k --output=size "$R" 2>/dev/null | tail -1 | tr -d ' ')
    [ "${sz:-0}" -ge 13631488 ] && ok "Android: RAM folder size $((sz / 1048576)) GiB" \
      || warn "Android: RAM folder size $(( ${sz:-0} / 1048576 )) GiB: the templates and the snapshot need about 14 GiB"
    # the folders above it: searchable by the VM uids (own-qemu.sh refuses otherwise)
    p=$R; while p=$(dirname "$p"); [ "$p" != / ]; do
      [ $(( 0$(stat -c %a "$p") & 01 )) = 1 ] || bad "Android: $p is not searchable by others (chmod o+x)"
    done
  fi
  tot=$(awk '/^MemTotal:/ { printf "%d", $2 / 1048576 + 0.5 }' /proc/meminfo)
  # RAM folder (14) + one Android VM (4 GiB guest + 0.75 slack + 1 helpers) + sink and one Linux VM (3.5) + host (4)
  [ "$tot" -ge 28 ] && ok "Android: RAM ${tot} GiB (>= 28: RAM folder 14 + one Android VM 5.75 + sink and a Linux VM 3.5 + host 4)" \
    || warn "Android: RAM ${tot} GiB < 28 (RAM folder 14 + one Android VM 5.75 + sink and a Linux VM 3.5 + host 4): fewer parallel runs"
  have setfacl && ok "Android: setfacl" || bad "Android: setfacl missing (acl)"
  r=$(awk -F: -v u="$(id -un)" -v i="$(id -u)" '$1==u||$1==i {print $3; exit}' /etc/subuid 2>/dev/null)
  [ "${r:-0}" -gt 65001 ] && ok "Android: subordinate uid range covers the slots (VM 40.., helpers 1040.., sinks 65000/65001)" \
    || bad "Android: subordinate uid range of $(id -un) has ${r:-no} ids: more than 65001 needed (setup-analysis-host.sh adds 65536)"
fi
exit $fail
