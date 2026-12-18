#!/bin/sh
# Prepares a Linux host for the FILia VM sandbox (prototype).
#
#   setup-analysis-host.sh [--apply] [--role analysis|bundle|both]
#                          [--user NAME] [--firewall MGMT_IFACE]
#
# Without --apply it only shows what it would install or change (dry run).
# With --apply it must run as root. It is idempotent: run it again after
# updates; it changes only what differs. Every step is a section below:
#
#   A. packages            (per role and distribution)
#   B. FILia's user        (group kvm only, subordinate uid/gid range)
#   C. /dev/kvm            (group kvm, mode 0660)
#   D. kernel modules      (no nested virtualization, no vhost)
#   E. memory              (KSM off; swap is reported, not changed)
#   F. kernel settings     (sysctl: no routing, host hardening, user namespaces)
#   G. CPU                 (SMT and mitigations: reported, boot loader is yours)
#   H. firewall            (only with --firewall: drop outbound, keep MGMT_IFACE)
#   I. container engine    (analysis role: Docker must not keep routing on)
#
# Roles: "analysis" runs VMs offline; "bundle" builds image bundles online;
# "both" for a development machine. Docs: docs/ANALYSIS-HOST.md.
set -eu

APPLY=0; ROLE=analysis; FUSER=filia; MGMT=""
while [ $# -gt 0 ]; do
  case $1 in
    --apply) APPLY=1 ;;
    --role) ROLE=$2; shift ;;
    --user) FUSER=$2; shift ;;
    --firewall) MGMT=$2; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
case $ROLE in analysis|bundle|both) ;; *) echo "--role: analysis, bundle or both" >&2; exit 2 ;; esac
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || { echo "--apply needs root" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { echo "the FILia sandbox is Linux-only" >&2; exit 2; }

[ -z "$MGMT" ] || [ "$ROLE" = analysis ] || { echo "--firewall only with --role analysis: it cuts the internet access the bundle role needs" >&2; exit 2; }
ANALYSIS=0; BUNDLE=0
[ "$ROLE" = bundle ] || ANALYSIS=1
[ "$ROLE" = analysis ] || BUNDLE=1

section() { printf '\n== %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
# do_ CMD...: run it with --apply, otherwise show it
do_() { if [ "$APPLY" = 1 ]; then echo "+ $*"; "$@"; else echo "would run: $*"; fi; }
# put FILE CONTENT: write a config file if it differs
put() {
  if [ -f "$1" ] && [ "$(cat "$1")" = "$2" ]; then echo "ok: $1"; return 1; fi
  if [ "$APPLY" = 1 ]; then echo "+ write $1"; mkdir -p "$(dirname "$1")"; printf '%s\n' "$2" >"$1"
  else echo "would write $1:"; printf '%s\n' "$2" | sed 's/^/    /'; fi
  return 0
}

. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
  *" arch "*) DISTRO=arch ;;
  *" debian "*|*" ubuntu "*) DISTRO=debian ;;
  *" fedora "*|*" rhel "*) DISTRO=fedora ;;
  *) DISTRO=unknown ;;
esac

# ---------------------------------------------------------------------------
section "A. Packages (role: $ROLE, distribution: $DISTRO)"
# Analysis host (offline at run time):
#   QEMU            the VMM (only qemu-system-x86_64 and its firmware are used)
#   bubblewrap      the jail around each QEMU (namespaces, no capabilities, seccomp)
#   e2fsprogs       mkfs.ext4 for the empty scratch disk of each run
#   python3         generates the extra seccomp filter (seccomp-deny.py)
#   util-linux      unshare, setpriv (one host uid per VM)
#   newuidmap       maps the subordinate uid range (shadow / uidmap)
#   systemd         user scopes with memory, task and CPU limits per VM
#   tcpdump         reads the packet captures of network runs (jailed)
#   acl             setfacl: a run's files and sockets for exactly its VM uid
# Bundle host (online, once per image):
#   docker+buildx or podman   only as the build tool for the guest image
#   e2fsprogs >= 1.47.1       mkfs.ext4 -d reads the image's tar
case $DISTRO in
  arch)   A="qemu-base bubblewrap e2fsprogs python util-linux shadow systemd tcpdump acl"; B="docker docker-buildx e2fsprogs"
          INSTALL="pacman -S --needed --noconfirm" ;;
  debian) A="qemu-system-x86 bubblewrap e2fsprogs python3 util-linux uidmap systemd tcpdump acl"; B="docker.io docker-buildx e2fsprogs"
          INSTALL="apt-get install -y --no-install-recommends" ;;
  fedora) A="qemu-system-x86-core bubblewrap e2fsprogs python3 util-linux shadow-utils systemd tcpdump acl"; B="podman e2fsprogs"
          INSTALL="dnf install -y" ;;
  *) A=""; B=""; INSTALL="" ;;
esac
PKGS=""
[ "$ANALYSIS" = 1 ] && PKGS="$A"
[ "$BUNDLE" = 1 ] && PKGS="$PKGS $B"
if [ -n "$INSTALL" ]; then
  # shellcheck disable=SC2086
  do_ $INSTALL $PKGS
else
  echo "unknown distribution: install by hand: QEMU (x86_64 system), bubblewrap, e2fsprogs, python3, util-linux, newuidmap/newgidmap, systemd, tcpdump; for bundling docker+buildx or podman"
fi
if [ "$BUNDLE" = 1 ] && have mkfs.ext4; then
  v=$(mkfs.ext4 -V 2>&1 | sed -n '1s/^mke2fs \([0-9.]*\).*/\1/p')
  [ "$(printf '%s\n1.47.1\n' "$v" | sort -V | head -1)" = 1.47.1 ] \
    && echo "ok: e2fsprogs $v" \
    || echo "WARNING: e2fsprogs $v < 1.47.1: bundle on a newer distribution (Debian 13, Ubuntu 25.04+, Fedora 41+, Arch)"
fi

if [ "$ANALYSIS" = 1 ]; then
# ---------------------------------------------------------------------------
section "B. FILia's user '$FUSER' (group kvm only, subordinate ids)"
# Every QEMU inherits the user's groups: no docker, no wheel/sudo. The
# subordinate range gives every VM a host uid of its own (run-one.sh UIDSLOT).
getent group kvm >/dev/null || do_ groupadd --system kvm
if id "$FUSER" >/dev/null 2>&1; then
  extra=$(id -Gn "$FUSER" | tr ' ' '\n' | grep -vxE "$(id -gn "$FUSER")|kvm" | tr '\n' ' ' || true)
  id -Gn "$FUSER" | tr ' ' '\n' | grep -qx kvm || do_ usermod -aG kvm "$FUSER"
  [ -z "$extra" ] && echo "ok: $FUSER groups: $(id -Gn "$FUSER")" \
    || echo "WARNING: $FUSER is also in: $extra- remove them (gpasswd -d $FUSER GROUP) or use a user of its own"
else
  do_ useradd --create-home --groups kvm --shell /bin/sh "$FUSER"
fi
for f in /etc/subuid /etc/subgid; do
  if grep -qE "^$FUSER:" "$f" 2>/dev/null; then echo "ok: $f: $(grep -E "^$FUSER:" "$f")"
  else
    # the first free 65536 range at or above 200000
    start=$(awk -F: 'BEGIN{m=200000} {e=$2+$3; if (e>m) m=e} END{print m}' "$f" 2>/dev/null || echo 200000)
    [ "$f" = /etc/subuid ] && do_ usermod --add-subuids "$start-$((start + 65535))" "$FUSER" \
                           || do_ usermod --add-subgids "$start-$((start + 65535))" "$FUSER"
  fi
done
# the kvm group as a subordinate gid of its own: the VM processes then hold
# kvm and nothing else (no shared group between VMs, review A2)
kg=$(getent group kvm | cut -d: -f3)
if grep -qE "^$FUSER:$kg:1$" /etc/subgid 2>/dev/null; then echo "ok: /etc/subgid: $FUSER:$kg:1"
else do_ usermod --add-subgids "$kg-$kg" "$FUSER"; fi

# ---------------------------------------------------------------------------
section "C. /dev/kvm: group kvm, mode 0660"
# Some distributions (Arch among them) ship /dev/kvm as 0666: every local
# user could start VMs.
if put /etc/udev/rules.d/65-kvm.rules 'KERNEL=="kvm", GROUP="kvm", MODE="0660", OPTIONS+="static_node=kvm"'; then
  do_ udevadm control --reload
  do_ udevadm trigger --name-match=kvm
fi
[ -e /dev/kvm ] && echo "now: $(stat -c '%A %U:%G' /dev/kvm)" || echo "WARNING: no /dev/kvm: enable VT-x/AMD-V in the firmware, load kvm_intel or kvm_amd"

# ---------------------------------------------------------------------------
section "D. Kernel modules: no nested virtualization, no vhost"
# FILia hides VT-x from its guests too (-cpu host,vmx=off,svm=off); this
# closes the nested code paths of KVM, where many escapes were found.
# vhost moves virtio data paths into the host kernel; FILia uses none.
if grep -qw vmx /proc/cpuinfo; then KM=kvm_intel; else KM=kvm_amd; fi
put /etc/modprobe.d/filia-kvm.conf "options $KM nested=0" \
  && echo "takes effect after: modprobe -r $KM && modprobe $KM (no VM running) or a reboot"
put /etc/modprobe.d/filia-vhost.conf "$(printf 'blacklist vhost_net\nblacklist vhost_vsock\ninstall vhost_net /bin/false\ninstall vhost_vsock /bin/false')" || true
for m in vhost_net vhost_vsock; do lsmod | grep -q "^$m " && do_ modprobe -r "$m" || true; done

# ---------------------------------------------------------------------------
section "E. Memory: KSM off, swap"
# KSM merges equal pages between VMs: a known side channel (CVE-2015-2877).
put /etc/tmpfiles.d/filia-ksm.conf 'w /sys/kernel/mm/ksm/run - - - - 0' \
  && do_ systemd-tmpfiles --create /etc/tmpfiles.d/filia-ksm.conf || true
if [ -n "$(swapon --noheadings 2>/dev/null)" ]; then
  echo "WARNING: swap is on: guest memory can reach the disk. Turn it off yourself: swapoff -a, and remove swap from /etc/fstab (and zram-generator, if used)"
else echo "ok: no swap"; fi

# ---------------------------------------------------------------------------
section "F. Kernel settings (sysctl)"
# No routing; host hardening that also limits what an escaped VM process
# can reach; unprivileged user namespaces stay on (bubblewrap needs them).
SYSCTL='# FILia analysis host (setup-analysis-host.sh)
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
vm.unprivileged_userfaultfd = 0
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
kernel.kexec_load_disabled = 1
dev.tty.ldisc_autoload = 0
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2'
# no routing on a pure analysis host (Docker's image builds need it on a bundle host)
if [ "$BUNDLE" = 0 ]; then SYSCTL="$SYSCTL
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0"
else echo "role $ROLE: IP forwarding left as it is (the image build needs it); a pure analysis host gets ip_forward = 0"; fi
[ -e /proc/sys/kernel/unprivileged_userns_clone ] && SYSCTL="$SYSCTL
kernel.unprivileged_userns_clone = 1"
# Ubuntu 24.04+: AppArmor blocks unprivileged user namespaces by default
[ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] && SYSCTL="$SYSCTL
kernel.apparmor_restrict_unprivileged_userns = 0"
put /etc/sysctl.d/90-filia.conf "$SYSCTL" && do_ sysctl --system >/dev/null || true

# ---------------------------------------------------------------------------
section "G. CPU: SMT and mitigations (reported only)"
# Untrusted guests on sibling hyperthreads can read each other (L1TF, MDS).
# Add "nosmt mitigations=auto,nosmt" to the kernel command line in your
# boot loader; this script does not edit boot loaders.
smt=$(cat /sys/devices/system/cpu/smt/control 2>/dev/null || echo unknown)
echo "SMT: $smt$( [ "$smt" = on ] && echo '  -> add nosmt to the kernel command line')"
grep -qw nosmt /proc/cmdline && echo "ok: nosmt on the kernel command line" || echo "kernel command line has no nosmt"
for f in /sys/devices/system/cpu/vulnerabilities/*; do
  case $(cat "$f") in Vulnerable*) echo "WARNING: $(basename "$f"): $(cat "$f") (update microcode and kernel)";; esac
done
grep -qw hypervisor /proc/cpuinfo && echo "WARNING: this host is itself a VM: fine for development, not for live malware"

# ---------------------------------------------------------------------------
section "H. Firewall"
if [ -n "$MGMT" ]; then
  # Outbound: only loopback and replies on the management interface.
  # Inbound: only SSH on the management interface. Forwarding: nothing.
  put /etc/nftables.d/filia.nft "$(cat <<EOF
table inet filia_host
delete table inet filia_host
table inet filia_host {
  chain input   { type filter hook input priority 0; policy drop;
                  iif lo accept; ct state established,related accept;
                  iifname "$MGMT" tcp dport 22 accept; }
  chain forward { type filter hook forward priority 0; policy drop; }
  chain output  { type filter hook output priority 0; policy drop;
                  oif lo accept; oifname "$MGMT" ct state established,related accept; }
}
EOF
)" && do_ nft -f /etc/nftables.d/filia.nft || true
  echo "load it at boot: include \"/etc/nftables.d/filia.nft\" in /etc/nftables.conf (systemctl enable nftables)"
else
  echo "skipped (--firewall MGMT_IFACE): on a dedicated host drop all outbound traffic except administration"
fi

# ---------------------------------------------------------------------------
section "I. Container engine on the analysis host"
if have docker && systemctl is-active -q docker 2>/dev/null; then
  if [ "$BUNDLE" = 1 ]; then
    echo "Docker runs (bundle role): it turns IP forwarding on; stop it after bundling: systemctl disable --now docker.socket docker"
  else
    do_ systemctl disable --now docker.socket docker
  fi
else echo "ok: no Docker running"; fi
fi   # ANALYSIS

section "Next"
[ "$APPLY" = 1 ] || echo "This was a dry run. Run again with --apply as root to make these changes."
[ "$ANALYSIS" = 1 ] && echo "Then, as $FUSER (log in anew for the groups): crates/filia-sandbox/vm/host-check.sh; install an image bundle with install-image.sh"
[ "$BUNDLE" = 1 ] && echo "Bundle an image: crates/filia-sandbox/vm/bundle-image.sh VERSION OUTDIR"
exit 0
