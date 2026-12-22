#!/bin/sh
# Prepares a Linux host for the FILia VM sandbox (prototype).
#
#   setup-analysis-host.sh [--apply] [--role analysis|bundle|both]
#                          [--user NAME] [--firewall MGMT_IFACE]
#                          [--android [--android-ram SIZE]]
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
#   J. Android guest       (only with --android: CPU, RAM folder, RAM sizing)
#
# Roles: "analysis" runs VMs offline; "bundle" builds image bundles online;
# "both" for a development machine. Docs: docs/ANALYSIS-HOST.md.
# --android: the host also analyses (or bundles) the Android guest ([sandbox] guests). Analysis:
# QEMU's virtio-gpu-pci device, qemu-img, an x86-64-v3 CPU, and the RAM folder /run/filia-vb (a
# tmpfs of --android-ram SIZE, default 14G, owned by FILia's user, mounted at every boot by a
# systemd mount unit). Bundle: /dev/kvm, x86-64-v3, docker, qemu-img, bsdtar, curl, readelf (the
# Android bundle step boots the phone). Without --android nothing of this is installed or reserved.
set -eu

APPLY=0; ROLE=analysis; FUSER=filia; MGMT=""; ANDROID=0; ARAM=14G
while [ $# -gt 0 ]; do
  case $1 in
    --apply) APPLY=1 ;;
    --role) ROLE=$2; shift ;;
    --user) FUSER=$2; shift ;;
    --firewall) MGMT=$2; shift ;;
    --android) ANDROID=1 ;;
    --android-ram) ARAM=$2; ANDROID=1; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
case $ROLE in analysis|bundle|both) ;; *) echo "--role: analysis, bundle or both" >&2; exit 2 ;; esac
printf '%s\n' "$ARAM" | grep -qxE '[1-9][0-9]{0,6}[KMG]' || { echo "--android-ram: a size such as 14G (K, M or G)" >&2; exit 2; }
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
#   tar             reads the results disk (a tar stream; not in every minimal install)
# Bundle host (online, once per image):
#   docker+buildx or podman   only as the build tool for the guest image
#   e2fsprogs >= 1.47.1       mkfs.ext4 -d reads the image's tar
case $DISTRO in
  arch)   A="qemu-base bubblewrap e2fsprogs python util-linux shadow systemd tcpdump acl tar"; B="docker docker-buildx e2fsprogs"
          INSTALL="pacman -S --needed --noconfirm" ;;
  debian) A="qemu-system-x86 bubblewrap e2fsprogs python3 util-linux uidmap systemd tcpdump acl tar"; B="docker.io docker-buildx e2fsprogs"
          INSTALL="apt-get install -y --no-install-recommends" ;;
  fedora) A="qemu-system-x86-core bubblewrap e2fsprogs python3 util-linux shadow-utils systemd tcpdump acl tar"; B="podman e2fsprogs"
          INSTALL="dnf install -y" ;;
  *) A=""; B=""; INSTALL="" ;;
esac
# Android (--android). Analysis: the phone's display device virtio-gpu-pci is a loadable QEMU
# module (own-qemu.sh): Arch ships it in its own package (qemu-base lacks it), Debian/Ubuntu in
# qemu-system-common (pulled in by qemu-system-x86), Fedora in its own package; qemu-img makes the
# per-run overlays (Arch: in qemu-base already, listed for clarity). Bundle: bundle-android.sh's
# preflight (docker with the runner image: in B already, Fedora: moby-engine; python3, qemu-img,
# bsdtar, curl, readelf).
case $DISTRO in
  arch)   AA="qemu-hw-display-virtio-gpu-pci qemu-img"; AB="python qemu-img libarchive curl binutils" ;;
  debian) AA="qemu-system-common qemu-utils"; AB="python3 qemu-utils libarchive-tools curl binutils" ;;
  fedora) AA="qemu-device-display-virtio-gpu-pci qemu-img"; AB="moby-engine python3 qemu-img bsdtar curl binutils" ;;
  *) AA=""; AB="" ;;
esac
PKGS=""
[ "$ANALYSIS" = 1 ] && PKGS="$A"
[ "$BUNDLE" = 1 ] && PKGS="$PKGS $B"
[ "$ANDROID" = 1 ] && [ "$ANALYSIS" = 1 ] && PKGS="$PKGS $AA"
[ "$ANDROID" = 1 ] && [ "$BUNDLE" = 1 ] && PKGS="$PKGS $AB"
if [ -n "$INSTALL" ]; then
  # shellcheck disable=SC2086
  do_ $INSTALL $PKGS
else
  echo "unknown distribution: install by hand: QEMU (x86_64 system), bubblewrap, e2fsprogs, python3, util-linux, newuidmap/newgidmap, systemd, tcpdump; for bundling docker+buildx or podman"
  [ "$ANDROID" = 1 ] && echo "  Android: QEMU's virtio-gpu-pci module, qemu-img; for bundling also docker, bsdtar, curl, readelf"
fi
# x86-64-v3 (as android-spike/cpu-check.sh): Android's userland and the Cuttlefish host programs
# need it, on the bundle host (the season step boots the phone) and on the analysis host
cpu_v3() {
  miss=""
  for f in avx avx2 bmi1 bmi2 f16c fma abm movbe xsave; do grep -qw "$f" /proc/cpuinfo || miss="$miss $f"; done
  [ -z "$miss" ] && echo "ok: x86-64-v3 CPU (Android guests)" \
    || echo "WARNING: this CPU is not x86-64-v3 (missing:$miss): Android guests need Intel Haswell or newer, AMD Excavator/Zen or newer"
}
if [ "$ANDROID" = 1 ] && [ "$BUNDLE" = 1 ]; then
  section "Android bundle step (bundle-android.sh)"
  cpu_v3
  [ -e /dev/kvm ] && echo "ok: /dev/kvm ($(stat -c '%A %U:%G' /dev/kvm)): the bundling user needs it (group kvm) and docker" \
    || echo "WARNING: no /dev/kvm: the Android bundle step boots the phone once (season); enable VT-x/AMD-V"
  echo "then, as the bundling user: crates/filia-sandbox/android-spike/runner/build-runner.sh (the runner image filia-android-cf-runner:latest)"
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

if [ "$ANDROID" = 1 ]; then
# ---------------------------------------------------------------------------
section "J. Android guest: CPU, RAM folder /run/filia-vb ($ARAM), RAM"
cpu_v3
# The Android templates and the snapshot every run restores are kept in RAM
# (install-android.sh --activate copies them there). A tmpfs of its own, not
# /dev/shm (its per-user quota broke a snapshot); mode 0711: the VM and helper
# uids must pass through it, nothing can be listed. Mounted at every boot by a
# systemd mount unit (empty after a boot: activate again, `install-android.sh
# --activate` or `filia sandbox activate`). Only RAM actually used counts.
if id "$FUSER" >/dev/null 2>&1; then FU=$(id -u "$FUSER"); FG=$(id -g "$FUSER"); else FU="<uid of $FUSER>"; FG="<gid of $FUSER>"; fi
OPTS="size=$ARAM,mode=0711,uid=$FU,gid=$FG,nosuid,nodev"
UNIT='/etc/systemd/system/run-filia\x2dvb.mount'
if put "$UNIT" "[Unit]
Description=FILia: RAM folder of the Android guest (setup-analysis-host.sh --android)
Documentation=https://github.com/bevisalabs/FILia/blob/dev/docs/ANALYSIS-HOST.md

[Mount]
What=tmpfs
Where=/run/filia-vb
Type=tmpfs
Options=$OPTS

[Install]
WantedBy=local-fs.target"; then
  do_ systemctl daemon-reload
  if findmnt -n /run/filia-vb >/dev/null 2>&1; then
    # mounted already (templates in it): change size and owner in place, never unmount
    do_ mount -o "remount,$OPTS" /run/filia-vb
  fi
fi
systemctl is-enabled -q 'run-filia\x2dvb.mount' 2>/dev/null || do_ systemctl enable 'run-filia\x2dvb.mount'
findmnt -n /run/filia-vb >/dev/null 2>&1 || do_ systemctl start 'run-filia\x2dvb.mount'
findmnt -n /run/filia-vb >/dev/null 2>&1 && echo "now: $(findmnt -n -o FSTYPE,OPTIONS /run/filia-vb), $(stat -c '%a %U:%G' /run/filia-vb)"
# RAM: the folder (at most $ARAM, what the templates and snapshot use) + one
# Android VM (4 GiB guest + 0.75 GiB scope slack + helpers 4 x 0.25 GiB) +
# the Linux sink (0.5 GiB) and one "open" VM (2.5 + 0.5 GiB) + 4 GiB host
need=$(awk -v r="$ARAM" 'BEGIN { u = substr(r, length(r)); n = substr(r, 1, length(r) - 1) + 0
  g = (u == "G") ? n : (u == "M") ? n / 1024 : n / 1048576; printf "%d", g + 4.75 + 1 + 0.5 + 3 + 4 + 0.99 }')
tot=$(awk '/^MemTotal:/ { printf "%d", $2 / 1048576 + 0.5 }' /proc/meminfo)
if [ "$tot" -ge "$need" ]; then echo "ok: RAM ${tot} GiB >= ${need} GiB (RAM folder $ARAM + one Android VM 5.75 + sink and one Linux VM 3.5 + host 4)"
else echo "WARNING: RAM ${tot} GiB < ${need} GiB (RAM folder $ARAM + one Android VM 5.75 + sink and one Linux VM 3.5 + host 4): fewer parallel runs, or a smaller --android-ram"; fi
# subordinate ids: Android VM slots 40.., helpers 1040.., sinks 65000/65001
r=$(awk -F: -v u="$FUSER" '$1 == u {print $3; exit}' /etc/subuid 2>/dev/null)
if [ -n "$r" ] && [ "$r" -gt 65001 ]; then echo "ok: /etc/subuid range of $FUSER covers the Android and sink slots ($r ids)"
else echo "WARNING: /etc/subuid range of $FUSER: ${r:-none} ids; the Android and sink slots need more than 65001 (section B adds 65536)"; fi
fi   # ANDROID
fi   # ANALYSIS

section "Next"
[ "$APPLY" = 1 ] || echo "This was a dry run. Run again with --apply as root to make these changes."
[ "$ANALYSIS" = 1 ] && echo "Then, as $FUSER (log in anew for the groups): crates/filia-sandbox/vm/host-check.sh; install an image bundle with install-image.sh"
[ "$ANALYSIS" = 1 ] && [ "$ANDROID" = 1 ] && echo "Android: host-check.sh --android; install the Android sub-bundle with android-spike/install-android.sh (it activates into /run/filia-vb; after each reboot: install-android.sh --activate DEST)"
[ "$BUNDLE" = 1 ] && echo "Bundle the selection: crates/filia-sandbox/bundle.sh --guests linux$( [ "$ANDROID" = 1 ] && echo ,android) --out OUTDIR"
exit 0
