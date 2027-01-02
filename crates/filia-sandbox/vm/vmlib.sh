# Shared by run-one.sh and sink-pool.sh (prototype): the jail and the
# launch of one VM. Source it after setting, if wanted: VERSION or IMG,
# MACHINE, MEM, DEBUG, VIEW, LIMITS. Sets QEMU, IMG, M, BLK, SER, NETDEV, DBG,
# ROOTVIEW, SCOPE, U, G, SUB, SUBG and the functions below.
#
# Layers, outside in (see docs/ANALYSIS-HOST.md section 6):
#  1. a systemd user scope: memory (no swap), tasks and CPU capped;
#  2. with a slot: a user namespace mapping the subordinate uid range and a
#     switch to the VM's own host uid (subordinate base + slot - 1);
#  3. bubblewrap: new user, mount, pid, ipc, uts, cgroup and network
#     namespaces, no capabilities, no_new_privs, a new session, killed with
#     its parent; only QEMU itself, /dev/kvm, the read-only image and the
#     VM's own files are visible; plus FILia's seccomp filter
#     (seccomp-deny.py: no io_uring, namespaces, bpf, perf, userfaultfd,
#     keyrings, modules, ptrace; sockets AF_UNIX only);
#  4. QEMU's own seccomp filter (-sandbox on, everything denied it allows);
#  5. a minimal machine: microvm, no default devices, VT-x hidden.

# byte-wise sorting, comparing and matching in every script (comm on the
# baseline must not depend on the caller's locale)
export LC_ALL=C
QEMU=/usr/bin/qemu-system-x86_64
IMG=${IMG:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/vm/${VERSION:-dev}}
MACHINE=${MACHINE:-microvm}

# check_templates DIR: the files named in DIR/SHA256SUMS are the caller's, not
# writable by anyone else, and match their hashes. Review of 19 Dec 2026 (P1,
# S9): hashing cost 15 s (the Linux image) to 60 s (the Android templates,
# 20 GB) per batch, and FILIA_IMG_CHECKED=1, the only way around it, checked
# nothing at all. Now:
#  * ownership and modes are checked on every start (free): a template that
#    another uid could write is refused, whatever its hash;
#  * the files are hashed in parallel (one sha256sum per file);
#  * a successful check leaves a stamp in the caller's own state folder (size,
#    mtime, ctime, inode, owner and mode of every file, and SHA256SUMS' own
#    hash). While the stamp matches, the hashing is skipped; any write, chmod,
#    chown, rename or replacement of a template changes its ctime or inode
#    and the next start hashes again. (Not seen: root, and writes through a
#    shared mapping on tmpfs, both outside what the hashes guard against:
#    whoever can do that can rewrite SHA256SUMS too.)
# FILIA_IMG_CHECKED=1 still skips the hashing (never the ownership check);
# FILIA_IMG_RECHECK=1 hashes even when the stamp matches.
template_stamp() {
  # shellcheck disable=SC2046
  # (of the folder only owner and mode: its times change with every run folder made in it)
  (cd "$1" && sha256sum SHA256SUMS && stat -L -c '%n %u %a' . && stat -L -c '%n %s %y %z %i %u %a' SHA256SUMS $(sed 's/^[0-9a-f]* [ *]//' SHA256SUMS)) 2>&1
}
check_templates() {
  ct_dir=$1
  [ -f "$ct_dir/SHA256SUMS" ] || { echo "no $ct_dir/SHA256SUMS: templates unchecked" >&2; exit 2; }
  ct_now=$(template_stamp "$ct_dir") || { echo "template missing: $ct_dir" >&2; exit 2; }
  # owner = the caller, no write bit for group or others (files and folder)
  ct_bad=$(printf '%s\n' "$ct_now" | awk -v u="$(id -u)" 'NR > 1 { m = $(NF); o = $(NF - 1)
    if (o != u || substr(m, length(m) - 1, 1) ~ /[2367]/ || substr(m, length(m), 1) ~ /[2367]/) print $1 }')
  [ -z "$ct_bad" ] || { echo "templates in $ct_dir not the caller's alone (owner or mode): $(echo $ct_bad | cat -v)" >&2; exit 2; }
  [ "${FILIA_IMG_CHECKED:-0}" = 1 ] && return 0
  ct_st=${XDG_STATE_HOME:-$HOME/.local/state}/filia/checked
  ct_key=$ct_st/$(realpath "$ct_dir" | sha256sum | cut -c1-32)
  if [ "${FILIA_IMG_RECHECK:-0}" != 1 ] && [ -f "$ct_key" ] && [ ! -L "$ct_key" ] && [ "$ct_now" = "$(cat "$ct_key")" ]; then return 0; fi
  rm -f "$ct_key"
  (cd "$ct_dir" && xargs -d '\n' -P "$(nproc)" -n 1 sh -c 'printf "%s\n" "$1" | sha256sum --quiet -c -' filia-hash <SHA256SUMS) \
    || { echo "template hash mismatch or file missing: $ct_dir" >&2; exit 2; }
  # the stamp counts only if nothing changed while the hashes were computed
  if [ "$ct_now" = "$(template_stamp "$ct_dir")" ]; then
    (umask 077; mkdir -p "$ct_st" && printf '%s\n' "$ct_now" >"$ct_key.$$" && mv "$ct_key.$$" "$ct_key") || true
  fi
}
# check_image: the Linux image, as above
check_image() { check_templates "$IMG"; }

# --- the subordinate ids (for slots) ----------------------------------------
# A slot n is host uid (subordinate base + n - 1). The one allocation of slots
# for every script and for FILia itself (docs/ANALYSIS-HOST.md section 6.2), so
# that parallel Linux and Android runs, their sinks and helpers never share a uid:
#       10 ..    99  Android VMs (own-qemu.sh SLOT, default 40; FILia: 40);
#                    99 is baseline.sh's mkbenign run
#      100 ..   999  baseline.sh's runs (100 + 2n, wrapping inside the range)
#     1010 ..  1099  Android helpers (own-qemu.sh HSLOT = SLOT + 1000)
#     2000 ..  2999  stego-batch.sh (UIDSLOT .. UIDSLOT+JOBS-1, locked) and
#                    run-one.sh runs started by hand
#     3000 .. 31989  Linux sample VMs of FILia (`filia scan`, `filia sandbox`)
#                    and of scheduler.py (--slot-base 3000)
#    31990 .. 31999  FILia's warm-up VMs (warmup.sh)
#   s + 32768        the own sink VM of a Linux run in slot s (run-one.sh SINK=own)
#    65000           the shared sink of Linux runs (sink-pool.sh SINK_UIDSLOT)
#    65001           the sink of Android runs (install-android.sh --activate,
#                    android-relearn.sh, FILia's Android runs)
# The range must hold 65536 ids (setup-analysis-host.sh gives every user that).
U=$(id -u); G=$(id -g)
SUB=$(awk -F: -v u="$(id -un)" -v id="$U" '$1==u||$1==id {print $2":"$3; exit}' /etc/subuid 2>/dev/null)
SUBG=$(awk -F: -v u="$(id -un)" -v id="$U" '$1==u||$1==id {print $2":"$3; exit}' /etc/subgid 2>/dev/null)
# check_slot N: a usable slot number
check_slot() {
  case $1 in ''|*[!0-9]*) echo "slot: a number" >&2; exit 2;; esac
  [ -n "$SUB" ] && [ -n "$SUBG" ] || { echo "no /etc/subuid or /etc/subgid range for $(id -un)" >&2; exit 2; }
  [ "$1" -ge 1 ] && [ "$1" -lt "${SUB#*:}" ] || { echo "slot out of range 1..$((${SUB#*:} - 1))" >&2; exit 2; }
}
host_uid() { echo $(( ${SUB%:*} + $1 - 1 )); }
# The group kvm for the VM uids, and nothing else: with a line
# "USER:<kvm gid>:1" in /etc/subgid (setup-analysis-host.sh writes it) the
# kvm gid is mapped into the namespace and set as the only supplementary
# group. Without it the VM processes keep the caller's groups (a warning).
KVMGID=$(getent group kvm 2>/dev/null | cut -d: -f3)
KVMIN=$(( ${SUBG#*:} + 1 ))
GROUPMAP=""; SETGROUPS="--keep-groups"; STRICT_GROUPS=0
if [ -n "$KVMGID" ] && awk -F: -v u="$(id -un)" -v id="$U" -v g="$KVMGID" \
     '($1==u||$1==id) && $2==g && $3>=1 {f=1} END {exit !f}' /etc/subgid 2>/dev/null; then
  GROUPMAP="--map-groups=$KVMIN:$KVMGID:1"; SETGROUPS="--groups=$KVMIN"; STRICT_GROUPS=1
elif [ "$(stat -c %a /dev/kvm 2>/dev/null | cut -c3)" = 6 ]; then
  # Review of 19 Dec 2026 (S2): without the kvm line every VM process kept all
  # of the caller's groups (on the test host: docker and wheel, i.e. root for
  # whoever leaves the jail). Where /dev/kvm is open to everyone (0666, a
  # host-check.sh warning of its own) no group is needed to open it: drop them
  # all. A host with /dev/kvm 0660 and no kvm line keeps the old behaviour
  # and its warning.
  SETGROUPS="--clear-groups"; STRICT_GROUPS=2
fi
# mapped CMD...: runs CMD as root of a namespace where inner 0 is the caller
# and inner 1.. the subordinate range (to chown files to a slot's uid)
mapped() {
  # shellcheck disable=SC2086
  unshare --user --map-users="0:$U:1" --map-users="1:${SUB%:*}:${SUB#*:}" \
    --map-groups="0:$G:1" --map-groups="1:${SUBG%:*}:${SUBG#*:}" $GROUPMAP --setgroups allow -- "$@"
}
# slot_files SLOT FILE...: during a run the VM's own files belong to its uid
# (0600, plus read for the caller by ACL: inner uid 0 is the caller), so no
# other VM can touch them; give_back FILE... makes them the caller's again
# once the VM is gone.
slot_files() {
  s=$1; shift
  [ -n "$s" ] || return 0
  mapped sh -c 's=$1; shift; chown "$s:$s" "$@" && chmod 0600 "$@" && setfacl -m u:0:r "$@"' filia "$s" "$@"
}
give_back() {
  mapped sh -c 'chown -h 0:0 "$@" && setfacl -b "$@" 2>/dev/null; true' filia "$@"
}
# sock_acl ACL PATH: grant ACL (setfacl -m syntax, ids as in mapped: 0 the
# caller, N the slot N) on a socket that a VM's uid created. Review of 19 Dec
# 2026 (S8): the folder the socket is in is writable by that VM uid, and
# setfacl follows symbolic links, so a taken-over sink QEMU could swap its
# socket for a link to one of the caller's files and have the caller grant a
# sample's uid access to it. Here the path is opened without following links,
# checked to be a socket, and the ACL is set on that very inode.
sock_acl() {
  mapped python3 -I -c 'import os, stat, subprocess, sys
fd = os.open(sys.argv[2], os.O_PATH | os.O_NOFOLLOW)
if not stat.S_ISSOCK(os.fstat(fd).st_mode): sys.exit("not a socket: refused")
sys.exit(subprocess.call(["setfacl", "-m", sys.argv[1], "--", "/proc/self/fd/%d" % fd], pass_fds=[fd]))' "$1" "$2"
}
# check_limits: the systemd scope (memory, tasks, CPU) is required unless
# LIMITS=0 is given on purpose (fail closed)
check_limits() {
  [ "${LIMITS:-1}" = 1 ] || return 0
  systemd-run --user --scope --quiet true 2>/dev/null || {
    echo "no systemd user scope: VMs would run without memory/task/CPU caps (LIMITS=0 to accept that)" >&2; exit 2; }
}
# parse_jail BINDS... -- CMD...: a parser of guest-written data, jailed like
# QEMU (no network, no capabilities, FILia's seccomp filter, /usr read-only);
# in jail.sh, shared with the report scripts (VMDIR: this folder when the
# caller's HERE is another one, as for android-spike/own-qemu.sh)
. "${VMDIR:-$HERE}/jail.sh"

# --- the machine -------------------------------------------------------------
ISA=off; [ -n "${DEBUG:-}" ] && ISA=on
case $MACHINE in
  q35) M="-machine q35,accel=kvm,dump-guest-core=off"; BLK=virtio-blk-pci; SER=virtio-serial-pci; NETDEV=virtio-net-pci ;;
  # microvm must keep its option ROMs: they load the kernel given with -kernel
  microvm) M="-machine microvm,accel=kvm,pit=off,pic=off,isa-serial=$ISA,rtc=on,dump-guest-core=off"
           BLK=virtio-blk-device; SER=virtio-serial-device; NETDEV=virtio-net-device ;;
  *) echo "MACHINE: q35 or microvm" >&2; exit 2 ;;
esac
DBG=""
[ -n "${DEBUG:-}" ] && DBG="-serial file:/vm/debug.log"
disk() { # id file ro
  echo "-blockdev driver=file,node-name=$1f,filename=$2,read-only=$3,aio=threads \
-blockdev driver=raw,node-name=$1,file=$1f,read-only=$3 -device $BLK,drive=$1"
}
console() { # nr file: one virtio console writing into /vm/FILE
  echo "-chardev file,id=c$1,path=/vm/$2 -device virtconsole,chardev=c$1,nr=$1"
}

# --- what QEMU may see -------------------------------------------------------
if [ "${VIEW:-narrow}" = usr ]; then
  ROOTVIEW="--ro-bind /usr /usr"
else
  ROOTVIEW="--ro-bind $QEMU $QEMU --ro-bind /usr/share/qemu /usr/share/qemu"
  # every library at its real path; the names the loader asks for as links
  # to it, with /lib and /lib64 spelt as /usr/lib and /usr/lib64 (the
  # sandbox's /lib and /lib64 are links to those). One readlink for all.
  libs=$(ldd "$QEMU" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')
  # shellcheck disable=SC2086
  # shellcheck disable=SC2086
  ROOTVIEW="$ROOTVIEW $({ printf '%s\n' $libs; echo --; readlink -f $libs; } | awk '
    $0 == "--" { half = 1; next }
    !half { name[++n] = $0; next }
    { r = $0; l = name[++m]; printf " --ro-bind %s %s", r, r
      if (l ~ /^\/lib(64)?\//) l = "/usr" l
      if (l != r) printf " --symlink %s %s", r, l }')"
fi

# scope MEM-MIB: the systemd scope prefix for one VM (empty with LIMITS=0)
scope() {
  [ "${LIMITS:-1}" = 1 ] || return 0
  if systemd-run --user --scope --quiet true 2>/dev/null; then
    echo "systemd-run --user --scope --quiet --collect -p MemoryMax=$(($1 + 512))M -p MemorySwapMax=0 -p TasksMax=64 -p CPUQuota=$((${VM_CPUS:-1} * 100))%"
  else
    echo "warning: no systemd user scope, running without memory/task/CPU caps" >&2
  fi
}

# launch DIR SLOT ROOT KERNEL INITRD MEM LIMIT: one jailed VM. DIR holds
# deny.bpf and the empty files root.mnt, kernel.mnt and initrd.mnt (mount
# points); SLOT is the VM's slot (empty: the caller's uid); ROOT, KERNEL and
# INITRD are files of the image; MEM in MiB; LIMIT the hard time limit in s. The globals BINDS
# (extra bubblewrap binds), APPEND (kernel command line) and DEVS (the VM's
# own QEMU devices) complete it. With a slot, the image is bind-mounted
# read-only into DIR inside the mapping's own mount namespace before the
# switch to the VM's uid, which has no access to the caller's home.
# EXEC=exec makes it replace the calling (sub)shell. Paths: no spaces.
# The chain ends with its caller: timeout gets TERM when the process that
# started it dies (setpriv --pdeathsig; it passes the TERM on to bubblewrap,
# whose --die-with-parent then ends QEMU), so a killed run-one.sh leaves no
# VM behind until the time limit. DETACH=1 (the shared sink of sink-pool.sh,
# which must outlive the script that starts it) leaves that out.
# WARM_SNAP=FILE (a warm-up snapshot, vm/warmup.sh) is bound read-only at /vm/snap.mig like the
# image (through the mapping's mount namespace with a slot); QEXTRA adds QEMU arguments (the
# QMP socket of warm-up and restore, -incoming).
launch() {
  dir=$1; slot=$2; rsrc=$3; ksrc=$4; isrc=$5; mem=$6; limit=$7; pre=""; ssrc=${WARM_SNAP:-}
  # QEMU 11.1 microvm with exactly 2048 MiB breaks virtio-blk ("virtio-blk
  # missing headers", the guest hangs on its disk); 2047 and 2049 work
  if [ "$MACHINE" = microvm ] && [ "$mem" = 2048 ]; then
    echo "note: 2048 MiB breaks virtio-blk on microvm (QEMU 11.1): using 2047" >&2; mem=2047
  fi
  case "$dir$rsrc$ksrc$isrc$ssrc" in *[[:space:]]*) echo "path with spaces: $dir $rsrc $ksrc $isrc $ssrc" >&2; return 2;; esac
  sbind=""; [ -z "$ssrc" ] || sbind="$ssrc $dir/snap.mnt"
  if [ -n "$slot" ]; then
    pre="unshare --user --mount --propagation private --map-users=0:$U:1 --map-users=1:${SUB%:*}:${SUB#*:} \
--map-groups=0:$G:1 --map-groups=1:${SUBG%:*}:${SUBG#*:} $GROUPMAP --setgroups allow -- \
sh -c 'umask 077; while [ \"\$1\" != -- ]; do mount --bind -o ro \"\$1\" \"\$2\" && mount -o remount,bind,ro \"\$2\" || exit 1; shift 2; done; shift; exec \"\$@\"' filia-binds \
$rsrc $dir/root.mnt $ksrc $dir/kernel.mnt $isrc $dir/initrd.mnt $sbind -- \
setpriv --reuid=$slot --regid=$slot $SETGROUPS --"
    rsrc=$dir/root.mnt; ksrc=$dir/kernel.mnt; isrc=$dir/initrd.mnt
    [ -z "$ssrc" ] || ssrc=$dir/snap.mnt
  fi
  # shellcheck disable=SC2086
  eval "set -- $pre"
  # a crashing QEMU must not hand guest memory to a core dump
  ulimit -c 0
  pdeath="setpriv --pdeathsig TERM --"; [ "${DETACH:-0}" = 1 ] && pdeath=""
  # shellcheck disable=SC2046,SC2086
  ${EXEC:-} $pdeath timeout -s KILL "$limit" $(scope "$mem") "$@" \
    bwrap \
    --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
    --unsetenv LC_ALL \
    $ROOTVIEW --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /tmp \
    --ro-bind "$rsrc" /vm/rootfs.ext4 --ro-bind "$ksrc" /vm/vmlinuz --ro-bind "$isrc" /vm/initrd \
    ${ssrc:+--ro-bind "$ssrc" /vm/snap.mig} $BINDS \
    --seccomp 9 \
    -- $QEMU \
      -nodefaults -no-user-config -display none -nic none -no-reboot \
      -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
      $DBG $M -cpu host,vmx=off,svm=off,pmu=off -smp "${VM_CPUS:-1}" -m "$mem" \
      -kernel /vm/vmlinuz -initrd /vm/initrd -append "$APPEND" \
      $(disk root /vm/rootfs.ext4 on) $DEVS ${QEXTRA:-} \
    9<"$dir/deny.bpf" 8>&- 7>&- 19>&-
}

# prepare_dir DIR: the seccomp filter and the mount points launch needs
prepare_dir() {
  python3 -I "$(dirname "$0")/seccomp-deny.py" "$1/deny.bpf" >/dev/null
  # opened by the caller's shell (fd 9), never by a VM uid: the caller's only
  chmod 0400 "$1/deny.bpf"; : >"$1/root.mnt"; : >"$1/kernel.mnt"; : >"$1/initrd.mnt"; : >"$1/snap.mnt"
}

# --- warm-up snapshots (vm/warmup.sh takes them, run-one.sh restores them) --------------------
# A warm-up VM and every run restored from it must have the same machine: these build the parts
# both use. The device set's version is in the snapshot's META (WARM_DEVSET): a snapshot of
# another device set, QEMU or image is not used.
WARM_DEVSET=1
# the largest sample a restored run takes (the sample disk has this fixed size; larger: cold boot)
WARM_SAMPLE_MAX=68719476736
warm_append() {
  echo "console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 $HARDEN filia.warm=1"
}
# warm_devs NETDEV-ARGS: the sample VM's disks (sample, scratch, results, params), consoles and
# network card; the netdev's backend may differ between warm-up and run, its id may not
warm_devs() {
  echo "$(disk sample /vm/sample.raw on) $(disk scratch /vm/scratch.ext4 off) $(disk results /vm/results.raw off) \
$(disk params /vm/params.raw on) -device $SER $(console 0 control.log) $(console 1 trace.log) $(console 2 output.log) \
-netdev $1 -object filter-dump,id=d0,netdev=n0,file=/vm/sample.pcap -device $NETDEV,netdev=n0,mac=52:54:00:12:34:56"
}
# the QMP socket of warm-up and restore. (No VM generation id: microvm's ACPI tables have no
# vmgenid device, the guest never sees it; init reseeds the random generator itself.)
WARM_QEXTRA="-qmp unix:/vm/q/qmp.sock,server=on,wait=off"
# warm_meta: what a snapshot belongs to (compared before every restore)
warm_meta() {
  printf 'devset %s\nqemu %s\nimage %s\nmachine %s\nmem %s\ncpus %s\nappend %s\n' "$WARM_DEVSET" \
    "$("$QEMU" --version | head -1)" "$(sha256sum "$IMG/SHA256SUMS" | cut -c1-64)" "$MACHINE" "$1" "$2" \
    "$(warm_append | sha256sum | cut -c1-64)"
}
# the default hardening line of the sample VM (run-one.sh, warmup.sh)
HARDEN_DEFAULT="ia32_emulation=0 vsyscall=none slab_nomerge init_on_alloc=1 randomize_kstack_offset=on oops=panic panic_on_warn=1 lockdown=integrity module.sig_enforce=1"
