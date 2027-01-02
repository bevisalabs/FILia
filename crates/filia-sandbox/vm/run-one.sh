#!/bin/sh
# Opens one file with one program in a fresh, single-use VM (prototype).
#   run-one.sh SAMPLE TOOL [TYPE]      TOOL: bsdtar 7z unzip unrar open probe
#                                            watermark (the installed watermark
#                                            detectors, wm-detect)
#                                            steganalysis (FILia's own M6 JPEG
#                                            model, stego-detect; opt-in, never
#                                            part of "watermark")
#                                            audio (filia-audio-analyze: LSB,
#                                            DeepSound, beacons, infrasound,
#                                            echo hiding on the decoded samples)
#                                            netprobe (a test program)
# Env:
#   VERSION            installed image (default dev); IMG overrides the folder
#   MACHINE            microvm (default) or q35
#   MEM, TIMEOUT       guest MiB (1024; 2560 for "open", "watermark" and
#                      "steganalysis"), time limit in s (300; 900 for "watermark":
#                      PyTorch on one vCPU is slow; 1800 for "steganalysis": a
#                      12-MP photo is ~600 tiles of a CNN; 2048 MiB and 900 s
#                      for "audio")
#   CPUS=n             vCPUs of the sample VM (default 1; 1 to 16). The CPU cap
#                      of the run's scope grows with it (n x 100 %).
#   STEGO_JSON=FILE    with TOOL=steganalysis: also write the checked scores
#                      there (stego-report.py; stego-batch.sh collects them)
#   MODELS=DIR         with TOOL=watermark or steganalysis: the installed models folder
#                      (`filia models install`; default $FILIA_MODELS or
#                      ~/.local/share/filia/models). It reaches the guest as a
#                      read-only ext4 disk built for this run.
#   WMTYPES=t1,t2      with TOOL=watermark: only detectors of these types
#                      (default: every installed one)
#   UIDSLOT=n          run QEMU as a host uid of its own: subordinate uid
#                      base+n-1 (needs /etc/subuid, newuidmap). Without it
#                      QEMU runs as the calling user.
#   LIMITS=0           no systemd scope (memory, tasks, CPU caps)
#   VIEW=usr           QEMU sees all of /usr (default: only its binary,
#                      libraries and firmware)
#   NET                the sample VM always has a network card that leads only
#                      to a sink VM: every DNS name, address and port answers
#                      there; the wire is recorded on both ends and
#                      summarised (net-report.sh). NET=0 (no card at all) is
#                      for diagnosing only.
#   TRACE=strace       the old trace (strace as the program's user) instead of
#                      the eBPF sensor (root in the guest, invisible to it)
#   BASELINE=DIR       what each program always does (baseline.sh); default
#                      the installed image's folder + ".baseline". The report
#                      shows only what is not in it.
#   ITEMS_TO=FILE      also write the run's behaviour items there (baseline.sh)
#   RESULT_DIR=DIR     also write the run's result for a program (FILia's VM
#                      runner, `filia scan` phase 5 and `filia sandbox`) into
#                      the existing folder DIR: "items" (every item), "new"
#                      (what the baseline does not explain, the items no
#                      baseline removes included; every item when there is no
#                      baseline) and "status" (one "key value" per line:
#                      complete 0|1, qemu_rc, program_exit (- if none), wall,
#                      baseline yes|no, known, sink shared|own|none, tool,
#                      type, mem, timeout). Written only when the run got that
#                      far: a run that ends with exit 1 or 2 leaves none.
#                      With TOOL=watermark, steganalysis or audio also
#                      "analysis.json": the checked report of wm-report.py,
#                      stego-report.py or audio-report.py (`filia scan` makes
#                      findings FM-115 … FM-118 of it); with TOOL=audio also
#                      the spectrograms' raw levels, spectrogram-N.lvl.
#   OUTDIR=DIR         also unpack the results (the extraction folder) there
#   SINK=shared|own    with NET=1: the shared sink of sink-pool.sh (default
#                      when it runs), or a sink VM of this run's own (the
#                      strongest isolation, one more boot per run)
#   FILIA_IMG_CHECKED=1  image hashes already checked by the batch
#   DEBUG=1            kernel log also on a serial port (debug.log)
#   KEEP=1             keep the work folder
#   FILIA_PAR_REPORTS=0  the host reports one after another (default: at the same time)
#   FILIA_PHASES=FILE  append "phase epoch-seconds" lines, the guest's uptime stamps and the
#                      FILIA-TOOL lines (timing; vm/timing/bench.sh, phases.py)
#   FILIA_TRACE_COPY=FILE  also keep the sensor trace there (per-viewer times; harmless files)
#   FILIA_WARM_DIR=DIR the warm-up snapshots of this analyser start (vm/warmup.sh: DIR/mMEM-cCPUS):
#                      the run is restored from the one of its MEM and CPUS instead of booted
#                      (not: watermark/steganalysis, q35, NET=0, DEBUG, TRACE, DBG_INIT, HARDEN,
#                      samples over 64 GiB; a failed restore boots). "start warm|cold" in status.
#
# The jail is vmlib.sh (layers 1-5); inside, the program runs as an
# unprivileged user under strace. The host never mounts a disk the guest
# wrote: the results disk is read as a tar stream, the scratch disk is kept
# for a user-space reader (later).
set -eu
# FILIA_PHASES=FILE: append "name epoch-seconds" per phase (timing study, 2 Jan 2027)
ph() { [ -z "${FILIA_PHASES:-}" ] || echo "$1 $(date +%s.%N)" >>"$FILIA_PHASES"; }
ph start
HERE=$(cd "$(dirname "$0")" && pwd)
SAMPLE=$1; TOOL=$2; TYPE=${3:-bin}
# TOOL and TYPE go onto the guest's kernel command line: plain names only
case $TOOL in ''|*[!a-z0-9_-]*) echo "TOOL: [a-z0-9_-] only" >&2; exit 2 ;; esac
case $TYPE in ''|*[!a-z0-9]*) echo "TYPE: [a-z0-9] only" >&2; exit 2 ;; esac
[ ${#TYPE} -le 16 ] && [ ${#TOOL} -le 32 ] || { echo "TOOL or TYPE too long" >&2; exit 2; }
# "open" runs every viewer of a type, headless browsers included: 2.5 GiB
[ "$TOOL" = open ] && MEM=${MEM:-2560}
# the watermark detectors load PyTorch and models of up to a few hundred MB
[ "$TOOL" = watermark ] && MEM=${MEM:-2560} && TIMEOUT=${TIMEOUT:-900}
# the steganalysis model (onnxruntime, no PyTorch) on every tile of a photo
[ "$TOOL" = steganalysis ] && MEM=${MEM:-2560} && TIMEOUT=${TIMEOUT:-1800}
# the audio analysis decodes up to 10 minutes of samples per stream (every audio stream of a
# video, taken out with ffmpeg) and runs FFTs over them
[ "$TOOL" = audio ] && MEM=${MEM:-2048} && TIMEOUT=${TIMEOUT:-900}
CPUS=${CPUS:-1}
case $CPUS in ''|*[!0-9]*) echo "CPUS: a number" >&2; exit 2 ;; esac
[ "$CPUS" -ge 1 ] && [ "$CPUS" -le 16 ] || { echo "CPUS: 1 to 16" >&2; exit 2; }
VM_CPUS=$CPUS   # vmlib.sh: -smp and the scope's CPU cap of the sample VM (the sink keeps 1)
WMTYPES=${WMTYPES:-}
case $WMTYPES in *[!a-z0-9,-]*) echo "WMTYPES: [a-z0-9,-] only" >&2; exit 2 ;; esac
MEM=${MEM:-1024}; TIMEOUT=${TIMEOUT:-300}
case $MEM$TIMEOUT in *[!0-9]*) echo "MEM, TIMEOUT: numbers" >&2; exit 2 ;; esac
. "$HERE/vmlib.sh"
ph vmlib
# the sample's name may be chosen by an attacker (rule 10): escaped
[ -f "$SAMPLE" ] || { printf 'not a regular file: %s\n' "$SAMPLE" | cat -v >&2; exit 2; }
# every file this script makes is the caller's alone unless granted below
# (per-run files: the caller and this run's VM uids only, as the Android
# launcher's run folder)
umask 077
check_image; check_limits
ph checks
if [ -z "${UIDSLOT:-}" ] && ! [ -r /dev/kvm -a -w /dev/kvm ]; then
  # /dev/kvm only for the group kvm (0660), the caller not in it: only a VM uid can start a VM
  echo "the caller cannot open /dev/kvm (mode $(stat -c %a /dev/kvm 2>/dev/null)): set UIDSLOT (a VM uid with the group kvm)" >&2; exit 2
fi
if [ -n "${UIDSLOT:-}" ]; then
  check_slot "$UIDSLOT"
  echo "== QEMU runs as host uid $(host_uid "$UIDSLOT") (slot $UIDSLOT)$(case $STRICT_GROUPS in 1) echo ', group kvm only' ;; 2) echo ', no groups (/dev/kvm is open to all)' ;; *) echo ', WARNING: with the caller'"'"'s groups (add USER:<kvm gid>:1 to /etc/subgid)' ;; esac)"
fi
case $(stat -f -c %T "${TMPDIR:-/tmp}") in
  tmpfs) echo "== note: TMPDIR is a tmpfs: the run's disks are held in RAM and count against memory" >&2 ;;
esac

W=$(mktemp -d "${TMPDIR:-/tmp}/filia-vm.XXXXXX")
RUN=$(basename "$W" | tr -cd 'A-Za-z0-9')
SINK_PID=""; VM_PID=""; ACL_SOCK=""
# stop a VM chain started in the background: TERM to its timeout, which
# passes it on to bubblewrap; bubblewrap's pid 1 dies with it (and QEMU with
# the pid namespace)
stop_vm() { [ -z "$1" ] || { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }; }
stop_sink() { stop_vm "$SINK_PID"; SINK_PID=""; }
cleanup() {
  stop_vm "$VM_PID"; VM_PID=""
  stop_sink
  # the shared sink's slot socket is the next run's: take this run's uid off it
  [ -n "$ACL_SOCK" ] && mapped setfacl -x "u:$UIDSLOT" "$ACL_SOCK" 2>/dev/null
  [ "${KEEP:-0}" = 1 ] || { mapped rm -rf "$W" 2>/dev/null || rm -rf "$W"; }
}
trap cleanup EXIT
# Ctrl-C, a closed terminal or a TERM (scheduler.py) end the run cleanly: no
# VM, sink or helper outlives it (the EXIT trap above stops them). If this
# script is killed outright, each VM's timeout gets TERM from the kernel
# (launch: setpriv --pdeathsig) and ends its chain.
trap 'exit 130' INT; trap 'exit 129' HUP; trap 'exit 143' TERM

# --- the run's files: the caller's folder (0700: only the caller, and by ACL
# the run's VM uids may pass through, as the Android launcher's run folder),
# each file bound into the jail on its own, owned by the VM's uid during the
# run and given back afterwards (review A1, A2) ------------------------------
# grant_x DIR SLOT...: the VM uids of these slots may pass through DIR
grant_x() { d=$1; shift; for s in "$@"; do [ -z "$s" ] || setfacl -m "u:$(host_uid "$s"):x" "$d"; done; }
grant_x "$W" "${UIDSLOT:-}"
LEN=$(stat -L -c %s "$SAMPLE")
# The sample as a read-only raw disk; QEMU wants whole sectors, so a padded
# copy for the prototype (the Rust version streams it through a pipe/NBD).
# Without the sample's mode: the copy of a read-only file (0444, evidence) would be
# read-only too and could not be padded.
# --- a warm-up snapshot (FILIA_WARM_DIR, vm/warmup.sh): restore instead of boot when one fits -
WARMC=""; START=cold
if [ -n "${FILIA_WARM_DIR:-}" ]; then
  wc=$FILIA_WARM_DIR/m$MEM-c$CPUS; why=""
  case $TOOL in watermark|steganalysis) why="models disk" ;; esac
  [ "$MACHINE" = microvm ] || why="machine $MACHINE"
  [ "${NET:-1}" = 1 ] || why="no network"
  [ -z "${DEBUG:-}${TRACE:-}${DBG_INIT:-}" ] || why="diagnostics"
  [ "${HARDEN-$HARDEN_DEFAULT}" = "$HARDEN_DEFAULT" ] || why="HARDEN set"
  [ "$LEN" -le "$WARM_SAMPLE_MAX" ] || why="sample larger than the warm sample disk"
  if [ -z "$why" ]; then
    { [ -f "$wc/READY" ] && [ -f "$wc/snap.mig" ] && [ ! -L "$wc/snap.mig" ]; } || why="no warm-up for $MEM MiB, $CPUS vCPU"
  fi
  if [ -z "$why" ]; then
    HARDEN=$HARDEN_DEFAULT
    [ "$(warm_meta "$MEM" "$CPUS")" = "$(cat "$wc/META" 2>/dev/null)" ] || why="warm-up of another image, QEMU or machine"
  fi
  if [ -z "$why" ]; then WARMC=$wc; START=warm; else echo "== cold boot: $why"; fi
fi
cp --no-preserve=mode "$SAMPLE" "$W/sample.raw"
if [ -n "$WARMC" ]; then
  # the warm-up's sample disk has a fixed size; the guest reads LEN bytes of it
  truncate -s "$WARM_SAMPLE_MAX" "$W/sample.raw"
  # the run's settings, the clock and 32 bytes of fresh entropy for the restored guest (init)
  printf 'FILIA-GO %s %s filia.len=%s filia.type=%s filia.tool=%s filia.timeout=%s filia.net=1\n' \
    "$(date +%s)" "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" "$LEN" "$TYPE" "$TOOL" "$TIMEOUT" >"$W/params.raw"
  truncate -s 4096 "$W/params.raw"; chmod 0400 "$W/params.raw"
  [ -z "${UIDSLOT:-}" ] || setfacl -m "u:$(host_uid "$UIDSLOT"):r" "$W/params.raw"
  mkdir -m 0700 "$W/q"
  [ -z "${UIDSLOT:-}" ] || mapped setfacl -m "u:$UIDSLOT:rwx" "$W/q"
else
  truncate -s %512 "$W/sample.raw"
  [ "$LEN" -gt 0 ] || truncate -s 512 "$W/sample.raw"
fi
# read-only, for the caller and (ACL) this run's VM uid only; never 0444
chmod 0400 "$W/sample.raw"
[ -z "${UIDSLOT:-}" ] || setfacl -m "u:$(host_uid "$UIDSLOT"):r" "$W/sample.raw"
truncate -s 20G "$W/scratch.ext4"; mkfs.ext4 -q -F -O ^has_journal "$W/scratch.ext4"
truncate -s 20G "$W/results.raw"
for f in control trace output debug; do : >"$W/$f.log"; done
prepare_dir "$W"
export FILIA_DENY_BPF="$W/deny.bpf"     # the run's parser jails reuse it (jail.sh)
ph disks
VMFILES="$W/scratch.ext4 $W/results.raw $W/control.log $W/trace.log $W/output.log $W/debug.log"
# The models disk (TOOL=watermark or steganalysis): the installed models
# folder as a read-only ext4 image, made here from the host's folder (the
# guest checks every file's SHA-256 against installed.toml again before
# using it).
case $TOOL in watermark|steganalysis) MODELTOOL=1 ;; *) MODELTOOL=0 ;; esac
if [ "$MODELTOOL" = 1 ]; then
  # the image must have been bundled with the watermark runtime ([sandbox] watermark, bundle.sh);
  # bundles from before the switch have no line and always carry it
  case $(awk '$1 == "watermark" {print $2}' "$IMG/MANIFEST" 2>/dev/null) in
    none) echo "the image $IMG was bundled without the watermark runtime ([sandbox] watermark = \"off\"): bundle it again with watermark \"onnx\" or \"full\"" >&2; exit 2 ;;
  esac
  # the steganalysis tool came with the image recipe of 21 Dec 2026 (stego-detect, jpeglib)
  if [ "$TOOL" = steganalysis ]; then case $(awk '$1 == "steganalysis" {print $2}' "$IMG/MANIFEST" 2>/dev/null) in ''|none)
    echo "the image $IMG has no steganalysis tool (stego-detect): bundle it again from this source (watermark \"onnx\" or \"full\")" >&2; exit 2 ;;
  esac; fi
  MODELS=${MODELS:-${FILIA_MODELS:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/models}}
  [ -f "$MODELS/installed.toml" ] || { echo "no installed models in $MODELS (filia models install BUNDLE)" >&2; exit 2; }
  msize=$(( $(du -sbL "$MODELS" | cut -f1) / 1048576 * 11 / 10 + 32 ))M
  mkfs.ext4 -q -F -O ^has_journal -L filia-models -d "$MODELS" "$W/models.ext4" "$msize"
  chmod 0400 "$W/models.ext4"
  [ -z "${UIDSLOT:-}" ] || setfacl -m "u:$(host_uid "$UIDSLOT"):r" "$W/models.ext4"
fi
# the audio analyser came with the image recipe of 26 Dec 2026 (filia-audio-analyze)
if [ "$TOOL" = audio ]; then case $(awk '$1 == "audio" {print $2}' "$IMG/MANIFEST" 2>/dev/null) in ''|none)
  echo "the image $IMG has no audio analyser (filia-audio-analyze): bundle it again from this source" >&2; exit 2 ;;
esac; fi

# --- the network: always on (NET=0 only for diagnosing) -------------------------
NET=${NET:-1}
if [ "$NET" = 1 ]; then
  POOL=${FILIA_SINK_DIR:-${TMPDIR:-/tmp}/filia-sink-$(id -un)}
  pool_alive() {
    [ -f "$POOL/ready" ] && [ ! -e "$POOL/draining" ] && [ -f "$POOL/pid" ] \
      && kill -0 "$(tr -cd 0-9 <"$POOL/pid")" 2>/dev/null \
      && [ $(( $(date +%s) - $(stat -c %Y "$POOL/io/control.log") )) -le 6 ]
  }
  # The shared sink if it is there and ready: maintain first (recycle,
  # drain, restart a dead one), then hold its lock shared for the whole run
  # (fd 7, beside the pool's folder: it survives a recycling). Otherwise a
  # sink of this run's own, unless SINK=shared was asked for.
  WANT=${SINK:-}
  if [ "$WANT" != own ]; then
    [ -d "$POOL" ] && "$HERE/sink-pool.sh" maintain
    SINK=own
    if pool_alive; then
      exec 7>"$POOL.lock"; flock -s 7
      if pool_alive; then SINK=shared; else exec 7>&-; fi
    fi
    [ "$WANT" = shared ] && [ "$SINK" != shared ] && { echo "no shared sink ready (sink-pool.sh start)" >&2; exit 2; }
  fi
  : >"$W/sample.pcap"; VMFILES="$VMFILES $W/sample.pcap"
  mkdir -m 0700 "$W/net"
  if [ "$SINK" = shared ]; then
      # a free slot, held for the whole run (fd 8; QEMU does not inherit it)
      slots=$(tr -cd 0-9 <"$POOL/slots"); SS=""
      while [ -z "$SS" ]; do
        i=0; while [ "$i" -lt "$slots" ]; do
          exec 8>"$POOL/slot$i.lock"
          if flock -n 8; then SS=$i; break; fi
          i=$((i + 1))
        done
        [ -n "$SS" ] || sleep 0.1
      done
      # a fresh network namespace and services in that slot, for this run
      mark=$(wc -l <"$POOL/io/control.log")
      "$HERE/sink-pool.sh" send reset "$SS" "$RUN"
      t0=$(date +%s)
      until tail -n +"$((mark + 1))" "$POOL/io/control.log" | grep -q "^FILIA:slot $SS ready $RUN"; do
        if [ $(( $(date +%s) - t0 )) -ge "${SINK_RESET_LIMIT:-20}" ]; then
          # a busy host, or a sink that hangs: it is retired, and this run takes a sink of its own
          # (the sample VM has not started yet: nothing of the sample has run)
          echo "slot $SS did not reset" >"$POOL/recycle"
          [ "$WANT" = shared ] && { echo "sink slot $SS did not reset" >&2; exit 1; }
          echo "== network: sink slot $SS did not reset in time, a sink of this run's own instead"
          SINK=own; exec 8>&- 7>&-; break
        fi
        sleep 0.05
      done
  fi
  case $SINK in
    shared)
      WIRE=$POOL/sock/slot$SS.sock
      # this run's VM uid may connect to the slot's socket (taken off at the end)
      if [ -n "${UIDSLOT:-}" ]; then sock_acl "u:$UIDSLOT:rw" "$WIRE"; ACL_SOCK=$WIRE; fi
      ph sink_ready
      echo "== network: shared sink, slot $SS, run $RUN" ;;
    own)
      SS=0; RUN=boot
      SSLOT=""; [ -n "${UIDSLOT:-}" ] && SSLOT=$((UIDSLOT + 32768))
      [ -z "$SSLOT" ] || [ "$SSLOT" -lt "${SUB#*:}" ] || SSLOT=$((UIDSLOT + 1))
      # the sink's uid makes its socket in sock/ and writes its files in
      # net/; the sample's uid only passes through sock/ to the socket (ACL,
      # below): both folders stay closed to every other uid
      mkdir -m 0700 "$W/sock"
      grant_x "$W" "$SSLOT"; grant_x "$W/net" "$SSLOT"; grant_x "$W/sock" "${UIDSLOT:-}"
      SINKFILES=""
      for f in sink-control sink-dns sink-tcp; do : >"$W/net/$f.log"; SINKFILES="$SINKFILES $W/net/$f.log"; done
      : >"$W/net/sink.pcap"; SINKFILES="$SINKFILES $W/net/sink.pcap"
      if [ -n "$SSLOT" ]; then
        # shellcheck disable=SC2086
        slot_files "$SSLOT" $SINKFILES
        mapped setfacl -m "u:$SSLOT:rwx" "$W/sock"
      fi
      BINDS="--bind $W/net/sink-control.log /vm/io/control.log --bind $W/net/sink-dns.log /vm/io/dns.log \
--bind $W/net/sink-tcp.log /vm/io/tcp.log --bind $W/net/sink.pcap /vm/io/slot0.pcap --bind $W/sock /vm/sock"
      APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 filia.role=sink filia.slots=1"
      DEVS="-device $SER $(console 0 io/control.log) $(console 1 io/dns.log) $(console 2 io/tcp.log) \
-netdev stream,id=n0,server=on,addr.type=unix,addr.path=/vm/sock/slot0.sock \
-object filter-dump,id=d0,netdev=n0,file=/vm/io/slot0.pcap \
-device $NETDEV,netdev=n0,mac=52:54:00:00:03:00"
      # exec: $! is the timeout process, and stopping it ends the chain to QEMU
      (VM_CPUS=1 EXEC=exec launch "$W" "$SSLOT" "$IMG/sink.ext4" "$IMG/sink-vmlinuz" "$IMG/sink-initrd" 384 $((TIMEOUT + 60))) \
        >"$W/net/sink-qemu.log" 2>&1 &
      SINK_PID=$!
      # (2 s as a rule; 17 s seen on a busy host, 2 Jan 2027)
      t0=$(date +%s); until grep -q '^FILIA:sink ready' "$W/net/sink-control.log" 2>/dev/null; do
        grep -q '^FILIA:error' "$W/net/sink-control.log" 2>/dev/null && { echo "sink VM failed:" >&2; grep -a '^FILIA:error' "$W/net/sink-control.log" | cat -v >&2; exit 1; }
        if [ $(( $(date +%s) - t0 )) -ge 60 ] || ! kill -0 "$SINK_PID" 2>/dev/null; then
          echo "sink VM did not come up:" >&2; cat -v "$W/net/sink-qemu.log" "$W/net/sink-control.log" >&2; exit 1
        fi
        sleep 0.05
      done
      WIRE=$W/sock/slot0.sock
      [ -n "${UIDSLOT:-}" ] && sock_acl "u:$UIDSLOT:rw" "$WIRE"
      ph sink_ready
      echo "== network: own sink VM" ;;
    *) echo "SINK: shared or own" >&2; exit 2 ;;
  esac
fi

# --- the sample VM -------------------------------------------------------------
# shellcheck disable=SC2086
slot_files "${UIDSLOT:-}" $VMFILES
MODELDISK=""
[ "$MODELTOOL" = 1 ] && MODELDISK="$(disk models /vm/models.ext4 on)"
BINDS="--ro-bind $W/sample.raw /vm/sample.raw --bind $W/scratch.ext4 /vm/scratch.ext4 \
--bind $W/results.raw /vm/results.raw --bind $W/control.log /vm/control.log \
--bind $W/trace.log /vm/trace.log --bind $W/output.log /vm/output.log --bind $W/debug.log /vm/debug.log"
# The guest kernel hardened for the viewers under test (review B4): no
# 32-bit entry, no vsyscall, no slab merging, memory cleared on alloc (not
# on free: in a single-use VM that is discarded it buys little and costs
# boot time and keeps all guest RAM resident, measured 18 Dec 2026), random
# kernel stack offsets, an oops or warning is a panic (failed
# kernel exploits oops: the run ends incomplete with a guest-kernel-fault
# item), lockdown, only signed modules.
HARDEN=${HARDEN-$HARDEN_DEFAULT}
APPEND="console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/filia/init panic=-1 quiet loglevel=3 $HARDEN \
filia.len=$LEN filia.type=$TYPE filia.tool=$TOOL filia.timeout=$TIMEOUT"
[ -n "${DEBUG:-}" ] && APPEND="$APPEND console=ttyS0"
if [ "$MODELTOOL" = 1 ]; then
  BINDS="$BINDS --ro-bind $W/models.ext4 /vm/models.ext4"
  APPEND="$APPEND filia.models=1${WMTYPES:+ filia.wmtypes=$WMTYPES}"
fi
# diagnostic switches for init (DBG="hide=0 sysctl=0 nosuid=0")
for d in ${DBG_INIT:-}; do case $d in hide=0|sysctl=0|nosuid=0) APPEND="$APPEND filia.dbg_$d" ;; *) echo "DBG_INIT: hide=0 sysctl=0 nosuid=0" >&2; exit 2 ;; esac; done
[ -n "${TRACE:-}" ] && { [ "$TRACE" = strace ] || { echo "TRACE: strace or empty" >&2; exit 2; }; APPEND="$APPEND filia.trace=strace"; }
DEVS="$(disk sample /vm/sample.raw on) $(disk scratch /vm/scratch.ext4 off) $(disk results /vm/results.raw off) $MODELDISK \
-device $SER $(console 0 control.log) $(console 1 trace.log) $(console 2 output.log)"
if [ "$NET" = 1 ]; then
  BINDS="$BINDS --bind $W/sample.pcap /vm/sample.pcap --bind $WIRE /vm/wire.sock"
  APPEND="$APPEND filia.net=1"
  DEVS="$DEVS -netdev stream,id=n0,server=off,addr.type=unix,addr.path=/vm/wire.sock \
-object filter-dump,id=d0,netdev=n0,file=/vm/sample.pcap \
-device $NETDEV,netdev=n0,mac=52:54:00:12:34:56"
fi
COLD_BINDS=$BINDS; COLD_APPEND=$APPEND; COLD_DEVS=$DEVS
if [ -n "$WARMC" ]; then
  # the warm-up's machine (vmlib.sh warm_*), this run's files, and the snapshot (read-only)
  BINDS="$BINDS --ro-bind $W/params.raw /vm/params.raw --bind $W/q /vm/q"
  APPEND=$(warm_append)
  DEVS=$(warm_devs "stream,id=n0,server=off,addr.type=unix,addr.path=/vm/wire.sock")
fi
ph vm_start
T0=$(date +%s.%N)
: >"$W/items.slice"
set +e
# in the background and waited for, so that a signal to this script (Ctrl-C)
# reaches its trap at once and the trap can stop the VM (a foreground VM
# would keep the script waiting until its time limit)
if [ -n "$WARMC" ]; then
  (WARM_SNAP=$WARMC/snap.mig QEXTRA="$WARM_QEXTRA -incoming defer" EXEC=exec \
    launch "$W" "${UIDSLOT:-}" "$IMG/rootfs.ext4" "$IMG/vmlinuz" "$IMG/initrd" "$MEM" $((TIMEOUT + 60))) 2>"$W/qemu.err" &
  VM_PID=$!
  # restore: the RAM from the snapshot (mapped-ram), then run; the guest's init finds this run's
  # (self-announcement after the "migration": one round at once, while the guest's card is still
  # down, so it sends nothing. With QEMU's default rounds the guest sent a gratuitous ARP after
  # init had set its address: a net-arp item no booted VM shows. announce-rounds 0 made QEMU 11.2
  # crash at the guest's power-off, exit 139.)
  # params disk, sets the clock, reseeds its random generator and goes on.
  i=0; until [ -S "$W/q/qmp.sock" ] || [ $i -ge 1000 ] || ! kill -0 "$VM_PID" 2>/dev/null; do i=$((i + 1)); sleep 0.01; done
  if [ -S "$W/q/qmp.sock" ] && { [ -z "${UIDSLOT:-}" ] || sock_acl "u:0:rw" "$W/q/qmp.sock"; } \
     && python3 -I "$HERE/../android-spike/tools/qmp.py" "$W/q/qmp.sock" \
       '{"execute":"migrate-set-capabilities","arguments":{"capabilities":[{"capability":"mapped-ram","state":true}]}}' \
       '{"execute":"migrate-set-parameters","arguments":{"announce-rounds":1,"announce-initial":1,"announce-max":1,"announce-step":1}}' \
       '{"execute":"migrate-incoming","arguments":{"uri":"file:/vm/snap.mig"}}' wait-migration '{"execute":"cont"}' \
       >/dev/null 2>>"$W/qemu.err"; then
    :
  else
    # the guest never ran: nothing of this run is touched; boot it the usual way instead
    echo "== warm restore failed: cold boot (escaped)"; tail -3 "$W/qemu.err" | cut -c1-200 | cat -v
    kill "$VM_PID" 2>/dev/null; wait "$VM_PID" 2>/dev/null; VM_PID=""
    START=cold-after-failed-restore; BINDS=$COLD_BINDS; APPEND=$COLD_APPEND; DEVS=$COLD_DEVS
  fi
fi
if [ -z "$VM_PID" ]; then
  (EXEC=exec launch "$W" "${UIDSLOT:-}" "$IMG/rootfs.ext4" "$IMG/vmlinuz" "$IMG/initrd" "$MEM" $((TIMEOUT + 60))) 2>>"$W/qemu.err" &
  VM_PID=$!
fi
wait "$VM_PID"
RC=$?
VM_PID=""
set -e
T1=$(date +%s.%N)
ph vm_end
# the VM is gone: its files are the caller's again
# shellcheck disable=SC2086
[ -n "${UIDSLOT:-}" ] && give_back $VMFILES

# --- the sink's side of this run -------------------------------------------------
if [ "$NET" = 1 ]; then
  if [ "$SINK" = shared ]; then
    sleep 0.2   # the sink logs a connection when it closes
    # The shared sink's logs and capture were written by a sink that any
    # earlier sample may have taken over (section 7): the run's lines and
    # its time window of the capture are cut out in the parser jail, with
    # the pool's files read-only and only this run's three output files
    # writable (each made here, bound on its own: no folder, no links).
    for f in sink-dns.log sink-tcp.log sink.pcap; do : >"$W/net/$f"; done
    # shellcheck disable=SC2016
    parse_jail --ro-bind "$HERE/pcap-slice.py" /pcap-slice.py --ro-bind "$POOL/io/dns.log" /in/dns.log \
      --ro-bind "$POOL/io/tcp.log" /in/tcp.log --ro-bind "$POOL/io/slot$SS.pcap" /in/slot.pcap \
      --bind "$W/net/sink-dns.log" /out/sink-dns.log --bind "$W/net/sink-tcp.log" /out/sink-tcp.log \
      --bind "$W/net/sink.pcap" /out/sink.pcap -- /bin/sh -c '
        grep -a "^s$1 $2 " /in/dns.log >/out/sink-dns.log
        grep -a "^FILIA-TCP s$1 $2 " /in/tcp.log >/out/sink-tcp.log
        python3 -I /pcap-slice.py /in/slot.pcap /out/sink.pcap "$3" "$4" >/dev/null || exit 3
        exit 0' filia-slice "$SS" "$RUN" "$T0" "$(awk "BEGIN{printf \"%.3f\", $T1 + 0.5}")" \
      || echo "net-unreadable sink-slice-rc-$?" >>"$W/items.slice"
    ( flock 9; n=$(tr -cd 0-9 <"$POOL/runs"); echo $(( ${n:-0} + 1 )) >"$POOL/runs" ) 9>"$POOL/runs.lock"
  else
    stop_sink
    # shellcheck disable=SC2086
    [ -n "${SSLOT:-}" ] && give_back $SINKFILES
  fi
  cp "$W/sample.pcap" "$W/net/sample.pcap"
fi

ph sink_side
# --- was the run complete? (review A20: an incomplete run is never clean) -----
: >"$W/items.run"
ctl=$(tr -d '\r' <"$W/control.log" | grep -a '^FILIA:' | sed 's/^FILIA:\([a-z]*\).*/\1/' | tr '\n' ' ')
# ready, start, exit and done must all come, in this order
if printf '%s\n' "$ctl" | grep -qE '(^| )ready( .*)? start( .*)? exit( .*)? done( |$)'; then complete=1; else complete=0; fi
[ "$RC" = 0 ] || complete=0
# 126/127: the program could not be started (not executable, not found)
pe=$(tr -d '\r' <"$W/control.log" | sed -n 's/^FILIA:exit \([0-9]*\).*/\1/p' | head -1)
case $pe in 126|127) echo "program-not-run rc=$pe" >>"$W/items.run" ;; esac
if [ "$complete" = 0 ]; then
  echo "run-incomplete qemu=$RC control=$(echo "$ctl" | tr ' ' ',')" >"$W/items.run"
fi
grep -aqE 'Kernel panic|Oops|BUG:|general protection fault|WARNING: CPU' "$W/control.log" \
  && echo "guest-kernel-fault" >>"$W/items.run"
# what the program left running after it ended (A12: daemonising is a finding)
sv=$(tr -d '\r' <"$W/control.log" | sed -n 's/^FILIA:survivors \([0-9]*\).*/\1/p' | head -1)
[ "${sv:-0}" -gt 0 ] && echo "survivors" >>"$W/items.run"

echo "== qemu exit $RC, wall $(awk "BEGIN{printf \"%.2f\", $T1 - $T0}") s ($MACHINE, ${MEM} MiB, $CPUS vCPU, $START)$( [ "$complete" = 1 ] || echo ', RUN INCOMPLETE')"
[ -s "$W/qemu.err" ] && { echo "== qemu messages (escaped)"; head -5 "$W/qemu.err" | cut -c1-200 | cat -v; }
echo "== control (kernel messages and FILIA: lines from init)"
tr -d '\r' <"$W/control.log" | head -20 | cat -v
echo "== program output (escaped, first 20 lines)"
# (the steganalysis lines carry a heatmap: cut, stego-report.py shows them in full)
head -20 "$W/output.log" | if [ "$TOOL" = steganalysis ]; then cut -c1-240; else cat; fi | cat -v
if [ "$TOOL" = watermark ]; then
  # the detectors' JSON lines, read in the parser jail (written in the VM)
  echo "== watermark detectors (wm-report.py)"
  : >"$W/items.wm"; : >"$W/analysis.json"
  parse_jail --ro-bind "$HERE/wm-report.py" /wm-report.py --ro-bind "$W/output.log" /o.log \
    --bind "$W/items.wm" /items --bind "$W/analysis.json" /analysis.json -- \
    /usr/bin/python3 -I /wm-report.py /o.log /items /analysis.json
  cat "$W/items.wm" >>"$W/items.run"
fi
if [ "$TOOL" = steganalysis ]; then
  # the model's JSON lines, read in the parser jail (written in the VM)
  echo "== steganalysis (stego-report.py; experimental, uncalibrated)"
  : >"$W/items.stego"; : >"$W/stego.json"
  parse_jail --ro-bind "$HERE/stego-report.py" /stego-report.py --ro-bind "$W/output.log" /o.log \
    --bind "$W/items.stego" /items --bind "$W/stego.json" /stego.json -- \
    /usr/bin/python3 -I /stego-report.py /o.log /items /stego.json
  cat "$W/items.stego" >>"$W/items.run"
  [ -z "${STEGO_JSON:-}" ] || cp "$W/stego.json" "$STEGO_JSON"
  cp "$W/stego.json" "$W/analysis.json"
fi
if [ "$TOOL" = audio ]; then
  # the analyser's JSON, read in the parser jail (written in the VM)
  echo "== audio analysis (audio-report.py)"
  : >"$W/items.audio"; : >"$W/analysis.json"
  parse_jail --ro-bind "$HERE/audio-report.py" /audio-report.py --ro-bind "$W/output.log" /o.log \
    --bind "$W/items.audio" /items --bind "$W/analysis.json" /analysis.json -- \
    /usr/bin/python3 -I /audio-report.py /o.log /items /analysis.json
  cat "$W/items.audio" >>"$W/items.run"
fi
ph analysis_reports
echo "== results (tar listing, read in the parser jail)"
parse_jail --ro-bind "$W/results.raw" /r.tar -- /usr/bin/tar -tvf /r.tar 2>&1 | head -20 | cat -v
# the audio analysis' spectrograms: raw levels (FSPG, width, height, bytes), never an image;
# only regular files of that name, at most 1 MiB each, 16 of them; the host draws the PNG
if [ "$TOOL" = audio ] && [ -n "${RESULT_DIR:-}" ]; then
  mkdir -p "$W/spec"
  parse_jail --ro-bind "$W/results.raw" /r.tar --bind "$W/spec" /out -- \
    /usr/bin/tar -xf /r.tar -C /out --no-same-owner --no-same-permissions --wildcards \
    --no-wildcards-match-slash 'out/spectrogram-*.lvl' 2>/dev/null || true
  n=0
  for f in "$W"/spec/out/spectrogram-*.lvl; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    b=$(basename "$f")
    case $b in spectrogram-[0-9].lvl|spectrogram-[0-9][0-9].lvl) ;; *) continue ;; esac
    [ "$(stat -c %s "$f")" -le 1048576 ] || continue
    [ "$n" -lt 16 ] || break
    cp "$f" "$RESULT_DIR/$b"; n=$((n + 1))
  done
fi
if [ -n "${OUTDIR:-}" ]; then
  mkdir -p "$OUTDIR"
  parse_jail --ro-bind "$W/results.raw" /r.tar --bind "$OUTDIR" /out -- \
    /usr/bin/tar -xf /r.tar -C /out --no-same-owner --no-same-permissions 2>/dev/null || true
fi

# --- what the run did: sensor, scratch disk, network; then the baseline ---------
: >"$W/items.trace"; : >"$W/items.net"
ph results_listing
rep_trace() {
  if [ "${TRACE:-}" = strace ]; then
    echo "== trace: strace, $(wc -l <"$W/trace.log") lines (not summarised)"
  else
    echo "== sensor (trace-report.sh)"
    "$HERE/trace-report.sh" "$W/trace.log" "$W/items.trace"
  fi
}
rep_fs() {
  echo "== written in the VM outside the extraction folder (scratch-report.sh)"
  "$HERE/scratch-report.sh" "$W/scratch.ext4" "$W/items.fs" "$TYPE"
}
rep_net() {
  [ "$NET" = 1 ] || return 0
  echo "== network (net-report.sh: both ends of the wire and the sink's logs)"
  "$HERE/net-report.sh" "$W/net" "$W/items.net" | tee "$W/net/report.txt"
  # an anomaly retires the shared sink (sink-pool.sh maintain recycles it)
  if [ "$SINK" = shared ] && grep -q '^  WIRE:' "$W/net/report.txt"; then
    echo "run $RUN: the two captures differ" >"$POOL/recycle"
  fi
}
# The three reports at the same time (each reads only its own input and writes only its own
# items file, each in its own parser jail; output shown in the usual order): 10.3 s one after
# another, 5.2 s together on an open run of a JPEG, identical items (report "Scan acceleration",
# 2 Jan 2027). FILIA_PAR_REPORTS=0: one after another, as before.
if [ "${FILIA_PAR_REPORTS:-1}" = 1 ]; then
  rep_trace >"$W/rep.trace" 2>&1 & rp1=$!
  rep_fs >"$W/rep.fs" 2>&1 & rp2=$!
  rep_net >"$W/rep.net" 2>&1 & rp3=$!
  rrc=0; wait $rp1 || rrc=1; wait $rp2 || rrc=1; wait $rp3 || rrc=1
  cat "$W/rep.trace" "$W/rep.fs" "$W/rep.net"
  [ "$rrc" = 0 ] || { echo "a report failed" >&2; exit 1; }
  ph trace_report; ph scratch_report
else
  rep_trace
  ph trace_report
  rep_fs
  ph scratch_report
  rep_net
fi
ph net_report
cat "$W/items.run" "$W/items.trace" "$W/items.fs" "$W/items.net" "$W/items.slice" | sort -u >"$W/items"
[ -n "${ITEMS_TO:-}" ] && cp "$W/items" "$ITEMS_TO"
# Never subtracted by a baseline (review A22): what no viewer may do on any
# file, however often it was seen on harmless ones.
NEVER='^(run-incomplete|program-not-run|guest-kernel-fault|trace-incomplete|scratch-unreadable|net-unreadable|privilege|fs-canary|fs-setid|fs-root-owned|fs-odd-name|open-sensitive|crash |setid |call (bpf|init_module|finit_module|delete_module|kexec_load|kexec_file_load)|exec /(tmp|sandbox|home|dev/shm)/)'
BL=${BASELINE:-$IMG.baseline}/$TOOL-$TYPE.items
grep -E "$NEVER" "$W/items" >"$W/items.never" || true
if [ -f "$BL" ]; then
  grep -vE "$NEVER" "$W/items" | comm -23 - "$BL" | sort -u - "$W/items.never" >"$W/items.new"
  echo "== new this time: $(wc -l <"$W/items.new") (and $(grep -vE "$NEVER" "$W/items" | comm -12 - "$BL" | wc -l) that $TOOL always shows on a $TYPE file)"
  cat -v "$W/items.new" | sed 's/^/  /'
else
  echo "== no baseline for $TOOL on $TYPE ($BL): all $(wc -l <"$W/items") items are shown above (baseline.sh)"
fi
if [ -n "${RESULT_DIR:-}" ]; then
  if [ -f "$BL" ]; then cp "$W/items.new" "$RESULT_DIR/new"; known=$(grep -vE "$NEVER" "$W/items" | comm -12 - "$BL" | wc -l); bl=yes
  else cp "$W/items" "$RESULT_DIR/new"; known=0; bl=no; fi
  cp "$W/items" "$RESULT_DIR/items"
  [ ! -f "$W/analysis.json" ] || cp "$W/analysis.json" "$RESULT_DIR/analysis.json"
  { echo "complete $complete"; echo "qemu_rc $RC"; echo "program_exit ${pe:--}"
    echo "wall $(awk "BEGIN{printf \"%.2f\", $T1 - $T0}")"; echo "baseline $bl"; echo "known $known"
    echo "sink $( [ "$NET" = 1 ] && echo "$SINK" || echo none)"; echo "tool $TOOL"; echo "type $TYPE"
    echo "mem $MEM"; echo "timeout $TIMEOUT"; echo "start $START"; } >"$RESULT_DIR/status.part"
  mv "$RESULT_DIR/status.part" "$RESULT_DIR/status"
fi
[ -n "${DEBUG:-}" ] && { echo "== debug (serial, last 15 lines)"; tail -15 "$W/debug.log" | cat -v; }
if [ -n "${FILIA_PHASES:-}" ]; then
  ph end
  # the guest's own uptime stamps (init: boot, ready, sensor, done) and the viewers' times
  tr -d '\r' <"$W/control.log" | sed -n 's/^FILIA:\(boot\|ready\|sensor\|done\) \([0-9.]*\).*/guest_\1 \2/p' >>"$FILIA_PHASES"
  # (written in the guest: escaped, cut)
  grep -a '^FILIA-TOOL ' "$W/output.log" | cut -c1-120 | cat -v | sed 's/^/tool /' >>"$FILIA_PHASES" || true
  [ -z "${FILIA_TRACE_COPY:-}" ] || cp "$W/trace.log" "$FILIA_TRACE_COPY"
fi
[ "${KEEP:-0}" = 1 ] && echo "kept: $W"
exit 0
