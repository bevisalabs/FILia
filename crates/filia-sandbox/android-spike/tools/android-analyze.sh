#!/system/bin/sh
# FILia Android analysis of one delivered file, run inside the guest as root (own-qemu.sh analyze;
# it reaches the guest on the read-only sample disk). Four phases, as a phone and its apps would
# open the file: media scan, thumbnail through MediaProvider, VIEW intent, the helper (every parser
# API that fits the type, PdfRenderer for PDFs). Per phase: which processes read or mapped the file
# (kprobes with BTF-typed arguments on vfs_read, vfs_iter_read, do_mmap, filtered on the file
# name, in a private tracefs instance with tgid). A phase ends when its trace is quiet, not after
# a fixed wait. One line per phase:  PHASE <name> | <result> | readers: <process>(<events>) ...
P=$1; N=${P##*/}
T=/sys/kernel/tracing/instances/fsp
if [ ! -d $T ]; then
  for p in vfs_read:rd vfs_iter_read:ird do_mmap:mm; do
    echo "p:fsp/${p#*:} ${p%:*} name=file->f_path.dentry->d_name.name:string" >> /sys/kernel/tracing/kprobe_events
  done
  mkdir $T && echo 1 > $T/options/record-tgid && echo 8192 > $T/buffer_size_kb
fi
for f in $T/events/fsp/*/filter; do echo "name == \"$N\"" > $f; done

ext=$(echo "${N##*.}" | tr A-Z a-z)
case $ext in
  png) mime=image/png; kind=images ;; jpg|jpeg) mime=image/jpeg; kind=images ;; webp) mime=image/webp; kind=images ;;
  heic|heif) mime=image/heic; kind=images ;; avif) mime=image/avif; kind=images ;; gif) mime=image/gif; kind=images ;;
  mp4|m4v) mime=video/mp4; kind=video ;; mkv) mime=video/x-matroska; kind=video ;; webm) mime=video/webm; kind=video ;;
  3gp) mime=video/3gpp; kind=video ;; mp3) mime=audio/mpeg; kind=audio ;; flac) mime=audio/flac; kind=audio ;;
  ogg|opus) mime=audio/ogg; kind=audio ;; wav) mime=audio/wav; kind=audio ;; m4a) mime=audio/mp4; kind=audio ;;
  pdf) mime=application/pdf; kind= ;; zip) mime=application/zip; kind= ;; *) mime=application/octet-stream; kind= ;;
esac

# SETTLE_STEP (s, default 1) and SETTLE_SAME (default 2): a phase is quiet after SETTLE_SAME
# unchanged checks SETTLE_STEP apart, at most 20 s (timing study, 2 Jan 2027: own-qemu.sh passes them)
STEP=${SETTLE_STEP:-1}; SAME=${SETTLE_SAME:-2}
case $STEP in ''|*[!0-9.]*) STEP=1 ;; esac; case $SAME in ''|*[!0-9]*) SAME=2 ;; esac
up() { cut -d' ' -f1 /proc/uptime; }
settle() {   # until the trace line count is unchanged for SAME checks (max 20 s)
  last=-1; same=0; s0=$(up)
  while [ "$(awk -v a="$s0" -v b="$(up)" 'BEGIN{print (b - a < 20)}')" = 1 ]; do
    c=$(wc -l < $T/trace)
    if [ "$c" = "$last" ]; then same=$((same + 1)); [ $same -ge $SAME ] && return; else same=0; last=$c; fi
    sleep $STEP
  done
}
# Only events with a file name count: do_mmap is also called for memory without a file, the name
# is then "(fault)", and the kernel's filter compared what the event before had left in the buffer.
# Until 2 Jan 2027 any process that got memory during a phase could so be listed as a reader of
# the sample (servicemanager, netd, the network stack, even this script's own wc and sh).
readers() {  # tgid -> process name (cmdline, else comm), with event counts
  awk '/ name="/ && match($0, /\( *[0-9]+\)/) { t = substr($0, RSTART + 1, RLENGTH - 2); gsub(/ /, "", t); n[t]++ }
       END { for (t in n) print n[t], t }' $T/trace | sort -rn | while read c t; do
    nm=$({ tr '\0' ' ' < /proc/$t/cmdline; } 2>/dev/null | cut -d' ' -f1)
    [ -n "$nm" ] || nm="exited:$t"   # short-lived (the helper, app_process): gone before the summary
    printf '%s(%s) ' "${nm##*/}" "$c"
  done
}
phase() {    # NAME CMD...
  name=$1; shift
  echo > $T/trace; echo 1 > $T/events/fsp/enable
  t0=$(up)
  out=$("$@" 2>&1 | tr '\n' ' ' | head -c 300)
  t1=$(up)
  settle; echo 0 > $T/events/fsp/enable
  echo "PHASE $name | $out | readers: $(readers)"
  echo "TIMING $name command $(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b - a}') settle $(awk -v a="$t1" -v b="$(up)" 'BEGIN{printf "%.2f", b - a}')"
}

phase scan content call --uri content://media/external/file --method scan_file --arg "$P"
id=""; i=0
while [ -z "$id" ] && [ $i -lt 30 ]; do
  id=$(content query --uri content://media/external/file --projection _id --where "_display_name='$N'" 2>/dev/null | grep -oE '_id=[0-9]+' | head -1 | cut -d= -f2)
  [ -n "$id" ] || sleep 1; i=$((i + 1))
done
echo "media id: ${id:-none}, mime: $mime"
if [ -n "$kind" ] && [ -n "$id" ]; then
  u=content://media/external/$kind/media/$id/thumbnail; [ $kind = audio ] && u=content://media/external/audio/media/$id/albumart
  phase thumbnail sh -c "content read --uri $u > /data/local/tmp/thumb.bin; echo rc=\$? bytes=\$(stat -c %s /data/local/tmp/thumb.bin)"
fi
echo "VIEW handlers: $(cmd package query-activities --brief -a android.intent.action.VIEW -t $mime -d content://media/external/file/${id:-0} 2>/dev/null | grep / | tr '\n' ' ')"
phase view am start -W -a android.intent.action.VIEW -t $mime --grant-read-uri-permission -d content://media/external/file/${id:-0}
input keyevent KEYCODE_HOME >/dev/null 2>&1
[ -f /data/local/tmp/filia-helper.dex ] && phase helper sh -c "CLASSPATH=/data/local/tmp/filia-helper.dex app_process /system/bin org.filia.Helper all '$P'"
echo "crash buffer: $(logcat -d -b crash 2>/dev/null | grep -c 'F DEBUG') lines; tombstones: $(ls /data/tombstones 2>/dev/null | grep -vc pb)"
