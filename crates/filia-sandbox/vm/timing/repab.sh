#!/bin/bash
# repab.sh KEPTDIR TYPE REPS (timing study, 2 Jan 2027): the three host reports of run-one.sh on
# one run folder kept with KEEP=1 (harmless files only), one after another
# vs at the same time (interleaved), wall seconds each
K=$1; TY=$2; N=$3; V=$(cd "$(dirname "$0")/.." && pwd)
export FILIA_DENY_BPF=$K/deny.bpf
O=$(mktemp -d); trap 'rm -rf "$O"' EXIT
t() { date +%s.%N; }
for i in $(seq 1 $N); do
  a=$(t)
  nice -n 5 $V/trace-report.sh $K/trace.log $O/ab.t >/dev/null 2>&1
  nice -n 5 $V/scratch-report.sh $K/scratch.ext4 $O/ab.f $TY >/dev/null 2>&1
  nice -n 5 $V/net-report.sh $K/net $O/ab.n >/dev/null 2>&1
  b=$(t)
  nice -n 5 $V/trace-report.sh $K/trace.log $O/ab.t2 >/dev/null 2>&1 & p1=$!
  nice -n 5 $V/scratch-report.sh $K/scratch.ext4 $O/ab.f2 $TY >/dev/null 2>&1 & p2=$!
  nice -n 5 $V/net-report.sh $K/net $O/ab.n2 >/dev/null 2>&1 & p3=$!
  wait $p1 $p2 $p3
  c=$(t)
  same=$(cat $O/ab.t $O/ab.f $O/ab.n | md5sum | cut -c1-8)/$(cat $O/ab.t2 $O/ab.f2 $O/ab.n2 | md5sum | cut -c1-8)
  awk -v a=$a -v b=$b -v c=$c -v s=$same 'BEGIN{printf "sequential %.2f s  concurrent %.2f s  items %s\n", b-a, c-b, s}'
done
