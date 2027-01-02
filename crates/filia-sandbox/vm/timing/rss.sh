#!/bin/sh
# rss.sh OUT: every 0.5 s the RSS (KiB) and -m of every FILia sample QEMU (timing study, 2 Jan 2027):
#   "epoch pid rss_kib mem_mib tool type" per line; stop it with kill.
while :; do
  ps -eo pid=,rss=,args= | awk -v t=$(date +%s.%N) '/qemu-system-x86_64/ && /filia.tool=/ { m=""; tool=""; for(i=1;i<=NF;i++){ if($i=="-m") m=$(i+1); if($i ~ /^filia.tool=/) tool=substr($i,12); if ($i ~ /^filia.type=/) ty=substr($i,12)} print t, $1, $2, m, tool, ty }'
  sleep 0.5
done >>"$1"
