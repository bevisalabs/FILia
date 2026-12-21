#!/bin/sh
# Is this CPU x86-64-v3 (Intel Haswell+, AMD Excavator/Zen+)? Android's userland and the
# Cuttlefish host programs are built for it (owner decision, 18 Dec 2026). Exit 1 with the
# missing flags otherwise; FORCE_CPU=1 only warns.
miss=""
for f in avx avx2 bmi1 bmi2 f16c fma abm movbe xsave; do
  grep -qw "$f" /proc/cpuinfo || miss="$miss $f"
done
[ -z "$miss" ] && exit 0
echo "this CPU is not x86-64-v3 (missing:$miss): Android guests need Haswell or newer (AMD: Excavator/Zen+)" >&2
[ "${FORCE_CPU:-0}" = 1 ] && exit 0
exit 1
