#!/bin/sh
# Summarises one network run (prototype): NET-DIR holds sample.pcap and
# sink.pcap (both ends of the wire, written by QEMU) and the sink's logs.
#   net-report.sh NET-DIR [ITEMS-OUT]
# ITEMS-OUT gets one item per line for the baseline: net-dns NAME,
# net-tcp IP:PORT, net-udp IP:PORT, net-arp IP, net-icmp, net-ip6.
# The captures come from a hostile guest, the sink's logs from a sink a
# sample may have taken over: the whole report (tcpdump, and the sed, awk and
# Python below that parse its output and the logs) re-runs itself in the
# parser jail (jail.sh: no network, no capabilities, FILia's seccomp filter,
# read-only view). The Rust version reads pcap itself. Every line shown is
# escaped (cat -v).
# A capture that cannot be read (no tcpdump on the host, a damaged file) is
# never a quiet "no network traffic": the report says so and writes the item
# "net-unreadable", which no baseline removes.
set -eu
D=$1; ITEMS=${2:-/dev/null}; HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/jail.sh"
if ! in_jail; then
  jailed_report net-report.sh net-unreadable "$ITEMS" --ro-bind "$HERE/net-report.sh" /report.sh \
    --ro-bind "$HERE/jail.sh" /jail.sh --ro-bind "$D" /in -- /bin/sh /report.sh /in /out
  exit 0
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
: >"$T/unread"
TCPDUMP=$(command -v tcpdump 2>/dev/null || true)
td() { # pcap filter...
  f=$1; shift
  [ -s "$D/$f" ] || return 0
  if [ -z "$TCPDUMP" ]; then echo "$f no-tcpdump" >>"$T/unread"; return 0; fi
  "$TCPDUMP" -nn -tt -r "$D/$f" "$@" 2>/dev/null || echo "$f tcpdump-rc-$?" >>"$T/unread"
}
S=10.0.2.15
td sample.pcap >"$T/all"
td sample.pcap "src host $S and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn" >"$T/syn"
td sample.pcap "arp and arp[6:2] == 1" >"$T/arp"
td sample.pcap "src host $S and udp and not port 53" >"$T/udp"
td sample.pcap "src host $S and icmp" >"$T/icmp"
# IPv6 without the kernel's own link-local housekeeping (neighbour and
# router discovery, multicast listener reports, which come behind a
# hop-by-hop header, so by address: from link-local or :: to link-local or
# link-local multicast)
LL="(src net fe80::/10 or src host ::) and (dst net ff02::/16 or dst net fe80::/10)"
td sample.pcap "ip6 and not ($LL)" >"$T/ip6"
td sample.pcap "ip6 and $LL" >"$T/nd"
td sample.pcap "src host $S and udp dst port 53" >"$T/dns"

n_sample=$(wc -l <"$T/all"); n_sink=$(td sink.pcap | wc -l)
echo "frames: sample end $n_sample, sink end $n_sink$( [ "$n_sample" = "$n_sink" ] && echo ' (equal)' || echo '  <- the two ends differ')"
echo "dns queries (wire):"
sed -n 's/.* \([0-9a-f]*+\{0,1\} \)\{0,1\}\(A\|AAAA\|TXT\|MX\|SRV\|PTR\|ANY\|HTTPS\)? \([^ ]*\) .*/  \2 \3/p' "$T/dns" | sort | uniq -c | cat -v
echo "dns queries (sink log):"
grep -a 'query\[' "$D/sink-dns.log" 2>/dev/null | sed 's/.*query\[\([A-Z]*\)\] \([^ ]*\) from.*/  \1 \2/' | sort | uniq -c | cat -v
echo "tcp connection attempts (SYN, target):"
awk '{print $5}' "$T/syn" | sed 's/:$//' | sort | uniq -c | cat -v
echo "arp requests (who-has):"
sed -n 's/.*who-has \([0-9.]*\).*/  \1/p' "$T/arp" | sort | uniq -c | cat -v
echo "udp (not dns):"
awk '{print $5}' "$T/udp" | sed 's/:$//' | sort | uniq -c | cat -v
echo "icmp: $(wc -l <"$T/icmp")   ipv6 frames: $(wc -l <"$T/ip6") (and $(wc -l <"$T/nd") of the guest kernel's own link-local discovery)"
echo "tcp received by the sink (target, first bytes):"
grep -a '^FILIA-TCP' "$D/sink-tcp.log" 2>/dev/null | while read -r _ _ _ _ _ to len first; do
  printf '  %s %s %s\n' "$to" "$len" "$(python3 -I -c 'import sys; b = bytes.fromhex(sys.argv[1][:120]); print("".join(chr(c) if 32 <= c < 127 else "." for c in b))' "${first#first=}" 2>/dev/null)"
done | cat -v
# the items, for the baseline (what this program always does)
# (set -e holds in this group: grep finding nothing must not end it before
# the items after it, as it did for net-icmp, net-ip6 when there was no ARP)
{
  sed 's/^/net-unreadable /' "$T/unread"
  sed -n 's/.* \(A\|AAAA\|TXT\|MX\|SRV\|PTR\|ANY\|HTTPS\)? \([^ ]*\) .*/net-dns \2/p' "$T/dns"
  awk '{print $5}' "$T/syn" | sed 's/:$//; s/^\(.*\)\.\([0-9]*\)$/net-tcp \1:\2/'
  awk '{print $5}' "$T/udp" | sed 's/:$//; s/^\(.*\)\.\([0-9]*\)$/net-udp \1:\2/'
  sed -n 's/.*who-has \([0-9.]*\).*/net-arp \1/p' "$T/arp" | { grep -vx 'net-arp 10.0.2.1' || true; }
  [ -s "$T/icmp" ] && echo net-icmp
  [ -s "$T/ip6" ] && echo net-ip6
  true
} 2>/dev/null | sort -u >"$ITEMS"
# scan heuristics: many targets or ports, ARP for many local addresses
hosts=$(awk '{print $5}' "$T/syn" | sed 's/\.[0-9]*:$//' | sort -u | wc -l)
ports=$(awk '{print $5}' "$T/syn" | sed 's/.*\.\([0-9]*\):$/\1/' | sort -u | wc -l)
arps=$(sed -n 's/.*who-has \([0-9.]*\).*/\1/p' "$T/arp" | grep -vx 10.0.2.1 | sort -u | wc -l)
echo "verdict:"
[ -s "$T/unread" ] && echo "  UNREAD: $(sort -u "$T/unread" | tr '\n' ' ')- the network was NOT inspected"
used=$(( $(wc -l <"$T/all") - $(wc -l <"$T/nd") ))
if [ "$used" -gt 0 ]; then echo "  NETWORK: the program used the network ($used frames)"
elif [ ! -s "$T/unread" ]; then echo "  no network traffic (only the guest kernel's link-local discovery)"; fi
[ -s "$T/ip6" ] && echo "  IPV6: $(wc -l <"$T/ip6") frames beyond link-local discovery"
[ "$hosts" -ge 5 ] && echo "  SCAN: tcp to $hosts different hosts"
[ "$ports" -ge 10 ] && echo "  SCAN: tcp to $ports different ports"
[ "$arps" -ge 3 ] && echo "  SCAN: arp for $arps local addresses besides the gateway"
[ "$n_sample" = "$n_sink" ] || echo "  WIRE: the two captures differ (frames lost, or a capture tampered)"
exit 0
