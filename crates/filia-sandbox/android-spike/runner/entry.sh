#!/bin/bash
# Container entry (root, inside the container only):
# - the instance lock files that cuttlefish-host-resources would create
#   (needed in every mode; launch_cvd fails without them);
# - optionally (tap mode) the full host-resources service: taps, bridges,
#   dnsmasq, nftables, all inside this container's own network namespace;
# then run the command (default: stay up for `docker exec -u cvd`).
set -e
install -d -m 0755 -o root -g root /var/tmp/cvd /var/tmp/cvd/lock
chmod 1777 /var/tmp/cvd
for i in $(seq 1 16); do f=/var/tmp/cvd/lock/local-instance-$i.lock; : > "$f"; chmod 0666 "$f"; done
if [ "${CF_HOST_RESOURCES:-0}" = 1 ]; then
  service cuttlefish-host-resources start || { echo "host-resources failed" >&2; exit 1; }
fi
[ $# -gt 0 ] || set -- sleep infinity
exec "$@"
