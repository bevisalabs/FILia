#!/bin/bash
# Build the runner image filia-android-cf-runner:latest from ../debs/*.deb.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# DEBS=apt ./build-runner.sh : stop-gap with upstream's published stable debs
DEBS="${DEBS:-local}"
rm -rf "$HERE/debs"; mkdir -p "$HERE/debs"
[ "$DEBS" = apt ] || cp "$HERE"/../debs/cuttlefish-base_*.deb "$HERE"/../debs/cuttlefish-user_*.deb "$HERE/debs/"
docker build --build-arg DEBS="$DEBS" --build-arg KVM_GID="$(getent group kvm | cut -d: -f3)" --build-arg HOST_UID="$(id -u)" -t filia-android-cf-runner:latest "$HERE"
rm -rf "$HERE/debs"
