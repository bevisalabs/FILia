#!/bin/bash
# Build the FILia Android helper (org/filia/Helper.java) into tools/filia-helper.dex, in a
# throwaway Ubuntu 22.04 container with open-source Android build tools from the
# distribution: android-sdk-platform-23 (android.jar) and dalvik-exchange (dx). No Google
# SDK, no licence click-through. Online once (apt); the result is a ~10 KB dex.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
docker run --rm -u 0 -v "$HERE":/src:ro -v "$HERE/../tools":/out mirror.gcr.io/library/ubuntu:22.04 bash -c '
set -e
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends android-sdk-platform-23 dalvik-exchange openjdk-11-jdk-headless >/dev/null
J=$(ls /usr/lib/android-sdk/platforms/*/android.jar | head -1)
mkdir /b && cd /b
javac --release 8 -nowarn -cp "$J" -d classes $(find /src -name "*.java")
dalvik-exchange --dex --output=/out/filia-helper.dex classes 2>/dev/null || dx --dex --output=/out/filia-helper.dex classes
chown '"$(id -u):$(id -g)"' /out/filia-helper.dex
'
ls -l "$HERE/../tools/filia-helper.dex"; sha256sum "$HERE/../tools/filia-helper.dex"
