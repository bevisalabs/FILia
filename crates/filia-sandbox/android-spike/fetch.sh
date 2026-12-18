#!/bin/bash
# Fetch the Cuttlefish prebuilts for the spike (build 17174557). Re-runnable (curl -C -).
set -e
cd "$(dirname "$0")/artifacts"
for n in aosp_cf_x86_64_only_phone-img-17174557.zip cvd-host_package.tar.gz; do
  curl -sSfL --retry 5 -C - --limit-rate 40M -o "$n" "https://ci.android.com/builds/submitted/17174557/aosp_cf_x86_64_only_phone-userdebug/latest/raw/$n"
done
echo DONE
