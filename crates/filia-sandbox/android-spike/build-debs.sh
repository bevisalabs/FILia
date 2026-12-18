#!/bin/bash
# Build the Cuttlefish host packages (cuttlefish-base, cuttlefish-user) from
# github.com/google/android-cuttlefish in a Debian 12 (bookworm) container, the
# documented "cw" way (tools/buildutils/cw), output to ./debs/.
#
# - the source is bind-mounted read-only and copied inside the container, so no
#   root-owned files end up in the checkout;
# - bazel runs with --jobs=$JOBS (default 4) and the container is limited to
#   $JOBS CPUs, because other work runs on this machine;
# - the bazel cache lives in the docker volume filia-android-bazel-cache, so a
#   re-run is incremental. Remove it with: docker volume rm filia-android-bazel-cache
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/src/android-cuttlefish"
OUT="$HERE/debs"
JOBS="${JOBS:-4}"
IMG=filia-android-cf-build:bookworm
mkdir -p "$OUT"

[ -d "$SRC/.git" ] || git clone https://github.com/google/android-cuttlefish.git "$SRC"
git -C "$SRC" log -1 --format='source: %H %cd' | tee "$OUT/SOURCE"

docker build --file "$SRC/tools/buildutils/cw/Containerfile" --tag "$IMG" "$SRC"

docker run --rm --name filia-android-cf-build --cpus "$JOBS" \
  -v "$SRC":/src:ro -v "$OUT":/out -v filia-android-bazel-cache:/root/.cache/bazel \
  -e JOBS="$JOBS" -e HUID="$(id -u)" -e HGID="$(id -g)" \
  --entrypoint /bin/bash "$IMG" -c '
set -euo pipefail
printf "build --jobs=%s\nbuild --local_resources=cpu=%s\n" "$JOBS" "$JOBS" > /root/.bazelrc
cp -a /src /build && cd /build
git config --global --add safe.directory /build
tools/buildutils/cw/entrypoint.sh base
tools/buildutils/cw/entrypoint.sh frontend
cp -v /build/*.deb /out/
chown "$HUID:$HGID" /out/*.deb
'
( cd "$OUT" && sha256sum *.deb | tee SHA256SUMS )
