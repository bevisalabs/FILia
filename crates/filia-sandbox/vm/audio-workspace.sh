#!/bin/sh
# Writes the build context of the audio analyser (filia-audio-analyze) for the image recipe:
#   audio-workspace.sh FILIA-SOURCE OUT
# OUT gets a Cargo workspace with only crates/filia-audio and crates/filia-testkit (the one it
# depends on), the workspace's Cargo.toml with those two members, and Cargo.lock (cargo keeps
# the pinned versions and drops the entries these crates do not use). The test-only
# dependencies are left out of filia-audio's manifest: they name crates that are not copied.
set -eu
SRC=$1; OUT=$2
mkdir -p "$OUT/crates"
cp -R "$SRC/crates/filia-audio" "$SRC/crates/filia-testkit" "$OUT/crates/"
rm -rf "$OUT/crates/filia-audio/tests" "$OUT/crates/filia-testkit/tests"
awk '/^\[dev-dependencies\]/{skip=1; next} /^\[/{skip=0} !skip' "$SRC/crates/filia-audio/Cargo.toml" \
  >"$OUT/crates/filia-audio/Cargo.toml"
sed 's|^members = .*|members = ["crates/filia-audio", "crates/filia-testkit"]|' "$SRC/Cargo.toml" >"$OUT/Cargo.toml"
cp "$SRC/Cargo.lock" "$OUT/Cargo.lock"
