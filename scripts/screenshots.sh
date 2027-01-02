#!/bin/sh
# Remakes the README screenshots in docs/images/ from a real scan of a generated sample folder
# (ui/screenshots/sample.ts: FILia's own generators, no third-party or personal media).
# Needs Rust, Node 22+ and `script` (util-linux); Linux, as the spectrogram uses the sandbox's
# code. See docs/BUILDING.md ("README screenshots").
set -eu
cd "$(dirname "$0")/.."
cargo build -q -p filia-cli -p filia-audio --bins
cargo build -q -p filia-sandbox --example spectrogram_fixture
cd ui
npm ci --ignore-scripts
npx playwright install chromium
npx playwright test -c screenshots.config.ts "$@"
