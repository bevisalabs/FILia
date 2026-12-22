#!/bin/sh
# FILia's source with every crate it needs, for building on an OFFLINE machine (the analysis
# host). Run on an online machine, in a FILia checkout with the detect/ submodule:
#   packaging/source-bundle.sh [OUTDIR]       -> OUTDIR/filia-src-<version>.tar (+ .sha256)
# The tar holds the tracked files of FILia and of detect/ (the embedded rules), the committed,
# prebuilt UI (ui/dist/index.html: no Node.js needed), vendor/ (`cargo vendor --locked`, every
# crate of Cargo.lock) and .cargo/config.toml pointing cargo at vendor/. On the offline machine:
#   sha256sum -c filia-src-<version>.tar.sha256
#   tar -xf filia-src-<version>.tar && cd filia-src-<version>
#   cargo build --release --offline --locked                                    # target/release/filia
#   cargo build --release --offline --locked --no-default-features --features yara   # no downloader
# Needs (both machines): Rust >= rust-version in Cargo.toml (Arch: the `rust` package, or rustup's
# stable), a C compiler (gcc or clang: zstd-sys, the SQLite of rusqlite), make, pkgconf. Online
# also: git, network to crates.io. Docs: docs/ANALYSIS-HOST.md, "FILia itself on the analysis host".
set -eu
OUT=${1:-.}
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
[ -f detect/README.md ] || [ -n "$(ls -A detect 2>/dev/null)" ] \
  || { echo "detect/ is empty: git submodule update --init" >&2; exit 2; }
[ -f ui/dist/index.html ] || { echo "ui/dist/index.html missing (it is committed: git checkout it)" >&2; exit 2; }
V=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -1)
case $V in ''|*[!A-Za-z0-9._-]*) echo "cannot read the version from Cargo.toml" >&2; exit 2 ;; esac
[ -z "$(git status --porcelain --untracked-files=no)" ] \
  || echo "note: the checkout has uncommitted changes; the tar takes the files as they are on disk" >&2
N=filia-src-$V
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
S=$(mktemp -d "${TMPDIR:-/tmp}/filia-src.XXXXXX"); trap 'rm -rf "$S"' EXIT
mkdir "$S/$N"
# tracked files only (no target/, no node_modules/, no local secrets), detect/ included
{ git ls-files -z; git -C detect ls-files -z | sed -z 's#^#detect/#'; } | grep -zvx 'detect' \
  | tar -cf - --null --no-recursion -T - | tar -xf - -C "$S/$N"
# every crate of Cargo.lock, checked against its hash; the config cargo prints goes into the tar
mkdir -p "$S/$N/.cargo"
(cd "$S/$N" && cargo vendor --locked vendor >.cargo/config.toml 2>"$S/vendor.log") \
  || { cat "$S/vendor.log" >&2; exit 1; }
grep -q 'directory = "vendor"' "$S/$N/.cargo/config.toml" \
  || { echo "cargo vendor wrote no source replacement" >&2; exit 1; }
# a fixed order and owner, so the same checkout gives the same tar
(cd "$S" && find "$N" -mindepth 1 -print | LC_ALL=C sort >"$S/members")
tar -cf "$OUT/$N.tar.part" -C "$S" --owner=0 --group=0 --numeric-owner --mtime=@0 --no-recursion -T "$S/members"
mv "$OUT/$N.tar.part" "$OUT/$N.tar"
(cd "$OUT" && sha256sum "$N.tar" >"$N.tar.sha256")
echo "source bundle: $OUT/$N.tar ($(du -h "$OUT/$N.tar" | cut -f1))"
echo "sha256: $(cut -d' ' -f1 "$OUT/$N.tar.sha256")   (compare on the analysis host)"
echo "offline: tar -xf $N.tar && cd $N && cargo build --release --offline --locked"
