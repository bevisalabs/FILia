#!/bin/sh
# FILia kit @VERSION@: everything for the machine that scans, in this folder.
#
#   ./run.sh              set this machine up and install FILia's bundle (each step once)
#   ./run.sh PATH...      the same where it is still needed, then scan PATH...
#   ./run.sh --view       show the newest result in the browser
#   ./run.sh --check      whether everything can run here
#
# Run it as the user who will scan, not as root. It asks before it uses sudo.
set -eu
ANDROID=@ANDROID@
HERE=$(cd "$(dirname "$0")" && pwd)
F=$HERE/filia; CFG=$HERE/filia.toml; B=filia-bundle-@VERSION@.tar
say() { printf '\n== %s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" != 0 ] || die "Run this as the user who will scan, not as root (it asks before it uses sudo)."
case ${1:-} in -h|--help) sed -n '2,10s/^# \{0,1\}//p' "$0"; exit 0 ;; esac

install_all() {
  say "Checking the files of this kit (the bundle is large: a minute or two)"
  (cd "$HERE" && sha256sum --quiet -c SHA256SUMS) || die "The kit is damaged: copy it again. Nothing was installed."
  "$F" --version || die "This filia does not start here (it needs 64-bit x86 Linux with the C library of the machine that made the kit, or a newer one)."
  S=$("$F" bundle scripts -c "$CFG")
  say "Checking this machine"
  if ! host; then
    say "This machine is not ready yet. What the setup would change (needs sudo; only shown now):"
    sudo "$S/vm/setup-analysis-host.sh" --role analysis $ANDROID --user "$(id -un)"
    printf '\nMake these changes now? Packages that are missing need a package source. [y/N] '
    read -r a || a=
    case $a in y|Y|yes|Yes) ;; *) die "Nothing was changed." ;; esac
    sudo "$S/vm/setup-analysis-host.sh" --role analysis $ANDROID --user "$(id -un)" --apply
    say "Checking this machine again"
    host || die "Not ready yet. Log out and in again (new groups), then start ./run.sh again; if a FAIL line stays, fix that first."
  fi
  say "Installing (about an hour with the phone, most of it learning what is normal)"
  "$F" bundle install -c "$CFG" "$HERE/$B"
  : >"$HERE/.installed"
  say "Installed."
}
# only the lines that matter; the script's own status decides
host() {
  rc=0; out=$(sh "$S/vm/host-check.sh" $ANDROID) || rc=$?
  printf '%s\n' "$out" | grep -E '^(FAIL|WARN)' || true
  return $rc
}

[ -e "$HERE/.installed" ] || [ "${1:-}" = --view ] || [ "${1:-}" = --check ] || install_all
mkdir -p "$HERE/results"
case ${1:-} in
  '') "$F" bundle check -c "$CFG"; echo "Scan with: $0 PATH..." ;;
  --check) exec "$F" bundle check -c "$CFG" ;;
  --view)
    # names this script gave, so the last one in order is the newest
    last=; for r in "$HERE"/results/scan-*.filia; do [ ! -f "$r" ] || last=$r; done
    [ -n "$last" ] || die "No result yet: $0 PATH..."
    exec "$F" serve -c "$CFG" "$last" ;;
  --*) die "unknown option $1 (see $0 --help)" ;;
  *)
    out=$HERE/results/scan-$(date +%Y%m%d-%H%M%S).filia
    rc=0; "$F" scan -c "$CFG" -o "$out" -- "$@" || rc=$?
    [ ! -f "$out" ] || { say "Result: $out"; echo "Look at it with: $0 --view"; }
    exit $rc ;;
esac
