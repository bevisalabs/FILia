#!/bin/sh
# Installs a FILia sandbox VM image bundle on the analysis host (offline).
#   install-image.sh filia-sandbox-vm-<version>.tar [DEST]
# The bundle comes from bundle-image.sh on an online machine. Only the
# expected member names are extracted, every file is checked against the
# bundle's SHA256SUMS, and the folder is made read-only. Compare the
# bundle's own hash (printed by bundle-image.sh) before you install it.
set -eu
B=$1
NAME=$(basename "$B" .tar)
case $NAME in filia-sandbox-vm-*) V=${NAME#filia-sandbox-vm-} ;; *) echo "not a bundle name: $B" >&2; exit 2 ;; esac
DEST=${2:-${XDG_DATA_HOME:-$HOME/.local/share}/filia/vm/$V}
FILES="rootfs.ext4 vmlinuz initrd sink.ext4 sink-vmlinuz sink-initrd SHA256SUMS MANIFEST"
want=$(printf '%s\n' $FILES | sort); have=$(tar -tf "$B" | sort)
[ "$want" = "$have" ] || { echo "unexpected bundle contents:" >&2; tar -tvf "$B" | cat -v >&2; exit 1; }
[ ! -e "$DEST" ] || { echo "already installed: $DEST (remove it first)" >&2; exit 1; }
T=$DEST.part; rm -rf "$T"; mkdir -p "$T"
tar -xf "$B" -C "$T" --no-same-owner --no-same-permissions $FILES
(cd "$T" && sha256sum --quiet -c SHA256SUMS) || { rm -rf "$T"; echo "checksum mismatch" >&2; exit 1; }
chmod 0444 "$T"/*; mv "$T" "$DEST"; chmod 0555 "$DEST"
echo "installed $V: $DEST"
sed -n '1,4p' "$DEST/MANIFEST"
