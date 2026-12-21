# Sourced by own-qemu.sh and android-run.sh. FILIA_ANDROID=<installed Android sub-bundle>
# (install-android.sh): its templates and snapshot in the RAM folder (activated there), its
# Cuttlefish host programs and its helper, for whatever is not set otherwise.
if [ -n "${FILIA_ANDROID:-}" ]; then
  _v=$(awk 'NR == 1 && $1 == "filia-sandbox-android" {print $2}' "$FILIA_ANDROID/MANIFEST" 2>/dev/null)
  [ -n "$_v" ] || { echo "FILIA_ANDROID=$FILIA_ANDROID is not an installed Android sub-bundle" >&2; exit 2; }
  VB="${VB:-${FILIA_ANDROID_VB:-/run/filia-vb}/android-$_v}"
  CF_HOST="${CF_HOST:-$FILIA_ANDROID/cf-host}"; HELPER_DEX="${HELPER_DEX:-$FILIA_ANDROID/helper/filia-helper.dex}"
  export VB CF_HOST HELPER_DEX
fi
