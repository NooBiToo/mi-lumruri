#!/usr/bin/env bash
# Check the standalone SSH gate and firmware diagnostics without contacting a router.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
W="$(mktemp -d /tmp/mitt-rom.XXXXXX)"
trap 'rm -rf "$W"' EXIT
cp .tools/qemu/root/usr/bin/qemu-aarch64 "$W/qemu"
chmod +x "$W/qemu"
export MITT_ROOT="$W/router"
ver="$MITT_ROOT/usr/share/xiaoqiang/xiaoqiang_version"
etc="$MITT_ROOT/data/mi-lumruri/etc"
mkdir -p "$(dirname "$ver")" "$etc" "$W/bin"
# Stop before the download. Only substitute the version file path and root precondition.
sed -e '/^stage=/,$d' -e '/^\[ "\$(id -u)"/d' -e 's|^version_file=/|version_file="$MITT_ROOT"/|' \
  tools/device/install-from-github.sh >"$W/gate.sh"
grep -q 'option HARDWARE' "$W/gate.sh"
ash() { PATH="$W/bin:$PATH" "$W/qemu" -L "$FW_ROOT" "$FW_ROOT/bin/busybox" ash "$@"; }
check() {
  local want="$1" accepted=no
  if ash "$W/gate.sh" 2>/dev/null; then accepted=yes; fi
  [[ "$accepted" == "$want" ]]
}
diag() {
  ash package/scripts/mitt-diag.sh
  awk -F '\t' -v wanted="$1" '$1=="firmware" && $2==wanted {ok=1} END{exit !ok}' "$MITT_ROOT/tmp/mi-lumruri/run/diag/checks.tsv"
}
for MITT_FW_VERSION in 1.1.41 1.1.38; do
  export MITT_FW_VERSION
  source tools/fw/stock.sh
  bash tools/fw/prepare.sh >/dev/null
  printf '#!/bin/sh\nexec "%s/qemu" -L "%s" "%s/bin/busybox" grep "$@"\n' "$W" "$FW_ROOT" "$FW_ROOT" >"$W/bin/grep"
  printf '#!/bin/sh\nexit 1\n' >"$W/bin/uci"
  chmod +x "$W/bin/grep" "$W/bin/uci"
  cp "$FW_ROOT/usr/share/xiaoqiang/xiaoqiang_version" "$ver"
  rm -f "$etc/rom.changed"
  check yes
  ash -c '
    . package/scripts/mitt-lib.sh
    set -e
    mkdir -p "$STATE" "$RENDER" "$(dirname "$ECM_DELAY")"
    echo $$ >"$STATE/nfqws2.pid"
    echo active >"$RENDER/nfqws2.args"
    echo 0 >"$ECM_DELAY"
    rm -f "$RENDER/zapret-ecm-delay"
    ecm_sync full
    test "$(cat "$ECM_DELAY")" = 0
    echo 12 >"$RENDER/zapret-ecm-delay"
    echo 4 >"$ECM_DELAY"
    ecm_sync full
    ecm_restore
    test "$(cat "$ECM_DELAY")" = 4
    echo 0 >"$ECM_DELAY"
    ecm_sync full
    if [ "$(rom_now)" = 1.1.41 ]; then
      test "$(cat "$ECM_DELAY")" = 12
      test "$(cat "$STATE/ecm-status")" = 12
      echo 64 >"$RENDER/zapret-ecm-delay"
      ecm_sync full
      test "$(cat "$ECM_DELAY")" = 64
      echo 2 >"$RENDER/zapret-ecm-delay"
      ecm_sync full
      test "$(cat "$ECM_DELAY")" = 2
      rm "$RENDER/zapret-ecm-delay"
      ecm_sync full
      test "$(cat "$ECM_DELAY")" = 0
      echo 65 >"$RENDER/zapret-ecm-delay"
      ecm_sync full
      test "$(cat "$STATE/ecm-status")" = error
      test "$(cat "$ECM_DELAY")" = 0
      echo 12 >"$RENDER/zapret-ecm-delay"
      ecm_sync full
      ecm_sync guard
      test "$(cat "$ECM_DELAY")" = 0
      ecm_sync full
      echo 8 >"$ECM_DELAY"
      ecm_restore
      test "$(cat "$ECM_DELAY")" = 8
    else
      test "$(cat "$STATE/ecm-status")" = unsupported
      test "$(cat "$ECM_DELAY")" = 0
    fi
    rm -f "$RENDER/zapret-ecm-delay" "$STATE/nfqws2.pid" "$RENDER/nfqws2.args" "$ECM_DELAY"
  '
  diag ok
  echo "1.1.16 $MITT_FW_VERSION $(date +%s)" >"$etc/rom.changed"
  diag ok
  for other in 1.1.410 1x1x38 1.1.42 ''; do
    printf "option HARDWARE 'RC06'\noption ROM '%s'\n" "$other" >"$ver"
    check no
    diag warn
  done
  printf "option HARDWARE 'RA71'\noption ROM '%s'\n" "$MITT_FW_VERSION" >"$ver"
  check no
  echo "RC06 $MITT_FW_VERSION OK"
done
