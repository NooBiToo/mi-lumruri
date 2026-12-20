#!/usr/bin/env bash
# Run the ARM64 capability checks against tools and modules from the same RC06 image.
set -euo pipefail
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$R/tools/fw/stock.sh"
"$R/tools/fw/prepare.sh" >/dev/null
B="$(mktemp -d /tmp/mitt-caps.XXXXXX)"
trap 'rm -rf "$B"' EXIT
cp "$R/.tools/qemu/root/usr/bin/qemu-aarch64" "$B/qemu"
chmod +x "$B/qemu"
for t in iptables ip6tables; do
  printf '#!/bin/sh\nexec "%s/qemu" -L "%s" -E XTABLES_LIBDIR=/usr/lib/iptables "%s/usr/sbin/xtables-multi" %s "$@"\n' "$B" "$FW_ROOT" "$FW_ROOT" "$t" >"$B/$t"
done
printf '#!/bin/sh\nexec "%s/qemu" -L "%s" "%s/usr/sbin/ipset" "$@"\n' "$B" "$FW_ROOT" "$FW_ROOT" >"$B/ipset"
chmod +x "$B"/{iptables,ip6tables,ipset}
mods=("$FW_ROOT"/lib/modules/*)
[[ ${#mods[@]} == 1 && -d "${mods[0]}" ]]
env -i PATH=/usr/bin:/bin MI_TT_IPTABLES="$B/iptables" MI_TT_IP6TABLES="$B/ip6tables" MI_TT_IPSET="$B/ipset" \
  MI_TT_KCONFIG="$FW/kernel/config" MI_TT_MODULES_DIR="${mods[0]}" MI_TT_KERNEL_RELEASE="${mods[0]##*/}" \
  "$B/qemu" "$R/controller/target/aarch64-unknown-linux-musl/release/mi-tt-admin" caps
