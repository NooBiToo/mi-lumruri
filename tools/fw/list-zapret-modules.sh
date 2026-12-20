#!/usr/bin/env bash
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tools/fw/prepare.sh || exit 1
source tools/fw/stock.sh
F="$FW_ROOT"
ls "$F" | head -3
find "$F/lib/modules" -name "*.ko" | grep -iE "nfqueue|multiport|xt_mark|nfnetlink_queue|iptable_mangle" | sed "s#.*/##"
ls "$F/usr/lib/iptables" 2>/dev/null | grep -iE "NFQUEUE|multiport|mark" | tr "\n" " "; echo
