#!/usr/bin/env bash
# Подготовка образа стоковой прошивки RC06 для статической проверки и запуска её ARM64-утилит под qemu-user.
# Скачивает (если нет в кэше .tools/fw) официальный образ, сверяет SHA-256 из stock.sh, разбирает HDR1 → UBI →
# тома kernel/ubi_rootfs, извлекает .config ядра (IKCONFIG) и распаковывает squashfs в $FW_ROOT
# (файловая система с учётом регистра: в rootfs есть xt_DSCP.ko и xt_dscp.ko). Ничего не запускает из образа.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT/tools/fw/stock.sh"
IMG="$FW/miwifi_rc06_firmware_${FW_SUFFIX}_$MITT_FW_VERSION.bin"
URL="https://cdn.cnbj1.fds.api.mi-img.com/xiaoqiang/rom/rc06/${IMG##*/}"
mkdir -p "$FW"
[ -s "$IMG" ] || { curl -sSfL --proto '=https' -o "$IMG.part" "$URL"; mv "$IMG.part" "$IMG"; }
echo "$FW_SHA  $IMG" | sha256sum -c --quiet - || { echo "SHA-256 образа не совпал"; exit 1; }
if [ ! -s "$FW/vol/1_ubi_rootfs.bin" ]; then
  python3 -I - "$IMG" "$FW/root.ubi" <<'PY'
import struct, sys
f = open(sys.argv[1], "rb").read()
for o in struct.unpack_from("<8I", f, 0x10):
    if o and f[o + 16:o + 48].split(b"\0")[0] == b"root.ubi":
        size = struct.unpack_from("<I", f, o + 8)[0]
        open(sys.argv[2], "wb").write(f[o + 48:o + 48 + size])
PY
  python3 -I "$ROOT/tools/fw/ubi_extract.py" "$FW/root.ubi" "$FW/vol"
fi
[ -s "$FW/kernel/config" ] || python3 -I "$ROOT/tools/fw/fit_kernel.py" "$FW/vol/0_kernel.bin" "$FW/kernel"
if [ ! -x "$FW_ROOT/bin/busybox" ]; then
  if [ ! -x "$FW_CACHE/sqfs/root/usr/bin/unsquashfs" ]; then
    mkdir -p "$FW_CACHE/sqfs"; (cd "$FW_CACHE/sqfs" && apt-get download squashfs-tools >/dev/null && for d in squashfs-tools_*.deb; do dpkg-deb -x "$d" root; done)
  fi
  mkdir -p "${FW_ROOT%/*}"
  # без root unsquashfs не создаёт узлы устройств (/dev/console) и выходит с ошибкой — это ожидаемо, проверяем результат
  "$FW_CACHE/sqfs/root/usr/bin/unsquashfs" -no-progress -no-xattrs -d "$FW_ROOT" "$FW/vol/1_ubi_rootfs.bin" >/dev/null 2>&1 || true
  [ -x "$FW_ROOT/bin/busybox" ] && [ -x "$FW_ROOT/usr/sbin/xtables-multi" ] || { echo "rootfs не распакован"; exit 1; }
fi
grep -Fq "option HARDWARE 'RC06'" "$FW_ROOT/usr/share/xiaoqiang/xiaoqiang_version"
grep -Fq "option ROM '$MITT_FW_VERSION'" "$FW_ROOT/usr/share/xiaoqiang/xiaoqiang_version"
echo "rootfs: $FW_ROOT (ROM $MITT_FW_VERSION), kernel config: $FW/kernel/config"
