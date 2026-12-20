# Shared by the RC06 image inspector and the isolated BusyBox labs.
MITT_FW_VERSION=${MITT_FW_VERSION:-1.1.41}
case "$MITT_FW_VERSION" in
  1.1.41) FW_SUFFIX=66595; FW_SHA=070edc6dd9593f12e80cdc20cd75e05176921e8ce149323d6fbcb862724f9174 ;;
  1.1.38) FW_SUFFIX=65d1d; FW_SHA=77d8bd587418310c12c32922f8af63994079baa12c3a4772891494631bd84d8e ;;
  *) echo "Unsupported RC06 image: $MITT_FW_VERSION" >&2; exit 2 ;;
esac
FW_CACHE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/.tools/fw"
FW="$FW_CACHE"
# Keep the original cache for 1.1.38.
if [ "$MITT_FW_VERSION" != 1.1.38 ]; then FW="$FW_CACHE/$MITT_FW_VERSION"; fi
FW_ROOT="/tmp/mitt-fw-$MITT_FW_VERSION/rootfs"
