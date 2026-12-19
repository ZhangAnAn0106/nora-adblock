#!/system/bin/sh
# r148 全 Rust：本文件只是管理器要求的文件名入口，逻辑全在 Rust 二进制。
case "$0" in */*) _hd=${0%/*} ;; *) _hd=. ;; esac
for _hb in "$_hd/nora-adblockd" "$_hd/bin/nora-adblockd-arm64" "$_hd/bin/nora-ipblock-arm64" "$_hd/bin/ipset-arm64"; do
  [ -f "$_hb" ] && [ ! -x "$_hb" ] && chmod 755 "$_hb" </dev/null 2>/dev/null
done
if [ "${NORA_DETACHED:-}" != "1" ]; then
  for _nd_b in "$_hd/nora-adblockd" "$_hd/bin/nora-adblockd-arm64" /data/adb/modules/nora_adblock/nora-adblockd; do
    if [ -x "$_nd_b" ]; then NORA_DETACHED=1 exec "$_nd_b" --detach -- sh "$0" "$@"; fi
  done
fi
export NORA_DETACHED=1 NORA_MODDIR="$_hd"
export NORA_DATA_DIR="${NORA_DATA_DIR:-$_hd/data}" NORA_ADBLOCK_DIR="$NORA_DATA_DIR"
export NORA_LIST_DIR="${NORA_LIST_DIR:-$_hd/data/lists}"
exec </dev/null >/dev/null 2>&1
for _rb in "$_hd/nora-adblockd" "$_hd/bin/nora-adblockd-arm64"; do
  if [ -x "$_rb" ]; then exec "$_rb" post-fs-data "$@"; fi
done
exit 127
