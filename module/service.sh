#!/system/bin/sh
# r148 全 Rust：本文件只是管理器要求的文件名入口，逻辑全在 Rust 二进制。
case "$0" in */*) _hd=${0%/*} ;; *) _hd=. ;; esac
for _hb in "$_hd/nora-adblockd" "$_hd/bin/nora-adblockd-arm64" "$_hd/bin/nora-ipblock-arm64" "$_hd/bin/ipset-arm64"; do
  [ -f "$_hb" ] && [ ! -x "$_hb" ] && chmod 755 "$_hb" </dev/null 2>/dev/null
done
export NORA_MODDIR="$_hd" NORA_DATA_DIR="${NORA_DATA_DIR:-$_hd/data}"
export NORA_ADBLOCK_DIR="$NORA_DATA_DIR" NORA_LIST_DIR="${NORA_LIST_DIR:-$_hd/data/lists}"
export NORA_ADBLOCK_MODULE_PROP="$_hd/module.prop" NORA_DETACHED=1
for _rb in "$_hd/nora-adblockd" "$_hd/bin/nora-adblockd-arm64"; do
  if [ -x "$_rb" ]; then
    "$_rb" --detach -- "$_rb" watchdog "$@" </dev/null >/dev/null 2>&1 &
    exit 0
  fi
done
exit 0
