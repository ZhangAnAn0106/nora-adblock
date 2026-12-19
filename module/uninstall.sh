#!/system/bin/sh
# r148 全 Rust：本文件只是管理器要求的文件名入口，逻辑全在 Rust 二进制。
case "$0" in */*) _hd=${0%/*} ;; *) _hd=. ;; esac
for _hb in "$_hd/nora-adblockd" "$_hd/bin/nora-adblockd-arm64" "$_hd/bin/nora-ipblock-arm64" "$_hd/bin/ipset-arm64"; do
  [ -f "$_hb" ] && [ ! -x "$_hb" ] && chmod 755 "$_hb" </dev/null 2>/dev/null
done
for _rb in "$_hd/bin/nora-adblockd-arm64" "$_hd/nora-adblockd"; do
  if [ -x "$_rb" ]; then NORA_MODDIR="$_hd" exec "$_rb" uninstall "$@" </dev/null; fi
done
echo "nora-adblockd binary missing" >&2; exit 127
