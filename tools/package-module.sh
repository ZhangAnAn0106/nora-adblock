#!/bin/sh
# 打包发布 ZIP：先统一执行位，再 zip；最后用 zipinfo 自检。
# 用法: sh tools/package-module.sh [输出zip]（默认仓库根 nora-adblock-<version>.zip）
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
MOD="$ROOT/module"
# 1.4.0：双架构。两个二进制都必须在包内，安装时由 customize.sh 按 ABI 选。
BIN_ARM="$MOD/bin/nora-adblockd-arm64"
BIN_X64="$MOD/bin/nora-adblockd-amd64"
[ -f "$BIN_ARM" ] || { echo "error: 缺少 module/bin/nora-adblockd-arm64（先 go build）" >&2; exit 1; }
[ -f "$BIN_X64" ] || { echo "error: 缺少 module/bin/nora-adblockd-amd64（先 go build）" >&2; exit 1; }
VERSION=$(grep -m1 '^version=' "$MOD/module.prop" | cut -d= -f2- | tr -d ' \r')
[ -n "$VERSION" ] || { echo "error: module.prop 缺 version" >&2; exit 1; }
OUT=${1:-"$ROOT/nora-adblock-$VERSION.zip"}
chmod 755 "$BIN_ARM" "$BIN_X64" "$MOD/customize.sh" "$MOD/adblock.sh" "$MOD/service.sh" \
          "$MOD/uninstall.sh" "$MOD/post-fs-data.sh" "$MOD/action.sh"
for f in "$BIN_ARM" "$BIN_X64" "$MOD/customize.sh" "$MOD/adblock.sh" "$MOD/service.sh" "$MOD/uninstall.sh"; do
  [ -x "$f" ] || { echo "error: 仍无执行位: $f" >&2; exit 1; }
done
rm -f "$OUT"
( cd "$MOD" && zip -X -r "$OUT" . )
# 自检：二进制与入口脚本必须是 -rwxr-xr-x；任何 0664 立即失败。
_bad=$(zipinfo -l "$OUT" | awk '$1 !~ /^-rwxr-xr-x/ && ($9 ~ /(^|\/)nora-adblockd$/ || $9 ~ /(^|\/)(customize|adblock|service|uninstall|post-fs-data|action)\.sh$/) {print $9}')
[ -z "$_bad" ] || { echo "error: ZIP 内权限不对:" >&2; echo "$_bad" >&2; exit 1; }
echo "ok: $OUT ($(wc -c < "$OUT") bytes, version=$VERSION)"
