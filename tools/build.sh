#!/bin/sh
# 一键：vet → 测试（含 -race）→ 双架构二进制 → 可刷入 zip
# 用法: sh tools/build.sh          （产物在仓库根 nora-adblock-<version>.zip）
#       sh tools/build.sh --fast   （跳过测试，只出包）
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

command -v go >/dev/null 2>&1 || { echo "error: 找不到 go（需要 Go 1.23+）" >&2; exit 1; }
command -v zip >/dev/null 2>&1 || { echo "error: 找不到 zip" >&2; exit 1; }

if [ "${1:-}" != "--fast" ]; then
  echo "==> go vet"
  ( cd daemon && go vet ./... )
  echo "==> go test + race"
  ( cd daemon && go test ./... && go test -race ./... )
fi

echo "==> build arm64 + amd64"
mkdir -p module/bin
( cd daemon && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o ../module/bin/nora-adblockd-arm64 . )
( cd daemon && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o ../module/bin/nora-adblockd-amd64 . )

echo "==> package"
sh tools/package-module.sh
