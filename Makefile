# 广告拦截（自研 NFQUEUE）—— 构建入口
# 依赖：Go 1.23+（纯 Go，无 cgo）、zip、zipinfo
SHELL := /bin/sh
VERSION := $(shell sed -n 's/^version=//p' module/module.prop | tr -d ' \r')
GOFLAGS_BUILD := -trimpath -ldflags "-s -w"

.PHONY: all build arm64 amd64 test vet fmt package clean help

all: package

help:
	@echo "make build    构建双架构二进制到 module/bin/"
	@echo "make test     跑单元测试（含 -race）"
	@echo "make vet      go vet"
	@echo "make package  构建并打出可刷入的 nora-adblock-$(VERSION).zip"
	@echo "make clean    清理构建产物"

build: arm64 amd64

arm64:
	@mkdir -p module/bin
	cd daemon && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS_BUILD) -o ../module/bin/nora-adblockd-arm64 .

amd64:
	@mkdir -p module/bin
	cd daemon && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS_BUILD) -o ../module/bin/nora-adblockd-amd64 .

test:
	cd daemon && go test ./... && go test -race ./...

vet:
	cd daemon && go vet ./...

# 离线环境没有 gofmt 时可用：make fmt 需要 gofmt 在 PATH 里
fmt:
	cd daemon && gofmt -l -w .

package: build
	sh tools/package-module.sh

clean:
	rm -rf module/bin
	rm -f nora-adblock-*.zip *.zip
