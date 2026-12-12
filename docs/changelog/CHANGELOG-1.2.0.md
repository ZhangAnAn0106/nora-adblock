# 1.2.0（2026-12-04）

在 1.1.1 的全部修复之上，加两项：

## 新增

- **被拦 DNS 快速失败（NXDOMAIN）**：以前被拦的 DNS 直接丢包，App 要等约 5 秒解析超时。现在守护进程用 `SetVerdictModPacket` 把查询改写成 NXDOMAIN 响应回给解析器（QR=1、RA=1、RCODE=3，问题段原样保留，IPv4/IPv6 地址与端口对调，长度与校验和重算），被拦域名立刻失败，不再拖 5 秒。
  - 只做 UDP 53；TCP DNS 仍走旧的丢包兜底（TCP 响应要对 seq/ack，查询又少）。
  - 构造失败、或内核拒绝改包裁决时，自动回落到丢包，拦截本身不受影响。
  - 校验和：IPv4 头校验和、IPv6 UDP 伪头校验和均有单测验证；IPv4 UDP 校验和置 0（规范允许）。
- **KernelSU 直接更新（updateJson）**：`module.prop` 加 `updateJson=https://raw.githubusercontent.com/ZhangAnAn0106/nora-adblock/main/update.json`，仓库根目录新增 `update.json`（version 1.2.0、versionCode 20、zipUrl 指向本版 Release 附件、changelog 指向本文件）。KernelSU 管理器比对 versionCode 后，会在模块界面提示更新、直接下载安装。
  - 注意：zipUrl 指向的 Release 附件必须先发出来，直接更新才有东西可下；没发 Release 之前，管理器会报下载失败，这是正常的。

## 包含 1.1.1 的全部修复

service.sh 看护不再卡住自动更新；update-rules 锁清不掉；Go/awk 解析器 hosts 尾注释对齐；多问 DNS、TCP DNS 流水线、IPv6 扩展头漏拦；SNI 补 Cloudflare 备用端口；iptables 下发失败加日志校验；logf 加锁；flow 表定期清理；用户名单保存校验；配置写入加锁。详见 CHANGELOG-1.1.1.md。

## 测试与验证

- `go vet ./...` 通过；除 1.1.0 起就失败的 `TestNoCloudRemnants`（公开版断言，与本版无关）外，`go test ./...` 全部通过。
- 新增 `TestBuildNXDOMAINResponseIPv4`、`TestBuildNXDOMAINResponseIPv6`、`TestBuildNXDOMAINResponseTCPFallsBack`：响应地址/端口对调、DNS 标志 0x8183、QDCOUNT=1/ANCOUNT=0、问题域名与查询 ID 一致、IPv4 头校验和与 IPv6 UDP 校验和均验证通过。
- **真机必验（构建机没有 Android 内核/NFQUEUE，验不了）**：刷入后，被拦域名应立刻失败而不是等约 5 秒；KernelSU 模块界面应出现 1.2.0 更新提示（需先发 Release）。若 NXDOMAIN 没生效，拦截仍按丢包走，不会放行。

## 版本

- module.prop：version=1.2.0，versionCode=20；daemonVersion 1.2.0。
- 安装包：`广告拦截-1.2.0.zip`，25 个文件，与 1.1.0/1.1.1 同结构。
