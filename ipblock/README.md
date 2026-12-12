# nora-ipblock（反推重写）

IP 层拦截建表器，纯标准库 Go。原二进制 `0.1.0-beta23` 无源码，
按 qemu-aarch64 实测行为重写；本版版本号 `0.1.0-beta23-r3`。

## 用法

```
nora-ipblock -data <dir> (-refresh|-restore|-flush|-status|-check|-version)
```

- `-refresh`：解析名单域名（缓存未命中的），写 `ipcache.tsv`、`ipblock.list`、`ipblock.state`
- `-restore`：只用缓存恢复清单，不查询
- `-flush`：删缓存、清单只剩表头、state 保留
- `-status`：原样打印 `ipblock.state`；无 state 输出 `ok=0 error=no_state`（退出 0）
- `-check`：逐个上游查 `example.com`，一行一个上游，任一失败退出 1
- 多 mode 同时给：`status>flush>restore>refresh>check` 取第一个；`-version` 优先
- 无 mode：Usage 到 stderr，退出 2

输入（data 目录）：`config`、`blocklist.txt`、`user_blocklist.txt`、
`whitelist.txt`、`user_whitelist.txt`、`safety_whitelist.txt`。
只读 config，不读环境变量。

## 与原版的已知差异

1. 版本号 `0.1.0-beta23-r3`（脚本不解析版本号）。
2. 负缓存标记 `0.0.0.0`/`::` 只作命中标记，**绝不进清单**
   （原版会把 `0.0.0.0` 写进 `ipblock.list`，是 bug）。
3. bogus IP（私网/loopback/link-local/组播/CGNAT/TEST-NET/
   198.18 假地址/ULA 等，段表与脚本 `ipblk_is_bogus_ip` 对齐）
   由 builder 直接剔除，**不计入 `ips_vetoed`**（vetoed 只数
   放行侧否决的）；bogus 仍保留在缓存里，脚本 `net_filter`
   仍能靠它识别 fake-ip 出口被劫持。
4. 缓存写失败报 `ok=0 error=write_cache_failed`
   （原版 strings 里无此名；`write_list_failed`/`write_state_failed`/
   `flush_cache_failed` 照原版）。

## 推定项（原版未实测到，代码注释均有标明）

- `IPBLOCK_CONCURRENCY` 默认 32（取脚本默认表），上限 512；
  `IPBLOCK_BUDGET_S` 默认 20；非法/非正数值回落默认。
- TTL clamp：`ttl_min=max(3600,v)`、`ttl_max=max(86400,v)`，
  且 `ttl_max` 不小于 `ttl_min`。
- 域名行取第一字段（与脚本 `neg_seed` 的 awk `$1` 对齐）、
  小写归一、去尾点、`#`/`!` 注释、含 `*` 逐行计 `skipped_wildcard`。
- 清单只取当前名单内域名的缓存条目：域名删掉后其 IP 立即退出清单。
- 放行侧先查（预算紧时先保 veto 集合）；`IPBLOCK_ALLOW_MAX`
  限放行侧单轮新查数（按域名排序取前 N，缓存命中不占额度），
  `domains_allow` 报去重总数。
- 上游明确回 NXDOMAIN/NODATA 即定性 `fail_nodata`，不试第二个上游；
  网络失败/SERVFAIL/REFUSED/截断才换上游。失败不写负缓存。
- `fail_domains = query_fail + fail_nodata`；摘要 `fail=` 同值；
  `fail_examples` 排序后取前 5。预算耗尽未查的域名不计 fail，
  只置 `note=budget_exhausted`（脚本 `neg_seed` 依赖）。
- `note` 取值：`ok` / `no_domains`（拦截+放行域名为 0）/
  `no_cache`（restore 时缓存缺失或无有效条目）/ `budget_exhausted`；
  均为 `ok=1` 退出 0。
- 缓存排序 `(kind, 家族, IP 数值, domain)`，清单 v4 在前、数值序。
- 写顺序 list→cache→state，全部同目录临时文件 + rename 原子写，0644。

## 构建

```
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o nora-ipblock-arm64 .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o nora-ipblock-amd64 .
```

## 测试

`go vet ./... && go test ./...`（含 `-race` 通过）。
假上游走注入点 `exchangeFn`（部分沙箱禁 unconnected UDP sendto，
假 DNS 服务器回不了包）；报文构造/解析仍真实执行。
