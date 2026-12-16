# nora-ipblock（Rust 重写）

IP 层拦截建表器，纯 std Rust、零依赖。全面移植 Go 版
（`nora-adblock-daemon-fix54/ipblock/`，版本 `0.1.0-beta23-r16`），
CLI / 输入 / 输出 / `ipblock.state` 字段全兼容，版本号不变
（脚本不解析版本号）。

## 用法

```
nora-ipblock -data <dir> (-refresh|-restore|-flush|-status|-check|-version)
```

- `-refresh`：解析名单域名（缓存未命中的），写 `ipcache.tsv`、`ipblock.list`、`ipblock.state`
- `-restore`：只用缓存恢复清单，不查询（IP 字面量条目照常种入缓存）
- `-flush`：删缓存、清单只剩表头、state 保留
- `-status`：原样打印 `ipblock.state`；无 state 输出 `ok=0 error=no_state`（退出 0）
- `-check`：逐个上游查 `example.com`，一行一个上游，任一失败退出 1
- 多 mode 同时给：`version>status>flush>restore>refresh>check` 取第一个
- 无 mode / 未知 flag：Usage 到 stderr，退出 2；`-h`/`-help` 退出 0
- flag 语法照 Go flag 包：`-data=x` / `--data x` / `-refresh=false`，
  第一个位置参数后不再解析

输入（data 目录）：`config`、`blocklist.txt`、`user_blocklist.txt`、
`whitelist.txt`、`user_whitelist.txt`、`safety_whitelist.txt`，
可选 `allow_wildcard.txt`、`app_allow_domains.txt`；云端名单经
`NORA_LIST_DIR`（默认模块 `data/`）优先。config 读不到时全用默认值
且**不读环境变量**（与 Go 版一致）；config 存在时
`IPBLOCK_UPSTREAM[2]`/`IPBLOCK_BUDGET_S`/`IPBLOCK_CONCURRENCY`
环境变量覆盖。

## 兼容性要点（与 Go 版逐项对齐）

- 负缓存标记 `0.0.0.0`/`::` 只作命中标记，**绝不进清单**；
  NXDOMAIN/NODATA 写短负缓存（放行 30min、拦截 30min+FNV 抖动
  ≤90min），超时/SERVFAIL 不写。
- bogus IP（私网/loopback/link-local/组播/CGNAT/TEST-NET/
  198.18 假地址/ULA/NAT64/discard 等，段表与 Go 版一致）由
  builder 直接剔除，**不计入 `ips_vetoed`**；bogus 仍保留在
  缓存里供脚本 `net_filter` 识别 fake-ip 劫持。
- 全部写文件同目录临时文件 + fsync + rename 原子写，0644，
  替换符号链接本身；写顺序 list→cache→state。
- 缩水护栏：旧清单 ≥100 且（刷新失败率 >50% 且清单变小，或新
  清单 <旧 70%）时保留旧 `ipblock.list`、缓存照写（渐进覆盖）；
  shrink 护栏连续触发 12h 后接受（`ipblock.shrink` 时间戳），
  fail 护栏不超时。
- 查询：EDNS0、TC 转 TCP、UDP 重传 400/800ms、双上游 hedge
  竞速、EWMA 自适应超时/hedge/宽限、A/AAAA 并行+宽限、
  CNAME 链尾共享 CDN 标记、SO_MARK 自标记、覆盖分层
  （无缓存→stale 正→stale 负）+ 小时轮转 + 父域打散 +
  3:1 交错、放行侧 `IPBLOCK_ALLOW_MAX` 上限、预算耗尽记
  `note=budget_exhausted` 且未查域名不计 fail。
- 名单语义：保护裸域、共享后缀裸域、`$important`（`!domain`）、
  allow 后缀覆盖 + 通配 glob（含 `*.x` 匹配裸域）、
  `skipped_wildcard`/`skipped_shared` 口径、`files_missing` 顺序。
- `last_run` 时区解析顺序与 Go 版一致：persist.sys.timezone
  （属性文件/getprop）> TZ 环境（IANA/POSIX）> /etc/localtime
  链接 > `date +%z` 探针 > 本地文件/UTC。zoneinfo 用自带 TZif
  解析器读（不内嵌 tzdata，手机上走属性+探针+已知表）。

## 与 Go 版的已知差异

1. `-check` 的网络层错误串（dial/read 失败）为近似 Go 格式，
   非逐字节一致；`timeout`/`nxdomain`/`nodata`/`servfail`/
   `refused`/`bad upstream "..."` 等定性错误串一致。
2. 缓存里带 `%zone` 的 IPv6 条目回写时丢 zone（Go 保留；
   清单侧本就被 bogus/格式挡下，无实际影响）。
3. TCP 重查的 SO_MARK 在 connect 后设置（SYN 不带标记、
   DNS 载荷带标记；Go 在 dial 前设置）。UDP 在 connect 前设置。
4. Unicode 空白修剪/小写归一用 Rust 表，与 Go 的 unicode 表
   在极边缘字符上可能不同；名单域名为 ASCII 时无差异。
5. 超过 1MiB 的单行名单/缓存行按 Go bufio.Scanner 语义停读，
   边界字节数近似。

## 构建

```
cargo test
cargo build --release --target aarch64-unknown-linux-musl
```

交叉链接配置在上层 `../.cargo/config.toml`（clang + lld，
strip symbols）。产物为 aarch64 musl 静态二进制
（`nora-ipblock-arm64` 为随附的已验证构建，约 634KB）。
