# 广告拦截（自研 NFQUEUE）

> **1.4.0** · 自研 NFQUEUE 数据面 · 开源自建规则源 · 无授权验证 · 不联网回传

一个跑在 root 上的广告与追踪域名拦截模块。不是 hosts 列表、不是 DNS 代理，
而是把自己挂进内核的包处理链路里，**在域名出现的那一刻做判定**：DNS 查询、
TLS ClientHello、QUIC Initial 三层任一层命中名单就丢弃，其余全部放行。

装一次，从此不用管规则——云端每天自动更新，App 照常上网，广告域名解析不出来。

---

## 这是什么

| | |
|---|---|
| **模块 ID** | `nora_adblock` |
| **版本** | 1.4.0（versionCode 45） |
| **运行环境** | Magisk / KernelSU / APatch，Android 8.0+，需 root |
| **架构** | arm64（主流手机/平板）、amd64（模拟器、部分平板） |
| **依赖** | 无。不需要 Xposed、不需要 VPN 权限、不需要装证书 |
| **数据面** | 自研 Go 守护进程 `nora-adblockd`，纯静态编译，无 cgo |
| **面板** | 内置 WebUI（液态玻璃 / 三页：控制 · 功能 · 设置） |

它解决的问题很具体：**手机上大量广告与追踪流量根本走不到浏览器扩展**——它们在
App 内部、在系统服务里、在开机自启的后台。能统一处理的地方只有一处：内核的包里。

---

## 它不做什么

先把边界说清楚，省得期待错位：

- **不翻墙、不代理、不改 DNS 服务器**。它只做「丢弃」，不做「转发」。
- **不解密 HTTPS 正文**。只看握手阶段的明文域名（SNI）与 DNS 查询。
- **不上传任何数据**。守护进程不发起下载、不回传统计；云端更新由 `adblock.sh update-rules` 主动拉取。
- **不碰别人的 iptables 链**。只创建并清理自己那两条。
- **不做整 App 豁免**。游戏靠安全白名单兜底，不靠「白名单整个包名」。

---

## 安装

1. 下载 `nora-adblock-1.4.0.zip`。
2. Magisk / KernelSU / APatch → **模块** → **从本地安装** → 选这个 zip。
3. 刷完**不需要重启手机**。安装脚本会按 `ro.product.abi` 选对应二进制
   （并用 `e_machine` 校验：183 = arm64 / 62 = amd64），随后拉起守护进程。
4. 打开面板（管理器里的「操作」按钮，或浏览器访问 `http://127.0.0.1:8080` 由管理器代理）。
5. 进「功能 → 云端规则」点**立即更新**，等规则数到 10 万+ 条。首次必须联网拉一次规则。

> **升级**：直接从本地安装新 zip 覆盖即可。名单（`user_blocklist.txt` /
> `user_whitelist.txt`）与配置不会被覆盖。
> **卸载**：管理器里卸载模块，`uninstall.sh` 会清链、停守护、删数据目录。

---

## 第一次使用（5 步）

1. 装完先联网 →「云端规则 → 立即更新」→ 拦截 10 万+、放行 400+。
2. 开浏览器随便打开几个网站：**能正常上网**（验证 `--queue-bypass` 与名单没有误伤）。
3. 开 BoxProxy / mihomo 启代理：节点连通、分流正常（验证代理豁免生效）。
4. 打开一个平时满是广告的 App：广告位应变成空白而不是加载失败。
5. 面板「今日命中排行」里能看到被拦的域名，点「放行」可即时解封。

---

## 拦截原理

守护进程 `nora-adblockd` 通过 **NFQUEUE** 收包，按域名分三层判定，任意一层命中即丢弃：

```
                 ┌──────────────────────────────┐
 App 发起的连接 → │  iptables 自建链（只这两条）  │
                 └──────────────┬───────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
   queue 0                  queue 1                  queue 2
 UDP/TCP 53              443/8443/80/2053…          UDP 443
   DNS 查询              TLS ClientHello / Host      QUIC Initial
        │                       │                       │
        └────────── 命中名单 → DROP ── 未命中 → ACCEPT ──┘
```

| 层 | 表 / 链 | 队列 | 看什么 | 说明 |
|---|---|---|---|---|
| DNS | `mangle` / `NORA_ADBLOCK` | 0 | 查询域名 | 最快一层，App 直接拿不到 IP |
| SNI | `mangle` / `NORA_ADBLOCK` | 1 | TLS ClientHello 的 SNI、HTTP Host | 分片按 TCP 序号重组；缺口/乱序/超长/ECH 一律放行 |
| QUIC | `filter` / `NORA_ADBLOCK_REJ` | 2 | QUIC Initial 里的 SNI | 模式 1 = REJECT 迫使回落 TCP；模式 2 = 解析 Initial 后判定 |
| DoH | `filter` / `NORA_ADBLOCK_REJ` | — | `doh_nets.txt` 的 CIDR | 对已知 DoH 服务器 IP 直接 REJECT |

**几条设计上的硬规则**（都为了「不能断网」）：

- 所有队列都带 **`--queue-bypass`**：守护进程崩了、卡了，内核直接放行，流量不会停。
- **解析不出就放行**。非 TLS、ECH、空载荷、校验失败——一律 ACCEPT，绝不因为「不确定」误拦。
- **已判定的流记 120 秒**，后续包按结论直行，不重复解析。
- 只动 `NORA_ADBLOCK`（mangle）与 `NORA_ADBLOCK_REJ`（filter）两条自建链，启停都清干净。
- 空名单 = 全放行（fail-open），不会因为没拉到规则把手机变成砖。

### 开关与队列

| 配置键 | 默认 | 作用 |
|---|---|---|
| `ENABLED` | 1 | 总开关 |
| `DNS_FILTER` | 1 | 53 端口进队列 0 |
| `SNI_FILTER` | 1 | 443 等端口进队列 1 |
| `QUIC_MODE` | 1 | `0` 不处理 · `1` REJECT 迫使回落 TCP · `2` 解析 Initial |
| `DOT_FILTER` | 0 | TCP 853（DoT）进队列 1，按解析器域名判定 |
| `DOH_FILTER` | 0 | 按 `doh_hosts.txt` / `doh_nets.txt` 拦 DoH |
| `DOH_WATCH` | 1 | 只**记录**表外新 DoH 端点，不拦 |
| `SNI_REASM` | 1 | 分段 ClientHello 重组 |
| `CLOUD_AUTO` | 1 | 每 `CLOUD_INTERVAL_HOURS`（默认 24）小时自动更新规则 |
| `BLOCK_OBSERVE` | 1 | 按「域名 + 小时 + uid」聚合拦截趋势 |

> `DOT_FILTER` 是**fail-closed** 的：Android 的「私人 DNS」一旦开错会「连着但没网」，
> 所以开启前必须跑 `adblock.sh dot-precheck`，面板上的开关已经内置这一步。

### 名单优先级

```
user_whitelist（我的放行） > safety_whitelist（安全白名单） > 云端放行
  > user_blocklist（我的拦截） > 云端拦截
```

通配符两侧都支持（`*.example.com`），放行永远压过拦截——**宁可漏，不可误杀**。

---

## 与 mihomo / BoxProxy 共存

这是本模块花最多心思的地方。代理软件和广告拦截抢的是同一条路：**出站流量**。

| 冲突点 | 本模块的做法 |
|---|---|
| 代理核心自身流量被误拦 | 自动豁免 **uid 0**（代理核心通常以 root 跑） |
| BoxProxy 应用流量 | 自动检测 `com.boxproxy.box` 的核心进程，**核心在跑才豁免**，装了但没开不误伤 |
| 代理标记的数据包 | 按 `PROXY_MARKS`（`16777216` / `33554432` / `50331648`）做 `-m mark --mark` 豁免 |
| 回环 | `-o lo -j RETURN` 永不过滤 |
| 已建连接 | `-m connmark --mark 0x4e520001` 豁免，避免代理长连接被中途掐断 |

**需要你注意的三点：**

1. **DNS 层可能被代理「抢走」**。mihomo 若用 TPROXY / REDIRECT 劫持 53 端口，
   本模块的 DNS 队列可能收不到包（取决于 `iptables -t nat -S OUTPUT` 与
   `-t mangle -S OUTPUT` 的顺序）。此时**拦截仍然有效**，只是走 SNI / QUIC 层，
   首次连接会慢一个 RTT。想确认哪层在干活：`adblock.sh status` 里看 `dns` / `sni` 两个计数。
2. **fake-ip 模式不影响判定**。本模块看的是 ClientHello 里的真实域名，不是解析结果。
3. **代理软件的「绕过大陆」规则会先于本模块生效**。被代理直连的流量仍会经过本模块过滤，
   被代理转发的流量由代理自己处理——这是预期行为，不是漏拦。

> 让某个 App 的 UDP/443 完全不过滤：`QUIC_EXEMPT_PACKAGES=com.example.app`（逗号分隔）。

---

## 性能

实测（骁龙 8 系，12 万条规则、590 条放行）：

| 指标 | 数值 |
|---|---|
| `adblock.sh status` 单次 | **约 180 ms**（单次 awk 读全部状态文件，原 474 ms） |
| 12 万条规则解析 | 几十毫秒（Go 解析器，比 toybox awk 快两个数量级） |
| 常驻内存 | 约 4 MB RSS |
| 每包开销 | 判定走 120 秒流缓存，已判定连接只有一次哈希查找 |

---

## 已知边界

- **ECH / ESNI 看不到域名**。只能靠 DNS 层拦；如果 App 同时用了 DoH + ECH，无法拦截。
- **QUIC 模式 2 需要内核支持 `nfnetlink_queue`**。缺失时自动降级为模式 1（REJECT），
  `status` 里会出现 `rules_reason=quic_nfqueue_unavailable`。
- **DoH 端点表要手动补**。`DOH_WATCH=1` 只记录表外新端点，不拦；确认后手动加进
  `doh_hosts.txt` 才生效。
- **只支持 arm64 / amd64**。armeabi-v7a 不提供二进制。
- **首次必须联网**。断网时装上是空名单（全放行），联网更新后才开始拦。
- **时间戳按手机时区**。守护进程启动时从 `persist.sys.timezone` 取时区，跨时区旅行后重启一次即可。
- **多用户 / 工作资料**：只处理 uid 0 与主用户；工作资料里的 App 是否拦截取决于其 uid 是否在豁免表里。
- **不做「整 App 放行」**。要放行请加域名，不要指望白名单包名。

---

## 命令行

面板能做的，命令行都能做（`su -c 'sh /data/adb/modules/nora_adblock/adblock.sh <命令>'`）：

```
status  start  stop  restart  force-restart  ensure  boot
set <KEY> <值>              # 热重载，约 2 秒生效
allow <域名>                # 放行
temp-allow <域名> <分钟>     # 临时放行
top [N]  top-apps [N]       # 今日命中 Top
recent [N]  log <关键词>     # 最近拦截 / 日志检索
get-observe  get-doh  doh-watch [N]
self-check  daemon-state  diag-export
update-rules  cloud-status  clear-dns-cache
config-export  config-import
```

---

## 从源码构建

纯 Go，无 cgo。需要 **Go 1.23+**、`zip`、`zipinfo`。

```sh
git clone https://github.com/ZhangAnAn0106/nora-adblock.git
cd nora-adblock
sh tools/build.sh        # vet + test(-race) + 双架构 + 打 zip
```

产物 `nora-adblock-<version>.zip` 直接可刷。
目录结构与构建细节见仓库内 `README.md` 的「从源码构建」「目录结构」两节。

---

## 许可

GNU General Public License v3.0，见 [LICENSE](LICENSE)。
