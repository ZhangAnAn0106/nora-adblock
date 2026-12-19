# nora-adblockd

一个跑在 Android 内核层的广告 / 追踪域名拦截模块：用 iptables 把 **DNS 查询**与 **TLS 握手的
SNI** 送进自研的 Rust 守护进程判定，命中就返回 NXDOMAIN 或直接断开连接。规则全部走云端更新，
没有授权验证、不上传任何数据，并专门与 **BoxProxy 透明代理**做过共存适配。

| | |
|---|---|
| 版本 | **1.7.0**（versionCode 383） |
| 架构 | **arm64-v8a**（仅 arm64） |
| 环境 | KernelSU / APatch / Magisk；内核需支持 NFQUEUE（`nfnetlink_queue`） |
| 许可 | GPL-3.0 |
| 作者 | 桉桉（GitHub [@ZhangAnAn0106](https://github.com/ZhangAnAn0106)） |

> **English.** A KernelSU / APatch / Magisk module that blocks ad and tracker domains on
> Android by feeding DNS queries and TLS SNI into a custom Rust daemon through NFQUEUE.
> Blocked names get an NXDOMAIN answer or a closed connection. Rules come from a
> self-hosted list; there is no telemetry and no license check, and it is built to coexist
> with the BoxProxy transparent proxy. Requires arm64-v8a (x86_64 builds of
> both the daemon and the IP-layer builder are bundled at the same version)
> plus a kernel with NFQUEUE support. GPL-3.0.

---

## 使用方法（简洁版）

1. **安装**：在 KernelSU / APatch / Magisk 里刷入模块 zip，重启。首次联网会自动拉云端规则，也可在面板手动更新。
2. **面板**：在管理器里打开模块 WebUI，四页：首页看状态、拦截看记录、规则改名单、设置改开关与 AI 自学习。
3. **更新**：规则开机自动增量更新（没变不下载）；模块新版直接刷 zip 升级，配置、名单、学习成果保留。
4. **临时 root**：刷入后选软重启生效，不要完整重启（完整重启临时 root 失效，需重跑）。
5. **卸载**：在管理器里点卸载，重启后消失。

---

## 为什么用 Rust

守护、IP 拦截、面板全部用 Rust 写（面板液态 tab 栏为唯一 JS/CSS 例外），不是换个语言好看，是直接对应这个模块的实际收益：

- **性能**：无 GC、零成本抽象，DNS/SNI/QUIC 逐包判定走原生代码热路径，判定快、延迟低，正常连接不排队、不拖网速。
- **内存安全**：所有权与借用检查在编译期挡住空指针、越界、use-after-free。守护常驻 root 跑、逐包解析不可信的网络数据，畸形包不会把进程打崩，稳定性直接受益。
- **并发安全**：多队列判定、云端更新、面板请求并发跑，数据竞争在编译期就被拦下，不靠运行时小心翼翼。
- **静态二进制**：arm64 musl 静态构建，单个二进制不依赖系统库，临时 root / 永久 root、不同 ROM 都能直接跑，包体积约 2.75 MB。
- **低耗电**：无 GC 停顿、少唤醒少轮询、判定缓存命中不重复算，常驻后台 CPU 占用低。
- **自研可控**：云端下载自研 fetch（rustls HTTPS）、诊断/配置自研 tar/gzip/sha256、自研集合内核规则树，不依赖 curl/wget 等外部工具，也不打包他人模块。

---

## 它是怎么拦的

守护进程 `nora-adblockd` 挂在两个 NFQUEUE 队列上，逐包判定后回判决：

| 队列 | 抓什么 | 命中后的动作 |
|---|---|---|
| `queue 0` | UDP/TCP **53**（DNS） | 直接伪造一个 **NXDOMAIN** 应答返回给发起方 |
| `queue 1` | TCP **443 / 8443 / 80 / 2053 / 2083 / 2087 / 2096**（TLS 握手的 SNI）；`DOT_FILTER=1` 时再加 **853** | 计算 TCP RST，把连接**当场断开** |
| — | UDP **443**（QUIC），由档位 `IPBLK_MODE` 决定（`QUIC_MODE` 是派生值） | `0`：不处理；`1`（默认）：filter 表 REJECT，逼 App 回落 TCP 再按域名拦；`2`：解析 QUIC Initial 按 SNI 判定（解析失败放行）+ 广告 IP 直丢（IP 拦截层） |

判定顺序（先命中先算）：**我的放行 → 安全白名单 → 我的拦截 → 云端放行（精确 / 通配符）→ 云端拦截（精确 / 通配符）**。

几个关键设计：

- **连接级快路径**：一条连接的第一个包进了用户态判定后，结论以 connmark 打标
  （`0x4e520001` 放行 / `0x4e520002` 拦截），同一条连接的后续包在内核就判决完，
  **不再进用户态**。所以 DNS 这种一问一答开销小，长连接几乎零开销。
- **过载兜底（fail-open）**：用户态来不及时队列溢出，包会被直接放行——**拦截会失效，但网不会断**。
  是否发生过看 `status` 里的 `queue_0_drops` / `queue_1_drops`。
- **不缓存 DNS 结果**：没有正/负结果缓存，每个新流都要判定一次（见「已知限制」）。
- **守护进程本身不联网**：下载规则的只有 `adblock.sh update-rules`，它按 `rule_sources.txt`
  里固定的 https 源拉取，只认 https，失败保留旧名单。
- **配置与名单只在缺失时播种**：升级不覆盖你已有的 config 与名单。

## 与 BoxProxy 共存

BoxProxy 的流量带自己的 fwmark（默认 `16777216,33554432,50331648`），模块把这些标记的流量、
代理核心（`com.boxproxy.box`，运行时解析 uid）以及回环流量全部豁免，不抢代理自己的 DNS。
面板「运行状态」里会显示 BoxProxy 是否在线；在线时豁免自动生效，不需要重刷。

## 功能一览

- DNS 层按域名拦截，命中回 NXDOMAIN（不是超时，App 立刻知道不存在）
- SNI 层按 TLS 握手里的域名拦截，支持**分段 ClientHello 重组**（`SNI_REASM=1`）
- 云端规则自动更新（开机后 + 每 `CLOUD_INTERVAL_HOURS` 小时），带**数量陡降护栏**
- 三份本地名单：放行 / 拦截 / **DoH 端点表**，面板里分段编辑、保存前校验
- 可选 **DoT（853）拦截**（默认关，开前过 `dot-precheck`）、**DoH 端点表拦截**（默认关，域名 + IP 兜底）
- **QUIC / IP 拦截三档**（`IPBLK_MODE` 单一来源）：`0` 关、`1` 拒绝（默认）、`2` 解析 Initial + IP 拦截
- 误杀申诉、临时放行（趋势图 / 今日排行 / DoH 观察榜的面板 DOM 已删，不再提供）
- 连接日志（默认关）、诊断打包、配置备份 / 恢复、清 DNS 缓存
- 面板自带主题（跟随管理器 / 浅色 / 深色、Monet 取色、液态玻璃底栏、界面动画开关）

## 安装

1. 在 KernelSU / APatch / Magisk 里刷入本版模块 zip（1.4.2-fix54r4），重启。
2. **首次安装要联网拉一次规则**：进模块 WebUI →「云端规则」→「立即更新」；
   或等开机自动更新。**拉取前不拦截任何域名**（`blocklist.txt` 是空占位）。
3. 刷入或改过配置后让守护重新读取：

```sh
sh /data/adb/modules/nora_adblock/adblock.sh restart
```

升级：直接刷新版 zip 即可。运行时数据在 `/data/adb/nora_adblock`（config 与所有名单都在那里），
模块目录只放代码与 `data/` 种子，升级替换模块目录不会覆盖运行时配置与名单。

## 面板

底栏三个页签，所有卡片都可以折叠/展开，切页即时响应（动画只动透明度与位移，不等数据）。

### 控制页

| 卡片 | 内容 |
|---|---|
| 运行状态 | 运行/停止大状态、今日拦截与域名数、我的名单 / 上次更新 / BoxProxy / QUIC / DoT 状态行、重启按钮 |
| 守护详情（折叠） | 展开才读取：pid、握手版本、启动参数、最近日志尾巴 |
| 拦截开关 | 总开关、DNS、SNI、DoT、DoH、QUIC/IP 档位下拉（`0` 关 / `1` 拒绝 / `2` 解析 Initial + IP 拦截），改完约 2 秒热生效 |
| IP 拦截（档位 2 时生效） | 链里条数、最近刷新、失败域名、IP 层丢弃/连坐放过；立即刷新 / 诊断 / 现场自检 |
| 最近拦截 | 最近被拦的域名，每条可「放行」「临时放行（10 分钟）」「申诉」 |

### 功能页

| 小节 | 卡片 | 做什么 |
|---|---|---|
| 云端规则 | 更新状态 | 上次更新的时间、结果、源成功数、磁盘条数；「立即更新」「刷新」 |
| 名单 | 放行 / 拦截 / DoH 端点表 | 三个分段各自编辑并保存；保存前做语法与危险域校验 |
| 观测诊断 | 误杀申诉 | 面板里点过「申诉」的域名，只写本地 `appeals.log`，不上传（趋势图 / 排行 / DoH 观察榜 DOM 已删） |

### 设置页

| 小节 | 卡片 | 内容 |
|---|---|---|
| 外观 | 主题模式 / Monet / 液态玻璃 / 界面动画 | 只影响 WebUI，不碰拦截 |
| 日志 | 运行日志 / 连接明细 / 最近日志 | 两个开关 + 最近日志浏览 |
| 配置与危险操作 | 备份与恢复、危险操作 | 备份到 Downloads（config + 四份名单，恢复前自动留 `.bak`）、清空云端规则 |
| 诊断 | 诊断导出、清 DNS 缓存 | 一键打包现场 / 清系统 DNS 缓存让新规则立刻生效 |
| 自检 | 规则与状态自检 | 进设置页才跑（后台执行、带加载态），60 秒内切回不重跑 |

## 常用命令

```sh
M=/data/adb/modules/nora_adblock
sh $M/adblock.sh <命令> [参数]
```

| 命令 | 作用 |
|---|---|
| `status` | 全量状态（下面「日志与诊断」列了关键字段） |
| `start` / `stop` / `restart` | 启停守护；`force-restart` 强制重建 iptables 规则；`ensure` 幂等确保在跑 |
| `update-rules` | 拉取云端规则；`--force` 越过数量陡降护栏 |
| `rules-verify` | 校验磁盘规则与守护实际加载是否一致 |
| `self-check` | 自检（版本一致性、规则是否进内核、守护状态等） |
| `doh-check` | 校验 DoH 端点表与 IP 兜底表，并刷新 `doh_state.txt` |
| `get-doh` | 打印 DoH 端点表原文 |
| `dot-precheck` | 开 DoT 前的断网风险检查（系统私人 DNS 是否正指向要拦的端点） |
| `panel-timing show` | 查看面板切页时序打点（最近 20 行） |
| `panel-data core\|tools\|all\|<分段>` | 面板批量取数（一次 shell 输出多段） |
| `recent` / `top` / `top-apps` / `get-observe [小时]` | 最近拦截 / 今日排行 / 按 App 排行 / 趋势数据 |
| `allow <域名>` / `temp-allow <域名> [分钟]` / `appeal <域名>` / `appeals` | 放行、临时放行、写申诉、看申诉 |
| `get-userwhite` / `get-userblock` / `list-begin\|list-chunk\|list-commit <white\|block\|doh>` | 读名单 / 分块写名单（面板用） |
| `get-sources` / `save-sources` / `sources-status` | 规则源读取、保存、状态 |
| `conn-log [条数]` / `log` / `daemon-state` | 连接日志 / 运行日志 / 守护状态 |
| `diag-export` / `config-export` / `config-import` | 诊断打包 / 配置备份 / 恢复 |
| `set <键> <值>` | 改配置（键名见下节） |
| `clear-cloud` / `clear-dns-cache` / `update-check` | 清空云端规则 / 清 DNS 缓存 / 查更新 |
| `set IPBLK_MODE <0\|1\|2>` | 切 QUIC/IP 档位（单一来源；`QUIC_MODE`/`IPBLOCK_ENABLE` 由后端同步派生） |
| `iprev-refresh` / `iprev-diag` / `netcheck` | IP 层立即刷新（仅档位 2）/ IP 层诊断 / 解析链路现场自检 |

## 配置项

配置文件：`/data/adb/nora_adblock/config`（运行时数据目录；包内 `data/config` 只是 52 键默认种子，
只在缺失时播种/合并）。面板开关改的就是运行时那份，也可以 `adblock.sh set <键> <值>`。

**数据目录**：运行时数据统一在 `/data/adb/nora_adblock`（config、名单、日志、计数、IP 层状态）；
模块目录 `/data/adb/modules/nora_adblock` 只放代码、二进制与 `data/` 种子。面板定位的
`discoverDir`/`modDir` 是代码目录，不要与数据目录混淆。

**档位映射**（单一来源 `IPBLK_MODE`，其余为派生只读、后端 `set` 时同步）：

| `IPBLK_MODE` | 含义 | 派生 `QUIC_MODE` | 派生 `IPBLOCK_ENABLE` |
|---|---|---|---|
| `0` | 关，UDP/443 不处理 | `0` | `0` |
| `1`（默认） | 拒绝，REJECT 逼回落 TCP | `1` | `0` |
| `2` | 解析 Initial + IP 拦截（解析失败放行；广告 IP 直丢） | `2` | `1` |

| 键 | 默认 | 说明 |
|---|---|---|
| `ENABLED` | `1` | 总开关 |
| `DNS_FILTER` | `1` | DNS（53）拦截 |
| `DNS_CAPTURE_ROOT` | `0` | `1` 时让 53 端口在所有豁免（回环、uid 0）之前进队列；默认 0，与 BoxProxy 共存时不抢代理 DNS |
| `SNI_FILTER` | `1` | SNI（443 等）拦截 |
| `SNI_REASM` | `1` | 分段 ClientHello 重组；乱序立即放弃（等同放行） |
| `QUIC_FILTER` | `1` | 旧键（派生/兼容读），默认与档位 `1` 对齐；改档位不要改它 |
| `IPBLK_MODE` | `1` | **档位单一来源**：`0` 关；`1` 拒绝（默认）；`2` 解析 Initial + IP 拦截 |
| `QUIC_MODE` | `1`（派生） | 派生只读，与 `IPBLK_MODE` 同值（`0/1/2` 对应）；手改不改档位 |
| `IPBLOCK_ENABLE` | `0`（派生） | 派生只读：档位 `2` 时为 `1`，其余为 `0`；手改不启停 IP 层 |
| `IPBLK_MAX` | `8192` | IP 链条数上限，`0` = 不截断（shell 读） |
| `IPBLK_NET_BYPASS` | `1` | 解析走物理网络旁路，绕开代理 fake-ip（shell 读） |
| `IPBLK_CHAIN4` / `IPBLK_CHAIN6` | `NORA_AD_IP` / `NORA_AD_IP6` | iptables 链名（shell 读）；须与 `IPBLOCK_SET4/6` 同值 |
| `IPBLOCK_SET4` / `IPBLOCK_SET6` | `NORA_AD_IP` / `NORA_AD_IP6` | builder 写的集合名（`nora-ipblock` 二进制读）；须与 `IPBLK_CHAIN4/6` 同值 |
| `IPBLOCK_UPSTREAM` / `_UPSTREAM2` | `223.5.5.5` / `119.29.29.29` | 解析拦截域名的上游 DNS（shell + builder 读） |
| `IPBLOCK_TTL_MIN` / `_TTL_MAX` | `3600` / `86400` | 解析缓存 TTL 上下限秒（builder 读） |
| `IPBLOCK_BUDGET_S` / `_CONCURRENCY` | `60` / `32` | 单轮解析预算秒 / 并发（shell 读并传给 builder；后台刷新有下限抬升） |
| `IPBLOCK_ALLOW_MAX` | `3000` | 放行侧 IP 集合上限（builder 读） |
| `IPBLOCK_INTERVAL_H` | `6` | IP 层周期刷新间隔小时（shell + builder 读） |
| `IPBLOCK_NEG_SEED` | `0` | 无读者、已失效（负缓存默认开；关用运行时 `IPBLOCK_NEG_FORCE=0`） |
| `IPBLOCK_DOH` | `1` | 允许刷新时拉起 `dohfill.sh`（shell 读；包内不带该文件时不起作用） |
| `QUIC_EXEMPT_PACKAGES` | 空 | 逗号分隔包名，这些 App 的 UDP/443 完全豁免 |
| `DOT_FILTER` | `0` | TCP 853（DoT）拦截；开前必须跑 `dot-precheck`，Android 私人 DNS 是 fail-closed |
| `DOH_FILTER` | `0` | 拦 `doh_hosts.txt`（域名）与 `doh_nets.txt`（IP 兜底）；默认关，开了会误伤只用 DoH 的 App |
| `DOH_WATCH` | `1` | 只记录见过的 DoH 端点（`doh_watch.log`），不拦（面板观察榜已删） |
| `LOGGING` | `1` | 写 `daemon.log` 与 `blocked.log` 明细；拦截计数不受这个开关影响 |
| `CLOUD_RULES` | `1` | 允许 `update-rules` 拉取新规则；`0` 时已下载的规则继续生效 |
| `CLOUD_AUTO` | `1` | 开机后及每隔 `CLOUD_INTERVAL_HOURS` 小时自动更新 |
| `CLOUD_INTERVAL_HOURS` | `24` | 自动更新间隔 |
| `RULE_DROP_GUARD` | `1` | 数量陡降护栏：本次比磁盘少超过 `RULE_DROP_GUARD_PCT`% 且差额大于 `RULE_DROP_GUARD_MIN` 条就整次拒绝 |
| `RULE_DROP_GUARD_PCT` / `_MIN` | `30` / `1000` | 上面的两个阈值 |
| `REQUIRE_EXACT_SYNC` | `1` | 每次更新以云端集合为准整体重建，本地多出的条目自动删除（手工条目请写 `user_blocklist.txt`） |
| `PROXY_UIDS` / `PROXY_PACKAGES` / `PROXY_MARKS` | `0` / `com.boxproxy.box` / `16777216,33554432,50331648` | BoxProxy 豁免 |
| `BLOCK_OBSERVE` | `1` | 按「域名 + 小时 + uid」聚合写 `block_observe.tsv`，5 分钟落盘 |
| `BLOCK_OBSERVE_KEEP` / `BLOCK_OBSERVE_UID` | `7` / `1` | 保留天数 / 是否记 uid |
| `TEMP_ALLOW_MIN` | `10` | 临时放行默认时长（分钟，0 关闭） |
| `APPEAL_ENABLE` | `1` | 允许面板写本地申诉 |
| `CONN_LOG` | `0` | 连接日志开关（只记已解析的 SNI） |
| `CONN_LOG_KEEP` / `CONN_LOG_MAX` | `3600` / `200` | 保留秒数 / 环形条数 |
| `THEME_MODE` / `MONET` / `LIQUID_GLASS` / `BLUR` | `auto` / `1` / `1` / `1` | 面板外观 |

## 数据存放（目录结构）

全部数据分四处，升级保留、卸载删除的范围以此为准：

### 1. 模块代码 `/data/adb/modules/nora_adblock/`

刷包写入，升级整目录替换（`data/` 除外，见下）。不要手动改。

```
module.prop          模块信息（id=nora_adblock，name=nora-adblockd）
adblock.sh           面板后端与命令行入口
ipblk.sh             IP 拦截层（ipset/nft/iptables 分桶、CIDR 聚合、刷新/诊断）
ecom-guard.sh        电商/支付域名守卫（防误杀支付链路）
migrate.sh           旧数据目录迁移（一次性，幂等）
daemon-run.sh        守护拉起包装
service.sh           开机启动守护与看护
post-fs-data.sh      开机早期钩子（装链、清毒目录）
action.sh            管理器「操作」按钮入口
customize.sh         安装脚本（播种、备份、自愈脚本写入）
uninstall.sh         卸载清理
skip_mount           告诉管理器不挂载 system 文件（本模块无 system 覆盖）
nora-adblockd        守护二进制（安装时按架构从 bin/ 复制）
nora-ipblock         IP 层建表器（同上）
ipset                内置静态 ipset（同上）
bin/                 双架构二进制源（arm64/amd64，装完只留另一架构）
webroot/index.html   面板（单文件，无外部依赖）
META-INF/            Magisk 兼容安装模板（KernelSU 不走这里）
```

### 2. 运行数据 `/data/adb/modules/nora_adblock/data/`

所有运行期数据只存这里（r29 起统一，旧 `/data/adb/nora_adblock/` 已弃用，
安装时抢救配置后删除）。升级不覆盖用户文件，卸载随模块目录删除。按类分：

| 类别 | 文件 | 说明 |
|---|---|---|
| 配置 | `config` | 全部开关与参数，面板改的就是它；升级只补新键、不覆盖已有值 |
| 云端名单 | `blocklist.txt`、`whitelist.txt`、`block_wildcard.txt`、`allow_wildcard.txt` | 面板「立即更新」从云端下载，覆盖更新；删了会重新下载 |
| 规则源 | `rule_sources.txt`、`rules.meta`、`rules.env`、`rules_sync.state`、`cloud_status.txt`、`cloud_progress.txt` | 订阅地址与上次同步状态 |
| 我的名单 | `user_blocklist.txt`、`user_whitelist.txt`、`temp_allow.tsv` | 手动拦截/放行与临时放行，升级永不覆盖 |
| 内置保险表 | `safety_whitelist.txt`、`doh_hosts.txt`、`doh_nets.txt` | 支付/系统/连通性放行与 DoH/DoT 端点，升级合并补齐 |
| IP 层 | `ipblock.list`、`ipcache.tsv`、`ipblock.state`、`ipblock.apply`、`ipblock.backend`、`iprev.*`、`quic.state` | 解析出的 IP 清单、缓存与后端状态，删了会自动重建 |
| 统计 | `blocked_stats`、`block_observe.tsv`、`counts.env`、`app_labels.tsv` | 今日拦截计数、域名聚合、名单条数缓存、应用名缓存 |
| 日志 | `daemon.log`、`blocked.log`、`panel.log`、`panel_perf.log`、`ipblock.log`、`update-rules.log`、`conn.log`、`appeals.log`、`migrate.log` | 均有大小上限自动轮转，见「日志与诊断」 |
| 状态/缓存 | `boxproxy.state`、`.panel_core.cache`、`.panel_tools.cache`、`.status_slow.env`、`src_probe_cache.txt` | 面板与探测缓存，删了自动重建 |
| 锁/临时 | `.maintain-stop`、`.service.lock`、`.cloud_update.lock`、`.cloud_tmp.*` 等点文件 | 运行中短暂存在，正常退出自清；不要手动建删 |

### 3. 自愈备份（模块目录外）

```
/data/adb/.nora_adblock_restore/module/   代码+关键名单备份（安装时写入）
/data/adb/post-fs-data.d/nora-adblock-restore.sh
                                          开机自检：先删毒目录（见下），
                                          模块目录被删空时从备份恢复
```

真卸载时两者一并删除，不留残留。

### 4. 禁区：`/data/adb/modules_update/`

这是管理器的待更新暂存区。**任何脚本都不要在这里建 `nora_adblock` 目录**：
管理器开机时会用它替换正式模块，里面只有空 `data/` 就会把模块换成空壳
（1.5.1-r2 已修复旧版维护标志双写误建此目录的根因，并自清残留）。
只有刷包安装时管理器自己写入的完整模块（带 `module.prop`）才是合法的。

## 日志与诊断

| 文件 | 内容 | 说明 |
|---|---|---|
| `daemon.log` | 守护启停、规则重载、判决失败 | 单文件 512 KB，超限自动轮转 |
| `blocked.log` | 每次拦截的明细 | 受 `LOGGING` 控制 |
| `blocked_stats` | 今日拦截计数（总数 / 唯一域名） | 不受 `LOGGING` 影响 |
| `block_observe.tsv` | 域名 + 小时 + uid 聚合 | 观测数据文件（面板趋势图已删，`get-observe` 仍可查） |
| `doh_watch.log` | 见过的 DoH 端点 | 仅 `DOH_WATCH=1` |
| `conn.log` | 已解析的连接 | 仅 `CONN_LOG=1`，环形保留 |
| `appeals.log` | 本地申诉 | 只写本地，不上传 |
| `panel_perf.log` | 面板切页时序打点 | 最近 200 行 |

`status` 里最值得看的字段：

- `rules` / `rules_ok` / `rules_failed` / `guard_blocked` —— 规则条数与最近一次更新的结论（日志、面板、磁盘同源）
- `queue_0_drops` / `queue_1_drops` —— 队列溢出计数，**大于 0 说明发生过 fail-open 放行**
- `connmark_allow_hits` / `connmark_drop_hits` —— 内核快路径命中数，越大说明用户态压力越小
- `verdict_fail` —— 判决失败次数，应恒为 0
- `today_total` / `today_unique` —— 今日拦截
- `running` / `restart_ok` / `run_version` —— 运行状态与版本一致性

出问题时的标准动作：

```sh
sh /data/adb/modules/nora_adblock/adblock.sh status
sh /data/adb/modules/nora_adblock/adblock.sh panel-timing show
sh /data/adb/modules/nora_adblock/adblock.sh diag-export   # 打包现场到 Downloads
```

## 规则与同步

- 源固定写在 `data/rule_sources.txt`，格式 `block <https 地址>` / `allow <https 地址>`，只认 https。
  默认走 jsDelivr（GitHub 的 CDN 镜像），主地址失败时会自动换算成 raw 地址再试一次。
- 更新流程：多源并行预取 → Go 解析器（`nora-adblockd parse-rules`）去重、拆出通配符 →
  整份替换；`REQUIRE_EXACT_SYNC=1` 时还会按云端集合裁剪本地多出的条目。
- 护栏：`RULE_DROP_GUARD` 拦「数量骤降」这种云端事故；确认要接受时用 `update-rules --force`。
- 结论同源：`cloud_status.txt` 的 `status=`（`ok` / `partial` / `fail` / `busy` / `running`）是唯一结论，
  面板与日志读的是同一个值；白名单源单独失败时判 `partial` 并沿用旧份。

## 已知限制

- **没有 DNS 结果缓存**（也没有 TTL 语义）：每个新流都要过一趟用户态判定，靠 connmark 快路径
  摊薄同连接的后续包。
- **队列溢出会 fail-open**：用户态跟不上时包被放行，那一刻等于没拦；用 `queue_*_drops` 判断。
- **DoH 拦截默认关**，开启后只用 DoH 的 App 可能直接没网——这正是默认关的原因。
- **DoT 默认关**：Android 私人 DNS 是 fail-closed，开启前必须 `dot-precheck`，否则可能「连着但没网」。
- **加密 SNI（ECH）看不到域名**，这类连接不会被 SNI 规则命中，等同放行。
- **档位 2（解析 Initial + IP 拦截）** 依赖守护 + `nora-ipblock` 建表器（双架构均有）；
  IP 层起不来时会回落到「拒绝」并在面板黄条说明，修好后重选第 2 项。
- **建表器是反推重写版**：原 `nora-ipblock` 源码遗失，fix54r3 按原二进制实测行为
  重写（0.1.0-beta23-r3，双架构）；与原版的已知差异见
  `CHANGELOG-1.4.2-fix54r3.md`，档位 2 建链条数尚未与原版真机对比。
- 云端规则来自公共拦截列表，**可能误杀**：安全白名单兜住支付/系统服务，其余请在「最近拦截」里放行或申诉。
- 面板与守护通过管理器的 `exec` 通信：宿主 exec 冷启动慢时，**首次**取数会慢一些（1.4.1 已改成
  切页不等数据、先显示缓存再后台刷新）。

## 卸载与残留

- 卸载脚本会停守护、清全部自家 iptables 链（含 IP 层链与旁路路由/MARK）并删除
  数据目录 `/data/adb/nora_adblock`；用户名单与 config 会先备份到
  `/data/local/tmp/nora_adblock_backup_<时间>`，重装后可拷回。
- iptables 链、策略路由等内核运行时状态本来就不跨重启保留；若卸载后仍怀疑有残留
  （例如 QUIC 仍被拒），重启一次即可回到系统默认。
- 本模块不持久化改写 sysctl；个别运行时内核参数（如转发/反向路径类）即使被其它
  工具改过，卸载脚本也不会逐项还原，重启后由系统恢复默认值。

## 免责声明与出处

- 本模块仅供学习与个人使用。拦截可能造成个别 App 功能异常、登录失败或支付失败，**风险自负**；
  请先在一台备用机上验证。
- **不收集、不上传任何数据**。守护进程不发起网络请求；唯一的联网行为是 `adblock.sh update-rules`
  按固定 https 地址下载规则，没有统计、没有授权校验、没有回传。
- 规则出处：自建订阅仓库 [`ZhangAnAn0106/ad-dns-rules`](https://github.com/ZhangAnAn0106/ad-dns-rules)
  （拦截 + 放行两份），其中部分条目整理自公开的广告拦截列表；DoH 端点表为本地手工维护。
- 面板主题的 Miuix 颜色表取自 Miuix 0.9.4 的 `Colors.kt`（经 source-verified 核对），
  变量命名对齐 KernelSU 下发的 `colors.css`。
- NFQUEUE 绑定使用 [`github.com/florianl/go-nfqueue`](https://github.com/florianl/go-nfqueue)。

## 版本记录

- **1.4.2-fix54r3**（versionCode 56）：守护 Go 源码审查修复（畸形包 panic、QUIC
  包号长度与 SNI 解析、单例锁、stop 保证、配置竞态与热重载、DNS_CAPTURE_ROOT、
  通配符封网防护等，逐条见 `CHANGELOG-1.4.2-fix54r3.md`）；守护双架构同版重编
  （amd64 不再是 1.4.1 旧版）；IP 层建表器反推重写并补 amd64 版。
- **1.4.2-fix54r2**（versionCode 55）：fix54 审查修复版——总开关关闭后不再被面板/看护
  自动拉起；默认 `DOT_FILTER=0`/`DOH_FILTER=0`（不再静默开启绕过 precheck）；
  运行时数据目录统一 `/data/adb/nora_adblock`；档位只认 `IPBLK_MODE`
  （默认 `1` 拒绝，`QUIC_MODE`/`IPBLOCK_ENABLE` 为派生）；面板修 iprev-diag 无限循环、
  线路名注入、假成功与两个 ReferenceError；卸载清全部自家链与旁路。
  arm64 守护仍为 1.4.2-fix54，amd64 仍为 1.4.1 旧版且无 IP 层建表器。
- **1.4.1**（build 48）：面板三页重排；切页不再等 shell（点击即切换 + 180 ms 合成层动画，
  数据异步补上，切回用缓存 + 空闲预热）；趋势数据服务端聚合，下发体积与前端解析耗时大幅下降；
  「更新规则」的日志 / 面板 / 磁盘结论统一同源，修复每次显示失败并用旧配置的问题；
  自检移入设置页，趋势与排行移到功能页底部；名单与 DoH 端点表分段编辑；守护详情按需展开。
- **1.4.0**：双架构二进制（arm64 + x86_64）、QUIC 模式 2（解析 Initial）接进数据面。
- **1.1.0**：汇总 1.0.x 系列的改动——规则全走云端（自建库，约 12 万条）、通配符拦截、面板按管理器原生布局重排。

## 反馈

Issue：<https://github.com/ZhangAnAn0106/nora-adblock/issues>
（提问题时请附 `adblock.sh diag-export` 生成的诊断包，里面不含任何个人信息。）
