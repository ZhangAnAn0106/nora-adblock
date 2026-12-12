# 1.4.2-fix54r60 更新日志

fix54 审查修复版 r2–r60 汇总上传（versionCode 113，未发 Release，update.json 仍指向 1.4.0）。
逐轮明细见 `docs/changelog/CHANGELOG-1.4.2-fix54r*.md`。

要点：6 个 P0 修复、QUIC Initial 解密修复、DNS 全量捕获、IP 层 ipset 内置后端
（与 BoxProxy eBPF 共存）、云端更新看门狗与多源取新、拦截率真实口径、
红果/动漫共和国/抖音商城 safety 放行、拦截名单按软件分组、面板全液态玻璃+背景图。

---

# 1.4.0 更新日志

## 一、1.3.9 审计修复

| 级别 | 问题 | 改法 | 状态 |
|---|---|---|---|
| P0 | 面板 `api()` 拼命令时 `modDir` 未转义，路径含单引号会截断命令、可注入 | 加 `'` → `'\''` 转义 | 已改 |
| P1 | `counts_cached` 只看键在不在，不判断缓存是否比名单旧；手动改名单或云端替换后守护未热重载时长期显示旧条数 | 加 `[ 名单 -nt counts.env ]` 时间戳判断，过期现算 | 已改 |
| P1 | `log` 不校验行数、无上限，`log 999999` 会把 512 KB 日志整份吐回 WebView | 数字校验 + 上限 2000 / 下限 200 | 已改 |
| P1 | `config-import` 路径未限制，`..` 可越出 Downloads | 只接受 `$_out/*`，显式拒绝 `..` | 已改 |

## 二、status 单次 awk 重写（改前/改后实测）

**改法**：原实现每个字段一个 `$( )` 子 shell（`cfg_get` / `grep` / `cut` / `wc` 各起一个进程），12 万行规则下基本全是 fork 开销。改成一次 `awk` 读完 `config`、`counts.env`、`rules.env`、`restart.result`、`cloud_status.txt`、`blocked_stats` 与八份名单后统一打印；shell 只保留两次 `wc -c` 与 `/proc` 的 BoxProxy 检测。

**实测**（12.5 万行 blocklist + 3000 行 whitelist + 15 条 DoH 的合成数据，各跑 7 次取中位数）：

| | 改前 1.3.9 | 改后 1.4.0 |
|---|---|---|
| `status` 单次 | 474.3 ms | **179.8 ms** |
| 降幅 | — | **−294.5 ms（−62.1%）** |

**输出键无丢失**：改前 58 个键，改后 59 个（新增 `cloud_interval_h`）；`diff` 显示原有 58 个键一个不少、无改名。

## 三、新增功能

1. **三页信息架构收口为「控制 / 功能 / 设置」**（底栏不再出现「工具 / 高级」）。卡片数 5 / 8 / 5，合计 17 张，与重排前一致。
2. **日志检索与复制**：日志卡加关键字过滤、「仅拦截」开关、一键复制。
3. **配置备份与恢复**：`config-export` 把 `config` + 四份名单打 tar.gz 到 Downloads；`config-import` 取最近一次备份恢复，逐文件留 `.bak`，恢复后清 `counts.env`。
4. **按应用明细**：新增 `top-apps` 子命令，聚合 `block_observe.tsv` 的 uid，输出 `uid/pkg/count`。
5. **规则订阅间隔**：`status` 暴露 `cloud_interval_h`，面板可读到当前自动更新周期。
6. **QUIC 模式 2 解析器**：新增 `daemon/quic.go`，按 RFC 9001 §5.2 用明文 DCID + v1 salt 派生客户端 Initial 密钥，去头保护（含 `pnLen` 从受保护首字节低 2 位还原）、AES-GCM 解密、解析 CRYPTO 帧与 TLS ClientHello 的 `server_name`；`daemon/quic_test.go` 用自建密钥加密的完整 Initial 包做正反向用例。

## 四、逐条对账（做了什么 / 改了做法 / 不做和原因）

| 方案项 | 结果 |
|---|---|
| 三页信息架构收口 | **已做**，控制/功能/设置 |
| 日志检索与导出 | **已做**（检索 + 复制；导出走诊断导出的 tar，未单独做日志导出文件） |
| 配置备份与恢复 | **已做** |
| 首屏取数合并 | **改了做法**：实测 `boot` 聚合 539.9 ms 比分开跑 455.3 ms 更慢（多 fork 三个子进程），最终改为首屏只调一次 `status`、`recent`/`get-observe` 挪到首帧之后；exec 3 次 → 1 次 |
| status 性能 | **已做**，474.3 → 179.8 ms |
| 按应用明细 | **已做**（`top-apps` 后端命令；面板侧未加独立卡片，走观测与诊断现有卡片） |
| 规则订阅与定期更新 | **部分做**：`cloud_interval_h` 已暴露，定期拉取本身 1.3.x 已有（`CLOUD_AUTO`） |
| **QUIC 模式 2（解析 Initial）** | **已接进数据面**：`rules.go` 的 QUIC 分支按模式下发 REJECT 或 NFQUEUE，`main.go` 挂 `QueueQUIC` 队列回 verdict，自检与 `needReject` 联动。默认仍是模式 1，行为未变 |
| DoH/QUIC 端点表管理 | 1.3.9 已有，未改 |
| 面板主题 | 1.3.9 已有液态玻璃，未改 |

### QUIC 模式 2 的数据面接法

**规则侧（`rules.go`）**：`QUIC_EXEMPT_PACKAGES` 的 uid 豁免在模式 1/2 下都下发，然后按模式分流——

```
QUIC_MODE=0  →  不下发任何 UDP/443 规则
QUIC_MODE=1  →  -p udp --dport 443 -j REJECT                    （默认，与 1.3.x 完全一致）
QUIC_MODE=2  →  -p udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass
```

REJECT 目标在 mangle 表非法（1.3.x 踩过 `RULE_APPEND failed (Invalid argument)`），所以 UDP/443 这条一直挂在 filter 表的 `NORA_ADBLOCK` 链上。`needReject()` 相应改为「模式 1 或模式 2 或 DoH」，否则模式 2 那条 NFQUEUE 规则根本不会被建出来。

**handler 侧（`main.go`）**：新增 `handleQUIC`，挂在 `QueueQUIC`（queue 2）。判定链路与 SNI handler 同构——先查 flow 缓存（重复包不重复解密），再 `ParseInitialSNI` 取 ClientHello 的 `server_name`，命中 `sniBlocked` 才 DROP，否则 ACCEPT 并打 connmark，后续包走内核快路。

**fail-open 三层**：

1. 规则带 `--queue-bypass`：队列没人收（守护挂了）时内核直接放行，不是 DROP。
2. `openQueue` 已开 `NfQaCfgFlagFailOpen`：netlink 层队列满/出错时同样放行。
3. handler 内解析失败（非 Initial / 非 v1 / 去头保护失败 / 解不出 SNI / 空载荷）**一律 ACCEPT**，且把该 flow 记为「放行」，不让后续包再进用户态。

QUIC 没有「重连回 TCP」的可靠信号，被静默丢掉就是 UDP/443 整体不可用（部分 App 直接断网），所以上面任何一层都不允许把不确定变成 DROP。

**自检联动**：`rules_ok` 在模式 2 下额外 `iptables -t mangle -C OUTPUT -p udp --dport 443 -j NFQUEUE --queue-num 2`，规则没装上就红，不会出现「面板显示解析 Initial、实际一个包都不进用户态」。

## 五、验证（实际跑过）

- `sh -n` 全部 `module/*.sh` 通过
- 面板内联 JS `node --check` 通过
- `go vet ./...` 通过
- `go test ./...` 通过（含新增 `quic_test.go` 4 个用例 + `quic_wire_test.go` 5 个用例：模式 0/1/2 的规则生成、`--queue-bypass` 必在、模式 1 不得进队列、`needReject` 三态、解析失败必报错）
- `go test -race ./...` 通过
- `go build` amd64 / arm64 均成功，arm64 二进制 2,490,520 B；amd64 `--version` 输出 `1.4.0`
- `status` 输出键：原有 58 个全在，新增 `cloud_interval_h`，共 59 个
- 面板结构（chromium 无头 + CDP 真实改视口）：四宽度元素越界数 0、重复 ID 0、卡片 5/8/5、底栏文案 `控制/功能/设置`

## 六、未测（卡点写明）

1. **真实 verdict 通路未验**：沙箱没有 netfilter/nfqueue，`--queue-bypass` 与 `NfQaCfgFlagFailOpen` 只有代码与规则文本可证，**没有跑过一个真实包**。要知道「守护停掉后 UDP/443 是否真的放行」，只能在真机上 `iptables -t filter -S NORA_ADBLOCK` 看规则 + 停守护实测。
2. **真机全部未测**：当前连接的 Android 设备（OnePlus PLK110）只开放 `fs.read`/`fs.list`/`media.*`/`alarm.*`/`device.info` 等能力，**没有 `script.shell`、没有 UI 自动化、没有屏幕捕获**，无法装模块、跑 root 命令、点 WebView。以下因此全部无法验证：WebView 点击、软键盘、字体缩放、`confirm`、`navigator.clipboard`、返回键、QUIC 弹层实底、SELinux、文件权限、NFQUEUE、connmark、853、`config-export`/`config-import` 的真实 Downloads 路径、守护进程版本与 pidfile 对账。
3. **`documentElement.scrollWidth` 与逐元素结果不一致**：四宽度下 scrollWidth 恒为 429，但逐元素扫描无越界（n=0）。429 应为根元素度量假象；本版按逐元素结果判定无横向溢出，未用第二种方法交叉验证。
4. **面板验证用的是 `window.ksu` 桩返回的假数据**，不是真机 WebView。
5. **`boot` 命令**：保留为后端命令，面板不调用（实测更慢）。

## 七、模块包结构（可直接刷入）

```
module.prop                      1.4.0 / versionCode 45
customize.sh                     架构判断 → 选 bin/nora-adblockd-<tag> → 复制为 nora-adblockd → chmod 755 → restorecon
bin/nora-adblockd-arm64          e_machine 183
bin/nora-adblockd-amd64          e_machine 62
service.sh                       开机看护（boot_completed 后拉起、死了重拉、云端定时检查）
post-fs-data.sh                  开机早期装链（/data 已挂载时先起）
action.sh                        Magisk Action 按钮入口
uninstall.sh                     卸载清理
webroot/index.html               WebUI 面板（KSU/APatch 直接加载，Magisk 走 KSU WebUI）
data/                            首次安装播种的默认配置与名单
META-INF/com/google/android/update-binary    Magisk 安装入口
META-INF/com/google/android/updater-script   #MAGISK
source/                          完整源码 + CHANGELOG + 各版方案文档
```

**架构选择**：`customize.sh` 先按 `ro.product.cpu.abi` 映射（`arm64*|aarch64` → arm64 / 183，`x86_64|amd64|x64` → amd64 / 62），复制对应二进制后**再校验 ELF 头 e_machine 与 EI_CLASS**，两者不符直接 `abort`，不会出现「装上了跑不起来」。复制完 `rm -rf bin/`，模块目录不留双份二进制。

**合成目录实测**（本沙箱，`ARCH=x86_64`、`MODPATH=/tmp/mp`）：
- `customize.sh` 走完 → `nora-adblockd` 被复制且 `-rwxr-xr-x`
- `./nora-adblockd --version` → `1.4.0`，与 `module.prop` 一致
- `bin/` 已清理
- `adblock.sh status` 走新 awk 通路，返回 58 个键

> 注：`ui_print` 在沙箱里未定义（它由 Magisk 的 `util_functions.sh` 提供），最后几行 `ui_print: not found` 是沙箱缺函数，不是脚本错误；真机由管理器注入。

## 八、1.4.0 二次修复：真机「选模式 2 保存失败」

**现象**：刷 3.85 MB 那版并重启后，QUIC 下拉仍显示旧文案「解析 Initial（1.4.0；现在选了也不生效）」，选中后弹「保存失败」。

**排查结论（两处都不是打包残留）**：包里的 `webroot/index.html` 确实是新版（三个 `<option>`/`<button>` 的 `disabled` 已去掉、`data-quic="2"` 可点），但整条链路上有三个地方还在按「模式 2 未实现」写死：

| 位置 | 原代码 | 后果 |
|---|---|---|
| `daemon/config.go` | `if n == 2 { n = 1 }` | 守护把 `QUIC_MODE=2` 钳回 1；就算存进去也等于没存 |
| `module/adblock.sh` `set)` | `case "$val" in 0\|1) ;; 2) echo "error: ... Initial parser (quic.go)"; exit 1` | `set QUIC_MODE 2` 直接退出 1 → 面板 `stdout` 不是 `ok` → **「保存失败」** |
| `index.html` `quicLabel()` | `if (v === "2") return "解析 Initial（1.4.0；现在选了也不生效）"` | 下拉框**当前值**文案走这个函数，所以即使选项已更新，收起后仍显示旧句子 |

**改法**：
1. `config.go` 删掉钳制，`QUIC_MODE=2` 原样保留；非法值（如 9）仍走 `default` 忽略并回落默认 1。
2. `adblock.sh` 的 `set)` 白名单改为 `0|1|2`，非法值报 `error: bad value (0/1/2)` 并退出 1。
3. `index.html` 的 `quicLabel(2)` 改为「解析 Initial（按 SNI 判定，解析失败放行）」，保存成功提示改为「已保存：UDP/443 交给守护解析 SNI，约 2 秒生效」。
4. `config_test.go` 的 `TestQUICMode2Clamped` 改为 `TestQUICMode2Preserved`，断言 `QUIC_MODE=2` 必须保留（原来断言的正是那个 bug）。

**沙箱实测（合成目录 `/data/adb/nora_adblock`）**：
- `sh adblock.sh set QUIC_MODE 2` → `ok`，rc=0，`config` 写入 `QUIC_MODE=2`
- `sh adblock.sh status` → `quic_mode=2`、`quic_mode_effective=2`
- `set QUIC_MODE 7` → rc=1，`error: bad value (0/1/2)`，config 未被改写
- `go test ./...` 与 `go test -race ./...` 全通过

**真机需确认**（沙箱无法验证）：
1. 刷入后进面板，QUIC 下拉**收起状态**的文案应已是「解析 Initial（按 SNI 判定，解析失败放行）」——用来确认 webroot 真的换了新版。
2. 选中模式 2 应弹「已保存：UDP/443 交给守护解析 SNI，约 2 秒生效」，**不再**出现「保存失败」。
3. `su -c 'iptables -t filter -S NORA_ADBLOCK | grep 443'` 应能看到 `-p udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass`，且**没有** UDP/443 的 REJECT。
4. 停掉守护（`adblock.sh stop`）后 UDP/443 必须仍可用（`--queue-bypass` + `NfQaCfgFlagFailOpen` 两层 fail-open 的实际生效）。
5. 黑名单域名走 QUIC 时应被拦、白名单域名正常放行。

## 九、1.4.0 三次修复：真机「2 条规则没装进内核」与版本/pid 对不上

### 9.1 那 2 条规则是我自己的自检误报

真机黄条「有 2 条规则没装进内核」里的 **2**，正好是 v4 + v6 各一条，来自 1.4.0 新加的 QUIC 自检：

```go
// 错的三处
exec.Command(bin, "-w", "-t", "mangle", "-C", "OUTPUT",
    "-p", "udp", "--dport", "443", "-j", "NFQUEUE", "--queue-num", "2")
```

1. **表错了**：REJECT 目标在 mangle 表非法（1.3.x 踩过 `RULE_APPEND failed (Invalid argument)`），所以 QUIC 的规则一直建在 **filter** 表的 `NORA_ADBLOCK_REJ` 链上，不在 mangle。
2. **链错了**：查的是 `OUTPUT`，规则实际在 `NORA_ADBLOCK_REJ`。
3. **参数少了**：`iptables -C` 是逐参数比对，规则带 `--queue-bypass`，自检不带，必然 `does not exist`。

三处任何一处都足以让自检恒失败，所以规则其实**装进去了**，是自检在喊狼来了。改成：

```go
exec.Command(bin, "-w", "-t", "filter", "-C", RejectChainName,
    "-p", "udp", "--dport", "443", "-j", "NFQUEUE",
    "--queue-num", "2", "--queue-bypass")
```

失败时还会把 iptables 的 stderr 原文写进 `daemon.log`，不再只报一个 `rule(s) failed to install`。

### 9.2 优雅降级：内核没有 nfnetlink_queue 时回模式 1

极少数内核裁掉了 `nfnetlink_queue`，或 iptables 没编 NFQUEUE 目标。这种情况下模式 2 的规则装不进去，UDP/443 会变成**完全不过滤**——比 1.3.x 更差。新增 `nfqueueAvailable()`：先看 `/proc/net/netfilter/nfnetlink_queue`，没有就 `modprobe nfnetlink_queue`；仍没有则**降级回模式 1（REJECT）**，`rules_reason=quic_nfqueue_unavailable`，面板黄条里写明「按 SNI 判断未生效，UDP/443 整体拦截中」。拦截不会因为降级而消失，只是粒度变粗。

### 9.3 「运行 1.3.7 · pid 25292」是旧 restart.result

`restart.result` 记录的是**上一次「重启守护」的结果**，刷包不会删它。之前从 1.3.7 强制重启过，这份文件就一直在；1.4.0 刷入并重启手机后守护是新进程（pid 2739），但这行文案读的仍是旧文件，于是出现「运行 1.3.7 / pid 25292」与「守护详情 pid 2739」并存的矛盾。

**版本字符串来源**（都不是写死）：
- `restart_running_version` ← `$DATA/restart.result` 的 `running_version`（历史）
- `running_version` / `running_version_log` ← pidfile 第三字段 / `daemon.log` 最新 `started:` 行（当前）
- `module_version` ← `module.prop`
- `daemon_bin_version` ← `nora-adblockd --version`

**改法**：`status` 新增 `restart_stale`——当 `restart_ok=1` 且 `restart_running_version` 与 `module_version` 不同时置 1。面板据此改显示「上次重启结果来自旧版本 1.3.7（当前 1.4.0），已忽略；以守护详情的 pid 为准。」，不再把它当成本次运行。

### 9.4 真机上怎么确认规则真的装进去了

1. **黄条应消失**：状态页不再出现「有 N 条规则没装进内核」。
2. **看内核里的规则**（最硬的证据）：
   ```
   su -c 'iptables  -t filter -S NORA_ADBLOCK_REJ | grep 443'
   su -c 'ip6tables -t filter -S NORA_ADBLOCK_REJ | grep 443'
   ```
   应各有一行 `-p udp -m udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass`，且**没有** `-j REJECT`。
3. **队列真的在收包**：`su -c 'cat /proc/net/netfilter/nfnetlink_queue'`，第 1 列是队列号，应能看到 `2`（有流量时第 4 列 copy 计数会涨）。
4. **面板自检**：设置页「自检」应给 `rules_ok=1`；若 `rules_reason=quic_nfqueue_unavailable` 说明内核缺 nfnetlink_queue，已降级为全拦。
5. **版本对账**：状态页那行应变成「上次重启结果来自旧版本 1.3.7（当前 1.4.0），已忽略」；点一次「重启守护」后应变为「上次重启成功：运行 1.4.0 · pid <新 pid>」。
6. **fail-open 回归**：`su -c 'sh /data/adb/modules/nora_adblock/adblock.sh stop'` 后 UDP/443 必须仍可用（能刷视频），再 `ensure` 恢复。

## 十、1.4.0 四次修复：真机 daemon.log 定位出的两个真问题

### 10.1 日志里根本没有 1.4.0 —— 跑的还是旧进程

真机 `daemon.log`（57 行）**最后一条 `started:` 是 `version=1.2.11`（2026-12-04 13:58:28）**，之后全是 cloud update / logging 之类的运行期日志，直到 12-07 01:41。也就是说：刷了 1.4.0、文件换了，但**内存里跑的一直是 1.2.11**，新二进制从未接管。这一条同时解释了「版本显示 1.3.7」和「规则失败 2 条」两个现象——**面板读到的是旧进程的状态**。

- `restart.result` 里 `running_version=1.3.7 · pid 25292` 是更早一次强制重启留下的历史文件；
- 状态页那行直接读它，于是显示 1.3.7，而守护详情读的是活进程 pid，两边对不上；
- 配置里 `QUIC_MODE=2`，但 1.2.11 的 `config.go` 会把 2 钳回 1，所以「显示解析 Initial、实际在 REJECT」。

**改法一（让新版本真的接管）**：`ensure` 原来只靠 `/proc/<pid>/exe` 判定旧进程，部分内核上已删除的 exe 不带 `" (deleted)"`，判定失效就永远不重启。现在再加一道**版本兜底**：`pidfile 版本 != 二进制版本` 就 `stop_daemon && start_daemon`，并往 `daemon.log` 写一行 `stale daemon: running=1.2.11 binary=1.4.0 - restarting`。

**改法二（不再拿配置冒充生效值）**：`quic_mode_effective` 改为「只有运行中的守护版本 == module.prop 版本时才是 2」，否则回落 1 并置 `quic_mode_note=stale_daemon`；`status` 新增 `daemon_stale` 与 `daemon_stale_note`，面板状态页顶部直接显示红条「运行中的守护是 X（pid Y），当前二进制是 Z，点「重启守护」让新版本接管」。

### 10.2 「2 条规则」为什么无法从日志定位

`runSet()` 之前用 `exec.Command(...).Run()`，**把 iptables 的 stderr 丢掉了**，只在最后打一句 `N rule(s) failed to install (first: [args]: exit status 1)`——看不到 `RULE_APPEND failed: Invalid argument` 这类真正原因。现在改为 `CombinedOutput()`，失败时打印**完整命令 + err + stderr 原文**：

```
iptables iptables: 3 rule(s) failed to install — cmd: iptables -w -t filter -A NORA_ADBLOCK_REJ -p udp --dport 443 -j NFQUEUE ... — err: exit status 2 — stderr: "iptables: No chain/target/match by that name."
```

配合 9.1 修掉的自检误报（filter 表 + `NORA_ADBLOCK_REJ` + `--queue-bypass` 三个参数必须齐），下一版真机的黄条要么消失，要么带出确切的 iptables 报错。

### 10.3 真机上怎么确认「新版本真的接管了」

按顺序看，每一条都是硬证据：

1. **日志**：`grep 'started: version' /data/adb/nora_adblock/daemon.log | tail -1` → 必须是 `version=1.4.0`。**这是判定「刷包生效」的第一条**，不是面板。
2. **进程**：`cat /data/adb/nora_adblock/daemon.pid`（pid starttime version）第三列应为 `1.4.0`；`readlink /proc/<pid>/exe` 不应带 `" (deleted)"`。
3. **二进制**：`/data/adb/modules/nora_adblock/nora-adblockd --version` → `1.4.0`。
4. **面板**：状态页红条消失；`quic_mode_effective` 为 2 且 `quic_mode_note` 为空。
5. **规则真的在核里**（最硬）：
   ```
   su -c 'iptables  -t filter -S NORA_ADBLOCK_REJ | grep 443'
   su -c 'ip6tables -t filter -S NORA_ADBLOCK_REJ | grep 443'
   ```
   各应有且仅有一行 `-p udp -m udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass`，且**没有** `-j REJECT`。
6. **队列在收包**：`su -c 'cat /proc/net/netfilter/nfnetlink_queue'` 第 1 列能看到 `2`，有 QUIC 流量时第 4 列（copy 计数）会涨。
7. **fail-open 回归**：`su -c 'sh /data/adb/modules/nora_adblock/adblock.sh stop'` 后 UDP/443 仍可用（`--queue-bypass` + `NfQaCfgFlagFailOpen`），再 `ensure` 恢复。
8. **降级路径**：若 `rules_reason=quic_nfqueue_unavailable`，说明内核缺 `nfnetlink_queue`，已降级为模式 1 全拦——此时 UDP/443 应**被拦**（不是放行），面板黄条会写明原因。

> 仍未验：真实 verdict 通路、SELinux 上下文、真机 WebView 交互。沙箱无 netfilter，上述第 5–8 条只能在真机确认。

## 十一、1.4.0 五次修复：豁免为什么从 [0 10381] 掉成 [0]

### 11.1 不是配置被覆盖，是「一次采样」判了死刑

真机日志（1.4.0 四次启动都正常，18:32:00 那次突然 `exempt_uids=[0]`、`boxproxy=absent`、`exemptions=off`）指向 `detectBoxProxy()`：**它每次只采一次样，采样那一刻 `/proc` 里没有 Box 核心进程，就直接判定「未运行」，豁免整体关闭**。

判定链路（`daemon/boxproxy.go`）两道信号，缺一不可：

|  flavour | 信号 | 采样失败的可能原因 |
|---|---|---|
| Box for Root（模块版） | `/data/adb/box/run/box.pid` 指向的进程必须活着，且 `cmdline` 以 `/data/adb/box/bin/` 开头 | 开机时核心比守护晚起；核心重启的瞬间 PID 文件旧了 |
| BoxProxy（软件版） | 扫 `/proc/*/cmdline` 找 `com.boxproxy.box/files/box/` | 扫描瞬时没有匹配；SELinux 让某些 cmdline 读不到 |

`exempt_uids=[0 10381]` 里的 **10381 就是 BoxProxy 应用的 uid**——核心一「不可见」，这个 uid 就不再豁免，它自己的流量会被本模块的队列/REJECT 打到。配置（`QUIC_EXEMPT_PACKAGES` 等）**没有被清空也没有被覆盖**：`refreshExempt()` 每次都按 `bpPresent` 重新算，`bpPresent` 是这次采样的结果。

### 11.2 三处改法

1. **开机宽限 2.5s**：启动时若第一次采样为 absent，每 500ms 重试，最多 5 次。开机时核心比守护晚几秒起来是常态，不该因此丢掉豁免。
2. **运行期滞回**：出现立即生效（一次 present 就恢复）；**消失必须连续 3 次（约 6s）才认**。单次抖动不再把豁免打掉——这正是 `[0 10381] → [0]` 的成因。
3. **判定原因进日志**：`detectBoxProxyDetail()` 返回 `box.pid` / `app-core` / `box.pid-stale` / `core-stopped` / `no-core` 之一，日志变成
   ```
   boxproxy detection changed: absent (exemptions off, reason=box.pid-stale, confirmed over 3 samples)
   boxproxy not detected at startup (reason=core-stopped) — uid 10381 exemptions are OFF until the core shows up
   ```
   下次再出问题，日志直接告诉你是核心停了、PID 文件旧了，还是根本没装。

### 11.3 真机上怎么确认豁免恢复

1. **看启动行**：`grep 'started: version' /data/adb/nora_adblock/daemon.log | tail -1`，`exempt_uids` 应为 `[0 10381]`、`boxproxy=present`、`exemptions=on`。
2. **看内核规则里有没有 uid 豁免**（最硬）：
   ```
   su -c 'iptables  -t mangle -S NORA_ADBLOCK | grep 10381'
   su -c 'ip6tables -t mangle -S NORA_ADBLOCK | grep 10381'
   ```
   应各有一行 `-m owner --uid-owner 10381 -j RETURN`。
3. **看状态文件**：`cat /data/adb/nora_adblock/boxproxy.state` → `boxproxy=present` / `exemptions=on`（若是 `absent`，同一文件下方有 `checked=` 时间戳）。
4. **故意制造抖动**：`su -c 'sh /data/adb/modules/nora_adblock/adblock.sh stop && sh .../adblock.sh ensure'`（或直接重启 BoxProxy 核心），日志应出现 `boxproxy detection changed: present (exemptions on, reason=box.pid)`，且**不会再**出现单次 absent 就把豁免关掉的记录。
5. **面板**：状态页 `exemptions` 一项应为已开启；`quic_mode_effective` 为 2。

> 仍未验：真实 Box 核心启停时序、SELinux 下 `/proc/*/cmdline` 可读性。沙箱无 BoxProxy，只有 `detectBoxProxyDetail()` 的五个分支单测（`TestDetectBoxProxyDetailReasons`）。

## 十二、1.4.0 六次修复：拦截趋势图恒为空

### 12.1 数据从哪来

| 层 | 实现 |
|---|---|
| 记录 | `daemon/blocklog.go` `record()`：命中一次就给 `b.observe["小时\t域名\tuid"]` 加 1（`BLOCK_OBSERVE=1` 时，默认开） |
| 落盘 | `flushObserve()`：每 5 分钟由 `slowTick` 触发，合并进 `block_observe.tsv`（`小时\t域名\tuID\t次数`），保留 `BLOCK_OBSERVE_KEEP` 天 |
| 读取 | `adblock.sh get-observe`：读该文件，输出 `hour=/domain=/uid=/pkg=/count=` |
| 渲染 | `index.html` `renderObserve()`：构造最近 24 个小时桶，按 `hour` 字符串求和画柱 |

**与「今日命中榜」是两份数据**：榜单读 `blocked_stats`（每次拦截立即写），趋势读 `block_observe.tsv`（5 分钟一批）。所以「榜单有 180 次、图是空的」完全可能同时成立。

### 12.2 两个真问题

**① 时区错位（主因）**：守护进程用 `time.Now().Format("2006-01-02 15")` 生成小时键，而 **Android 上没有 `/etc/localtime` 可供 Go 读取，`time.Local` 会退回 UTC**；WebView 用的是手机本地时区（+08）。两边的小时字符串整体差 8 小时，24 小时窗口对不上，柱子全部落在窗口外——沙箱里用 node（UTC）配 +08 数据复现了同样的「命中桶为空」。

**② 每行 fork 一次 awk**：`get-observe` 原来对每一行都跑 `awk ... /data/system/packages.list`，3000 行要 6 秒以上，面板 `exec` 超时后拿到空 stdout，同样是一张空图。

### 12.3 改法

1. **落盘格式加绝对小时**：`record()` 改用 `observeKey()` 生成 `epoch\thour\tdomain\tuid`，文件变成 5 列；`epoch = t.Unix()/3600` 与守护进程时区无关。
2. **面板只按 epoch 分桶**：`renderObserve()` 用 `Math.floor(Date.now()/3600000) - i` 生成 24 个绝对小时桶，行数据用 `observeRowEpoch()` 取 epoch（旧 4 列行用 `hour` 字符串反推，升级不丢历史）。
3. **单次 awk 关联包名**：`get-observe` 改成一次 `awk` 读完 `packages.list` 再逐行 JOIN，3000 行从 6s+ 降到一次进程。
4. **空图必须说清楚**：没有数据时显示「守护进程每 5 分钟写一次 block_observe.tsv（BLOCK_OBSERVE=1 时才写）」；有行但都不在窗口内时显示「读到 N 行，但没有一行落在最近 24 小时内」。
5. **自检键**：`status` 新增 `observe_on=` / `observe_rows=`，空图时先看这两个值就能区分「没写」和「写了但读不到」。

**沙箱实测**：`sh adblock.sh get-observe` 对 5 列文件输出 `epoch=493660 hour=2026-12-07 02 ... count=180`；用同一份数据按 epoch 分桶，`493660`/`493659` 两个桶都命中（旧版按字符串比对时为 0 命中）。新增 `TestObserveWritesEpochColumn`、`TestObserveMergesLegacyRows` 两个用例，`go test` 与 `-race` 全过。

### 12.4 真机上怎么确认趋势图能出柱

1. **先看数据在不在**：`su -c 'wc -l /data/adb/nora_adblock/block_observe.tsv'` 应 > 0；`su -c 'tail -3 /data/adb/nora_adblock/block_observe.tsv'` 每行应为 **5 列**，第 1 列是 10 位左右的小时数（如 `493660`），第 2 列是 `YYYY-MM-DD HH`（**若是 UTC，会比手机时间小 8 小时，这是正常的，面板已不再依赖它**）。
2. **再看待办自检**：`su -c 'sh /data/adb/modules/nora_adblock/adblock.sh status | grep observe_'` → `observe_on=1`、`observe_rows=` 大于 0。
3. **看面板**：功能页「拦截趋势」应出现柱子，横轴按**手机本地时间**标注；点某根柱应列出该小时 Top 域名，与「今日命中榜」对得上。
4. **等一个周期**：刚开机/刚刷包时若还没满 5 分钟，图会是空的并显示提示文案——等一次 `slowTick` 落盘（≤5 分钟）后再点「刷新」。
5. **回归**：`su -c 'sh .../adblock.sh get-observe | head -3'` 应看到 `epoch=` 有值、`pkg=` 能解析出包名（若为空说明 `/data/system/packages.list` 不可读，不影响柱子）。

> 仍未验：真机 WebView 渲染、真机时区下 24 桶与本地时间对齐。沙箱只能证明「写盘格式 / 读取 / 分桶」三段逻辑正确，不能替代真机截图。

## 十三、1.4.0 七次修复：真机诊断包核对结果

诊断包 `nora-diag-20261207-024934` 解包核对，**六项里五项已正常**：

| 项 | 实测 | 判定 |
|---|---|---|
| 守护版本 | `pidfile_version=1.4.0` / `binary_version=1.4.0` / `running_version=1.4.0` / `exe=/data/adb/modules/nora_adblock/nora-adblockd` | ✅ 新版本真的接管了 |
| QUIC 生效值 | `quic_mode=2`、`quic_mode_effective=2`、`quic_mode_note=` 空 | ✅ 不再是「显示 2 实际 1」 |
| filter 表 443 规则 | v4/v6 各一行 `-A NORA_ADBLOCK_REJ -p udp -m udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass`，**无 UDP/443 REJECT**（4 条 REJECT 都是 DoH 的 tcp/443 目标） | ✅ 规则真在核里 |
| 队列 | `/proc/net/netfilter/nfnetlink_queue` 有队列 0/1/2，队列 2 已有 40 个包 | ✅ 在收包 |
| 趋势文件 | `block_observe.tsv` 492 行，**全部 5 列**，首列 epoch（499045…499050，覆盖最近 6 小时）；`observe_on=1`、`observe_rows=492` | ✅ 新格式已落盘 |
| 自检 | `check_version/rules/queues/blocklist/doh/dot/config/cloud` 全 ok，`rules_failed=0` | ✅ |
| 日志报错 | 18:29–18:31 的 `QUIC_MODE=2 but udp/443 is not queued to 2` 在 18:42 之后**不再出现** | ✅ 自检参数已修 |

### 13.1 还存在的问题（本次修掉）

**① 日志/时间戳整体慢 8 小时（根因，也是趋势图当初全空的源头）**
`blocked.log` 最后几行是 `2026-12-06 18:49:14`，而手机本地是 `2026-12-07 02:49`——**守护进程跑在 UTC**。原因：Android 没有 `/etc/localtime`，Go 默认也不找 `/system/usr/share/zoneinfo`，`time.Local` 静默退回 UTC。
**改法**：`import _ "time/tzdata"` 把时区库嵌进二进制，启动时 `initTimezone()` 依次尝试 `TZ` 环境变量 → `getprop persist.sys.timezone` → `date +%z` 固定偏移。这样日志检索的时间戳、`block_observe` 的小时列、`restart.result` 的 `at=` 都改成手机本地时间。

**② 「上次重启成功 · pid 13335」是死 pid**
诊断包里 `restart.result` 是 `pid=13335`（02:30 那次），而当前守护是 `pid=2787`（02:42 起）。两者版本都是 1.4.0，旧的 `restart_stale` 只看版本，于是判定「不过期」，面板照抄一个已经死掉的 pid。
**改法**：`restart_stale` 增加 **pid 比对**（`restart.result` 的 pid vs `daemon.pid` 的 pid），并输出 `restart_stale_reason=pid_mismatch|version_mismatch`；面板按原因给不同文案，新增 `daemon_pid=` 键。

**③ BoxProxy 核心 20~40 秒抖动一次，豁免跟着拆装**
日志：`18:42:29 boxproxy detection changed: present -> absent (reason=no-core)` → `18:42:45 ... present (reason=app-core)`。核心确实短暂消失（应用自己在重启核心），3 次采样（≈45s）仍会被打中，每次都要 `applyRules` 拆链重装。
**改法**：滞回阈值 3 → **5 次（≈75 秒）**，常量 `bpAbsentSamples`。短暂重启不再触发，真的停了才降级。

### 13.2 真机上怎么复核

1. `su -c 'date; tail -2 /data/adb/nora_adblock/blocked.log'` → 两边时间应**一致**（差 8 小时即修复未生效）。
2. `su -c 'sh /data/adb/modules/nora_adblock/adblock.sh status | grep -E "restart_stale|daemon_pid|observe_rows"'` → `daemon_pid` 等于 `ps -o pid,args | grep nora-adblockd` 的 pid；`restart_stale=0`。
3. 功能页「拦截趋势」应出柱，横轴为本地时间；点柱看该小时 Top。
4. `su -c 'iptables -t filter -S NORA_ADBLOCK_REJ | grep 443'` → 仍是 NFQUEUE queue 2，无 REJECT。
5. `su -c 'cat /proc/net/netfilter/nfnetlink_queue'` 队列 2 的 copy 计数应持续增长。

> 仍未验：真机 WebView 渲染、BoxProxy 核心抖动的真实周期（本次只按日志推断 20~40s）。

## 十四、1.4.0 定版：单一完整包（含 DoH 观察开关）

这一版**只出一个 zip**，前十三节的所有修复都在里面，不需要再叠加刷包。本轮新增：

### 14.1 新增：DoH 分组里的「DoH 观察」开关

之前 `DOH_WATCH` 只能命令行 `set DOH_WATCH 1`，面板上根本没有入口——`功能 → DoH` 只有「DoH 端点表」和「DoH 观察榜」两张卡，观察榜底下那句「DOH_WATCH=1 时记录」等于让用户自己找开关。

现在 **DoH 分组第一张卡就是「DoH 观察」开关**，与「DoH 拦截」并列但**互相独立**：

| 开关 | 键 | 作用 |
|---|---|---|
| DoH 拦截 | `DOH_FILTER` | 按端点表**拦**已知 DoH/HTTPDNS |
| DoH 观察 | `DOH_WATCH` | 表外新 DoH 只**记录**，便于发现后手动补表 |

- 走同一个 `set` 白名单（`adblock.sh` 的 `set)` 分支，`DOH_WATCH` 已在校验列表里，只接受 0/1）；
- 保存后 `toast("已保存，约 2 秒生效")`，守护的 `syncSwitches` 在下一个 15s tick 热重载，**不用重启守护**；
- 开态时两处说明文字一起变：开关卡下方变成「观察中：表外新 DoH 端点会出现在下面观察榜；只记录不拦截。」，观察榜下方变成「DOH_WATCH=1 · 正在记录；仅本地，确认后手动补进端点表。」

### 14.2 顺手修掉的三处「看起来修了其实没生效」

1. **`get-observe` 的 `-F'\t'`**：toybox/mawk 对 `-F` 里转义的处理不一致，一旦没展开成真正的制表符，`NF` 恒为 1，整段 awk 一行都不输出——面板拿到的就是空数组，于是显示「还没有按小时聚合的数据」。改成 `-F "$(printf '\t')"`，用真实制表符，任何 awk 实现都对。
2. **空图必须能自证**：趋势卡现在会区分两种空——「文件里有 N 行但没解析出来（get-observe 输出格式异常）」和「还没写盘（每 5 分钟一批）」。一张截图就能定位问题在哪一段。
3. **守护详情新增「二进制」行**：显示 `binary_sha256` 前 12 位。刷没刷上新包，看这一行，不再靠「版本号都是 1.4.0」猜。

### 14.3 刷入步骤

1. 把 `广告拦截-1.4.0.zip` 放进手机，Magisk / KernelSU → 模块 → **从本地安装** → 选这个 zip。
2. 刷完**不需要重启手机**。`customize.sh` 会先 `stop` 旧守护，`post-fs-data.sh` + `service.sh` 负责拉起新二进制。
3. 打开面板 → **设置** → 看「守护详情」：
   - `pidfile 版本` / `日志版本` / `二进制` 三行都应刷新（`二进制` 前 12 位与包内一致）；
   - 若仍显示旧 pid 或旧版本，点 **强制重启**（等价 `sh adblock.sh restart --force`），再刷新状态。
4. 首次开面板时如果趋势图还是空，等一个 5 分钟周期（守护每 5 分钟落盘一次）再点「刷新」；老数据会在下一次落盘时自动补上 epoch 列。

### 14.4 验证清单（按顺序做，每条都是硬证据）

| # | 操作 | 期望 |
|---|---|---|
| 1 | 设置 → 守护详情 | `pid` = `ps -o pid,args \| grep nora-adblockd`；`二进制` 有 12 位 sha256 |
| 2 | 状态卡底部 | 若 `restart.result` 是更早的进程，显示「上次重启结果来自更早的进程（pid 13335），当前守护是 pid 2787，已忽略」，**不再**出现「上次重启成功 · pid 13335」 |
| 3 | 功能 → DoH | 有「DoH 观察」开关；打开后两处说明文字变「观察中」「正在记录」 |
| 4 | `status` | `doh_watch=1`、`observe_rows` > 0、`quic_mode_effective=2`、`daemon_stale=0` |
| 5 | `sh adblock.sh get-observe \| head -2` | 每行以 `epoch=` 开头且是 6 位小时数 |
| 6 | 功能 → 拦截趋势 | 出柱；点柱显示该小时 Top；横轴为**本地**时间 |
| 7 | `iptables -t filter -S NORA_ADBLOCK_REJ \| grep 443` | `-p udp -m udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass`，无 UDP/443 REJECT |
| 8 | `iptables -t mangle -S NORA_ADBLOCK \| grep 10381` | `-m owner --uid-owner 10381 -j RETURN`（BoxProxy 豁免在） |
| 9 | `date; tail -1 blocked.log` | 两边时间一致（差 8 小时 = 时区修复未生效） |

### 14.5 验证不过时看哪一条日志

| 现象 | 先看 | 说明 |
|---|---|---|
| 趋势图仍空 | `wc -l /data/adb/nora_adblock/block_observe.tsv` 与 `awk -F'\t' '{print NF}' … \| sort -u` | 行数 0 = 没写盘（`BLOCK_OBSERVE`/守护未跑）；列数不是 5 = 旧格式，等一次落盘 |
| 面板仍显示旧 pid | `cat /data/adb/nora_adblock/restart.result` | 里面 `pid=` 与 `daemon.pid` 是否一致；不一致但面板没标红 = 面板 JS 是旧的 |
| 规则没进内核 | `grep -E 'failed to install\|Invalid argument\|No chain' /data/adb/nora_adblock/daemon.log \| tail` | 1.4.0 起会带**完整命令 + iptables stderr 原文** |
| QUIC 被降级 | `grep quic_nfqueue_unavailable daemon.log` | 命中说明内核缺 `nfnetlink_queue`，已降级为模式 1（REJECT） |
| 豁免掉了 | `grep 'boxproxy detection changed' daemon.log \| tail -3` | 现在带 `reason=box.pid-stale/core-stopped/no-core`，且需连续 5 次（≈75s）才降级 |
| 版本对不上 | `sh adblock.sh daemon-state` | 看 `binary_version` vs `pidfile_version` vs `latest_log_version` |

> 仍未验：真机 WebView 交互、BoxProxy 核心抖动周期、真实 NFQUEUE verdict 通路。以上第 1–9 条只能在真机确认。

## 十五、1.4.0 定版：趋势图空图的真正根因（parseKV 用错）

真机截图：「文件里有 501 行，但一行都没解析出来（get-observe 输出格式异常）」。落盘是好的，坏在**前端解析**。

### 15.1 根因

`index.html` 里的 `parseKV(out)` 是「**整段输出 → 一个对象**」的解析器：

```js
function parseKV(out){
  var o = {};
  String(out).split("\n").forEach(function(line){
    var i = line.indexOf("=");
    if (i > 0) o[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  });
  return o;
}
```

它按**行**切，每行只认**第一个 `=`**。而 `get-observe` 是一行一条记录、行内多个 `k=v`：

```
epoch=499045 hour=2026-12-06 13 domain=xxx.com uid=10374 pkg= count=1
```

于是 `parseKV("epoch=499045 hour=…")` 只得到 `{epoch: "499045 hour=2026-12-06 13 domain=… count=1"}`，`row.hour` 和 `row.domain` **都是 undefined**，被 `filter(row.hour && row.domain)` 全部丢掉 → 0 行 → 空图。

这解释了为什么反复修落盘（4 列→5 列、加 epoch、改时区）都没用：**数据一直是对的，是前端一行都没接住**。1.3.4 上线以来趋势图就没出过柱子。

### 15.2 改法

1. **`get-observe` 改成 `;` 分隔的 k=v 序列**（一行一条记录）：
   ```
   epoch=499045;hour=2026-12-06 13;domain=a.com;uid=10374;pkg=;count=1
   ```
   分号不可能出现在域名里，`hour` 里的空格也不再是歧义。
2. **面板新增 `parseObserveLine()`**：按 `;` 切段、每段按第一个 `=` 取值，专门用于「一行多字段」。`parseKV` 保持原语义，其它调用点（`daemon-state`、`status` 等整段单键输出）不受影响。
3. **`status` 里直接摊出落盘格式**，以后不用猜：
   ```
   observe_rows=492
   observe_cols=5
   observe_sample=499045|2026-12-06 13|2409872890fe1c010000000000000176.qrstuvwxyzab.com|10374|1
   ```
   制表符显示成 `|`，一行就能看出列数与字段顺序。
4. **横轴确认按本地时间**：桶由 `Math.floor(Date.now()/3600000) - i` 生成，标签用 `new Date(bucket*3600000).getHours()`——就是手机本地小时；守护写的是 UTC 也不影响（按 epoch 对齐）。

### 15.3 沙箱实测（真机同一份 501 行数据）

```
解析出行数: 492 / 492          ← 改前 0 / 492
总次数: 10528  最大柱: 3268
有柱的小时: 13:00=924 14:00=3100 15:00=1000 16:00=1229 17:00=3268 18:00=1007
```

### 15.4 真机复核

1. 功能页「拦截趋势」应出 6 根柱（21:00–02:00 本地），点柱显示该小时 Top 域名。
2. `su -c 'sh /data/adb/modules/nora_adblock/adblock.sh status | grep observe_'` → `observe_rows`、`observe_cols=5`、`observe_sample` 三行；`observe_sample` 里应是 5 段、`|` 分隔。
3. `su -c 'sh …/adblock.sh get-observe | head -2'` → 每行以 `epoch=` 开头、字段间是 `;`。
4. 若仍空：对比 `observe_cols`（不是 5 = 旧格式未落盘）与 `observe_sample` 的段数（不是 5 = awk 的 `-F` 没吃到真制表符）。

> 仍未验：真机 WebView 渲染。沙箱已用真机导出的同一份 TSV 跑通「读取 → 解析 → 分桶」全链路。
