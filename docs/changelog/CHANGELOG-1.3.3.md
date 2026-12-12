# 1.3.3（2026-12-06）

## 1.3.3

- **DoT 现在独立于 `SNI_FILTER` / `DOH_FILTER`，打开即查 `doh_hosts.txt`**：1.3.2 里 853 的判定被 `DOH_FILTER` 门控——默认 `DOH_FILTER=0`，即使用户打开 `DOT_FILTER=1`、853 已进队列，`dot.pub`、`dns.google` 这些端点仍直接放行，DoT 等于开了没用。本版判定按端口分流：853 只查 `doh_hosts.txt`（由 `DOT_FILTER` 控制），非 853 端口才由 `DOH_FILTER` 控制；白名单（我的放行 / 安全白名单）优先，853 上同样生效。**升级注意**：`DOT_FILTER=1` 的用户升级后 DoT 会真的开始拦以前放行的端点；如果系统私人 DNS 指向 `doh_hosts.txt` 里的域且没改 off，会“连着没网”——开之前面板自检会先拦，没过自检开不了。
- **关 SNI 时 `DOH_FILTER=1` 仍拦 443 上的 DoH 端点**：1.3.2 里 853 规则挂在 `SNI_FILTER` 下面，关 SNI 后 853 不进队列、`verifyRules` 还返回 0 失败（自检显示正常，误报）。本版 853 规则独立于 SNI；SNI 关 + DOH 开时 443 单独进队列、只按 `doh_hosts.txt` 判定（不查广告名单）；`verifyRules` 按 §0 的开关组合表重写期望条数，DoT-only / DoH-only 缺规则时也会报失败、面板黄条出现。
- **`doh_nets.txt` 过宽前缀会被忽略并在 `daemon.log` 告警（安全收紧）**：以前守护只校验 `n ≥ 1`，手写 `4 0.0.0.0/1` 会被接受、半个 IPv4 的 HTTPS 直接不可用；写错行还静默丢弃、无处可查。本版守护与脚本同一口径：v4 只收 /24–/32、v6 只收 /64–/128，过宽或非法的行不装规则、进程内只告警一次（启动时也校验，开关关着也查）。**注意**：有人故意写 /8 做整段运营商拦截的，升级后该行被忽略（其余行仍生效）。
- **面板保存端点表会拒绝支付/OTA 域**：1.3.2 里守卫只在 `doh-check`，面板 `list-commit doh` 直接写文件，能把 `alipay.com` 存进端点表、随后 `doh-check` 才报错，伤害已经造成。本版 `doh-check` 与面板共用同一份守卫（alipay / tenpay / unionpay / wechat / weixin / xiaomi / oppo / oneplus / mi / heytap 的 .com 域），面板保存时命中直接拒绝、原文件不动。
- **升级不再重置 `QUIC_FILTER=0`**：1.3.2 的 `customize.sh` 补键循环硬写 `QUIC_MODE=1`，把老用户显式关过的 QUIC 又打开了（守护只读 `QUIC_MODE`，`QUIC_FILTER` 的映射失效）。本版升级时缺 `QUIC_MODE` 按旧 `QUIC_FILTER` 推导（0→0，其余→1），已有显式值不动；`set QUIC_FILTER` 会同步写 `QUIC_MODE`，旧键继续可用。
- 文档：README 原理段按现实现重写（三层判定、两条链、853 独立开关；删掉“853 命中回 RST”旧文案），资产名与 `update.json` 对齐（`nora-adblock-x.y.z.zip`）；`四项修复方案-1.3.0.md` 顶部加勘误（REJECT 只能在 filter 表、853 耦合作废、队列丢包列号 `$6+$7`、CIDR 下限、端点表守卫共用）；`diag-export` 输出目录回退：/sdcard/Download → /storage/emulated/0/Download → /data/local/tmp → `$DATA`，三个都不存在也不再报错。
- **P0 启动链真正换上新 daemon**：1.3.2 里 `start_daemon`、`service.sh`、`post-fs-data.sh` 都把“有 pid”当成“已是当前版本”——新二进制覆盖了文件，旧 1.2.11 进程不退出，某次 1.3.2 的 `applyRules` 成功后没接管队列，留下“新规则 + 旧处理器”。本版：pidfile 加第三字段（版本），`start_daemon` 按 pidfile 版本 + `/proc/<pid>/exe` 身份校验，旧进程先强停；`service.sh` 看护与 `post-fs-data.sh` 开机早期改走 `ensure`；`customize.sh` 升级用 `force-stop`（只停进程/清链，不改 ENABLED）并校验；Go 启动时再用 `module.prop` 做第二道门禁（版本不一致拒绝启动、rc=3，调试可用 `NORA_ADBLOCK_ALLOW_VERSION_MISMATCH=1` 跳过）。`stop_daemon` 快捷路径也会收尾删掉已死 pid 的残留文件。
- **版本对账取最新启动行**：以前 `status` / `self-check` 用 `grep -m1` 取最老一条 started 行，面板一直显示 1.0.6；本版取最后一条，并补 running_version 与模块版本比对的黄条（正在运行旧版本时明确提示“正在运行 x，不是模块 y”）。
- **`rules_ok` 包含 OUTPUT 跳转**：以前 `verifyRules` 只数链内规则数，跳转丢了也报 ok；本版加两段 `-C` 检查（mangle 与 filter 各一段），失败计入 `failed`、面板黄条与自检变红；`diag-export` 新增 `iptables.output.txt` 与 `iptables.counters.v4/v6.txt` 三个文件。
- **853 规则来源可验证**：`applyRules` 写 `rules.meta`（version / pid / `dot_rule=independent`），新增 `dot-source` 子命令，自检 `check_dot` 改为三段判定（present / source）；旧 daemon 没有 meta 时不再报假 ok。
- **connmark 计数可见**：`status` 新增 `connmark_allow_hits` / `connmark_drop_hits` / `connmark_filter_allow_hits`，面板与 diag 都能看到快路径命中。
- **队列丢包公式不动**：仍是 `$6+$7`（6.1 内核 9 列实测：6=内核丢、7=用户态丢），只抽成 `queue_drops()` 函数，不用 `NF-2`。
- **`check_cloud` 误报修复**：以前 `grep -c 'fail'` 把 `sources_fail=0` 也算失败、永远 warn；本版只认非零失败行。
- 测试：新增 `daemon/dot_matrix_test.go`（SNI/DOH/DOT 14 条组合断言、DoT 白名单优先、SNI 关时 443/853 单独进队列、`verifyRules` 缺 853 规则报失败）与 `TestWarnBadDoHNetsOnce`（坏行日志恰一次）；`TestValidCIDR` 期望按新下限改；`TestSNIPortsMatchRules` 末段翻转。再加方案二的 5 个：`TestPidFileBodyCarriesVersion`、`TestModuleVersionReadsProp`、`TestRulesMetaRecordsDotSource`、`TestVerifyRulesDetectsMissingHook`（链在、OUTPUT 跳转丢了也报失败）、`TestDoTQueueWithoutSNI`（853 独立规则）；总计 108 顶层测试全过。

版本信息：version=1.3.3，versionCode=38；daemonVersion 1.3.3。
