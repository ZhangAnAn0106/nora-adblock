# 1.3.2（2026-12-06）

## 1.3.2

- **1.3.1 的 REJECT 规则未生效，本版修复**：1.3.1 把 QUIC（UDP 443）与 DoH IP 兜底的 `-j REJECT` 写进了 mangle 表，但内核的 xt_REJECT 只注册在 filter 表，mangle 里装不上（EINVAL），规则静默丢失——QUIC 默认拒绝等于没开，比 1.3.0 的 DROP 还退了一步。本版新建 filter 表链 `NORA_ADBLOCK_REJ`，REJECT 规则全搬过去；mangle 链只留 RETURN / DROP / NFQUEUE。`verifyRules` 现在同时校验两条链，装不上就写 `rules.env`，面板直接显示“规则未生效”。
- DoT 命中不再伪造 RST：1.3.1 在 mangle 判决里把命中连接的包改成反向 RST，但那个包的路由已定、到不了本机 socket，实际效果与 DROP 一样，还多打一个伪造包。本版删掉 RST 分支，DoT 命中直接丢弃；想要“立刻失败”语义等 1.4.0 按端点 IP 在 filter 表拒绝。
- `QUIC_MODE=2` 写不进去了：1.3.1 里配置能存 2、面板也显示 2，但守护没有 quic.go、会钳回 1，等于骗人。本版脚本直接拒绝设置 2（报错并指向 1.4.0），面板把选项 2 置灰，状态输出新增 `quic_mode_effective`（真正生效值），面板只读这一行。
- 配置键补齐：`module/data/config` 新增 `DOT_FILTER` / `DOH_FILTER` / `DOH_WATCH` / `SNI_REASM` / `QUIC_MODE` / `QUIC_EXEMPT_PACKAGES` 六键（带注释），老用户升级时 `customize.sh` 缺哪行补哪行；`status` 缺键时按守护默认值输出，不再出现空值（此前 DoH 观察开关面板显示“关”，守护默认却是开）。
- `doh-check` 现在校验 CIDR：以前只查“两列 + 族是 4/6”，`8.8.8.8/33`、`0.0.0.0/0` 都能过，守护侧再静默丢行。现在语法 + 最小前缀双校验（v4 ≥ /24、v6 ≥ /64），写宽直接拒绝保存；`dot-precheck` 会查通配符放行（`allow_wildcard.txt`），不再误拒开启。
- 队列丢包计数列号修了：以前取 `$(NF-2)`，9 列取到用户态丢包、10 列取到包序号；现在按 proc.5 取 `$6+$7`（内核丢包 + 用户态丢包）。
- 工具页新增观测与诊断：今日命中排行（`top`，读 `blocked_stats`）、DoH 观察榜（`doh-watch`，可带条数）、DoH 端点表编辑（面板直接改 `doh_hosts.txt`，空表拒绝保存）、规则与状态自检（`self-check`，版本/规则/队列/名单/DoH 表/DoT 风险/配置键/更新源八项本地只读）、诊断导出（`diag-export`，一键打包日志与自检到 /sdcard/Download，默认不含我的名单）。控制页顶部加规则未装黄条（`rules_ok=0` 时显示）。
- 测试基线修绿：`no_cloud_test.go` 加 `nocloud` 标签（默认 `go test` 不再跑它；`-tags nocloud` 时仍按预期失败，守卫保留）；3 个旧测试把 mangle REJECT 写成了期望，全部迁到 filter 链；新增 `daemon/reject_test.go`（mangle 不得出现 REJECT、connmark-allow 必须在 REJECT 之前、`verifyRules` 用假 iptables 测漏装）。

版本信息：version=1.3.2，versionCode=37；daemonVersion 1.3.2。
