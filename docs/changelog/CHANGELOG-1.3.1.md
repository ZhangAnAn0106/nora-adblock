# 1.3.1（2026-12-06）

## 1.3.1

- DoT 853 改成 `DOT_FILTER` 门控（默认关）：1.3.0 是无条件进 SNI 队列，每个 DoT 连接白付一次用户态往返；现在默认不进队列，等于 1.2.x 的行为。开了才按解析器域名判，命中回 RST（不再等约 30 秒重传超时），App 立刻回落明文 DNS。
- DoT 开启前自检：面板点开开关先跑 `dot-precheck`，系统私人 DNS 正指着拦截表里的端点就拒绝开启并提示（Android 私人 DNS 是 fail-closed，拦了就是「连上但没网」）；没设 specifier 时二次确认。
- DoH 两张表：`doh_hosts.txt`（15 个端点域名，逐条 dig 确认过）与 `doh_nets.txt`（8 条 CIDR，只做 TCP 443 兜底）。`DOH_FILTER` 默认关，`DOH_WATCH` 默认开只记录不拦（`doh_watch.log` 每小时每端点一行，256KB 截断）；白名单永远优先，端点被放行就拦不到。
- DoH 校验命令：`doh-check` 校验两张表并写 `doh_state.txt`；支付/OTA 域（alipay、tenpay、oppo、oneplus、mi、heytap）进表直接拒绝；`doh-watch` 按域名聚合排行。
- QUIC 从 DROP 改成 REJECT：以前丢包等客户端自己握手超时才回落（Chromium 约 300ms–3s），现在内核回 ICMP 端口不可达，回落立刻发生。`QUIC_MODE` 三态：0 不管、1 拒绝（默认）、2 解析 Initial 只拦被拦域（需 1.4.0，1.3.1 会钳制回 1）。
- QUIC 豁免：`QUIC_EXEMPT_PACKAGES` 写包名，只走 QUIC、无 TCP 回落的游戏/VoIP 可跳过 QUIC 与队列规则；旧 `QUIC_FILTER=0` 仍可用（无 QUIC_MODE 时映射到模式 0）。
- SNI 重组改成 seq 感知：按 TCP 序号拼 ClientHello，重传段不再重复计入（以前会拼出「ClientHello + 重复尾巴」导致漏拦或误拦），缺口直接放行不等待；`SNI_REASM=0` 退回 1.3.0 的只看首包行为。
- 面板：DoT 开关（带自检）、DoH 拦截/观察两张开关、QUIC 三态选择器（旧复选框已删，避免两个控件打架）；状态区新增 DoT 行与 QUIC 模式显示。

版本信息：version=1.3.1，versionCode=35；daemonVersion 1.3.1。
