# 1.4.2-fix54r27

提高拦截率（只动模块，不动 Box；Box eBPF 模式 + redir-host + ipset 后端不变）：

- DNS 全量捕获默认开：`DNS_CAPTURE_ROOT` 种子与守护默认均为 1，老用户升级时
  customize 一次性迁移为 1（标记文件防重复强改，之后面板可关）。
  规则顺序改为 回环放行 → Box fwmark 豁免 → udp/tcp 53 进队列 → uid 豁免：
  netd/root 代发的应用 DNS 全量判定（WiFi AGH 级覆盖），带代理标记的
  Box 核心 DNS 豁免不回环。面板新增「DNS 全量捕获」开关。
- DoT/DoH 过滤新装默认开（种子 `DOT_FILTER=1`、`DOH_FILTER=1`）；
  老用户不静默开启：缺失键只补 0、已有值不动，安装时提示去面板开
  （DoT 开前过 dot-precheck 防私人 DNS fail-closed 断网）。
  safety/用户白名单优先于 DoH 表，快手 plat/kwaicdn 不误杀（回归测试钉住）。
- IP 层扩 TCP443+UDP443：ipset/nft/iptables 分桶三后端同步，
  scope 变更触发 sync 重灌，旧链只有 udp 跳转时自动补 tcp 跳转；
  入口链补 Box fwmark 豁免（原只有 root），safety/放行域名 IP 不入表不变。
- 面板拦截率：守护新增今日判定计数（DNS 域名 + SNI/QUIC 连接，
  落 `blocked_stats` 的 `judged=`，跨重启保留、跨日清零），
  状态卡显示「拦截率 X%（拦截 / 判定）」并注明口径：
  豁免/回环/Box 标记流量不进队列、不计入分母，与 WiFi DNS 拦截率同口径。

验证：守护 go vet/test 全过（含 r27 顺序/判定持久化/快手 safety 测试）、
race（r27+快手）过、双架构重编 `--version` 1.4.2-fix54；
bash/dash -n 全过、面板 JS node --check 过；
假 iptables/ipset/nft 模拟三后端 TCP443 跳转与 mark 豁免齐全。
真机待验：刷入重启后面板拦截率分母明显涨、Box 代理正常、快手档位 2 流畅。
