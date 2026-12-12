# 1.4.2-fix54r6（versionCode 59）

真机 r5 诊断（2026-12-12 16:50）暴露问题的修复。version 保持 1.4.2-fix54。

## eBPF 后端真机可用化
- verifier 拒 `bpf_get_current_uid_gid#15`（cgroup_skb 无 current-task 上下文）：
  uid0 豁免改查 `skb->mark`（偏移 8，系统 bpf.h 实测），脚本在 mangle OUTPUT
  给 uid0 打 masked mark `0x4e520010/0x4e520010`（保留代理路由 mark 位），
  关档/卸载清规则。无 iptables 打不了 mark 时退化为 root 不豁免（核心流量
  目的多为节点 IP 不在广告名单，影响有限），程序仍只丢名单内 UDP/443。
- 全部 74 条指令 helper/ctx 审计：只剩 map_lookup_elem#1、skb_load_bytes#26
  与 mark 字段读，均在 cgroup_skb 允许集；测试硬断言防 helper15 回归。

## 面板读数与状态口径
- state_text 内核生效数只算 v6（5198 显示 1285）：apply 写状态时传
  applied 总数，灌装后计数缓存作废，不再读旧快照。
- state_class=hijacked 误报：以 net_bypass=fail 为准，旧 net_hijacked
  残留不再与「DNS 出口正常」打架；verdict 文案改证据式（redir-host
  空解析属正常，不预设 fake-ip）。

## 面板卡顿（后端 + 前端）
- 后端：内核计数单次 `-L` 全表（旧 -S+-L 两次 ×2 家族）、缓存 TTL
  3s→10s 与 6s 刷新对齐、rules_state 走快照、ipblock.state 一次读完
  （旧每字段一个 awk）。沙箱 5853 条量级 status 1043→275ms 首轮、
  652→229ms 缓存轮。
- 前端：切页新鲜期零 exec（旧最多 3 条 shell/次）、操作后合并刷新
  （放行 5→2 条 exec）、exec 门控（操作优先、过期刷新丢弃）、局部
  渲染指纹、日志只渲染最后 300 行、名单未保存编辑不被冲、轮询降频、
  backdrop blur 20→12px、去全屏 overlay blur。模拟 exec 条数全面下降。
- panel.log 的 `/system/bin/printf: Argument list too long` 改内建 echo。

## 日志时区统一
- 根源：守护时区初始化在 run() 中段（前半日志 UTC）+ TZ 环境压过
  persist 属性 + getprop PATH 问题。守护/建表器统一：persist.sys.timezone
  权威（文件+getprop 双试）→ TZ（IANA/POSIX 串）→ localtime 链 →
  date +%z 探测；main() 第一行初始化。daemon-run.sh 补 TZ POSIX 偏移串。

## 云端规则更新健壮性
- 无代理不傻等：实测路线，有代理走代理、无代理立即直连（国内镜像
  cdn/quantil/fastly 优先、raw 垫底，测速实测排序）。
- 单线路失败自动按测速序换全部六条镜像整轮重试（退避）；截断嫌疑
  继续换线、全嫌疑交 shrink guard 裁决（guard 不放松）。
- 代理迟到：直连整轮失败后等代理一轮再试；代理先行失败回落直连。
- 下载域名 safety_whitelist 种子补齐六域 + 下载前自愈运行时名单，
  不被自家规则拦死。超时放宽（block 12s/90s）、整轮预算 480s。
- 失败分类人话写 cloud_status（error_kind/error_hint/routes_tried），
  fake-ip 只凭 198.18 段证据判定。锁竞态不抢活锁、超时落状态。
- 保持：失败保旧名单、https 限定、8MB 上限、staging 事务。

## 验证
- 守护/建表器 go vet/test/race 过；脚本 bash/dash -n 过；前端 JS
  node --check + 双版本模拟；云端假 curl 46/46；计数假 iptables 断言。
- 未真机验证：backend 是否走 eBPF（verifier 放行）、条数 5198 量级、
  面板刷新耗时、drop 计数、Box 共存、云端更新实网。
