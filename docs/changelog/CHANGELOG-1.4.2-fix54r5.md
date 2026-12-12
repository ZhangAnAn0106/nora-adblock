# 1.4.2-fix54r5（versionCode 58）

修面板 IP 拦截卡读数不准、刷新卡顿、时间差 8 小时。真机 r4 现象：链里 0 条生效、最近刷新 08:37（本地 16:37）、后端 iptables 分桶（eBPF 没试过）。

## 根因与修复

1. **规则根本没灌进内核**：分桶灌装 `ipblk_ipt_fill` 只跑了 `iptables-restore -n`（测试模式）就置成功，重启后链里 0 条、applied=0。改为先 `-n` 验格式再真 restore 事务灌装，失败逐条兜底。
2. **后端缓存永不失效**：r3 时代旧 `ipblk.backend`（无 probe_ebpf 等字段）让 r4 永不重探，eBPF 没试过。缓存加 `cache_ver`+模块 `versionCode`，版本不符/缺新字段作废重探；非首选路探测超 7 天重探；customize 升级清 backend 缓存。老用户升 r5 开机自动重探 eBPF，诊断页逐路显示失败原因。
3. **读数同源**：生效条数/丢包计数读内核实况快照（含分桶子链，r4 丢包只数入口链恒 0），入库读清单文件实数，卡片/自检文案/state_text 同一口径，不再 0 vs 5853 打架；前端不再拿清单数冒充生效数；「失败域名」改标「本轮失败域名」（fail_domains 是本轮 queried 子集，与「本轮未轮到查询」分开）。
4. **时区**：zone 名（Asia/Shanghai）在 KSU exec 环境解析不了、date 按 UTC。脚本把已知时区换 POSIX 偏移串（CST-8 等）再 export；建表器 last_run 同样按 TZ 偏移/zone 映射写本地时间（0.1.0-beta23-r5，双架构重编）。
5. **刷新不卡**：内核计数 3 秒短缓存（每家族最多 2 次 iptables 调用，缓存内零调用）；domain_base 按 mtime+size 缓存（不再每轮扫 11.7 万行）；panel-data 分段耗时记 panel.log（secs_ms，ms 改真毫秒）；前端已有 in-flight 合并与 diag 60 秒节流，读数修好后 diag 不再常触发。

## 验证（沙箱假命令，非真机）

- 假 iptables/restore + 5853 条清单：restore 真灌（TEST+REAL 各两轮），applied=5800（聚合后），status set_entries=5800、pkt 计数含子链、state_text 同源。
- 旧 backend 缓存（r3 格式）读作 unknown，apply 后重探四路并写新格式缓存。
- TZ=UTC 环境 + getprop=Asia/Shanghai：last_run 输出本地时间。
- iprev-status 沙箱 0.84s（首轮）/0.46s（缓存轮）；panel-data core secs_ms 落盘。
- bash/dash -n、面板 JS node --check、建表器 go vet/test 全过。

## 真机待验

条数=内核实数、最近刷新=本地时间、刷新不卡、backend 是否走 eBPF（不走看诊断页原因）、drop 计数涨。
