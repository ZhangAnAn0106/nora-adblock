# 1.4.2-fix54r24

- 修 eBPF 共存实验开关不生效：后端缓存新增 experiment/box_running 状态记录，实验状态变化（或旧缓存没记）一律重探；实验开但缓存后端不是 eBPF 也强制重探，不再继续用缓存的 iptables。开关切换时先删后端缓存再 sync，双保险防后台 sync 撞锁超时后 tick 仍用旧缓存。
- 修灌装失败只见 rc=1：apply 失败原因人话落 ipblk.log；ensure/sync 不再把带具体原因的 apply 文件覆盖成笼统「rc=1」；iptables-restore 灌装失败捕获 stderr 首行记日志（仍转逐条兜底）。
- 实验日志瘦身：只记 wlan0 + 当前默认路由上行接口，只留 tc filter 行与 clsact 行，去掉 rmnet 全量 qdisc 快照刷屏。
