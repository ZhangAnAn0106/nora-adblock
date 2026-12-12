# 1.4.2-fix54r21

- Box 共存降级：BoxProxy 核心在跑时 tc eBPF 自动降级 iptables 分桶（面板当前后端显示「iptables 分桶链（Box 共存降级）」），Box 停后下轮 sync 重探回 eBPF；切换走现有 sync/apply，不丢清单。
- 面板 IP 卡片布局：当前后端整行不截断、.kv 值允许换行、解析详情折叠。
- 链里条数 0 修复：eBPF state 为 0 时用 apply applied_total 兜底。
