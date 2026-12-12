# 1.4.2-fix54r13 safety 全路径 + 面板缓存 TTL

- safety 通配全路径钉死：DNS/SNI/QUIC 共用 Blocked() 判定，
  safetyWild 在云端黑名单之前；真实 safety 文件构造测试
  p66-plat/p5-plat/v23-3.kwaicdn 全放行（Blocked 与
  BlockedDoH 双路径）。
- 名单重载清 flow 表 + 删 conntrack 里自家 connmark 条目
  （conntrack -D --mark），新 safety/allow 对存量连接立即
  生效，不等 conntrack 过期；无 conntrack 工具时如实降级。
- 守护启动/重载日志新增 safety_wild=<n>，真机可核对通配
  是否真加载（此前只报 safety 总数）。
- 面板 core 缓存 TTL 4s→12s：刷新间隔 8s，4s 永远不命中、
  每轮全算 1-2s；12s 内回缓存，写操作仍清缓存保证新值。
- 验证：daemon go vet/test 全过、race（快手/safety）过、
  双架构重编 --version 1.4.2-fix54、bash/dash -n、JS check。
