# 1.4.2-fix54r43

## 连接速度优化（不让软件有卡顿感）
- 上游连接：ipblock 上游改竞速——第一上游 250ms 未定性就启动第二上游对冲，先定性者胜；失败立即换下一个，不再逐个吃满 2s 超时。上游按实测 EWMA RTT 排序，健康上游自动排前，死上游被惩罚沉底。
- 每软件连接：SNI 首包判定去冗余（dohOnly 分类不再重扫两表，3 次扫描→1 次）；CONN_LOG 关闭时判定路径零分配（原子开关守卫，不再每包拼 IP 字符串）；DNS 计数去重改结构体键零分配；NFQUEUE 按队列拷贝上限 DNS 4KB / QUIC 8KB / SNI 16KB，减少 netlink 拷贝。
- 不卡顿兜底不变且复核：队列满 fail-open、--queue-bypass、判定池满放行，首包延迟上限由判定缓存+connmark 快路径保证（后续包内核直通不进用户态）。

## 面板点击灵活
- 底栏 pointerdown 即切页（不等抬起 click），click 兜底防重复。
- touch-action:manipulation 消双击缩放延迟；按下即缩放反馈；触摸区≥48px（底栏 52px）。
- 卡片 content-visibility:auto，长页滚动/刷新不卡；overscroll 防橡皮筋连带。

## 验证
- daemon+ipblock go vet/test 全过、race（R43/R42/safety/快手）过、双架构重编 --version 1.4.2-fix54。
- 新增 r43 测试：慢上游对冲 <1s 定性、EWMA 排序快者优先。
- 基准（x86）：Blocked 509ns、DNS 解析 284ns、SNI 解析 101ns、QUIC 解析 8.0µs。
- 全部 .sh bash/dash -n 过、面板 JS node --check 过。
