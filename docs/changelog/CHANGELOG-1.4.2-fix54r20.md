# 1.4.2-fix54r20

## tc eBPF 与 BoxProxy 冲突修复
- 根因：tc 程序放行返回 TC_ACT_OK(0) 会终止 tc 分类，后面的 filter 不再执行；我方 filter priority=1 最先跑，BoxProxy 的 tc filter 被饿死（drop=0 但代理用不了，档位 0 恢复）。
- 放行改 TC_ACT_PIPE(3)：继续走后续 filter，与 Box 共存；丢包仍 TC_ACT_SHOT(2)。
- filter priority 1→40000（低优先级，已有/Box filter 先跑）。
- 接口收紧：只挂 wlan/rmnet/ccmni/eth，ap/swlan/p2p/rndis/usb 不再挂。
- mark 豁免补 BoxProxy App uid（数据目录属主动态取，不写死），与 uid0 核心一起打 masked mark。
- clsact qdisc 已存在时复用（EEXIST），detach 只删自家 filter 不动 qdisc。

注：沙箱无 CAP_BPF，真机验 Box 代理与 eBPF 后端同时正常、drop 计数。
