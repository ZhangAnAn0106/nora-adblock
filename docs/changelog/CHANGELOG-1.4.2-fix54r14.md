# 1.4.2-fix54r14 取消安装时能力探测

- 用户令：取消 r12 的安装时内核能力探测与缺件镜像补二进制
  （「不支持就不支持」），刷包日志不再被能力探测刷屏。
- customize 不再跑 capability.sh、不再拉镜像；capability.sh
  与 data/tools-manifest.txt 已删除，$DATA/bin 的 PATH 优先
  逻辑同步去掉。
- 面板诊断页去掉「内核能力矩阵（安装时探测）」分组，
  ipblk 状态不再带出 cap_* 键。
- 后端降级链保留不变：运行时静默选可用后端
  （eBPF > ipset > nft > iptables 分桶 > 守护 QUIC 解析兜底），
  逐路失败原因仍在面板诊断与 ipblk.backend 可见。
- versionCode 67，面板 BUILD fix54r14，version 保持 1.4.2-fix54。
