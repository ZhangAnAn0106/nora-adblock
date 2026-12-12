# 1.4.2-fix54r17

## eBPF tc clsact 共存钩子
- cgroup_skb egress 与 sock_addr sendmsg 两钩子都被系统程序单模式占用时，新增第三路 tc clsact egress：与 cgroup 程序天然共存，不踢系统程序。
- 手写 SCHED_CLS 程序（mark 豁免、UDP443、LPM trie、计数，TC_ACT_SHOT 丢包；raw-IP 与 Ethernet 两种包头都认），rtnetlink 手写挂载，无 tc 命令依赖。
- 挂全部 up 非回环接口（wlan/rmnet 等），守护每轮 sync 跟随接口增减；切档/关机/卸载全接口 detach，stale 清理覆盖 tc。
- 降级链：eBPF(cgroup) > eBPF(sock_addr) > eBPF(tc) > ipset > nft > iptables 分桶 > 守护解析。why 逐路原因保留。

## 面板当前后端醒目显示
- IP 拦截卡片新增「当前后端」行：eBPF（tc clsact，与系统共存）/ eBPF（cgroup_skb）/ ipset / nft / iptables 分桶 / 无可用后端，带实际生效条数。

注：沙箱无 CAP_BPF，tc 真挂载待真机验证（backend=ebpf、hook=tc_clsact）。
