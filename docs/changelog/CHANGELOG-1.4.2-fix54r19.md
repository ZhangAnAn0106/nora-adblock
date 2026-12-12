# 1.4.2-fix54r19

## tc eBPF attach EINVAL 修复
- 根因：netlink 属性枚举差一位（TCA_BPF_NAME 写 8、FLAGS 写 9，内核应为 NAME=7、FLAGS=8、FD=6），name 字符串被当 FLAGS 解析，内核回 invalid_argument。
- 接口过滤：只挂 wlan/rmnet/ccmni/eth/ap 等真实上行，跳过 ifb/lo/dummy/tun。
- qdisc/filter 分开报错带 errno + extack 原文（NETLINK_EXT_ACK）；单接口失败继续试其他接口，错误汇总。
- 无上行接口时如实报 no_uplink_interface 降级。

注：沙箱无 CAP_BPF，tc 真挂载待真机验证；挂不上仍降级 iptables 分桶。
