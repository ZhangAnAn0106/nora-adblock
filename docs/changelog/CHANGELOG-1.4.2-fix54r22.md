# 1.4.2-fix54r22

- eBPF/Box 共存实验开关：面板 IP 拦截卡片新增「eBPF 共存实验」，默认关（r21 行为：Box 在跑降级 iptables 分桶保代理）。打开后 Box 在跑也不降级，强制 tc eBPF（TC_ACT_PIPE、priority 40000），面板当前后端显示「eBPF（tc clsact，共存实验中）」；关掉立即重探恢复降级。开关存 config（EBPF_BOX_EXPERIMENT），重启保留，面板明示实验中。
- 实验日志：开关切换与后端探测时把时间、Box 进程状态、backend、ebpf.state（drop 计数）、apply 状态、tc filter/qdisc 快照追加到 /data/adb/nora_adblock/ebpf-experiment.log（超 256KB 自动截尾），供发回分析 Box 如何处置我方 filter。

## 实验时抓 Box 日志（adb，逐条跑）

```bash
adb shell 'su -c "cat /data/adb/nora_adblock/ebpf-experiment.log"'
```

```bash
adb shell 'su -c "tc filter show dev wlan0 egress"'
```

```bash
adb shell 'su -c "ls -la /data/user/0/com.boxproxy.box/files/box/run/"'
```

```bash
adb shell 'su -c "logcat -d | grep -i -E \"boxproxy|mihomo|ebpf|tc filter\""'
```

代理异常时先关实验开关恢复降级，再把 ebpf-experiment.log 发回。
