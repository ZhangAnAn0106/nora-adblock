# 1.4.2-fix54r23

- 修 eBPF 共存实验开关保存失败 bad key：config 键白名单补 EBPF_BOX_EXPERIMENT（面板保存、ipblk 读取、data/config 种子三处一致），开关可正常打开/关闭。
- 修降级 iptables 后 0 条生效：sync 早退新增 applied 健康核对——清单非空但 applied=0 / apply_ok!=1 / state_class=error|applying|off 时强制重灌，不再只比 hash/后端永远早退；后端切换（ebpf→iptables 等）记日志并清计数缓存强制重灌；灌装后核对 applied>0，仍为 0 如实写 error 状态下轮重试；sync 锁等待超时如实失败不再静默返回成功。
