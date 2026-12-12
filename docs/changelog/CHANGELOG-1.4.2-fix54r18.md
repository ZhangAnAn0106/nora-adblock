# 1.4.2-fix54r18

## tc eBPF 探测结果可见
- 根因：--ebpf-probe 的组合错误把 egress/sendmsg 放在前面，900 字符截断把 tc 结果切掉，why_ebpf 从不提 tc，看起来像没探测。
- 守护每钩子记录一行结果（hook:egress/sendmsg/tc=ok 或 fail:原因），probe 逐行输出，脚本记入 ipblk.log；组合错误改 tc 在前，截断上限提到 2000。
- backend 选择认 tc 成功（probe ok 即 backend=ebpf），apply 走 tc 时 state hook=tc_clsact（r17 已有，本版核对）。
- why 人话改「三钩子均不可用」。

注：沙箱无 CAP_BPF，probe 如实 fail 并带三行 hook 结果；tc 真挂载待真机验证。
