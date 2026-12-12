# 1.4.2-fix54r11 真机诊断修复（r10 真机证据）

- 快手刷几个后卡：blocked.log 17:42 p6-plat.wsukwai.com、
  v23-3.kwaicdn.com 被拦。safety 补 *.kwaicdn.com（纯 CDN 族整族
  子域）+ p*-plat/v*-plat.wsukwai.com 显式形态，升级合并自动补齐；
  traffic-monitor/adlog/ulog 继续拦。kwaicdn.com 进裸整域保护表
  （守护/建表器/脚本 awk 三处，29→30）。IP 建表器基数按 safety
  通配剔除，旧清单 ensure restore 重建。
- v6 没灌（list6=3435 applied6=0 apply_ok=1）：根因 ipblk gather
  的 expand6 用了 awk 区间量词 {1,4}，toybox awk 不支持、真机把
  全部 v6 地址判非法，gather 恒空还报 ok。改 length 校验；apply
  加静默失败护栏：清单有货但一族生效 0 且无报错时如实报 error。
- panel-data 真机仍 1-2.1s：core 输出 4s 落盘缓存，4s 内重复请求
  直接回缓存（切页/连点不全算），写操作命令清缓存保证新值；
  沙箱首轮 584ms、缓存轮 75ms 同字节。
- eBPF why 截断：--ebpf-probe 的 stderr 日志行被 head -1 抢走，
  why 只剩 egress 半截、看不到 sock_addr 失败。probe 关 logf、
  脚本只取 stdout 结论行、sanitize 上限 400→900；why 人话化
  （两钩子被单模式占用、已降级 iptables + 原始原因）。backend=
  iptables 正常工作不变。
