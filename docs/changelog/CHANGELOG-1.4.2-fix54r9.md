# 1.4.2-fix54r9 真机诊断修复（r7 真机证据）

- eBPF verifier 拒载根因：v6 计数索引 `r8=1` 手写编码写成了
  src_reg=1/imm=0，verifier 报「60:(b7) r8=0 BPF_MOV uses
  reserved fields」。改 imm=1/src_reg=0；新增编码审计测试逐条
  断言全部 74 条指令的 reserved 字段（ALU|K src=0、MOV|X
  off/imm=0、END、JMP|K、JA、CALL、EXIT、LDX/ST/STX、
  LD_IMM64 第二槽全零、helper 只用 map_lookup/skb_load_bytes）。
- ipblk.apply 不存在：force-stop/ipblk_off 把文件删了，装完要等
  service 下一轮 tick 才重建。off 改写墓碑（applied=0/
  state_class=off，文件恒存在）；customize 装完后台 iprev-sync
  立刻重灌；apply 落盘改 tmp+mv 原子写，并补 list_hash
  （sync 一直读它判重灌，apply 从没写过，每轮白重灌）。
- daemon.log 首行 1970-05-29：开机早期时钟未就绪。守护 logf 与
  脚本 nora_now() 统一守卫：年份 <2024 写
  clock-not-ready(+开机/进程秒数)，不写假时间。
- user_whitelist.txt 为空：allow 写后回读校验，写不进去当场
  error 不假报 ok；save-user*/list-commit 非空名单存成空时
  先备份 .bak 并记 daemon.log（面板误读空后保存可恢复）。
- iprev-guard list 在 10611/12148 间跳：是解析轮次交替
  （新一轮清单与 DoH 并入/净化前后口径），非异常；日志改标
  list_ips + list_src=ipblock.list 并注明轮次交替属正常。
- 验证：daemon go vet/test 全过、race（eBPF/日志）过、双架构
  重编（--version 1.4.2-fix54）；沙箱模拟 allow 两条落盘、
  空存生成 .bak、假 date 1970 输出 clock-not-ready、iprev-off
  后 apply 墓碑存在；bash/dash -n 过。沙箱无 CAP_BPF，
  eBPF 真加载仍待真机验。
- 真机待验：backend 是否走 ebpf（why_ebpf 应消失）、
  ipblk.apply 存在且 applied 为千条量级、daemon.log 无 1970、
  allow 后 user_whitelist 有行。
