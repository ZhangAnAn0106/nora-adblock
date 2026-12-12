# 1.4.2-fix54r4（versionCode 57）

IP 拦截层（档位 2）优化 + 多后端。version 保持 1.4.2-fix54（守护版本门禁对齐），
面板 BUILD 1.4.2-fix54r4。未推 GitHub、未发 Release。

## 后端顺序：eBPF > ipset > nft > iptables 分桶链 > 守护解析降级

有的手机不支持 iptables（没命令或内核拒建链），旧逻辑直接 backend=none、
档位 2 失效。本版探测恢复多路，真建真挂试（命令在≠内核支持），只在
apply/sync 路径真探、结果落盘缓存（ipblk.backend 含每路失败原因），
status/diag 只读缓存。面板 backend_label 显示实际后端，诊断页逐路给原因。

- **eBPF（首选，守护侧）**：cgroup_skb egress 程序，手写 eBPF 指令序列
  （73 条）+ 手写 bpf(2) 加载器（golang.org/x/sys/unix，未引入 cilium/ebpf
  依赖）。uid0 豁免写死最前；只 drop UDP/443 且 dst 命中 LPM trie map
  （v4/v6 分开，max 16384，裸 IP 全长入 trie）；计数 ARRAY map。
  不依赖 pinning（/sys/fs/bpf 被 SELinux 拒也不影响），fd 由守护持有；
  名单差集更新先加后删；状态回写 ipblk.ebpf.state（applied/drop/attached）。
  注意：cgroup 程序被 cgroup 持有，守护退出不会自动 detach——切档位/关后端/
  守护关机显式 detach，脚本 rules_off 调 `--ebpf-detach` 兜底，加载前清理
  同名 stale 程序。attach 先试 BPF_F_ALLOW_MULTI 与系统程序共存；降级
  flags=0 前先 query，钩子上有别人程序就不降级（不踢 netd 记账程序）。
  探测走守护 `--ebpf-probe` 真加载真挂载，失败降下一路并记录原因。
- **ipset**：hash:net 集合（吃聚合 CIDR，hash:ip 只收单 IP 故不用），
  临时集合 restore 灌装后 swap 原子切换；入口链 uid0 RETURN + 一条
  `-m set --match-set dst DROP udp443`；计数读规则包数；off 拆链+destroy 集合。
- **nft**：inet 表 + interval 命名集合（吃聚合 CIDR）+ output 链
  （meta skuid 0 accept 豁免），nft -f 单事务灌装，counter 计数，off 删表。
- **iptables 分桶链**：见下。
- **无任何后端**：明确降级——applied=0 如实报、面板 ipblk_unavailable=1
  写清四路失败原因，UDP443 由守护 QUIC 解析（mode2 NFQUEUE 判 SNI）兜底，
  绝不假报生效；quic_guard 不再反复试 iptables 刷日志（状态变化才记）。

## iptables 分桶子链

入口链只做 uid0 豁免 + 按前缀分发，DROP 在子链：v4 入口 -/4→中层、-/8→叶，
叶桶 >64 条按 /16 拆、>32 再按 /24 拆；v6 -/8→中层、-/16→叶，>64 按 /24、
>32 按 /32 拆。分发规则按桶大小降序。子链命名 <base截20>_<a正式/t暂存><hex>，
统一可枚举：计数数入口+全部子链，off/卸载枚举全清，restore 事务灌装、
双代切换、OUTPUT 跳转形态、quic_guard 逻辑不变。

模拟实测（构造 4461 条 v4 聚集清单）：命中平均比较 2230→33 次，
未命中 4461→19 次（max 命中 168、未命中 54）。

## CIDR 精确聚合

灌装前排序去重后精确聚合：只合并完全覆盖的相邻 /32（v6 /128）兄弟块，
覆盖集合与聚合前逐 IP 一致，绝不扩大拦截。applied 口径改为聚合后内核
条目数，list4/list6 仍是清单 IP 数，面板分开显示；cap_dropped 只算上限
截断。构造清单实测 4461 IP → 4398 CIDR（真实名单相邻密度低，收益约
1–2%；主要收益在分桶/eBPF，聚合是顺手减条数）。

## 连接旁路：不做

filter 表不能打 CONNMARK（mangle 专属）；conntrack ESTABLISHED RETURN
顶置虽能跳过扫描，但名单更新后存量连接绕过新拦截，且与守护 mangle
connmark 快路径交互复杂。分桶已把平均比较降到几十、eBPF/ipset/nft
后端本身是哈希查找，收益/风险不划算，明确不做。

## 验证（沙箱，未真机）

- 假 iptables/ipset/nft/守护命令捕获灌装：分桶结构、uid0 顺序、OUTPUT
  跳转、计数含子链、off 无残留、ipset restore/nft 事务文件、探测顺序
  （eBPF 失败→ipset）、无后端降级（unavailable=1、guard 降级不刷日志）
  全过。聚合覆盖集合随机 20 组 + 构造清单逐 IP 一致。
- 守护 go vet / go test / go test -race 全过（含 eBPF 指令结构、差集、
  名单校验单测）；沙箱 `--ebpf-probe` 输出
  `fail:map4_create:operation_not_permitted`（无 CAP_BPF，如实降级）。
- bash/dash -n、面板 JS node --check 过。

## 真机待验

1. backend 显示哪一路（期望 ebpf）；若降级，诊断页看每路失败原因
   （SELinux 是否放行 bpf syscall、verifier 是否接受、attach 共存）。
2. drop 计数增长；名单 IP 的 UDP/443 被丢、TCP 不受影响、root/Box
   核心流量不被丢。
3. 关档位/切后端后 detach 干净；kill 守护后 stale 程序被下次加载或
   `--ebpf-detach` 清掉，不黑洞。
4. 若走 iptables 分桶：链条数口径（applied=聚合后条数）、子链存在、
   关档位后子链无残留（iptables -S | grep NORA_AD_IP 应为空）。
5. ipset/nft 两路本机无命令，未真机验证（假命令结构验证过）。
