# 1.4.2-fix54r10 真机诊断修复（r9 真机证据 + 快手/面板补充）

- eBPF attach：prog 已能加载但 cgroup egress 已有 1 个程序
  （why_ebpf=attach_multi:operation_not_permitted）。attach 前
  query 现有程序 name/tag/type + attach_flags 判归属：自家 stale
  detach 后重挂，外国程序绝不踢。egress 被单模式占用时换钩子
  cgroup sock_addr UDP sendmsg4/6（uid0 豁免、port 443、复用
  LPM trie；verifier 拒 uid helper 则整路如实失败，无无豁免版）。
  why 人话化带现有程序名与 flags，state 新增 hook= 行。
- IP 层重启后没灌：restart 的 stop 写 off 墓碑后旧逻辑只触发
  全量 iprev-refresh，apply 停 off 几分钟。restart/force-restart/
  档位收敛/customize/ensure-all 见 off 立刻 iprev-ensure 从现有
  清单秒级重灌；sync 加单飞锁（customize/tick/worker 并发串行），
  off 墓碑绝不走「已灌好」早退。
- panel-data 真机 status 段 1.85s：慢计数（connmark iptables -L、
  ipt_live 全表、/proc 扫描、daemon.log 全文、BIN --status、
  observe）改 30s TTL 落盘缓存 + 过期后台单飞刷新，status 只读
  缓存并标 status_slow_age；cfg_get/net_get 改内建 read 零 fork；
  cfg_merge stamp 快路径 + 无变化不重写 config。沙箱同 harness：
  exec 399→179、暖缓存 iptables 调用 50→0。
- 快手档位 2 部分视频刷不出来（blocked.log 无快手域名）：视频
  CDN 主机在云端黑名单，SNI/QUIC 与 IP 层误伤。safety 新增
  *.pull/*.video/*.static/*.pcdn.yximgs.com + www/live.kuaishou.com
  （ad.a.yximgs.com 等广告主机继续拦），升级合并自动补齐；
  safety/放行名单比清单新时 ensure 先 restore 重建清单剔除旧
  CDN IP；名单重载清 flow 缓存，放行立即生效不等 120s TTL。
  QUIC 解析失败本就 fail-open，测试钉住。
- 面板下拉：首次打开默认收起（初始化强制关闭 + 500ms 合成点击
  忽略 + CSS 只认 .open）；定位优先控件下方展开、高度不够内部
  滚动，仅下方空间 <180 且上方明显更大才向上，不再盖 DNS/DoT
  区域；main 底部 padding 加安全区余量，底栏不盖内容。
- 验证：daemon/ipblock go vet/test 过、race（eBPF/快手）过；
  bash/dash -n、JS node --check + 下拉定位模拟、假命令计数
  （暖缓存 iptables 0 调用）过。沙箱无 CAP_BPF，eBPF 真 attach
  待真机。
- 真机待验：backend 是否走 ebpf（state hook=cgroup_skb 或
  sock_addr）、重启后面板 applied 千条量级、panel.log status
  段耗时、快手档位 2 视频、下拉首次打开收起且向下展开。
