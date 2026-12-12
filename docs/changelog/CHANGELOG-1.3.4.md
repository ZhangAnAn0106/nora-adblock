# 1.3.4

> 实测（本沙箱，2026-12-06）：`go vet` 过；`go test ./...` 114 通过 / 0 失败 / 0 跳过（108 基线 + 本轮新增 6 项：F2 缺 iptables、F2 单族、M3 CIDR、N1 观测聚合、N3 临时放行、N4 连接日志环形）；`go test -race` 全绿；`-tags nocloud` 下 TestNoCloudRemnants 仍按预期失败（守卫在）；amd64 `--version` 输出 1.3.4；全部脚本 `sh -n` 过；面板脚本 `node --check` 过。NFQUEUE 队列 / 853 / connmark 本轮沙箱无 target，列为真机项，未冒充实测。

## 强制重启守护（核心，修 1.3.3 黄条的根因）

- 旧进程换不掉的原因：stop/start 只认 pidfile，pidfile 丢了/指死 pid 就谎报“已停”，旧 1.2.11 进程继续跑；面板又没有重启按钮，只有总开关。
- 新的三路枚举 daemon_pids()：pidfile pid（归属校验通过才算）+ pidof + /proc 全扫，去重。归属判定改成 exe：readlink /proc/<pid>/exe 去掉 " (deleted)" 后必须等于本模块 $BIN；cmdline 子串匹配废弃（grep/日志命令会误中）。
- stop_daemon()：$BIN --stop + 等；不停就对全部候选 TERM，等 3 秒；还在就 KILL，再等 2 秒；清链、删 pidfile、chain_gone 校验；还有活着的非僵尸守护就返回 1、不启动。start_daemon()：先扫全部候选，恰好 1 个 current 且 0 个 stale 才直接返回 0；有任何 pid 就先停干净，停不掉拒绝启动。
- 新增 force-restart 子命令：非 root 写 restart.result“需要 root”不静默失败；TERM 等 3 秒、KILL 再等 2 秒；失败返回 pids=... 且不启动新进程；清旧 pidfile、死锁、rules.env/rules.meta/旧 restart.result；清链并校验；setsid 启动（无 setsid 用 nohup）；restart_verify 核对 exe、pidfile 第三字段、二进制 --version、module.prop、运行日志全部一致才算成功；结果写 $DATA/restart.result，status 输出 restart_ok/error/pid/exe/running_version。
- 面板：标题栏右上角强制重启按钮（电源图标 + 文字竖排，固定 64px 列；320px 下副标题保持单行；强制重启入口在 1.3.6 改到状态卡 .btnrow，header 不放置任何按钮）；版本不一致时琥珀底 + 右上红点；点击先弹确认层（TERM 等 3 秒、仍在就 KILL、清旧 pidfile/死锁、当前连接中断几秒），确认后按钮 disabled、图标旋转、文案变“重启中…”，同时禁用卡片普通重启防连点；成功 toast 显示实际运行版本，状态卡显示 restart.result。状态卡保留普通“重启守护”入口（直接执行，不二次确认）。
- customize.sh 升级时 force-stop 不再要求 pidfile 存在（pidfile 丢了旧进程照样要停）；安装前校验二进制存在、含 parse-rules、--version 与 module.prop 一致，否则 abort（版本无关，不写死 1.3.4；源码包无二进制，刷入应明确失败）。

## F1/F2/F4

- F1：check_cloud 的 error= 误报修掉——正则改成 `error=.+`，成功路径写出的空 error= 行不再算失败；error=timeout 仍算失败。
- F2：无 iptables 时 rules.env 不再写 ok=1——applyRules 开头：无二进制 → error 日志 + ok=0 failed=1 reason=missing_iptables；只有 1 个族 → warning + reason=missing_ip4tables/missing_ip6tables；其它安装失败 → reason=install_failed。status/self-check 输出 rules_reason，面板黄条按三句具体原因显示。
- M1：latest_started_version 读 daemon.log 后回退 daemon.log.1；新增 running_version()（仅当前守护在跑时用 pidfile 第三字段）；无运行则 check_version=skip，空值不再 ok。
- M2：diag-export 增加 rules.meta、restart.result、daemon-state.txt、dot-source.txt、/proc/net/netfilter/nfnetlink_queue、process.txt（pidfile/pid/exe/cmdline/start_ticks/sha256sum/ps），输出带包 sha256。
- M3：Go validCIDR 改 netip.ParsePrefix（v4 /24–/32、v6 /64–/128）；shell doh-check 口径对齐（::/64 接受、双 :: 拒绝、7 组拒绝、尾冒号拒绝、v4 前导零拒绝）。
- L2：QUIC 注释“直接丢弃”改成“filter 表 REJECT”（module/data/config；README 里的 DoT“直接丢弃”是 plain DROP、本来就对，不动）。
- rules.meta 诚实性：dot_rule_source 增加 missing 分支——dot_rule=independent 只有 dot_rule_present=1 时才采信；无 iptables 启动时 dot-source 返回 missing，面板/自检不能把配置当安装事实。

## 新功能 N1–N5

- N1 拦截观测与排行：每次拦截按“域名+小时+uid”聚合写 block_observe.tsv（5 分钟落盘，保留 7 天）；脚本 get-observe 只读输出 hour=/domain=/uid=/pkg=/count=（包名查 /data/system/packages.list，查不到显示 uid）；面板控制页“拦截趋势”卡：24 根小时柱，点柱显示该小时 top 域名，每行可放行或临时放行 10 分钟。配置 BLOCK_OBSERVE=1、BLOCK_OBSERVE_KEEP=7、BLOCK_OBSERVE_UID=1。
- N2 规则健康自检 + 一键诊断：工具页自检顶部健康分（规则/队列/版本/云端/DoH 五项，红/黄/绿）；点任意一行展开 reason_* 原因；“打包现场”显示包路径与 sha256。自检输出统一 check_* + reason_*。
- N3 误杀申诉/临时放行：Go ListManager 增加 tempAllow（temp_allow.tsv 热加载，Blocked() 优先查，到期自动恢复，不写 user_whitelist.txt）；脚本 temp-allow <域名> [分钟]、appeal <域名>（写本地 appeals.log：域名/uid/时间/最近命中，不上传）；面板最近拦截每行：放行（永久）+ 临时放行 10 分钟（点击后变“已临时放行 MM:SS”倒计时，到期自动恢复）+ 申诉；工具页“误杀申诉”卡可看申诉记录。配置 TEMP_ALLOW_MIN=10（0=关闭）、APPEAL_ENABLE=1。
- N4 连接日志（默认关）：Go 在 NFQUEUE 判决回调里仅当 CONN_LOG=1 写 conn.log，环形 200 条、单条 ≤256B、不做 DNS 反查、SNI 只记已解析值（未解析写 -）；脚本 conn-log [n] 只读 tail；面板工具页开关（默认关，开启提示“会记录 IP/端口/uid，仅本地保留 1 小时”），列表显示最近 200 条，导出走诊断包。配置 CONN_LOG=0、CONN_LOG_KEEP=3600、CONN_LOG_MAX=200。
- N5 版本与守护状态看板：状态卡“守护详情”（pid、exe、pidfile 版本、日志版本、启动时长）；不一致红色提示；daemon-state 增加 uptime（/proc/<pid>/stat starttime 与 /proc/uptime 计算）与 pid。面板只读，不新增 root 操作。

## 沙箱实测（方案 §3，替身为编译的 Go 二进制，/proc/<pid>/exe 指向它）

- 旧“假停”复现：pidfile 指死 pid、旧进程仍在跑时，旧 pidfile 逻辑返回“已停”（status running=0），旧进程实际活着；新 force-restart 把它杀掉，新进程 ok=1，三版本 1.3.4、exe 一致。
- force-restart 无旧进程：rc=0，restart.result ok=1，三版本 1.3.4，exe 匹配。
- check_cloud：成功状态 ok；error=timeout → warn（空 error= 不再误报）。
- rules.env 无 iptables：PATH=/nonexistent 跑 amd64 二进制 --start，rules.env 为 ok=0 failed=1 reason=missing_iptables，启动日志有 error 行；单族（只有 iptables）时 reason=missing_ip6tables。
- 版本回退：移走 daemon.log、保留 .1 → version_running=1.3.4；无日志/无运行 → check_version=skip。
- diag-export：tar 含 rules.meta、restart.result、daemon-state.txt、dot-source.txt、process.txt（exe 与 pidfile 对得上）、conn.log、block_observe.tsv；nfnetlink_queue.txt 在沙箱缺 /proc/net/netfilter/nfnetlink_queue，未含——真机上有。
- doh-check：::/64 接受；1::2::3、7 组、尾冒号、v4 前导零、::/0 均拒绝。
- 面板渲染：393×852 与 320×700 均无横向溢出（scrollWidth == clientWidth）；320px 宽副标题“共存”自然换行不截断；确认层在 320px 完整显示（标题、文案、确认/取消双按钮）。

## 真机验收（待她刷 1.3.4 后做，方案 §5）

- 面板点标题栏“强制重启守护”，看 restart.result：ok=1、三版本 1.3.4、exe 对得上；黄条消失、运行版本变 1.3.4。
- 旧进程强制替换：刷包前正在跑的旧守护，刷完点强制重启后 pid 换掉、exe 是新路径。
- /proc 列数、OUTPUT 跳转、853 来源、DoT 真拦与白名单、DoH 域名/兜底、QUIC 回退、connmark 命中、队列丢包、TCP DNS RST、卸载（沿用 1.3.3 两份方案的验收项）。
- N1–N5：拦截趋势柱子与 top 域名、临时放行 10 分钟倒计时与到期恢复、申诉写入、连接日志开关与列表、守护详情 uptime。
