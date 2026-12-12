# 1.3.5

> 实测（本沙箱，2026-12-06）：`go vet` 过；`go test ./...` 114 通过 / 0 失败 / 0 跳过（本沙箱规则库文件齐全，TestParseRulesFileGoEquivalence 通过；作者沙箱因缺 ../../ad-dns-rules-clean/blacklist.txt 为 113 通过 / 1 跳过，跳过项即该测试，不是失败）（Go 没改；version_gate_test 的硬编码期望 "1.3.4" 改成 daemonVersion，升版不再红）；`go test -race` 全绿；`-tags nocloud` 下 TestNoCloudRemnants 仍按预期失败（守卫在）；amd64 `--version` 输出 1.3.5；全部脚本 `sh -n` 过；面板脚本 `node --check` 过。NFQUEUE 队列 / 853 / connmark 本轮沙箱无 target，列为真机项，未冒充实测。

## 强制重启校验竞态（真机 1.3.4）

- 现象：模块 1.3.4 已装上，点强制重启后面板仍报“上次重启失败：verify failed: running log still old: 1.2.11 != 1.3.4”；但守护详情里 pid 10135、exe 对得上、pidfile 版本 1.3.4、启动时长 1 秒——除日志外其余校验全过了，新守护其实已经在跑。
- 根因：run() 的顺序是写 pidfile → applyRules → 写 started 行 → openQueue；force-restart 的等待循环只等 pidfile + /proc exe（进程启动后几毫秒就满足），此时守护还在 applyRules 里（真机跑真实 iptables 要几秒），started 行还没写；restart_verify 立刻查最新 started 行，还是 1.2.11。校验跑早了，不是守护没起来——首刷升级后的第一次重启必撞，第二次点就不会（日志里已有 1.3.4 行）。
- 修法（只改脚本，不动 Go 启动顺序）：restart_verify 的日志检查改成轮询，每 0.5 秒读一次 latest_started_version，最多等 30 秒，等到与 binary_version 一致才过；超时才 fail，error 里附 daemon.log 最后 15 行（不再只留一行 "running log still old"）；LOGGING=0 时守护根本不写日志，跳过日志检查（restart.result 留 note=log check skipped (LOGGING=0)，running_version 改取 pidfile 第三字段，面板成功行不再显示一条旧日志版本）；空日志不立刻放过，要进轮询等 started 行出现。
- 成功路径：write_restart_result ok 会整个重写 restart.result，旧的失败信息不再显示（status 的 restart_ok=1、restart_error 为空，面板显示成功行）。
- 守护详情 exe 行：改显示完整路径（换行显示，overflow-wrap），"(deleted)" 后缀看得见；之前只显示 basename，旧进程的关键证据被藏起来了。

## 最近拦截列表布局错乱（真机 1.3.4）

- 现象：域名被逐字竖排（"pa yd s…at pa y.cn"、"push-cdn.heytap…" 一行只剩两三个字符）。
- 根因：每行是一个单行 flex .rowline，里面 6 个子项（域名 + 数量药丸 + 时间 + 放行/临时放行/申诉三个按钮）；360px 宽下按钮+数量+时间占约 250px，域名只剩约 80px，break-all 就逐字换行。
- 修法：给最近拦截行单独加 class .rec（不改通用 .rowline，别处的状态行、守护详情行不动）：flex-wrap:wrap；域名占整行（flex:1 1 100%、min-width:0、overflow-wrap:anywhere）；数量/时间/三个按钮放第二行（flex:none，允许再换行）。用她截图里的真实长域名（payd 类、push-cdn.heytap 类）在 393px 与 320px 下验算：域名行 113–203px，均小于内容宽（333/260px），一行放得下；第二行约 325px，393px 下放得下，320px 下按钮换到第三行，不溢出、不竖排。

## 真机验收（待她刷 1.3.5 后做）

- 面板点标题栏“强制重启守护”应一次成功：restart.result ok=1、三版本 1.3.5、exe 对得上；黄条消失、运行版本变 1.3.5。
- 若仍失败，把 restart.result 里附的 daemon.log 尾部发来（不要只发一行报错）。
- 最近拦截列表：长域名一行显示，不再竖排；320px 宽下按钮换行不溢出。
- 守护详情 exe 行显示完整路径；旧进程时 "(deleted)" 后缀可见。
- 其余沿用 1.3.4 方案 §5（OUTPUT 跳转、853 来源、DoT 真拦、DoH、QUIC 回退、connmark、队列丢包、TCP DNS RST、卸载＋N1–N5）。
