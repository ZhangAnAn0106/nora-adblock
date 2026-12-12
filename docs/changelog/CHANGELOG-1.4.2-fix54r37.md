# 1.4.2-fix54r37

## 整体审计修复（守护/脚本/面板/IP层/更新/安装卸载）
- 自检误报：nora_loaded_rules 只读当前 daemon.log，日志轮转后 started 行进 .1，自检报「守护只加载了 0 条」（实际 148107）。改优先 counts.env/blocked_stats、回退读轮转 .3→.2→.1→当前→stderr；无证据但守护在跑+rules.env ok=1 判 warn 不判 fail。
- 开关切换清 connmark/flow/QUIC 分片缓存，旧判定不复活；connmark 规则按开关生成。关总开关后 tick/ensure/guard 入口 ENABLED 门，不再装回 IP 链；ENABLED 判定统一精确。
- QUIC coalesced 非 Initial 跳过继续找、跨包 CRYPTO 分片重组、解析失败只缓存 5s（原 120s 漏判）；ECH 无 SNI 三态立即兜底，不再逐包缓冲到 8KB；DNS 多问逐问判、TCP pipelined 逐帧判。
- IP 解析：tick 不再直跑 builder（双 builder 并发），只走 worker 锁/240s 预算；allow 交错排队占比≤25% 不吃整轮预算；ipblock 通配预编译后缀索引（loadDomains 554ms/264MB→94.5ms/19.7MB 量级）；未查域名保留旧 IP 标 stale 渐进覆盖；EDNS0+TC 时 TCP 重查+校验 question；quic_guard 提到 tick 开头+service 5s 轮调，守护死时 443 不裸奔。
- ecom-guard hash 未变跳过、后缀 hash 判定、备份留 1 份（原每次启动全表扫 2-3.8s）；customize 升级保留旧云名单到新下载成功，离线升级不掉种子级；日志大小门轮转；iptables -w 5 防锁无限挂。
- 统计口径：total 不随淘汰扣减、三层统一计时起点；判定路径 IO 移出锁；关机等 tick 退出再清规则；flow/observe 等表硬上限。
- 面板整体布局：hero 拦截率独立大数字+分层三列小格、IP 卡按钮等高三列、云端卡分隔、最近拦截行高压缩、字号留白 token 收敛、底栏不遮挡（main/toast 算 inset、删 probeTag）、stat3 防溢出。

## 基准（x86，手机 ARM 约慢 2-4 倍）
- DNS 完整判定 ~1.2-1.9µs，SNI ~2.3µs，QUIC Initial ~12µs；判定本身不慢，短板在覆盖面，本轮补齐。
- ipblock 模拟 RTT20ms 并发96 一轮 240s 可查约 11 万域；未查保留 stale 不丢清单。

## 验证
- daemon+ipblock go vet/test/race 全过，新增 r37 测试；全部 .sh bash/dash -n、面板 JS node --check；自检复现沙箱通过（轮转日志 rules=148107 不再 fail）；安装升级卸载模拟通过。
