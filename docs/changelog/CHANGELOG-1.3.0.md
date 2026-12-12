# 1.3.0（2026-12-06）

## 1.3.0

- 守护进程归属判定落到 Go 侧：pid 文件写「pid + 启动时间」两字段，停守护与查状态只认 cmdline 里带 nora-adblockd 的自家进程；停止改成先发信号、等进程自己退干净、再清链兜底，不再先清链后杀进程。
- 优先级调整（行为变更）：我的拦截高于云端放行。以前云端白名单里的域名用户永远拦不掉，现在我的拦截能压住云端放行；升级后这类条目会突然生效，是修复目的，不是乱拦。
- 安全白名单收窄：oneplus.com、oppo.com、coloros.com、heytap.com、ntp.org、pool.ntp.org、game.qq.com 七个整域删掉，改成 15 个具体主机（OTA 三个、时间同步三个、和平精英三个、支付六个）。OTA 三主机同步进了云端白名单。
- SNI 端口单源：443/8443/80/2053/2083/2087/2096/853 只在一处定义，iptables 与 hook 不再各写一份；DoT 853 进 SNI 队列，私有 DNS 的域名也能判一次。
- 拆掉 connbytes 1:8：SNI 不再只收连接前 8 个包，ClientHello 被分片时先缓存重组再判，拆两段绕过的口子堵上了；判完的流仍由 connmark 在核内直行。
- TCP 53 被拦不再等 5 秒：对 TCP 查询回 RST，App 立刻收到连接重置；UDP 仍回 NXDOMAIN。
- 判决失败不再静默：SetVerdict 出错记数并限频记日志，`--status` 输出 verdict_fail=，面板在大于 0 时黄条提示。
- 状态计数改走 counts.env：守护每次热重载后把各名单条数写进 counts.env，面板 status 不再每次扫全表；守护重启先清旧缓存。
- 开机窗口补上：新增 post-fs-data.sh 尽早装链，链丢了 slowTick 自愈重装；升级先停旧守护；`--version` 输出二进制版本，面板发现与模块版本不一致时提示重启。
- 队列改成 4096 槽（原 8192），MaxPacketLen 保持 0xFFFF；面板新增队列丢包计数，过载放行时看得见。
- 面板：名单分块保存（大名单不再 E2BIG 失败）；放行按钮先校验域名格式，不合法直接拒绝，不再静默改写目标；云端更新撞上另一轮时显示 busy，不再报红失败；版本不一致、队列丢包、判决失败共用一行黄条提示。
- 云端规则（ad-dns-rules，本地已改、未推送）：DoH/DoT 端点 dns.google、dns.google.com、cloudflare-dns.com、dns.alidns.com 入黑名单（doh.pub 与 mozilla.cloudflare-dns.com 早已在库）；OTA 三主机入白名单。依赖 DoH 出网的 App 若无法联网，从白名单放行对应端点。

版本信息：version=1.3.0，versionCode=34；daemonVersion 1.3.0。
