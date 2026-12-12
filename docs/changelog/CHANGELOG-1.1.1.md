# 1.1.1（2026-12-04）

代码全面审查后的修复版。**不含 1.2.0 的两项**：被拦 DNS 改快速失败（NXDOMAIN）、KSU 直接更新（updateJson）——那两项此前已批准但无法继续，本版不碰。

## 修复

- **service.sh 看护不再卡住自动更新**：旧版拉起守护进程后 `wait $dpid` 一直等到守护进程退出，循环走不到每小时的 cloud_check，重启后自动更新基本不跑。现改为轮询 `--status`，死了再重拉，每小时检查每次循环都跑得到；已死的后台进程只在确认死亡后才 `wait` 收尸一次。
- **update-rules 锁终于能清掉**：trap 与成功/失败结尾都用 `rmdir` 清锁目录，但目录里有 holder 文件，rmdir 每次都失败，全靠过期判断兜底。现改为 `rm -rf`。
- **Go 与 awk 解析器对齐**：hosts 行带尾注释（`0.0.0.0 域名 # 备注`）Go 之前直接丢、awk 保留，`mirrorRuleLine`、`parseAdGuardDomain`、`loadDomainFile` 三处现统一取 fields[1]。真实规则文件上 Go 与 awk 输出重新比对一致（blacklist plain 124956 / wild 149，whitelist plain 590 / wild 9）。
- **多问 DNS 不再漏拦**：`parseDNSQueryNames` 检查全部 QDCOUNT 个问题，以前只看第一个。
- **TCP DNS 流水线不再漏拦**：`stripTCPFrame` 以前整包长度不符就原样返回，首个标签变成长度前缀导致解析失败放行；现返回第一个完整帧。
- **IPv6 扩展头不再绕过**：`parsePacket` 以前遇到 Hop-by-Hop / Routing / Destination Options 直接放行，现逐跳走到 TCP/UDP；分片与 ESP 仍放行（无法可靠解析）。
- **SNI 补了 Cloudflare 系 HTTPS 备用端口**：2053 / 2083 / 2087 / 2096，与 443 / 8443 / 80 一起进队列。
- **iptables 下发失败不再静默**：`applyRules` 除建链外失败都记日志，`verifyRules` 校验链里确实有 NFQUEUE 规则；启动时若只找到一个 iptables 二进制，记警告说明另一地址族未过滤。
- **日志写文件加锁**：`logf` 多 goroutine 并发写与轮转可能丢行，现用互斥锁串行化。
- **flow 表定期清理过期项**：慢周期（15 秒）调用 `cleanupExpired`，不再只等表超 2 万条才扫。
- **用户名单保存加校验**：`save-userwhite/save-userblock` 以前 base64 解码后直接落盘，非法行要到守护进程加载时才静默跳过；现逐行校验域名格式，不合格整单拒绝、旧文件不动。实测：合法（含 hosts 注释行）通过，含非法行拒绝且旧文件保留。
- **配置写入加锁**：`cfg_set` 以前共用一个 `$CFG.tmp` 且无锁，并发改开关可能丢一个；现用唯一临时文件 + mkdir 锁（含死锁持有者清理）。

## 未修（有原因）

- **DoT 853 / DoH 绕过**：853 是她主力机私人 DNS（`dns.1006.ccwu.cc`）走的 DoT 端口，拦 853 会断她自己的 DNS；DoH 的 SNI 是解析商域名、看不到被查域名，无法按域名拦。只能做到：DNS 53 + SNI 443 兜底，DoT/DoH 仍是已知绕过口。
- **connmark 粘住旧决定**：放行/拦截改了后，已建立的连接要断开重连才按新规则走；清 connmark 要断连接，自动做风险大，不动。
- **QUIC UDP 443 一刀切**：设计如此，迫使 App 回落 TCP 再按域名拦；改动会动核心策略，不动。
- **规则下载无哈希/签名**：上游没发哈希，本地无法校验；安全白名单（本地、不走云端）仍保住支付/系统关键域。
- **TestNoCloudRemnants 本来就失败**：1.1.0 干净树上也失败，是公开版（去云端）变体的断言，不属于本版回归。

## 测试

- Go 工具链之前在 /tmp 下丢了，已重新下载 go1.23.0 到 `~/workspace/tools/go/bin/go`。
- `go vet ./...` 通过；除上述预存失败的 `TestNoCloudRemnants` 外，`go test ./...` 全部通过，新增 `TestParseDNSQueryNamesMultiQuestion`、`TestStripTCPFramePipelined`、`TestParsePacketIPv6ExtHeader` 均通过，`TestParseRulesFileGoEquivalence` Go == awk。
- `sh -n` 检查 adblock.sh / service.sh / customize.sh 均通过；`save-userwhite` 好坏两例实测通过。
- 二进制：`CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w'`，2.3M，内含版本串 1.1.1。

## 版本

- module.prop：version=1.1.1，versionCode=19；daemonVersion 1.1.1。
- 安装包：`广告拦截-1.1.1.zip`（979KB，SHA-256 `388b50cf0df5b677c83abd7b38ebabd35a97596cc9363ffc64f7d70ddccc63f4`），25 个文件，与 1.1.0 同结构。**未推 GitHub、未发 Release**——等她点头再推。
