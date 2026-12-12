# 1.4.2-fix54r3（versionCode 56）· 审查修复版

> fix54r2 只修了脚本/面板侧（守护源码当时不在手边）。r3 拿到守护 Go 源码后
> 把守护审查问题逐条修完、双架构同版重编，并把源码遗失的 IP 层建表器
> `nora-ipblock` 反推重写、补上 amd64 版。`version` 仍为 `1.4.2-fix54`
> （与守护 `--version` 对齐，安装器与守护启动都会校验）；靠 versionCode 56
> 与面板 BUILD `1.4.2-fix54r3` 区分。**旧 r2 包就此作废，不要再刷。**
> 本版未经真机验证（沙箱/QEMU 验证，见文末待验清单）。

## 一、守护（daemon）修复

### P0

- **畸形 IPv4 包 panic**：`total < ihl`（含 total<20）时旧代码 `p[:total]`
  后越界 panic，守护会被一个畸形包打死。现在直接拒绝该包；尾部填充仍正常截断。
- **QUIC 包号长度算错**：pnLen 旧代码取了包号首字节，应取首字节低 2 位
  `(pkt[0]^mask[0])&0x03`。档位 2 的真实 Initial 流量此前大概率解析失败、
  整条连接被缓存放行。测试 fixture 已换成真实向量（pn=0、pnLen 1/2/3/4）。
  顺带修了另一个真 bug：SNI 解析漏了 TLS server_name 的 `list_len(2)`，
  真实 ClientHello 的 SNI 此前根本解析不出来。
- **无单例锁**：启动先对数据目录 `daemon.lock` 做 flock（独占、非阻塞），
  抢不到直接退出（exit 4），不再清第一实例的链/pidfile；队列注册改为同步，
  注册失败清理自家链后退出、不假活；运行期队列致命错误走正常停机清链；
  pidfile 原子写（tmp+rename），写失败或 starttime 读不到就拒绝启动（exit 5），
  不写无法验证的 pidfile。

### P1

- **通配符/裸域封全网**：通配符统一校验（Go 与 adblock.sh awk 兜底同一套
  规则，已用真实云端名单验证两边产出集合完全一致）——最长字面段 ≥3、
  多标签须有 ≥3 字符的非公共后缀标签、单标签 ≥4 且非公共后缀；
  `*.com`、`*com*`、`*a*`、`*ad*qm*` 等被拒，合法的 `*snssdk*`、
  `*ads.example.com*` 不误杀（真实黑名单只多拒 2 条、白名单 0 条）。
  裸域名单行过域名校验，`com` 这类单标签进不了集合。
  残留：裸的 `com.cn`/`co.uk` 仍可进（白名单里有意放行的 `gov.cn`
  同类），要根治需公共后缀表+豁免策略，本版未做。
- **stop 不保证停**：所有外部命令带 5 秒超时；stop 先 SIGTERM 等 5 秒、
  再 SIGKILL 等 3 秒，验进程消失（含僵尸）且双表 OUTPUT 跳转与自家链
  全没了才 return 0；pid 身份验不了时不发信号、不删 pidfile、不清链，
  return 1 并说明。clearRules 循环删跳转到删不动（上限 16 次）。
- **配置数据竞态**：`d.cfg` 改 `atomic.Pointer[Config]`；
  `PROXY_UIDS/PACKAGES/MARKS`、`DNS_CAPTURE_ROOT` 热重载同步并重下规则。
- **热重载**：名单/config/doh_nets 全部 mtime+size 双判、加载后复 stat
  （变了就保留旧集下轮重试）；文件消失保留旧集并告警一次，不再回落默认；
  名单整组加载后一次性换入，判定不看半更新组合。
- **DNS_CAPTURE_ROOT 守护实现**：默认 0；=1 时 udp/tcp 53 规则排在
  uid/mark 豁免之前进队列（回环仍最先放行，本地解析器不被抓），
  用户态 DNS 判定同步跳过豁免，不再规则层抓、用户态放。
- **config 空值/非法值**：布尔键只认 `1`/`0`，空/非法保留默认值并告警
  （`ENABLED=` 不再静默关守护）；整数越界、列表全非法同理保留默认；
  Scanner 加大 buffer 并查错误；无 `=` 的坏行告警跳过。
- **QUIC 豁免包 mangle 全放行**：豁免规则限定 udp/443，豁免 App 的
  DNS/SNI 不再绕过全部队列。
- **flowKey 加协议**（TCP/UDP 同五元组不再串话）；**QUIC connmark 只打
  block 不打 accept**（UDP 五元组会被无关连接复用，accept 戳会让它们
  跳过 SNI 判定）。

### P2

- blockLog flush 串行化、tmp 带 pid；observe 写成功才扣 delta（失败保留重试，
  flush 期间新到的记录不丢）；connlog 持久化串行化、dirty 只在写成功后清、
  上限调小立即裁剪；counts.env 原子写。
- `LOGGING=0` 时 logf 不再写 stderr（daemon-run 会把 stderr 回灌进
  daemon.log，旧版关了日志照样写）。
- BoxProxy 检测：cmdline 读不到判 absent（旧版判 present）；app-core 校验
  属主 uid 0 + exe 不是 shell/grep，伪造进程骗不过豁免。
- DoH CIDR 拒 unspecified/loopback/link-local/组播（含 `127.0.0.1/32`、
  `::1/128`、`::ffff:127.0.0.1` 等窄段形式）；私网/ULA 仍允许。
- QUIC SNI 过域名校验（空格/换行/空标签等非法名不进判定）。
- parse-rules 临时文件改同目录随机名 O_EXCL（预置符号链接截断不了任意文件）。
- pidfile 校验：argv0 basename 必须精确等于 `nora-adblockd`、starttime
  必须为正整数且与进程一致，占位值不认。
- WildcardSet 预拆分，Match 不再每次 split。
- verifyRules 加强：逐条 `-C` 验关键规则（DNS 53、每个 SNI 端口、DoT 853、
  QUIC 拒绝/队列、每条 DoH CIDR、双表 OUTPUT 跳转），缺一条计一次失败。
  **iptables-restore 事务化未做**：链归属、双栈、跳转插入与部分失败回滚
  需要真机验证才敢动，本版只加强 verify 并明说。
- ENOBUFS 只计数+限频日志，不再 sleep 拖慢收包；队列接收缓冲设 4 MiB
  （go-nfqueue 的 Con 暴露了 SetReadBuffer，失败只记日志）。
- 依赖：`golang.org/x/sys` 升到 v0.51.0（go 指令随之 1.26.0）；
  `go-nfqueue` 保持 v1.3.2——查不到更新的版本（`@latest` 无匹配）。

### 测试

- `go vet ./...` 过；`go test ./...` 169 过 / 1 跳过
  （`TestParseRulesFileGoEquivalence`）/ 0 失败；`go test -race ./...` 过。
- awk 兜底解析与 Go parse-rules 在真实云端名单上产出集合完全一致
  （黑名单通配 147、白名单裸域 593/通配 9、黑名单裸域去重后 125732）。

## 二、nora-ipblock 反推重写

原建表器只有 arm64 二进制（go1.19.8 编，0.1.0-beta23），源码遗失。
r3 按实测行为重写（纯标准库 Go，独立模块），双架构交付，amd64 版由此补上。
原 arm64 二进制已备份留档（工作区 `reviews/nora-ipblock-orig-arm64`，
SHA-256 `ce738a32…aeb27`）。

反推依据：qemu-aarch64 实跑原二进制（--help/-version/空目录各 mode/
坏上游/缺目录退出码）、strings 与符号表（源文件名、函数名、错误文案）、
`ipblk.sh` 调用方契约（参数、list/state/cache 消费格式）、手工构造
cache 的 restore/refresh 探针、真实上游（8.8.8.8）refresh 探针
（A+AAAA 双查、veto、NXDOMAIN 不写负缓存、TTL 下限钳制）。

与原版的已知差异（有意为之，均已在源码注释标明）：

1. 版本号 `0.1.0-beta23-r3`（脚本不解析版本号，仅为区分重写版）。
2. **负缓存 `0.0.0.0`/`::` 只作命中标记，绝不进 IP 清单**——原版会把
   `0.0.0.0` 写进清单靠脚本 net_filter 兜底删，这是原版 bug，r3 修掉。
3. **bogus IP（私网/回环/链路本地/CGNAT/TEST-NET/198.18 假地址/ULA 等）
   由建表器直接剔除、不进清单**，且不计入 `ips_vetoed`（vetoed 只数
   放行侧否决）。bogus 仍保留在缓存里，脚本靠它识别 fake-ip 劫持的
   逻辑不受影响。同一样例 cache 对比：原版清单 6 条（含 0.0.0.0、
   127.0.0.1、192.168.1.5），r3 只剩合法公网 IP；state 其余字段一致。
4. 缓存写失败报新增错误名 `write_cache_failed`（原版无此名；写顺序
   list→cache→state 保证缺目录时仍报原版的 `write_list_failed`）。
5. 输出全部原子写（同目录随机 tmp + rename，0644，不跟随符号链接）；
   原版为直写。
6. 推定项（原版测不到、按脚本契约与常识定的，源码注释逐条标明）：
   并发默认 32 上限 512；域名行取第一字段、小写去尾点；清单只含当前
   名单内域名的缓存条目（删域名立即退出清单）；放行侧先查保 veto、
   ALLOW_MAX 限新查数；NXDOMAIN/NODATA 不换第二上游、不写负缓存；
   预算耗尽未查域名不计 fail、note=`budget_exhausted`；
   fail_examples 排序取前 5；缓存排序 (kind, 家族, IP 数值, domain)。

测试：`go vet` 过，36 个用例全过（含 `-race`）——config 解析/clamp、
域名去重/wildcard 计数、cache 读写/prune/负缓存、veto+bogus 剔除、
list/state 格式逐字锁定、DNS 报文构造与解析（压缩指针/CNAME/TTL clamp）、
flush/status/check 坏上游、refresh 全链路+缓存命中、budget_exhausted、
原子写不跟随符号链接。沙箱禁 unconnected UDP，假上游走注入点；
真实上游成功路径在原版探针里验过、r3 未能在线复验，真机待验。

## 三、包同步

- versionCode 55→56，updateJson `?v=56`，面板 BUILD `1.4.2-fix54r3`。
- 守护双架构同版重编（amd64 不再是 1.4.1 旧版）；建表器双架构
  （`bin/nora-ipblock-amd64` 新增）。
- README/customize.sh 的 x86 旧版警告已更新；脚本侧 r2 已修逻辑未动，
  仅 adblock.sh awk 兜底的通配符校验与守护对齐（同一套规则）。

## 四、未修 / 残留

- iptables-restore 事务化 apply 未做（理由见上），只加强了 verify。
- 裸公共后缀（`com.cn`/`co.uk`）仍可进名单，待公共后缀策略定夺。
- 云端规则仍无签名（需上游配合，r2 已明说）；wget 下载重定向
  https→http 的限制仍在（有大小兜底，r2 已明说）。
- go-nfqueue 无更新版本可升，保持 v1.3.2。

## 五、真机待验（刷入后逐项确认）

1. 总开关关：OUTPUT 无 NORA_* 跳转，面板/看护不自动拉起；卸载后无旁路
   ip rule/路由残留、UDP 443 不再被拒。
2. 档位 0/1/2 切换；档位 2 建链条数与原版建表器对比（同一名单下
   ipblock.list 条数、链条数应基本一致，差的应只有 bogus/负缓存那几条）。
3. 开机守护自启、看护单例（不双开）、iprev-tick 周期刷新在跑。
4. BoxProxy 共存：代理 App 的 DNS/SNI 不被误拦，豁免包 QUIC 只放 443。
5. 手动开 DoT 先过 precheck；私人 DNS 行为正常。
6. DNS_CAPTURE_ROOT=1（若测）：应用 DNS 进队列、本地解析器不受影响。
7. 升级保留 /data/adb/nora_adblock 的 config 与名单；旧模块目录数据迁移。
8. 面板无 diag 循环、名单保存/读取失败提示、开关失败回滚。
9. 手工再起一个守护实例：应直接退出、不清第一实例的链；stop 后进程与链全消失。
