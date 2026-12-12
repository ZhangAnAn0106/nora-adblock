# 1.4.2-fix54r50

拦截率拉到最高、加速不动，优化两个解析（DNS 解析 + IP 解析）。守护与 ipblock 双架构重编；不推 GitHub、不推规则。

## 守护：漏判全补

- flow 缓存：分片的新 ClientHello / HTTP 请求首段不再盖放行结论，拼全后按新名字重判；缓存命中时 standalone QUIC 0-RTT 也丢弃（复用已放行 tuple 的 early data 不再未判执行）。
- DNS：QNAME 压缩指针跟随（限 8 跳防环）、`*.ads.example.com` 通配查询保留判定、QDCOUNT 上限 16→64、QTYPE 尾截断仍判定该名；新增 unicast LLMNR 5355。
- SNI/HTTP：`*.` 前缀、`:port` 后缀归一；第二个 ClientHello record 候选一并判定；TAB 分隔请求行、`Host :`、obs-fold 续行 Host、长 scheme absolute-form、WebDAV 方法、流水线第二请求（body 跳过不误判）。
- QUIC/ECH/DoH：重叠 CRYPTO 段 first-received-wins 确定性合并（后到副本不能重绘已见 SNI）；空 DCID Initial 可判定；DoQ 784 只判 DoH 表；TCP 新增 8000/8081/9000/3128 按 payload 分发；DoH 网段 REJECT 扩口（每 CIDR 6→14 条）；IP verdict 学习只限 HTTPS 端口，明文 Host 不毒化 ECH 兜底。
- safety/白名单优先、裸整域护栏、ECH 外层 block-only、fail-open 均未动。

## DNS 解析优化（加速不动）

- 回调式解析：handler 热路免 names/frames 切片，标签单遍扫描；三判定合一锁一归一；归一快路、通配 gram 索引 uint32 化。
- 基准 amd64：Blocked 213.5→~169ns、DNS 解析 handler 路径 ~63ns（1 alloc）、SNI 110→~105ns、QUIC 6.69→~6.1µs、通配持平 ~556ns。不退化。

## IP 解析优化 + 覆盖最大

- 自适应超时 `clamp(8×EWMA,600ms,2s)`、竞速 `clamp(3×EWMA,75ms,250ms)`、宽限 `clamp(3×EWMA,80ms,200ms)`；EWMA 采样改首个定性族延迟，失败惩罚按实际等待封顶。
- UDP 重传：400ms/800ms 重发同包最多 2 次，丢包不再拖满超时；上游去重。
- 分层排序：无缓存域 > stale 正 > stale 负，预算先覆盖新域；父域改可注册域近似摊开；预算尾窗不记假 fail。
- 串行成本：stale 清除批量化（200k 条目 35ms，旧版外推约 83s）、buildList 护栏记忆化、并发上限 128→256（默认仍 96）。
- 模拟（96 并发/240s/EWMA40ms）：超时率 10% 一轮 81,993→~192,000 域（2.34×，148k 名单全量约 185s）；20% 时 45,896→122,553（2.67×）；新覆盖域 32,432→60,000。
- 护栏不变：safety/allow、共享 CDN 跳查、stale 24h、负缓存只写定性、清单刷小护栏。

## 脚本侧盲区

- 面板「DNS 全量捕获」开关 bad key 修（set 白名单补 DNS_CAPTURE_ROOT）。
- 档位派生三处：QUIC_FILTER=1 不再把档位 2 降成 1；customize 旧键派生回写 IPBLK_MODE；config-import 无档位键保留当前档位。
- guard 回落：守护死时 alt 端口（8443/2053/2083/2087/2096）全拒，残留链真拆。
- 后端三路 scope 一致：iptables 摘陈旧跳转、ipset 豁免校链头清陈旧 DROP、rules_state 数满 12 项才算健康；scope bump 触发一次重灌。
- merge 空目标吞行修（FILENAME 判首文件）+ 大小写/尾点归一；迁移抢救补 doh_hosts/doh_nets/rule_sources；开机/面板自愈判据改档位+apply 状态。

## 验证

- daemon+ipblock go vet/test 全过、race 抽查过、双架构重编 `--version` 1.4.2-fix54；全部 .sh bash/dash -n 过、面板 JS node --check 过；假 iptables 桩实测 guard/ipset/rules_state/merge。
- versionCode 103，updateJson ?v=103，BUILD fix54r50，version 保持 1.4.2-fix54。
- 残余：IP 分片切开名字的首片、真 ECH 内层、h2c HPACK、gQUIC 仍 fail-open（加速/fail-open 约束）。
