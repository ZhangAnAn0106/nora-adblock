# nora-adblock-engine (Rust 判定引擎)

Go `nora-adblockd` 判定逻辑的 Rust 移植，零外部依赖，lib crate，只做引擎不打包。
来源：`~/workspace/reviews/nora-adblock-daemon-fix54/daemon/` 的 list.go / apprules.go /
dnsresp.go / ipverdict.go / doh.go / main.go 判定部分。

## 模块

| 文件 | 内容 |
|---|---|
| `src/engine.rs` | 判定阶梯 judge + DecideDNS/BlockedAndDoH + candidateJudge/judgeCandidates + ECH outer/IP 兜底 + CNAME/SVCB 链判定 |
| `src/domain.rs` | 归一/校验、后缀匹配 DomainSet、protected/shared 护栏表 |
| `src/wildcard.rs` | 通配 glob 集（后缀桶 + 4-gram 桶索引）、防毒校验 |
| `src/lists.rs` | 名单文本解析（$important、safety 通配、AdGuard/hosts 行、塌缩护栏、temp_allow） |
| `src/app.rs` | 按应用规则解析、uid/fwmark 归属、放行同步集 |
| `src/ipverdict.rs` | ECH IP 判定缓存（学习/否决/共享 CDN 护栏）、DoH CIDR 校验 |
| `src/hash.rs` | FxHash 快速哈希（替代 SipHash） |

## 优先级（与 Go 一致）

user白 > safety（域+通配）> user黑 > temp_allow > 云 allow $important >
云 block $important > 云白 > 云黑。DoH 表：user/safety 白救回，user 黑时由
DoH 表定，temp/云 allow 救回，否则 DoH 表定。853/784 只判 DoH 表。
CNAME/SVCB：任一 QNAME 明确放行/同步集救回整响应，否则首个 blocked 链目标拦。
ECH：outer 公开名（cloudflare-ech.com）永不拦；IP 兜底仅 HTTPS 端口，
关联域须当前名单仍 blocked、非保护裸域、非同步集，allow 否决优先。

## 内存/性能设计

- `Engine` 不可变快照：判定无锁、零分配（归一快路 `Cow` 借用、后缀切片查表）；
  热重载由守护层解析新快照后 `Arc` 交换，替代 Go RWMutex。
- 键 `Box<str>`（无 cap 冗余）；通配段以 (off,len) 引用模式串，不分配 Vec<String>。
- FxHash 替代 SipHash；时间以 unix 秒传入，热路径无时钟读。
- 合成 154,072 条云黑名单实测（`cargo run --release --example bench`，本机）：
  解析 73ms，约 55 B/条，judge 235 ns/次（命中/未命中各半 + 150 条通配）。

## 边界

文件 IO、热重载调度、iptables/nfqueue、学习落盘（ipverdict_learn.tsv / app 同步集
持久化）、DNS/SNI/QUIC 解析属守护层，不在此 crate；守护层把解析出的域名/IP/uid/mark
喂给本引擎。`judge_candidates` 首个元素为 first 候选（可为空串），其 explicit_allow
记入 `first_explicit`，与 Go judgeCandidates(first, extra) 对应。
