# nora-packet

nora-adblockd 包解析的 Rust 移植（Cargo lib，零依赖）。只做解析：
判定（名单、verdict、connmark、IP 兜底）留在 daemon 侧。所有解析器
fail-open：畸形包返回「无可用结果」，绝不 panic，调用方 ACCEPT。

源头：`~/workspace/reviews/nora-adblock-daemon-fix54/daemon/`
的 `parse.go` / `dnsresp.go` / `quic.go` / `nxdomain.go`，以及
`main.go` 的 `freshParse` 与三个重组缓冲、`rules.go` 的端口表。
r37–r61 的畸形包防护与 parser-differential 守卫全部保留，注释里
标了对应的 r 号。

## 模块与 Go 对应

| Rust | Go | 内容 |
|---|---|---|
| `ip::parse_packet` | `parsePacket`/`parseTransport` | IPv4/IPv6（扩展头链、AH、Fragment 首片标记/非首片 fail-open）、TCP/UDP、total-length 畸形拒绝 |
| `dns::parse_dns_query_names(_each)` | `parseDNSQueryNames(Each)` | 多 question 独立判定、QNAME 压缩指针（≤8 跳）、`*.` 通配标签保留、截断尾巴仍返回完整名、QDCOUNT 上限 64、127 标签 |
| `dns::split_tcp_frames`/`strip_tcp_frame` | 同名 | DNS-over-TCP 分帧、流水线第二帧、零长帧跳过（r61）、上限 16 帧 |
| `dns::parse_dns_response` | `parseDNSResponse` | CNAME/DNAME/SVCB/HTTPS 链目标、TargetName="." 退回 owner、只返回 QNAME 可达链（r61，含 DNAME 后缀改写）、可达 A/AAAA |
| `dns::build_nxdomain_response` | `buildNXDOMAINResponse` | NXDOMAIN 应答构造（v4/v6 校验和、53/5353/5355） |
| `tls::parse_tls_server_names_state` | `parseTLSServerNamesState` | 三态 NeedMore/None/Found + ECH；跨 record 重组、CCS 记录跳过、第二 ClientHello、重复 server_name/多条目候选（上限 8）、扩展块超长钳制、畸形尾巴不丢已读名；`*.`/`:port`/尾点规范化 |
| `http::parse_http_hosts_state` | `parseHTTPHostsState` | 三态；请求目标 authority（CONNECT/absolute-form）+ 全部 Host 头候选、TAB 分隔、`Host :`、obs-fold、WebDAV 方法、流水线（Content-Length 跳 body、chunked 不扫、流水线须带 HTTP/ 版本）、8KB 头上限强制判定 |
| `quic::parse_initial_crypto_all` | `ParseInitialCryptoAll` | QUIC v1/v2 Initial 解密（RFC 9001 §5.2 两步派生、v2 salt/label/类型映射）、coalesced 逐包跳（0-RTT/Handshake 按 length 跳、Retry/VersionNegotiation）、CRYPTO 段合并 first-wins（r50）、ACK 帧跳过、ECH 外层名 block-only |
| `quic::quic_datagram_kinds` | 同名 | 长头扫描报 Initial/0-RTT 存在性（不解密） |
| `fresh::fresh_parse` 等 | `freshParse`/`freshCandidates`/`freshIncompleteStart` | 单包 TLS/HTTP 分类、split-start 判定 |
| `fresh::is_dot_port`/`parse_dot_sni` | `isDoTPort` + SNI 解析 | DoT/DoQ（853/784）只判 SNI、明文 HTTP 不判；判定策略（只查 DoH 表、不学 IP）在 daemon |
| `reassembly::TcpProbeBuffer` | `probeBuffer` | TCP 分段 ClientHello/HTTP 重组（seq 感知、gap give-up、legacy 到达序模式、8KB/512 流/30s） |
| `reassembly::DnsTcpBuffer` | `dnsTCPBuffer` | DNS-over-TCP 流重组（分帧、超限帧字节计数跳过、零长帧、16KB/512 流/30s） |
| `reassembly::QuicProbeBuffer` | `quicProbeBuffer` | QUIC CRYPTO 跨包重组（first-wins、16KB/512 流/10s） |
| `name::Candidates` | `(first, extra)` + `addCandidate` | 去重、上限 8 的候选集；调用方任一命中即拦 |
| `crypto`（私有） | Go 标准库 | SHA-256/HMAC/HKDF-Expand-Label/AES-128/AES-128-GCM 自研，零依赖 |

## 与 Go 的语义差异（有意）

- 返回类型 Rust 化：`Option`/`enum` 代替 `(值, bool)` /
  `(值, error)`。QUIC 的 `QuicParse::{Sni,Ech,NoSni,Err}` 对应
  Go 的 `(sni, extra, segs, err)` 四元组，ECH/NoSni 仍带 segs。
- `PktInfo.payload` 借用输入包（零拷贝），`src/dst` 是 `IpAddr`。
- CRYPTO 段用 `BTreeMap`（Go 是 map）：迭代确定性，first-wins
  合并结果可复现。
- 重组缓冲不带锁、不读时钟：`now` 由调用方传单调秒数，锁由
  调用方持有。TTL 比较与 Go 一致（`now > exp` 过期；`has` 是
  `now < exp`；TcpProbeBuffer 的 exp 只在建条目时定、不刷新）。
- evict 并列最老时按 key 字典序（Go map 迭代随机）。
- `Candidates::iter()` 跳过空 first。

## 测试

`cargo test`（debug+release 均过）：4 个 crypto 向量单测
（FIPS 180-4 SHA-256、RFC 4231 HMAC、FIPS 197 AES、NIST GCM）
+ 24 个集成测试，覆盖 Go 测试移植、每个 r 号守卫的畸形包
用例、以及 3000 轮确定性垃圾/变异/截断输入不 panic。

QUIC 夹具（`tests/fixtures.rs`）独立于本 crate 生成，避免
自洽假绿（Go r33 的教训）：Python `hashlib`/`hmac` 做
HKDF-Extract/Expand-Label（salt/label 按 RFC 9001 §5.2 /
RFC 9369），OpenSSL libcrypto 做 AES-128-GCM 加密与
AES-ECB 头保护 mask，DCID `1122334455667788`，含 v1
pn_len=4/1、v2、ECH、双 Initial 分片、ACK 帧在 CRYPTO 前
五种形态。再生方法即按上述步骤拼 Initial：CRYPTO 帧
（`0x06`+varint offset+varint len+ClientHello）→ PADDING
补齐 → 长头（类型位/pn_len-1、版本、DCID、空 SCID、空
token、length varint、pn）→ GCM 加密（AAD=含 pn 的头，
nonce=iv XOR pn）→ sample=pn_offset+4 起 16 字节算 mask
保护首字节低 4 位与 pn 字节。

## 集成提示

- daemon 侧热路径：DNS 用 `parse_dns_query_names_each` 提前停；
  SNI/HTTP 用 `fresh_parse` 先行、NeedMore 进 `TcpProbeBuffer`；
  QUIC 用 `quic_datagram_kinds` 防缓存串流、`QuicParse::NoSni`
  的 segs 进 `QuicProbeBuffer` 后用
  `sni_candidates_from_client_hello_ech` + `client_hello_complete`
  区分「还没到全」与「完整无 SNI/ECH」。
- ECH 候选只能 block-only 判定，绝不 allow/learn（r46/r48）。
- `PktInfo.frag` 为真时不要钉 allow verdict/connmark（r49）。
