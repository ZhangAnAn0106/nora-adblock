# 1.4.2-fix54r46

拦截准确率审计修复（高价值低风险 7 项）：

- safety 补齐：`paydns.wechatpay.cn`（微信支付 DNS 发现域）、`*.dns.nextdns.io`（NextDNS 私人 DNS 配置域形态）、`dns.1006.ccwu.cc`（自建 AGH DoT/DDNS）、`pool.ntp.org`、`time.windows.com`、GitHub 具体主机（`github.com`/`api.github.com`/`codeload.github.com`/`objects.githubusercontent.com`）。customize 升级合并 safety，老用户自动补齐、用户行保留。
- ECH：识别 `encrypted_client_hello` 扩展 `0xfe0d`（TLS SNI 与 QUIC Initial 两路，扩展在 SNI 前后都查）。外层公开名不判定、不 learn（不回填 IP 缓存），走 IP 兜底判定。
- `$important` / `$badfilter`：parse-rules（Go + awk 回落同口径）保留 `$important` 为 `!` 前缀标记落盘，守护梯队为 用户白 > safety > 用户黑 > 临时放行 > 云端 `$important` 放行 > 云端 `$important` 拦截 > 云端白 > 云端黑；`$badfilter` 行直接丢弃（旧版反成拦截规则）。ipblock 同认标记，important 拦截域不被云白覆盖删除。真实名单实证：黑名单 17 条、白名单 11 条 important 此前全被压住/失效。
- 通配护栏：等效整域命中保护域的通配（`*gifshow.com*`、`*snssdk*`、`*.qq.com` 等）解析与守护加载两处丢弃，窄通配（`ads*.gifshow.com`）保留；共享后缀裸条目（`cloudfront.net`/`github.io`/`googleapis.com`/`amazonaws.com`/`com.cn` 等 35 条）黑白两边丢弃，具体租户主机照拦。
- 853：只判 DoH/DoT 端点表，不再叠加 ad 黑名单、不走 IP 兜底、判定不 learn 回填。SNI/Host/QUIC 尾点归一化（`ads.example.com.` 不再落 sniNone）。
- IP 层：stale 宽限 7 天改 24h 硬过期（过期边缘 IP 轮换给别的租户后不再误杀）；CNAME 链尾（或 A/AAAA owner）落在共享 CDN 后缀（cloudfront/akamai/fastly/azureedge 等）的 IP 不入拦截表，放行侧保留作 veto。
- `BlockedDoH` 认 tempAllow + 云端白（含 `$important` 放行）；tempAllow 不再盖 userBlock（`Blocked` 与 `BlockedDoH` 同口径，旧梯队 tempAllow 在用户黑之上）。

- versionCode 99，updateJson ?v=99，BUILD fix54r46，version 保持 1.4.2-fix54。不推 GitHub。
