# fix54r34 继续提升拦截率

- QUIC 判定为 0 根因：档位2 NFQUEUE 在 Box fwmark RETURN 之后，被代理 App UDP443 全被 mark 豁免。队列移到 mark 豁免前，QUIC 只按 uid 豁免（核心出口不回环）；IPBLK_MODE 派生 QUICMode 覆盖 stale QUIC_MODE；quic_guard 守护在跑时不抢队列；解析失败新流计 judged。
- IP 层：allow_wildcard 纳入放行基数；查询任务按小时桶轮转防尾部饿死；刷新间隔 6h→2h、名单变更即到期、负缓存重试提速、TTL 下限 900、放行 cap 6000（新默认对新装，存量靠名单触发+轮转）。
- ECH/加密 SNI 兜底：SNI/QUIC 解析不到时目的 IP 关联判定（ipcache+实时学习），当前名单复核、safety/白名单/temp_allow 优先、保护裸域不判、未知 fail-open。
- 规则扩源评估（本地报告，未推云端）：推荐 oisd small 真增量 +23,152；可选 1024_hosts +1,628；大源翻倍不值得；EasyList China 不能并。
- 护栏不变：safety/快手/裸整域。
