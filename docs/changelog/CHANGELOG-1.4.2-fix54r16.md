# 1.4.2-fix54r16

- 建表清单刷小护栏：refresh 失败率>50% 且清单变小、或新清单<旧70%（旧>=100）时丢弃本轮，旧 ipblock.list 与 ipcache.tsv 原样保留，只写 state note=kept_old_refresh_fail/kept_old_shrink，下轮自动重试。真机那轮 queried=2653 fail=2642 把清单 6737 刷到 1972。
- DNS 上游 env 覆盖 config：脚本 egress 体检挑出的可用上游（223.5.5.5 等）只 export 环境变量，旧建表器忽略 env、仍用 config 里被代理劫持的上游导致 queried 全 fail；现 IPBLOCK_UPSTREAM/2、BUDGET_S、CONCURRENCY 环境变量优先。
- domain_base 缓存自愈：签名/计数格式或量级对不上（截断、写坏）重算并原子重写，不拿残基数建表。
- refresh 保旧时 ipblk.log 写人话说明。
