# 1.4.2-fix54r40

## 测速优化
- 面板测速并行：旧版 12 条（block/allow 各 6）串行、每条 connect 4s/max 6s，死线路整轮吃 72 秒。改同名线路只探一次（优先 block 地址，allow 同主机复用 ms，与 update-rules 口径一致），6 线并行、connect 2s/max 3s，整轮约 5 秒封顶。
- 路线探测并行：代理可用性三主机串行（最多 9 秒）改并行 connect 1s/max 2s。
- update-rules 测速短超时：六线并行探 connect 4s/max 6s → connect 2s/max 3s，整轮封顶约 6 秒 → 约 3 秒。
- 结果缓存 10 分钟：面板测速结果落 `src_probe_cache.txt`，非强制测速直接回缓存零等待，点「测速」传 force 真测；同时写 `src_probe_ms_<route>.cache`，update-rules 测速排序在缓存新鲜且线路名集合一致时复用（面板刚测完紧接着更新、或 10 分钟内重复更新都不重测），换路线/换线路自动失效。
- 单飞锁：测速连点只起一轮，第二轮报 busy 不重复探。
- 面板即时显示：打开先按上次结果渲染（原有）；测速中保留上次列表不清屏、摘要行报测速中；轮询先立即查一次再 500ms 间隔（旧版等 2 秒才首查），缓存命中首查即出结果；超时 150 秒 → 30 秒。

## DoH 端点表补齐
- 核对主流 DoH/DoT/HTTPDNS 端点，41 → 65 条。新增国内：sm2.doh.pub（腾讯国密）、doh.tencent.com、OneDNS 四条（doh/dot/pure）、dot.360.cn；国际：Control D、dns0.eu 四条、CIRA Canadian Shield 三条、FamilyShield、doh.sb、Blokada、BlahDNS 三节点、RethinkDNS、DNS4all、Digitalsize。未加 mask.icloud.com（iCloud Private Relay 中继非 DoH，拦了断中继）与未经证实的 HTTPDNS 主机名。
- safety/用户白名单优先不变（守护 BlockedDoH 先查白名单，测试覆盖）；新增端点与 safety 下载域名无冲突。
- 升级合并：customize 新增 merge_doh_hosts，老用户已有端点表自动补齐缺失行、用户行保留（旧版 seed 不覆盖、永远拿不到新端点）；doh-check 缺表自动生成清单同步补主流端点。

## 验证
- 全部 .sh bash/dash -n 过；面板 JS node --check 过。
- 假 curl 模拟（每线 1 秒、quantil 死线 3 秒）：整轮 4.2 秒出 12 行结果（路线 1 秒 + 并行探针 3 秒），curl 调用 9 次（路线 3 + 探针 6）；缓存命中 probe-sources-bg 0.03 秒回 done；force 单飞第二轮 busy、锁自动清；缓存过期非强制自动重测；非法参数拒绝。
- DoH 端点表无重复行；merge_doh_hosts 模拟老表补齐新行且用户行保留。
