# 1.4.2-fix54r47

拦截率口径真实化 + 真实覆盖提升 + 网络加速 + 稳定性。拦截率下降不是拦截变弱：r45 自家建表器查询（查 14.8 万广告域）不再被自己判定虚增分母，r46 误杀收窄，数字回到真实水平；本版同时补真实漏判，不靠计数水分。

## 面板口径

- hero 拦截率说明改人话：拦截率 = 今日拦截 ÷ 今日判定；判定只算守护实际判过的 DNS/SNI/QUIC，豁免、回环、Box 标记、自家建表器查询不计分母；明说下降是口径真实化（自家查询不再虚增、误杀收窄、流量结构变化），不代表拦截变弱。

## 真实覆盖（漏判补齐）

- HTTP Host 分片：80 端口原只看首包，Host 在第二段就整流放行钉死 120s；现按 seq 重组三态判定，Host 已到立即判。
- 443/8443 明文 HTTP：sniNone（非 ECH、非 853）时试解析 Host 判定；ECH 外层名仍不判不 learn。
- CONNECT 权威式 + 绝对式 URL：无 Host 头时从请求行取 host。
- QUIC 长头未定论（解密失败/未知版本/ACK-only）只放行本包、不缓存、不计 judged，后到 post-Retry/重传 Initial 不再命中放行缓存漏判；短头保持计一次 + 5s 缓存。
- 脚本侧盲区：customize 升级合并 `doh_nets.txt`、派生键按 IPBLK_MODE 对齐 QUIC_MODE/QUIC_FILTER/IPBLOCK_ENABLE；cfg_merge stamp 加内容校验和（同秒同大小改档位不再跳过对齐）；lists-ensure 四份云名单一起查恢复；残留清理补删无 `--queue-bypass` 的旧 NFQUEUE 规则。

## 加速（amd64 基准中位，手机 ARM 约慢 2–4 倍）

- 名单判定 578ns → ~211ns；通配重 3111ns → ~550ns（4-gram 索引）；DNS 解析 272ns → ~93ns；QUIC Initial 8.0µs → ~5.9µs；flowKey 267ns → 37ns；计数 360ns → ~215ns 零分配。
- SNI/QUIC 队列由单线程内联改 worker 池（DNS 4 / SNI 2 / QUIC 2），按流元组分片保序，跨流并行，首包不再队头阻塞；payload 缓冲池复用。
- service.sh 稳态免 spawn：守护活着跳过 guard/ensure 冗余调用、lists-ensure 30s 节流，看护不抢 CPU。

## 稳定性

- 单包判定 panic 自愈：recover 后该包 fail-open 放行（不打 connmark）、限速日志，守护不死；维护 tick 同样隔离。
- 队列满 fail-open：全部 NFQUEUE 规则 `--queue-bypass` + FailOpen flag + MaxQueueLen 8192；用户态 channel 满立即放行不排队。
- 名单损坏回退：云端四文件新表 < 旧表一半（旧表 ≥100）拒绝换入保旧表，持续 2h 视为有意新名单接受；update-rules 放行/通配骤降护栏、落盘事务备份校验、lists-ensure 原子恢复、customize 抢救校验行数。
- 看护重启不丢链：守护启动无条件重建链 + verify 后开队列；slowTick 自愈加查每层 NFQUEUE 规则（链被 flush 不再静默全放行）；service.sh 崩溃循环熔断（fail≥8 冷却 600s 半开重试，冷却期链保留、bypass 直通、guard 照常，手动重启不受影响）；daemon-run 崩溃史单独 `daemon.crash.log`、stderr 留两轮、TERM 转发 10s 强杀。

- versionCode 100，updateJson ?v=100，BUILD fix54r47，version 保持 1.4.2-fix54。不推 GitHub。
