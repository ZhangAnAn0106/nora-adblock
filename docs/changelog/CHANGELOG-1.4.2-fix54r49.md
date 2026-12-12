# 1.4.2-fix54r49

堵真实漏判、IP 层提速提准，判定延迟基准噪声内不退化。守护与 ipblock 双架构重编；不推 GitHub、不推规则。

## 守护：flow 缓存钉放行修复

- QUIC Initial 必复判：同一 flow 后续 Initial（换 SNI）不再借首包放行结论；TCP 新 ClientHello / 新 HTTP 请求同样复判，重传包去重不重复判定、不重复计数。
- QUIC 0-RTT 独行只丢包：无 Initial 上下文的 0-RTT 不钉放行、不计判定。
- TCP DNS 分片重组：长度前缀分片的 DNS-over-TCP 拼齐再判定。
- IP 分片不钉放行；解析歧义多候选任一命中黑名单即拦（不再只看第一个候选）。

## 守护：端口覆盖补齐

- TCP 8080/8888/9443 入 SNI 队列，按 payload 分发（明文 HTTP 判 Host、TLS 判 SNI，端口不决定协议）。
- QUIC UDP alt 端口 8443/2053/2083/2087/2096 入 QUIC 队列；DoQ 853 判定；单播 DNS 5353（udp+tcp，组播除外）入 DNS 队列，NXDOMAIN 从查询端口回。
- DoH 网段 REJECT 扩 tcp 8443 + udp 443（原 tcp 80/443/853 + udp 853）。

## IP 层

- ipblk.sh udp alt 端口补齐 2053/2083/2087/2096，与守护 quicPorts 对齐；ipset/nft/iptables 三后端共用同一 scope 清单，scope 字符串变更触发 sync 重灌，80/853 永不加。诊断 scope 行同步为真实清单。
- ipblock 建表器：A/AAAA 宽限 200ms（慢到的那族不再被丢）；基数域按父域摊开轮转（大厂子域不再挤占一轮查询）；共享 CDN 子域跳查 1803 条（解析结果必是共享 IP、入表即误杀）；IP 字面量直入 1009 条（不查 DNS）；定性负缓存进建表器（确定无记录的不再每轮重查）。

## 面板

- 介绍小文字收起/删除：拦截率口径说明折叠为 details；开关冗余副标、QUIC 档位说明段、名单/日志/申诉等一句话提示删除；保留状态与结果类小字（BoxProxy 检测、IP 层状态、备份/诊断/DoH 结果、误杀放行提示）。
- 端口清单同步：DNS 开关标 53/5353，SNI 标 443/8443/80/8080/8888/9443 等，QUIC 标 UDP 443/8443/2053 等。

## 规则评估（未合并、未推）

- 现有 148k 已饱和：五源严格挑拣（国内子域 + 去功能标签 + ≥2 源共识）共识仅 84 条，其中明确广告/遥测 16 条，其余 68 条含明显功能域需逐条人工确认。报告在工作区 `ad-dns-rules-clean/国内广告域增量挑拣评估-2026-12-13-r49.md`，未改黑白名单、未推云端。

## 加速护栏

- 基准（amd64 集成机抽查）：名单判定 Blocked ~205ns、QUIC Initial ~5.94µs、HTTP Host ~232ns，与子任务 A 基准（214ns / 5.85µs / 首包 +25ns）同噪声带，不退化。

- versionCode 102，updateJson ?v=102，BUILD fix54r49，version 保持 1.4.2-fix54。
