# 1.4.2-fix54r48

提真实拦截率、不牺牲加速。拦截率此前下降是口径真实化（r45 自家建表器查询不再虚增判定、r46 误杀收窄），本版补真实漏判路径，判定延迟基准不退化。

## 真实覆盖

- GREASE ECH：无 ECH 配置时客户端发 GREASE 扩展、外层 SNI 就是真名，此前见 0xfe0d 整名丢弃、SNI 层形同虚设。现 TLS/QUIC 解析保留外层名做 block-only 判定（命中黑名单/DoH 表才拦，未命中仍走 IP 兜底，不 learn、不因外层名放行）；已知 ECH 公开名（cloudflare-ech.com）排除。畸形尾扩展不再丢弃已读到的 SNI。
- HTTPDNS/DoH 硬编码 IP：doh_nets 补阿里 203.107.1.1、腾讯 119.29.29.98/99、百度 180.76.76.200 及公共解析器 IP，REJECT 扩到 tcp 80/443/853 + udp 853（永不碰 53）；且移到 connmark 放行之前——此前无 SNI/IP 字面量流被打 ConnMarkAllow，恰好短路这张兜底表。
- HTTPDNS/DoH 域名表补 22 条：阿里 aliyuncs 系（现表 aliyun.com 疑似失效）、百度、哔哩哔哩、华为、爱奇艺、京东、美团多活、陌陌、网易、OPPO、腾讯 httpdns.pro、火山、微博等；customize 升级合并，老用户自动拿到，safety/用户白名单优先。微信/快手 HTTPDNS 有意放行不动。
- sport 1053 豁免口封堵：1053 是普通 App 可 bind 的端口，此前绑源端口 1053 即可发未判定 DNS；现规则与守护判定都只认 uid 0（Box relay 本就是 root）。
- IP 层 alt-HTTPS 端口：同一已 vet 集合扩到 tcp 8443/2053/2083/2087/2096 + udp 8443（ipset/nft/iptables 三后端同步，scope 变更触发重灌）；80/853 永不加（共享主机误杀/私人 DNS fail-closed）。

## 规则源增量评估（未推，等点头）

- 1024_hosts 相对当前 148,824 行真增量 +1,621、护栏后最小合并 +1,253 行（+0.84%），但本质是成人/赌博/反 360 名单，对国内 App 开屏广告基本无增益；合并须先落 360 系护栏（360.cn/shouji.360.cn/update.360safe.com）且后缀感知合并，建议一次性快照不加常驻上游。
- 其他国内小源无值得常驻的：秋风增量仅 +4（api.statsig.com、c.evidon.com 可挑拣）、大圣净化 +24、yhosts/ADgk 停更且浏览器规则不可当 DNS 源。国内覆盖已被现有四源+oisd 吃透。

## 加速护栏

- 基准（amd64，r47→r48）：名单判定 ~211→276ns（噪声内）、DNS 解析 93→90ns、SNI 解析 ~140→96ns、QUIC Initial 5.9→5.9µs、通配 550→540ns、flowKey 37→37ns。新增判定只在 ECH 流/新端口首包付费，热路径零新增往返。

- versionCode 101，updateJson ?v=101，BUILD fix54r48，version 保持 1.4.2-fix54。不推 GitHub、不推规则。
