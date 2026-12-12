# 1.4.2-fix54r33

优化所有拦截（只动模块，不动 Box；真机 judged=520 total=102 拦截率 19.6%）。

- QUIC 根因修复：Initial 密钥派生漏 RFC 9001 §5.2 的 "client in"
  中间步，真实 QUIC Initial 永远解密失败、档位 2 的 QUIC SNI 判定
  此前实际不工作（测试 fixture 用了同样的错派生）。现两步派生，
  fixture 同步改正。
- QUIC v2（RFC 9369）：version 0x6b3343cf、v2 salt、quicv2 标签、
  Initial 类型位 0b01 全支持。
- QUIC CRYPTO 帧按 offset 重组（多帧/乱序/分片），ACK 帧正确跳过
  （旧代码遇 ACK 放弃），coalesced 数据报逐个 Initial 试。
  解析失败仍 fail-open，safety/白名单优先不变。
- SNI 重组上限 2KB→8KB：PQ/ECH 大 ClientHello 不再超限 fail-open。
- DoH/DoT/HTTPDNS 端点表 15→41 条（Cloudflare/Quad9/AdGuard/
  NextDNS/Mullvad/Yandex/Umbrella 等知名端点），堵加密 DNS 旁路；
  safety/用户白名单优先，裸整域护栏不变。
- 通配符匹配后缀索引：尾部 .domain 字面按后缀分桶，Match 只查
  命中桶+无后缀桶，不再全扫 147 条。
- IP 层：TTL clamp 下限 3600→300 秒，过期广告 IP 不再多留近 1 小时。
- 面板首页醒目拦截率：状态卡大字显示总拦截率，下行
  今日拦截/判定 + DNS/SNI/QUIC 分层拦截率（各自拦截/判定）。
  守护分层计数持久化 blocked_stats（layer_*_judged/blocked），
  status 输出 layer_*_rate，跨重启保留、跨日清零。
- 验证：daemon go vet/test 全过、race（R33/QUIC/快手/safety）过、
  ipblock vet/test 过、双架构重编 --version 1.4.2-fix54；
  全部 .sh bash/dash -n、面板 JS node --check（打包时执行）。
- versionCode 86，BUILD fix54r33，version 保持 1.4.2-fix54。
