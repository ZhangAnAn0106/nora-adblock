# 1.4.2-fix54r41

## 下载体验
- 进度实时：block/allow 分文件进度（并行不再互相覆盖），sources-progress 聚合 got/total/速度；总量用磁盘旧名单大小估（零额外流量）；面板 700ms 轮询显示百分比/已下载/速度/直连或代理/线路。
- 流量优化：curl --compressed（gzip 传输，文本名单流量大降）；黑白并行（r39 已有）。
- 自动智能路线：测速先直连、任一通就用直连，直连全灭才探代理重测；下载直连测速全灭且代理可用时直接走代理，不逐条吃满直连超时；直连有通仍直连优先。
- 更新完成测速列表自动收起。

## 网络流畅性
- 判定路径不阻塞：blocked_stats 落盘改异步（判定线程不再做文件 IO），显式 flush 等异步完成。
- NFQUEUE 队列 4096→8192（突发余量，满队列 fail-open 放行不掐网）；单包拷贝上限 64KB→16KB 降 CPU。
- connmark 快路径不变（已判定连接内核直达）。

## DNS 回环与计数口径（真机诊断）
- Box DNS 劫持回环：loopback 目的（127.0.0.0/8、::1）与 Box relay 源端口 1053 在规则层 RETURN 不进队列，守护判定层同样放行不计数。
- 判定限速防洪：同域名+uid 每秒最多计数一次（判定/拦截动作不变），map 硬上限 8192。
- DoH 端点拦截单独 layer=doh 口径：不进总拦截率分子分母、不进最近拦截（dns.alidns 类不再虚高），面板单独显示 DoH 端点拦截数。

## 验证
- daemon go vet/test 全过、race（Stats/Observe/快手/safety）过、双架构重编 --version 1.4.2-fix54。
- 全部 .sh bash/dash -n 过、面板 JS node --check 过。
- 进度聚合模拟：block 1.5MB/3MB + allow 10KB/20KB → got=1510000 total=3020000 pct=50 speed=820000。
