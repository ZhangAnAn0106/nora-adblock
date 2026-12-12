# 1.4.2-fix54r42

## 全面诊断修 Box 卡顿（真机：DNS NFQUEUE 11375 包、WiFi「无法访问互联网」但有网、Box relay budget exhausted、直连全超时代理通）
- 连通性检测域 safety 放行：connectivitycheck.gstatic/android、clients3/play/mtalk.google、captive.apple、msftconnecttest/msftncsi、detectportal.firefox、华为/OPPO/ColorOS 探测主机。只放具体主机不整域；customize 升级合并 safety，老用户自动拿到。
- DNS 队列吞吐：判定改 4 worker 并行（go-nfqueue 钩子原本单线程串行，一包慢全队等），池满 fail-open 不加延迟；DNS 判定缓存 15s（重复查询/重试风暴跳过三表扫描），名单/开关变更清缓存。
- Box 回环复查：1053 relay 豁免改无条件（Box 探测抖动不再重开回环）且限定 dport 53（sport 1053 打 443 不再跳过 SNI）。
- 直连全超时为真机网络路径问题（代理通），r41 智能路线已快速切代理，本轮不动。

## 验证
- daemon go vet/test 全过、race（R42/r3/safety/快手）过、双架构重编 --version 1.4.2-fix54。
- 新增 r42 测试：连通性 safety 全路径、1053 豁免无条件+dport 限定、DNS 缓存命中/清除。
- 全部 .sh bash/dash -n 过、面板 JS node --check 过。
