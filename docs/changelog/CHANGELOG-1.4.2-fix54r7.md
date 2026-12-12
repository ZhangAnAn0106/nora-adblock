# 1.4.2-fix54r7（versionCode 60）

真机快手无网络（2026-12-12 17:02 blocked.log 全是快手核心域）+ 热加载慢修复。
version 保持 1.4.2-fix54。未推 GitHub、未发 Release。

## 快手误杀根因
云端黑名单含裸整域 `||gifshow.com^`、`||ksapisrv.com^`、`||kwaizt.com^`、
`||kuaishouzt.com^`（另有子串通配 `*gifshow.com*`/`*kwai*`/`*kuaishou*`/
`*open*kuaishou*`），后缀匹配杀掉 api.kuaishouzt.com、*-plat.wsukwai.com、
az*-api-js、hdns.k-dyn.com 等全部核心主机。

## 修复
- safety_whitelist.txt 加 30 行快手核心主机/通配（api.*、*-plat.wsukwai.com、
  az*-api-js/live-idc/api-idc/startup-gateway、hdns.k-dyn.com、push/pushjs、
  gdfpsec、apijs/livejs/miniapi 等）；ulog/ulogjs/traffic-monitor 日志追踪
  不放行，广告子域继续拦。不整域放行。
- 守护 safety 名单支持通配行（WildcardSet），判定优先级不变。
- customize 升级合并 safety 名单缺失行（老用户自动拿到快手行，用户行保留，
  幂等、原子落盘）。
- 裸整域护栏（29 个关键 App 主域：快手/抖音/微信QQ/支付宝/淘宝/京东/
  拼多多/B站/微博/百度）：parse-rules（Go+awk 双路）丢弃恰等于清单的裸域
  规则并计数日志，子域保留；守护加载云端 blocklist 同样过滤（旧名单落盘
  也救），user_blocklist 不过滤（用户明确拦截尊重）。
- IP 层同步：建表器（0.1.0-beta23-r7）域名基数剔除保护裸域与被
  safety/allow（含通配）覆盖的域，旧缓存条目同样排除，QUIC 不再误丢。
- 本地规则源 blacklist.txt 四条裸域 + 四条子串通配已注释停用，合并脚本
  EXCLUDE 防加回。远端未推，等用户点头。

## 热加载快路径
- 小名单（user_whitelist/user_blocklist/safety/doh_hosts/temp_allow）在
  fastTick ~2s 增量换入，不重解析 11.7 万条云端大名单（大名单保持
  slowTick 15s，小名单变更连 stat 都不碰大名单）。
- allow/temp-allow/save-userwhite/save-userblock/list-commit 成功后写
  reload.trigger，守护 fastTick 强制重读；面板 toast「约 2 秒内生效」，
  命令输出带 reload=trigger eta_s=2。

## 验证（沙箱）
- daemon/ipblock go vet + test + race 全过（新增 r7 测试：核心放行、
  广告子域仍拦、护栏 parse/load、ipblock 基数 11→3、热加载小名单一个
  fast tick 生效且大名单只读 1 次、trigger 同秒同大小改写生效）。
- awk 护栏假名单、customize 合并假 DATA（幂等）、合并脚本 EXCLUDE、
  safety 覆盖模拟（blocked.log 17 主机全放行、日志类仍拦）全过。
- 真实 blacklist 全量解析 guard_drop=4（bytedance/pinduoduo/wechat/
  yangkeduo 裸域被护栏丢弃）。
- 双架构四件二进制重编，守护 --version=1.4.2-fix54，建表器 r7。

## 真机待验
刷入重启后：快手能进、刷视频/直播/商城正常；面板放行一个域名约 2 秒
生效；backend/drop 计数正常；ulog 类仍在最近拦截里。
