# 1.4.2-fix54r54

拦截名单显示来源软件。不推 GitHub。

- 守护：每域名记录最近一次拦截的来源 uid，blocked_stats 域名行加第 4 列 uid 持久化（旧 2/3 列格式兼容读，uid=0 未知不覆盖已知来源，跨日/淘汰同步清理）。
- 脚本：sec_recent 用 packages.list 把 uid join 成包名，输出「域名 次数 时间 uid 包名」（查不到包名为 -；共享 uid 多包优先非 com.android.* 包）。
- 面板：最近拦截每条显示来源软件（常用包名映射中文名如抖音/快手/微信，未知显示包名，系统共享 uid 显示「系统」，查不到显示「未知来源」）；卡片头加显示切换「软件+域名 / 只域名」，选择存 localStorage 记住。
- 注意：来源是最近一次拦截该域名的软件；DNS 经系统代发时可能显示系统，SNI/QUIC 直连判定为实际软件。升级后新拦截才有来源，旧记录显示未知来源。
- versionCode 107，updateJson ?v=107，BUILD fix54r54，version 保持 1.4.2-fix54。
