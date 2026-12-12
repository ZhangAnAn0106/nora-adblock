# 1.4.2-fix54r52

动漫共和国加载慢修。不推 GitHub。

- 官方域核实：oneghg.com、dmghg.com/.net/.cn/.app（公测镜像随机子域 obel9.dmghg.app），前身 omofun.tv。云端黑名单未收录这些域，但接口/视频 CDN 子域易被通配规则与 IP 层建表误伤。
- safety 精准放行：各官方域 www 与 api*/app*/cdn*/video*/vod*/img*/static* 前缀形态 + *.dmghg.app 随机镜像子域。customize 升级合并 safety，老用户自动拿到。
- 不整域放行各主域；ads/log 等子域继续拦（测试钉住）。
- IP 层：ipblock 建表器剔除 safety（含通配）覆盖域及旧缓存条目，动漫共和国视频 IP 不入拦截表。
- versionCode 105，updateJson ?v=105，BUILD fix54r52，version 保持 1.4.2-fix54。
