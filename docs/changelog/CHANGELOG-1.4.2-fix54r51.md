# 1.4.2-fix54r51

红果视频加载慢修。不推 GitHub。

- 根因：云端黑名单含正片视频 CDN（v26-reading/v3-reading.qznovelvod.com、v5-hl-*-reading-video.fqnovelvod.com、*video.fqnovelvod.com、*reading*fqnovel*.com）与列表接口 api5-normal-lf.fqnovel.com；白名单只有 fqnovel.com/pic/static，视频 vod 域不在内，SNI/QUIC 判定与 IP 层建表误伤正片。
- safety 精准放行正片形态：v*-reading.qznovelvod.com、*-reading-video*.{qznovelvod,fqnovelvod}.com、*-readingvideo.*、v*-fq-tts.fqnovelvod.com、api*-normal*.fqnovel.com、lf*-reading.fqnovelpic/static、p*-reading/p*-novel.byteimg.com、reading/api/i/is.snssdk.com。customize 升级合并 safety，老用户自动拿到。
- 不整域放行 qznovelvod/fqnovelvod/fqnovel/snssdk/byteimg；*-reading-ad 广告形态与 applog/log/mon 埋点继续拦（测试钉住）。
- IP 层：ipblock 建表器剔除 safety（含通配）覆盖域及旧缓存条目，红果视频 IP 不入拦截表。
- versionCode 104，updateJson ?v=104，BUILD fix54r51，version 保持 1.4.2-fix54。
