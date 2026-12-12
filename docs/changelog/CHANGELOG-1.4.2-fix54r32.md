# 1.4.2-fix54r32

修云端下载旧镜像（真机下载成功但 blacklist 117160/whitelist 573，
云端实际 126240/786，国内镜像缓存旧版）。

- 全部下载地址加一次性时间戳 `?v=<ts>` 破缓存（原只加 jsDelivr，
  raw/relay/cloudflare 不加），curl 加 `Cache-Control: no-cache` /
  `Pragma: no-cache` 头，wget 同加。jsDelivr @main 分支边缘缓存
  可能忽略查询串，故下面多源比对才是兜底。
- 多源新鲜度比对：镜像源（jsDelivr 系/cloudflare）先下到不收工，
  暂存后直奔 relay（Worker no-store）/raw 权威源再下一次，两边
  解析条数取大（校验都已过）；权威源全失败才用镜像份并如实标记
  mirror_only_authoritative_failed。已暂存镜像时其余镜像跳过，
  每 kind 只多下一次。用户手动选线路（PREF_SRC）尊重选择不比对。
- 源版本时间：fetch 抓响应头 Last-Modified（无则 Date）+ ETag，
  src_status 新增 src_N_source_time / src_N_fresh，面板每源行下
  显示「源时间 … · 已与权威源比对取新/镜像更新已保留/权威源/
  权威源未通，镜像份」。
- 安装时清旧缓存（用户令）：customize 清旧模块目录与新 DATA 的
  probe/tmp/解析中间文件/进度与计数缓存/更新锁，旧云端名单缓存
  清掉强制重下；不清 config、user_blocklist/user_whitelist、
  safety_whitelist。
- 验证：假 curl 旧镜像 1500/新权威 2500 模拟取 2500
  （fresh=verified_authoritative，源时间落盘）；反向镜像 2500/
  权威 1200 模拟保留镜像（verified_mirror_newer）；全部 .sh
  bash/dash -n 过、面板 JS node --check 过。
- versionCode 85，BUILD fix54r32，version 保持 1.4.2-fix54。
