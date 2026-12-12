# 广告拦截 1.0.7 改动说明（给用户看，不进仓库提交）

## 为什么升 1.0.7

1.0.6 在真机上更新失败：anti-AD 能拉到 108,148 条，自建两条
raw.githubusercontent.com 都是 0 条失败，失败原因
`merged allow rules too few (0 < 10)`。raw 在我这边测是 200 能通，
所以是设备直连 GitHub raw 不通——国内直连经常超时，不是规则错。

## 改了什么

- **自建源主路改走 jsDelivr**：`cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/...`
  （GitHub 官方 CDN 镜像，国内直连快）。anti-AD 源不动。
- **加 raw 备路**：主路下载失败或解析出 0 条时，`update-rules` 自动把
  jsDelivr 地址换算成 `raw.githubusercontent.com/...` 再试一次，双路都挂
  才判该源失败。`cloud_status.txt` 每源分主备记（`src_N_via=primary|fallback`），
  面板上走备路的会显示「成功（备路）」。
- **版本号**：1.0.7 / versionCode 8；守护进程、面板、README 同步。

## 刷之前必须先做的一步（否则还是拉不下来）

`cdn.jsdelivr.net` 在自建黑名单里。白名单放行 `@@||cdn.jsdelivr.net^`
已经推上 GitHub 了（ad-dns-rules commit f50422c），但**须先在小米 8 AGH 里
刷新白名单订阅**，否则平板 DNS（192.168.5.200）仍会拦 jsDelivr。
刷完 1.0.7 再进面板「云端规则」点「立即更新」。

## 另外两个注意点

- **jsDelivr 缓存有延迟**：刚推上 GitHub 的改动，jsDelivr 几分钟后才刷新。
  本次测试时（20:13）jsDelivr 白名单还是旧的 560 行（放行 448 条），
  raw 已经是新的 563 行（放行 449 条）。等缓存刷新后，主路拉到的就是新版；
  这期间不影响使用，`cdn.jsdelivr.net` 的放行在 AGH 那边走 raw 刷新，不受影响。
- 更新失败仍保留旧名单，不会断网；用户名单与安全白名单保险丝不受影响。

## 本次实测（都通过）

- `go test ./...`、`go vet ./...` 全过；`sh -n` 三个脚本全过；面板 JS 语法过。
- 主路端到端：`ok block=120837 allow=448`（jsDelivr 旧缓存；拦截已是删掉
  example.com 后的 120,837 条）。
- 备路端到端（把 jsDelivr 弄挂、只留 raw 能通）：`ok block=120837 allow=449`，
  两条自建源都记 `via=fallback`，anti-AD 仍是 `via=primary`，白名单里有
  `cdn.jsdelivr.net`。
- 全坏源：失败、旧文件 md5 不变。
- 新增回归脚本 `daemon/fallback_test.sh`（换算单测 + 主路/备路/全坏端到端），
  以后改源逻辑跑它就行：`sh daemon/fallback_test.sh`。

## 包

`广告拦截-1.0.7.zip`（2.0M，23 个文件，根就是 module/ 内容，无源码无 .git），
未 commit、未 push，等确认后再说。
