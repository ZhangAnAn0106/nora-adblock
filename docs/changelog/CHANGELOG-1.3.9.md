# 1.3.9 更新日志

> 实测（本沙箱，2026-12-07）：`go vet` 过；`go test ./...` 116 通过 / 0 失败 / 0 跳过；`go test -race` 全绿；`-tags nocloud` 下 TestNoCloudRemnants 仍按预期失败（守卫在）；arm64 重编（2,490,520 B），amd64 `--version` 输出 1.3.9；全部脚本 `sh -n` 过；面板脚本 `node --check` 过。**说明**：修复包作者已验 Chromium/CDP（三页矩阵四宽度×明暗）与 Go（115 通过 / 1 跳过——作者沙箱缺规则库文件的环境性跳过，不是失败）；本轮在本沙箱复核并补跑，上面是本轮实测数（本沙箱 116/0/0）。面板布局本沙箱无 Chromium 未跑浏览器像素对比，见下方“布局验证”；NFQUEUE/853/connmark 与 WebView 真机项仍列在真机验收里，未冒充实测。

## 新增第三页「高级」

- 底栏三页签：控制 / 工具 / 高级，`flex:1 1 0` 等宽，复用现有 `.dock-tab` 样式与 `aria-selected`，没有新造一套页签样式。320 下每签约 80.67px，360/393/412 下分别约 94/105/111.33px，等宽不换行。
- 高级页 4 张卡（DoH、危险操作、诊断三个分区）：
  - 「DoH 端点表」：`taDoh` + `btnSaveDoh`，沿用 `list-begin/list-chunk/list-commit` 分块写入与热重载；保存成功后追加 `doh-check`，通过时提示「doh-check 通过；15 秒热重载」，失败显示截断后的错误，按钮仍可用于修正。
  - 「DoH 观察榜」：`btnDohTop` + `dohTopList`，调用原 `doh-watch 20`，含刷新。
  - 「清空云端规则」单独成卡（`.card.danger-card`），二次确认文案写清后果：清空后必须回云端规则点「立即更新」才会恢复。
  - 「诊断导出」：`btnDiag` + `diagHint`，仍走 `diag-export`；「清理 DNS 缓存」`btnClearDns` 放在诊断卡内作为次要维护按钮，没有丢掉。
- 懒加载：首屏只加载控制页；工具页首次进入才加载日志/名单/云端/排行/自检/申诉；高级页首次进入才执行 `get-doh` 与 `doh-watch 20`。
- 切页不刷新、不重建 DOM；`showPage()` 保存当前页 `scrollY`，切回时恢复；页签选中态与 `aria-selected` 同步。

## 工具页精简（A 包被 B 包含，只发 B）

- 工具页 12 张卡 → 8 张：主题、云端、放行名单、拦截名单、排行、自检、申诉、日志。DoH 端点表、DoH 观察榜、危险操作、诊断导出全部迁到高级页。
- 主题只留「液态玻璃」总开关（模糊变内部行为，配置键 BLUR 保留）；云端只留「立即更新」（更新结束自动刷新状态）；自检无顶部五徽章，8 行明细 +「重新检查」；日志一张卡合并运行日志与连接日志开关。
- 排行请求 `top 500`，默认渲染 10 条，底部「展开全部（N 条）」。
- 总卡片数：工具页 8 + 高级页 4 + 控制页 5 = 17，与原始总数一致，功能没有消失。

## 后端不动

- `adblock.sh` 与 1.3.8 逐字节一致（SHA `0b38891a…`），未改。`doh-watch`、`conn-log`、`sources-status`、`clear-cloud`、`clear-dns-cache`、`top`、`doh-check`、`get-doh`、`list-*`、`diag-export` 命令与 `DOH_FILTER`/`DOH_WATCH`/`BLUR` 等配置键全部保留；自检 8 项未删。`conn-log 200` 只是面板不再调用，后端命令仍在。
- Go 只改版本号字符串与 `cloud_test.go` 一个断言（不再要求已删的 `btnCloudStatus`），守护逻辑未动。

## 核对（只换面板 + 一个测试断言）

- 交付文件 SHA 与修复包一致：index.html `b74dedda…`（123,459 B，2119 行；文档写的 123,377 B 是笔误，以 SHA 为准）、cloud_test.go `b2fce5ba…`。
- cloud_test.go 相对 1.3.8 源码包只改一行（去掉 `id="btnCloudStatus"` 断言）；其余文件无变化。
- 原 DOM id 90 → 87：删除的 7 个正好是 `btnCloudStatus`/`btnConnLog`/`connLogList`/`logSize`/`selfHealth`/`swBlur`/`swDohWatch`，新增的 4 个是 `btnTopAll`/`dohHint`/`pageAdvanced`/`tabAdvanced`；`api()` 命令差异只有两处且都有文档依据（`top 20`→`top 500`、`conn-log 200` 不再被面板调用）。
- grep 全部 `daemon/*_test.go`，除 cloud_test.go 外没有其他测试引用已删 id；cloud_test.go 里也没有残留引用。
- QUIC 弹层回归：fixed portal、`document.body` 父级、z-index 110、实底 `var(--card)`、去 blur，全部在。
- 无外部 http/https 资源；`btnHeadForce` 引用 0；dock 只加第三页签（复用现有样式）。

## 布局验证（本沙箱静态 + 算术，未跑浏览器）

本沙箱无 Chromium，未做像素对比；改用静态检查 + 宽度算术验算：底栏 `width:min(520px,calc(100%-48px))`、左右 padding 各 8px、边框 1px、gap 6px——320/360/393/412 下三页签分别约 80.67/94/105/111.33px，与文档实测一致，等宽、`nowrap`、不换行；卡片数控制页 5、工具页 8、高级页 4（解析器实测）；各 grid 均用 `minmax(0,1fr)` + `min-width:0`，无横向溢出构造。作者 Chromium/CDP 实测：三页矩阵四宽度×明暗 `docW==innerWidth`、无横向溢出、懒加载首屏请求数为 0、滚动恢复 300→240→300。未冒充浏览器实测。

## 版本

- 1.3.9 / versionCode 44；module.prop、daemonVersion、本地 update.json 三处对齐（zipUrl 指向 nora-adblock-1.3.9.zip）。
- Go 只改了版本号字符串与一个测试断言，仍重编 arm64 二进制。
