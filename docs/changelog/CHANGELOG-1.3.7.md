# 1.3.7 更新日志

> 实测（本沙箱，2026-12-06）：`go vet` 过；`go test ./...` 116 通过 / 0 失败 / 0 跳过；`go test -race` 全绿；`-tags nocloud` 下 TestNoCloudRemnants 仍按预期失败（守卫在）；arm64 重编（2,490,520 B），amd64 `--version` 输出 1.3.7；全部脚本 `sh -n` 过；面板脚本 `node --check` 过。**说明**：重设计作者的宿主没有 Go，未跑过 vet/test/构建——本轮已在本沙箱全部补跑，上面是本轮实测数，不是 1.3.5/1.3.6 的历史结果。面板布局本沙箱无 Chromium 未跑浏览器，见下方“布局验证”；NFQUEUE/853/connmark 与 WebView 真机项仍列在真机验收里，未冒充实测。

## 液态玻璃面板重设计（纯前端改动）

只换了 `module/webroot/index.html`（121,333 B，2034 行）；不改 Go、不改脚本、不改接口字段、不改事件绑定、不改文案语义。原 DOM id 一个不少（静态 82 个全留），新增 5 个（quicSelect/quicMenu/quicValue/stQuicSub/stDotSub）；`api()` 命令集合新旧完全一致，无增减；无外部 http/https 资源（仅 SVG 命名空间字符串）；`btnHeadForce` 引用 0，`btnForceRestart` 在状态卡 `.btnrow` 里。

- 最近拦截改三带：域名 / 计数+时间 / 操作三等分，申诉不再被挤到单独一行。
- 刷新按钮不再竖排：`最近日志` 的日志大小移出标题行，单独占一行。
- 状态卡主值＋副值：QUIC、DoT 的括号说明拆成独立副值；上次更新改 `MM-DD HH:MM`，完整时间保留在 `title`。
- 重启双钮等宽：`.btnrow.two` 两列等宽。
- 守卫详情固定标签列：84px 标签列 + 左对齐值，exe 按 `/` 断行，`nora-adblockd` 不拆。
- QUIC 自定义下拉：短标题 + 说明文 + 自定义菜单，原生 `select` 隐藏保留为唯一值源；菜单点击写回 `selQuicMode` 并派发原 `change` 事件（代码已核对），原 change 监听未改。
- 自检五列：固定五列 grid，每列标签+状态两行，同顶等宽。
- 全局 token：间距、字号、按钮高度、圆角、玻璃层级统一；`backdrop-filter: blur(20px) saturate(1.4)`，不支持时回落 94%/95% 实底；`prefers-reduced-transparency` 时强制实底。

dock：只改 3 行 CSS 视觉 token（`.dock` 背景/边框/阴影、`.dock-tab` 圆角、`.dock-tab.on` 背景），不改 dock 结构、tab 行为、事件。

## 布局验证（本沙箱静态 + 算术，未跑浏览器）

本沙箱无 Chromium，未做像素对比；改用静态检查 + 宽度算术验算：`main` 左右各 14px、卡片内边距 14px（≤360）/16px，320/360/393/412 下卡片内容宽分别为 264/304/333/352px——自检列 48.0/56.0/61.8/65.6px（需 ≥25px）、重启列 127.0/147.0/161.5/171.0px（需 ≥84px）、拦截操作列 83.3/96.7/106.3/112.7px（需 ≥56px）、守卫详情值列 168.0/208.0/237.0/256.0px（exe 最长段约 117px），四宽度全部放得下；各 grid 均用 `minmax(0,1fr)` + `min-width:0`，无横向溢出构造。真机 WebView 的 backdrop-filter 与字体缩放仍需真机看。

## 版本

- 1.3.7 / versionCode 42；module.prop、daemonVersion、本地 update.json 三处对齐（zipUrl 指向 nora-adblock-1.3.7.zip）。
- Go 只改了版本号字符串，仍重编 arm64 二进制。
