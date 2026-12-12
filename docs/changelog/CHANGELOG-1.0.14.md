# CHANGELOG — 1.0.14（面板 UI 优化）

日期：2026-12-03。只改面板 `module/webroot/index.html` 与版本号；
守护进程、adblock.sh、customize.sh、service.sh、配置与名单一字未动，
1.0.13 的守护进程二进制原样复用。

## 她说的

- 「面板 UI 好丑，能不能优化优化」
- 「还有 tab 栏能不能变小一点」

## 改了什么

- 状态区改大数字 hero：今日拦截总数 30px 加粗放大，域名数（86 个域名）
  放副标题行；运行状态从两列格子里拿出来，变成绿色 pill 贴在 hero 右侧
  （运行中绿、已停止灰，跟顶栏 pill 同一套样式）。
- 其余 6 项（云端拦截规则 / 云端放行 / 我的名单 / 云端规则 / BoxProxy
  豁免 / QUIC 拦截）收进紧凑两列，间距 14→10px、字 15→14px。
- BoxProxy 一格文案缩短：「BoxProxy 已豁免（uid 0）」→「已豁免 · uid 0」，
  一行显示不再断成两截；未安装时「未安装，未启用」。
- 整体收紧：标题 26→24px、顶边距 28→20px、分组标题上边距 20→16px、
  卡片圆角 22→20px、卡片内边距 16→14/16px、按钮最小高 52→48px、
  开关行距 13→11px、拦截行距 12→10px、日志区 260→220px、输入框
  110→96px。
- 底栏页签变小：宽 min(720px, 100%-28px)→min(520px, 100%-48px)，
  内边距 10px 16px→6px 8px，页签字 15→14px、上下边距 10→7px，
  底边距 14→12px；主内容底边距 150→118px、toast 上移 104→86px。
- 液态玻璃一字未动：折射滤镜、磨砂回退、位移图生成、.lg-on 逻辑、
  prefers-reduced-transparency 回退全部保留（她 2026-12-03 明确要求
  液态玻璃不动）。
- 副标题缩短成一行：「DNS + SNI 双层拦截 · 与 BoxProxy 共存」。

## JS 改动（两处，都是 loadStatus 里）

- stToday 只放今日拦截总次数，域名数写进新增的 `stTodaySub` span；
  stRunning 除了文字，还按运行状态切 `pill on` / `pill` class。
- 其余 id、事件绑定、主题/日志/云端/名单逻辑未动。

## 验证

- 内联 JS 抽出 `node --check` 通过；JS 里引用的 47 个 id 在 HTML 里
  全部存在（含新增 stTodaySub）；液态玻璃相关引用 15 处未动。
- 沙盒无头 Chromium 390px 截图对照：控制页（新 hero + 小底栏）与
  工具页（主题/日志/云端/名单）均正常渲染；主题三按钮无误高亮；
  BoxProxy 一格一行显示。
- 守护进程二进制与 1.0.13 完全一致（未重编），zip 只换了 webroot、
  module.prop 与 README。

## 版本

- module.prop：version=1.0.14，versionCode=15。
- 包：`~/workspace/广告拦截-1.0.14.zip`。
