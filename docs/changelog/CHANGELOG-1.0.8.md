# 1.0.8 改动说明（面板主题改 Miuix，功能未动）

## 调研小结（子代理已核对源码）
- KernelSU 管理器经 `/internal/colors.css` 下发主题（`MonetColorsProvider.kt`，
  tiann/KernelSU @ bec9c13）：Miuix 模式取 `MiuixTheme.colorScheme`，
  Material 模式取 Material3，两套共用同一批变量名。现面板变量名基本是对的。
- Miuix 0.9.4 默认色板（`compose-miuix-ui/miuix` 的 `Colors.kt`，经 miuix
  skill source-verified 颜色表核对）：primary 浅 `#3482FF` / 深 `#277AF7`，
  surface 浅 `#F7F7F7` / 深黑，surfaceContainer 浅白 / 深 `#242424`，
  tertiaryContainer 浅 `#EAF2FF` / 深 `#2B3B54`，error 浅 `#E94634` / 深 `#F12522`。
- 三个真实模块面板的共性：语义变量 + 回退值、分组卡片 + 分组小标题、圆角
  20–24px、大开关、底部胶囊页签或操作条；没有一个用液态玻璃折射。
  参考：调度器 `~/workspace/schedmod/webroot/index.html`（0.4.21，已接受），
  backslashxx/ksu_toolkit（token 层 + 组件层），longze777/UID-。
- 与 Miuix 的差距（已改）：自己用 `prefers-color-scheme` 切整套深色回退
  （与管理器主题打架，已删）；卡片 20px/无阴影 → 22px + 柔和阴影；
  分组标题 13.5px/500 → 13px/600；状态区灰底 tile 已去掉；开关 49×28 →
  54×36；按钮无 min-height → 52px；警告条硬编码色 → amber-soft；
  绿 `#0bbf6e` → 调度器同款 `#00b578`；未引 `/internal/insets.css` → 已补引。

## 改了什么
- `module/webroot/index.html`：`<style>` 主题变量与组件样式按上改；新增
  `/internal/insets.css` 引用，底栏安全区改用 `--window-inset-bottom`。
- **液态玻璃底栏按用户要求保留不动**：折射滤镜、SVG、lg* JS、toast 位置全在，
  只把选中页签文字色 `#fff` 换成 `var(--on-accent)`、按压缩放改 `.96`。
- 版本 1.0.8 / versionCode 9，根 README 与 module/README 各加一条记录。
- 功能、元素 id、JS 逻辑未动；绿/琥珀是 Miuix 没有的自定义语义色，深色值仍
  用系统深色信号切（管理器默认跟随系统，两者默认一致）。

## 验证
- JS 段抽出 `node --check` 通过；全部旧 id（开关、云端卡片、最近拦截、
  日志、名单、底栏、lg-dock-map）grep 核对一个不少；`go test ./...` 通过；
  arm64 交叉编译，包内二进制含 1.0.8。
