# 1.0.10 改动说明（主题设置 + 最近拦截收起 + 解析提速，含 1.0.9 的全部修复）

## 主题设置（工具页顶部，面板自带）
- 管理器主题设置里能搬进模块面板的四项都搬了：主题模式（跟随管理器 /
  浅色 / 深色）、Monet 颜色、液态玻璃、模糊效果。只影响面板外观，不碰拦截。
- 跟随管理器时用管理器下发的 `/internal/colors.css`；强制浅色/深色与
  Monet 关时用 Miuix 0.9.4 固定色板（浅色主色 #3482FF、深色 #277AF7，
  与 1.0.8 查到的值一致）。四条覆盖规则特异度相同，写在样式表尾部，强制
  主题永远优先于 Monet 关。
- 悬浮底栏就是面板下面那个页签栏，已经有了，不用加。导航栏角标、预测性
  返回手势、横移返回手势、页面切换手势、界面缩放、模块描述最大行数是
  KernelSU 管理器本身的功能，模块 WebUI 控制不了，没加。
- 液态玻璃开关：关了底栏只剩磨砂回退（`lgBuildMap`/`lgInit` 都加了判断，
  尺寸变化也不会把折射加回来）；再打开时 `applyTheme` 把 `lgInited`
  复位、`lgInit()` 重新建图。
- 配置键：`THEME_MODE`（auto/light/dark）、`MONET`、`LIQUID_GLASS`、
  `BLUR`（默认 1）。`set` 命令与 `status` 输出都已支持；升级时
  `customize.sh` 给已有 config 补行，不动其它配置。

## 最近拦截只留 5 条
- 默认只显示 5 条；「展开更多」每批加 5 条；展开后出现「收起，只留 5 条」。
- 刷新数据或放行后回到首批 5 条。

## 解析提速（update-rules）
- 规则解析从 7 道工序（sed→grep→sed→awk→tr→sed→grep→sort）改成单遍
  awk：修剪、跳注释、剥前缀后缀、hosts 行取域名、小写、去尾点与 *. 前缀、
  域名合法性校验一次过；去重只在合并时做一次（`LC_ALL=C sort -u`），
  每轮更新的 sort 从 5 次减到 2 次。
- 实测：沙盒整轮更新 3.3 秒 → 2.8 秒（约 15%）；手机上进程创建与管道
  开销比沙盒大，提速会更明显。输出与旧版在三份真实规则（anti-AD
  108152 行、自建黑名单 13773 行、白名单 563 行）上逐行比对过，完全
  一致；合并总数不变（拦截 120837、放行 449）。
- 试过把域名校验换成 7 个简单正则组合，反而更慢（348ms vs 205ms），
  没采用，保留原来的单个正则。

## 验证（沙盒模拟）
- `sh -n` 三个脚本、`go test ./...`、面板 JS `node --check` 全过。
- `update-rules` 端到端：ok block=120837 allow=449，3/3 源成功。
- `set THEME_MODE light/dark/auto`、`set MONET 0` 等均返回 ok，
  `status` 输出里能看到 `theme_mode/monet/liquid_glass/blur`。
- 面板新 id（swMonet/swLiquid/swBlur/btnThemeAuto/btnThemeLight/
  btnThemeDark）全部在 HTML 里存在。
