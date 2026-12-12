# 1.4.2-fix54r57

面板全液态玻璃 + 背景图。不推 GitHub。

- 全液态玻璃：「液态玻璃」开关开 = 全面板玻璃，卡片/浮层/下拉/底栏半透明 + backdrop-filter blur(16px) saturate(1.65)、高光描边、镜面渐变、内层小块同玻璃语汇；底栏保留 SVG 折射。关 = 回 r56 实底卡面（省电/防卡）。卡片 content-visibility 保留，离屏卡不渲染。
- 背景图：设置页外观新增背景选择，极光/晚霞/深海/森系/石墨/无六种预置纯 CSS 渐变（零体积，深浅色各一套），选择存 config `PANEL_BG`（set 白名单 + cfg 校验 + status 回读，老用户 cfg_merge 自动补默认 aurora）。
- 自定义图：点「自定义」从相册选图，压到最长边 1440 JPEG 后存面板 localStorage（超限自动降档重试），只存本机；首帧按上次选择画背景不闪白。
- versionCode 110，updateJson ?v=110，BUILD fix54r57，version 保持 1.4.2-fix54。
