# 1.0.12 改动说明（安装界面精简，含 1.0.9–1.0.11 的全部修复）

## 改了什么
- `customize.sh` 的 `seed()` 与 config 补行全部静默：不再逐条打印
  「保留已有 config / blocklist.txt / whitelist.txt / safety_whitelist.txt /
  rule_sources.txt / user_blocklist.txt / user_whitelist.txt（不覆盖）」
  与「已为已有 config 补上 LOGGING / QUIC_FILTER / CLOUD_* / THEME_*」，
  文件照旧播种、配置照旧补行，只是不打印。
- 安装界面只留注意事项与检测：安装完成（重启后生效）、首次安装需联网
  拉一次规则、BoxProxy 检测结果。订阅源迁移（raw→jsDelivr、移除
  anti-AD）只在真的改动时才打印一行；重复的「BoxProxy 检测：present」
  那行删了（最后的检测结果那行已包含同样信息）。
- 正常升级刷上去只显示 3 行；旧版升上来且订阅源需要迁移时多 1–2 行。

## 验证（沙盒模拟安装）
- 用桩 `ui_print` / `pm` 模拟一次升级安装（旧 config 缺新键、订阅源
  是 raw 地址且含 anti-AD）：输出 5 行（2 行迁移 + 完成 + 首次拉规则
  提示 + 未检测到 BoxProxy），播种与补行、迁移、boxproxy.state 写入
  全部正常。
- `sh -n` 三个脚本、`go test ./...` 全过。
