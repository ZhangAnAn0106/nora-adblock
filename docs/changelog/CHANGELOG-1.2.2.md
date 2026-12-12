# 1.2.2（2026-12-04）

## 改动

- **修复 KSU 检测不到新版**：`updateJson` 改走 jsDelivr（`cdn.jsdelivr.net/gh/...@main/update.json`），不再走 `raw.githubusercontent.com`。
  - 原因：KSU 管理器拉取 updateJson 只有 5 秒超时，raw 在国内经常超过 5 秒，超时后还会在管理器内存里缓存“无更新”的结果，之后再怎么下拉刷新都不重新拉，只能杀掉管理器重开再试。jsDelivr 国内有节点，快得多。
  - 注意：1.2.0 装的还是旧的 raw 地址，这次仍需手动刷 1.2.2（或等 KSU 在 5 秒内拉到 raw 的新版提示）；装上 1.2.2 之后，以后的更新检查就走 jsDelivr 了。
  - 另：KSU 只有在模块页下拉刷新时才查更新，刚进模块页不会查；管理器设置里的“检查模块更新”须开着（默认开），模块须处于启用状态。

## 版本

- module.prop：version=1.2.2，versionCode=22；daemonVersion 1.2.2（仅版本号同步，无功能改动）。
- 安装包：`广告拦截-1.2.2.zip`，与 1.2.1 同结构。
