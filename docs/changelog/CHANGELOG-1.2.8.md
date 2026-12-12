# 1.2.8（2026-12-04）

## 改动

- **卸载就干净**：卸载模块时把数据目录 `/data/adb/nora_adblock/` 整个删掉（配置、云端规则、我的名单、日志、计数、BoxProxy 检测状态一次清完），不再留残留。顺序是先停守护进程、清 iptables 链，最后再删目录。
- 注意：重装就是全新安装，手动放行/拦截的名单也没了；卸载前想留名单的，先把 `user_whitelist.txt` / `user_blocklist.txt` 拷出来。

## 版本

- module.prop：version=1.2.8，versionCode=28；daemonVersion 1.2.8（仅版本号同步，无功能改动）。
- 安装包：`广告拦截-1.2.8.zip`，27 个文件。
