# 1.4.2-fix54r30

修安装卡 Extracting module files。

- 旧文件不用了：不迁旧黑白名单/日志/大文件（r29 全量复制+cksum+wc 读大文件是卡死嫌疑）。
- 只快速抢救 <=256KB 的 config/user 名单/safety（dd 限量读），超限放弃用种子。
- 黑白名单直接云端下载：安装后后台 update-rules-bg 下载到模块目录 data/，开机 dirty 同步重试；下载失败种子名单兜底（seed blocklist/whitelist/通配）。
- 旧 /data/adb/nora_adblock 改名后后台删除，改名瞬间完成不卡安装。
- force-stop 最多等 15 秒、restorecon 最多等 10 秒，超时杀掉继续装。
- 安装逐行进度 ui_print，不再无声卡住。
- versionCode 83，BUILD fix54r30，version 保持 1.4.2-fix54。
