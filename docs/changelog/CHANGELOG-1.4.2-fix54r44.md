# 1.4.2-fix54r44

- 开关对齐：r43 的 `.switch{display:inline-flex}` 让开关行按内容收缩，云端更新/自动更新/Monet/液态玻璃/界面动画/运行日志等开关位置随文字长短漂移。恢复整行 `display:flex;width:100%`，文字区 `flex:1`，开关统一 52×32、`margin-left:auto` 右对齐，行高统一 min-height 64px。
- versionCode 97，updateJson ?v=97，BUILD fix54r44，version 保持 1.4.2-fix54。
