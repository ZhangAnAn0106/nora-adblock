# 1.4.2-fix54r38

## 安装日志精简
- customize 安装界面只留关键行：开始、保留旧名单条数合并一行、安装完成重启生效；`!` 警告/失败仍上屏。
- 其余细节（处理旧数据、清缓存、配置合并、守护启动、BoxProxy、面板入口等）改写 `$DATA/install.log`，不刷屏。
- migrate.sh 提示只进 migrate.log，不再 ui_print。

## 验证
- 全部 .sh bash/dash -n 过；面板 JS node --check 过。
