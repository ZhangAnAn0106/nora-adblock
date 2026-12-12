# 1.0.11 改动说明（取消订阅源输入框 + 拦截只留自建，含 1.0.9/1.0.10 的全部修复）

## 真机进展
- 2026-12-03 20:50:57 的更新已成功：拦截 120837 条、放行 449 条、
  源 3/3 成功。1.0.9 的死锁修复与订阅源迁移在真机上生效了。

## 取消订阅源输入框
- 面板云端规则卡里删掉了「订阅源」标题、「保存订阅源」按钮和订阅源
  文本框；`loadCloud()` 不再调 `get-sources`，`saveSources()` 与
  对应按钮监听、启动禁用列表里的 `btnSaveSources` 一并删掉。
- 提示文字改成一句话：订阅源已固定；更新失败保留旧名单，用户名单与
  安全白名单不受影响。
- `get-sources` / `save-sources` 后端命令还留着，以备以后手动改源，
  面板不再调它们。
- 规则缺了的流程不变：改云端仓库（ad-dns-rules 推新规则），点
  「立即更新」重新拉取。
- 附带修了一个测试：`TestCloudPanelAndBackendPresent` 还在断言面板里
  有 `taSources` / `btnSaveSources`，已按新面板改掉（断言改为
  「订阅源已固定」提示）。

## 拦截规则只留自建（anti-AD 移除）
- 订阅源从 3 个减到 2 个：只剩自建黑名单 + 自建白名单（都走 jsDelivr，
  备路 raw）。升级时 `customize.sh` 自动把已有订阅源里的 anti-AD 行
  删掉，种子文件也已去掉 anti-AD。
- 拦截条数会从 120837 降到约 13315（只剩自建黑名单去重后的量），放行
  449 不变。更新状态会显示源 2/2 成功。
- 测试同步改了：`cloud_test.go` 的默认源断言只剩自建两条；
  `fallback_test.sh` 的合并条数期望改成自建量级（12000–20000 区间），
  不再检查 src_3；联网判断改成测 jsDelivr 通不通。

## 验证（沙盒模拟）
- 面板里 `taSources` / `btnSaveSources` / `saveSources` 引用已清零；
  `sh -n` 三个脚本、`go test ./...`、`sh daemon/fallback_test.sh`、
  面板 JS `node --check` 全过。
- `update-rules` 端到端：ok block=13315 allow=449，源 2/2 成功。
