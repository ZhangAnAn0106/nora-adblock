# 1.4.2-fix54r39

## 下载源手动选择修复
- 根因：展开标题的点击绑定只在 render() 里做，无测速缓存（localStorage 无 nora_src_last）时 render 不跑、标题点不动，手动选择进不去。改 IIFE 初始化立即 bindSrcHead()，点「测速」自动展开列表。
- 选择落 config：新增 `CLOUD_SOURCE`（auto=自动测速；线路名=锁定），面板选中即 `set CLOUD_SOURCE` 写入，失败 toast 明说；set 白名单校验线路名字符，非法值拒绝。
- 更新认手动源：update-rules 未传 `--source` 时读 config CLOUD_SOURCE，自动更新也走手动线路；sources-status 输出 cloud_source，面板打开时同步显示与实际一致。

## 下载与合并提速
- 黑白名单并行下载：block/allow 两类同时跑（各写 parsed_<kind>，路线切换在子 shell 内），结果经 result_<kind>.env 回主 shell。模拟各 2 秒：串行 4.0s → 并行 2.0s。
- 手动选源跳过测速排序（省约 6 秒六线并行探）。
- 去掉下载前 HEAD 探总量（串行最多 4 秒/类），进度只报已下载量。
- 合并零拷贝：parsed 直接改名成合并输入，旧版 head 全量拷贝 3MB+ 再改名。沙箱 148166 条：旧合并 21ms → 改名 6ms（手机差距更大）。
- 解析本身已是 Go parse-rules：沙箱黑名单 148824 行 249ms、白名单 786 行 5ms，不动。

## 验证
- 全部 .sh bash/dash -n 过；面板 JS node --check 过。
- 模拟 set CLOUD_SOURCE quantil/auto 写入 config 并 sources-status 回读一致，非法值拒绝。
