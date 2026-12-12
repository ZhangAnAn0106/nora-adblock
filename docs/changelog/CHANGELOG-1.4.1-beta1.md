# 1.4.1-beta1（build 48 内测）

版本号仍为 1.4.1 / 48：守护二进制没有改动，自定义安装器会校验
`nora-adblockd --version` 与 `module.prop` 的 version 一致，改号会让安装 abort。

## 一、面板整改（webroot/index.html）

* 标题与 `module.prop` 的 name / description 标记 beta；页面副标题带 `1.4.1 beta1`。
* 三页按信息层级重排，功能一个不丢：
  * **控制**：运行状态（hero + 数字 + 我的名单/上次更新/BoxProxy/QUIC/DoT + 重启）
    → 守护详情（折叠，默认收起，不再占首屏一整屏高）
    → 拦截开关（总开关/DNS/SNI/DoT/DoH/QUIC 合成一张卡，QUIC 原来的独立卡片并入）
    → 最近拦截。
  * **功能**：云端规则（开关 + 立即更新 + 更新状态）
    → 名单（放行/拦截/DoH 端点表用分段控件合成一张卡，仍各自独立保存）
    → 观测诊断（拦截趋势、今日命中排行、规则与状态自检、误杀申诉）
    → DoH（观察开关 + 观察榜合成一张卡）。
  * **设置**：外观、日志、配置与危险操作（备份与恢复 + 清空云端规则）、诊断。
* 卡片总数 19 → 16，重复标题/重复说明去掉（「拦截趋势」「被拦域名」不再 section 与卡片标题重名）。

## 二、切页卡顿与每页加载

* 新增后端命令 `adblock.sh panel-data core|tools|all|<分段>`：一次 shell 进程里
  连续输出多段数据（段首 `@@sec:` / `@@item:`），面板一页只起一个进程。
* 面板数据层：同命令在途合并（inflight）、只读命令 TTL 缓存（core 4s / tools 8s）、
  写命令先失效缓存；每页只在自己被切入时取一次数。
* 自检（`self-check`，实测 235 ms，占工具页大头）移出关键路径：单独异步 + 加载态，
  60 秒内切回不重跑。
* 设置页不再单独拉数据（旧版要 2 次：`get-doh`、`doh-watch 20`），复用状态缓存。
* 日志改为进入设置页才读；`get-observe`（1.4 万～13 万字节）只随功能页读取，
  首屏传输量从 ~134 KB 降到 ~2 KB。
* 渲染层：去掉每张卡片的 `backdrop-filter: blur(20px)` 与 feTurbulence 噪点层
  （实测页面里带模糊的层 21 → 2，只剩底栏玻璃）。

| 场景 | 改前 | 改后 |
|---|---|---|
| 首屏脚本请求 | 5（探针 + status + daemon-state + recent + get-observe） | 2（探针 + panel-data core） |
| 功能页首切 | 6 | 2（panel-data tools + 异步自检） |
| 设置页首切 | 2 | 0 |
| 切回功能页 | 0 | 0 |
| 页面带模糊合成层 | 21 | 2 |

## 三、更新规则「日志说成功、面板说失败」

根因有三处，全部修掉：

1. **结论不是同一份**：旧版 `self-check` 用 `sources_fail/error` 正则猜结果，
   白名单源单独失败但白名单沿用旧份时，状态写的是 `ok`、日志写 `cloud update ok`，
   面板却亮红字失败。现在 `cloud_status.txt` 的 `status=` 就是最终结论，
   `result=` 写同一个值，`daemon.log` 末尾那行也打印 `result=`，三处同源。
2. **白名单源拉不到被判死**：改为 `status=partial`（部分成功，白名单沿用旧份），
   自检显示「部分成功：白名单源未拉到，沿用旧份」，不再算异常。
3. **失败一次停摆 24 小时**：`service.sh` 的自动更新计时改用 `last_success_ts`，
   失败不再重置计时；另外新增 `status=running`（开跑即写，含 `running_since`），
   面板显示「更新中」，客户端超时不再谎报失败，超过 15 分钟的 running 视为中断。
4. 附带的两个真问题：
   * 规则指纹原来把 `# 更新时间` 头算进去，导致**每次更新都判「内容变了」→ 每次都重启守护**
     （实测连续两次同样内容：旧版 2 次重启，新版 1 次）。现在只对规则正文取指纹。
   * `curl` 加 `--connect-timeout 8`（wget `--timeout=8`），直连被黑洞时快速失败，
     不再每条备路干等 30 秒。

## 四、验证

* `bash -n` / `dash -n` 全部脚本通过。
* 单条命令输出与改前逐字节一致（status / daemon-state / recent / top / log /
  get-userwhite / get-userblock / get-doh / sources-status / get-observe /
  appeals / self-check / doh-watch / conn-log 共 14 条）。
* 沙箱模拟 update-rules 四种场景：成功 / 白名单源挂 / 陡降护栏 / 黑名单源全挂，
  日志、`cloud_status.txt`、磁盘名单三者一致。
* 刷新后执行：`sh /data/adb/modules/nora_adblock/adblock.sh restart`
