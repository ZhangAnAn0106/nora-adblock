# 1.4.1 正式版（build 48）

承接 1.4.0，四轮内测（beta1→beta4）的内容全部并入本版。
version 仍为 1.4.1 / versionCode 48：守护二进制是 1.4.1，`customize.sh` 会校验
`nora-adblockd --version` 与 `module.prop` 一致，改号会导致安装中止。

## 面板

* **三页重排**：控制（运行状态 hero + 折叠守护详情 + 拦截开关 + 最近拦截）、
  功能（云端规则 / 名单 / 观测诊断 / DoH / 趋势与排行）、设置（外观 / 日志 /
  配置与危险操作 / 诊断 / 自检）。同类功能归并，入口与文案语义一个没少。
* **切页不再等 shell**：以前点 tab 会在点击回调里同步发起 exec，宿主若同步阻塞，
  整次 sh 执行就卡在点击里，连「切过去」这一帧都画不出来。现在点击只切 DOM，
  取数用 `requestAnimationFrame → setTimeout(32ms)` 推到这一帧画完之后。
  沙箱同步阻塞桥（800 ms/次 exec）实测：点击到首帧 1603 ms → 7～10 ms。
* **合成层过渡动画**：切页 180 ms 淡入 + 12 px 位移，底栏图标缩放、选中下划线
  `scaleX`；只动 `opacity`/`transform`，不碰 `blur`/`box-shadow`/`height`。
  设置页有「界面动画」开关（默认开），并尊重 `prefers-reduced-motion`。
* **缓存与预热**：每页保留上次数据（stale-while-revalidate），core 20 s / tools 30 s
  内不重复请求；首屏结束后 2.5 s 空闲预热功能页，第一次点功能页命中缓存。
* **趋势数据服务端聚合**：`panel-data` 一次输出每小时总数与该小时 Top10，
  功能页下发 133,862 B/1,503 行 → 17,609 B/284 行，前端解析+聚合中位 2.50 ms → 0.20 ms。
* **同源结论**：`cloud_status.txt` 的 `status=` 是唯一结论，`result=` 同值、
  `daemon.log` 打同一个值；修复「每次更新日志显示成功、面板显示失败并用旧配置」。
* **分段编辑**：放行 / 拦截 / DoH 端点表三个分段各自保存；守护详情按需展开。
* **自检**从功能页移到设置页最底部：进去才跑、后台执行、带加载态，60 秒内切回不重跑。
* 去掉逐卡 `backdrop-filter` 与噪点层（首屏带模糊层的卡片 21 → 2）。

## 脚本与守护

* `panel-data <sections>` 批量子命令：一页一次 shell 输出多段，首屏请求 5/6/2 次 → 2/2 次。
* 面板时序打点：每次切页记 `tap/paint/anim/anim-end/kick/resp/data/all`，
  写 `$DATA/panel_perf.log`（保留 200 行），`adblock.sh panel-timing show` 查看。
* `fetch_url` 加 `--connect-timeout 8` / `--timeout=8`；更新规则超时后 20 s 自动复查。
* 白名单源单独失败判 `partial`（沿用旧份），不再整体判失败。
* 队列丢包计数、connmark 快路径命中数透传到 `status`，面板与诊断包都可见。
* `service.sh` 用 `last_success_ts` 判断新鲜度，900 s 陈旧 running 不再阻塞启动。

## 升级

刷入后执行：

```sh
sh /data/adb/modules/nora_adblock/adblock.sh restart
```

首次安装或规则被清空时需联网拉一次云端规则（面板「云端规则」→ 立即更新，
或开机后自动更新）；拉取前不拦截。
