# 1.4.1-beta3（build 48 内测）

version 仍 1.4.1 / versionCode 48（守护二进制没动，改号会让安装器 abort）。

## 一、「点一下要等几秒」的根因（已在沙箱复现）

前两版把每页请求压到 1 个，但**点击处理里仍然同步发起 exec**：

```js
tabTools.onclick → showPage() → loadTools() → execCmd() → ksu.exec(...)
```

有的宿主 `ksu.exec` 是**同步阻塞**的：调用即把 sh 跑完才返回。于是整次
shell 执行被塞进了点击回调里，浏览器连「切过去」的那一帧都画不出来。

沙箱用同步阻塞桥（每次 exec 占住主线程 800 ms）复现，beta2 实测：

| 阶段 | beta2 | beta3 |
|---|---|---|
| 首次点「功能」（点击回调同步占用） | **1602 ms** | **1 ms** |
| 点击到首帧（用户眼里「切过去了」） | **1603 ms** | **7 ms** |
| 再点「功能」（有缓存也要等 exec） | 804 ms | 0 ms |
| 点「控制」 | 801 ms | 0 ms |

（沙箱数据：Chromium + 打桩桥，800 ms/次 exec，用 CDP 实时量；真机秒数取决于
宿主 exec 的冷启动耗时，机制相同。）

## 二、改了什么

**切页不再有任何同步等待**
* `showPage()` 只切 DOM、起动画，一个 exec 都不发。
* 取数用 `requestAnimationFrame → setTimeout(32ms)` 延到**这一帧画完之后**；
  只写 `setTimeout(0)` 不够（宏任务仍在绘制前执行，实测首帧仍要等一次 exec）。
* 页面动画只动 `opacity` + `transform`（合成层，不重排不重绘），180 ms，
  `cubic-bezier(.22,.8,.24,1)`；底栏图标 `scale` + 选中下划线 `scaleX` 同参数。
  提供「界面动画」开关（默认开，存 localStorage），尊重 `prefers-reduced-motion`。

**缓存与预热（切回来基本零请求）**
* 每页保留上次数据（`pageSnap`），切页先把旧内容画上，再判断新鲜度：
  core 20 s 内、tools 30 s 内不重新发请求；不新鲜也只后台刷新，不阻塞切页。
* 首屏结束后 2.5 s 空闲预热功能页数据，第一次点「功能」也有缓存。
* `panel-data core` 去掉守护详情段（那是折叠卡，展开才读）——少一次
  `/proc`、`getconf`、两次二进制版本校验；守护详情改成展开时按需取。

**时序打点（给真机用）**
* 面板每次切页记 `tap / paint / anim / anim-end / kick / resp / data / all`，
  3 秒后写一行到 `$DATA/panel_perf.log`（保留最后 200 行）。
* 查看：`sh /data/adb/modules/nora_adblock/adblock.sh panel-timing show`。

## 三、三段时序实测（沙箱，同步桥 800 ms/次 exec）

| 阶段 | beta2 | beta3 |
|---|---|---|
| 点击 → 首帧过渡开始 | 1603 ms（被 exec 挡住） | 7～40 ms |
| 过渡结束（180 ms 动画） | 无动画 | 214～230 ms |
| 数据填完（含 2 次 exec） | 60 ms（阻塞期间已完成） | 1714 ms（异步补上，不挡动画） |

首次切「功能」时动画结束事件在 1.6 s 才派发，是因为沙箱打桩桥把主线程占住了
（事件派发要回到主线程）；动画本身只走合成层，不受影响。真机若是异步桥，
这一行就是 180 ms 左右。

## 四、验证与打包

* `bash -n` / `dash -n` 全部脚本通过。
* 顶层即模块根、LF、脚本与二进制 755、`bin/` 下 arm64+amd64 齐全。
* `customize.sh` 模拟安装（ARCH=x86_64）rc=0。
* 功能与字段未减：趋势 24 根小时柱、云端摘要（含 result/上次成功/磁盘条数）、
  排行、申诉、DoH 榜单、最近拦截全部照常渲染；beta2 的小时柱与 beta1 逐字节一致。

刷入后执行：`sh /data/adb/modules/nora_adblock/adblock.sh restart`
