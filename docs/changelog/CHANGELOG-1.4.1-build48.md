# nora-adblock 1.4.1 脚本修复版（versionCode 48）· 内测

> 本包为内测包（`module.prop` 的 `name` / `description` 已标「内测」）。`version` 仍为 1.4.1、`versionCode` 仍为 48，与包内守护二进制 `--version` 输出一致，可直接覆盖安装。

守护二进制沿用 1.4.1 原版（`bin/nora-adblockd-arm64|amd64`），本版只改脚本与面板，无需重编 Go 代码。

## 零、本包新增（内测第 48 次构建）

1. **规则同步状态恒报失败（面板误报）**
   - `update-rules` 里 `write_status ok` 原来在对账之前落盘，`rules_sync_ok` / `rules_sync_local` / `rules_pruned` 那时还没算出来，`cloud_status.txt` 存的是空默认值：日志写 `sync_ok=1`、云端与本地都是 117162，面板却一直显示「同步校验失败」。
   - 现在先做「本地 == 云端」对账与多余条目裁剪，再 `write_status ok` 落盘，盘上值与本次写入的名单自洽。
   - 离线端到端复测（本地 HTTP 假源，1200 黑 / 15 白）：修复前 `status=ok`、`cloud_block=local=1200` 但 `rules_sync_ok=0`；修复后同条件 `rules_sync_ok=1`。

2. **运行时间早 8 小时 / 重启结果永远判不成「已被取代」**
   - `run.state` 的 `at_h` 由守护进程写（它启动时环境里没有 `TZ`，落的是 UTC），而 `restart.result` 的 `at` 是 shell 的本地时间。真机实测 `run_at=2026-12-07 15:11:30`，`restart.result at=23:11:30`。
   - `status` 里先把两边统一到同一时钟：`date +%z` 取一次本地偏移，`run.state` 的值按 UTC 解析后换算成本地墙钟再比较；若该值本身已晚于现在（说明守护写的就是本地时间）则不再加偏移。`run_at` 也改成本地时间输出。
   - `restart_superseded` 的「谁更新」判定改为同一时钟下的数值比较；真机那种「pid 已变、其实是看护又拉起过一次」的场景现在能正常判为 superseded，不再误标 `pid_mismatch`。
   - 时间换算用纯 awk 实现（Hinnant civil_from_days / days_from_civil），不依赖 `date -d` / `mktime`——toybox 上不保证有。

3. **顺手修掉 `status` 里的 `cfgv: not found`**
   - `observe_on` 那行在 shell 里调了只存在于 awk 里的函数 `cfgv`，dash/mksh 每次 `status` 都往 stderr 报 `cfgv: not found`，而 `BLOCK_OBSERVE` 因此恒回落到 1（观察开关关掉也显示开）。改用已有的 `cfg_get_or BLOCK_OBSERVE 1`。

**version 保持 1.4.1，因为二进制 `--version` 输出 1.4.1**；`customize.sh` 与守护启动都会校验「二进制版本 == module.prop version」，写成 1.4.2 时安装直接 abort、强行装上也会 `version mismatch: daemon=1.4.1 module=1.4.2 — refusing to start`。versionCode 48 高于 1.4.1 的 47，可直接覆盖安装。

## 一、更新规则失败（adblock.sh）

- 白名单源单次拉取 0 条时不再整轮判死：黑名单/通配符照常落盘，`whitelist.txt` 保留旧文件不覆盖，状态记一条 `allow source short ... whitelist.txt kept`。
- 黑名单合并后 <1000 条仍按原逻辑整轮失败（真源坏），失败信息追加 `sources_fail=` 计数。
- 面板计数改用磁盘真实条数，不会把保留的旧白名单报成 0。

## 二、「未运行」误判（adblock.sh）

- 新增 `pidfile_repair()`；`is_running()` 在 `daemon.pid` 不可用时用 `daemon_pids()` 三路枚举兜底，命中即按 `pid starttime version` 回写 pidfile。
- 根因：并发 restart 时后起的守护先覆盖 pidfile，再因 NFQUEUE 0 已被占用（`open DNS queue failed`）退出，退出时只删写着自己 pid 的那份 pidfile，于是进程还在跑、面板却显示未运行。
- `restart` 增加 `$DATA/.restart.lock` 串行锁（120 秒判死 + pid 存活校验），并发重启直接返回 `busy`。

## 三、总开关卡顿（adblock.sh + webroot/index.html）

- `daemon_pids()` 第三路从「逐 pid 调 `daemon_pid_owned`（每 pid 两个子进程）」改成一次 `ls -l /proc/[0-9]*/exe` 全扫 + awk 解析，开销与进程数基本脱钩。
- `_BRP`（二进制真实路径）脚本启动时算一次；`pidfile_pid` / `pidfile_version` 改内建 `read` + 参数展开，0 fork。
- `binary_version()` 加两级缓存（进程内 `_BVC` + `$DATA/.binver`，二进制比缓存新即作废）。
- `start_daemon` 轮询只校验 pidfile 归属与版本；`status` 去掉重复的 `-v mver=`。
- 面板：点击总开关立即显示「启动中…/停止中…」并锁住开关防连点，`set ENABLED` 超时放宽到 60 秒。

## 四、安装

刷入 zip 后执行：

```sh
sh /data/adb/modules/nora_adblock/adblock.sh restart
```

## 五、上一版（1.4.1-fix，versionCode 48 / version=1.4.2）为什么装不上

`module.prop` 写 `version=1.4.2`，但包里的守护二进制仍是 1.4.1。`customize.sh` 在装包阶段执行 `"$_BIN" --version` 拿到 `1.4.1`，与 `module.prop` 的 `1.4.2` 比对不等，直接 `abort "二进制版本 1.4.1 与 module.prop 1.4.2 不一致（半装包）"`，KernelSU / Magisk 显示安装失败。即便手工覆盖文件，守护也会以 `version mismatch` 拒绝启动。
