# 1.0.9 改动说明（修云端更新“假死”，拦截逻辑未动）

## 根因（2026-12-03 真机证据）
- 20:00:37 那次更新失败后，之后四次手动点“立即更新”（20:28、20:37、
  20:41）都 toast“更新失败”，但面板里的更新状态永远停在 20:00:37、
  raw 地址、源 1/3，点“刷新状态”也没反应。
- 查代码确认：`update-rules` 只有跑完下载流程才写 `cloud_status.txt`；
  提前退出（锁被占、云端开关关了、无订阅源、建临时目录失败）时直接
  `exit 1`，不写状态。所以面板根本看不出这次为什么失败。
- 另一个叠加的坑：安装脚本 seed 不覆盖已有订阅源。1.0.7 只把包内默认
  改成 jsDelivr，老用户升级后设备里的 `rule_sources.txt` 还是 raw 地址，
  国内直连超时，更新一直失败——这就是 1.0.7/1.0.8 刷上去也没用的原因。
  用户后来在面板里手动改成 jsDelivr 并点了保存（文件已是 jsDelivr），
  更新仍失败且状态不更新，说明还卡在提前退出那一步（最可能是死锁：
  一次被杀掉的更新留下的锁永不清，之后每次都秒失败）。

## 改了什么
- `module/adblock.sh` `update-rules`：
  - 新增 `early_fail()`：任何提前退出都先写一份状态（含失败原因、
    当前拦截/放行条数），再退出。面板永远显示最新一次的结果。
  - 锁带持有者信息：拿锁成功后写 `$$ 时间戳` 进 `.cloud_update.lock/holder`；
    拿不到锁时检查持有者 pid 是否还活着、锁是否超过 10 分钟，满足其一
    就当死锁清掉再拿；否则才报 `update already running`（同样写状态）。
  - 面板 `updateRules()` 的失败提示直接显示原因（如 `update already
    running`），不再是笼统的“更新失败”。
- `module/customize.sh`：升级时自动把已有订阅源里的
  `raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/` 迁到
  `cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/`。
- 版本 1.0.9 / versionCode 10。拦截逻辑、守护进程未动。

## 验证（沙盒模拟，DATA 指到临时目录）
- 死锁（holder pid 已死）→ 清掉旧锁，正常下载，ok block=120837 allow=449。
- 活锁（holder pid 活着）→ `error: update already running`，且状态文件
  已写上这次的时间与原因。
- CLOUD_RULES=0 → `error: cloud disabled`，状态同样已写。
- 正常更新 jsDelivr 三源 → ok，3/3 成功。
- `sh -n` 三个脚本、`go test ./...`、面板 JS `node --check` 全过。
