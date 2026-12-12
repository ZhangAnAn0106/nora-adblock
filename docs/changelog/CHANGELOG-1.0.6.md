# nora-adblock v1.0.6 改动说明（本地实现，未提交、未推送）

## 一句话

内置规则全部改成云端：110,390 条 anti-AD 离线快照已从仓库删掉，`blocklist.txt` /
`whitelist.txt` 改为空占位，首次安装需联网拉一次规则才能生效；拉不到、更新失败时
不拦截也不误杀。

## 与上一版简报的不同点（本次用户追加决定覆盖的部分）

上一版简报是“cloud_blocklist.txt / cloud_whitelist.txt 独立一层”：云端名单单独存，
daemon 加两个新名单、优先级变成 6 级。**这次全部推翻，改成下面这套：**

| 方面 | 上一版简报 | 本次最终设计 |
|---|---|---|
| 内置快照 | 保留 110k anti-AD 快照作内置层 | **删掉**，仓库只剩空占位（4~5 行注释） |
| 云端写到哪 | `cloud_blocklist.txt` / `cloud_whitelist.txt` | **直接写 `blocklist.txt` / `whitelist.txt`** |
| daemon 名单 | 加 2 个新名单文件、改优先级 | **不加文件、不改 4 级 ladder**，只加 safety 白名单 |
| 优先级 | user_white > cloud_white > white > user_block > cloud_block > block | **user_whitelist > safety_whitelist > whitelist > user_blocklist > blocklist** |
| 默认源 | 2 个（自建黑、白）+ anti-AD 注释掉 | **3 个全启用**：自建黑、自建白、anti-AD 全量 |
| 安全兜底 | 无（靠内置保险白名单） | **新增本地 `safety_whitelist.txt`**（18 个关键域，不断网也不误杀） |
| 更新阈值 | block 源 <100 / allow 源 <10 按源判 | **合并后 block <1000 / allow <10 即整体失败** |
| 清空 | 删 cloud_*.txt | **把 blocklist/whitelist 写回空占位**（不删文件） |
| 安装覆盖 | 未定 | **只播种、升级绝不覆盖已下载的名单** |

## 默认订阅源（`module/data/rule_sources.txt`，只认 https）

```
block https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/blacklist.txt
allow https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/whitelist.txt
block https://anti-ad.net/domains.txt
```

实测（2026-12-03）：自建黑 13,316 条有效、自建白 448 条、anti-AD 108,148 条，
合并去重后拦截 **120,838** 条、放行 **448** 条。

## 优先级（高 → 低）

我的放行 `user_whitelist.txt` > 安全白名单 `safety_whitelist.txt`（本地保险丝，
微信/支付宝/一加·OPPO 系统服务/时间同步/和平精英登录对局，18 个，不从云端拉）
> 云端放行 `whitelist.txt` > 我的拦截 `user_blocklist.txt` > 云端拦截 `blocklist.txt`。

## 自动更新

- 配置键：`CLOUD_RULES=1`（总开关，只停拉取，已下载的规则继续生效）、
  `CLOUD_AUTO=1`、`CLOUD_INTERVAL_HOURS=24`。
- service.sh 每小时检查一次：规则为空（<100 条）时开机后尽快后台补拉一次；
  距上次成功更新超过间隔时再拉一次。后台跑，失败不刷屏、不影响拦截。
- 面板「工具」页新增「云端规则」卡片：开关、自动更新、订阅源编辑、立即更新、
  刷新状态、清空；控制页状态区新增「云端规则」一行（拦截/放行条数 + 上次更新时间）。

## 失败保护（都实测过）

- 任一源下载失败、合并后拦截 <1000 或放行 <10 → 整体失败，旧名单原样保留，
  状态文件记 fail 与原因，daemon.log 记一行。
- 写之前先备份 `blocklist.txt.bak` / `whitelist.txt.bak`，成功才原子替换；
  daemon 按 mtime 热重载，约 15 秒内生效。
- `CLOUD_RULES=0` 时 update-rules 直接拒绝；http 源一律拒绝；save-sources
  只接受 `block|allow https://…` 行；并发更新有文件锁。
- 清空 = 写回空占位（不断网、不误杀），不是删文件。

## 升级注意

- 从 1.0.5 升级：`$DATA/blocklist.txt` 里的旧 110k 快照**不会被覆盖**，继续生效，
  直到第一次云端更新成功才替换。`rule_sources.txt`、云端状态、备份、用户名单
  一律保留。
- 全新安装：规则是空的，**必须联网拉一次**（开机自动拉，或面板点立即更新），
  否则不拦截任何域名（但能上网、不误杀）。

## 测试结果（本地，2026-12-03）

- `go test ./...`、`go vet ./...` 全过（含新 `daemon/cloud_test.go`，
  删掉了禁止云端的 `no_cloud_test.go`）；`sh -n` 三个脚本全过；面板 JS 语法过。
- `update-rules` 实网端到端：3 源全 ok，`ok block=120838 allow=448`，约 3 秒；
  坏源 / 极小源 / `CLOUD_RULES=0` / 并发锁 / save-sources 非法输入 / 清空后重拉
  全部按预期失败并保留旧文件；daemon 用真实下载名单加载验证：
  Counts (120838, 448, 18)，doubleclick 拦、微信/支付宝/和平精英登录不拦。
- 交叉编译：`CGO_ENABLED=0 GOOS=linux GOARCH=arm64`，`nora-adblockd` 3.4M，
  ELF 64-bit ARM aarch64 静态链接，内含版本号 1.0.6。
- 打包：`~/workspace/广告拦截-1.0.6.zip`（2.0M，23 个文件，zip 根就是 module/ 内容，
  含二进制、脚本、面板、空占位、safety 白名单、订阅源；无 daemon 源码、无 .git）。

## 待用户确认 / 未决问题

1. **她自建黑名单里有一条 `||example.com^`**（ad-dns-rules/blacklist.txt 第 6403 行），
   合并后 example.com 及子域会被拦截。可能是她随手写的测试规则，建议检查要不要删掉
   ——本次没动她的规则仓库，只在这里提醒。
2. arm64 二进制在 x86 沙盒里跑不起来（Exec format error 是预期的），只验了
   `file` 与版本号；真机首测仍需她刷入后做：面板立即更新 → 看拦截 10 万+ 条 →
   浏览器/BoxProxy/和平精英进局验证。
3. Go 1.23 是现装在 `/tmp/gotool` 的临时工具链（沙盒重启会丢），以后重编需重装 Go
   或固定一个持久路径。
4. `gofmt -l` 仍报 `list_test.go` / `parse_test.go` 格式问题，是 1.0.5 就有的，
   本次没动它们。
5. 未 git commit、未 push，等她确认后再说。
