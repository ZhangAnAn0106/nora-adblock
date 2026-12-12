# 广告拦截 1.3.6 更新日志

> 实测（本沙箱，2026-12-06）：`go vet` 过；`go test ./...` 116 通过 / 0 失败 / 0 跳过（114 基线 + 新增 TestTempAllowExpirySameSecondMtime、TestExemptUIDSetRootAlwaysExempt；本沙箱规则库文件齐全，TestParseRulesFileGoEquivalence 通过——作者沙箱因缺 ../../ad-dns-rules-clean/blacklist.txt 会是 115 通过 / 1 跳过，跳过项即该测试，不是失败）；`go test -race` 全绿；`-tags nocloud` 下 TestNoCloudRemnants 仍按预期失败（守卫在）；amd64 `--version` 输出 1.3.6；全部脚本 `sh -n` 过；面板脚本 `node --check` 过；模拟安装新版 rc=0 且 Permission denied 计数 0、旧版复现计数 1、架构不符/版本不符/截断/Exec format error 四例均 abort、noexec 挂载走静态兜底后 rc=0。NFQUEUE 队列 / 853 / connmark 本轮沙箱无 target，列为真机项，未冒充实测。

## P0：安装权限——chmod 提前到一切 exec 之前（真机 1.3.4 刷写失败的更准根因）

- 现象：1.3.4 刷写失败 "Error code: 1"，abort 文 "二进制 --version 输出异常："。
- 根因：ZIP 条目无执行位（1.3.5 包实测：脚本存 0660、二进制 0770；解压器在真机上是否保留模式未知），旧 customize.sh 在 chmod（旧第 248 行）之前就直接 exec 二进制（旧第 33 行），顺序反了，必然 Permission denied。21:04 的静态兜底让 1.3.4 装上了，那是治标。
- 修法：customize.sh 开头先 chmod 755（二进制 + customize/adblock/service/uninstall/post-fs-data/action 共 6 个脚本）并 restorecon（有才执行），再做 ELF 静态校验（e_machine 183、EI_CLASS 2、大小 ≥1000000、parse-rules），然后执行 --version 到临时文件（不用管道取 _rc；_bv_dir=${TMPDIR:-/data/local/tmp}，mkdir 失败回落 $MODPATH），版本一致才继续；权限类错误（文案含 Permission/denied/permitted）restorecon + chmod 重试一次，仍失败才静态兜底（grep -a -F 版本号）并明确 ui_print 告知；格式/截断/版本不符/Exec format error 一律 abort。旧 :248 的重复 chmod 已删。
- 本轮另修一处（沙箱 noexec 实测发现，方案原文的 `[ ! -x ]` 检查在 noexec 挂载上会误判：chmod 成功后 mode 是 rwx，但 access(X_OK) 仍失败，导致没走到静态兜底就 abort，且报错"chmod 755 失败"与 ls 结果自相矛盾）：改成只看 ls 的 mode 位，有 x 就继续走 exec，执行失败再由权限类重试/静态兜底接手；只有 mode 里真的没有 x 才 abort。
- 同类调用：adblock.sh 新增 ensure_bin_exec()（binary_version、stop_daemon、start_daemon 首行、parse-rules 四处调用）；service.sh（--status 前）、uninstall.sh（--stop 前）直接 exec 前补 chmod；action.sh 的 APK 临时目录先 mkdir -p；post-fs-data.sh 无直接 exec，不改。
- 打包：新增 tools/package-module.sh（打包前统一 755，打包后 zipinfo 自检，任何 0664 立即失败）；交付构建脚本 ~/workspace/build-nora-adblock-zips.py 同步改成打包前 chmod 755、打包后校验包内存储 mode 为 0755。1.3.6 包内二进制与 6 个入口脚本均为 -rwxr-xr-x。

## P1：Go 两处

- list.go reloadTempAllow()：删掉 mtime 早退，改为每次重读 temp_allow.tsv 并在同一遍里清过期条目（过期按时间判，不按 mtime）；tempAllowMod 字段已删（全树无其他引用）。同秒改写未来→过期时间的场景不再漏。新增确定性回归测试 TestTempAllowExpirySameSecondMtime（os.Chtimes 强制相同 mtime）。
- config.go exemptUIDSet()：集合恒含 0（root 硬豁免），跳过负数 uid；PROXY_UIDS 为空/含负数不再移除 root 豁免。新增 TestExemptUIDSetRootAlwaysExempt。

## P1：面板恢复原始 header，强制重启进状态卡

- 删除 1.3.4 F3 标题栏强制重启按钮：#btnHeadForce CSS 块、.needs-attention、spin、@media 里按钮尺寸与 header h1 26px 规则全部删除；header 恢复原始 4 行 CSS（padding/h1/p/.head-main）；header 里按钮删除。
- 状态卡原 .btnrow 加同款 <button id="btnForceRestart">强制重启</button>（不新增 CSS）；JS 按新入口全改：setRestartBusy(busy, force)、runRestart/runForceRestart（调用点带第二个参数）、删除 loadStatus 里的 needs-attention 整段、绑定与 setControlsEnabled 列表改 btnForceRestart、守护详情提示改"点下方「强制重启」"。forceOverlay 保留。
- 验收：grep btnHeadForce|needs-attention|40px|38px|inset 0 0 0 1.5px 为空；本沙箱无 Chromium，未跑像素对比，改用静态检查 + 宽度算术验算：320px 下内容宽 280px，副标题估算约 262px 单行，两个按钮合计约 170px 不换行；320/360/393/412 均单行。真机 WebView 字体以实测为准。

## P1：三方版本比对改 pidfile 为主

- status 的 running_version 改 running_version()（pidfile 第三字段 + exe 校验），并新增 running_version_log=$(latest_started_version)；self-check 输出 version_running=${_rv:-} + version_log=${_run:-}；面板 warns 用 rv 为主、rl 兜底（rv 空 + rl 旧也告警）。
- 注意：1.3.5 的 restart_verify 日志轮询保留（那是守护就绪检查），status 显示改 pidfile 为主，两者不冲突。

## P2：其余

- cfg_lock 空 holder 窗口：mkdir 成功到 holder 写入之间不再立刻删锁，连续 5 次（约 0.5s）仍为空才按死锁清掉。
- fetch_url：`-` 开头的 URL 直接 return 1（不被 curl 当选项）。
- service.sh：删 last_dpid 死代码（grep 无残留）。
- 文档：CHANGELOG-1.3.4.md:11 的 320 描述改成"320px 下副标题保持单行；强制重启入口改到状态卡 .btnrow"；CHANGELOG-1.3.5.md:3 的测试数按本沙箱/作者沙箱的环境差异如实表述。

## 只能真机验证的项

1. arm64 执行/SELinux：`ls -lZ` 应为 -rwxr-xr-x；`--version` 输出 1.3.6；无 avc denied 指向该文件。
2. 强制重启入口：面板点状态卡"强制重启"，确认弹层；或命令行 force-restart；判据 ok=1、running_version=1.3.6、旧 pid 消失、当前连接断 3–8 秒后恢复。
3. NFQUEUE/853/connmark：443/853 队列计数增长；DNS 53 命中；connmark allow 命中后不再进队列；queue_dropped/user_dropped 不持续增长。
4. WebUI 真机：320/360/393/412 检查副标题单行、按钮不压标题、卡片按钮行不溢出；确认无 btnHeadForce、无红点/描边；确认层和取消均正常。
