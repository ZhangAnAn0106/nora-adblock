# 数据目录文件说明（/data/adb/nora_adblock/）

装完模块后，运行时产生的文件都在这里。只读不动手，需要改的只有“我的名单”两项；删错规则文件会在下次更新时重新下载，删错名单和配置就没了。

## 规则（云端更新下载来的，勿手动改）

- **blocklist.txt** — 黑名单，12.5 万条拦截域名，云端更新时从自建规则库下载合并来的。
- **whitelist.txt** — 白名单，放行的域名。
- **block_wildcard.txt** — 黑名单通配符（含 * 的规则，如 *toutiao* 这类）。
- **allow_wildcard.txt** — 白名单通配符。
- **rule_sources.txt** — 云端规则源地址，黑白名单各一个下载链接。
- **cloud_status.txt** — 上次云端更新的结果：时间、条数、每个源成功还是失败。

## 名单（她自己管的，卸载前要备份就拷这两个）

- **user_whitelist.txt** — 我的放行名单，自己加的放行域名。
- **user_blocklist.txt** — 我的拦截名单，自己加的拦截域名。

## 配置和状态

- **config** — 总开关和各项配置：拦截开关、DNS/SNI/QUIC 过滤、日志开关、云端自动更新、主题。
- **safety_whitelist.txt** — 安全白名单，18 个关键域名（支付、登录、系统服务），永远放行，防把自己拦死。
- **boxproxy.state** — BoxProxy 检测状态：装没装、豁免开没开。
- **root_manager** — 安装时检测到的 root 方案：kernelsu / magisk / apatch。

## 日志（面板“运行日志”看的就是 daemon.log）

- **daemon.log** — 运行日志，各 512KB，满了轮转成 .1。
- **daemon.log.1** — 上一份运行日志。
- **blocked.log** — 拦截明细，最近拦了谁。
- **blocked.log.1** — 上一份拦截明细。
- **blocked_stats** — 拦截计数：今天拦了多少、去重多少。

## 备份和临时（不用管）

- **blocklist.txt.bak / whitelist.txt.bak / block_wildcard.txt.bak / allow_wildcard.txt.bak** — 上次更新前的规则备份，更新成功时自动覆盖。
- **.cloud_tmp/** — 更新时的临时目录，更新完就删。
- **.cloud_update.lock/** — 更新锁，防止两个更新同时跑。
