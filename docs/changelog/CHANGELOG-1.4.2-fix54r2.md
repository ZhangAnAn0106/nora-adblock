# 1.4.2-fix54r2 审查修复版（versionCode 55）

守护二进制仍为 1.4.2-fix54（module.prop version 不变，改了守护拒绝启动），
面板 BUILD=1.4.2-fix54r2。本版按 fix54 代码审查报告逐条修复，编号对应报告。

## P0

1. **总开关关掉后打开面板自动复活 — 已修**：ensure/ensure_all/start_daemon
   入口查 ENABLED=0 直接返回；ensure_all 不再调会写 ENABLED=1 的 start；
   service 看护/watchdog/tick/cloud 全部受 ENABLED 门；普通 restart 关时只停不拉。
2. **默认静默开 DoT/DoH — 已修**：种子 config 改 DOT_FILTER=0、DOH_FILTER=0、
   QUIC_MODE=1、IPBLK_MODE=1；set DOT_FILTER 1 前强制 dot-precheck、
   set DOH_FILTER 1 前强制 doh-check，失败拒绝保存；cfg_merge 不把缺失的
   DOT/DOH 补成 1；config-import 导入的 DOT/DOH=1 预检不过降为 0 并报告。
   注意：老用户 config 里已有的 DOT_FILTER=1 无法区分是 fix54 默认播种还是
   手动开启，安装时只在 config.merge.log 与安装界面提示，不擅自改。
3. **面板 iprev-diag 无限循环 — 已修**：只在档位 2 拉、60 秒节流、回包防重入。
4. **update-rules-bg 注入 — 已修**：不再拼 sh -c 字符串，参数白名单校验
   （--source 限 [A-Za-z0-9._-]+），前端线路名白名单+shq 转义。
5. **卸载/关档位清链不全 — 已修**：uninstall/stop/off 统一枚举全部自家链
   （NORA_ADBLOCK/_REJ、NORA_AD_IP/_t/_n、IP6*、443*、旧 QUIC_IP、自定义链名），
   按 iptables -S OUTPUT 逐条删跳转；卸载先杀看护/worker、清旁路 ip rule 与
   自己记录的路由表、按记录还原 sysctl；stop 所有路径清链验链。
6. **config-import 零校验 — 已修**：解压前 tar 条目白名单（仅 5 个普通文件，
   拒 ../、绝对路径、链接条目、重复条目）；config 只接受已知键+值域，
   名单走 validate_list/doh 校验，任一失败整单中止不覆盖，落盘备份可回滚。

## P1

7. **数据目录双份 — 已修**：运行时 DATA 统一 /data/adb/nora_adblock（守护写死处），
   模块目录只放代码与 data/ 种子；删软链自愈，改一次性迁移（旧模块目录运行时
   文件搬到 DATA，不覆盖已有、不删未搬文件）；customize 播种到 DATA，升级不丢。
8. **档位双键打架 — 已修**：IPBLK_MODE 单一事实来源（0 关/1 拒绝，默认/
   2 解析 Initial+IP 拦截），QUIC_MODE/QUIC_FILTER/IPBLOCK_ENABLE 为派生同步写；
   set QUIC_MODE 与 set IPBLK_MODE 等价；面板下拉改调 set IPBLK_MODE，文案对齐；
   IPBLOCK_* 键逐个标注读者（builder 读的保留）。
9. **service.sh $BIN 未赋值 — 已修**。
10. **看护双开 — 已修**：service 单例锁（DATA/.service.lock，owner+cmdline 校验），
    post-fs-data 查锁判重。
11. **IP 层周期刷新无人调用 — 已修**：service 每 60 秒节流调 iprev-tick、
    开机调 iprev-boot（均受 ENABLED 门）；quic_guard 档位 2 且 IP 层生效时
    不再恒 REJECT 全部 UDP 443。
12. **amd64 二进制旧 — 未修（缓解）**：fix54 守护源码不在手边，旧源码 1.3.9
    重编等于降级，故未重编。bin/nora-adblockd-amd64 仍为 1.4.1、无
    nora-ipblock-amd64；customize 安装时明确警告，README 如实标注
    x86_64 IP 层不可用+版本不一致。arm64 不受影响。
13. **前端假成功 — 已修**：统一查 errno/stdout 前缀，updateRules 成功只认
    result/status=ok 行；名单保存 begin/每块/最后一块验 ok 才 commit；
    读取失败保留编辑框原内容；开关失败回滚 UI。
14. **两个 ReferenceError — 已修**：BUILD 跨 IIFE 共享、iprev-refresh 的 N 本地定义。
15. **锁抢锁竞态 — 已修**：cfg/云端/restart/list/tick/doh/refresh/ecom/service
    锁全部 token+owner 校验，解锁不清别人的锁；云端锁 stale 900s+心跳，
    service 不强删活锁；cfg_merge 进 cfg_lock。
16. **update-rules 非事务 — 已修**：四文件 staging 校验后统一 mv、失败 .bak
    全量回滚；curl 限 https 重定向；通配符约束拒 *com* 类封全网规则；
    wild/allow 条数护栏；选源查 HTTP 状态、备路基于主源派生。
    **规则签名未修**：需上游规则仓配合签名，状态里明说 rules_signature=unsigned；
    wget 无重定向协议限制能力，已明说+大小兜底（fetch_note 记录）。
17. **start_daemon 先轮转日志/假 ok — 已修**：判活前置、成功只认归属校验、
    shield 前验 pid 归属。
18. **旁路路由表无条件 flush — 已修**：只 flush 自己落盘记录的表并核对
    fwmark 指向；worker trap 拆旁路清 pidfile（SIGKILL 时靠 off/boot 兜底）。
19. **restore 注入/probe 写操作 — 已修**：IP 严格正则过滤、链名限字符集、
    apply 前强制 net_filter；backend 探测结果缓存，status/diag 只读不插链。

## P2

- REQUIRE_EXACT_SYNC 读 config、CLOUD_INTERVAL_HOURS 键名、status-fast
  counts.env 键名、top 传参、get-observe 与面板统一聚合格式（前端兼容旧格式）、
  appeal/top-apps 5 列、domain-check 后缀匹配+提示命令、panel-timing return、
  save-sources 接受 mirror 行、diag-export 默认排除连接/观测日志+随机文件名、
  cfg_get 剥 \r/重复键末行/空值语义、固定 tmp 名加 $$、allow/temp-allow 锁与换行、
  ipblk.sh 缺失不报 rc127：**已修**。
- customize seed 恒假/chmod 名单补全/rule_sources 只改主源行/update-binary
  透传退出码/migrate 不删未迁移文件+锁过期：**已修**。webui.apk 分支保留代码、
  文案如实（包内无 apk，Magisk 需手动装 KSU WebUI）。
- ecom-guard 锁/临时名/备份轮换/KEEP 误删裸子域/退出码、daemon-run 退出码透传
  与信号转发、action.sh 包名精确匹配：**已修**。
- 包内权限：脚本与二进制 0755、其余 0644（打包时设定并校验）。
- README/默认表/功能表/配置路径同步纠正；删面板死代码（趋势/排行/DoH 观察
  渲染层等，数据解析层保留），README 功能表同步删除。
- cfg_keys 把注释行也计入的问题顺手修（只数 KEY= 行，种子 52 键）。

## 未验

真机 iptables/mksh/toybox 行为未验（沙箱无 iptables）：关总开关/卸载后
iptables -S OUTPUT 应无 NORA_* 跳转、档位 2 建链、BoxProxy 共存、开机
service 单例与 tick，均需真机过一轮。
