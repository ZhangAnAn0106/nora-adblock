# 广告拦截（自研 NFQUEUE）

独立模块，平板与手机通用（arm64），KernelSU / APatch / Magisk 均可安装。
与市面同类（如 YH-Hosts）的区别：**开源自研、无授权验证**，规则全部走云端更新：
只拉作者自建的 ad-dns-rules（拦截 + 放行），源固定写在 `rule_sources.txt` 里，
只认 https，不上传任何数据；守护进程本身不联网，下载只由 `adblock.sh update-rules` 做。
且专门与 **BoxProxy 透明代理**做共存适配（见下节）。

## 版本记录

- **1.1.0**：自 1.0.5 后的公开版，汇总 1.0.6–1.0.16 的全部改动。规则
  全部走云端（只拉自建 ad-dns-rules，anti-AD 已并入自建库，拦截约
  12 万条），支持通配符拦截；云端更新改走守护进程的 Go 解析器（12 万
  条几十毫秒）+ 双源并行预取；面板按 KernelSU / BoxProxy 原生布局
  重排（绿运行 hero、三列大数字、开关图标、灰 pill 底栏）+ 主题设置
  （跟随管理器 / 浅色 / 深色、Monet、液态玻璃、模糊）；工具页新增
  「清理 DNS 缓存」（改规则 / 加白后点一下立即生效）；更新状态只显
  示文件名，不再把整条 URL 断成六七行。修了云端更新假死、主题开关
  点了没反应等 bug；液态玻璃效果未动。另：抖音内容 CDN（图片 / 视频 /
  API）已放行，刷抖音不再一直模糊加载。
- **1.0.16**：修 1.0.15 留下的一个 bug——主题三个开关（Monet / 液态
  玻璃 / 模糊）点上去没反应。根因：1.0.15 改「上次更新」那格时，
  删掉了 `cr` / `cw` / `wildTxt0` 三个变量的定义，却留了一行旧的
  赋值还在用它们，`loadStatus` 跑到那行就抛错退出，后面的云端开
  关、日志开关、主题同步、`applyTheme` 全都没跑到：三个开关永远显
  示关、主题模式按钮也不高亮，点了开关只保存、不生效。修法：删掉
  那行残留赋值。现在开关正常：开是蓝、关是灰，主题模式「跟随管理
  器」正常高亮，点 Monet / 模糊会立刻换色、换底栏。只改面板，
  守护进程与 1.0.15 完全一致。
- **1.0.15**：解析提速 + 面板按 KernelSU / BoxProxy 原生布局重排。
  解析：云端更新改走守护进程的 Go 解析器（`nora-adblockd parse-rules`，
  与 awk 输出逐行等价、单元测试对真实规则文件比对过），12 万条解析
  从 toybox awk 的几秒降到几十毫秒；两源主路并行预取；合并时 Go 已
  去重、省掉 4 次 sort -u；状态文件直接用已算好的计数、不再 grep
  重扫。整轮更新仍以 2.7MB 下载为主（约 2 秒，网速决定）。二进制不在
  或太旧时自动回落 awk，行为与旧版一致。面板：状态卡改成绿运行 hero
  （运行时整卡绿底 + 大字「运行中」+ 右侧大勾圆圈，停用时灰底），
  其余数字改三列大数字（拦截规则 / 放行规则 / 通配符），「云端规则」
  一格改成「上次更新」只显示时间；开关行加图标（总开关 / DNS / SNI /
  QUIC / 主题 / 日志 / 云端各配线性图标）；标题 24→28px；底栏激活态
  改灰 pill + 蓝字蓝标（对照管理器底栏），不再是整块蓝底；液态玻璃
  折射、磨砂与位移图逻辑一字未动。
- **1.0.14**：面板 UI 优化（只改面板，拦截逻辑与守护进程不动）。
  状态区改成大数字：今日拦截总数放大显示，域名数放副标题行，运行
  状态变绿 pill 贴在右侧；其余 6 项收进紧凑两列，BoxProxy 一格改成
  「已豁免 · uid 0」一行显示。整体收紧：标题 26→24px、卡片圆角
  22→20px、按钮与开关行距收窄。底栏页签变小：宽 720→520px、上边距
  28→48px、内边距 10/16→6/8px、字 15→14px；液态玻璃折射、磨砂与
  位移图逻辑一字未动。副标题缩短成一行。
- **1.0.13**：通配符拦截。云端更新现在会把带 `*` 的规则单独解析
  成 `block_wildcard.txt` / `allow_wildcard.txt`，守护进程用 glob 匹
  配执行（裸 `*xxx*` 是子串匹配，`||*域名^` 是子域通配），以前这类
  规则是直接丢弃的。自建库已并入 Kuner 全部通配符（拦截 37 条新增、
  放行 1 条正则，另 25+8 条早已在库里）；更新后拦截 120801 条 +
  通配符 127 条，放行 449 条 + 通配符 8 条。白名单（含通配符放行）
  优先于拦截通配符，i.snssdk.com 这类标了别拦的域不受影响。面板
  云端规则区显示通配符条数。
- **1.0.12**：安装界面精简。播种与补行静默进行，不再逐条打印「保留已有
  …」「已补上 …」；只留注意事项与检测：安装完成（重启后生效）、首次安装
  需联网拉一次规则、BoxProxy 检测结果。订阅源迁移（raw→jsDelivr、
  移除 anti-AD）只在真的改动时才打印一行。
- **1.0.11**：订阅源输入框取消 + 拦截规则只留自建。源已固定为自建
  ad-dns-rules（拦截 + 放行，走 jsDelivr），anti-AD 已移除，面板不再显示
  订阅源文本框与「保存订阅源」按钮；规则缺了改云端仓库（ad-dns-rules），
  点「立即更新」重新拉取。立即更新 / 刷新状态 / 清空云端规则 / 更新状态
  都在。后端 `get-sources` / `save-sources` 命令还留着（以备手动改源），
  面板不再调它们。升级时自动把已有订阅源里的 anti-AD 行删掉。
- **1.0.10**：面板加主题设置（工具页顶部）；最近拦截默认只留 5 条，多了可
  收起；云端更新解析提速。
  - 主题：主题模式（跟随管理器 / 浅色 / 深色）+ Monet 颜色 + 液态玻璃 +
    模糊效果四个开关，都是面板自带的，只影响外观、不碰拦截。跟随管理器时
    用管理器下发的颜色；强制浅色/深色与 Monet 关时用 Miuix 0.9.4 固定色
    板。悬浮底栏就是面板下面那个页签栏，已经有了，不用加；导航栏角标、
    返回手势、界面缩放、模块描述行数是管理器本身的功能，模块面板加不了。
  - 最近拦截：默认只显示 5 条，「展开更多」每批加 5 条，展开后出现
    「收起，只留 5 条」。
  - 解析提速：`update-rules` 的规则解析从 7 道工序（sed→grep→sed→awk→
    tr→sed→grep→sort）改成单遍 awk，去重只在合并时做一次；每轮更新
    的 sort 从 5 次减到 2 次。沙盒实测整轮更新 3.3 秒 → 2.8 秒，手机
    上进程创建开销大，提速会更明显。输出与旧版在三份真实规则上逐行
    比对过，完全一致，合并总数不变（拦截 120837、放行 449）。
- **1.0.9**：修云端更新“假死”：任何失败都写状态，面板不再停在旧记录上。
  1.0.6–1.0.8 有两个叠加的坑：① 安装脚本 seed 不覆盖已有订阅源，老用户升级
  后订阅源还是 raw 地址，国内直连超时，更新一直失败（1.0.7 的 jsDelivr 只
  进了包内默认）；② 更新提前退出（死锁、云端开关关了、无订阅源）时不写
  `cloud_status.txt`，面板永远显示 20:00 那条旧记录，点刷新也没反应，根本
  看不出这次为什么失败。改动：升级时自动把已有订阅源里的 raw 地址迁到
  jsDelivr；锁里记持有者 pid 与时间，pid 已死或锁超过 10 分钟就当死锁清掉
  再拿；所有提前退出都写状态，面板失败提示直接显示原因（如 `update
  already running`）。只改更新流程与面板提示，拦截逻辑未动。
- **1.0.8**：面板主题改成真正的 Miuix，功能未动。颜色全跟管理器下发的
  `/internal/colors.css` 走（Miuix 模式即 Miuix colorScheme，回退值取 Miuix 0.9.4
  默认色板）；删掉自己用 `prefers-color-scheme` 切整套深色回退的做法，浅/深跟
  管理器走；布局对齐调度器 0.4.21：卡片 22px 圆角 + 柔和阴影、分组标题 13px/600、
  状态区去灰底 tile、开关改 54×36、按钮 min-height 52px、警告条与输入框改 Miuix
  配色。**液态玻璃底栏按用户要求保留不动**（折射滤镜、SVG、JS 全在）；另补引
  `/internal/insets.css` 供底栏安全区用。
- **1.0.7**：云端源改走 jsDelivr + raw 备路。1.0.6 真机更新失败：anti-AD 能通，
  自建两条 raw.githubusercontent.com 都是 0 条失败（`merged allow rules too few
  (0 < 10)`），国内直连 GitHub raw 经常超时。改动：自建黑、白名单主路改走
  `cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/...`（GitHub 官方 CDN 镜像，
  国内直连快）；主路下载失败或解析出 0 条时，`update-rules` 自动把地址换算成
  raw 再试一次，双路都挂才判该源失败，`cloud_status.txt` 每源分主备记
  `src_N_via=primary|fallback`，面板失败时显示「成功（备路）」。前提：`cdn.jsdelivr.net`
  在自建黑名单里，需先在自建白名单放行 `@@||cdn.jsdelivr.net^` 并在小米 8 AGH 里
  刷新白名单订阅，否则平板 DNS 仍会拦 jsDelivr；jsDelivr 有缓存延迟，刚推上
  GitHub 的改动几分钟后才刷新到新版，属正常。anti-AD 源不动、无备路。
- **1.0.6**：内置规则全部改成云端。110,390 条 anti-AD 离线快照已从仓库移除，
  `blocklist.txt` / `whitelist.txt` 改为空占位（0 条），首次安装需联网拉一次
  规则才能生效（开机自动更新，或面板「云端规则」→ 立即更新）；断网 / 更新失败
  时不拦截也不误杀（空名单 + queue-bypass + 本地安全白名单保险丝）。默认订阅
  源 3 个：自建 ad-dns-rules 黑名单、白名单各一，anti-AD 全量其一，只认 https；
  多源合并去重后原子写入，合并后拦截 <1000 条或放行 <10 条即整体失败、旧名单
  原样保留，写前先备份 `.bak`。新增本地 `safety_whitelist.txt` 保险丝（仅支付 /
  系统服务 / 时间同步 / 和平精英登录对局关键域，约 18 个），优先级排在我的放行
  之后、云端放行之前。面板新增「云端规则」卡片（开关、自动更新、订阅源编辑、
  立即更新、清空）；`CLOUD_RULES` / `CLOUD_AUTO` / `CLOUD_INTERVAL_HOURS`（默认 24
  小时）三个配置键；安装 / 升级只播种、绝不覆盖已下载的名单。守护进程本身仍不
  联网，名单仍按 mtime 热重载，优先级改为我的放行 > 安全白名单 > 云端放行 >
  我的拦截 > 云端拦截。
- **1.0.5**：公开版。功能基线与 1.1.2 一致（总开关关不掉修复、开关热生效、
  connmark 内核直判、QUIC 拦截、Miuix 两页面板 + 液态玻璃折射底栏、最近拦截
  分批渲染、内置名单 110,390 条），并包含 1.1.2 的 NFQUEUE 接收错误刷屏修复
  （queueerr.go：致命错误退出 + 错误日志限频）。与基线的功能差异只有一处：
  **公开版去掉域名抓取**——面板无抓取卡片、守护进程无相应代码、种子配置无
  CAPTURE 键；从带抓取的版本刷入时，安装脚本会清掉数据目录里的 capture_stats
  残留文件，并从已有 config 中删除 CAPTURE 一行（用户名单与其它配置不动）。
  另含三处小修复：面板清空名单后可正常保存（此前空名单会被误判为解码失败）；
  解析出的域名在写入统计文件前做合法性校验，防止构造报文往统计文件注入假行；
  规则生成跳过值为 0 的代理 mark（「0/0」会匹配全部数据包、整体放行）。
- **1.0.4**：「最近拦截」能看出哪个是新拦的。计数文件 `blocked_stats` 的域名行
  增加第三列——最近一次拦截的 unix 时间戳（格式 `域名 次数 时间戳`），随计数
  一起按原 flush 节奏落盘、跨重启保留，跨天与计数一同清零；旧格式（两列、无
  时间）文件可正常读入，时间按 0 处理、当天计数不丢，首次 flush 后自动升级为
  新格式。文件内域名行按最近拦截时间倒序写入；面板「最近拦截」再按时间倒序
  渲染（同时间按次数倒序），每行显示相对时间：60 秒内「刚刚」、1 小时内
  「N 分钟前」、6 小时内「N 小时前」、今天更早显示 HH:MM、无时间显示「—」，
  次数保留。`adblock.sh recent` 输出同步带时间列。
- **1.0.3**：BoxProxy 豁免改为按需启用。安装时（customize.sh）多路检测
  `com.boxproxy.box`（pm 查询 / packages.list / /data/data 目录），结果写入运行状态
  `/data/adb/nora_adblock/boxproxy.state`（present/absent + 检测时间，不进用户配置）；
  守护进程每次启动复查一次、运行中每 15 秒跟随，装/卸 BoxProxy 与安装时结果不一致时
  记一条运行日志并自动重下发规则，无需重刷模块。未检测到 BoxProxy 时：链里不下发
  三条 fwmark 豁免与 BoxProxy 应用 uid 豁免，守护进程内的 mark/uid 二次跳过同步关闭；
  回环与 uid 0（root）两条通用安全豁免保留不动。检测到时行为与 1.0.2 完全一致。
  面板状态卡跟随显示「BoxProxy 已豁免（uid X）」/「未安装 BoxProxy，代理豁免未启用」，
  status 新增 `boxproxy=present|absent` 与 `exemptions=on|off` 字段。
- **1.0.2**：新增运行日志与计数分离。守护进程运行日志 `daemon.log`（启动/停止、名单
  加载与热重载条数、队列挂载、BoxProxy uid 解析与豁免、异常）带时间戳写入，面板新增
  「运行日志」区（开关 + 最近日志 + 文件大小）；配置新增 `LOGGING` 开关，只管
  `daemon.log` 与明细日志 `blocked.log` 写不写。拦截计数独立存入计数文件
  `blocked_stats`（持久化、跨重启保留当日数据），面板「今日拦截 / 最近拦截」改读它，
  与日志开关彻底脱钩。全部数据文件硬封顶：两类日志单个 512 KiB、轮转只留 1 个备份
  （总计约 2 MiB）；计数只留当天、域名封顶 500 条（超限淘汰次数最少的）。
  module.prop 作者改为桉桉。
- **1.0.1**：面板桥接修复——移植调度面板的探测桥。旧版在页面首跑瞬间只查一次
  `window.ksu`，KernelSU 的桥注入稍晚一步就被误判“没有 ksu 桥”、状态全是占位假值、
  按钮不可用。新版启动先轮询等桥注入（间隔递增，总计约 3 秒），再用只读命令实测
  exec 形态（3 参数优先、失败回退 2 参数）并缓存，`moduleInfo()` 定位模块目录；
  黄条只在桥始终没出现时才显示。守护进程、名单、规则均不变。
- **1.0.0**：首版（NFQUEUE 双层过滤 + BoxProxy 共存豁免 + 名单四级优先级 + WebUI 面板）。

## 原理

守护进程 `nora-adblockd`（Go 纯静态编译，无 cgo）通过 NFQUEUE 收包，按域名分三层判定：

1. **DNS 拦截**：mangle OUTPUT 自建链 `NORA_ADBLOCK` 把 53 端口（UDP/TCP）的查询送队列 0，
   解析查询域名，命中名单直接 DROP，未命中放行。
2. **SNI / Host 拦截**：同一条 mangle 链把 443 / 8443 / 80 / 2053 / 2083 / 2087 / 2096
   的包送队列 1，解析 TLS ClientHello 的 SNI 或 HTTP Host 头，命中 DROP；ClientHello 被分片时
   按 TCP 序号重组再判（1.3.0 起不再有 connbytes“前 8 个包”上限；缺口、乱序、超长直接放行）。
   解析不出（非 TLS、ECH 等）一律放行，绝不因不确定误拦。已判定的流记 120 秒，后续包按结论直行。
3. **QUIC 与 DoH IP 兜底**：filter 表自建链 `NORA_ADBLOCK_REJ` 对 UDP/443（`QUIC_MODE=1`）
   和 `doh_nets.txt` 里的 TCP/443 CIDR 做 REJECT，内核回 ICMP 端口不可达，App 立即回落 TCP。
   853（DoT）在 `DOT_FILTER=1` 时同样进队列 1，按 `doh_hosts.txt` 判定，命中丢弃；
   它由自己的开关控制，与 `SNI_FILTER` 无关。

全部队列带 `--queue-bypass`：守护进程万一挂了，流量自动直通，**不断网**。
iptables 只动两条自建链 `NORA_ADBLOCK`（mangle）与 `NORA_ADBLOCK_REJ`（filter），
启停都负责清干净，不碰别人的链。

## 与 BoxProxy 共存

本模块可与 BoxProxy（包名 `com.boxproxy.box`）同时使用，互不干扰：

- 本模块只处理 `NORA_ADBLOCK`（mangle）与 `NORA_ADBLOCK_REJ`（filter），不碰其它软件的规则；
- 检测到 BoxProxy 已安装时，自动豁免其流量：代理核心（以 root 身份运行）的出站
  连接与 DNS、带代理标记的数据包、以及 BoxProxy 应用自身的流量都不进过滤队列，
  代理分流不受影响；
- **豁免按需启用（v1.0.3 起）**：安装时检测一次，守护进程启动与运行中持续复查；
  没装 BoxProxy 的设备上不下发任何代理豁免。回环与 uid 0 是通用安全豁免
  （防系统与 root 流量被误伤），始终保留；
- 普通 App 的流量先过本模块过滤、再进 BoxProxy 分流。豁免参数可在
  `/data/adb/nora_adblock/config` 里调整（`PROXY_UIDS` / `PROXY_PACKAGES` / `PROXY_MARKS`）。

## 名单与优先级

判定顺序（高 → 低）：

1. `user_whitelist.txt`（我的放行，WebUI 可编辑）
2. `safety_whitelist.txt`（本地安全白名单保险丝：微信/QQ 通信与支付、支付宝、
   一加/OPPO 系统服务、系统更新与时间同步、和平精英登录与对局关键域，约 18 个；
   不从云端拉取，断网也不误杀；这不是规则集，只是保险丝）
3. `whitelist.txt`（云端放行：自建 ad-dns-rules 白名单，由 update-rules 写入）
4. `user_blocklist.txt`（我的拦截，WebUI 可编辑）
5. `blocklist.txt`（云端拦截：只用自建 ad-dns-rules 黑名单，去重后约 1.3 万条，
   由 update-rules 写入）

- 云端来源（`rule_sources.txt`，默认 2 个，只认 https）：自建规则
  `https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt`
  （拦截）与 `.../whitelist.txt`（放行）。
  自建源主路走 jsDelivr（1.0.6 的 raw 直连在真机上超时），失败时自动换算成
  raw 再试一次；`cdn.jsdelivr.net` 需先在自建白名单放行并在 AGH 刷新订阅，
  否则平板 DNS 会拦它；jsDelivr 缓存延迟几分钟属正常。
  更新时逐源下载、解析 AdGuard 语法（`||域名^` / `@@||域名^` / 纯域名 / hosts 行，
  跳过 `!` / `#` 注释），合并去重后原子写入；合并后拦截 <1000 条或放行 <10 条即
  整体失败、旧名单原样保留；写前先备份 `blocklist.txt.bak` / `whitelist.txt.bak`。
  自动更新默认开（`CLOUD_AUTO=1`，每 24 小时一次；规则为空时开机后尽快补拉一次）。
  `CLOUD_RULES=0` 只停拉取，已下载的规则继续生效。
- 匹配方式为域名后缀匹配：写 `example.com` 即覆盖其全部子域。
- 所有名单文件都按 mtime 热重载，改完秒生效，不用重启；文件被删同样按空名单重载。
- **无授权验证、无联网回传。** 守护进程不发起任何下载、不上传任何数据；下载只由
  `adblock.sh update-rules` 按用户配置的 https 源拉取。用户名单（user_*.txt）与
  安全白名单单独存放，模块升级不覆盖；云端名单升级也不覆盖，只播种缺失的空占位。

## 运行日志与计数

- **运行日志** `daemon.log`：记录启动/停止、名单加载与热重载（各名单条数）、队列
  挂载/清除、BoxProxy uid 解析结果与豁免生效情况、错误与异常，带时间戳。
  面板「运行日志」区可看最近 200 行与当前文件大小，也可直接看文件。
- **明细日志** `blocked.log`：每次 flush 追加一批被拦域名计数，供事后查明细。
- **计数文件** `blocked_stats`：面板「今日拦截 / 最近拦截」的唯一数据源。按域名
  累计当天次数并记最近一次拦截时间（`域名 次数 unix时间戳`），持久化落盘、
  跨重启保留当日数据；跨天自动清零重计；域名条数封顶 500，超限淘汰次数最少的。
- **日志开关** `LOGGING`（配置或面板）：只管 `daemon.log` 与 `blocked.log` 写不写。
  关掉后拦截照常、计数照常累计，面板计数不受任何影响。
- **容量封顶**：`daemon.log`、`blocked.log` 单个上限 512 KiB，轮转只留 1 个备份，
  两类日志总占用约 2 MiB 封顶，不会越长越大。

## 使用说明：自己放行 / 拦截一个域名

- **放行（处理误杀）**：打开模块 WebUI →「最近拦截」里找到被误杀的域名 → 点「放行」，
  即自动写入放行名单并立即生效；也可以在「我的名单 → 放行名单」里手动加一行域名再保存。
- **拦截**：在「我的名单 → 拦截名单」里加一行域名（如 `ads.example.com`）保存即可，
  其全部子域一并拦截。
- 命令行党也可以直接编辑 `/data/adb/nora_adblock/user_whitelist.txt` /
  `user_blocklist.txt`，保存即生效。
- 查误杀：看面板「最近拦截」，或计数文件 `/data/adb/nora_adblock/blocked_stats`
  （当天按域名计数，只记域名和次数，不记任何流量内容）；明细在 `blocked.log`
  （受 `LOGGING` 开关管辖，单个 512 KiB 自动轮转）。

## v1 边界

- **QUIC（UDP 443）**：1.0.5 起默认丢弃 UDP 443 迫使 App 回落 TCP 再按域名拦
  （`QUIC_FILTER=0` 可关）；不做 QUIC 载荷解密解析。个别只走 QUIC、无 TCP 回落的
  服务可能受影响，关掉 QUIC 拦截即可恢复。
- SNI 只看连接首包里的 ClientHello；用了 ECH 的连接看不到域名，只能靠 DNS 层拦。
- 首次安装需联网拉一次规则才能生效；断网 / 更新失败时不拦截也不误杀（空名单 +
  queue-bypass + 安全白名单保险丝），不会断网。
- 云端更新只拉 `rule_sources.txt` 里的 https 源，http 一律拒绝；更新失败保留旧名单。
  自建源主路走 jsDelivr、备路走 raw（主路失败或解析出 0 条时自动换算重试）；
  刷 1.0.7 前须先在小米 8 AGH 里刷新白名单订阅（放行 `cdn.jsdelivr.net`），
  否则平板 DNS 会拦 jsDelivr；jsDelivr 缓存延迟几分钟属正常。
- 无授权验证、无联网回传：守护进程不发起任何下载，不上传任何数据。
- 游戏不做整 App 豁免：靠安全白名单保险丝（登录/对局关键域）+ 进局真机验证兜底。

## 真机首测清单

0. 装完先联网拉规则：进 WebUI「云端规则」点「立即更新」，等状态显示拦截 10 万+ 条、放行 400+ 条（开机后也会自动拉一次）。
1. 装完重启，先开浏览器随便打开几个网站：能正常上网（验证 queue-bypass 与规则无误伤）。
2. 再开 BoxProxy 启代理：节点连通、分流正常（验证豁免生效，代理没被过滤拖累）。
3. 最后开和平精英：能登录、能进局、打一局不掉线（验证白名单兜底）。
4. WebUI 看「今日拦截」有计数、「最近拦截」能点放行。

## 首发与版权

- 作者：**桉桉**。本仓库（github.com/ZhangAnAn0106/nora-adblock）为唯一首发渠道，提交记录即原创凭证。
- 本模块代码可自由使用、修改与分享，但须保留作者署名；禁止换名盗发，禁止商业转售。
- 云端拦截名单只用作者自建 ad-dns-rules；仓库内不再存放快照，规则由 update-rules 从云端拉取。
- 可直接刷入的安装包见本仓库 Releases 页（`nora-adblock-x.y.z.zip`）；仓库内不含编译好的守护进程二进制，
  自行编译：`cd daemon && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o ../module/nora-adblockd .`，
  然后把 module/ 目录按模块结构打包为 zip 即可刷入。

## 目录

- `daemon/`：Go 源码与单元测试（`go test ./...`：DNS/TLS/HTTP 解析、名单优先级、
  规则生成与豁免顺序）。
- `module/`：模块打包源（module.prop / customize.sh / service.sh / adblock.sh / webroot / data：空占位名单 + safety_whitelist.txt + rule_sources.txt）。

## 从源码构建

纯 Go，无 cgo。需要 **Go 1.23+**、`zip`、`zipinfo`。

```sh
git clone https://github.com/ZhangAnAn0106/nora-adblock.git
cd nora-adblock

# 一键：vet + 测试（含 -race）+ 双架构二进制 + 可刷入 zip
sh tools/build.sh

# 或者分步
make vet        # 静态检查
make test       # 单元测试（含竞态检测）
make build      # 只编译 module/bin/nora-adblockd-{arm64,amd64}
make package    # 打出 nora-adblock-<version>.zip
```

产物 `nora-adblock-<version>.zip` 直接可刷：Magisk / KernelSU / APatch → 从本地安装。
`customize.sh` 会按 `ro.product.abi` 选 `arm64` 或 `amd64` 二进制，并用 `e_machine`
（183 / 62）校验，随后删掉 `bin/` 省空间。

> 首次构建需要联网拉 Go 依赖（`daemon/go.mod` 里只有
> `github.com/florianl/go-nfqueue` 及其间接依赖）。离线环境可先在有网机器上
> `go mod download`，把 `GOPATH/pkg/mod` 带过来，或设置 `GOPROXY` 指向内网镜像。

## 目录结构

```
.
├── module/                  # 刷入包内容（zip 的根）
│   ├── module.prop          # Magisk 模块元信息（id / 版本 / 更新地址）
│   ├── customize.sh         # 安装脚本：按 ABI 选二进制、校验 e_machine
│   ├── post-fs-data.sh      # 开机早期：建链、装规则
│   ├── service.sh           # 常驻：守护进程看护与自愈
│   ├── adblock.sh           # 命令行入口（status / set / start / stop / 自检 …）
│   ├── action.sh            # 管理器里点「操作」执行
│   ├── uninstall.sh         # 卸载清理
│   ├── data/                # 默认规则与配置模板
│   ├── webroot/index.html   # WebUI 面板（液态玻璃 / 三页：控制·功能·设置）
│   ├── bin/                 # 构建产物（.gitignore，不入库）
│   └── META-INF/            # 刷机脚本头
├── daemon/                  # Go 守护进程（NFQUEUE / DNS / SNI / QUIC）
│   ├── main.go              # 主循环、slowTick 维护、信号处理
│   ├── rules.go             # iptables/ip6tables 规则生成与安装
│   ├── quic.go              # QUIC Initial 解密与 SNI 提取（RFC 9001 §5.2）
│   ├── blocklog.go          # 拦截统计与按小时聚合（block_observe.tsv）
│   ├── boxproxy.go          # BoxProxy 核心探测与 uid 豁免
│   └── *_test.go            # 单元测试（含 -race）
├── tools/
│   ├── build.sh             # 一键构建
│   └── package-module.sh    # 打 zip + 校验包内执行位
├── docs/
│   ├── changelog/           # 历史版本记录（1.0.x – 1.3.x）
│   └── design/              # 各版本修复方案与实测记录
├── CHANGELOG.md             # 当前版本（1.4.0）的完整变更说明
├── module.yaml              # 模块仓库元信息（管理器 / 商店用）
└── update.json              # 云端更新清单
```

## 许可

GNU General Public License v3.0，见 [LICENSE](LICENSE)。
