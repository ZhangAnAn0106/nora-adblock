# 抖音商城 / 订单 / 支付打不开时的处理办法（nora-adblock 1.4.2-fix17）

## 结论先说
本模块的域名拦截发生在 DNS 与 SNI 两层，**白名单优先级最高**：
我的放行 > 安全白名单 > 我的拦截 > 云端放行 > 云端拦截。

抖音商城、订单、支付走的是字节电商域名（`*.ecombdapi.com`、`*.ecombdimg.com`、
`*.douyinec.com`、`*.douyinpay.com`、`*.douyinstatic.com` 等）。云端名单里
**整域 `*.douyin.com` 这类过宽条目**会把这些接口一起打掉，表现就是商城首页白屏、
「我的订单」转圈、支付回调失败，而抖音短视频本身还能刷。

## 三步自查
1. 看某个域名到底放行还是拦截（会打印命中的层、行号、规则原文）：
   ```
   su -c "sh /data/adb/modules/nora_adblock/adblock.sh domain-check ecom5-normal-m-hj.ecombdapi.com"
   ```
   - `verdict=block` + `matched_layer=云端拦截通配` + `matched_rule=*.ecombdapi.com`
     → 就是泛域误伤，按第 2 步修。
   - `verdict=allow` → 不是域名名单的问题，去查代理 / 私有 DNS / 应用缓存。
2. 让抖音电商域名全部放行（幂等，可反复跑）：
   ```
   su -c "sh /data/adb/modules/nora_adblock/adblock.sh ecom-guard"
   su -c "sh /data/adb/modules/nora_adblock/adblock.sh restart"
   ```
   它会把 `douyin.com`、`douyinec.com`、`ecombdapi.com`、`ecombdimg.com`、
   `ecombdstatic.com`、`douyinstatic.com`、`douyincdn.com`、`jinritemai.com`、
   `douyinpay.com`、`bytedancepay.com`、`bytedance.com`、`snssdk.com` 从
   blocklist / block_wildcard 里剔除，把商城/订单/支付/登录主机写进 whitelist.txt，
   并只保留广告与追踪子域（`*.ad.douyin.com`、`*.pangolin-sdk-toutiao*.com`、
   `*.pglstatp-toutiao.com`、`*.log.zijieapi.com` 等）。
3. 重新打开抖音商城、订单页、支付验证。仍然不行时执行
   `su -c "sh /data/adb/modules/nora_adblock/adblock.sh doctor"` 看 daemon 是否在跑、
   8899 是否监听，再 `domain-check` 一次目标域名确认已变成 `verdict=allow`。

## 不需要做的事
- 不需要重刷整包：`ecom-guard` 只改 `/data/adb/modules/nora_adblock` 下的名单文件。
- 不需要清数据、不需要重装 App。
- 云端规则下次自动更新（`CLOUD_AUTO=1`）后会自动再跑一遍 `ecom-guard`，
  所以不会「更新完又坏」。

## 想彻底挡住广告又保住商城
只把广告 / 追踪子域写进 `user_blocklist.txt`（精确主机或 `*.ad.xxx.com`），
不要写整域。整域封 `douyin.com` 一定会伤到商城与订单。

## 面板取数格式（1.4.2-fix19）
面板只走一个通道：`ksu.exec` 调 `adblock.sh panel-data <分区>`，**不走 HTTP**。
`curl http://127.0.0.1:8899/panel-data` 返回 404 是正常的 —— 8899 是守护自带的
HTTP 服务，只认 `/` 与静态页。

- 默认输出是 `@@sec:<段名>` + `key=value` 分段格式，`webroot/index.html` 的
  `splitSections()` + `parseKV()` 就是按这个解析的。
- 需要 JSON 时加 `--json`：`adblock.sh panel-data --json core`，输出
  `{"status":{...},"recent":{...}}`，是合法 JSON（`python3 -m json.tool` 可校验）。
- 每次调用都会在 `panel.log` 写一行：`args=… format=sections|json ms=… rc=… bytes=…
  cfg_keys=… head=<stdout 首 200 字节> stderr=<首行>`。`cfg_keys=0` 表示
  `config` 没被读到，此时 `enabled/dns_filter/sni_filter` 会退化成默认值 1。
- 面板上「查看 panel.log」按钮 = `adblock.sh panel-log-tail`（最近 30 行）。
- 空值不再输出空串：`quic_mode_note`、`rules_reason`、`restart_error` 无值时显示 `-`。

## 面板取数链路排查（1.4.2-fix20）
面板「一直加载不出来」时，先分清是哪一段断了。一条命令：

```
adb shell su -c "sh /data/adb/modules/nora_adblock/adblock.sh panel-doctor"
```

`panel-doctor` 会打印：脚本/页面/模块信息的字节数与修改时间、`index.html` 的
特征计数（`panel-data`、`panel-log-tail`、`splitSections`、`probeTag`、`ksu.exec`）、
`adblock.sh` 的子命令计数（`panel-data args=`、`panel-log-tail)`、`panel-probe)`）、
`panel.log` 的尾部 10 行，以及 `/data/adb/modules/*/webroot/index.html` 的副本列表。

对照看：
- `panel_log=missing` 且打开过面板 → 页面里的 JS 一次都没跑到 exec：
  先看那个灰色小字 `probe 1.4.2-fix20 · …` 有没有出现在屏幕左下角。
  - 没出现：KernelSU 管理器给的是缓存页面（强停管理器 / 清 WebView 数据后再开）。
  - 出现但写着「没有 window.ksu」：WebView 桥没注入，属于管理器/WebView 版本问题。
  - 出现且写着 `exec ok errno=0`：exec 通，问题在 panel-data 之后，看 `panel.log`。
- `panel_log` 有 `panel-probe` 行但没有 `panel-data` 行 → 页面活着，但 `loadCore`
  之前就抛错了；`panel.log` 里会有 `js-error: …` 或 `promise-reject: …`。
- 两行都有 → 取数链路正常，看 `panel-data … rc= … cfg_keys= …` 判断具体哪段。
