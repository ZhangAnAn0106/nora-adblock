# 1.0.13 改动说明（通配符拦截，含 1.0.9–1.0.12 的全部修复）

## 改了什么
- 云端更新不再丢弃带 `*` 的规则：`adblock.sh parse_rules_file`
  把每源解析成两份——纯域名（`blocklist.txt` / `whitelist.txt`，与
  旧版输出逐行一致）与通配符（`block_wildcard.txt` /
  `allow_wildcard.txt`）。含 `/` 的正则规则（如 `@@/.*weixin.*/`）
  两边都不收。
- 守护进程新增 glob 匹配（`daemon/list.go` 的 `WildcardSet` +
  `matchWildcard`）：`*` 匹配任意字符（含点），模式须匹配整个域名；
  裸 `*xxx*` 是子串匹配，`||*域名^` 是子域通配，前缀/后缀形式按
  锚定匹配；`*.域名` 也匹配域名本身（保留旧版 `||*.域名^` 当纯域名
  的行为）。优先级与纯域名同级：用户放行 > 安全白名单 > 云端放行
  （含通配符放行）> 用户拦截 > 云端拦截（含通配符拦截）。
- 面板云端规则区显示通配符条数（总览与每源）；`cloud_status.txt`
  与 `status` 输出新增 `cloud_block_wild` / `cloud_allow_wild` /
  `src_N_wild`。
- 自建库（ad-dns-rules）并入 Kuner 全部通配符：拦截新增 37 条、
  放行新增 1 条正则 `@@/.*weixin.*/`（另 25 条拦截通配符与 8 条放行
  通配符早已在库里，不重复加）。Kuner 普通规则早已全在库里，0 条
  新增。更新后拦截 120801 条 + 通配符 127 条，放行 449 条 + 通配符
  8 条。白名单优先，i.snssdk.com / dun.163.com / shuzilm.cn 这类标
  了别拦的域不受通配符影响；但 `p*.douyinpic.com`、`||*pull.yximgs.com^`、
  `||*novel.byteimg.com^` 这类 CDN 通配符可能影响抖音 / 快手图片与
  红果封面，若有 App 图片加载异常，从白名单放行对应域即可。
- 包内新增空占位 `data/block_wildcard.txt` / `data/allow_wildcard.txt`，
  `customize.sh` 升级时静默播种；`clear-cloud` 会把通配符文件一并
  重置为空占位。

## 验证
- `go test ./...` 全过（含新增的 `TestMatchWildcard` /
  `TestNormalizeWildcard` / `TestWildcardSetAddDropsPlain` /
  `TestWildcardPriority`：白名单优先、热重载、删文件后清空均覆盖）。
- 新解析器在两份真实规则上与旧版逐行比对：纯域名输出完全一致
  （120801 / 449），通配符 127 / 8 条，Kuner 的 `*snssdk*`、
  `*toutiao*`、`*bytedance*`、`p*.douyinpic.com` 等全部在列，正则
  `@@/.*weixin.*/` 正确跳过。
- `fallback_test.sh` 全过（实网）：主路与备路更新均为
  `ok block=120801 allow=449 wild_block=127 wild_allow=8`；全坏源
  失败且旧文件 md5 不变。
- 沙盒模拟升级安装（旧 config 缺新键、订阅源是 raw 地址且含
  anti-AD）：输出 5 行（2 行迁移 + 完成 + 首次拉规则提示 + 未检测到
  BoxProxy），通配符文件播种、迁移、boxproxy.state 写入全部正常。
- `sh -n` 三个脚本、面板 JS 语法检查全过；守护进程重新交叉编译
  arm64（与 1.0.12 同款不 strip 构建，3.4M）。
