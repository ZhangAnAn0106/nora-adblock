# 广告拦截 1.2.12 · 缺陷修复方案

> 覆盖范围：第 1 轮 1.2.12 压缩包（脚本 / 配置 / 面板）13 条 + 第 2 轮 Go 源码补审 7 条，共 20 项，按同一逻辑合并为 15 节，按严重程度排序。
> 行号均来自实际文件：`adblock.sh` / `service.sh` / `customize.sh` / `uninstall.sh` / `action.sh` / `webroot/index.html` / `data/*.txt` 取自 1.2.12 压缩包；`daemon/*.go` 取自 `ZhangAnAn0106/nora-adblock` main 分支（1.2.11）。

## 0. 版本基线与「哪些改动必须等源码同步」

| 事实 | 证据 | 影响 |
|---|---|---|
| 压缩包模块为 1.2.12 / versionCode 32 | `module.prop:3-4` | 用户手上是 1.2.12 |
| 二进制自报 1.2.12 | `strings nora-adblockd` 含 `1.2.12`、`/data/adb/box/run/box.pid`、`/data/adb/box/bin/` | 1.2.12 的 BoxProxy 判定已改为「核心在跑」 |
| 仓库 main 是 1.2.11 | `module/module.prop:3`、`daemon/main.go:23 daemonVersion = "1.2.11"` | 仓库源码落后一个版本 |
| 仓库 `boxproxy.go` 仍按「装了就算在跑」判定 | `detectBoxProxy()` 只查 packages.list 与 /data/data | 1.2.12 二进制里的 box.pid 逻辑**未开源**，下次用仓库编译会静默回退 |
| 脚本差异 | `module/adblock.sh` 与压缩包仅 BoxProxy 检测段不同（20 行增删）；`service.sh`/`uninstall.sh`/`action.sh`/`webroot/index.html` 逐字节相同 | 脚本与面板的结论对 1.2.12 直接成立 |

结论：
- **§3 §4 §5 §6 §10 §11 §12 §13 §14 §15 的脚本/面板部分可立即改并随下次刷包验证**。
- **§1 §2 §7 §8 §9 §11 的 Go 部分、以及 §12 的 Chian 自愈，必须等仓库同步到 1.2.12 后再落**。发布 1.2.12 源码时，先把 `boxproxy.go` 改成读 `/data/adb/box/run/box.pid` + 校验 `/proc/<pid>/cmdline` 前缀 `/data/adb/box/bin/`，否则「只装着 BoxProxy」会重新被判定为在跑，豁免规则会误开（见 §2 兼容性）。
- 版本号建议：脚本改动落 1.2.13（脚本侧向后兼容 1.2.11/1.2.12 二进制，见各节兼容说明）；Go 改动落 1.3.0，并把 `daemonVersion` 与 `module.prop` 用同一脚本注入，避免再出现「二进制 1.2.12 / 源码 1.2.11」的错位。

---

## 1. PID 文件裸 PID：可能 kill -9 / SIGTERM 无关进程；`--stop` 先清链后发信号

**位置**
- `adblock.sh:67-73`（`pidfile_pid`，只做数字校验）、`adblock.sh:76-82`（`current_pid`）、`adblock.sh:138-169`（`stop_daemon`，`:155` 直接 `kill -9`）
- `daemon/main.go:658-671`（`stop()`）、`daemon/main.go:673-686`（`status()`，`:678 syscall.Kill(pid, 0)`）

**根因**
守护进程退出时只在「pid 文件仍写着自己」时才删文件（`main.go:529-537`），但被 `kill -9`、OOM、掉电打断时文件留下；系统重启后 PID 从低位重新分配，`kill -0` 对任何一个新进程都成立。于是：
- 面板点「关闭」→ `stop_daemon` 认为守护还在 → 对**该 PID 的任意进程**发 `TERM` 再 `kill -9`；若这个 PID 恰好是 `system_server` 或别的 root 守护，后果是系统级。
- `start_daemon`（`adblock.sh:171`）看到「活着」就不启动新守护：配置 `ENABLED=1`、面板显示运行中，实际零拦截。
- `--stop` 的顺序（`main.go:659`）是先 `clearRules()` 再发 SIGTERM：这两秒内守护仍在跑但链已拆，期间日志里还会打「started/enabled」，排障时极易误判。

**改法（脚本侧，兼容旧二进制）**

```sh
# adblock.sh:67 替换 pidfile_pid / current_pid
pidfile_pid() {
# 兼容两种格式：旧 "123"、新 "123 987654"（pid + /proc/<pid>/stat 的 starttime）
pid=$(cat "$PIDFILE" 2>/dev/null | tr -d ' \r\n\t')
pid=${pid%% *}
case "$pid" in ''|*[!0-9]*) return 0;; esac
echo "$pid"
}

# 新增：确认 pid 确实属于本模块守护进程（cmdline 里必须出现 nora-adblockd）
daemon_pid_owned() {
_p=$1
[ -n "$_p"] || return 1
[ -d "/proc/$_p"] || return 1
_cmd=$(tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null)
case "$_cmd" in
*nora-adblockd*) return 0;;
esac
return 1
}

current_pid() {
pid=$(pidfile_pid)
[ -n "$pid"] || return 0
daemon_pid_owned "$pid" && echo "$pid"
}
```

`stop_daemon` 里所有 `kill` 之前都补一次归属校验，不属于本模块就只删文件、绝不动进程：

```sh
# adblock.sh:147-166 区域
pid=$(pidfile_pid)
if [ -n "$pid"] && daemon_pid_owned "$pid"; then
kill -TERM "$pid" 2>/dev/null
if wait_stopped 10; then
clear_chain_shell; rm -f "$PIDFILE"; chain_gone; return $?
fi
else
# pid 文件指向的不是我们：判定为陈旧文件，直接清掉后按「已停止」处理
rm -f "$PIDFILE"
fi
pid=$(pidfile_pid)
if [ -n "$pid"] && daemon_pid_owned "$pid"; then
kill -9 "$pid" 2>/dev/null
wait_stopped 10
fi
```

**改法（Go 侧，需源码同步）**

```go
// daemon/main.go 新增
// procStart 读 /proc/<pid>/stat 的 starttime（自开机起的 clock tick），
// 与 pid 一起写进 pid 文件后，PID 被复用也能识别出来。
func procStart(pid int) string {
b, err:= os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
if err!= nil {
return ""
}
i:= strings.LastIndex(string(b), ")") // comm 里可能有空格和括号
if i < 0 {
return ""
}
f:= strings.Fields(string(b)[i+1:])
if len(f) < 20 {
return ""
}
return f[19]
}
```

`run()` 里（`main.go:531` 附近）把写 pid 改成两字段，`defer` 里的比对同步改：

```go
pidBody:= fmt.Sprintf("%d %s\n", os.Getpid(), procStart(os.Getpid()))
_ = os.WriteFile(pidPath, []byte(pidBody), 0644)
...
defer func() {
if b, err:= os.ReadFile(pidPath); err == nil {
f:= strings.Fields(string(b))
if len(f) >= 1 {
var p int
if _, err:= fmt.Sscanf(f[0], "%d", &p); err == nil && p == os.Getpid() {
os.Remove(pidPath)
}
}
}
}()
```

`stop()` 改「先发信号、等退出、再清链」，并且只对自家进程发信号：

```go
func ownedDaemon(pid int) bool {
if pid <= 0 {
return false
}
cmd, err:= os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
if err!= nil {
return false
}
return strings.Contains(string(cmd), "nora-adblockd")
}

func stop() int {
pid:= readPid()
if ownedDaemon(pid) {
_ = syscall.Kill(pid, syscall.SIGTERM)
for i:= 0; i < 50; i++ { // 最多等 5s，让守护自己 flush + 清链
if syscall.Kill(pid, 0)!= nil {
break
}
time.Sleep(100 * time.Millisecond)
}
} else if pid > 0 {
os.Remove(filepath.Join(dataDir(), "daemon.pid")) // 陈旧文件
}
clearRules() // 兜底：守护已死或超时未退，链必须干净
fmt.Println("nora-adblockd: rules cleared, daemon signalled")
return 0
}
```

`status()` 同理改用 `ownedDaemon(pid)` 判活。

**验证**

```sh
# 1) 伪造陈旧 pid 文件，确认脚本不会误杀
adb shell 'echo 1 > /data/adb/nora_adblock/daemon.pid; sh /data/adb/modules/nora_adblock/adblock.sh status'
# 期望 running=0；且 /proc/1（init）仍在，dmesg 无异常
adb shell 'ps -A | grep nora-adblockd' # 期望为空
# 2) 真实启停
adb shell 'sh /data/adb/modules/nora_adblock/adblock.sh set ENABLED 1; cat /data/adb/nora_adblock/daemon.pid'
# 期望 "PID STARTTIME" 两字段，且 /proc/PID/cmdline 含 nora-adblockd
adb shell '/data/adb/modules/nora_adblock/nora-adblockd --stop; cat /proc/net/ip_tables_names'
adb shell 'iptables -t mangle -S OUTPUT | grep NORA_ADBLOCK' # 期望无输出
# 3) 顺序验证：stop 后立刻查链，链应在守护退出后才消失（日志有 stopping (signal) 行）
```

**回归与兼容**
- 新脚本读两字段（`${pid%% *}`），旧 Go 只写纯数字 → 完全兼容；新 Go 写两字段，旧脚本（若用户暂不回滚脚本）会被 `*[!0-9]*` 判空，`is_running` 恒 false → 表现为「面板显示未运行但拦截正常」，**所以脚本必须先发**。
- `kill -9` 仍是最后手段，但只在 `ownedDaemon` 为真时使用；若守护被 SIGKILL 掉，链由 `clear_chain_shell` 兜底。
- 少见的 `cmdline` 读取失败（hidepid=2 的 ROM 对 root 仍可读；若不可读）→ 判为「不属于我们」→ 不 kill，宁可让 `stop_daemon` 报 error，也不能赌 PID。

---

## 2. 用户名单纯域名语义与优先级：`@@||x^` 被反转成拦截；云端放行压死用户拦截；安全白名单整域放宽

**位置**
- `adblock.sh:294-320`（`save-userwhite|save-userblock` 的 awk 校验，`:304` 把 `@@||` 前缀剥掉后当普通域名）
- `daemon/list.go:433-459`（`Blocked()`，`:442-446` 云端放行先于 `:448` 用户拦截）
- `data/safety_whitelist.txt:15-28`（`oneplus.com`/`oppo.com`/`coloros.com`/`heytap.com`/`ntp.org`/`game.qq.com`）
- `README.md`「名单与优先级」一节（文档与代码同错）

**根因**
1. 校验器把 AdGuard 的例外语法 `@@||domain^` 一律「去前缀保留域名」，**不区分目标文件**。用户把 `@@||ads.example.com^` 粘进「我的拦截」→ 变成 `ads.example.com` 拦截项，语义 180° 反转；反过来粘进「我的放行」则恰好正确，所以这个 bug 只在拦截名单上暴露。
2. 优先级把 `userBlock` 排在 `white`/`whiteWild` 之后：云端白名单里任何一个域名，用户永远拦不掉；而云端白名单是别人维护的。
3. `DomainSet.Match` 是**后缀匹配**（`list.go:29-41`），所以 `oppo.com` 这一行等于放行 `ads.oppo.com`、`track.heytap.com` 在内的一切子域。文件头自己写着「只有支付/系统服务/时间同步…关键域」，实现却是整域豁免。

**改法（脚本侧）**

```sh
# adblock.sh:294-295 改成带 kind
if [ "$1" = "save-userwhite"]; then target="$DATA/user_whitelist.txt"; kind=allow
else target="$DATA/user_blocklist.txt"; kind=block; fi
```

```sh
# adblock.sh:302-315 的 awk 头部，增加 kind 与例外标记
if LC_ALL=C awk -v kind="$kind" '
{ gsub(/^[ \t]+|[ \t]+$/, "", $0)
if ($0 == "" || substr($0,1,1) == "#" || substr($0,1,1) == "!") next
exc = 0
if (substr($0,1,4) == "@@||") { exc = 1; $0 = substr($0,5)}
else if (substr($0,1,2) == "||") $0 = substr($0,3)
else if (substr($0,1,1) == "|") $0 = substr($0,2)
p = index($0, "^"); if (p) $0 = substr($0, 1, p - 1)
p = index($0, "$"); if (p) $0 = substr($0, 1, p - 1) # 丢掉 $important 之类修饰
if ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "::") d = $2
else if (NF == 1) d = $1
else exit 1
if (d == "") exit 1
d = tolower(d)
if (substr(d, length(d), 1) == ".") d = substr(d, 1, length(d) - 1)
if (d!~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) exit 1
if (exc && kind == "block") exit 1 # 拦截名单里不允许出现例外规则
print d
}' "$tmp" > "$tmp.norm" 2>/dev/null; then
```

校验通过后 `mv "$tmp.norm" "$target"`，失败分支 `rm -f "$tmp" "$tmp.norm"`，错误文案改成 `error: bad list (block 名单不能含 @@ 例外行)`。

**改法（Go 侧，需源码同步）**

```go
// daemon/list.go:433 起
func (lm *ListManager) Blocked(name string) bool {
lm.mu.RLock()
defer lm.mu.RUnlock()
if lm.userWhite.Match(name) {
return false
}
if lm.safetyWhite.Match(name) {
return false
}
if lm.userBlock.Match(name) { // 用户显式拦截 > 云端放行：云端误放行的广告域必须还能救
return true
}
if lm.white.Match(name) {
return false
}
if lm.whiteWild.Match(name) {
return false
}
if lm.block.Match(name) {
return true
}
return lm.blockWild.Match(name)
}
```

安全白名单收窄（同一次提交）：

```text
# data/safety_whitelist.txt:15-28 把整域改成具体服务主机，二级域必须写清楚理由
# 一加 / OPPO 系统服务（只放 OTA 与账号，别放整域）
ota.oneplus.com
account.oneplus.com
ota.coloros.com
# 时间同步
time.android.com
time.google.com
time1.google.com
# 和平精英登录与对局（仅这几个主机，不含 game.qq.com 整域）
tmgp.qq.com
pubgmhd.com
igamecj.com
```

上线前做一次「误杀自检」：`adb shell 'grep -c "" /data/adb/nora_adblock/safety_whitelist.txt'` 只能列出你确认过的主机；同时把 `README.md` 的优先级段落、`webroot/index.html` 的说明文案一起改成新顺序（用户拦截 > 云端放行）。

**验证**
- 面板「我的拦截」里写入 `@@||doubleclick.net^` → 期望保存报错，文件不变。
- 写入 `||doubleclick.net^` 与 `0.0.0.0 ads.test.com` → 保存成功，文件里只剩纯域名两行。
- 把 `ads.oppo.com` 加进云端白名单快照（测试用）后在 `user_blocklist.txt` 写 `ads.oppo.com`，`dig`/开 App 访问应被拦；单元测试同步改 `daemon/list_test.go` 的优先级用例（旧断言会失败，这是预期）。
- `adb shell 'cat /proc/net/netfilter/nfnetlink_queue'` 前后对比，确认拦截生效走的是 DNS 队列。

**回归与兼容**
- 优先级调整是**行为变更**：升级后用户之前「云端放行但我拦了却没用」的条目会突然生效——这是修复目的，但要在更新日志写明，避免用户以为新版本「乱拦」。
- 安全白名单收窄会让部分 OPPO/一加机型 OTA、和平精英登录需要重新加白，属已知取舍；建议同时把常见 OTA 主机名放进云端 `whitelist.txt`（云端可热更，比本地改文件快）。
- `list_test.go` 里 `TestBlockedPriority` 类断言必须改，否则 CI 红。

---

## 3. 名单保存通道：单参数塞 256KB → E2BIG 静默失败；面板拼 shell 未校验域名

**位置**
- `webroot/index.html:743`（`api(cmd + " '" + b64encode(ta.value) + "'")`）、`:525-532`（`b64encode` 逐字节拼字符串）
- `webroot/index.html:694`（放行按钮 `api("allow '" + dom.replace(/'/g, "") + "'")`）
- `adblock.sh:294`（`save-user*` 的 `wc -c < "$tmp" -lt 262144` 上限）

**根因**
1. KernelSU 的 `ksu.exec` 把整条命令作为**一个 argv** 传给 `sh -c`；Linux 单参数上限 `MAX_ARG_STRLEN = 131072` 字节（32 页）。256KB 明文 → 约 350KB base64 → exec 直接 `E2BIG`，`api()` 拿到 `errno≠0` 且 stdout 为空，面板只弹「保存失败」，而**校验器一条都没跑**。上限（256KB）与传输方式（单参数）自相矛盾。
2. 放行按钮把「最近拦截」里的域名直接拼进 shell 字符串，只 `replace(/'/g,"")`：
- 不能注入（`$()` 在单引号里不展开，唯一能破引号的 `'` 已被删），但**删字符会让放行目标与显示不一致**——攻击者在局域网构造 `ads'.evil.com` 查询，面板显示 `ads'.evil.com`，实际放行 `ads.evil.com`。
- 域名没做格式校验，`allow` 的脚本侧校验在拼接之后才跑，错误信息对用户不可读。
3. `b64encode` 用 `bin += String.fromCharCode(...)`，100KB 名单是 O(n²) 量级（V8 会做 rope，但实测 200KB 仍要几百毫秒并可能卡 UI）。

**改法（传输：分块上传）**

`adblock.sh` 新增三个命令（放在 `save-user*` 之后）：

```sh
list-begin|list-chunk|list-commit)
# 分块上传：单块 base64 ≤ 6000 字符，绕开单参数 128KB 上限
kind="$2"
case "$kind" in white|block);; *) echo "error: bad kind"; exit 1;; esac
UP="$DATA/.upl"
mkdir -p "$UP" || { echo "error: no tmpdir"; exit 1;}
case "$1" in
list-begin)
: > "$UP/$kind.b64" || { echo "error: no tmpdir"; exit 1;}
echo "ok";;
list-chunk)
chunk="$3"
case "$chunk" in ''|*[!A-Za-z0-9+/=]*) echo "error: bad chunk"; exit 1;; esac
_sz=$(wc -c < "$UP/$kind.b64" 2>/dev/null | tr -d ' ')
case "$_sz" in ''|*[!0-9]*) _sz=0;; esac
[ "$_sz" -lt 360000] || { echo "error: list too big"; exit 1;} # base64 上限 ≈ 256KB 明文
printf '%s' "$chunk" >> "$UP/$kind.b64" || { echo "error: write failed"; exit 1;}
echo "ok";;
list-commit)
tmp="$UP/$kind.txt.$$"
if base64 -d < "$UP/$kind.b64" > "$tmp" 2>/dev/null; then
# 复用 §2 的校验：这里直接调用一个抽出来的 validate_list 函数
if validate_list "$kind" "$tmp"; then
mv "$tmp" "$DATA/user_${kind}_list_final" # 见下方映射
fi
fi
;;
esac
;;
```

实际落地时把 `save-userwhite|save-userblock` 里的 awk 抽成函数 `validate_list`，`list-commit` 与旧命令共用，避免两套校验漂移：

```sh
validate_list() { # $1=block|allow $2=文件；成功 0，失败 1
LC_ALL=C awk -v kind="$1" '...（§2 的 awk 主体）...' "$2" > "$2.norm" 2>/dev/null || return 1
mv "$2.norm" "$2"
}
```

`webroot/index.html` 改成顺序分块（保留旧接口不动，旧宿主仍可用）：

```js
function saveList(kind){
var ta = kind === "white"? $("taWhite"): $("taBlock");
var cmdKind = kind === "white"? "white": "block";
var b64 = b64encode(ta.value);
var CH = 6000, seq = Promise.resolve(), i;
var chain = api("list-begin " + cmdKind);
for (i = 0; i < b64.length; i += CH) {
(function(part){
chain = chain.then(function(r){
if (String(r.stdout).indexOf("ok")!== 0) throw new Error("chunk");
return api("list-chunk " + cmdKind + " '" + part + "'");
});
})(b64.slice(i, i + CH));
}
chain.then(function(){ return api("list-commit " + cmdKind);}).then(function(r){
if (String(r.stdout).indexOf("ok") === 0) { toast("已保存，秒生效"); loadStatus();}
else toast("保存失败：" + (String(r.stdout).replace(/^error:\s*/, "") || "未知原因"));
}).catch(function(){ toast("保存失败：名单过大或写入被拒");});
}
```

`b64encode` 改成数组 + `join`：

```js
function b64encode(str){
var bytes = new TextEncoder().encode(str), CH = 0x8000, out = [];
for (var i = 0; i < bytes.length; i += CH) {
out.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CH)));
}
return btoa(out.join(""));
}
```

**改法（放行拼串）**

```js
var DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
function shq(s){ return "'" + String(s).replace(/'/g, "'\\''") + "'";}
...
btn.addEventListener("click", function(){
var dom = btn.getAttribute("data-allow");
if (!DOMAIN_RE.test(dom)) { toast("域名不合法，已拒绝：" + dom); return;} // 不再静默改写
btn.disabled = true;
api("allow " + shq(dom)).then(function(r2){...});
});
```

**验证**
- 造 150KB 白名单（约 4 万行）在面板保存 → 期望「已保存」，`wc -c` 与服务端一致；旧版同样操作必须能复现失败（先记录基线）。
- 用 `/data/adb/nora_adblock/blocked_stats` 手工塞一行 `x'$(id).example.com 1 0`（模拟构造查询），刷新面板点「放行」→ 期望提示「域名不合法，已拒绝」，`user_whitelist.txt` 不变。
- 正常域名 `ads.example.com` 走放行 → 计数与 `user_whitelist.txt` 各 +1。

**回归与兼容**
- 新增命令是纯增量，旧面板仍可用旧 `save-user*`（≤96KB 名单）；建议下一版面板同时保留失败时的回退提示「名单过大，请分块保存」。
- `list-commit` 需要 `validate_list`，与 §2 同提交，否则两处语义分叉。
- 分块是 5 次 `ksu.exec` 往返（约 50-150ms/次），4 万行名单保存从「必定失败」变成 ~1s 完成；超过 256KB 明文仍拒绝，错误信息要明确写「超过 256KB」。

---

## 4. 规则文件落盘无失败检查（磁盘满→半更新却报 ok）；云端下载无大小上限

**位置**
- `adblock.sh:812-838`（四个 `{...} > "$DATA/xxx.tmp" && mv...`）、`:838 write_status ok`
- `adblock.sh:496-503`（`fetch_url`，`curl -fsSL --max-time 30` / `wget -q -T 30`，无 `--max-filesize`、无下载后大小检查）

**根因**
1. `{...} > tmp && mv tmp target` 只在**重定向成功**时才执行 `mv`；ENOSPC 时 `cat` 报错、`mv` 不执行，脚本**不检查返回值**，继续写下一个文件，最后无条件 `write_status ok ""`。结果是 blocklist 更新了、whitelist 还是旧的，`cloud_status` 却写 `status=ok` + 新计数，面板显示「更新成功，12 万条」——直到守护 15 秒后热重载才发现放行名单是上一版。
2. 下载端不设上限：`/data` 剩余空间被 2.7MB 规则吃掉不多，但源被投毒/配置错指向大文件时（如 500MB 的 tar），`/data/adb` 会被写满，进而影响 Magisk 模块目录与其他模块。`curl --max-filesize` 只在服务端给出 Content-Length 时提前中止，仍需下载后兜底检查。

**改法**

```sh
# adblock.sh:496 替换 fetch_url
fetch_url() {
[ -n "$1"] || return 1
if command -v curl >/dev/null 2>&1; then
curl -fsSL --max-time 30 --max-filesize 8388608 -o "$2" "$1" 2>/dev/null || return 1
elif command -v wget >/dev/null 2>&1; then
wget -q -T 30 -O "$2" "$1" 2>/dev/null || return 1
else
return 127
fi
_sz=$(wc -c < "$2" 2>/dev/null | tr -d ' ')
case "$_sz" in ''|*[!0-9]*) return 1;; esac
[ "$_sz" -gt 0] && [ "$_sz" -le 8388608] || return 1 # 空文件或超 8MB 都算失败
return 0
}
```

```sh
# adblock.sh:812 起，每个文件都改成「写临时 → 查错 → mv → 查错」
publish_rules() { # $1=临时内容文件 $2=目标，失败返回 1
if! mv "$1" "$2.tmp"; then return 1; fi
sync
if! mv "$2.tmp" "$2"; then return 1; fi
return 0
}

if! publish_rules "$DATA/blocklist.txt.stage" "$DATA/blocklist.txt"; then
write_status fail "write blocklist failed (disk full?)"
echo "error: write blocklist failed"; rm -rf "$tmpdir"; exit 1
fi
```

更省事的等价写法（保留原有 `{...}` 结构，只补返回值）：

```sh
if! { echo "# 云端规则（update-rules 生成，勿手动改）"; echo "# 更新时间：$now"
echo "# 来源：rule_sources.txt"; cat "$tmpdir/block_merged.txt";} > "$DATA/blocklist.txt.tmp"; then
write_status fail "write blocklist.tmp failed"; rm -rf "$tmpdir"; exit 1
fi
if! mv "$DATA/blocklist.txt.tmp" "$DATA/blocklist.txt"; then
write_status fail "replace blocklist failed"; rm -rf "$tmpdir"; exit 1
fi
```

四个文件（blocklist / whitelist / block_wildcard / allow_wildcard）逐个套用，最后再加一道读回校验再 `write_status ok`：

```sh
_n=$(wc -l < "$DATA/blocklist.txt" | tr -d ' ')
if [ "$_n" -lt 1000]; then
write_status fail "post-write verify failed (block=$_n)"; echo "error: post-write verify failed"; exit 1
fi
write_status ok ""
```

**验证**
- 模拟磁盘满：`adb shell 'mount -t tmpfs -o size=100k tmpfs /data/adb/nora_adblock/x'` 不可行时，用 `adb shell 'dd if=/dev/zero of=/data/adb/fill bs=1M count=<N>'` 把 `/data` 剩 2MB，然后面板点「立即更新」 → 期望 `cloud_status` 是 `status=fail` 且 `error=write blocklist failed`，旧名单与 `.bak` 完好、`blocklist.txt` 行数不变。
- 源投毒：把 `rule_sources.txt` 临时指向一个 20MB 文件，期望 `src_1_error=download failed`（大小超限）而不是把 `/data` 写满。
- 正常更新：`sources-status` 的 `cloud_block` 与 `wc -l blocklist.txt - 3` 一致。

**回归与兼容**
- `--max-filesize` 需要 curl ≥ 7.19（Android 7+ 自带 toybox/curl 均满足）；`wget` 分支靠下载后检查，行为略晚但一样会失败。
- 8MB 上限是拍的（当前规则 2.7MB 的 3 倍余量）；若以后并入更多源，同步调整 `--max-filesize` 与 `_sz -le` 两处，别只改一处。
- `mv` 同目录内是 rename，原子性不变；`sync` 只在发布前调用，不会明显拖慢（一次 ~10ms）。

---

## 5. 配置写锁失败被吞（并发丢开关）；`ENABLED` 先落盘后启动、失败不回滚

**位置**
- `adblock.sh:44-52`（`cfg_set`，`:45 cfg_lock || true`）、`:27-42`（`cfg_lock` 最多等 5s）
- `adblock.sh:844-870`（`set` 分支，`:859 cfg_set`，`:867 start_daemon || rc=1`）

**根因**
1. 拿不到锁时 `|| true` 继续走：两个面板请求并发（例如快速连点两个开关）会各自写 `$CFG.tmp.$$` 后 `mv`，**后写的覆盖先写的**，其中一个开关静默丢失；且没有任何错误返回，用户以为保存成功。
2. `set ENABLED 1` 先 `cfg_set` 再 `start_daemon`；启动失败（二进制缺失、NFQUEUE 打不开、`ENABLED=1` 被并发写回 0）时配置停在 1，面板 `enabled=1 / running=0`，开关显示「开」但实际不拦；`set ENABLED 0` 时若 `stop_daemon` 超时，配置是 0、守护还在跑，用户看到「已关闭」但广告照旧被拦（更糟的是流量被丢）。

**改法**

```sh
# adblock.sh:44 起
cfg_set() {
if! cfg_lock; then
echo "error: config busy (another panel write in progress)" >&2
return 1
fi
trap 'cfg_unlock' EXIT INT TERM
tmp="$CFG.tmp.$$"
grep -v "^$1=" "$CFG" 2>/dev/null > "$tmp" ||: > "$tmp"
printf '%s=%s\n' "$1" "$2" >> "$tmp" || { rm -f "$tmp"; cfg_unlock; return 1;}
sync
if! mv "$tmp" "$CFG"; then rm -f "$tmp"; cfg_unlock; return 1; fi
cfg_unlock
return 0
}
```

```sh
# adblock.sh:844 起 set 分支
cfg_set "$key" "$val" || { echo "error: save config failed"; exit 1;}
if [ "$key" = "ENABLED"]; then
rc=0
if [ "$val" = "0"]; then stop_daemon || rc=1; else start_daemon || rc=1; fi
if [ "$rc"!= "0"]; then
# 回滚到与实际状态一致的旧值：ENABLED=1 失败 → 0；ENABLED=0 失败 → 1
cfg_set ENABLED $((1 - val)) >/dev/null 2>&1
echo "error: set $key=$val failed (daemon did not reach the requested state)"
exit 1
fi
fi
```

**验证**
- 并发：`adb shell 'for i in 1 2 3 4 5; do sh adblock.sh set DNS_FILTER $((i%2)) & done; wait; grep -E "^(DNS_FILTER|SNI_FILTER)=" config'` → 期望最终值自洽、无重复行、无 `.tmp.*` 残留。
- 锁占用：手工 `mkdir /data/adb/nora_adblock/config.lock` 后点面板开关 → 期望提示「config busy」而不是「已保存」。
- 回滚：临时 `chmod 000 nora-adblockd` 后 `set ENABLED 1` → 期望返回 error，且 `config` 里 `ENABLED=0`；`chmod 755` 恢复后再开会成功。

**回归与兼容**
- `cfg_lock` 里 `rm -rf` 死锁清理逻辑不变；新增的 `trap` 会在函数返回后仍挂着——用 `trap - EXIT` 在 `cfg_unlock` 里清掉，避免污染后续命令（脚本是单次执行，影响有限，但 `trap` 指向已释放的锁变量会误删别人的锁）。
- 回滚写会再拿一次锁，极少数情况下与另一个写并发 → 第二次失败就只报错、不改文件，仍是自洽状态。
- 面板侧不用改：`set` 的 stdout 仍是 `ok` / `error:...`，只是错误分支不再谎报。

---

## 6. SNI 端口表两处不同步：2053/2083/2087/2096 排了队，hook 直接放行

**位置**
- `daemon/rules.go:86-96`（`for _, port:= range []string{"443","8443","80","2053","2083","2087","2096"}` 都挂 NFQUEUE）
- `daemon/main.go:330-345`（`switch pi.dstPort { case 80:...; case 443, 8443:...; default: verdict(accept)}`）

**根因**
两处各写一份端口清单，v1.2.0 给规则加了 Cloudflare 备用 HTTPS 端口，忘了给 `handleSNI` 加分支。后果：
- 这四个端口的 TCP 流量被无条件送进用户态（每次连接前 8 个包都走一次 netlink 拷贝），`handleSNI` 看一眼端口就 `accept`——**纯开销、零过滤**；面板上「SNI 拦截」是开的，用户以为覆盖了这些端口。
- 更隐蔽的是它掩盖了「端口清单会漂移」这个模式问题：下次再扩端口，同样的坑会再踩一次。

**改法（Go，需源码同步）** 把端口表变成单一事实源：

```go
// daemon/rules.go
var sniPorts = []uint16{443, 8443, 80, 2053, 2083, 2087, 2096}

func setupCommands(cfg Config, exemptUIDs []int, boxProxyPresent bool) [][]string {
...
if cfg.SNIFilter {
for _, p:= range sniPorts {
add("-p", "tcp", "--dport", strconv.Itoa(int(p)),
"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueSNI), "--queue-bypass")
}
}
```

```go
// daemon/main.go handleSNI
switch {
case pi.dstPort == 80:
name, got = parseHTTPHost(pi.payload)
case isSNIPort(pi.dstPort):
name, got = parseTLSServerName(pi.payload)
default:
verdict(nf, a, true)
return 0
}

func isSNIPort(p uint16) bool {
for _, v:= range sniPorts {
if v == p {
return true
}
}
return false
}
```

同时补一条注释在 `sniPorts` 上：「改这里就等于改 iptables 与 hook 两侧，禁止在别处再写字面量端口」，并加一个表驱动测试 `TestSNIPortsMatchRules`：解析 `setupCommands` 输出里的 `--dport` 集合，与 `sniPorts` 断言相等。

**验证**
- `iptables -t mangle -S NORA_ADBLOCK | grep -c NFQUEUE`（SNI 开、QUIC 开时 = 7 + DNS 2 = 9）。
- `adb shell 'curl -s --max-time 5 https://<被拦域名>:2053/ -o /dev/null -w "%{http_code}"'` → 期望连接被拒/超时（旧版会返回 200 或 TLS 握手成功）。
- 单测：`go test./daemon -run TestSNIPorts` 与 `go test -race./daemon` 全绿。

**回归与兼容**
- 端口 2053 等也常见于非 Cloudflare 服务，开启 SNI 过滤后这些端口的首次握手会多一次用户态往返（~0.1ms/连接），可接受。
- 与 §7 同提交：去掉 connbytes 后这四个端口不再「只排 8 个包」，决策更快但首包延迟略增。

---

## 7. `connbytes 1:8` + 首包解析：分片/拆包 ClientHello 可稳定绕过 SNI 拦截

**位置**
- `daemon/rules.go:91-95`（`-m connbytes --connbytes 1:8 --connbytes-dir original --connbytes-mode packets`）
- `daemon/main.go:318-350`（`handleSNI`：只解析**当前这个包**的 payload，`got == false` 就 `verdict(accept)` 且不写 flow 表）

**根因**
1. 规则只把每连接前 8 个包送进队列。第 9 个包之后即便带着完整 ClientHello，也直接走内核，SNI 过滤形同不存在。
2. 即便在 8 个包内，`parseTLSServerName` 只吃单包 payload：ClientHello 被 MSS 切开（证书链/ALPN/ECH 多扩展时常见，SNI 扩展可以落在第二个包）→ 首包 `got=false` → 立即 accept，第二包仍是 `got=false` → accept。**不需要第 9 个包，拆两段就能过**。
3. `connbytes` 是逐连接计数，UDP 不适用（QUIC 走 DROP 分支，见 §8），所以这里只影响 TCP。

**改法（Go，需源码同步）**

规则侧：**删掉 connbytes 三个参数**，让这些端口的每个包都进队列；决策后的包由 connmark 快路径（`rules.go:72-73`）在核内解决，不再回用户态：

```go
for _, p:= range sniPorts {
add("-p", "tcp", "--dport", strconv.Itoa(int(p)),
"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueSNI), "--queue-bypass")
}
```

hook 侧：加一个有界重组缓冲，等 ClientHello 凑齐再判：

```go
// daemon/main.go 新增
const (
probeMaxBytes = 2048 // ClientHello 的 SNI 通常在头 1.5KB 内
probeMaxFlows = 512 // 上限：512 × 2KB ≈ 1MB，最坏内存可控
probeTTL = 30 * time.Second
)

type probeBuffer struct {
mu sync.Mutex
m map[string]*probeEntry
}

type probeEntry struct {
data []byte
exp time.Time
}

func (p *probeBuffer) appendFlow(key string, payload []byte) []byte {
p.mu.Lock()
defer p.mu.Unlock()
now:= time.Now()
if len(p.m) >= probeMaxFlows {
for k, e:= range p.m { // 简单淘汰：清过期，仍满就随机丢一个
if now.After(e.exp) {
delete(p.m, k)
}
}
if len(p.m) >= probeMaxFlows {
for k:= range p.m {
delete(p.m, k)
break
}
}
}
e:= p.m[key]
if e == nil {
e = &probeEntry{exp: now.Add(probeTTL)}
p.m[key] = e
}
room:= probeMaxBytes - len(e.data)
if room > 0 {
if len(payload) > room {
payload = payload[:room]
}
e.data = append(e.data, payload...)
}
out:= make([]byte, len(e.data))
copy(out, e.data)
return out
}

func (p *probeBuffer) drop(key string) {
p.mu.Lock()
delete(p.m, key)
p.mu.Unlock()
}
```

`handleSNI` 改成：

```go
key:= flowKey(pi)
if blocked, found:= d.flows.get(key); found {
verdictDecided(nf, a,!blocked)
return 0
}
var name string
var got bool
switch {
case pi.dstPort == 80:
name, got = parseHTTPHost(pi.payload)
case isSNIPort(pi.dstPort):
buf:= d.probes.appendFlow(key, pi.payload)
name, got = parseTLSServerName(buf)
if!got && len(buf) < probeMaxBytes {
verdict(nf, a, true) // 还没凑够，先放行这几个字节，等下一段
return 0
}
default:
verdict(nf, a, true)
return 0
}
if!got {
// 凑满 2KB 仍无 SNI（ECH/非 TLS/畸形）：按「不确定不拦」放行
d.probes.drop(key)
verdict(nf, a, true)
return 0
}
d.probes.drop(key)
if d.lists.Blocked(name) {
d.flows.put(key, true)
d.blog.record(name)
verdictDecided(nf, a, false)
return 0
}
d.flows.put(key, false)
verdictDecided(nf, a, true)
return 0
```

**验证**
- 写个最小复现客户端：把 ClientHello 拆成 2 段（第一段只发 TLS record header + 一半 handshake），目标 `ads.example.com:443` → 期望连接在第二段被判 DROP（`blocked.log` 出现该域名）。
- 用 `openssl s_client -connect <被拦域>:443 -tls1_2` 正常单包场景仍被拦（防回归）。
- 压测：`ab`/`curl` 并发 200 连接访问允许域，`top -H -p $(cat daemon.pid)` 看 CPU 与 RSS；期望 RSS 增量 < 30MB，P99 首包延迟 < 5ms 增量。
- 单测：`wildcard_test.go` 同类风格补 `TestSNIFragmented`、`TestProbeBufferBound`。

**回归与兼容**
- 去掉 connbytes 后，**决策前**的所有包都进队列：短连接（一个请求一个连接）在决策落地前最多排 1-2 个包，影响可忽略；大流量长连接在首个 verdict 后由 connmark 接管，不进队列。
- 无 `NFQA_CT` 支持的老内核（`SetVerdictWithConnMark` 失败）会退化成「每包查 flow 表」，仍是 O(1) map 查找，可接受。
- 缓冲最多 1MB，且 `probeTTL` 到期不清扫（靠条目数淘汰），建议在 `slowTick` 里调用 `d.probes.sweep(now)` 补一次过期清理。
- 已建立的连接（面板改规则前）仍在 flow 表里按旧决策走最多 120s，属既有行为，不改。

---

## 8. DNS 覆盖面：只拦 53；DoT 853 / DoH 全绕过；TCP 查询造不出 NXDOMAIN 只能等 5 秒

**位置**
- `daemon/rules.go:81-85`（只给 `udp/tcp --dport 53` 挂队列）
- `daemon/main.go:275-316`（`handleDNS`）、`daemon/nxdomain.go:83-86`（`!pi.udp` 直接 `return nil,false` → 调用方 Drop）、`nxdomain.go:21-24` 自己写着「未在真机端到端验证」

**根因**
1. 域名过滤依赖「看见明文 DNS 查询」。Android 10+ 的系统私有 DNS（DoT，853）与 App 内 DoH（443 到 `dns.google` / `doh.pub` 等）都绕开 53；此时只有 SNI 那一层能看见**解析服务器**的域名，而它通常不在黑名单里，于是广告域名被解析、被连接。
2. TCP 53 的查询无法安全伪造响应（要维护 seq/ack），`buildNXDOMAINResponse` 直接返回 false → 回退 `NfDrop`：App 要等解析器超时（约 5s）才失败，用户体感是「打开 App 卡住」而不是「秒失败」。UDP 的 NXDOMAIN 路径代码已写但没有真机验证记录。

**改法**

DNS 层（可立即做，脚本/云端规则）：
- 把「DoH/DoT 端点」当作普通拦截域名交给云端 `blocklist.txt`，例如 `dns.google`、`dns.google.com`、`cloudflare-dns.com`、`mozilla.cloudflare-dns.com`、`doh.pub`、`dns.alidns.com`（按你的使用场景取舍，拦掉会连带影响需要 DoH 的 App）。
- 把 853 加入 `sniPorts`（§6 的单一事实源），让 DoT 至少能被 SNI 层判一次域名；同时 `handleSNI` 的 TLS 分支已能解析 853 的 ClientHello，无需额外代码。

TCP 53 的体感（Go，需源码同步）：
- 短期：保留 Drop，但在 `handleDNS` 里对 TCP 查询单独计数并在 `daemon.log` 记一条限频日志，面板「最近拦截」照常记录域名——至少让用户知道是「被拦」而不是「网络卡」。
- 中期（可选）：对 TCP 查询回 `RST`。做法是在 `handleDNS` 里构造一个 `src/dst` 互换、`flags=RST|ACK`、`seq=ack` 的空 TCP 包，用 `SetVerdictModPacket` 送回；比 TCP 层的 NXDOMAIN 简单得多（不需要维护序号），App 会立刻收到 `ECONNRESET`。伪代码：

```go
if pi.tcp {
if rst, ok:= buildTCPReset(*a.Payload, pi); ok {
if err:= nf.SetVerdictModPacket(*a.PacketID, nfqueue.NfAccept, rst); err == nil {
return 0
}
}
verdict(nf, a, false)
return 0
}
```

**验证**
- DoT：`adb shell 'settings put global private_dns_mode hostname; settings put global private_dns_specifier dns.google'`，访问被拦域名 → 期望仍被拦（因为 `dns.google` 已在黑名单）；若不想拦 DoT，把该设置恢复 `off` 并记录为已知缺口。
- DoH：在支持 DoH 的浏览器里开启安全 DNS，访问被拦域名 → 期望被拦（同上，靠端点域名入黑名单）。
- TCP：`dig +tcp @8.8.8.8 ads.example.com` → 期望 5s 内被拒；若实现了 RST，期望 <100ms 收到 connection reset。
- UDP NXDOMAIN（真机确认，nxdomain.go 未验证项）：`adb shell 'dig ads.example.com @8.8.8.8'` 期望立即 `status: NXDOMAIN`，且抓包看到响应源地址是 8.8.8.8:53、目标是本机随机端口。

**回归与兼容**
- 把 DoH 端点入黑名单会**影响依赖它的 App**（部分海外 App 完全依赖 DoH 出网），属于取舍，建议单独放一个 `blocklist` 分组并在 README 里写明「如遇 App 无法联网，从 user_whitelist 放行对应 DoH 域名」。
- 853 入队后多一次用户态判断，开销可忽略；但若 ROM 把 853 用于其他 TLS 服务，行为不变（看见 SNI 才判）。
- TCP RST 方案需要校验 `pi.payload` 至少 20 字节（TCP 头），并正确设置 `ack = seq + 1`；实现不当会变成 RST 风暴，务必加单测与限频。

---

## 9. `SetVerdict` 错误被 `_ =` 吞掉：判决失败时包卡在队列里，既不拦也不放

**位置**
- `daemon/main.go:241-250`（`verdict`，`:249 _ = nf.SetVerdict(...)`）
- `daemon/main.go:260-273`（`verdictDecided`，`:271` 回退路径同样吞错）

**根因**
`go-nfqueue` 的 `SetVerdict` 会在队列已关闭、包 ID 失效（守护重启瞬间）、netlink 缓冲满时返回错误。错误被丢弃后：
- 包没有 verdict，内核把它留在队列里直到队列销毁/超时——表现为「偶发几秒断网」或「某些连接一直卡住」，而日志里一条线索都没有。
- 重启时的典型现象：`nf.Close()` 与在途 hook 竞争，`SetVerdict` 全部 EBADF，用户看到「关开关后网络还卡了几秒」。

**改法（Go，需源码同步）**

```go
var (
verdictFail atomic.Uint64
verdictLogMu sync.Mutex
verdictLogAt time.Time
)

func verdict(nf *nfqueue.Nfqueue, a nfqueue.Attribute, accept bool) {
if a.PacketID == nil {
return
}
v:= nfqueue.NfAccept
if!accept {
v = nfqueue.NfDrop
}
if err:= nf.SetVerdict(*a.PacketID, v); err!= nil {
verdictFail.Add(1)
verdictLogMu.Lock()
if time.Since(verdictLogAt) > time.Second { // 限频：最多每秒一条
verdictLogAt = time.Now()
logf("set verdict failed (id=%d accept=%v): %v", *a.PacketID, accept, err)
}
verdictLogMu.Unlock()
}
}
```

`verdictDecided` 的回退分支同样处理；并把计数暴露到 `--status`：

```go
fmt.Printf("verdict_fail=%d\n", verdictFail.Load())
```

`adblock.sh status` 里透传（`running=1` 时执行一次 `"$BIN" --status`，把 `verdict_fail=` 原样输出），面板「运行状态」卡在 `verdict_fail > 0` 时显示一行黄色提示「判决失败 N 次，队列可能不稳」。

**验证**
- 人为制造：`adb shell 'kill -STOP $(cat daemon.pid)'` 让守护卡住，再发流量 → 队列满后 `verdict` 返回错误，日志出现限频后的 `set verdict failed`，`verdict_fail` 增长；`kill -CONT` 后恢复。
- 重启竞争：连续 `set ENABLED 0/1` 10 次，检查 `daemon.log` 无刷屏（每秒 ≤1 条），且 `verdict_fail` 不会无限增长。

**回归与兼容**
- 限频日志依赖 `logf` 已有的 `logMu`（`main.go:44-58`），不会与轮转打架。
- `--status` 增加输出行属向后兼容；旧脚本只 `grep '^running'`，多行无害。

---

## 10. 每小时 `cloud_check` 撞上运行中的更新：`early_fail` 覆盖 `cloud_status`，面板显示失败并清掉 `last_success`

**位置**
- `service.sh:19-42`（`cloud_check`，每 3600s 被 `:97-100` 触发，直接后台跑 `update-rules`）
- `adblock.sh:437-470`（`early_fail`：无条件写 `last_update=$now`、`status=fail`，并从旧状态里只保留 `last_success`）
- `adblock.sh:491-505`（锁被占用时走 `early_fail "update already running"`）

**根因**
更新本身要 20-60s（多源并行 + 3 次备路重试，最坏 30s×N）。这期间 `service.sh` 的每小时检查到点，又起一个 `update-rules`：第二个进程拿不到锁 → `early_fail "update already running"` → 把**第一个进程正在写的状态**覆盖成 `status=fail, last_update=<刚刚>`。等第一个进程成功收尾、写 `status=ok`，第二个的失败记录可能已经落到面板上，或反之——用户看到「明明更新成功却显示失败」，而且 `last_success` 被替换成空值（第二个进程读到的 prev_ok 可能还没被第一个写入）。

**改法（脚本侧）**

`service.sh` 里先探锁，别起第二个：

```sh
# service.sh:19 之后，cloud_check 开头插入
lockdir="$DATA/.cloud_update.lock"
if [ -d "$lockdir"]; then
hpid=$(cut -d' ' -f1 < "$lockdir/holder" 2>/dev/null)
case "$hpid" in
''|*[!0-9]*):;; # 锁里没 pid，交给 update-rules 自己判死锁
*) kill -0 "$hpid" 2>/dev/null && return 0;; # 有一轮真在跑，本轮跳过
esac
fi
```

`adblock.sh` 的 `early_fail` 拆成两档：**被别的更新挡下**时不碰 `last_update`/`last_success`，只写 `busy`：

```sh
busy_note() { # $1 = 原因；不覆盖上一轮的真实结果
_prev_up=$(grep '^last_update=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
_prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
{
echo "last_update=${_prev_up}"
echo "last_success=${_prev_ok}"
echo "status=busy"
echo "error=$1"
echo "busy_since=$now"
} > "$CLOUD_STATUS.tmp" && mv "$CLOUD_STATUS.tmp" "$CLOUD_STATUS"
echo "$now cloud update skipped: $1" >> "$DATA/daemon.log" 2>/dev/null
echo "error: $1"
}
```

`:503`（`early_fail "update already running"`）改调 `busy_note`。面板 `index.html` 的 `loadCloud` 增加 `status === "busy"` 分支：显示「另一轮更新正在进行（自 HH:MM），本次跳过」而不是红色失败。

**验证**
- 手工占锁：`adb shell 'mkdir /data/adb/nora_adblock/.cloud_update.lock; echo "$$ 123" >.../holder; sleep 120'`，然后触发一次 `update-rules` → 期望 `status=busy`，`last_success` 与 `last_update` 保持原值；面板不显示「失败」。
- 把 `CLOUD_INTERVAL_HOURS` 临时改成 1 并等待跨点（或手改 `cloud_status.txt` 的 `last_update_ts` 为 2 小时前），确认 `service.sh` 不会在锁存在时再起进程：`ps -A | grep -c update-rules` 全程 ≤1。

**回归与兼容**
- 新增 `status=busy` 是面板与脚本之间的协议扩展：旧面板不认识会显示「未知状态」，建议面板与脚本同版本发布；旧脚本不写 busy，新面板兼容（默认走原分支）。
- 死锁自愈仍由 `update-rules` 的 `:491-505` 负责（pid 死或超 10 分钟清锁），`cloud_check` 只看 `kill -0`，不会误删。

---

## 11. `status` 每次面板刷新对 12 万行规则做 7-8 次全量 grep

**位置**
- `adblock.sh:53-58`（`count_domains`：每次 `grep -v` 整个文件 + `wc -l`）
- `adblock.sh:191-236`（`status`：`blocklist` 2 次、`whitelist` 3 次、user×2、safety、wild×2）
- `webroot/index.html:543-560`（首屏 `status`，每次切页/开关都调）

**根因**
每个 `count_domains` 都是一次 `grep` + `wc` 两个进程、一次全文件扫描。12 万行 ×8 次 ≈ 100 万行扫描 + 16 次 fork，中端机 300-800ms；而计数在两次 `ReloadIfChanged` 之间是**不变**的，完全没必要每次现算。面板首屏因此白屏近 1 秒，开关后的 `loadStatus` 也拖慢。

**改法**

Go 侧在每次热重载后落一份计数（需源码同步）：

```go
// daemon/list.go 新增
func (lm *ListManager) writeCounts(dir string) {
bc, wc, ub, uw, sc:= lm.Counts()
wb, wa:= lm.WildCounts()
body:= fmt.Sprintf("block=%d\nallow=%d\nuser_block=%d\nuser_white=%d\nsafety=%d\nwild_block=%d\nwild_allow=%d\nupdated=%d\n",
bc, wc, ub, uw, sc, wb, wa, time.Now().Unix())
_ = os.WriteFile(filepath.Join(dir, "counts.env"), []byte(body), 0644)
}
```

在 `ReloadIfChanged()` 返回 true 之后、以及 `run()` 首次 `ReloadIfChanged` 之后各调一次。

脚本侧只读缓存，文件缺失/过旧才回退现算：

```sh
# adblock.sh:53 之后新增
counts_cached() { # $1=键名 $2=回退文件
_v=$(grep -m1 "^$1=" "$DATA/counts.env" 2>/dev/null | cut -d= -f2-)
case "$_v" in ''|*[!0-9]*) count_domains "$2";; *) echo "$_v";; esac
}
```

```sh
# adblock.sh:204-236 替换
_bl=$(counts_cached block "$DATA/blocklist.txt")
_wl=$(counts_cached allow "$DATA/whitelist.txt")
...
echo "user_rules=$(counts_cached user_block "$DATA/user_blocklist.txt")"
echo "user_whitelist=$(counts_cached user_white "$DATA/user_whitelist.txt")"
echo "safety_whitelist=$(counts_cached safety "$DATA/safety_whitelist.txt")"
echo "cloud_rules=$_bl"
echo "cloud_whitelist=$_wl"
echo "cloud_block_wild=$(counts_cached wild_block "$DATA/block_wildcard.txt")"
echo "cloud_allow_wild=$(counts_cached wild_allow "$DATA/allow_wildcard.txt")"
```

用户改名单（`save-user*` / `allow` / `clear-cloud`）后，主动删掉 `counts.env`，让下一次 `status` 回退现算并触发守护重载时重建：

```sh
# 每个写名单的命令末尾
rm -f "$DATA/counts.env"
```

**验证**
- `adb shell 'time sh adblock.sh status'` → 期望 < 60ms（缓存命中），冷启动（删 `counts.env`）仍是一次全量扫描，可接受。
- 面板首屏用 Chrome DevTools 的 `ksu.exec` 耗时打点，期望 `status` 往返从 ~500ms 降到 < 100ms。
- 一致性：改规则 → 立即开面板 → 计数应等于 `wc -l` 的实际值（因为 `counts.env` 已被删，走回退分支）。

**回归与兼容**
- 旧守护不写 `counts.env`，脚本自动回退到现算，行为不变。
- 守护重启后 `counts.env` 可能残留旧值 → 在 `run()` 开头先 `os.Remove`，由首次重载重建。
- `clear-cloud` 会替换四个规则文件，务必也删缓存，否则面板显示旧条数最长 15 秒。

---

## 12. 开机窗口零拦截；升级不停旧守护（二进制换了、进程还是旧的）；`ARCH` 为空照装 arm64

**位置**
- 模块根目录**没有** `post-fs-data.sh`；`service.sh:8-11`（`until boot_completed; sleep 2; done; sleep 5`）
- `customize.sh`（全文无 `--stop`）、`customize.sh:6`（`if [ "$ARCH"!= "arm64"] && [ "$ARCH"!= ""]`）
- `daemon/main.go:23`（`daemonVersion`）与 `module.prop:3` 无关联校验

**根因**
1. 过滤链要等 `sys.boot_completed` + 5s 才装，之前所有开机自启 App 的 DNS/SNI 全裸奔；广告 SDK 在启动阶段就把素材拉完了，用户体感「开机后先看到广告」。
2. KSU/Magisk 刷入新版本时，旧守护（旧二进制）仍在内存里跑，脚本、面板已是新的：`parse-rules` 检测（`adblock.sh` 里 `grep -q "parse-rules" "$BIN"`）看的是**文件**，跑起来的是**旧进程**，于是出现「脚本以为新版、行为是旧版」。`daemon.log` 的 `started: version=` 是唯一线索，但没人看。
3. `ARCH` 为空时条件为假 → 继续安装 arm64 二进制；x86/x86_64 模拟器或少数设备装上就是「模块损坏」，而且没有任何提示。

**改法**

新增 `post-fs-data.sh`（尽早装链）：

```sh
#!/system/bin/sh
MODDIR=${0%/*}
DATA=/data/adb/nora_adblock
[ -f "$DATA/config"] || exit 0
grep -q '^ENABLED=1' "$DATA/config" 2>/dev/null || exit 0
# post-fs-data 阶段 /data 已挂载、netfilter 可用；守护自己开队列并装链。
# 失败不阻塞开机：service.sh 仍会在 boot_completed 后拉起并自愈。
"$MODDIR/nora-adblockd" --start >/dev/null 2>&1 &
```

配套（Go，需源码同步）给链加自愈，避免 post-fs-data 早期 `iptables` 未就绪导致「running 但零过滤」：

```go
// daemon/main.go slowTick 末尾
if!chainHooked() {
logf("chain missing (early boot?), re-applying rules")
applyRules(d.cfg, d.currentExemptUIDs(), d.bpPresent.Load())
}

func chainHooked() bool {
for _, bin:= range iptablesBins() {
if runCmd(bin, hookCheckCommand()) == nil {
return true
}
}
return false
}
```

`customize.sh` 收尾停旧守护 + 版本对账：

```sh
# customize.sh:162 之后
if [ -x "$MODPATH/nora-adblockd"] && [ -f "$DATA/daemon.pid"]; then
"$MODPATH/nora-adblockd" --stop >/dev/null 2>&1
i=0
while [ "$i" -lt 25] && [ -d "/proc/$(cut -d' ' -f1 "$DATA/daemon.pid" 2>/dev/null)"]; do
sleep 0.2; i=$((i + 1))
done
ui_print "- 已停止旧守护进程；重启后由新版本接管（未重启前不拦截）"
fi
```

`ARCH` 判定与二进制架构双校验：

```sh
# customize.sh:6 替换
[ -z "$ARCH"] && ARCH=$(getprop ro.product.cpu.abi 2>/dev/null)
case "$ARCH" in
arm64*|aarch64);;
*) abort "仅支持 arm64 设备（当前: $ARCH）";;
esac
if! head -c 64 "$MODPATH/nora-adblockd" 2>/dev/null | grep -q 'ELF 64-bit.*aarch64\|ELF 64-bit LSB.*AArch64'; then
abort "二进制不是 aarch64（包损坏？）"
fi
```

版本对账（脚本侧即可）：`status` 输出二进制版本，面板与 `module.prop` 比对不一致时提示重启。

```sh
# adblock.sh status 内
echo "daemon_bin_version=$("$BIN" --version 2>/dev/null | head -1 | tr -d ' \r\n')"
echo "running_version=$(grep -m1 'started: version=' "$DATA/daemon.log" 2>/dev/null | sed 's/.*version=\([^]*\).*/\1/')"
```

（`--version` 需 Go 侧补一个 case，输出 `daemonVersion`；未补时该行为空，不影响其他键。）

**验证**
- 冷启动：`adb reboot`，`adb shell 'logcat -d | grep -m1 boot_completed'` 之后立刻 `iptables -t mangle -S OUTPUT | grep NORA_ADBLOCK` → 期望在桌面出现前就有跳转（post-fs-data 生效）；若 ROM 早期 netfilter 未就绪，15s 内自愈日志出现 `chain missing... re-applying`。
- 升级：旧版运行时直接 `adb install` 新包（不重启）→ 期望 `customize.sh` 打印「已停止旧守护」，`ps -A | grep nora-adblockd` 为空；重启后 `daemon.log` 的 `started: version=` 与新 `module.prop` 一致。
- 架构：在 x86_64 模拟器上 `adb shell su -c 'sh customize.sh'`（或直接刷包）→ 期望 abort 并给出当前 ARCH。

**回归与兼容**
- `post-fs-data.sh` 需要 `chmod 755`，并在 `customize.sh` 里加进 chmod 列表；KSU 与 Magisk 都会执行它（APatch 也支持）。
- 早期启动的守护可能比 `/data/adb/box/run/box.pid` 更早，BoxProxy 检测会判 absent → 15s 后 `slowTick` 复查并翻转，多一次 `applyRules`，可接受（§2 的源码同步里已改成按 pid 文件判定）。
- `head -c 64 | grep aarch64` 依赖 ELF 头可读；strip 后的 Go 二进制 ELF 头仍含 `AArch64`，实测通过。
- 升级「已停止旧守护」意味着**刷完不重启就没有拦截**，必须在安装结尾明确提示（文案已给），否则用户以为升级即生效。

---

## 13. 卸载残留链与「卸载即删名单」

**位置**
- `uninstall.sh:8-13`（`-D OUTPUT` 只执行一次）、`uninstall.sh:17`（`rm -rf /data/adb/nora_adblock`）
- `adblock.sh:110-125`（`clear_chain_shell` 的 `while i<4`）

**根因**
1. 跳转若被插过两次（`hookCommand` 用 `-I OUTPUT 1`，`applyRules` 里 check 失败就再插一次），`-D` 一次只删一条，剩下的跳转指向已被 `-F` 清空、`-X` 删除失败的链——`-X` 会因「chain still referenced」失败，留下 `OUTPUT → NORA_ADBLOCK` 的空跳转。功能上不拦了，但残留规则会一直存在到用户手动清理，且下次安装 `-N` 失败、`-F` 成功，行为仍对——属于「脏但能用」，排障时容易误导。
2. 卸载直接 `rm -rf` 数据目录，用户自建名单（`user_whitelist.txt` / `user_blocklist.txt`）与云端缓存一起没了；README 只说「想留的提前拷出来」，实际上卸载脚本运行在用户看不到输出的时机。

**改法**

```sh
# uninstall.sh:8-13 替换
for bin in iptables ip6tables; do
command -v "$bin" >/dev/null 2>&1 || continue
i=0
while [ "$i" -lt 8]; do
"$bin" -w -t mangle -D OUTPUT -j NORA_ADBLOCK 2>/dev/null || break
i=$((i + 1))
done
"$bin" -w -t mangle -F NORA_ADBLOCK 2>/dev/null
"$bin" -w -t mangle -X NORA_ADBLOCK 2>/dev/null
done
```

```sh
# uninstall.sh 删除数据目录之前
BK="/data/local/tmp/nora_adblock_backup_$(date +%Y%m%d-%H%M 2>/dev/null)"
mkdir -p "$BK" 2>/dev/null
cp -f /data/adb/nora_adblock/user_blocklist.txt /data/adb/nora_adblock/user_whitelist.txt \
/data/adb/nora_adblock/config "$BK"/ 2>/dev/null
[ -f "$BK/user_blocklist.txt"] && echo "名单已备份到 $BK（重装后可拷回）"
rm -rf /data/adb/nora_adblock
```

`clear_chain_shell` 的循环次数同样从 4 提到 8。

**验证**
- `adb shell 'iptables -t mangle -I OUTPUT 1 -j NORA_ADBLOCK'` 手工插两条后卸载 → 期望 `iptables -t mangle -S OUTPUT | grep -c NORA_ADBLOCK` 为 0，`-X` 无残留链。
- 卸载后 `/data/local/tmp/nora_adblock_backup_*` 存在且包含两份名单；重装后手工拷回，`status` 的 `user_rules` 与备份一致。

**回归与兼容**
- 备份目录在 `/data/local/tmp`（shell 可写，重启不清），不占模块数据目录；用户清 `/data/local/tmp` 会丢备份，文案里要写明。
- 循环 8 次足够覆盖任何重复插入；`|| break` 保证链不存在时不空转。

---

## 14. 两个队列各 8192 槽 + fail-open：队列打满时静默全放行且无任何指标

**位置**
- `daemon/main.go:379-390`（`MaxQueueLen: 8192`、`MaxPacketLen: 0xFFFF`、`Flags: NfQaCfgFlagFailOpen | NfQaCfgFlagUIDGid`）

**根因**
FailOpen 语义是「队列满/无人监听 → 内核直接放行」，这对可用性是对的（守护挂了不会断网），但它同时意味着**过载时拦截静默失效**：一瞬间的流量尖峰（视频 App 冷启动、批量并发）把 8192 个包塞满，多余的包不经任何判断直接出去，面板仍显示「运行中、今日拦截 N」。`MaxPacketLen 0xFFFF` 让每槽理论上可占 64KB，最坏 8192×64KB 的内核内存，低内存机型上会先触发 OOM 而不是丢包。

**改法（Go，需源码同步）**

```go
nf, err:= nfqueue.Open(&nfqueue.Config{
NfQueue: num,
MaxQueueLen: 4096, // 4096 × 典型 1.5KB ≈ 6MB，尖峰更易触发 FailOpen 而非 OOM
MaxPacketLen: 2048, // 我们只看 ClientHello/Host 前 2KB，无需全包
Copymode: nfqueue.NfQnlCopyPacket,
Flags: nfqueue.NfQaCfgFlagFailOpen | nfqueue.NfQaCfgFlagUIDGid,
})
```

注意：`MaxPacketLen` 变小会让 `pi.payload` 被截断——DNS 查询通常 < 512B，ClientHello 可能 > 2KB，但 §7 的重组缓冲本来就是按 2KB 上限设计的，语义一致；若担心截断，保持 0xFFFF 只调 `MaxQueueLen` 也可接受（先做小改动）。

指标暴露（脚本侧即可读内核计数）：

```sh
# adblock.sh status 内
for q in 0 1; do
line=$(awk -v q="$q" '$1==q {print $0}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null)
case "$line" in
'') echo "queue_${q}_drops=0";;
*) echo "queue_${q}_drops=$(printf '%s\n' "$line" | awk '{print $(NF-2)}')";;
esac
done
```

（`/proc/net/netfilter/nfnetlink_queue` 的字段顺序随内核版本变化，落地时先 `cat` 一次确认列号，再写死取值位置；取不到就输出 0 并在面板隐藏该行。）

面板在 `queue_*_drops` 增长时显示「队列丢包 N（过载时放行）」。

**验证**
- 压测：`adb shell 'for i in $(seq 1 200); do curl -s https://<允许域>/ & done'`，观察 `nfnetlink_queue` 的 drop 列与 `status` 的 `queue_0_drops`；期望数值增长但网络不断（FailOpen 生效）。
- 内存：`adb shell 'dumpsys meminfo | grep -i nfqueue'` 或 `slabtop -o | grep nf_conntrack`，RSS 与 slab 在 4KB/槽配置下应显著低于 8192 槽。

**回归与兼容**
- `MaxPacketLen` 改小后，`parseTLSServerName` 在 ClientHello > 2KB 时永远拿不到完整 SNI → 会被判「不确定 → 放行」，等于把这些连接排除在拦截外。**建议保守：只把 `MaxQueueLen` 降到 4096，`MaxPacketLen` 保持 0xFFFF**，两者分开上线并各自观测。
- FailOpen 是安全网，不要为了「更严格」改成 FailClose：守护崩溃时 FailClose 会让整机断网。
- `/proc/net/netfilter/nfnetlink_queue` 在部分 ROM 上不可读，脚本必须容错（上面的 `case` 已处理）。

---

## 15. 零散小项（一起改，避免下次再踩）

| 位置 | 问题 | 改法 |
|---|---|---|
| `action.sh:11,20`、`customize.sh:138,146` | `pm list packages \| grep -q "$WEBUI_PKG"`，包名里的 `.` 是正则通配，可能匹配到别的包（如 `ioXgithubXa13e300Xksuwebui...`） | 全部改 `grep -qF "$WEBUI_PKG"`；或 `pm list packages "$WEBUI_PKG" \| grep -qx "package:$WEBUI_PKG"` |
| `customize.sh:142-145` | `cp` 后直接 `pm install`，失败静默，且安装的是包内 APK（无签名校验） | `pm install` 失败时 `ui_print` 明确提示手动安装；在 README 注明 `webui.apk` 的 sha256，便于核对来源 |
| `index.html:525-532` | `b64encode` 逐字节拼接，200KB 名单可感知卡顿 | 已并入 §3 的 `CH=0x8000` 数组 + `join` 版本 |
| `adblock.sh:113` | `clear_chain_shell` 最多删 4 条跳转 | 提到 8（与 §13 一致） |
| `data/config:16` `PROXY_UIDS=0` | 配置里写死 `0`，但 `setupCommands` 用的是 `exemptUIDSet` 解析结果；改 BoxProxy 包名时 `PROXY_UIDS` 不生效，容易误导排障 | README 注明「`PROXY_UIDS` 仅作默认值，实际以 `PROXY_PACKAGES` 解析为准」，或解析失败时回退读该键 |
| `README.md` 版本记录 | v 1.2.12 未记录 BoxProxy 判定方式变更（装→在跑） | 补一条：Box 未运行时不再下发 mark/uid 豁免，升级后首次开机会重写 `boxproxy.state` |

---

## 附录 A：发布顺序（必须按此顺序，否则会互相打架）

1. **脚本先行（1.2.13，兼容 1.2.11/1.2.12 二进制）**：§1 脚本段（读两字段 pid + cmdline 校验）、§2 脚本段、§3、§4、§5、§10、§13、§15。这批改完，旧守护照样能被正确判活/停止。
2. **Go 同步（1.3.0）**：先补仓库到 1.2.12（boxproxy.go 的 box.pid 逻辑），再落 §1 Go 段、§2 `Blocked()`、§6、§7、§8、§9、§11 `counts.env`、§12 `chainHooked`、§14。
3. **面板（与 1.3.0 同包）**：§3 分块保存（需后端新命令）、§10 `busy` 状态、§11 计数行、§12 版本提示、§14 队列丢包行。
4. **云端规则仓（ad-dns-rules）**：把 DoH/DoT 端点、常见 OTA 主机按 §8/§2 的取舍写进 `blocklist.txt` / `whitelist.txt`，让存量用户不必刷包就能修正误杀。

## 附录 B：一轮验收清单（逐条打勾再发版）

```sh
# 基础
adb shell 'sh /data/adb/modules/nora_adblock/adblock.sh status' # running=1 / rules>100000 / daemon_bin_version 与 module.prop 一致
adb shell 'iptables -t mangle -S NORA_ADBLOCK | grep -c NFQUEUE' # SNI+QUIC+DNS 开启时为 9
# 拦截 / 放行
adb shell 'dig +short ads.example.com' # 空（被拦）
adb shell 'dig +short www.baidu.com' # 有结果（放行）
adb shell 'sh adblock.sh allow ads.example.com; dig +short ads.example.com' # 立刻有结果
# 误拦回归
adb shell 'sh adblock.sh recent | head' # 看是否拦了 wechat/alipay/ota 类域名
# 掉电/重启
adb reboot && adb shell 'ps -A | grep nora-adblockd' # 起来的是新版本，pid 两字段
# 面板
# 打开面板 → 切 5 个开关 → 状态与 config 一致 → 保存 4 万行名单不失败 → 「最近拦截」放行按钮生效
```

## 附录 C：20 项与章节对照

| # | 问题 | 章节 | 侧 |
|---|---|---|---|
| 1 | 脚本 kill -9 裸 PID / 判活误判 | §1 | 脚本 |
| 2 | Go stop/status 裸 PID、先清链后发信号 | §1 | Go |
| 3 | `@@\|\|` 反转成拦截 | §2/§3 | 脚本 |
| 4 | 云端放行压死用户拦截 | §2 | Go |
| 5 | 安全白名单整域放行 | §2 | 数据 |
| 6 | 面板单参数塞 256KB → E2BIG | §3 | 面板+脚本 |
| 7 | 面板拼 shell 未校验域名（非注入，但会改错目标） | §3 | 面板 |
| 8 | 规则写盘无失败检查 | §4 | 脚本 |
| 9 | 下载无大小上限 | §4 | 脚本 |
| 10 | 配置锁失败被吞 | §5 | 脚本 |
| 11 | `ENABLED` 不回滚 | §5 | 脚本 |
| 12 | SNI 端口表两处漂移 | §6 | Go |
| 13 | connbytes 1:8 + 分片绕过 | §7 | Go |
| 14 | DNS 只拦 53 / DoT / DoH / TCP 5s | §8 | Go+规则 |
| 15 | verdict 错误被吞 | §9 | Go |
| 16 | 每小时检查覆盖 cloud_status | §10 | 脚本+面板 |
| 17 | status 7-8 次全量 grep | §11 | 脚本+Go |
| 18 | 开机窗口 + 升级不停旧守护 + ARCH 空 | §12 | 脚本+Go |
| 19 | 卸载残留链 / 删名单 | §13 | 脚本 |
| 20 | 8192 槽 + fail-open 静默放行 | §14 | Go+脚本 |

---

> 来源：用户 2026-12-06 15:28 于聊天中粘贴（发了两遍，内容相同）。已存为工作文件，供后续按节实施与验收。
