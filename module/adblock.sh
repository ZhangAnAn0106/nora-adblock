#!/system/bin/sh
# 广告拦截 WebUI 后端： sh adblock.sh <命令> [参数]
# 命令: status | recent | log | allow <域名> | get-userwhite | get-userblock
#       save-userwhite <base64> | save-userblock <base64>
#       list-begin <white|block|doh> | list-chunk <white|block|doh> <base64块> | list-commit <white|block|doh>
#       set <ENABLED|DNS_FILTER|SNI_FILTER|QUIC_FILTER|LOGGING|CLOUD_RULES|CLOUD_AUTO|THEME_MODE|MONET|LIQUID_GLASS|BLUR|DOT_FILTER|DOH_FILTER|DOH_WATCH|SNI_REASM|QUIC_MODE|QUIC_EXEMPT_PACKAGES|CLOUD_INTERVAL_HOURS|BLOCK_OBSERVE|BLOCK_OBSERVE_KEEP|BLOCK_OBSERVE_UID|TEMP_ALLOW_MIN|APPEAL_ENABLE|CONN_LOG|CONN_LOG_KEEP|CONN_LOG_MAX> <值> | start | stop
#       restart | force-restart | ensure | force-stop | daemon-state | dot-source | self-check | diag-export
#       dot-precheck | doh-check | doh-watch
#       get-sources | save-sources <base64> | update-rules | sources-status | clear-cloud
#       get-observe [小时] | temp-allow <域名> [分钟] | appeal <域名> | appeals | conn-log [条数]
# 云端规则 (v1.0.7): update-rules 按 rule_sources.txt 拉 https 源, 解析后合并去重
# 写 blocklist.txt / whitelist.txt (内置快照已移除, 仓库里只有空占位)。
# 自建源主路走 jsDelivr, 失败时按顺序试国内镜像 (quantil/fastly)、
# Cloudflare 中转、备路 raw; 更新前先探本机代理, 代理可用时下载走代理。
# 计数数据源: $DATA/blocked_stats (与日志开关无关); daemon.log/blocked.log 受 LOGGING 管辖
MODDIR=${0%/*}
DATA=/data/adb/nora_adblock
BIN="$MODDIR/nora-adblockd"

# 1.3.6 P0：升级包/手工解压可能保留 0660 无执行位（1.3.5 包内脚本存
# 0660）；守护入口统一补一次。
ensure_bin_exec() {
  [ -f "$BIN" ] || return 1
  [ -x "$BIN" ] || chmod 755 "$BIN" 2>/dev/null
  [ -x "$BIN" ] || return 1
}

CFG="$DATA/config"
SOURCES="$DATA/rule_sources.txt"
CLOUD_STATUS="$DATA/cloud_status.txt"

cfg_get() {
  grep "^$1=" "$CFG" 2>/dev/null | head -1 | cut -d= -f2
}

# 缺键时的默认值必须与守护的 DefaultConfig 一致，否则面板显示与实际行为相反
cfg_get_or() { # $1=键 $2=默认值
  _cgv=$(cfg_get "$1")
  case "$_cgv" in '') echo "$2" ;; *) echo "$_cgv" ;; esac
}

# Config writes used to share one "$CFG.tmp" file with no lock: two
# panel writes racing each other could clobber the temp file and lose
# one switch. Now each write uses its own temp file and a mkdir lock
# (with a dead-holder stale check, same pattern as the cloud lock).
cfg_lock() {
  lock="$CFG.lock"
  i=0
  empty=0
  while ! mkdir "$lock" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -ge 50 ] && return 1
    holder=$(cat "$lock/holder" 2>/dev/null)
    case "$holder" in
      '')
        # mkdir 成功到 holder 写入之间有窗口；不要立刻删，先让持锁者写完。
        # 连续 5 次（约 0.5s）仍为空，才按死锁清掉。
        empty=$((empty + 1))
        [ "$empty" -lt 5 ] && { sleep 0.1; continue; }
        rm -rf "$lock" 2>/dev/null
        empty=0
        continue
        ;;
      *[!0-9]*)
        rm -rf "$lock" 2>/dev/null
        empty=0
        continue
        ;;
      *)
        empty=0
        kill -0 "$holder" 2>/dev/null || { rm -rf "$lock" 2>/dev/null; continue; }
        ;;
    esac
    sleep 0.1
  done
  echo "$$" > "$lock/holder"
  return 0
}
cfg_unlock() {
  # 先清 trap：cfg_set 里挂的 EXIT/INT/TERM 指向这把锁，函数返回后
  # 必须清掉，否则后续命令退出时会误删别人的锁（§5）。
  trap - EXIT INT TERM 2>/dev/null
  rm -rf "$CFG.lock" 2>/dev/null
}

# §5：拿不到锁是错误，不再 `|| true` 吞掉。两个面板请求并发时，
# 后到的必须报错返回，而不是各自写临时文件、后写覆盖先写丢开关。
cfg_set() {
  if ! cfg_lock; then
    echo "error: config busy (another panel write in progress)" >&2
    return 1
  fi
  trap 'cfg_unlock' EXIT INT TERM
  tmp="$CFG.tmp.$$"
  grep -v "^$1=" "$CFG" 2>/dev/null > "$tmp" || : > "$tmp"
  printf '%s=%s\n' "$1" "$2" >> "$tmp" || { rm -f "$tmp"; cfg_unlock; return 1; }
  sync
  if ! mv "$tmp" "$CFG"; then rm -f "$tmp"; cfg_unlock; return 1; fi
  cfg_unlock
  return 0
}

count_domains() {
  [ -f "$1" ] || { echo 0; return; }
  grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1" 2>/dev/null | wc -l | tr -d ' '
}

# §11：计数只读缓存。守护进程每次热重载后把各名单条数写进 counts.env
# （1.3.0 起），status 直接读它，不再每次现算 12 万行 ×7 遍。
# 文件缺失/键缺失/不是数字时回退现算，旧守护照样工作。
counts_cached() { # $1=键名 $2=回退文件
  # 1.4.0：counts.env 比名单旧时必须现算，否则面板长期显示旧条数。
  if [ -f "$DATA/counts.env" ] && [ -f "$2" ] && [ "$2" -nt "$DATA/counts.env" ]; then
    count_domains "$2"; return 0
  fi
  _v=$(grep -m1 "^$1=" "$DATA/counts.env" 2>/dev/null | cut -d= -f2-)
  case "$_v" in ''|*[!0-9]*) count_domains "$2" ;; *) echo "$_v" ;; esac
}

file_bytes() {
  [ -f "$1" ] && wc -c < "$1" 2>/dev/null | tr -d ' ' || echo 0
}

# §2/§3：校验并归一化一份用户名单文件为纯域名（每行一条）。
# kind=white|block。AdGuard 例外语法 @@||domain^ 在放行名单里等价于
# 纯域名；但在拦截名单里出现就是语义反转（想放行却写成了拦截），
# 直接失败、文件不动。成功时文件被原地替换为归一化结果，返回 0；
# 失败返回 1 且原文件不动。save-user* 与 list-commit 共用这一份，
# 避免两套校验漂移。
validate_list() {
  _kind=$1
  _f=$2
  LC_ALL=C awk -v kind="$_kind" '
    { gsub(/^[ \t]+|[ \t]+$/, "", $0)
      if ($0 == "" || substr($0,1,1) == "#" || substr($0,1,1) == "!") next
      exc = 0
      if (substr($0,1,4) == "@@||") { exc = 1; $0 = substr($0,5) }
      else if (substr($0,1,2) == "||") $0 = substr($0,3)
      else if (substr($0,1,1) == "|") $0 = substr($0,2)
      p = index($0, "^"); if (p) $0 = substr($0, 1, p - 1)
      p = index($0, "$"); if (p) $0 = substr($0, 1, p - 1)
      if ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "::") d = $2
      else if (NF == 1) d = $1
      else exit 1
      if (d == "") exit 1
      d = tolower(d)
      if (substr(d, length(d), 1) == ".") d = substr(d, 1, length(d) - 1)
      if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) exit 1
      if (exc && kind == "block") exit 1
      print d
    }' "$_f" > "$_f.norm" 2>/dev/null || return 1
  mv "$_f.norm" "$_f"
}

# 支付/OTA 域硬拒绝：doh-check 与面板 list-commit 共用同一份守卫。
# 1.3.2 只有 doh-check 查，面板保存直接写文件，能把 alipay.com 存进端点表。
doh_deny_hit() { # $1=文件；命中则输出该行（供报错），未命中输出空
  grep -Eio '(^|\.)(alipay|tenpay|unionpay|wechat|weixin|xiaomi|oppo|oneplus|mi|heytap)\.com$' "$1" 2>/dev/null | head -1
}
PIDFILE="$DATA/daemon.pid"

# §1：pid 文件有两种格式——旧 "123"、新 "123 987654"（pid +
# /proc/<pid>/stat 的 starttime，1.3.0 起）。只取第一行、只去行尾
# \r，绝不能 tr -d 空格：那会把 "123 987654" 并成 "123987654"。
pidfile_pid() {
  pid=$(sed -n '1p' "$PIDFILE" 2>/dev/null | tr -d '\r')
  pid=${pid%% *}
  case "$pid" in ''|*[!0-9]*) return 0 ;; esac
  echo "$pid"
}

# 确认 pid 确实属于本模块守护进程：/proc/<pid>/exe 必须是本模块的
# 二进制（去掉覆盖安装后 " (deleted)" 后缀再比；被覆盖的旧进程仍
# 算“自家守护”，只是不是当前二进制——归属与新旧是两回事）。
# cmdline 子串匹配已废弃：grep/日志命令的命令行里出现 nora-adblockd
# 也会被当成守护（1.3.3 假停的帮凶之一）。exe 读不到时判为
# 「不属于我们」，宁可不杀，也不能赌 PID。
daemon_pid_owned() {
  _p=$1
  [ -n "$_p" ] || return 1
  [ -d "/proc/$_p" ] || return 1
  _exe=$(readlink "/proc/$_p/exe" 2>/dev/null)
  [ -n "$_exe" ] || return 1
  _exe=${_exe% (deleted)}
  _want=$(readlink -f "$BIN" 2>/dev/null); [ -n "$_want" ] || _want=$BIN
  [ "$_exe" = "$_want" ] || [ "$_exe" = "$BIN" ]
}

# 三路枚举所有自家守护进程：pidfile pid（归属校验通过才算）+
# pidof + /proc 全扫，去重。pidfile 丢了/指死 pid 时，后两路兜底；
# pidof 的结果同样过归属校验（同名进程不一定是我们的二进制）。
daemon_pids() {
  {
    _pp=$(pidfile_pid)
    if [ -n "$_pp" ] && daemon_pid_owned "$_pp"; then echo "$_pp"; fi
    if command -v pidof >/dev/null 2>&1; then
      for _n in nora-adblockd nora_adblockd; do
        for _pf in $(pidof "$_n" 2>/dev/null); do
          daemon_pid_owned "$_pf" && echo "$_pf"
        done
      done
    fi
    for _d in /proc/[0-9]*; do
      [ -d "$_d" ] || continue
      _dp=${_d#/proc/}
      daemon_pid_owned "$_dp" && echo "$_dp"
    done
  } | awk 'NF && $1 ~ /^[0-9]+$/ && !seen[$1]++'
}

current_pid() {
  pid=$(pidfile_pid)
  [ -n "$pid" ] || return 0
  daemon_pid_owned "$pid" && echo "$pid"
}

is_running() {
  [ -n "$(current_pid)" ]
}

# 最后一条 started 行才是“现在在跑什么”；旧版 grep -m1 取到最老一行，
# 真机显示 1.0.6 就是这么来的。1.3.4 M1：daemon.log 轮转后回退读
# daemon.log.1（.1 先传，daemon.log 后传，最后一条匹配才是最新的）。
# 只传存在的文件：awk 遇到不存在的第一个文件会直接 fatal，第二个
# 文件根本不读（沙箱 GNU awk 实测 rc=2），回退就失效了。
latest_started_version() {
  _lf=""
  [ -f "$DATA/daemon.log.1" ] && _lf="$DATA/daemon.log.1"
  [ -f "$DATA/daemon.log" ] && _lf="$_lf $DATA/daemon.log"
  [ -n "$_lf" ] || return 0
  awk '/started: version=/ {
         v=$0
         sub(/^.*started: version=/, "", v)
         sub(/[ \t\r].*/, "", v)
       }
       END { if (v != "") print v }' $_lf 2>/dev/null
}

# running_version：仅在当前守护在跑时用 pidfile 第三字段；否则返回
# 空（调用方判 skip）。与 latest_started_version 不同：它不依赖日志，
# 日志轮转/删了也不影响；但旧进程在跑时返回空（不是当前二进制），
# 自检据此判 warn——这正是 1.3.3 黄条要暴露的状态。
running_version() {
  current_daemon_ok || return 1
  pidfile_version
}

# 二进制版本：先 grep "parse-rules" 确认二进制认得 --version（1.3.0 起
# 的子命令；旧二进制没有这个 case 会落进默认分支直接启动守护，绝不能
# 裸调 --version），再校验输出确为 x.y.z 形才认。
binary_version() {
  ensure_bin_exec || return 1
  grep -q "parse-rules" "$BIN" 2>/dev/null || return 1
  _bv=$("$BIN" --version 2>/dev/null | head -1 | tr -d ' \r\n')
  case "$_bv" in
    [0-9]*.[0-9]*.[0-9]*) echo "$_bv" ;;
    *) return 1 ;;
  esac
}

module_version() {
  grep -m1 '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2- | tr -d ' \r'
}

# daemon.pid 第三字段（pid starttime version）；旧 1.2.11 只有两字段。
pidfile_version() {
  sed -n '1p' "$PIDFILE" 2>/dev/null | awk '{print $3}'
}

# pid 是否仍映射“当前这份”二进制。覆盖安装后 /proc/<pid>/exe 会带
# " (deleted)"；路径不同也判失效。这是旧 start_daemon 漏掉的关键。
daemon_pid_is_current() {
  _p=$1
  [ -n "$_p" ] || return 1
  _want=$(readlink -f "$BIN" 2>/dev/null); [ -n "$_want" ] || _want=$BIN
  _exe=$(readlink "/proc/$_p/exe" 2>/dev/null)
  case "$_exe" in
    *"(deleted)") return 1 ;;
    "$_want"|"$BIN") : ;;
    *) return 1 ;;
  esac
  _pv=$(pidfile_version)
  _bv=$(binary_version)
  [ -n "$_pv" ] && [ -n "$_bv" ] && [ "$_pv" = "$_bv" ]
}

current_daemon_ok() {
  _p=$(current_pid) || return 1
  daemon_pid_is_current "$_p"
}

# wait_stopped polls until NO self daemon is left (pidfile path AND
# /proc scan): $1 = max polls of 0.2s (default 25 ≈ 5s). v1.0.6 bug: set only slept
# 1s after --stop (which merely sends SIGTERM); a slow-exiting old
# daemon still looked "running", start_daemon then skipped starting a
# new one, and when the old daemon finally exited it took the rules
# chain with it — filtering and blocking stats all silently stopped.
# Only the ENABLED on/off path (and start/stop) still pays
# this wait; filter switches are hot since v1.0.8 and never restart
# the daemon.
# 1.3.4: 只看 pidfile 是 1.3.3 黄条的根因——pidfile 丢了/指死 pid 时
# 立刻返回“已停止”，旧进程却还在跑，stop_daemon 就谎报成功。
# 现在以 daemon_pids()（三路枚举）为准。
wait_stopped() {
  n=${1:-25}
  i=0
  while [ "$i" -lt "$n" ]; do
    [ -z "$(daemon_pids)" ] && return 0
    sleep 0.2
    i=$((i + 1))
  done
  [ -z "$(daemon_pids)" ]
}

# wait_pids_gone 等一批指定 pid 全部消失：$1=pid 列表（空格/换行分隔），
# $2=最大轮询次数（0.2s/次，默认 50≈10s）。僵尸（state=Z）算已死：
# /proc 仍在但进程不会再跑，kill 也杀不死它，等它没有意义。
wait_pids_gone() {
  _wps=$1
  n=${2:-50}
  i=0
  while [ "$i" -lt "$n" ]; do
    _alive=0
    for _wp in $_wps; do
      [ -d "/proc/$_wp" ] || continue
      _st=$(sed 's/^.*) //' "/proc/$_wp/stat" 2>/dev/null | awk '{print $1}')
      case "$_st" in Z|'') ;; *) _alive=1; break ;; esac
    done
    [ "$_alive" = "0" ] && return 0
    sleep 0.2
    i=$((i + 1))
  done
  return 1
}

# shell 侧清链: 与守护 teardownCommands 等价 (删 OUTPUT 跳转、-F、-X
# 自建链), iptables 与 ip6tables 都做。只在守护自己没能清链的兜底
# 路径里用 (正常退出时守护已清, 这里是幂等的重复劳动)。
clear_chain_shell() {
  for b in iptables ip6tables; do
    command -v "$b" >/dev/null 2>&1 || continue
    i=0
    while [ "$i" -lt 8 ]; do
      "$b" -w -t mangle -D OUTPUT -j NORA_ADBLOCK 2>/dev/null || break
      i=$((i + 1))
    done
    "$b" -w -t mangle -F NORA_ADBLOCK 2>/dev/null
    "$b" -w -t mangle -X NORA_ADBLOCK 2>/dev/null
    i=0
    while [ "$i" -lt 8 ]; do
      "$b" -w -t filter -D OUTPUT -j NORA_ADBLOCK_REJ 2>/dev/null || break
      i=$((i + 1))
    done
    "$b" -w -t filter -F NORA_ADBLOCK_REJ 2>/dev/null
    "$b" -w -t filter -X NORA_ADBLOCK_REJ 2>/dev/null
  done
}

# 链是否已清干净: 以 OUTPUT 里查不到跳转为准 (任一协议栈还挂着都算没清)。
chain_gone() {
  for b in iptables ip6tables; do
    command -v "$b" >/dev/null 2>&1 || continue
    if "$b" -w -t mangle -C OUTPUT -j NORA_ADBLOCK 2>/dev/null; then
      return 1
    fi
    if "$b" -w -t filter -C OUTPUT -j NORA_ADBLOCK_REJ 2>/dev/null; then
      return 1
    fi
  done
  return 0
}

# stop_daemon 的兜底阶梯 (v1.1.0): --stop 只是发信号, 守护若卡在
# 队列关闭等路径上退不出来, 以前等满约 5 秒就只报 error 收场——
# config 已是 ENABLED=0、守护却还活着还在拦 (真机「总开关关不掉」)。
# 现在逐级加压, 全部做完并校验通过才算停成功:
#   --stop → 等约 5 秒 → 对 pid 直发 TERM → 等约 2 秒 → kill -9 →
#   shell 自己清链 → 校验进程已死且链已消失 → 清残留 pid 文件。
stop_daemon() {
  ensure_bin_exec && "$BIN" --stop >/dev/null 2>&1
  if wait_stopped; then
    # 守护正常退出时自己删 pid 文件；若它没删（被 -9、崩溃、或测试
    # 用的替身进程），这里收尾。wait_stopped 已确认没有活着的自家
    # 守护，所以 pid 文件若还在，指向的必是已死/非自家 pid，删了安全。
    _sp=$(pidfile_pid)
    if [ -n "$_sp" ] && ! daemon_pid_owned "$_sp"; then
      rm -f "$PIDFILE"
    fi
    return 0
  fi
  # pidfile 单路径失效时（丢了/指死 pid），三路枚举全部候选再动手。
  _pids=$(daemon_pids)
  for pid in $_pids; do kill -TERM "$pid" 2>/dev/null; done
  if wait_stopped 15; then
    clear_chain_shell
    rm -f "$PIDFILE"
    chain_gone
    return $?
  fi
  _pids=$(daemon_pids)
  for pid in $_pids; do kill -9 "$pid" 2>/dev/null; done
  wait_pids_gone "$_pids" 10
  clear_chain_shell
  if [ -n "$(daemon_pids)" ]; then
    echo "error: daemon still running after forced stop (pids=$(daemon_pids | tr '\n' ' '))" >&2
    return 1
  fi
  rm -f "$PIDFILE"
  if ! chain_gone; then
    echo "error: chain NORA_ADBLOCK still hooked after cleanup" >&2
    return 1
  fi
  return 0
}

start_daemon() {
  ensure_bin_exec || { echo "error: binary missing or not executable: $BIN" >&2; return 1; }
  # 先扫全部候选：恰好 1 个 current 且 0 个 stale 才直接返回 0；
  # 有任何 pid 就先停干净（pidfile 丢了也一样），停不掉拒绝启动。
  # 注意：current_pid 空 pid 时仍返回 0，不能用 if _p=$(current_pid) 判。
  _all=$(daemon_pids)
  _cur=0; _stale=0
  for _p in $_all; do
    if daemon_pid_is_current "$_p"; then _cur=$((_cur + 1)); else _stale=1; fi
  done
  if [ "$_cur" = "1" ] && [ "$_stale" = "0" ]; then
    return 0
  fi
  if [ -n "$_all" ]; then
    echo "restarting stale daemon (pids=$(printf '%s' "$_all" | tr '\n' ' '), pidfile_version=$(pidfile_version), binary=$(binary_version))" >&2
    stop_daemon || { echo "error: cannot stop stale daemon" >&2; return 1; }
  fi
  # 半装状态拒绝启动：新二进制 + 旧 module.prop 不允许混跑。
  _bv=$(binary_version)
  _mv=$(module_version)
  if [ "${NORA_ADBLOCK_ALLOW_VERSION_MISMATCH:-0}" != "1" ] && [ -n "$_mv" ] && [ "$_bv" != "$_mv" ]; then
    echo "error: version mismatch binary=$_bv module=$_mv — refusing to start" >&2
    return 1
  fi
  if command -v setsid >/dev/null 2>&1; then
    setsid "$BIN" --start >/dev/null 2>&1 &
  else
    nohup "$BIN" --start >/dev/null 2>&1 &
  fi
  i=0
  while [ "$i" -lt 25 ]; do
    if current_daemon_ok; then
      case "$(pidfile_version)" in
        "$_bv") return 0 ;;
      esac
    fi
    sleep 0.2
    i=$((i + 1))
  done
  echo "error: daemon did not start as $_bv (pid=$(current_pid), pidfile_version=$(pidfile_version), log_version=$(latest_started_version))" >&2
  return 1
}

# restart_verify：启动后核对 exe / pidfile 第三字段 / 二进制 /
# module.prop / 运行日志全部一致；任一不一致都算失败。失败原因写
# 到 stdout（调用方写进 restart.result 的 error 行）。
restart_verify() {
  _p=$(pidfile_pid)
  [ -n "$_p" ] || { echo "no pidfile after start"; return 1; }
  _want=$(readlink -f "$BIN" 2>/dev/null); [ -n "$_want" ] || _want=$BIN
  _exe=$(readlink "/proc/$_p/exe" 2>/dev/null)
  [ "$_exe" = "$_want" ] || { echo "exe mismatch: $_exe != $_want"; return 1; }
  _bv=$(binary_version)
  _mv=$(module_version)
  _pv=$(pidfile_version)
  [ -n "$_bv" ] && [ "$_pv" = "$_bv" ] || { echo "pidfile version mismatch: pidfile=$_pv binary=$_bv"; return 1; }
  [ "$_bv" = "$_mv" ] || { echo "binary/module version mismatch: binary=$_bv module=$_mv"; return 1; }
  # 日志检查：started 行写在 applyRules 之后（真机跑真实 iptables 要
  # 几秒），守护刚起来时还在装规则，立刻查会撞上旧行（真机 1.3.4：
  # 新守护已跑、日志仍是 1.2.11）。轮询最多 30 秒；空日志不立刻放
  # 过，要等 started 行出现；LOGGING=0 时守护根本不写日志，跳过
  # （不然白等 30 秒还误报）。
  if [ "$(cfg_get_or LOGGING 1)" = "0" ]; then
    return 0
  fi
  _i=0
  _rv=""
  while [ "$_i" -lt 60 ]; do
    _rv=$(latest_started_version)
    if [ -n "$_rv" ] && [ "$_rv" = "$_bv" ]; then
      return 0
    fi
    sleep 0.5
    _i=$((_i + 1))
  done
  _rv=$(latest_started_version)
  _tail=$(tail -n 15 "$DATA/daemon.log" 2>/dev/null | tr '\n' '|' | sed 's/|$//')
  [ -n "$_tail" ] || _tail="(daemon.log empty or missing)"
  echo "running log still old: ${_rv:-<none>} != $_bv after 30s; daemon.log tail: $_tail"
  return 1
}

# write_restart_result $1=ok|error $2=错误说明（error 时）：status 与
# 面板读它。ok 时写全六项（pid/pidfile_version/binary_version/
# module_version/running_version/exe）；error 时同样写，方便比对。
write_restart_result() {
  if [ "$1" = "ok" ]; then
    {
      echo "ok=1"
      echo "pid=$(pidfile_pid)"
      echo "pidfile_version=$(pidfile_version)"
      echo "binary_version=$(binary_version)"
      echo "module_version=$(module_version)"
      # LOGGING=0 时日志里没有新的 started 行，running_version 取
      # pidfile 第三字段（running_version() 只在当前守护在跑时给值），
      # 否则面板成功行会显示一条旧日志版本；同时留备注说明跳过了日志检查。
      if [ "$(cfg_get_or LOGGING 1)" = "0" ]; then
        echo "running_version=$(running_version 2>/dev/null)"
        echo "note=log check skipped (LOGGING=0)"
      else
        echo "running_version=$(latest_started_version)"
      fi
      _rp=$(current_pid)
      if [ -n "$_rp" ]; then echo "exe=$(readlink "/proc/$_rp/exe" 2>/dev/null)"; else echo "exe="; fi
      echo "at=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
    } > "$DATA/restart.result"
  else
    {
      echo "ok=0"
      echo "error=$2"
      echo "pid=$(pidfile_pid)"
      echo "pidfile_version=$(pidfile_version)"
      echo "binary_version=$(binary_version)"
      echo "module_version=$(module_version)"
      echo "running_version=$(latest_started_version)"
      echo "at=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
    } > "$DATA/restart.result"
  fi
}

# 只读 -L -v -n；-S 不显示计数器。v4/v6 相加。
connmark_hits() {
  _table=$1
  _mark=$2
  _chain=NORA_ADBLOCK
  [ "$_table" = "filter" ] && _chain=NORA_ADBLOCK_REJ
  _sum=0
  for _b in iptables ip6tables; do
    command -v "$_b" >/dev/null 2>&1 || continue
    _n=$("$_b" -w -t "$_table" -L "$_chain" -v -n 2>/dev/null | awk -v m="$_mark" '
      $3 == "RETURN" || $3 == "DROP" {
        if (index($0, "connmark match") && index($0, m)) { print $1; exit }
      }')
    case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
    _sum=$((_sum + _n))
  done
  echo "$_sum"
}

# 队列丢包：/proc/net/netfilter/nfnetlink_queue 第 6 列是内核丢包、
# 第 7 列是用户态丢包，两者相加才是总丢包（6.1 内核 9 列实测：
# 6=18、7=0，与内核日志 18 次一致）。不要用 $(NF-2)：9 列时它取
# 到第 7 列，会把内核丢包全漏掉。NORA_NFQUEUE_FILE 只用于沙箱测试。
queue_drops() {
  _nfq=${NORA_NFQUEUE_FILE:-/proc/net/netfilter/nfnetlink_queue}
  awk -v q="$1" '
    $1 == q {
      found = 1
      if (NF >= 7) print $6 + $7
      else if (NF >= 6) print $6
      else print 0
      exit
    }
    END { if (!found) print 0 }
  ' "$_nfq" 2>/dev/null
}

dot_rule_present() {
  for _b in iptables ip6tables; do
    command -v "$_b" >/dev/null 2>&1 || continue
    if "$_b" -w -t mangle -S NORA_ADBLOCK 2>/dev/null | grep -q -- '--dport 853'; then
      echo 1; return 0
    fi
  done
  echo 0
}

dot_rule_source() {
  # 诚实性（1.3.4 F4）：dot_rule=independent 只有 dot_rule_present=1
  # 时才采信；无 iptables 启动时 rules.meta 仍写配置分支，但这里
  # 返回 missing——面板/自检不能把配置当成安装事实。
  [ "$(dot_rule_present)" = "1" ] || { echo missing; return 0; }
  _meta="$DATA/rules.meta"
  [ -f "$_meta" ] || { echo unknown; return 0; }
  _mv=$(grep -m1 '^version=' "$_meta" 2>/dev/null | cut -d= -f2-)
  _mp=$(grep -m1 '^pid=' "$_meta" 2>/dev/null | cut -d= -f2-)
  _src=$(grep -m1 '^dot_rule=' "$_meta" 2>/dev/null | cut -d= -f2-)
  _bv=$(binary_version)
  if [ -z "$_src" ] || [ "$_mv" != "$_bv" ]; then echo unknown; return 0; fi
  case "$_mp" in ''|*[!0-9]*) echo stale; return 0 ;; esac
  if [ -d "/proc/$_mp" ] && daemon_pid_owned "$_mp"; then
    echo "$_src"
  else
    echo stale
  fi
}

case "$1" in
dot-precheck)
  # 开启 DOT_FILTER 前的自检：系统私人 DNS 若正指向我们将要拦的端点，
  # 开了就是「连上了但没网」（Android 私人 DNS 是 fail-closed，不回退 53）。
  # 查的不只是 doh_hosts.txt：云端黑名单（1.3.0 起含 dns.google 等 DoH
  # 端点）与我的拦截同样会拦住 DoT 握手，所以三张拦截表都查；但我的放行
  # 与安全白名单能救回来（与守护 Blocked() 的优先级一致），先查放行。
  _in_list() { # $1=域名 $2=文件：精确命中或属于表内某域的子域
    [ -f "$2" ] && awk -v d="$1" '
      { sub(/#.*/, ""); gsub(/[ \t\r]/, ""); if ($0 == "") next
        if ($0 == d || (length($0) < length(d) && substr(d, length(d)-length($0)) == "."$0)) hit = 1 }
      END { exit(hit ? 0 : 1) }' "$2"
  }
  _in_wild() { # $1=域名 $2=allow_wildcard.txt：简单通配（* -> .*，? -> .）
    [ -f "$2" ] || return 1
    LC_ALL=C awk -v d="$1" '
      { sub(/#.*/, ""); gsub(/[ \t\r]/, ""); if ($0 == "") next
        p = $0
        gsub(/[.]/, "[.]", p); gsub(/\*/, ".*", p); gsub(/\?/, ".", p)
        if (d ~ "^" p "$") hit = 1 }
      END { exit(hit ? 0 : 1) }' "$2"
  }
  pd=$(settings get global private_dns_specifier 2>/dev/null | tr -d ' \r\n')
  pm=$(settings get global private_dns_mode 2>/dev/null | tr -d ' \r\n')
  case "$pm" in hostname) ;; *) echo "ok: private_dns_mode=$pm（非 hostname，无断网风险）"; exit 0 ;; esac
  case "$pd" in ''|null)
    echo "warn: private_dns_mode=hostname 但没有 specifier，系统可能用自动模式"
    exit 0 ;;
  esac
  if _in_list "$pd" "$DATA/user_whitelist.txt" || _in_list "$pd" "$DATA/safety_whitelist.txt" \
     || _in_wild "$pd" "$DATA/allow_wildcard.txt"; then
    echo "ok: 系统私人 DNS = $pd（在放行名单/通配符里，不会被拦）"
    exit 0
  fi
  for _f in "$DATA/doh_hosts.txt" "$DATA/blocklist.txt" "$DATA/user_blocklist.txt"; do
    if _in_list "$pd" "$_f"; then
      echo "error: 系统私人 DNS = $pd，正在拦截表里（$_f）；开启 DoT 拦截会断网。请先改成 off 或换一个解析器"
      exit 1
    fi
  done
  echo "ok: 系统私人 DNS = $pd（不在拦截表里）"
  ;;
doh-check)
  # 校验 doh_hosts.txt / doh_nets.txt，并把统计写进 doh_state.txt 给面板显示。
  # 硬拒绝：支付/OTA 域出现在端点表 -> 一定出事（支付失败、系统更新废掉）。
  err=""
  [ -f "$DATA/doh_hosts.txt" ] || { echo "error: doh_hosts.txt missing"; exit 1; }
  if grep -qEv '^[[:space:]]*(#|$)' "$DATA/doh_hosts.txt"; then
    bad=$(grep -vE '^[[:space:]]*(#|$)' "$DATA/doh_hosts.txt" | grep -vE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' | head -1)
    [ -n "$bad" ] && err="bad host line: $bad"
  fi
  if [ -z "$err" ]; then
    _hit=$(doh_deny_hit "$DATA/doh_hosts.txt")
    [ -n "$_hit" ] && err="端点表里出现支付/OTA 域（$_hit），会断支付与系统更新"
  fi
  if [ -z "$err" ] && [ -f "$DATA/doh_nets.txt" ]; then
    # 语法 + 最小前缀双校验：v4 收 /24~/32，v6 收 /64~/128。IP 兜底规则一旦
    # 写宽（0.0.0.0/0）就会拒掉整片 HTTPS，宁可拒绝保存。
    bad=$(LC_ALL=C awk '
      function v4(ip,  a,n,i) {
        n = split(ip, a, "."); if (n != 4) return 0
        for (i = 1; i <= 4; i++) { if (a[i] !~ /^[0-9]+$/ || a[i]+0 > 255) return 0
          if (a[i] ~ /^0[0-9]/) return 0 }
        return 1
      }
      function v6(ip,  i,g,n,empty) {
        if (ip !~ /^[0-9a-fA-F:]+$/) return 0
        if (ip ~ /:::/) return 0
        if (ip == "::") return 1
        if (ip ~ /::.*::/) return 0
        n = split(ip, g, ":"); empty = 0
        for (i = 1; i <= n; i++) {
          if (g[i] == "") { empty++; continue }
          if (g[i] !~ /^[0-9a-fA-F]+$/ || length(g[i]) > 4) return 0
        }
        if (ip ~ /::/) return empty <= 2
        return n == 8 && empty == 0
      }
      /^[[:space:]]*(#|$)/ { next }
      {
        if (NF != 2 || ($1 != 4 && $1 != 6)) { print; exit }
        split($2, p, "/")
        if (p[2] !~ /^[0-9]+$/) { print; exit }
        pf = p[2] + 0
        if ($1 == 4) { if (!v4(p[1]) || pf < 24 || pf > 32) { print; exit } }
        else { if (!v6(p[1]) || pf < 64 || pf > 128) { print; exit } }
      }' "$DATA/doh_nets.txt")
    [ -n "$bad" ] && err="bad nets line: $bad"
  fi
  if [ -n "$err" ]; then echo "error: $err"; exit 1; fi
  _h=$(count_domains "$DATA/doh_hosts.txt")
  _n=$(grep -cvE '^[[:space:]]*(#|$)' "$DATA/doh_nets.txt" 2>/dev/null)
  case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
  { echo "hosts=$_h"; echo "nets=$_n"; echo "checked=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"; } > "$DATA/doh_state.tmp" && mv "$DATA/doh_state.tmp" "$DATA/doh_state.txt"
  echo "ok hosts=$_h nets=$_n"
  ;;
doh-watch)
  # 观察模式结果：按域名聚合（次数 + 最近一次 uid），面板「诊断」页用。
  # 日志格式是 "日期 时间 域名 uid"，所以域名是 $3、uid 是 $4。
  [ -f "$DATA/doh_watch.log" ] || { echo "none"; exit 0; }
  _n=${2:-20}; case "$_n" in ''|*[!0-9]*) _n=20 ;; esac
  awk '{c[$3]++; u[$3]=$4} END {for (k in c) printf "%s %s %d\n", k, u[k], c[k]}' "$DATA/doh_watch.log" | sort -k3 -nr | head -n "$_n"
  ;;
get-doh)
  cat "$DATA/doh_hosts.txt" 2>/dev/null
  ;;
self-check)
  # 本地只读自检：每行 check_*=ok|warn|fail|skip，面板按此渲染清单。
  # 1.3.4 N2：每项补 reason_*=...（面板“为什么”展开用）。version
  # 的判定用 pidfile（running_version），不依赖日志；version_running
  # 显示值仍用日志（含 .1 回退），两者分开。
  _bin=$(binary_version)
  _run=$(latest_started_version)
  _mod=$(module_version)
  _rv=$(running_version)
  if ! is_running; then
    echo "check_version=skip"
    echo "reason_version=守护未运行"
  elif [ -n "$_bin" ] && [ "$_bin" = "$_mod" ] && [ -n "$_rv" ] && [ "$_rv" = "$_mod" ]; then
    echo "check_version=ok"
    echo "reason_version=binary=$_bin module=$_mod running=$_rv"
  else
    echo "check_version=warn"
    echo "reason_version=版本不一致：binary=${_bin:-?} module=${_mod:-?} running=${_rv:-?} log=${_run:-?}"
  fi
  echo "version_bin=$_bin"; echo "version_running=${_rv:-}"; echo "version_log=${_run:-}"; echo "version_module=$_mod"
  _ro=$(grep -m1 '^ok=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2)
  case "$_ro" in 1) echo "check_rules=ok" ;; 0) echo "check_rules=fail" ;; *) echo "check_rules=skip" ;; esac
  echo "rules_failed=$(grep -m1 '^failed=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2)"
  echo "rules_reason=$(grep -m1 '^reason=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2-)"
  echo "reason_rules=$(grep -m1 '^reason=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2-)"
  _q=$(grep -c '^[[:space:]]*[01][[:space:]]' /proc/net/netfilter/nfnetlink_queue 2>/dev/null)
  case "$_q" in 2) echo "check_queues=ok" ;; '') echo "check_queues=skip" ;; *) echo "check_queues=warn" ;; esac
  case "$_q" in '') echo "reason_queues=nfnetlink_queue 不可读" ;; *) echo "reason_queues=queues=$_q" ;; esac
  _bl=$(counts_cached block "$DATA/blocklist.txt")
  if [ "${_bl:-0}" -lt 1000 ]; then echo "check_blocklist=fail"; else echo "check_blocklist=ok"; fi
  echo "blocklist=$_bl"
  echo "reason_blocklist=blocklist=${_bl:-0}"
  if [ -f "$DATA/doh_hosts.txt" ] || [ -f "$DATA/doh_nets.txt" ]; then
    if sh "$0" doh-check >/dev/null 2>&1; then echo "check_doh=ok"; echo "reason_doh=ok"; else echo "check_doh=fail"; echo "reason_doh=doh-check 失败：见 doh_state.txt"; fi
  else echo "check_doh=skip"; echo "reason_doh=无 DoH 规则文件"; fi
  _df=$(cfg_get DOT_FILTER)
  if [ "${_df:-0}" = "1" ]; then
    _dp=$(dot_rule_present)
    _ds=$(dot_rule_source)
    echo "dot_rule_present=$_dp"; echo "dot_rule_source=$_ds"
    if sh "$0" dot-precheck 2>/dev/null | grep -q '^error:'; then
      echo "check_dot=fail"
    elif [ "$_dp" != "1" ]; then
      echo "check_dot=fail"
    elif [ "$_ds" != "independent" ]; then
      echo "check_dot=warn"
    else
      echo "check_dot=ok"
    fi
  else
    _dp=$(dot_rule_present)
    _ds=$(dot_rule_source)
    echo "check_dot=skip"
    echo "dot_rule_present=$_dp"; echo "dot_rule_source=$_ds"
  fi
  echo "reason_dot=present=$_dp source=$_ds"
  _miss=""
  for k in DOT_FILTER DOH_FILTER DOH_WATCH SNI_REASM QUIC_MODE QUIC_EXEMPT_PACKAGES; do
    grep -q "^$k=" "$DATA/config" 2>/dev/null || _miss="$_miss $k"
  done
  if [ -z "$_miss" ]; then echo "check_config=ok"; echo "reason_config=ok"; else echo "check_config=warn"; echo "config_missing=$_miss"; echo "reason_config=缺失键：$_miss"; fi
  # 只认真正的非零失败；sources_fail=0 不算失败。1.3.4 F1：error= 后
  # 必须至少一个字符——write_status ok "" 写出的空 error= 行不再算失败。
  _fail=$(grep -Ec '^(sources_fail=[1-9][0-9]*|fail=[1-9][0-9]*|error=.+)$' "$CLOUD_STATUS" 2>/dev/null)
  _cerr=$(grep -m1 '^error=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  _csf=$(grep -m1 '^sources_fail=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  case "$_fail" in
    0) echo "check_cloud=ok"; echo "reason_cloud=ok" ;;
    '') echo "check_cloud=skip"; echo "reason_cloud=无 cloud_status" ;;
    *) echo "check_cloud=warn"; echo "reason_cloud=sources_fail=${_csf:-?} error=${_cerr:-}" ;;
  esac
  ;;
diag-export)
  # 打包现场；默认不含我的名单（含隐私），--with-lists 才带。
  _with=0; [ "$2" = "--with-lists" ] && _with=1
  _ts=$(date +%Y%m%d-%H%M%S 2>/dev/null)
  _out=/sdcard/Download
  [ -d "$_out" ] || _out=/storage/emulated/0/Download
  [ -d "$_out" ] || _out=/data/local/tmp
  [ -d "$_out" ] || _out="$DATA"
  mkdir -p "$_out" 2>/dev/null
  _tmp="$DATA/.diag.$$"; mkdir -p "$_tmp" || { echo "error: no tmpdir"; exit 1; }
  sh "$0" status > "$_tmp/status.txt" 2>/dev/null
  sh "$0" self-check > "$_tmp/self-check.txt" 2>/dev/null
  tail -c 200000 "$DATA/daemon.log" > "$_tmp/daemon.log.tail" 2>/dev/null
  tail -c 200000 "$DATA/blocked.log" > "$_tmp/blocked.log.tail" 2>/dev/null
  cp -f "$DATA/config" "$DATA/counts.env" "$DATA/rules.env" "$DATA/doh_state.txt" "$_tmp/" 2>/dev/null
  head -100 "$DATA/blocked_stats" > "$_tmp/blocked_stats.head" 2>/dev/null
  head -300 "$DATA/doh_watch.log" > "$_tmp/doh_watch.log.head" 2>/dev/null
  { echo "# mangle"; iptables -t mangle -S NORA_ADBLOCK 2>/dev/null; echo "# filter"; iptables -t filter -S NORA_ADBLOCK_REJ 2>/dev/null; } > "$_tmp/iptables.v4.txt"
  { echo "# mangle"; ip6tables -t mangle -S NORA_ADBLOCK 2>/dev/null; echo "# filter"; ip6tables -t filter -S NORA_ADBLOCK_REJ 2>/dev/null; } > "$_tmp/iptables.v6.txt"
  # 诊断要能看到 OUTPUT 跳转在不在、计数器多少：只导出自建链的 -S 看不见
  # 这个缺口（1.3.2 真机包就是这么漏掉的）。
  { echo "# OUTPUT v4"; iptables -S OUTPUT 2>/dev/null; echo "# OUTPUT v6"; ip6tables -S OUTPUT 2>/dev/null; } > "$_tmp/iptables.output.txt"
  { echo "# mangle"; iptables -t mangle -L NORA_ADBLOCK -v -n 2>/dev/null; echo "# filter"; iptables -t filter -L NORA_ADBLOCK_REJ -v -n 2>/dev/null; } > "$_tmp/iptables.counters.v4.txt"
  { echo "# mangle"; ip6tables -t mangle -L NORA_ADBLOCK -v -n 2>/dev/null; echo "# filter"; ip6tables -t filter -L NORA_ADBLOCK_REJ -v -n 2>/dev/null; } > "$_tmp/iptables.counters.v6.txt"
  cp -f "$MODDIR/module.prop" "$_tmp/module.prop" 2>/dev/null
  uname -a > "$_tmp/uname.txt" 2>/dev/null
  # 1.3.4 M2：补重启与版本对账的关键文件；process.txt 把 pidfile、
  # pid、exe、cmdline、启动 ticks、二进制 sha256、ps 快照放一起，
  # 一眼能看出“模块版本”与“实际在跑的进程”是不是同一个。
  cp -f "$DATA/rules.meta" "$DATA/restart.result" "$DATA/conn.log" "$DATA/block_observe.tsv" "$_tmp/" 2>/dev/null
  sh "$0" daemon-state > "$_tmp/daemon-state.txt" 2>/dev/null
  sh "$0" dot-source > "$_tmp/dot-source.txt" 2>/dev/null
  cp -f /proc/net/netfilter/nfnetlink_queue "$_tmp/nfnetlink_queue.txt" 2>/dev/null
  {
    echo "pidfile=$(cat "$DATA/daemon.pid" 2>/dev/null)"
    _pp=$(pidfile_pid)
    echo "pid=$_pp"
    if [ -n "$_pp" ] && [ -d "/proc/$_pp" ]; then
      echo "exe=$(readlink "/proc/$_pp/exe" 2>/dev/null)"
      echo "cmdline=$(tr '\0' ' ' < "/proc/$_pp/cmdline" 2>/dev/null)"
      echo "start_ticks=$(sed 's/^.*) //' "/proc/$_pp/stat" 2>/dev/null | awk '{print $20}')"
      echo "stat=$(cat "/proc/$_pp/stat" 2>/dev/null)"
    fi
    echo "binary_sha256=$(sha256sum "$BIN" 2>/dev/null | awk '{print $1}')"
    ps -o pid,ppid,etime,args -p "$_pp" 2>/dev/null
  } > "$_tmp/process.txt" 2>/dev/null
  [ "$_with" = "1" ] && cp -f "$DATA/user_whitelist.txt" "$DATA/user_blocklist.txt" "$_tmp/" 2>/dev/null
  _tar="$_out/nora-diag-$_ts.tar.gz"
  if ! tar -czf "$_tar" -C "$_tmp" . 2>/dev/null; then
    _tar="$_out/nora-diag-$_ts.tar"
    tar -cf "$_tar" -C "$_tmp" . 2>/dev/null || { rm -rf "$_tmp"; echo "error: tar failed"; exit 1; }
  fi
  rm -rf "$_tmp"
  _sha=$(sha256sum "$_tar" 2>/dev/null | awk '{print $1}')
  echo "ok:$_tar sha256:$_sha"
  ;;
status)
  # 1.4.0 性能：原实现每个字段一个 $( ) 子 shell（cfg_get/grep/cut/wc
  # 各起一个进程），12 万行规则下 status 单次 440 ms 基本全是 fork 开销。
  # 改成一次 awk 读完 config/counts.env/rules.env/restart.result/
  # cloud_status/blocked_stats/八份名单后统一打印；shell 只留两次 wc。
  if is_running; then _run=1; else _run=0; fi
  _dlb=$(file_bytes "$DATA/daemon.log")
  _blb=$(file_bytes "$DATA/blocked.log")
  _recalc=0
  for _lf in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt \
             user_blocklist.txt user_whitelist.txt safety_whitelist.txt doh_hosts.txt; do
    [ -f "$DATA/counts.env" ] && [ -f "$DATA/$_lf" ] && [ "$DATA/$_lf" -nt "$DATA/counts.env" ] && _recalc=1
  done
  _files=""
  for _lf in config counts.env rules.env restart.result; do [ -f "$DATA/$_lf" ] && _files="$_files $DATA/$_lf"; done
  [ -f "$CLOUD_STATUS" ] && _files="$_files $CLOUD_STATUS"
  [ -f "$DATA/blocked_stats" ] && _files="$_files $DATA/blocked_stats"
  for _lf in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt \
             user_blocklist.txt user_whitelist.txt safety_whitelist.txt doh_hosts.txt; do
    [ -f "$DATA/$_lf" ] && _files="$_files $DATA/$_lf"
  done
  # shellcheck disable=SC2086
  awk -v run="$_run" -v dlb="$_dlb" -v blb="$_blb" -v recalc="$_recalc" -v data="$DATA" -v mver="$(module_version)" -v runv="$(running_version 2>/dev/null)" -v curpid="$(pidfile_pid)" \
      -v mver="$(module_version)" '
    function cfgv(k, d) { return (k in cfg && cfg[k] != "") ? cfg[k] : d }
    function cntv(k, f) {
      if (recalc == "0" && (k in cnt) && cnt[k] ~ /^[0-9]+$/) return cnt[k]
      return ((data "/" f) in n) ? n[data "/" f] : 0
    }
    FILENAME ~ /counts\.env$/       { split($0, p, "="); cnt[p[1]] = substr($0, index($0,"=")+1); next }
    FILENAME ~ /rules\.env$/        { split($0, p, "="); rl[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /restart\.result$/   { split($0, p, "="); rs[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /cloud_status\.txt$/ { split($0, p, "="); cs[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /blocked_stats$/      { split($0, p, "="); bs[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /(list|wildcard|whitelist|doh_hosts)\.txt$/ {
      if ($0 ~ /^[ \t]*#/ || $0 ~ /^[ \t]*$/) next
      n[FILENAME]++; next
    }
    FILENAME ~ /config$/ { split($0, p, "="); cfg[p[1]] = substr($0, index($0,"=")+1); next }
    { next }
    END {
      print "running=" run
      print "enabled=" cfgv("ENABLED", "")
      print "dns_filter=" cfgv("DNS_FILTER", "")
      print "sni_filter=" cfgv("SNI_FILTER", "")
      print "dot_filter=" cfgv("DOT_FILTER", "0")
      print "doh_filter=" cfgv("DOH_FILTER", "0")
      print "doh_watch=" cfgv("DOH_WATCH", "1")
      print "sni_reasm=" cfgv("SNI_REASM", "1")
      qm = cfgv("QUIC_MODE", "")
      if (qm == "") qm = (cfgv("QUIC_FILTER", "") == "0") ? "0" : "1"
      print "quic_mode=" qm
      # 1.4.0：生效值必须以「真正在跑的那个二进制」为准。旧守护
      # （<1.4.0）会在 config.go 里把 2 钳回 1，面板若照抄配置就会
      # 显示「已开启 解析 Initial」而实际仍在 REJECT——真机上出现过。
      eff = qm
      if (qm == "2" && runv != mver) eff = "1"
      print "quic_mode_effective=" eff
      print "quic_mode_note=" ((qm == "2" && eff == "1") ? "stale_daemon" : "")
      print "rules_ok=" rl["ok"]
      print "rules_failed=" rl["failed"]
      print "rules_reason=" rl["reason"]
      print "restart_ok=" rs["ok"]
      print "restart_error=" rs["error"]
      print "restart_pid=" rs["pid"]
      print "restart_exe=" rs["exe"]
      print "restart_running_version=" rs["running_version"]
      # 1.4.0：restart.result 是上一次「重启」留下的历史文件，刷包不会
      # 删它。它的 running_version 与当前 module.prop 不一致时，说明这
      # 条结果属于旧版本（真机上出现过显示 1.3.7 / 旧 pid 的情况），
      # 必须标记出来，面板不能把它当成「当前这次运行」。
      rv = rs["running_version"]
      # 1.4.0：版本对得上也不够——重启过后守护又起过一次，pid 就变了。
      # 真机上出现过「上次重启成功 · 1.4.0 · pid 13335」而当前是 2787。
      ver_stale = (rv != "" && rv != mver)
      pid_stale = (rs["pid"] != "" && curpid != "" && rs["pid"] != curpid)
      print "restart_stale=" ((rs["ok"] == "1" && (ver_stale || pid_stale)) ? "1" : "0")
      print "restart_stale_reason=" (ver_stale ? "version_mismatch" : (pid_stale ? "pid_mismatch" : ""))
      print "doh_hosts=" cntv("doh", "doh_hosts.txt")
      print "conn_log=" cfgv("CONN_LOG", "0")
      qv = cfgv("QUIC_FILTER", ""); print "quic_filter=" (qv == "" ? "1" : qv)
      lv = cfgv("LOGGING", "");      print "logging=" (lv == "" ? "1" : lv)
      print "daemon_log_bytes=" dlb
      print "blocked_log_bytes=" blb
      bl = cntv("block", "blocklist.txt"); wl = cntv("allow", "whitelist.txt")
      print "rules=" bl
      print "whitelist=" wl
      print "user_rules=" cntv("user_block", "user_blocklist.txt")
      print "user_whitelist=" cntv("user_white", "user_whitelist.txt")
      print "safety_whitelist=" cntv("safety", "safety_whitelist.txt")
      print "cloud_rules=" bl
      print "cloud_whitelist=" wl
      print "cloud_total=" (bl + wl)
      print "cloud_block_wild=" cntv("wild_block", "block_wildcard.txt")
      print "cloud_allow_wild=" cntv("wild_allow", "allow_wildcard.txt")
      print "cloud_enabled=" cfgv("CLOUD_RULES", "1")
      print "cloud_auto=" cfgv("CLOUD_AUTO", "1")
      print "cloud_interval_h=" cfgv("CLOUD_INTERVAL_H", "24")
      print "theme_mode=" cfgv("THEME_MODE", "auto")
      print "monet=" cfgv("MONET", "1")
      print "liquid_glass=" cfgv("LIQUID_GLASS", "1")
      print "blur=" cfgv("BLUR", "1")
      print "cloud_updated=" cs["last_update"]
      print "today_total=" ((bs["total"] == "") ? "0" : bs["total"])
      print "today_unique=" ((bs["unique"] == "") ? "0" : bs["unique"])
      print "proxy_marks=" cfgv("PROXY_MARKS", "")
    }
  ' $_files 2>/dev/null

  # v1.2.12: BoxProxy 实时检测——只认“核心在跑”, 不认“装着”。
  # 信号有两路, 任一路命中就算在跑:
  #  1) 模块版: Box 自己写的 PID 文件 /data/adb/box/run/box.pid (核心启动
  #     时写、停止时删); 再验 PID 是不是活着、跑的是不是 /data/adb/box/bin
  #     下的核心进程。
  #  2) 软件版: 没有 PID 文件和模块目录, 只认进程——扫 /proc, 有进程的命令
  #     行里带 com.boxproxy.box/files/box/ (核心 mihomo 的 -d/-f 参数) 才
  #     算在跑; 光 App 进程在 (界面开着、代理没开) 不算数。
  bp=absent
  BP_PID_FILE=/data/adb/box/run/box.pid
  if [ -f "$BP_PID_FILE" ]; then
    BP_PID=$(tr -d ' \t\r\n' < "$BP_PID_FILE" 2>/dev/null)
    if [ -n "$BP_PID" ] && [ -d "/proc/$BP_PID" ]; then
      BP_CMD=$(tr '\0' ' ' < "/proc/$BP_PID/cmdline" 2>/dev/null)
      case "$BP_CMD" in
        /data/adb/box/bin/*) bp=present ;;
        "") bp=present ;; # cmdline 读不到但进程活着, 认作在跑
      esac
    fi
  fi
  if [ "$bp" = "absent" ]; then
    if grep -q 'com.boxproxy.box/files/box/' /proc/[0-9]*/cmdline 2>/dev/null; then
      bp=present
    fi
  fi
  echo "boxproxy=$bp"
  if [ "$bp" = "present" ]; then
    echo "exemptions=on"
    echo "proxy_found=1"
    echo "proxy_uid=$(awk '$1=="com.boxproxy.box"{print $2; exit}' /data/system/packages.list 2>/dev/null)"
  else
    echo "exemptions=off"
    echo "proxy_found=0"
    echo "proxy_uid="
  fi
  # §12：版本对账——二进制版本与运行中版本、模块版本三方比对，面板
  # 发现不一致时提示重启。binary_version() 先 grep "parse-rules"
  # 确认二进制认得 --version（1.3.0 起的子命令；旧二进制没有这个
  # case 会落进默认分支启动守护），再校验输出确为 x.y.z 形才认。
  # 注意：不能 grep "--version"——Go 编译器不把 switch case 字串以
  # 明文存进二进制（实测 1.3.2 的 arm64/amd64 包里都是 0 次），那个
  # 探测永远失败，daemon_bin_version 恒为空，面板的版本对账就死了。
  echo "daemon_bin_version=$(binary_version)"
  echo "running_version=$(running_version)"
  echo "running_version_log=$(latest_started_version)"
  echo "module_version=$(module_version)"
  # 1.4.0：运行中的守护版本与当前二进制不一致 —— 刷包没换进程。
  # 面板据此给红条，不再拿配置值冒充生效值。
  _stv=$(running_version); _stb=$(binary_version)
  if [ -n "$_stv" ] && [ -n "$_stb" ] && [ "$_stv" != "$_stb" ]; then
    echo "daemon_stale=1"
    echo "daemon_stale_note=运行中的守护是 $_stv（pid $(current_pid)），当前二进制是 $_stb"
  else
    echo "daemon_stale=0"
    echo "daemon_stale_note="
  fi
  echo "daemon_pid=$(pidfile_pid)"
  # 1.4.0：趋势图的数据源自检——文件存在与否、行数、最后写入时间。
  # 面板空图时先看这三个值，能直接区分「没写」和「写了但读不到」。
  if [ -f "$DATA/block_observe.tsv" ]; then
    echo "observe_on=$(_oo=$(cfgv BLOCK_OBSERVE); [ -n "$_oo" ] && echo "$_oo" || echo 1)"
    echo "observe_rows=$(wc -l < "$DATA/block_observe.tsv" 2>/dev/null | tr -d ' ')"
  else
    echo "observe_on=$(_oo=$(cfgv BLOCK_OBSERVE); [ -n "$_oo" ] && echo "$_oo" || echo 1)"
    echo "observe_rows=0"
  fi
  # 1.4.0：把落盘格式直接摊在状态里——列数 + 第一条样本（制表符显示成 |）。
  # 以后「图空」不用再靠猜，一行就能看出是文件格式还是前端解析。
  if [ -f "$DATA/block_observe.tsv" ] && [ -s "$DATA/block_observe.tsv" ]; then
    echo "observe_cols=$(head -n 1 "$DATA/block_observe.tsv" | awk -F"$(printf '\t')" '{print NF}')"
    echo "observe_sample=$(head -n 1 "$DATA/block_observe.tsv" | tr '\t' '|' | cut -c1-120)"
  else
    echo "observe_cols=0"
    echo "observe_sample="
  fi
  # §14：队列丢包计数（FailOpen 过载时静默放行的唯一指标）。列号随
  # 内核版本变化，取不到就报 0，面板隐藏该行。
  for q in 0 1; do
    echo "queue_${q}_drops=$(queue_drops "$q")"
  done
  # connmark 快路径命中：放行/丢弃各多少，面板与 diag 都能看到。
  echo "connmark_allow_hits=$(connmark_hits mangle 0x4e520001)"
  echo "connmark_drop_hits=$(connmark_hits mangle 0x4e520002)"
  echo "connmark_filter_allow_hits=$(connmark_hits filter 0x4e520001)"
  # §9：判决失败计数透传（守护 --status 输出 verdict_fail=；面板在 >0 时提示）
  if is_running; then
    "$BIN" --status 2>/dev/null | grep '^verdict_fail=' || echo "verdict_fail=0"
  else
    echo "verdict_fail=0"
  fi
  ;;
top)
  # 今日命中排行（blocked_stats，与 LOGGING 无关）。$2=条数。
  stats="$DATA/blocked_stats"
  [ -f "$stats" ] || { echo "none"; exit 0; }
  _n=${2:-20}; case "$_n" in ''|*[!0-9]*) _n=20 ;; esac
  grep -v '=' "$stats" 2>/dev/null | awk '{ print $2, $1 }' | sort -k1 -nr | head -n "$_n" | awk '{ print $2, $1 }'
  ;;
recent)
  # 数据源是计数文件 blocked_stats (域名<空格>次数<空格>最近拦截unix时间, 文件内已按
  # 最近拦截时间倒序; 旧格式无时间字段时为两列, 时间按 0 处理), 与日志开关无关
  stats="$DATA/blocked_stats"
  [ -f "$stats" ] || exit 0
  grep -v '=' "$stats" 2>/dev/null | head -30
  ;;
log)
  _ln=${2:-200}
  case "$_ln" in ''|*[!0-9]*) _ln=200 ;; esac
  [ "$_ln" -gt 2000 ] && _ln=2000
  [ "$_ln" -lt 1 ] && _ln=200
  tail -n "$_ln" "$DATA/daemon.log" 2>/dev/null
  exit 0
  ;;
allow)
  d=$(printf '%s' "$2" | tr 'A-Z' 'a-z' | sed 's|^https\?://||; s|/.*$||; s|:.*$||; s|\.$||')
  case "$d" in
    ''|*[!a-z0-9.-]*|.*|*..*|*.) echo "error: bad domain"; exit 1 ;;
  esac
  case "$d" in *.*) ;; *) echo "error: bad domain"; exit 1 ;; esac
  touch "$DATA/user_whitelist.txt"
  if grep -Fxq "$d" "$DATA/user_whitelist.txt"; then
    echo "ok: already"
  else
    echo "$d" >> "$DATA/user_whitelist.txt"
    rm -f "$DATA/counts.env" # §11：名单变了，计数缓存失效
    echo "ok"
  fi
  ;;
get-userwhite)
  cat "$DATA/user_whitelist.txt" 2>/dev/null
  ;;
get-userblock)
  cat "$DATA/user_blocklist.txt" 2>/dev/null
  ;;
save-userwhite|save-userblock)
  if [ "$1" = "save-userwhite" ]; then target="$DATA/user_whitelist.txt"; kind=white
  else target="$DATA/user_blocklist.txt"; kind=block; fi
  tmp="$target.tmp.$$"
  if printf '%s' "$2" | base64 -d > "$tmp" 2>/dev/null && [ "$(wc -c < "$tmp")" -lt 262144 ] && { [ -s "$tmp" ] || [ -z "$2" ]; }; then
    # §2：校验与归一化走 validate_list（与 list-commit 共用一份）；
    # 拦截名单里含 @@|| 例外行时直接报错，文件不动。
    if validate_list "$kind" "$tmp"; then
      mv "$tmp" "$target"
      rm -f "$DATA/counts.env" # §11：名单变了，计数缓存失效
      echo "ok"
    else
      rm -f "$tmp"
      echo "error: bad list (block 名单不能含 @@ 例外行)"
      exit 1
    fi
  else
    rm -f "$tmp"
    echo "error: decode failed"
    exit 1
  fi
  ;;
list-begin|list-chunk|list-commit)
  # §3：分块上传——单块 base64 ≤ 6000 字符，绕开单参数 128KB 上限。
  # 旧 save-user* 保留（≤96KB 名单仍可用），新面板走这套。
  # kind=white → user_whitelist.txt；kind=block → user_blocklist.txt；
  # kind=doh → doh_hosts.txt（DoH 端点表，按 block 语义校验纯域名）。
  # doh_hosts.txt 改完 15 秒内热重载；doh_nets.txt 没有面板编辑器，
  # 手改后守护 fastTick 看 mtime 变了就重下发规则（约 2 秒）。
  kind="$2"
  case "$kind" in white|block|doh) ;; *) echo "error: bad kind"; exit 1 ;; esac
  UP="$DATA/.upl"
  mkdir -p "$UP" || { echo "error: no tmpdir"; exit 1; }
  # 同一 kind 的上传是 begin→chunk*→commit 的多进程事务；用目录锁把
  # 两个面板/两个标签页的块串行化，避免 b64 交错拼坏名单。锁带时间戳，
  # 进程崩溃遗留的锁 10 分钟后可被下一次 begin 接管。
  list_lock_acquire() {
    _lk="$UP/$1.lock"
    if mkdir "$_lk" 2>/dev/null; then
      date +%s > "$_lk/ts" 2>/dev/null
      return 0
    fi
    _ts=$(cat "$_lk/ts" 2>/dev/null)
    case "$_ts" in ''|*[!0-9]*) _ts=0 ;; esac
    _now=$(date +%s 2>/dev/null)
    case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
    # 无 ts 说明上次 mkdir 后立刻崩溃；直接接管，否则锁永远不释放。
    if [ "$_ts" = "0" ] || { [ "$_now" -gt 0 ] && [ $((_now - _ts)) -gt 600 ]; }; then
      rm -rf "$_lk"
      mkdir "$_lk" 2>/dev/null || return 1
      date +%s > "$_lk/ts" 2>/dev/null
      return 0
    fi
    return 1
  }
  case "$1" in
    list-begin)
      list_lock_acquire "$kind" || { echo "error: list busy"; exit 1; }
      : > "$UP/$kind.b64" || { rm -rf "$UP/$kind.lock"; echo "error: no tmpdir"; exit 1; }
      echo "ok" ;;
    list-chunk)
      [ -d "$UP/$kind.lock" ] || { echo "error: no upload session"; exit 1; }
      chunk="$3"
      case "$chunk" in ''|*[!A-Za-z0-9+/=]*) echo "error: bad chunk"; exit 1 ;; esac
      _sz=$(wc -c < "$UP/$kind.b64" 2>/dev/null | tr -d ' ')
      case "$_sz" in ''|*[!0-9]*) _sz=0 ;; esac
      [ "$_sz" -lt 360000 ] || { echo "error: list too big"; exit 1; }
      printf '%s' "$chunk" >> "$UP/$kind.b64" || { echo "error: write failed"; exit 1; }
      echo "ok" ;;
    list-commit)
      [ -d "$UP/$kind.lock" ] || { echo "error: no upload session"; exit 1; }
      _lk="$UP/$kind.lock"
      trap 'rm -rf "$_lk"' EXIT
      tmp="$UP/$kind.txt.$$"
      if base64 -d < "$UP/$kind.b64" > "$tmp" 2>/dev/null && [ "$(wc -c < "$tmp")" -lt 262144 ]; then
        # doh_hosts.txt 是纯域名表：按 block 语义校验（@@|| 例外行直接拒）。
        if [ "$kind" = "doh" ]; then vkind=block; else vkind="$kind"; fi
        if validate_list "$vkind" "$tmp"; then
          # doh_hosts.txt 是拦截表：空表会被接受并让 DoH 拦截失效，拒绝误存空文件。
          if [ "$kind" = "doh" ] && [ ! -s "$tmp" ]; then
            rm -f "$tmp"
            echo "error: empty doh list"
            exit 1
          fi
          # 面板写入与 doh-check 走同一份支付/OTA 守卫（1.3.2 缺口）。
          if [ "$kind" = "doh" ]; then
            _hit=$(doh_deny_hit "$tmp")
            if [ -n "$_hit" ]; then
              rm -f "$tmp"
              echo "error: 端点表里出现支付/OTA 域（$_hit），会断支付与系统更新"
              exit 1
            fi
          fi
          case "$kind" in
            white) target="$DATA/user_whitelist.txt" ;;
            block) target="$DATA/user_blocklist.txt" ;;
            doh) target="$DATA/doh_hosts.txt" ;;
          esac
          if mv "$tmp" "$target"; then
            rm -f "$DATA/counts.env" # §11：名单变了，计数缓存失效
            echo "ok"
          else
            rm -f "$tmp"
            echo "error: save failed"
            exit 1
          fi
        else
          rm -f "$tmp"
          echo "error: bad list (block/doh 名单不能含 @@ 例外行)"
          exit 1
        fi
      else
        rm -f "$tmp"
        echo "error: decode failed"
        exit 1
      fi
      ;;
  esac
  ;;
get-sources)
  if [ -f "$SOURCES" ]; then
    cat "$SOURCES"
  elif [ -f "$MODDIR/data/rule_sources.txt" ]; then
    cat "$MODDIR/data/rule_sources.txt"
  else
    echo "error: no rule_sources.txt"
    exit 1
  fi
  ;;
save-sources)
  tmp="$SOURCES.tmp"
  if printf '%s' "$2" | base64 -d 2>/dev/null | tr -d '\r' > "$tmp" && [ "$(wc -c < "$tmp")" -lt 65536 ]; then
    # 每行非空非注释行必须是 "block|allow https://..." (只认 https);
    # 至少要有一条有效源, 否则拒绝保存 (空订阅源等于关掉云端更新)。
    nsrc=$(grep -c -E '^(block|allow) https://[^[:space:]]+$' "$tmp" 2>/dev/null | tr -d ' ')
    if [ "$nsrc" -ge 1 ] && ! grep -v -e '^[[:space:]]*$' -e '^[[:space:]]*#' "$tmp" | grep -vq -E '^(block|allow) https://[^[:space:]]+$'; then
      mv "$tmp" "$SOURCES"
      echo "ok"
    else
      rm -f "$tmp"
      echo "error: bad sources (need 'block|allow https://...' lines only)"
      exit 1
    fi
  else
    rm -f "$tmp"
    echo "error: decode failed"
    exit 1
  fi
  ;;
sources-status)
  if [ -f "$CLOUD_STATUS" ]; then
    cat "$CLOUD_STATUS"
  else
    echo "last_update="
    echo "last_success="
    echo "status=never"
    echo "cloud_block=$(count_domains "$DATA/blocklist.txt")"
    echo "cloud_allow=$(count_domains "$DATA/whitelist.txt")"
    echo "cloud_block_wild=$(count_domains "$DATA/block_wildcard.txt")"
    echo "cloud_allow_wild=$(count_domains "$DATA/allow_wildcard.txt")"
    echo "sources_ok=0"
    echo "sources_fail=0"
  fi
  ;;
clear-cloud)
  # 写回空占位 (不是删文件): 守护进程热重载为空名单即不拦截;
  # 用户名单、备份与订阅源不动, 下次 update-rules 可重新拉取。
  if [ -f "$MODDIR/data/blocklist.txt" ]; then
    cp "$MODDIR/data/blocklist.txt" "$DATA/blocklist.txt"
  else
    printf '# 云端管理，由 update-rules 写入，勿手动改\n' > "$DATA/blocklist.txt"
  fi
  if [ -f "$MODDIR/data/whitelist.txt" ]; then
    cp "$MODDIR/data/whitelist.txt" "$DATA/whitelist.txt"
  else
    printf '# 云端管理，由 update-rules 写入，勿手动改\n' > "$DATA/whitelist.txt"
  fi
  if [ -f "$MODDIR/data/block_wildcard.txt" ]; then
    cp "$MODDIR/data/block_wildcard.txt" "$DATA/block_wildcard.txt"
  else
    printf '# 云端通配符规则，由 update-rules 写入，勿手动改\n' > "$DATA/block_wildcard.txt"
  fi
  if [ -f "$MODDIR/data/allow_wildcard.txt" ]; then
    cp "$MODDIR/data/allow_wildcard.txt" "$DATA/allow_wildcard.txt"
  else
    printf '# 云端通配符规则，由 update-rules 写入，勿手动改\n' > "$DATA/allow_wildcard.txt"
  fi
  rm -f "$CLOUD_STATUS"
  rm -f "$DATA/counts.env" # §11：规则清了，计数缓存失效
  echo "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null) cloud cleared: lists reset to empty placeholders" >> "$DATA/daemon.log" 2>/dev/null
  echo "ok"
  ;;
clear-dns-cache)
  # 清理系统 DNS 缓存 (抖音加载慢引出): 改规则/加白后, 之前被拦的
  # 域名可能还留在 netd 的缓存里 (NXDOMAIN 也会被缓存), 不清就得
  # 等 TTL 过期才生效。ndc resolver flushdefaultif 刷默认网络
  # (WiFi/流量) 的缓存; 守护进程本身不缓存 DNS, 不用重启。
  # ndc 不可用或刷失败时直接报错 (别假装成功), 面板会提示改用
  # 飞行模式开关一次 (换网也会清缓存)。
  NDC=$(command -v ndc 2>/dev/null)
  [ -z "$NDC" ] && [ -x /system/bin/ndc ] && NDC=/system/bin/ndc
  if [ -z "$NDC" ]; then
    echo "error: ndc not found"
    exit 1
  fi
  if "$NDC" resolver flushdefaultif >/dev/null 2>&1; then
    echo "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null) dns cache flushed" >> "$DATA/daemon.log" 2>/dev/null
    echo "ok"
  else
    echo "error: ndc flush failed"
    exit 1
  fi
  ;;
update-rules)
  # 云端更新: 逐源下载 → 解析 AdGuard 语法 → 合并去重 → 原子写入
  # blocklist.txt / whitelist.txt。任一合并结果低于阈值 (block <1000
  # 或 allow <10) 即整体失败, 旧文件原样保留; 绝不碰 user_* 名单。
  # v1.0.7 fallback: jsDelivr 主路下载失败或解析出 0 条时, 自动换算成
  # raw.githubusercontent.com 再试一次 (1.0.6 真机上 raw 直连超时, 主路
  # 改走 jsDelivr 后仍保留 raw 作备路, 双路都挂才判该源失败)。
  # v1.2.11 稳定路线: 主路失败后先试 Cloudflare 中转 (relay_url),
  # 再试 raw; 另外更新前先探本机代理, 代理可用时全部下载走代理
  # (见预取前的探测), 流量和 WiFi 下都下不到时多两条活路。
  # v1.0.9: 任何失败都要写 cloud_status.txt (以前提前退出时不写, 面板
  # 一直显示 20:00 那条旧记录, 刷新也没反应, 根本看不出这次为什么失败)。
  now=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
  now_ts=$(date '+%s' 2>/dev/null)
  i=0; ok_n=0; fail_n=0; go_all=1; parse_summary=""
  early_fail() {
    # $1 = 原因文本。写一份只有总览、没有分源行的状态, 面板直接显示原因。
    prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    {
      echo "last_update=$now"
      echo "last_update_ts=$now_ts"
      echo "last_success=${prev_ok}"
      echo "status=fail"
      echo "error=$1"
      echo "cloud_block=$(count_domains "$DATA/blocklist.txt")"
      echo "cloud_allow=$(count_domains "$DATA/whitelist.txt")"
      echo "cloud_block_wild=$(count_domains "$DATA/block_wildcard.txt")"
      echo "cloud_allow_wild=$(count_domains "$DATA/allow_wildcard.txt")"
      echo "sources_total=$i"
      echo "sources_ok=$ok_n"
      echo "sources_fail=$fail_n"
    } > "$CLOUD_STATUS.tmp" && mv "$CLOUD_STATUS.tmp" "$CLOUD_STATUS"
    echo "$now cloud update failed: $1" >> "$DATA/daemon.log" 2>/dev/null
    echo "error: $1"
    exit 1
  }
  busy_note() {
    # §10：被别的更新挡下时，不碰上一轮的真实结果（last_update /
    # last_success / 各计数原样保留），只写 status=busy + busy_since，
    # 面板显示「另一轮更新正在进行」而不是红色失败。最后 exit 1：
    # 这一轮不跑，不能继续往下走。
    _prev_up=$(grep '^last_update=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_cb=$(grep '^cloud_block=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_ca=$(grep '^cloud_allow=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_cbw=$(grep '^cloud_block_wild=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_caw=$(grep '^cloud_allow_wild=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_tot=$(grep '^sources_total=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_okn=$(grep '^sources_ok=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_fail=$(grep '^sources_fail=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    {
      echo "last_update=${_prev_up}"
      echo "last_success=${_prev_ok}"
      echo "status=busy"
      echo "error=$1"
      echo "busy_since=$now"
      echo "cloud_block=${_prev_cb}"
      echo "cloud_allow=${_prev_ca}"
      echo "cloud_block_wild=${_prev_cbw}"
      echo "cloud_allow_wild=${_prev_caw}"
      echo "sources_total=${_prev_tot}"
      echo "sources_ok=${_prev_okn}"
      echo "sources_fail=${_prev_fail}"
    } > "$CLOUD_STATUS.tmp" && mv "$CLOUD_STATUS.tmp" "$CLOUD_STATUS"
    echo "$now cloud update skipped: $1" >> "$DATA/daemon.log" 2>/dev/null
    echo "error: $1"
    exit 1
  }
  if [ "$(cfg_get CLOUD_RULES)" = "0" ]; then
    early_fail "cloud disabled (CLOUD_RULES=0)"
  fi
  src="$SOURCES"
  [ -f "$src" ] || src="$MODDIR/data/rule_sources.txt"
  if [ ! -f "$src" ]; then
    early_fail "no rule_sources.txt"
  fi
  # 锁: 拿不到时先看是不是死锁——锁里记着持有者 pid 与加锁时间,
  # pid 已死或锁超过 10 分钟就当死锁清掉再拿; 否则才是真的在跑。
  # (旧版死锁永不清: 一次被杀掉的更新会让之后每次更新都秒失败,
  #  且不写状态, 面板永远停在旧记录上, 刷新也没反应。)
  lockdir="$DATA/.cloud_update.lock"
  if ! mkdir "$lockdir" 2>/dev/null; then
    stale=0
    holder=$(cat "$lockdir/holder" 2>/dev/null)
    hpid=${holder%% *}; hts=${holder##* }
    case "$hts" in ''|*[!0-9]*) hts=0 ;; esac
    if [ -n "$now_ts" ] && [ "$((now_ts - hts))" -ge 600 ]; then stale=1; fi
    case "$hpid" in ''|*[!0-9]*) stale=1 ;; *) kill -0 "$hpid" 2>/dev/null || stale=1 ;; esac
    if [ "$stale" = "1" ]; then
      echo "$now cloud update: clearing stale lock (holder=$holder)" >> "$DATA/daemon.log" 2>/dev/null
      rm -rf "$lockdir"
      mkdir "$lockdir" 2>/dev/null || busy_note "update already running"
    else
      busy_note "update already running"
    fi
  fi
  echo "$$ $now_ts" > "$lockdir/holder"
  trap 'rm -rf "$lockdir" 2>/dev/null' EXIT INT TERM
  tmpdir="$DATA/.cloud_tmp"
  rm -rf "$tmpdir"
  mkdir -p "$tmpdir" || early_fail "cannot create tmpdir"
  : > "$tmpdir/block_all.txt"
  : > "$tmpdir/allow_all.txt"
  : > "$tmpdir/block_wild_all.txt"
  : > "$tmpdir/allow_wild_all.txt"
  : > "$tmpdir/src_status.txt"
  # §4：下载限 8MB（当前规则 2.7MB 的 3 倍余量）。curl --max-filesize
  # 只在服务端给出 Content-Length 时提前中止，仍需下载后兜底检查；
  # 空文件或超限都算失败，源被投毒/指错大文件时不再把 /data 写满。
  fetch_url() {
    [ -n "$1" ] || return 1
    case "$1" in -*) return 1 ;; esac
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --max-time 30 --max-filesize 8388608 -o "$2" "$1" 2>/dev/null || return 1
    elif command -v wget >/dev/null 2>&1; then
      wget -q -T 30 -O "$2" "$1" 2>/dev/null || return 1
    else
      return 127
    fi
    _sz=$(wc -c < "$2" 2>/dev/null | tr -d ' ')
    case "$_sz" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_sz" -gt 0 ] && [ "$_sz" -le 8388608 ] || return 1
    return 0
  }
  # fallback_url: jsDelivr 主路的备路换算。仅认
  # https://cdn.jsdelivr.net/gh/<owner>/<repo>@<branch>/<file> 形态,
  # 换算成 https://raw.githubusercontent.com/<owner>/<repo>/<branch>/<file>;
  # 非 jsDelivr 源无备路, 输出空。
  fallback_url() {
    printf '%s' "$1" | sed -n 's|^https://cdn.jsdelivr.net/gh/\([^/][^/]*\)/\([^/@][^@]*\)@\([^/][^/]*\)/\(.*\)$|https://raw.githubusercontent.com/\1/\2/\3/\4|p'
  }
  # relay_url: jsDelivr 主路的中转换算。仅认
  # https://cdn.jsdelivr.net/gh/<owner>/<repo>@<branch>/<file> 形态,
  # 且文件只认 blacklist.txt / whitelist.txt, 换算成 Cloudflare 中转
  # https://nora-adblock-update.wazjy041006.workers.dev/rules/<file>
  # (与 update.json 同一个 Worker, 同样回 Cache-Control: no-store,
  # 中转在边缘拉取, 不受手机直连 raw 常被拦的影响); 其余输出空。
  # 注意: 这里 sed 定界符用 # 而不用 |, 因为文件名分支要写 \| 交替;
  # 定界符是 | 时 \| 会被当成转义的定界符 (字面 |), 交替就失效了。
  relay_url() {
    printf '%s' "$1" | sed -n 's#^https://cdn.jsdelivr.net/gh/\([^/][^/]*\)/\([^/@][^@]*\)@\([^/][^/]*\)/\(blacklist\.txt\|whitelist\.txt\)$#https://nora-adblock-update.wazjy041006.workers.dev/rules/\4#p'
  }
  # cdn_url <host> <url>: jsDelivr 主路换个 CDN 出口 (同内容、不同
  # 节点)。仅认 https://cdn.jsdelivr.net/gh/ 开头的地址, 换算成
  # https://<host>/gh/...; quantil (网宿, 国内节点) 与 fastly 都是
  # jsDelivr 自家的出口, 内容与主路完全一致, 不用经过第三方; 其余
  # 地址输出空。
  cdn_url() {
    printf '%s' "$2" | sed -n "s#^https://cdn\.jsdelivr\.net/gh/#https://$1/gh/#p"
  }
  # 解析一个下载文件为纯域名 (每行一条, 输出到 $2, 不排序去重) 与通配
  # 符 (含 * 的行, 输出到 $3, 也不排序去重): 单遍 awk 代替原来的 7 道
  # 工序 (sed→grep→sed→awk→tr→sed→grep→sort), 每道工序都要把整个文件
  # 扫一遍、还要多起一个进程; 手机上进程创建与管道开销大, 单遍能省
  # 掉大半时间。去重只在合并时做一次 (LC_ALL=C sort -u), 每源条数是
  # 解析出行数 (含重复), 合并后的总数仍是精确去重值。输出与旧版在三
  # 份真实规则上逐行比对过, 完全一致。
  # v1.0.13 通配符: 带 * 的行以前直接丢弃 (域名正则过不了), 现在归一
  # 化后写 wild 文件, 由守护进程的 glob 匹配执行 (裸 *xxx* 是子串匹配,
  # ||*域名^ 是子域通配)。含 / 的是正则规则 (如 @@/.*weixin.*/), 两边
  # 都不收; 只有 *、没有字母数字的也不要。||*.域名^ 仍按旧版走纯域名
  # (去 *. 后是普通域名, 后缀匹配已含子域)。
  parse_rules_file() {
    # v1.0.15: 优先用守护进程的 Go 解析器 (parse-rules): Go 解析 12 万
    # 条只要几十毫秒, 手机上 toybox awk 要几秒, 是更新卡顿的最大头。
    # Go 输出与 awk 逐行等价 (daemon/parsecmd_test.go 对真实规则文件
    # 比对过); 二进制不在、太旧 (grep 不到 parse-rules 字串, 见下) 或
    # 命令失败时回落 awk, 行为与旧版一致。两种路径都设置 PARSE_N /
    # PARSE_NW (解析出的条数, 含重复, 与旧版 wc -l 语义一致) 与
    # PARSE_GO (1=Go 解析, 0=awk 解析, 决定合并时能否省掉 sort -u)。
    # 注意: 旧版二进制没有 parse-rules 子命令, 直接跑 "$BIN parse-rules"
    # 会落进默认分支启动守护进程, 所以先 grep 字串确认二进制是新版。
    # 计时 (PARSE_SECS, 秒级): Go 是 0 秒级、awk 是秒级, 写进本次更新
    # 的 src_status 与 daemon.log, 下次更新一眼就能看出手机上走的
    # 是哪条解析路线、花了多久, 不再静默回落。
    PARSE_SECS=0
    parse_start=$(date +%s 2>/dev/null); parse_start=${parse_start:-0}
    if ensure_bin_exec && grep -q "parse-rules" "$BIN" 2>/dev/null && out=$("$BIN" parse-rules "$1" "$2" "$3" 2>/dev/null); then
      case "$out" in
        plain=*)
          parse_n=${out#plain=}; parse_n=${parse_n%% *}
          parse_nw=${out##*wild=}
          case "$parse_n$parse_nw" in ''|*[!0-9]*) ;;
            *)
              PARSE_N=$parse_n; PARSE_NW=$parse_nw; PARSE_GO=1
              _now=$(date +%s 2>/dev/null); _now=${_now:-0}; PARSE_SECS=$((_now - parse_start)); [ "$PARSE_SECS" -lt 0 ] && PARSE_SECS=0
              return 0 ;;
          esac
          ;;
      esac
    fi
    PARSE_GO=0
    # 先建空输出: awk 只在第一次 print 时建文件, 0 条时文件不存在会
    # 让调用方的 wc -l 取到空值。
    : > "$2"
    : > "$3"
    # AWK-PARSER-BEGIN (parsecmd_test.go 从这里抽 awk 程序做等价比对)
    LC_ALL=C awk -v plain="$2" -v wild="$3" '
      {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
        if ($0 == "") next
        if (substr($0, 1, 1) == "!" || substr($0, 1, 1) == "#") next
        if (substr($0, 1, 4) == "@@||") $0 = substr($0, 5)
        else if (substr($0, 1, 2) == "||") $0 = substr($0, 3)
        else if (substr($0, 1, 1) == "|") $0 = substr($0, 2)
        p = index($0, "^"); if (p) $0 = substr($0, 1, p - 1)
        p = index($0, "$"); if (p) $0 = substr($0, 1, p - 1)
        if ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "::") d = $2
        else if (NF == 1) d = $1
        else next
        if (d == "") next
        d = tolower(d)
        if (substr(d, length(d), 1) == ".") d = substr(d, 1, length(d) - 1)
        if (substr(d, 1, 2) == "*.") d = substr(d, 3)
        if (index(d, "/")) next
        if (index(d, "*")) {
          if (d ~ /[^a-z0-9.*-]/) next
          if (d ~ /^\*+$/) next
          lit = d; gsub(/\*/, "", lit)
          if (lit == "" || lit !~ /[a-z0-9]/) next
          if (length(d) > 253) next
          print d > wild
          next
        }
        if (d ~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) print d > plain
      }' "$1"
    # AWK-PARSER-END
    PARSE_N=$(wc -l < "$2" 2>/dev/null | tr -d ' ')
    PARSE_NW=$(wc -l < "$3" 2>/dev/null | tr -d ' ')
    case "$PARSE_N$PARSE_NW" in ''|*[!0-9]*) PARSE_N=0; PARSE_NW=0 ;; esac
    _now=$(date +%s 2>/dev/null); _now=${_now:-0}; PARSE_SECS=$((_now - parse_start)); [ "$PARSE_SECS" -lt 0 ] && PARSE_SECS=0
  }
  # v1.2.11 稳定路线之代理探测: 先探本机代理 (Box/Mihomo 默认
  # 127.0.0.1:7890) 是否真的能用。探测只认一次真实的代理往返:
  # 经代理拉 jsDelivr 首页, 5 秒超时, 拿到任何 HTTP 返回码 (含 3xx
  # 跳转) 都算可用; 返回码为空或 000 (连不上 / 超时) 算不可用。
  # 只看端口通不通会误判 (端口上挂着别的服务也算通), 所以必须走
  # 一次完整往返。代理可用时之后所有下载都走代理 (curl 与 wget 都
  # 认 http_proxy/https_proxy 环境变量): 经代理下载时域名由代理那
  # 边解析, 能绕过手机上私人 DNS 不通导致两个源都下不到的问题;
  # 代理不可用就直连, 行为与旧版一致。
  PROXY_ON=0
  PROXY_STATE=direct
  if command -v curl >/dev/null 2>&1; then
    probe_code=$(curl -s -o /dev/null -m 5 --proxy http://127.0.0.1:7890 -w "%{http_code}" https://cdn.jsdelivr.net/ 2>/dev/null)
    case "$probe_code" in ''|000) ;; *) PROXY_ON=1; PROXY_STATE=proxy ;; esac
  fi
  if [ "$PROXY_ON" = "1" ]; then
    export http_proxy="http://127.0.0.1:7890" https_proxy="http://127.0.0.1:7890" HTTP_PROXY="http://127.0.0.1:7890" HTTPS_PROXY="http://127.0.0.1:7890"
  fi
  # v1.0.15 并行预取: 两源的主路同时拉 (黑名单 2.7MB 与白名单 15KB
  # 各自走自己的连接), 循环里直接用预取到的文件, 省一次往返+握手。
  # 预取就是主路那一次尝试: 没取到文件 = 主路失败, 循环里直接走
  # 备路, 不在同一个主路上重试 (别等两遍 30 秒)。索引 pi 与主循环
  # 的 i 对齐 (都只数非空非 # 行)。
  pi=0
  while IFS= read -r pline || [ -n "$pline" ]; do
    pline=$(printf '%s' "$pline" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/\r$//')
    case "$pline" in ''|'#'*) continue ;; esac
    pi=$((pi + 1))
    pkind=${pline%% *}
    purl=${pline#* }
    case "$pkind" in block|allow) ;; *) continue ;; esac
    case "$purl" in 'https://'*) ;; *) continue ;; esac
    case "$purl" in *' '*) continue ;; esac
    fetch_url "$purl" "$tmpdir/dl_$pi" &
  done < "$src"
  wait
  # try_alt <url> <tag> <via名>: 依次试一个备选下载地址。下载到且
  # 解析出 >0 条才算拿到, 成功时把解析结果搬到 parsed_$i, 设
  # n/nw/via/dl_ok; 失败返回 1, 调用方继续试下一个。tag 只用来给
  # 临时文件起名 (dl_${i}_<tag> / parsed_${i}_<tag>), 与 via 名一致。
  try_alt() {
    _alt_url=$1; _alt_tag=$2; _alt_via=$3
    [ -n "$_alt_url" ] || return 1
    fetch_url "$_alt_url" "$tmpdir/dl_${i}_${_alt_tag}" || return 1
    parse_rules_file "$tmpdir/dl_${i}_${_alt_tag}" "$tmpdir/parsed_${i}_${_alt_tag}" "$tmpdir/parsed_${i}_${_alt_tag}.wild"
    [ "$PARSE_GO" = "1" ] || go_all=0
    _alt_n=$PARSE_N; _alt_nw=$PARSE_NW
    [ "$_alt_n" -gt 0 ] || return 1
    cp "$tmpdir/parsed_${i}_${_alt_tag}" "$tmpdir/parsed_$i"
    cp "$tmpdir/parsed_${i}_${_alt_tag}.wild" "$tmpdir/parsed_$i.wild"
    n=$_alt_n; nw=$_alt_nw; via=$_alt_via; dl_ok=1
    return 0
  }
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/\r$//')
    case "$line" in ''|'#'*) continue ;; esac
    kind=${line%% *}
    url=${line#* }
    i=$((i + 1))
    case "$kind" in block|allow) ;; *) echo "src_${i}_kind=$kind" >> "$tmpdir/src_status.txt"; echo "src_${i}_url=$url" >> "$tmpdir/src_status.txt"; echo "src_${i}_status=fail" >> "$tmpdir/src_status.txt"; echo "src_${i}_count=0" >> "$tmpdir/src_status.txt"; echo "src_${i}_error=bad kind (want block|allow)" >> "$tmpdir/src_status.txt"; echo "src_${i}_via=primary" >> "$tmpdir/src_status.txt"; echo "src_${i}_fallback_url=" >> "$tmpdir/src_status.txt"; echo "src_${i}_relay_url=" >> "$tmpdir/src_status.txt"; fail_n=$((fail_n + 1)); continue ;; esac
    case "$url" in 'https://'*) ;; *) echo "src_${i}_kind=$kind" >> "$tmpdir/src_status.txt"; echo "src_${i}_url=$url" >> "$tmpdir/src_status.txt"; echo "src_${i}_status=fail" >> "$tmpdir/src_status.txt"; echo "src_${i}_count=0" >> "$tmpdir/src_status.txt"; echo "src_${i}_error=only https allowed" >> "$tmpdir/src_status.txt"; echo "src_${i}_via=primary" >> "$tmpdir/src_status.txt"; echo "src_${i}_fallback_url=" >> "$tmpdir/src_status.txt"; echo "src_${i}_relay_url=" >> "$tmpdir/src_status.txt"; fail_n=$((fail_n + 1)); continue ;; esac
    case "$url" in *' '*) echo "src_${i}_kind=$kind" >> "$tmpdir/src_status.txt"; echo "src_${i}_url=$url" >> "$tmpdir/src_status.txt"; echo "src_${i}_status=fail" >> "$tmpdir/src_status.txt"; echo "src_${i}_count=0" >> "$tmpdir/src_status.txt"; echo "src_${i}_error=bad url" >> "$tmpdir/src_status.txt"; echo "src_${i}_via=primary" >> "$tmpdir/src_status.txt"; echo "src_${i}_fallback_url=" >> "$tmpdir/src_status.txt"; echo "src_${i}_relay_url=" >> "$tmpdir/src_status.txt"; fail_n=$((fail_n + 1)); continue ;; esac
    # 主路先拉 (已在循环前并行预取, 这里只看文件在不在): 下载到且
    # 解析出 >0 条才算主路拿到, 否则按顺序试备选: 国内镜像
    # (quantil/fastly, jsDelivr 自家出口, 国内节点快) → 中转
    # (Cloudflare 边缘拉取, 不受手机直连 raw 常被拦的影响) →
    # 备路 raw 最后。一条通了就停。
    via=primary
    fb_url=$(fallback_url "$url")
    relay_url=$(relay_url "$url")
    quantil_url=$(cdn_url quantil.jsdelivr.net "$url")
    fastly_url=$(cdn_url fastly.jsdelivr.net "$url")
    dl_ok=0
    n=0
    nw=0
    if [ -s "$tmpdir/dl_$i" ]; then
      parse_rules_file "$tmpdir/dl_$i" "$tmpdir/parsed_$i" "$tmpdir/parsed_$i.wild"
      [ "$PARSE_GO" = "1" ] || go_all=0
      n=$PARSE_N
      nw=$PARSE_NW
      [ "$n" -gt 0 ] && dl_ok=1
    fi
    if [ "$dl_ok" -eq 0 ]; then try_alt "$quantil_url" quantil quantil; fi
    if [ "$dl_ok" -eq 0 ]; then try_alt "$fastly_url" fastly fastly; fi
    if [ "$dl_ok" -eq 0 ]; then try_alt "$relay_url" relay relay; fi
    if [ "$dl_ok" -eq 0 ]; then try_alt "$fb_url" fb fallback; fi
    if [ "$dl_ok" -eq 0 ]; then
      echo "src_${i}_kind=$kind" >> "$tmpdir/src_status.txt"
      echo "src_${i}_url=$url" >> "$tmpdir/src_status.txt"
      echo "src_${i}_status=fail" >> "$tmpdir/src_status.txt"
      echo "src_${i}_count=0" >> "$tmpdir/src_status.txt"
      echo "src_${i}_wild=0" >> "$tmpdir/src_status.txt"
      if [ -n "$relay_url" ]; then
        echo "src_${i}_error=download failed (primary+mirror+relay+fallback)" >> "$tmpdir/src_status.txt"
      elif [ -n "$fb_url" ]; then
        echo "src_${i}_error=download failed (primary+fallback)" >> "$tmpdir/src_status.txt"
      else
        echo "src_${i}_error=download failed" >> "$tmpdir/src_status.txt"
      fi
      echo "src_${i}_via=primary" >> "$tmpdir/src_status.txt"
      echo "src_${i}_fallback_url=$fb_url" >> "$tmpdir/src_status.txt"
      echo "src_${i}_relay_url=$relay_url" >> "$tmpdir/src_status.txt"
      echo "src_${i}_mirror_urls=$quantil_url $fastly_url" >> "$tmpdir/src_status.txt"
      fail_n=$((fail_n + 1))
      continue
    fi
    if [ "$kind" = "block" ]; then
      cat "$tmpdir/parsed_$i" >> "$tmpdir/block_all.txt"
      cat "$tmpdir/parsed_$i.wild" >> "$tmpdir/block_wild_all.txt"
    else
      cat "$tmpdir/parsed_$i" >> "$tmpdir/allow_all.txt"
      cat "$tmpdir/parsed_$i.wild" >> "$tmpdir/allow_wild_all.txt"
    fi
    if [ "$PARSE_GO" = "1" ]; then src_parse=go; else src_parse=awk; fi
    src_parse_secs=$PARSE_SECS
    parse_summary="$parse_summary$kind:$src_parse:${src_parse_secs}s "
    echo "src_${i}_kind=$kind" >> "$tmpdir/src_status.txt"
    echo "src_${i}_url=$url" >> "$tmpdir/src_status.txt"
    echo "src_${i}_status=ok" >> "$tmpdir/src_status.txt"
    echo "src_${i}_count=$n" >> "$tmpdir/src_status.txt"
    echo "src_${i}_wild=$nw" >> "$tmpdir/src_status.txt"
    echo "src_${i}_parse=$src_parse" >> "$tmpdir/src_status.txt"
    echo "src_${i}_parse_secs=$src_parse_secs" >> "$tmpdir/src_status.txt"
    echo "src_${i}_error=" >> "$tmpdir/src_status.txt"
    echo "src_${i}_via=$via" >> "$tmpdir/src_status.txt"
    echo "src_${i}_fallback_url=$fb_url" >> "$tmpdir/src_status.txt"
    echo "src_${i}_relay_url=$relay_url" >> "$tmpdir/src_status.txt"
    echo "src_${i}_mirror_urls=$quantil_url $fastly_url" >> "$tmpdir/src_status.txt"
    ok_n=$((ok_n + 1))
  done < "$src"
  if [ "$go_all" = "1" ]; then
    # 全部走 Go 解析: Go 内部已去重 (首次出现顺序), 合并只需改名,
    # 省掉 4 次 sort -u (12 万行在手机 sort 上也要几百毫秒) 与 4 次
    # 全量 cat 拷贝 (改名是同目录 rename, 零拷贝)。若以后
    # rule_sources.txt 出现两个同 kind 的源, 跨源重复由守护进程的
    # 集合语义兜底 (只影响面板计数, 不影响拦截)。
    mv "$tmpdir/block_all.txt" "$tmpdir/block_merged.txt"
    mv "$tmpdir/allow_all.txt" "$tmpdir/allow_merged.txt"
    mv "$tmpdir/block_wild_all.txt" "$tmpdir/block_wild_merged.txt"
    mv "$tmpdir/allow_wild_all.txt" "$tmpdir/allow_wild_merged.txt"
  else
    LC_ALL=C sort -u "$tmpdir/block_all.txt" > "$tmpdir/block_merged.txt"
    LC_ALL=C sort -u "$tmpdir/allow_all.txt" > "$tmpdir/allow_merged.txt"
    LC_ALL=C sort -u "$tmpdir/block_wild_all.txt" > "$tmpdir/block_wild_merged.txt"
    LC_ALL=C sort -u "$tmpdir/allow_wild_all.txt" > "$tmpdir/allow_wild_merged.txt"
  fi
  block_n=$(wc -l < "$tmpdir/block_merged.txt" 2>/dev/null | tr -d ' ')
  allow_n=$(wc -l < "$tmpdir/allow_merged.txt" 2>/dev/null | tr -d ' ')
  wild_block_n=$(wc -l < "$tmpdir/block_wild_merged.txt" 2>/dev/null | tr -d ' ')
  wild_allow_n=$(wc -l < "$tmpdir/allow_wild_merged.txt" 2>/dev/null | tr -d ' ')
  # 旧的成功时间 (失败时保留, 成功时更新)。
  prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  write_status() {
    # $1 = ok|fail, $2 = error 文本
    # ok 时用已算好的合并计数 (最终文件 = 3 行 # 注释 + 合并内容,
    # count_domains 数的就是非 # 非空行, 两者逐行一致, 不必再 grep
    # 重扫 4 个文件); fail 时文件没动, 用旧文件的实际计数。
    if [ "$1" = "ok" ]; then
      cb=$block_n; ca=$allow_n; cbw=$wild_block_n; caw=$wild_allow_n
    else
      cb=$(count_domains "$DATA/blocklist.txt")
      ca=$(count_domains "$DATA/whitelist.txt")
      cbw=$(count_domains "$DATA/block_wildcard.txt")
      caw=$(count_domains "$DATA/allow_wildcard.txt")
    fi
    {
      echo "last_update=$now"
      echo "last_update_ts=$now_ts"
      if [ "$1" = "ok" ]; then echo "last_success=$now"; else echo "last_success=${prev_ok}"; fi
      echo "status=$1"
      echo "error=$2"
      echo "cloud_block=$cb"
      echo "cloud_allow=$ca"
      echo "cloud_block_wild=$cbw"
      echo "cloud_allow_wild=$caw"
      echo "sources_total=$i"
      echo "sources_ok=$ok_n"
      echo "sources_fail=$fail_n"
      echo "proxy=$PROXY_STATE"
      cat "$tmpdir/src_status.txt" 2>/dev/null
    } > "$CLOUD_STATUS.tmp" && mv "$CLOUD_STATUS.tmp" "$CLOUD_STATUS"
  }
  # 阈值: 合并后 block <1000 或 allow <10 即整体失败 (自建黑 1.3 万+，
  # 正常更新应远超阈值；低于阈值说明源坏了或下错了)。
  fail_reason=""
  if [ "$block_n" -lt 1000 ]; then
    fail_reason="merged block rules too few ($block_n < 1000)"
  elif [ "$allow_n" -lt 10 ]; then
    fail_reason="merged allow rules too few ($allow_n < 10)"
  fi
  if [ -n "$fail_reason" ]; then
    write_status fail "$fail_reason"
    echo "$now cloud update failed: $fail_reason (old lists kept) route=$PROXY_STATE" >> "$DATA/daemon.log" 2>/dev/null
    rm -rf "$tmpdir"
    rm -rf "$lockdir" 2>/dev/null
    echo "error: $fail_reason"
    exit 1
  fi
  # 成功才写: 先备份旧文件, 再原子替换 (守护进程按 mtime 热重载)。
  # §4：每个文件都「写临时 → 查错 → mv → 查错」，磁盘满时不再半更
  # 新却报 ok；最后读回校验行数再写 status=ok。
  [ -f "$DATA/blocklist.txt" ] && cp "$DATA/blocklist.txt" "$DATA/blocklist.txt.bak"
  [ -f "$DATA/whitelist.txt" ] && cp "$DATA/whitelist.txt" "$DATA/whitelist.txt.bak"
  [ -f "$DATA/block_wildcard.txt" ] && cp "$DATA/block_wildcard.txt" "$DATA/block_wildcard.txt.bak"
  [ -f "$DATA/allow_wildcard.txt" ] && cp "$DATA/allow_wildcard.txt" "$DATA/allow_wildcard.txt.bak"
  if ! {
    echo "# 云端规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    echo "# 来源：rule_sources.txt（自建 ad-dns-rules，走 jsDelivr、国内镜像、中转、备路 raw）"
    cat "$tmpdir/block_merged.txt"
  } > "$DATA/blocklist.txt.tmp"; then
    write_status fail "write blocklist.tmp failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write blocklist failed"; exit 1
  fi
  if ! mv "$DATA/blocklist.txt.tmp" "$DATA/blocklist.txt"; then
    write_status fail "replace blocklist failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write blocklist failed"; exit 1
  fi
  if ! {
    echo "# 云端规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    echo "# 来源：rule_sources.txt（自建 ad-dns-rules 白名单，走 jsDelivr、国内镜像、中转、备路 raw）"
    cat "$tmpdir/allow_merged.txt"
  } > "$DATA/whitelist.txt.tmp"; then
    write_status fail "write whitelist.tmp failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write whitelist failed"; exit 1
  fi
  if ! mv "$DATA/whitelist.txt.tmp" "$DATA/whitelist.txt"; then
    write_status fail "replace whitelist failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write whitelist failed"; exit 1
  fi
  if ! {
    echo "# 云端通配符规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    cat "$tmpdir/block_wild_merged.txt"
  } > "$DATA/block_wildcard.txt.tmp"; then
    write_status fail "write block_wildcard.tmp failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write block_wildcard failed"; exit 1
  fi
  if ! mv "$DATA/block_wildcard.txt.tmp" "$DATA/block_wildcard.txt"; then
    write_status fail "replace block_wildcard failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write block_wildcard failed"; exit 1
  fi
  if ! {
    echo "# 云端通配符规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    cat "$tmpdir/allow_wild_merged.txt"
  } > "$DATA/allow_wildcard.txt.tmp"; then
    write_status fail "write allow_wildcard.tmp failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write allow_wildcard failed"; exit 1
  fi
  if ! mv "$DATA/allow_wildcard.txt.tmp" "$DATA/allow_wildcard.txt"; then
    write_status fail "replace allow_wildcard failed"; rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: write allow_wildcard failed"; exit 1
  fi
  _n=$(wc -l < "$DATA/blocklist.txt" 2>/dev/null | tr -d ' ')
  if [ "${_n:-0}" -lt 1000 ]; then
    write_status fail "post-write verify failed (block=$_n)"
    echo "$now cloud update failed: post-write verify failed (block=$_n)" >> "$DATA/daemon.log" 2>/dev/null
    rm -rf "$tmpdir"; rm -rf "$lockdir" 2>/dev/null; echo "error: post-write verify failed"; exit 1
  fi
  rm -f "$DATA/counts.env" # §11：规则变了，计数缓存失效（守护 15 秒内重建）
  write_status ok ""
  echo "$now cloud update ok: block=$block_n allow=$allow_n wild_block=$wild_block_n wild_allow=$wild_allow_n sources_ok=$ok_n sources_fail=$fail_n parse=[$parse_summary] route=$PROXY_STATE" >> "$DATA/daemon.log" 2>/dev/null
  rm -rf "$tmpdir"
  rm -rf "$lockdir" 2>/dev/null
  echo "ok block=$block_n allow=$allow_n wild_block=$wild_block_n wild_allow=$wild_allow_n"
  ;;
set)
  key="$2"; val="$3"
  case "$key" in
    ENABLED|DNS_FILTER|SNI_FILTER|QUIC_FILTER|LOGGING|CLOUD_RULES|CLOUD_AUTO|MONET|LIQUID_GLASS|BLUR)
      case "$val" in 0|1) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    DOT_FILTER|DOH_FILTER|DOH_WATCH|SNI_REASM)
      case "$val" in 0|1) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    BLOCK_OBSERVE|BLOCK_OBSERVE_UID|APPEAL_ENABLE|CONN_LOG)
      case "$val" in 0|1) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    BLOCK_OBSERVE_KEEP)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 1 ] || [ "$val" -gt 90 ]; then echo "error: bad value"; exit 1; fi
      ;;
    TEMP_ALLOW_MIN)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 0 ] || [ "$val" -gt 1440 ]; then echo "error: bad value"; exit 1; fi
      ;;
    CONN_LOG_KEEP)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 60 ] || [ "$val" -gt 86400 ]; then echo "error: bad value"; exit 1; fi
      ;;
    CONN_LOG_MAX)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 10 ] || [ "$val" -gt 2000 ]; then echo "error: bad value"; exit 1; fi
      ;;
    QUIC_MODE)
      # 2 = 解析 QUIC Initial，1.4.0 才有 quic.go；现在写 2 会被守护钳回 1，
      # 面板却显示 2 → 用户以为解析开了。直接拒绝，别存一个骗人的值。
      # 1.4.0：模式 2（解析 Initial）已接进数据面，白名单放开；
      # 非法值仍然拒绝，避免把 config 写成面板读不懂的值。
      case "$val" in 0|1|2) ;; *) echo "error: bad value (0/1/2)" >&2; exit 1 ;; esac
      ;;
    QUIC_EXEMPT_PACKAGES)
      case "$val" in *[!A-Za-z0-9._,]*|*,,*) echo "error: bad value"; exit 1 ;; esac
      ;;
    THEME_MODE)
      case "$val" in auto|light|dark) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    CLOUD_INTERVAL_HOURS)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 1 ] || [ "$val" -gt 720 ]; then echo "error: bad value"; exit 1; fi
      ;;
    *) echo "error: bad key"; exit 1 ;;
  esac
  cfg_set "$key" "$val" || { echo "error: save config failed"; exit 1; }
  # 1.3.2 起守护只读 QUIC_MODE；旧键继续可用，但必须同步，否则
  # `set QUIC_FILTER 0` 会被 QUIC_MODE=1 覆盖，用户以为没生效/以为生效。
  if [ "$key" = "QUIC_FILTER" ]; then
    cfg_set QUIC_MODE "$val" || { echo "error: save config failed"; exit 1; }
  fi
  if [ "$key" = "ENABLED" ]; then
    # 总开关低频, 仍走停-等-拉-验: 保证旧守护退干净、新守护真的在跑,
    # 失败明确报 error (v1.0.7 的语义不变, 只是判活变廉价了)
    rc=0
    if [ "$val" = "0" ]; then
      stop_daemon || rc=1
    else
      start_daemon || rc=1
    fi
    if [ "$rc" != "0" ]; then
      # §5：启动/停止失败时把配置回滚到与实际状态一致的旧值，
      # 不让面板显示「开」而实际不拦（或反过来）。
      cfg_set ENABLED $((1 - val)) >/dev/null 2>&1
      echo "error: set $key=$val failed (daemon did not reach the requested state)"
      exit 1
    fi
  fi
  # 其余开关 (DNS_FILTER/SNI_FILTER/QUIC_FILTER/LOGGING/CLOUD_*/DOT_*/DOH_*/
  # SNI_REASM/QUIC_MODE/QUIC_EXEMPT_PACKAGES/BLOCK_OBSERVE*/TEMP_ALLOW_MIN/
  # APPEAL_ENABLE/CONN_LOG*) 只写配置立即返回 ok: 守护进程约 2 秒的快
  # 周期会感知并热生效 (过滤开关原地重下规则, 不重启守护)。
  # CLOUD_RULES 立即影响 update-rules 是否可跑, CLOUD_AUTO /
  # CLOUD_INTERVAL_HOURS 由 service.sh 每小时检查时读取。
  echo "ok"
  ;;
ensure)
  # 看护/开机入口：当前二进制在跑就什么都不做，否则走 start_daemon
  # 的身份校验（旧进程会被强停、半装状态拒绝启动）。
  if current_daemon_ok; then
    # 1.4.0：刷包只换文件不换进程，而 exe 路径判定在部分内核上不可靠
    # （已删除的 exe 不一定带 " (deleted)"）。再用版本兜底：运行中的
    # 守护版本与当前二进制不同 —— 一律重启，让新版本接管。
    _erv=$(pidfile_version); _ebv=$(binary_version)
    if [ -n "$_erv" ] && [ -n "$_ebv" ] && [ "$_erv" != "$_ebv" ]; then
      echo "$(date '+%Y-%m-%d %H:%M:%S') stale daemon: running=$_erv binary=$_ebv - restarting" >> "$DATA/daemon.log" 2>/dev/null
      stop_daemon >/dev/null 2>&1
      start_daemon >/dev/null 2>&1 && echo "ok" || { echo "error: ensure failed (stale restart)"; exit 1; }
    else
      echo "ok"
    fi
  else
    start_daemon >/dev/null 2>&1 && echo "ok" || { echo "error: ensure failed"; exit 1; }
  fi
  ;;
force-stop)
  # 升级专用：只停进程/清链，不改 ENABLED（不能调 stop 子命令，
  # stop 会写 ENABLED=0）。
  stop_daemon && echo "ok" || { echo "error: daemon did not stop"; exit 1; }
  ;;
daemon-state)
  # 诊断用：pidfile 版本、二进制版本、是不是当前进程、最新启动行。
  echo "pidfile_version=$(pidfile_version)"
  echo "binary_version=$(binary_version)"
  echo "pid=$(pidfile_pid)"
  if current_daemon_ok; then echo "current=1"; else echo "current=0"; fi
  echo "latest_log_version=$(latest_started_version)"
  _p=$(current_pid)
  if [ -n "$_p" ]; then
    echo "exe=$(readlink "/proc/$_p/exe" 2>/dev/null)"
    # 1.3.4 N5 启动时长：/proc/<pid>/stat starttime（开机后时钟滴答）
    # 与 /proc/uptime 相减；CLK_TCK 读不到按 100（Android 内核默认值）。
    _hz=$(getconf CLK_TCK 2>/dev/null); case "$_hz" in ''|*[!0-9]*) _hz=100 ;; esac
    _start=$(sed 's/^.*) //' "/proc/$_p/stat" 2>/dev/null | awk '{print $20}')
    _up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
    case "$_start" in ''|*[!0-9]*) echo "uptime=" ;;
      *) case "$_up" in ''|*[!0-9]*) echo "uptime=" ;;
        *) _ut=$(( _up - _start / _hz )); [ "$_ut" -lt 0 ] && _ut=0; echo "uptime=$_ut" ;;
      esac ;;
    esac
  else
    echo "exe="
    echo "uptime="
  fi
  if is_running; then echo "running=1"; else echo "running=0"; fi
  ;;
dot-source)
  echo "daemon_bin_version=$(binary_version)"
  echo "running_version=$(latest_started_version)"
  echo "module_version=$(module_version)"
  echo "sni_filter=$(cfg_get_or SNI_FILTER 1)"
  echo "dot_filter=$(cfg_get_or DOT_FILTER 0)"
  echo "doh_filter=$(cfg_get_or DOH_FILTER 0)"
  echo "dot_rule_present=$(dot_rule_present)"
  echo "dot_rule_source=$(dot_rule_source)"
  if [ -f "$DATA/rules.meta" ]; then
    echo "rules_meta_version=$(grep -m1 '^version=' "$DATA/rules.meta" | cut -d= -f2-)"
    echo "rules_meta_pid=$(grep -m1 '^pid=' "$DATA/rules.meta" | cut -d= -f2-)"
    echo "rules_meta_at=$(grep -m1 '^at=' "$DATA/rules.meta" | cut -d= -f2-)"
  fi
  ;;
restart)
  # 普通重启：stop_daemon + start_daemon + restart_verify，结果写
  # restart.result。面板状态卡“重启守护”走这里，不做二次确认。
  _rerr=""
  if ! stop_daemon; then _rerr="stop failed"; fi
  if [ -z "$_rerr" ] && ! start_daemon; then _rerr="start failed"; fi
  if [ -z "$_rerr" ]; then
    if _verr=$(restart_verify 2>&1); then
      write_restart_result ok
      echo "ok"
    else
      _rerr="verify failed: $_verr"
    fi
  fi
  if [ -n "$_rerr" ]; then
    write_restart_result error "$_rerr"
    echo "error: $_rerr"
    exit 1
  fi
  ;;
force-restart)
  # 强制重启（1.3.4 F3，核心）：三路枚举 → TERM → KILL → 清锁/清链 →
  # 启动 → 校验。面板标题栏按钮与 diagnose 都走这里；失败时不启动
  # 新进程，结果写 $DATA/restart.result。
  if [ "$(id -u 2>/dev/null)" != "0" ]; then
    write_restart_result error "需要 root：请在 KernelSU/APatch/Magisk 的 WebUI 中运行"
    echo "error: 需要 root：请在 KernelSU/APatch/Magisk 的 WebUI 中运行"
    exit 1
  fi
  _pids=$(daemon_pids)
  for pid in $_pids; do kill -TERM "$pid" 2>/dev/null; done
  if [ -n "$_pids" ] && ! wait_pids_gone "$_pids" 15; then
    _pids2=$(daemon_pids)
    for pid in $_pids2; do kill -9 "$pid" 2>/dev/null; done
    wait_pids_gone "$_pids2" 10
  fi
  _left=$(daemon_pids)
  if [ -n "$_left" ]; then
    write_restart_result error "old daemon still running: pids=$(printf '%s' "$_left" | tr '\n' ' ')"
    echo "error: old daemon still running: pids=$(printf '%s' "$_left" | tr '\n' ' ')"
    exit 1
  fi
  rm -f "$PIDFILE"
  # 清死锁：config.lock / .cloud_update.lock 的 holder 已死就清掉。
  for _lk in "$CFG.lock" "$DATA/.cloud_update.lock"; do
    if [ -d "$_lk" ]; then
      _hp=$(cut -d' ' -f1 < "$_lk/holder" 2>/dev/null)
      case "$_hp" in ''|*[!0-9]*) rm -rf "$_lk" ;; *) kill -0 "$_hp" 2>/dev/null || rm -rf "$_lk" ;; esac
    fi
  done
  rm -f "$DATA/rules.env" "$DATA/rules.meta" "$DATA/restart.result"
  clear_chain_shell
  if ! chain_gone; then
    write_restart_result error "chain still hooked after cleanup"
    echo "error: chain still hooked after cleanup"
    exit 1
  fi
  if command -v setsid >/dev/null 2>&1; then
    setsid "$BIN" --start >/dev/null 2>&1 &
  else
    nohup "$BIN" --start >/dev/null 2>&1 &
  fi
  i=0
  while [ "$i" -lt 25 ]; do
    if current_daemon_ok; then break; fi
    sleep 0.2
    i=$((i + 1))
  done
  if _verr=$(restart_verify 2>&1); then
    write_restart_result ok
    echo "ok"
  else
    write_restart_result error "verify failed: $_verr"
    echo "error: verify failed: $_verr"
    exit 1
  fi
  ;;
boot)
  echo "##STATUS##";  sh "$0" status 2>/dev/null
  echo "##RECENT##";  sh "$0" recent 2>/dev/null
  echo "##OBSERVE##"; sh "$0" get-observe 2>/dev/null
  exit 0
  ;;
top-apps)
  # 1.4.0 按应用明细：聚合 block_observe.tsv 的 uid，输出 uid<tab>pkg<tab>count。
  _n=${2:-15}
  case "$_n" in ''|*[!0-9]*) _n=15 ;; esac
  [ "$_n" -gt 100 ] && _n=100
  [ -f "$DATA/block_observe.tsv" ] || { echo "none"; exit 0; }
  awk -F'\t' -v n="$_n" '{c[$2]+=$4} END{for(u in c) print u"\t"c[u]}' "$DATA/block_observe.tsv" 2>/dev/null \
    | sort -t"$(printf '\t')" -k2 -nr | head -n "$_n" \
    | while IFS="$(printf '\t')" read -r _u _c; do
        [ -n "$_u" ] || continue
        _pk=$(awk -v u="$_u" '$2==u {print $1; exit}' /data/system/packages.list 2>/dev/null)
        echo "uid=$_u pkg=${_pk} count=$_c"
      done
  ;;
config-export)
  _out=/sdcard/Download
  [ -d "$_out" ] || _out=/storage/emulated/0/Download
  [ -d "$_out" ] || _out=/data/local/tmp
  [ -d "$_out" ] || _out="$DATA"
  _ts=$(date +%Y%m%d-%H%M%S 2>/dev/null)
  _tmp="$DATA/.cfgbak.$$"; mkdir -p "$_tmp" || { echo "error: no tmpdir"; exit 1; }
  cp -f "$DATA/config" "$DATA/user_whitelist.txt" "$DATA/user_blocklist.txt" \
        "$DATA/doh_hosts.txt" "$DATA/doh_nets.txt" "$_tmp/" 2>/dev/null
  _tar="$_out/nora-config-$_ts.tar.gz"
  tar -czf "$_tar" -C "$_tmp" . 2>/dev/null || { rm -rf "$_tmp"; echo "error: tar failed"; exit 1; }
  rm -rf "$_tmp"
  echo "ok:$_tar"
  ;;
config-import)
  _out=/sdcard/Download
  [ -d "$_out" ] || _out=/storage/emulated/0/Download
  [ -d "$_out" ] || _out=/data/local/tmp
  _src=""
  if [ -n "$2" ]; then
    case "$2" in *..*) echo "error: bad path"; exit 1 ;; esac
    case "$2" in "$_out"/*) _src="$2" ;; *) echo "error: path outside $_out"; exit 1 ;; esac
  else
    _src=$(ls -1t "$_out"/nora-config-*.tar.gz 2>/dev/null | head -n 1)
  fi
  [ -n "$_src" ] && [ -f "$_src" ] || { echo "error: no backup found in $_out"; exit 1; }
  _tmp="$DATA/.cfgimp.$$"; mkdir -p "$_tmp" || { echo "error: no tmpdir"; exit 1; }
  tar -xzf "$_src" -C "$_tmp" 2>/dev/null || { rm -rf "$_tmp"; echo "error: extract failed"; exit 1; }
  _ts=$(date +%Y%m%d-%H%M%S 2>/dev/null)
  for _f in config user_whitelist.txt user_blocklist.txt doh_hosts.txt doh_nets.txt; do
    [ -f "$_tmp/$_f" ] || continue
    [ -f "$DATA/$_f" ] && cp -f "$DATA/$_f" "$DATA/$_f.$_ts.bak" 2>/dev/null
    cp -f "$_tmp/$_f" "$DATA/$_f" 2>/dev/null
  done
  rm -rf "$_tmp"; rm -f "$DATA/counts.env"
  echo "ok: restored from $_src"
  ;;
get-observe)
  # 1.4.0：一行一个域名记录，字段之间用 **分号** 分隔，
  #   epoch=499045;hour=2026-12-06 13;domain=a.com;uid=10374;pkg=;count=1
  #
  # 为什么不用空格/制表符：面板的 parseKV 是「整段输出 → 一个对象」的
  # 逐行 key=value 解析器，一行里塞多个 k=v 时它只会取到第一个键，
  # 其余全部丢失（真机上就是「文件里有 501 行，一行都没解析出来」）。
  # 分号不会出现在域名里，单行仍是 k=v 序列，前端用同一个解析器逐段切。
  [ -f "$DATA/block_observe.tsv" ] || { echo "none"; exit 0; }
  _pl=/data/system/packages.list
  [ -f "$_pl" ] || _pl=/dev/null
  _tab=$(printf '\t')
  tail -n 3000 "$DATA/block_observe.tsv" 2>/dev/null | awk -F "$_tab" -v plfile="$_pl" '
    BEGIN {
      while ((getline line < plfile) > 0) {
        n = split(line, a, " ")
        if (n >= 2) pkg[a[2]] = a[1]
      }
      close(plfile)
    }
    NF == 5 { print "epoch=" $1 ";hour=" $2 ";domain=" $3 ";uid=" $4 ";pkg=" pkg[$4] ";count=" $5; next }
    NF == 4 { print "epoch=;hour=" $1 ";domain=" $2 ";uid=" $3 ";pkg=" pkg[$3] ";count=" $4 }
  '
  ;;
temp-allow)
  # 临时放行（1.3.4 N3）：写 temp_allow.tsv（domain expire_ts），
  # 守护 15 秒内热加载；不写 user_whitelist.txt，到期自动恢复拦截。
  d=$(printf '%s' "$2" | tr 'A-Z' 'a-z' | sed 's|^https\?://||; s|/.*$||; s|:.*$||; s|\.$||')
  case "$d" in
    ''|*[!a-z0-9.-]*|.*|*..*|*.) echo "error: bad domain"; exit 1 ;;
  esac
  case "$d" in *.*) ;; *) echo "error: bad domain"; exit 1 ;; esac
  _min=${3:-$(cfg_get_or TEMP_ALLOW_MIN 10)}
  case "$_min" in ''|*[!0-9]*) _min=10 ;; esac
  [ "$_min" -gt 0 ] || { echo "error: temp allow disabled (TEMP_ALLOW_MIN=0)"; exit 1; }
  _now=$(date '+%s' 2>/dev/null); [ -n "$_now" ] || { echo "error: no date"; exit 1; }
  _exp=$(( _now + _min * 60 ))
  _tmp="$DATA/temp_allow.tsv.tmp.$$"
  { awk -v now="$_now" -F'\t' 'NF==2 && $2 > now { print }' "$DATA/temp_allow.tsv" 2>/dev/null; printf '%s\t%s\n' "$d" "$_exp"; } > "$_tmp" && mv "$_tmp" "$DATA/temp_allow.tsv"
  echo "ok expire=$_exp"
  ;;
appeal)
  # 误杀申诉（1.3.4 N3）：只写本地 appeals.log（域名/uid/时间/最近
  # 命中），不上传。
  [ "$(cfg_get_or APPEAL_ENABLE 1)" = "0" ] && { echo "error: appeals disabled"; exit 1; }
  d=$(printf '%s' "$2" | tr 'A-Z' 'a-z' | sed 's|^https\?://||; s|/.*$||; s|:.*$||; s|\.$||')
  case "$d" in
    ''|*[!a-z0-9.-]*|.*|*..*|*.) echo "error: bad domain"; exit 1 ;;
  esac
  case "$d" in *.*) ;; *) echo "error: bad domain"; exit 1 ;; esac
  _auid=$(awk -F'\t' -v dom="$d" '$2==dom {u=$3} END {print u+0}' "$DATA/block_observe.tsv" 2>/dev/null)
  _alast=$(grep -F -m1 "$d " "$DATA/blocked_stats" 2>/dev/null | awk '{print $3}')
  echo "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null) $d uid=${_auid:-0} last=${_alast:-0}" >> "$DATA/appeals.log"
  echo "ok"
  ;;
appeals)
  cat "$DATA/appeals.log" 2>/dev/null
  ;;
conn-log)
  # 连接日志（1.3.4 N4）：只读 tail，默认最近 200 条。
  _n=${2:-200}; case "$_n" in ''|*[!0-9]*) _n=200 ;; esac
  tail -n "$_n" "$DATA/conn.log" 2>/dev/null
  ;;
start)
  cfg_set ENABLED 1 || { echo "error: save config failed"; exit 1; }
  start_daemon && echo "ok" || { echo "error: start failed"; exit 1; }
  ;;
stop)
  cfg_set ENABLED 0 || { echo "error: save config failed"; exit 1; }
  stop_daemon && echo "ok" || { echo "error: daemon did not stop"; exit 1; }
  ;;
*)
  echo "error: unknown command"
  exit 1
  ;;
esac
