#!/system/bin/sh
# 广告拦截 WebUI 后端： sh adblock.sh <命令> [参数]
# 命令: status | recent | log | allow <域名> | get-userwhite | get-userblock
#       save-userwhite <base64> | save-userblock <base64>
#       set <ENABLED|DNS_FILTER|SNI_FILTER|QUIC_FILTER|LOGGING|CLOUD_RULES|CLOUD_AUTO|THEME_MODE|MONET|LIQUID_GLASS|BLUR> <值> | start | stop
#       get-sources | save-sources <base64> | update-rules | sources-status | clear-cloud
# 云端规则 (v1.0.7): update-rules 按 rule_sources.txt 拉 https 源, 解析后合并去重
# 写 blocklist.txt / whitelist.txt (内置快照已移除, 仓库里只有空占位)。
# 自建源主路走 jsDelivr, 失败时按顺序试国内镜像 (quantil/fastly)、
# Cloudflare 中转、备路 raw; 更新前先探本机代理, 代理可用时下载走代理。
# 计数数据源: $DATA/blocked_stats (与日志开关无关); daemon.log/blocked.log 受 LOGGING 管辖
MODDIR=${0%/*}
DATA=/data/adb/nora_adblock
BIN="$MODDIR/nora-adblockd"
CFG="$DATA/config"
SOURCES="$DATA/rule_sources.txt"
CLOUD_STATUS="$DATA/cloud_status.txt"

cfg_get() {
  grep "^$1=" "$CFG" 2>/dev/null | head -1 | cut -d= -f2
}

# Config writes used to share one "$CFG.tmp" file with no lock: two
# panel writes racing each other could clobber the temp file and lose
# one switch. Now each write uses its own temp file and a mkdir lock
# (with a dead-holder stale check, same pattern as the cloud lock).
cfg_lock() {
  lock="$CFG.lock"
  i=0
  while ! mkdir "$lock" 2>/dev/null; do
    holder=$(cat "$lock/holder" 2>/dev/null)
    case "$holder" in ''|*[!0-9]*) rm -rf "$lock" 2>/dev/null; continue ;; *) kill -0 "$holder" 2>/dev/null || { rm -rf "$lock" 2>/dev/null; continue; } ;; esac
    i=$((i + 1))
    [ "$i" -ge 50 ] && return 1
    sleep 0.1
  done
  echo "$$" > "$lock/holder"
  return 0
}
cfg_unlock() {
  rm -rf "$CFG.lock" 2>/dev/null
}

cfg_set() {
  cfg_lock || true
  tmp="$CFG.tmp.$$"
  grep -v "^$1=" "$CFG" 2>/dev/null > "$tmp"
  echo "$1=$2" >> "$tmp"
  mv "$tmp" "$CFG"
  cfg_unlock
}

count_domains() {
  [ -f "$1" ] || { echo 0; return; }
  grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1" 2>/dev/null | wc -l | tr -d ' '
}

file_bytes() {
  [ -f "$1" ] && wc -c < "$1" 2>/dev/null | tr -d ' ' || echo 0
}

PIDFILE="$DATA/daemon.pid"

# 判活只读 pid 文件 + kill -0, 不 spawn 守护二进制: v1.0.7 每次判活都跑
# 一次 "$BIN" --status (Go 二进制冷启动), 等待循环里 0.1 秒一次、几秒
# 就是几十次, 是开关卡顿的来源之一。
pidfile_pid() {
  pid=$(cat "$PIDFILE" 2>/dev/null | tr -d ' \r\n')
  case "$pid" in ''|*[!0-9]*) return 0 ;; esac
  echo "$pid"
}

current_pid() {
  pid=$(pidfile_pid)
  [ -n "$pid" ] || return 0
  if kill -0 "$pid" 2>/dev/null; then
    echo "$pid"
  fi
}

is_running() {
  [ -n "$(current_pid)" ]
}

# wait_stopped polls until the daemon has FULLY exited (pid dead):
# $1 = max polls of 0.2s (default 25 ≈ 5s). v1.0.6 bug: set only slept
# 1s after --stop (which merely sends SIGTERM); a slow-exiting old
# daemon still looked "running", start_daemon then skipped starting a
# new one, and when the old daemon finally exited it took the rules
# chain with it — filtering and blocking stats all silently stopped.
# Only the ENABLED on/off path (and start/stop) still pays
# this wait; filter switches are hot since v1.0.8 and never restart
# the daemon.
wait_stopped() {
  n=${1:-25}
  i=0
  while [ "$i" -lt "$n" ]; do
    is_running || return 0
    sleep 0.2
    i=$((i + 1))
  done
  ! is_running
}

# shell 侧清链: 与守护 teardownCommands 等价 (删 OUTPUT 跳转、-F、-X
# 自建链), iptables 与 ip6tables 都做。只在守护自己没能清链的兜底
# 路径里用 (正常退出时守护已清, 这里是幂等的重复劳动)。
clear_chain_shell() {
  for b in iptables ip6tables; do
    command -v "$b" >/dev/null 2>&1 || continue
    i=0
    while [ "$i" -lt 4 ]; do
      "$b" -w -t mangle -D OUTPUT -j NORA_ADBLOCK 2>/dev/null || break
      i=$((i + 1))
    done
    "$b" -w -t mangle -F NORA_ADBLOCK 2>/dev/null
    "$b" -w -t mangle -X NORA_ADBLOCK 2>/dev/null
  done
}

# 链是否已清干净: 以 OUTPUT 里查不到跳转为准 (任一协议栈还挂着都算没清)。
chain_gone() {
  for b in iptables ip6tables; do
    command -v "$b" >/dev/null 2>&1 || continue
    if "$b" -w -t mangle -C OUTPUT -j NORA_ADBLOCK 2>/dev/null; then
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
  "$BIN" --stop >/dev/null 2>&1
  if wait_stopped; then
    return 0
  fi
  pid=$(pidfile_pid)
  if [ -n "$pid" ]; then
    kill -TERM "$pid" 2>/dev/null
    if wait_stopped 10; then
      clear_chain_shell
      rm -f "$PIDFILE"
      chain_gone
      return $?
    fi
  fi
  pid=$(pidfile_pid)
  if [ -n "$pid" ]; then
    kill -9 "$pid" 2>/dev/null
    wait_stopped 10
  fi
  clear_chain_shell
  if is_running; then
    echo "error: daemon still running after forced stop" >&2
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
  # Already running: nothing to start (stop flows wait for full exit first).
  [ -n "$(current_pid)" ] && return 0
  if command -v setsid >/dev/null 2>&1; then
    setsid "$BIN" --start >/dev/null 2>&1 &
  else
    nohup "$BIN" --start >/dev/null 2>&1 &
  fi
  # Verify the new daemon is really up (poll up to ~5s), don't trust spawn.
  i=0
  while [ "$i" -lt 25 ]; do
    [ -n "$(current_pid)" ] && return 0
    sleep 0.2
    i=$((i + 1))
  done
  echo "error: daemon did not start" >&2
  return 1
}

case "$1" in
status)
  if is_running; then echo "running=1"; else echo "running=0"; fi
  echo "enabled=$(cfg_get ENABLED)"
  echo "dns_filter=$(cfg_get DNS_FILTER)"
  echo "sni_filter=$(cfg_get SNI_FILTER)"
  qv=$(cfg_get QUIC_FILTER)
  echo "quic_filter=${qv:-1}"
  lv=$(cfg_get LOGGING)
  echo "logging=${lv:-1}"
  echo "daemon_log_bytes=$(file_bytes "$DATA/daemon.log")"
  echo "blocked_log_bytes=$(file_bytes "$DATA/blocked.log")"
  # 规则条数每文件只数一次再复用：原来 blocklist/whitelist 各数了 3 遍，
  # 12 万行文件每遍 grep 一次，是 status 慢的主要原因之一。
  _bl=$(count_domains "$DATA/blocklist.txt")
  _wl=$(count_domains "$DATA/whitelist.txt")
  echo "rules=$_bl"
  echo "whitelist=$_wl"
  echo "user_rules=$(count_domains "$DATA/user_blocklist.txt")"
  echo "user_whitelist=$(count_domains "$DATA/user_whitelist.txt")"
  echo "safety_whitelist=$(count_domains "$DATA/safety_whitelist.txt")"
  # v1.0.6 云端规则: blocklist/whitelist 本身就是云端下载的名单,
  # cloud_* 直接读它们的实际条数; cloud_updated 读上次更新时间。
  echo "cloud_rules=$_bl"
  echo "cloud_whitelist=$_wl"
  echo "cloud_total=$(( _bl + _wl ))"
  echo "cloud_block_wild=$(count_domains "$DATA/block_wildcard.txt")"
  echo "cloud_allow_wild=$(count_domains "$DATA/allow_wildcard.txt")"
  ce=$(cfg_get CLOUD_RULES)
  echo "cloud_enabled=${ce:-1}"
  ca=$(cfg_get CLOUD_AUTO)
  echo "cloud_auto=${ca:-1}"
  # v1.0.10 主题: 面板自带, 只影响 WebUI 外观, 不碰拦截
  tm=$(cfg_get THEME_MODE)
  echo "theme_mode=${tm:-auto}"
  mn=$(cfg_get MONET)
  echo "monet=${mn:-1}"
  lg=$(cfg_get LIQUID_GLASS)
  echo "liquid_glass=${lg:-1}"
  bl=$(cfg_get BLUR)
  echo "blur=${bl:-1}"
  echo "cloud_updated=$(grep '^last_update=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)"
  total=$(grep '^total=' "$DATA/blocked_stats" 2>/dev/null | cut -d= -f2)
  unique=$(grep '^unique=' "$DATA/blocked_stats" 2>/dev/null | cut -d= -f2)
  echo "today_total=${total:-0}"
  echo "today_unique=${unique:-0}"
  echo "proxy_marks=$(cfg_get PROXY_MARKS)"
  # v1.0.3: BoxProxy 实时检测 (多路兜底), 豁免按需启用
  bp=absent
  if grep -q '^com.boxproxy.box ' /data/system/packages.list 2>/dev/null; then
    bp=present
  elif [ -d /data/data/com.boxproxy.box ]; then
    bp=present
  elif pm path com.boxproxy.box >/dev/null 2>&1; then
    bp=present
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
  ;;
recent)
  # 数据源是计数文件 blocked_stats (域名<空格>次数<空格>最近拦截unix时间, 文件内已按
  # 最近拦截时间倒序; 旧格式无时间字段时为两列, 时间按 0 处理), 与日志开关无关
  stats="$DATA/blocked_stats"
  [ -f "$stats" ] || exit 0
  grep -v '=' "$stats" 2>/dev/null | head -30
  ;;
log)
  tail -n 200 "$DATA/daemon.log" 2>/dev/null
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
  if [ "$1" = "save-userwhite" ]; then target="$DATA/user_whitelist.txt"; else target="$DATA/user_blocklist.txt"; fi
  tmp="$target.tmp.$$"
  if printf '%s' "$2" | base64 -d > "$tmp" 2>/dev/null && [ "$(wc -c < "$tmp")" -lt 262144 ] && { [ -s "$tmp" ] || [ -z "$2" ]; }; then
    # Validate every line (plain domain, ||domain^ / @@||domain^, or
    # a hosts line, optionally with a trailing comment) — the old
    # code saved any decoded bytes unchecked, so a bad line only
    # failed silently later in the daemon's loader.
    if LC_ALL=C awk '
      { gsub(/^[ \t]+|[ \t]+$/, "", $0); if ($0 == "" || substr($0,1,1) == "#" || substr($0,1,1) == "!") next
        if (substr($0,1,4) == "@@||") $0 = substr($0,5)
        else if (substr($0,1,2) == "||") $0 = substr($0,3)
        else if (substr($0,1,1) == "|") $0 = substr($0,2)
        p = index($0, "^"); if (p) $0 = substr($0, 1, p - 1)
        if ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "::") d = $2
        else if (NF == 1) d = $1
        else exit 1
        if (d == "") exit 1
        d = tolower(d)
        if (substr(d, length(d), 1) == ".") d = substr(d, 1, length(d) - 1)
        if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) exit 1
      }' "$tmp" 2>/dev/null; then
      mv "$tmp" "$target"
      echo "ok"
    else
      rm -f "$tmp"
      echo "error: bad domain in list"
      exit 1
    fi
  else
    rm -f "$tmp"
    echo "error: decode failed"
    exit 1
  fi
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
      mkdir "$lockdir" 2>/dev/null || early_fail "update already running"
    else
      early_fail "update already running"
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
  fetch_url() {
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --max-time 30 "$1" -o "$2" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
      wget -q -T 30 -O "$2" "$1" 2>/dev/null
    else
      return 127
    fi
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
    if [ -x "$BIN" ] && grep -q "parse-rules" "$BIN" 2>/dev/null && out=$("$BIN" parse-rules "$1" "$2" "$3" 2>/dev/null); then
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
  [ -f "$DATA/blocklist.txt" ] && cp "$DATA/blocklist.txt" "$DATA/blocklist.txt.bak"
  [ -f "$DATA/whitelist.txt" ] && cp "$DATA/whitelist.txt" "$DATA/whitelist.txt.bak"
  [ -f "$DATA/block_wildcard.txt" ] && cp "$DATA/block_wildcard.txt" "$DATA/block_wildcard.txt.bak"
  [ -f "$DATA/allow_wildcard.txt" ] && cp "$DATA/allow_wildcard.txt" "$DATA/allow_wildcard.txt.bak"
  {
    echo "# 云端规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    echo "# 来源：rule_sources.txt（自建 ad-dns-rules，走 jsDelivr、国内镜像、中转、备路 raw）"
    cat "$tmpdir/block_merged.txt"
  } > "$DATA/blocklist.txt.tmp" && mv "$DATA/blocklist.txt.tmp" "$DATA/blocklist.txt"
  {
    echo "# 云端规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    echo "# 来源：rule_sources.txt（自建 ad-dns-rules 白名单，走 jsDelivr、国内镜像、中转、备路 raw）"
    cat "$tmpdir/allow_merged.txt"
  } > "$DATA/whitelist.txt.tmp" && mv "$DATA/whitelist.txt.tmp" "$DATA/whitelist.txt"
  {
    echo "# 云端通配符规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    cat "$tmpdir/block_wild_merged.txt"
  } > "$DATA/block_wildcard.txt.tmp" && mv "$DATA/block_wildcard.txt.tmp" "$DATA/block_wildcard.txt"
  {
    echo "# 云端通配符规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    cat "$tmpdir/allow_wild_merged.txt"
  } > "$DATA/allow_wildcard.txt.tmp" && mv "$DATA/allow_wildcard.txt.tmp" "$DATA/allow_wildcard.txt"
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
    THEME_MODE)
      case "$val" in auto|light|dark) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    CLOUD_INTERVAL_HOURS)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 1 ] || [ "$val" -gt 720 ]; then echo "error: bad value"; exit 1; fi
      ;;
    *) echo "error: bad key"; exit 1 ;;
  esac
  cfg_set "$key" "$val"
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
      echo "error: set $key=$val failed (daemon did not reach the requested state)"
      exit 1
    fi
  fi
  # 其余开关 (DNS_FILTER/SNI_FILTER/QUIC_FILTER/LOGGING/CLOUD_*) 只写配置
  # 立即返回 ok: 守护进程约 2 秒的快周期会感知并热生效 (过滤开关原地
  # 重下规则, 不重启守护)。CLOUD_RULES 立即影响 update-rules 是否可跑,
  # CLOUD_AUTO / CLOUD_INTERVAL_HOURS 由 service.sh 每小时检查时读取。
  echo "ok"
  ;;
start)
  cfg_set ENABLED 1
  start_daemon && echo "ok" || { echo "error: start failed"; exit 1; }
  ;;
stop)
  cfg_set ENABLED 0
  stop_daemon && echo "ok" || { echo "error: daemon did not stop"; exit 1; }
  ;;
*)
  echo "error: unknown command"
  exit 1
  ;;
esac
