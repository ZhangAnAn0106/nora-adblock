#!/system/bin/sh
# 开机拉起守护进程并看护：死了重拉（连续失败退避），ENABLED=0 时不拉；
# 且关状态要收敛：ENABLED=0 而守护还在跑时，看护主动把它停掉（v1.1.0）。
# fix54r2: 运行时 DATA 统一 /data/adb/nora_adblock（守护写死处），
# 模块目录只放代码+data/种子；允许 env NORA_DATA_DIR 覆盖（沙箱测试）。
# fix54r2: MODDIR 相对路径兜底（$0 无斜杠/相对路径时解析成绝对路径）。
case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac
case "$MODDIR" in
  /*) ;;
  *) MODDIR=$(cd "$MODDIR" 2>/dev/null && pwd) || MODDIR=/data/adb/modules/nora_adblock ;;
esac
[ -n "$MODDIR" ] || MODDIR=/data/adb/modules/nora_adblock
DATA=${NORA_DATA_DIR:-$MODDIR/data}

# fix54r9: 开机早期系统时钟未就绪时 date 会给出 1970 年（真机
# daemon.log 首行 1970-05-29，几秒后被校正）。年份 <2024 一律
# 写 clock-not-ready(+开机秒数)，不写假时间。
nora_now() {
  _nn=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
  case "${_nn%%-*}" in
    ''|*[!0-9]*) echo "clock-not-ready" ;;
    *) if [ "${_nn%%-*}" -lt 2024 ]; then
         _up=$(cut -d. -f1 /proc/uptime 2>/dev/null); case "$_up" in ''|*[!0-9]*) _up=0 ;; esac
         echo "clock-not-ready(+${_up}s)"
       else echo "$_nn"; fi ;;
  esac
}

export NORA_DATA_DIR="$DATA" NORA_ADBLOCK_DIR="$DATA" NORA_LIST_DIR="$DATA"
# fix54r2: $BIN 赋值（旧版从未赋值：补执行位是空操作、ENABLED=0 时
# 看护停守护的收敛判断 "$BIN" --status 永远跑不起来）。
BIN="$MODDIR/nora-adblockd"
mkdir -p "$DATA" 2>/dev/null
# 1.5.1-r2: 清旧版维护标志双写留下的毒目录——modules_update 下无
# module.prop 的残留会被 KernelSU 当待更新模块，开机换掉正式模块
# 只剩空 data（模块掉失根因，真机实锤）。有 module.prop 是真待装
# 更新，不动。
case "$MODDIR" in
  */modules/*)
    _svc_upd=$(printf '%s' "$MODDIR" | sed 's|/modules/|/modules_update/|')
    if [ -d "$_svc_upd" ] && [ ! -f "$_svc_upd/module.prop" ]; then
      rm -rf "$_svc_upd" 2>/dev/null
    fi
    ;;
esac

# fix54r2: 精确读 config 键（取末行、剥 CR/空白）。旧 grep '^ENABLED=1'
# 会把 ENABLED=10、重复键里靠前的一行也认成开。
nora_cfg() {
  [ -f "$DATA/config" ] || return 0
  awk -F= -v k="$1" '$1==k{v=substr($0,length(k)+2)} END{gsub(/[ \t\r]/,"",v); print v}' \
    "$DATA/config" 2>/dev/null
}
# r37: ENABLED 统一精确判定：缺键/空=包内默认开，显式值只有恰好
# "1" 才开（与 adblock nora_enabled 同口径，防 ENABLED=10 两边打架）。
nora_enabled() { _ne_v=$(nora_cfg ENABLED); [ -z "$_ne_v" ] || [ "$_ne_v" = "1" ]; }
# r37: 日志大小门（与 adblock nora_logs_gate 同阈值）：daemon.log
# copytruncate，其余轮转。service 每分钟 tick 时顺手查一次。
svc_log_gate_one() { # $1=文件 $2=上限 $3=copytruncate|rotate
  [ -f "$1" ] || return 0
  _sg_sz=$(wc -c < "$1" 2>/dev/null | tr -d ' ')
  case "$_sg_sz" in ''|*[!0-9]*) return 0 ;; esac
  [ "$_sg_sz" -lt "$2" ] && return 0
  if [ "$3" = "copytruncate" ]; then
    cp -f "$1" "$1.1" 2>/dev/null && : > "$1" 2>/dev/null
  else
    [ -f "$1.2" ] && mv -f "$1.2" "$1.3" 2>/dev/null
    [ -f "$1.1" ] && mv -f "$1.1" "$1.2" 2>/dev/null
    mv -f "$1" "$1.1" 2>/dev/null
  fi
  return 0
}
svc_logs_gate() {
  svc_log_gate_one "$DATA/daemon.log" 4194304 copytruncate
  svc_log_gate_one "$DATA/daemon.stderr" 524288 rotate
  svc_log_gate_one "$DATA/appeals.log" 524288 rotate
  svc_log_gate_one "$DATA/migrate.log" 262144 rotate
  svc_log_gate_one "$DATA/config.merge.log" 262144 rotate
}

# fix54r2: 看护单例锁（mkdir 原子 + owner pid 存活 + cmdline 校验，
# 锁放 DATA）。post-fs-data 提前拉一次、管理器开机再拉一次，旧版靠
# ps 判重还会误认其他模块的 service.sh，双看护每 5 秒双份 ensure。
# 后到者发现活锁直接退出；死锁（pid 已死或 cmdline 不是本模块
# service.sh）才清掉重抢。退出时只删自己持有的锁。
SVC_LOCK="$DATA/.service.lock"
_nora_svc_lock_owner_alive() {
  [ -f "$SVC_LOCK/owner" ] || return 1
  _lo_pid=$(cut -d' ' -f1 < "$SVC_LOCK/owner" 2>/dev/null)
  case "$_lo_pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$_lo_pid" = "$$" ] && return 0
  kill -0 "$_lo_pid" 2>/dev/null || return 1
  _lo_cmd=$(tr '\0' ' ' < "/proc/$_lo_pid/cmdline" 2>/dev/null)
  case "$_lo_cmd" in
    *"$MODDIR/service.sh"*) return 0 ;;
    *"/nora_adblock/service.sh"*) return 0 ;;
  esac
  return 1
}
_svc_try=0
while ! mkdir "$SVC_LOCK" 2>/dev/null; do
  if _nora_svc_lock_owner_alive; then
    exit 0
  fi
  rm -rf "$SVC_LOCK" 2>/dev/null
  _svc_try=$((_svc_try + 1))
  [ "$_svc_try" -ge 3 ] && exit 0
done
printf '%s %s\n' "$$" "$(date '+%s' 2>/dev/null)" > "$SVC_LOCK/owner" 2>/dev/null
_nora_svc_unlock() {
  [ -f "$SVC_LOCK/owner" ] || return 0
  if [ "$(cut -d' ' -f1 < "$SVC_LOCK/owner" 2>/dev/null)" = "$$" ]; then
    rm -rf "$SVC_LOCK" 2>/dev/null
  fi
}
trap '_nora_svc_unlock; exit 0' INT TERM
trap '_nora_svc_unlock' EXIT

# 1.4.2：daemon 的 starting 行原来落 UTC（Go time.Local 没有 TZ），
# migrate 行是 shell 本地时间，同一时刻差 8 小时。这里统一导出本地时区。
TZ=$(getprop persist.sys.timezone 2>/dev/null)
case "$TZ" in ''|*[!A-Za-z0-9/_+-]*) TZ=Asia/Shanghai ;; esac
# fix54r5: zone 名在 KSU exec 环境解析不了（date 按 UTC），已知时区换 POSIX 偏移串
case "$TZ" in
  Asia/Shanghai|Asia/Chongqing|Asia/Harbin|Asia/Urumqi|Asia/Taipei|Asia/Hong_Kong|Asia/Macau|Asia/Singapore|Asia/Kuala_Lumpur|Asia/Manila|Asia/Brunei|Asia/Makassar|Australia/Perth) TZ=CST-8 ;;
  Asia/Tokyo|Asia/Seoul|Asia/Pyongyang|Asia/Dili|Asia/Jayapura) TZ=JST-9 ;;
  Asia/Bangkok|Asia/Jakarta|Asia/Ho_Chi_Minh|Asia/Saigon|Asia/Phnom_Penh|Asia/Vientiane) TZ=ICT-7 ;;
  Asia/Kolkata|Asia/Calcutta|Asia/Colombo) TZ=IST-5:30 ;;
  Asia/Dhaka) TZ=BST-6 ;;
  Asia/Karachi) TZ=PKT-5 ;;
  Asia/Dubai) TZ=GST-4 ;;
  UTC|Etc/UTC|GMT|Etc/GMT) TZ=UTC0 ;;
esac
export TZ

# fix54r2: service 往 daemon.log 追加统一走这里：日志已超过 4MB 就
# 不再追加（守护自己的轮转管辖它的 fd，shell 这边不能 mv 它的文件，
# 只能停笔防无限涨）；guard/lists-ensure 输出另做「只记变化」节流。
svc_log() {
  _sl_sz=0
  [ -f "$DATA/daemon.log" ] && _sl_sz=$(wc -c < "$DATA/daemon.log" 2>/dev/null | tr -d ' ')
  case "$_sl_sz" in ''|*[!0-9]*) _sl_sz=0 ;; esac
  [ "$_sl_sz" -ge 4194304 ] && return 0
  printf '%s service: %s\n' "$(nora_now)" "$1" \
    >> "$DATA/daemon.log" 2>/dev/null
}

# 1.4.2-fix24：nfqueue 收包缓冲。真机守护反复退出，日志是
#   queue 1 error: netlink receive: recvmsg: no buffer space available
# 内核 rmem_max 是 SO_RCVBUF 的封顶值，守护自己设的 rcvbuf 被它压住，
# 高并发时队列溢出 → 守护退出 → watchdog 每分钟重拉。
# 这里先把内核上限抬高（只读内核会写失败，不影响看护）。
# fix54r2: 抬高前把原值记到 $DATA/sysctl.orig（每键只记第一次，
# 跨重启保留真原值），uninstall 时按记录还原；没有记录时卸载不还原、
# 靠重启恢复默认（运行时值本就不持久）。
for _kv in "net.core.rmem_max 8388608" "net.core.rmem_default 1048576" "net.core.wmem_max 8388608" "net.core.wmem_default 1048576" "net.core.netdev_max_backlog 5000"; do
  _k=${_kv%% *}
  _v=${_kv#* }
  _kp="/proc/sys/$(printf '%s' "$_k" | tr '.' '/')"
  if [ -r "$_kp" ] && ! grep -q "^$_k=" "$DATA/sysctl.orig" 2>/dev/null; then
    _orig=$(cat "$_kp" 2>/dev/null | tr -d ' \t\r\n')
    case "$_orig" in
      ''|*[!0-9]*) ;;
      *) printf '%s=%s\n' "$_k" "$_orig" >> "$DATA/sysctl.orig" 2>/dev/null ;;
    esac
  fi
  [ -w "$_kp" ] && printf '%s\n' "$_v" > "$_kp" 2>/dev/null
done
svc_log "nfqueue buffers rmem_max=$(cat /proc/sys/net/core/rmem_max 2>/dev/null) backlog=$(cat /proc/sys/net/core/netdev_max_backlog 2>/dev/null)"
# 升级包可能是 0664；service.sh 会直接调用 --status，先补执行位。
[ -f "$BIN" ] && [ ! -x "$BIN" ] && chmod 755 "$BIN" 2>/dev/null

# fix54r2: 可中断 sleep——前台 sleep 时 dash/mksh 的 TERM trap 要等
# sleep 结束才执行，卸载 TERM 后锁迟迟不释放；sleep 后台 + wait 时
# trap 立即打断 wait，看护马上退出并清锁。
nora_sleep() {
  sleep "$1" &
  wait $! 2>/dev/null
}
until [ "$(getprop sys.boot_completed)" = "1" ]; do
  nora_sleep 2
done
nora_sleep 5

# fix54r2: cloud 锁只删 holder 已死的，绝不按年龄强删活锁（旧版
# age>=180 就 rm -rf，更新总时限也是 180s，等于能删正在跑的更新的锁，
# 之后第二个更新进来双写名单）。holder 读不到/非数字时也不删
# （可能是持有者刚建锁还没写 holder），交给 update-rules 自己判。
_clock="$DATA/.cloud_update.lock"
if [ -d "$_clock" ]; then
  _chpid=""; [ -f "$_clock/holder" ] && _chpid=$(cut -d' ' -f1 < "$_clock/holder" 2>/dev/null)
  case "$_chpid" in
    ''|*[!0-9]*) ;;
    *)
      if ! kill -0 "$_chpid" 2>/dev/null; then
        rm -rf "$_clock" 2>/dev/null
        svc_log "cleared stale cloud lock (holder=$_chpid dead)"
      fi
      ;;
  esac
fi

# fix54r2: 开机调一次 iprev-boot（清 IP 层残留/按档位收敛/到期刷新），
# boot_completed 后、且只在 ENABLED=1 时（关状态不装链不刷新）。
# 后台跑：刷新可能要几十秒，不能堵看护循环。
if nora_enabled; then
  ( setsid sh "$MODDIR/adblock.sh" iprev-boot >/dev/null 2>&1 & ) 2>/dev/null \
    || sh "$MODDIR/adblock.sh" iprev-boot >/dev/null 2>&1 &
fi

fail=0
last_cloud_check=0
last_tick=0
# v1.0.6 云端自动更新 (每小时检查一次, 后台跑, 不阻塞看护循环):
# 触发条件 (任一): CLOUD_AUTO=1 且 blocklist 有效规则 <100 (空占位,
# 首次安装还没拉到规则, 尽快补拉一次); 或距上次成功更新超过
# CLOUD_INTERVAL_HOURS 小时。更新失败不重试刷屏, 不影响拦截。
cloud_check() {
  # fix54r2: ENABLED=0 时不自动更新（关状态不该有后台网络活动）。
  nora_enabled || return 0
  # §10：先探锁，别起第二个更新。锁里有活着的持有者时本轮直接跳过；
  # 锁里没 pid 或 pid 已死时，交给 update-rules 自己判死锁。
  lockdir="$DATA/.cloud_update.lock"
  if [ -d "$lockdir" ]; then
    hpid=""; [ -f "$lockdir/holder" ] && hpid=$(cut -d' ' -f1 < "$lockdir/holder" 2>/dev/null)
    case "$hpid" in
      ''|*[!0-9]*) : ;;
      *) kill -0 "$hpid" 2>/dev/null && return 0 ;;
    esac
  fi
  # 1.4.1-beta1：上一轮卡在 status=running 超过 15 分钟（进程被系统杀掉）
  # 时不再当成「正在跑」，自动更新不会从此永久停摆。
  _rstat=$(grep -m1 '^status=' "$DATA/cloud_status.txt" 2>/dev/null | cut -d= -f2)
  if [ "$_rstat" = "running" ]; then
    _rts=$(grep -m1 '^running_ts=' "$DATA/cloud_status.txt" 2>/dev/null | cut -d= -f2)
    _now2=$(date '+%s' 2>/dev/null); case "$_now2" in ''|*[!0-9]*) _now2=0 ;; esac
    case "$_rts" in ''|*[!0-9]*) _rts=0 ;; esac
    if [ "$_now2" -gt 0 ] && [ "$_rts" -gt 0 ] && [ $((_now2 - _rts)) -lt 900 ]; then
      return 0
    fi
  fi
  # fix54r2: 配置键精确读末行（防重复键/CRLF 读错）。
  [ "$(nora_cfg CLOUD_AUTO)" = "0" ] && return 0
  [ "$(nora_cfg CLOUD_RULES)" = "0" ] && return 0
  # 1.4.1-rulesync: 模块刚覆盖安装/升级过（customize.sh 写了 dirty=1）时，
  # 不等 CLOUD_INTERVAL_HOURS，立即补拉一次；15 分钟内不重复，避免
  # 云端真出问题时每次轮询都打网络。
  if grep -q '^dirty=1' "$DATA/rules_sync.state" 2>/dev/null; then
    _rs_last=$(grep '^last_update_ts=' "$DATA/cloud_status.txt" 2>/dev/null | head -1 | cut -d= -f2)
    case "$_rs_last" in ''|*[!0-9]*) _rs_last=0 ;; esac
    _rs_now=$(date '+%s' 2>/dev/null)
    case "$_rs_now" in ''|*[!0-9]*) _rs_now=0 ;; esac
    if [ "$_rs_now" -eq 0 ] || [ $((_rs_now - _rs_last)) -ge 900 ]; then
      sh "$MODDIR/adblock.sh" update-rules >/dev/null 2>&1 &
      return 0
    fi
  fi
  # 1.5.1-r2: 条数先读 counts.env 缓存，不再 grep 15 万行名单。
  rules_n=$(grep -m1 '^block=' "$DATA/counts.env" 2>/dev/null | cut -d= -f2 | tr -dc '0-9')
  if [ -z "$rules_n" ]; then
    rules_n=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "${NORA_LIST_DIR:-$MODDIR/data}/blocklist.txt" 2>/dev/null | wc -l | tr -d ' ')
  fi
  [ -z "$rules_n" ] && rules_n=0
  if [ "$rules_n" -lt 100 ]; then
    sh "$MODDIR/adblock.sh" update-rules >/dev/null 2>&1 &
    return 0
  fi
  interval=$(nora_cfg CLOUD_INTERVAL_HOURS)
  case "$interval" in ''|*[!0-9]*) interval=24 ;; esac
  # 1.4.1-beta1：24 小时计时只认「上次成功」的 last_success_ts，
  # 老状态文件没有该字段时回落到 last_update_ts。
  last_ts=$(grep '^last_success_ts=' "$DATA/cloud_status.txt" 2>/dev/null | head -1 | cut -d= -f2)
  case "$last_ts" in
    ''|*[!0-9]*) last_ts=$(grep '^last_update_ts=' "$DATA/cloud_status.txt" 2>/dev/null | head -1 | cut -d= -f2) ;;
  esac
  case "$last_ts" in
    ''|*[!0-9]*)
      sh "$MODDIR/adblock.sh" update-rules >/dev/null 2>&1 &
      return 0
      ;;
  esac
  now_s=$(date '+%s' 2>/dev/null)
  [ -z "$now_s" ] && return 0
  if [ $((now_s - last_ts)) -ge $((interval * 3600)) ]; then
    sh "$MODDIR/adblock.sh" update-rules >/dev/null 2>&1 &
  fi
}
# 看护循环是轮询式的, 绝不在 wait 上卡住: 只轮询守护存活, 死了再重拉,
# 每小时的云端检查每次循环都跑得到。

# 1.4.2-fix54：看护的活体判定看进程本身（pidfile 在 DATA + cmdline
# 含 nora-adblockd），--status 只做辅助。
nora_daemon_alive() {
  _ap=$(awk 'NR==1{print $1}' "$DATA/daemon.pid" 2>/dev/null)
  case "$_ap" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$_ap" 2>/dev/null || return 1
  _acl=$(tr '\0' ' ' < "/proc/$_ap/cmdline" 2>/dev/null)
  case "$_acl" in *nora-adblockd*) return 0 ;; esac
  return 1
}
was_running=0
_last_guard_out=""
# r37: quic_guard 5s 轮调（iprev-guard 内含 empty_guard + quic_guard
# fast，状态没变只验跳转）。守护刚死时 443 回落 ≤5s，不等 tick 60s；
# ensure 退避睡（15/30/60s）期间也靠它保持轮调，见循环尾分片睡。
svc_guard_poll() {
  nora_enabled || return 0
  # r47 加速：稳态免 spawn。守护在跑时各档位 guard want 恒为 0
  # （ipblk_quic_guard 口径），且上轮已记 guard=0 时再调 iprev-guard
  # 只是重复确认——每 5 秒 spawn 一次 adblock+ipblk 纯耗 CPU。
  # 守护死了 / guard 还挂着（=1）才真调，443 回落时限不变。
  if nora_daemon_alive && [ -f "$DATA/ipblk.quicguard" ]; then
    _qg_state=""
    while IFS= read -r _qg_line || [ -n "$_qg_line" ]; do
      case "$_qg_line" in guard=*) _qg_state=${_qg_line#guard=} ;; esac
    done < "$DATA/ipblk.quicguard" 2>/dev/null
    [ "$_qg_state" = "0" ] && return 0
  fi
  _gout=$(sh "$MODDIR/adblock.sh" iprev-guard 2>&1)
  if [ -n "$_gout" ] && [ "$_gout" != "$_last_guard_out" ]; then
    _last_guard_out=$_gout
    svc_log "iprev-guard: $_gout"
  fi
}
_last_lists_out=""
nora_maintain_active() {
  _ma_at=$(awk 'NR==1{print $1}' "$DATA/.maintain-stop" 2>/dev/null)
  case "$_ma_at" in ''|*[!0-9]*) return 1 ;; esac
  _ma_now=$(date '+%s' 2>/dev/null); case "$_ma_now" in ''|*[!0-9]*) return 1 ;; esac
  [ $((_ma_now - _ma_at)) -ge 0 ] && [ $((_ma_now - _ma_at)) -lt 180 ]
}
# r47 崩溃循环熔断：守护起来没多久就死（<120s）或 ensure 连败，
# 都记一次 fail；fail>=8 且守护不在时冷却 600s 再半开重试一次，
# 不再每 5~65s 无限重拉（崩溃本身也吃 CPU/写日志/冲链）。
# 冷却期间链还在、NFQUEUE 带 --queue-bypass 流量直通（fail-open），
# quic_guard 照常 5s 轮调保 443 回落；用户改配置/换名单（mtime
# 变新）、关总开关、进维护态都会提前结束冷却。面板手动重启走
# adblock.sh restart，不受冷却影响。
_alive_since=0
_last_ensure_ok=0
_last_lists=0
_cooldown_until=0
_ensure_ok=1
svc_cooldown() {
  _cd_start=$(date '+%s' 2>/dev/null); case "$_cd_start" in ''|*[!0-9]*) _cd_start=0 ;; esac
  _cooldown_until=$((_cd_start + 600))
  svc_log "crash-loop breaker: fail=$fail, cooling down 600s before next ensure (chains stay, queue-bypass fail-open)"
  while [ "$(date '+%s' 2>/dev/null)" -lt "$_cooldown_until" ] 2>/dev/null; do
    nora_sleep 5
    nora_enabled || break
    nora_maintain_active && break
    for _cd_f in "$DATA/config" "$DATA/blocklist.txt"; do
      _cd_mt=$(stat -c %Y "$_cd_f" 2>/dev/null); case "$_cd_mt" in ''|*[!0-9]*) _cd_mt=0 ;; esac
      if [ "$_cd_mt" -gt "$_cd_start" ]; then
        svc_log "crash-loop breaker: $_cd_f changed, ending cooldown early"
        _cooldown_until=0; return 0
      fi
    done
    svc_guard_poll
    # 1.5.2-r5: 面板缓存预热（50s 一轮后台刷新 core/tools，
    # TTL 60s，打开面板永远命中缓存，不等 status 段 1.4s 计算）
    _po=$(cat "$DATA/.panel_open" 2>/dev/null); case "$_po" in ''|*[!0-9]*) _po=0 ;; esac
    if [ $((_loop_now - ${_last_panel_warm:-0})) -ge 50 ] && [ $((_loop_now - _po)) -lt 600 ]; then
      _last_panel_warm=$_loop_now
      ( nice -n 10 sh "$MODDIR/adblock.sh" panel-data core >/dev/null 2>&1 ) &
    fi
  done
  _cooldown_until=0
  svc_log "crash-loop breaker: cooldown over, half-open retry"
}
while true; do
  # fix54r8: 维护标志期间看护不拉守护不重挂链（stop/customize 竞争）
  if nora_maintain_active; then nora_sleep 5; continue; fi
  # fix54r2: ENABLED 精确 =1 才 ensure（P0-1：关状态看护绝不拉起守护，
  # watchdog 分支同样受此门，见下）。判定取 config 末行精确值。
  if nora_enabled; then
    _loop_now=$(date '+%s' 2>/dev/null); case "$_loop_now" in ''|*[!0-9]*) _loop_now=0 ;; esac
    # r47: 存活时长记账。旧版 ensure 一成功就 fail=0，守护起来
    # 几秒就崩、再被拉起的循环永远不触发退避。活满 120s 才清 fail；
    # 短命死亡记一次 fail（ensure 连败也记，见下）。
    # 面板缓存常驻预热：30s 一轮，打开永远命中
    if [ $((_loop_now - ${_last_panel_warm:-0})) -ge 30 ]; then
      _last_panel_warm=$_loop_now
      ( nice -n 10 sh "$MODDIR/adblock.sh" panel-data core >/dev/null 2>&1 ) &
    fi
    if nora_daemon_alive; then
      [ "$_alive_since" = "0" ] && _alive_since=$_loop_now
      if [ "$fail" -gt 0 ] && [ $((_loop_now - _alive_since)) -ge 120 ]; then
        fail=0
        printf '0\n' > "$DATA/.watchdog_backoff" 2>/dev/null
        svc_log "daemon stable 120s, crash counter reset"
      fi
    else
      if [ "$_alive_since" != "0" ]; then
        _up_s=$((_loop_now - _alive_since)); _alive_since=0
        if [ "$_up_s" -lt 120 ]; then
          fail=$((fail + 1))
          svc_log "daemon died after ${_up_s}s (short-lived #$fail, see daemon.crash.log)"
        fi
      fi
      # 熔断：连败到阈值先冷却，不再立刻重拉。
      if [ "$fail" -ge 8 ]; then
        svc_cooldown
        fail=0
        _loop_now=$(date '+%s' 2>/dev/null); case "$_loop_now" in ''|*[!0-9]*) _loop_now=0 ;; esac
        nora_maintain_active && continue
        nora_enabled || continue
      fi
    fi
    # ensure 先校验 pidfile 版本与 /proc/<pid>/exe，旧进程会被强停。
    # r47 加速：守护活着且 60s 内 ensure 成功过就免 spawn（版本
    # 校验最多迟 60s，升级路径有 customize force-stop/start 兜底）；
    # 守护一死 alive 判定立刻失效，下一轮马上 ensure，重拉不迟到。
    if nora_daemon_alive && [ "$_last_ensure_ok" -gt 0 ] && [ $((_loop_now - _last_ensure_ok)) -lt 60 ]; then
      _ensure_ok=1
      was_running=1
    elif sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1; then
      _ensure_ok=1
      _last_ensure_ok=$_loop_now
      was_running=1
    else
      sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1
      nora_sleep 5
      if sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1; then
        _ensure_ok=1
        _last_ensure_ok=$(date '+%s' 2>/dev/null); case "$_last_ensure_ok" in ''|*[!0-9]*) _last_ensure_ok=$_loop_now ;; esac
        was_running=1
      else
        _ensure_ok=0
        fail=$((fail + 1))
        was_running=0
      fi
    fi
    # 1.4.2-fix54：守护热重载会重下 NORA_ADBLOCK，把清单空时的 443
    # 直通规则冲掉，这里每轮补回。
    # fix54r2: guard/lists-ensure 只在 ENABLED=1 时调（关状态调
    # iprev-guard 会在档位 1 时装上 443 REJECT，等于关了还在拦）；
    # 输出捕获后只在内容变化时追加 daemon.log，不再每 5 秒灌一行。
    svc_guard_poll
    # r47 加速：lists-ensure 30s 节流（旧版每 5s spawn + wc -l
    # 12 万行）。名单损坏恢复最多迟 30s，守护热重载与云端更新
    # 路径不受影响。
    _lists_now=$(date '+%s' 2>/dev/null); case "$_lists_now" in ''|*[!0-9]*) _lists_now=0 ;; esac
    if [ $((_lists_now - _last_lists)) -ge 30 ]; then
      _last_lists=$_lists_now
      _lout=$(sh "$MODDIR/adblock.sh" lists-ensure 2>&1)
      if [ -n "$_lout" ] && [ "$_lout" != "$_last_lists_out" ]; then
        _last_lists_out=$_lout
        svc_log "lists-ensure: $_lout"
      fi
    fi
  else
    was_running=0
    fail=0
    _alive_since=0
    _ensure_ok=1
    # 关状态收敛：config 已是 ENABLED=0 却还有守护在跑（面板关开关时
    # --stop 超时、或守护被别的路径拉起来过），看护负责停掉它。
    # fix54r2: 用修好的 $BIN 做 --status 辅助判定，主判定看 pidfile
    # 进程；停的逻辑调 adblock.sh stop（内含等退、强杀兜底与清链校验）。
    if nora_daemon_alive || { [ -x "$BIN" ] && "$BIN" --status 2>/dev/null | grep -q '^running'; }; then
      sh "$MODDIR/adblock.sh" stop >/dev/null 2>&1
    fi
  fi
  # fix54r2: IP 层周期刷新接上 iprev-tick（旧版全仓无调用方，
  # IPBLOCK_INTERVAL_H 定时刷新从不发生）。每分钟节流一次、后台跑
  # （tick 内部按间隔决定是否真刷新）；service 侧先查 ENABLED=1 才调。
  _tick_now=$(date '+%s' 2>/dev/null)
  case "$_tick_now" in ''|*[!0-9]*) _tick_now=0 ;; esac
  if [ "$_tick_now" -gt 0 ] && [ $((_tick_now - last_tick)) -ge 60 ]; then
    last_tick=$_tick_now
    svc_logs_gate
    if nora_enabled; then
      ( setsid sh "$MODDIR/adblock.sh" iprev-tick >/dev/null 2>&1 & ) 2>/dev/null \
        || sh "$MODDIR/adblock.sh" iprev-tick >/dev/null 2>&1 &
    fi
  fi
  # 1.4.2-fix12 watchdog：每 60 秒探一次，未监听就重启守护并记一条。
  # fix54r2: watchdog 同样受 ENABLED 门——关状态不探、不拉、不记重启。
  _wd_now=$(date '+%s' 2>/dev/null)
  case "${_last_wd:-}" in ''|*[!0-9]*) _last_wd=0 ;; esac
  case "$_wd_now" in ''|*[!0-9]*) _wd_now=0 ;; esac
  # r47: watchdog 不许绕过熔断（冷却中/连败到阈值时不另拉一份）。
  if [ "$_wd_now" -gt 0 ] && [ $((_wd_now - _last_wd)) -ge 60 ] && nora_enabled \
     && [ "$fail" -lt 8 ] && [ "$_wd_now" -ge "$_cooldown_until" ]; then
    _last_wd=$_wd_now
    if ! nora_daemon_alive && ! { [ -x "$BIN" ] && "$BIN" --status 2>&1 | grep -q '^running'; }; then
      _wd_bo=$(cat "$DATA/.watchdog_backoff" 2>/dev/null)
      case "$_wd_bo" in ''|*[!0-9]*) _wd_bo=0 ;; esac
      _wd_bo=$((_wd_bo + 1))
      printf '%s\n' "$_wd_bo" > "$DATA/.watchdog_backoff" 2>/dev/null
      _wd_delay=0
      [ "$_wd_bo" -ge 3 ] && _wd_delay=30
      [ "$_wd_bo" -ge 6 ] && _wd_delay=120
      svc_log "watchdog: daemon really down (restart #$_wd_bo, delay=${_wd_delay}s), starting"
      # r47: 退避睡分片轮调 guard（旧版整段睡 30/120s，443 回落
      # 跟着迟到，与 r37 分片睡口径不一致）；关开关/维护立刻停。
      while [ "$_wd_delay" -gt 0 ]; do
        nora_sleep 5
        _wd_delay=$((_wd_delay - 5))
        nora_enabled || break
        nora_maintain_active && break
        svc_guard_poll
      done
      # fix54r2: 退避睡完再查一次开关，睡期间用户关了就不拉。
      nora_enabled && sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1
    else
      printf '0\n' > "$DATA/.watchdog_backoff" 2>/dev/null
      case "${_last_alive_note:-}" in ''|*[!0-9]*) _last_alive_note=0 ;; esac
      if [ $((_wd_now - _last_alive_note)) -ge 1800 ]; then
        _last_alive_note=$_wd_now
        svc_log "watchdog: daemon alive (pid $(awk 'NR==1{print $1}' "$DATA/daemon.pid" 2>/dev/null)), skip restart"
      fi
    fi
  fi
  s=5
  # r47: 退避只压 ensure 连败；守护已拉起（fail 待活满 120s 才清）
  # 时不睡长觉，死亡检测保持 5s 级。
  if [ "$_ensure_ok" = "0" ]; then
    [ "$fail" -ge 2 ] && s=15
    [ "$fail" -ge 4 ] && s=30
    [ "$fail" -ge 6 ] && s=60
  fi
  now_s=$(date '+%s' 2>/dev/null)
  case "$now_s" in ''|*[!0-9]*) now_s=0 ;; esac
  # 1.5.1-r2 自动更新调度：检查间隔从固定 1 小时改为——时钟未就绪
  # （开机 1970）不消耗检查名额、60 秒后再看；上轮更新失败时 10 分
  # 钟重试（开机网络没起来/瞬时抖动不用等满 1 小时）；正常成功后
  # 仍每小时检查是否到期。cloud_check 内部到期判断不变，不会刷屏
  # 下载：没到期直接返回。
  _cloud_gap=3600
  _cloud_result=$(grep -m1 '^result=' "$DATA/cloud_status.txt" 2>/dev/null | cut -d= -f2)
  case "$_cloud_result" in ok|running|'') ;; *) _cloud_gap=600 ;; esac
  if [ "$now_s" -gt 1704067200 ] && [ $((now_s - last_cloud_check)) -ge "$_cloud_gap" ]; then
    last_cloud_check=$now_s
    cloud_check
  fi
  # r37: 退避睡分片，每 5s 轮调一次 quic_guard（fast），不因
  # ensure 连续失败退避到 60s 就让 443 回落跟着迟到。
  while [ "$s" -gt 5 ]; do
    nora_sleep 5
    svc_guard_poll
    s=$((s - 5))
  done
  nora_sleep "$s"
done
