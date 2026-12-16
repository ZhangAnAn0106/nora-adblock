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

# r66: 捕获 KernelSU 官方 runtime mode (ksud 由 supercall late-load
# 标志设置 env), 按 boot_id 落盘供无 env 上下文 (面板) 读取。
[ "${KSU_LATE_LOAD:-}" = "1" ] && KSU_RUNTIME_MODE=late-load
case "${KSU_RUNTIME_MODE:-}" in built-in|lkm|late-load)
  _kr_bid=""; [ -f /proc/sys/kernel/random/boot_id ] && IFS= read -r _kr_bid < /proc/sys/kernel/random/boot_id 2>/dev/null
  [ -n "$_kr_bid" ] && mkdir -p "$DATA" 2>/dev/null && printf 'boot_id=%s\nmode=%s\n' "$_kr_bid" "$KSU_RUNTIME_MODE" > "$DATA/.ksu_runtime" 2>/dev/null
  ;;
esac
[ "${KSU_LATE_LOAD:-}" = "1" ] && KSU_RUNTIME_MODE=late-load
# r62: 常驻进程不占拉起方管道：0/1/2 全重定向到 /dev/null，
# 关全部继承 fd（不只 3-20，管理器管道常在 21+；r61 漏关
# 是安装/软重启界面读不到 EOF 卡住的一环）。跳过自身脚本 fd，
# 否则 shell 读不到后续脚本。日志走文件，不需要继承 stdio。
exec </dev/null >/dev/null 2>&1
# r70: 主 shell 同样只关 3-9（r69 只改了 nora_close_fds，漏了
# 这处主循环）：mksh 对 fd>=10 的 eval "exec N>&-" 是特殊内建
# 失败、整个 shell 直接退出，daemon-run 写完 start 行就死、
# 守护子进程根本没拉起，ensure 等满 20 秒 rc=1（2026-12-16
# 18:12 诊断：daemon-run start 后无 started/无 exited 行、
# daemon-run.pid 被 EXIT trap 清掉）。>=10 继承管道由拉起方
# --detach 在 exec 前关（见 detach.go），这里不碰。
for _cf in /proc/self/fd/*; do
  _cfn=${_cf##*/}
  case "$_cfn" in [3-9]) ;; *) continue ;; esac
  [ -e "/proc/self/fd/$_cfn" ] || continue
  eval "exec $_cfn>&-" 2>/dev/null
done
# r62: 关全部继承 fd（不只 3-20，管理器管道常在 21+），
# 只在子 shell 调用，防长驻子进程占安装/面板管道不 EOF。
nora_close_fds() {
  # r69: mksh FDBASE=10，用户重定向只认单数字 fd 0-9。旧版对
  # /proc/self/fd 里每个 fd 都 eval "exec N>&-"，N>=10 时 mksh
  # 把 N 当命令名（或重定向越界），exec 特殊内建失败直接退出
  # 整个子 shell——脚本 fd 本身就在 >=10，测速/下载/看门狗等
  # 后台子 shell 一调用就死且无结果文件（2026-12-16 18:10
  # 云端更新 sources_ok=0、通配新名单 0、DoH 0 即此因）。
  # shell 里只关 3-9；>=10 的继承管道靠守护 --detach 关
  # （长驻进程走 nora_detach），短命子 shell 由父进程 wait
  # 收尾，不占管道 EOF。
  for _cf in /proc/self/fd/*; do
    _cfn=${_cf##*/}
    case "$_cfn" in [3-9]) ;; *) continue ;; esac
    [ -e "/proc/self/fd/$_cfn" ] || continue
    eval "exec $_cfn>&-" 2>/dev/null
  done
}
nora_detach() { # $@=外部命令
  # r68: mksh 关不掉 fd>=10，shell 版 detach 漏管理器管道；
  # 走守护二进制 --detach（setsid+关全部 fd>2+exec）。
  for _nd_b in "${MODPATH:-}/nora-adblockd" "${MODDIR:-}/nora-adblockd" "${BIN:-}" "${SELFDIR:-}/nora-adblockd" "${DEST:-}/nora-adblockd"; do
    if [ -n "$_nd_b" ] && [ -x "$_nd_b" ]; then
      "$_nd_b" --detach -- "$@" </dev/null >/dev/null 2>&1 9<&- &
      return 0
    fi
  done
  ( exec </dev/null >/dev/null 2>&1 9<&-; nora_close_fds
    if command -v setsid >/dev/null 2>&1; then setsid "$@" &
    elif command -v nohup >/dev/null 2>&1; then nohup "$@" &
    else "$@" & fi
  )
}

# r57: KSU 正常卸载: 管理器点卸载写 remove, 重启时管理器跑
# uninstall.sh 并删模块目录, 本脚本不自卸载、不删目录。万一 remove
# 在时本脚本被拉起 (软重启等), 只退出不拉守护, 等管理器处理。
case "$MODDIR" in
  */modules_update/*) ;;
  *)
    if [ -f "$MODDIR/remove" ] || [ -f /data/adb/modules/nora_adblock/remove ]; then
      exit 0
    fi
    ;;
esac

# fix54r9: 开机早期系统时钟未就绪时 date 会给出 1970 年（真机
# daemon.log 首行 1970-05-29，几秒后被校正）。年份 <2024 一律
# 写 clock-not-ready(+开机秒数)，不写假时间。
nora_now() {
  _nn=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
  case "${_nn%%-*}" in
    ''|*[!0-9]*) echo "clock-not-ready" ;;
    *) if [ "${_nn%%-*}" -lt 2024 ]; then
         _up=0; read -r _up _up_d < /proc/uptime 2>/dev/null; _up=${_up%%.*}; case "$_up" in ''|*[!0-9]*) _up=0 ;; esac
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

# r58: 自愈已去掉。开机清旧自愈备份/恢复脚本残留, 盯梢进程一并停。
rm -rf /data/adb/.nora_adblock_restore 2>/dev/null
rm -f /data/adb/post-fs-data.d/nora-adblock-restore.sh \
  /data/adb/service.d/nora-adblock-restore-service.sh 2>/dev/null
for _wp in /proc/[0-9]*; do
  _wc=$(tr '\0' ' ' < "$_wp/cmdline" 2>/dev/null)
  case "$_wc" in
    *".nora_adblock_restore/watch.sh"*) kill "${_wp#/proc/}" 2>/dev/null ;;
  esac
done

# fix55: 5 秒轮询内建读。config 一轮内建 read 一次缓存所需键
# （旧版每判一次 ENABLED 就 awk 扫一遍 config，一轮好几次）；
# 间隔判定用 /proc/uptime 内建读，不再每轮多次 date fork。
# 周期不拉长：仍是 5 秒一轮、tick 60 秒、lists 120 秒。
_CR=$(printf '\r')
svc_uptime() {
  _su=0; read -r _su _su_d < /proc/uptime 2>/dev/null; _su=${_su%%.*}
  case "$_su" in ''|*[!0-9]*) _su=0 ;; esac
  printf '%s' "$_su"
}
_CFG_ENABLED=""; _CFG_CLOUD_AUTO=""; _CFG_CLOUD_RULES=""; _CFG_CLOUD_INTERVAL=""
svc_read_config() {
  _CFG_ENABLED=""; _CFG_CLOUD_AUTO=""; _CFG_CLOUD_RULES=""; _CFG_CLOUD_INTERVAL=""
  [ -f "$DATA/config" ] || return 0
  while IFS='=' read -r _rc_k _rc_v || [ -n "$_rc_k" ]; do
    _rc_v=${_rc_v%"$_CR"}
    case "$_rc_k" in
      ENABLED) _CFG_ENABLED=$_rc_v ;;
      CLOUD_AUTO) _CFG_CLOUD_AUTO=$_rc_v ;;
      CLOUD_RULES) _CFG_CLOUD_RULES=$_rc_v ;;
      CLOUD_INTERVAL_HOURS) _CFG_CLOUD_INTERVAL=$_rc_v ;;
    esac
  done < "$DATA/config" 2>/dev/null
  return 0
}
# 精确读 config 键（取末行、剥 CR）。缓存键走缓存，其余内建扫。
nora_cfg() {
  case "$1" in
    ENABLED) printf '%s\n' "$_CFG_ENABLED"; return 0 ;;
    CLOUD_AUTO) printf '%s\n' "$_CFG_CLOUD_AUTO"; return 0 ;;
    CLOUD_RULES) printf '%s\n' "$_CFG_CLOUD_RULES"; return 0 ;;
    CLOUD_INTERVAL_HOURS) printf '%s\n' "$_CFG_CLOUD_INTERVAL"; return 0 ;;
  esac
  [ -f "$DATA/config" ] || return 0
  _nc_v=""
  while IFS='=' read -r _nc_k _nc_rest || [ -n "$_nc_k" ]; do
    [ "$_nc_k" = "$1" ] && _nc_v=$_nc_rest
  done < "$DATA/config" 2>/dev/null
  printf '%s\n' "${_nc_v%"$_CR"}"
}
# r37: ENABLED 统一精确判定：缺键/空=包内默认开，显式值只有恰好
# "1" 才开（与 adblock nora_enabled 同口径，防 ENABLED=10 两边打架）。
nora_enabled() { [ -z "$_CFG_ENABLED" ] || [ "$_CFG_ENABLED" = "1" ]; }
# 状态文件键内建读（cloud_status/counts.env 等小文件）
svc_kv() { # $1=文件 $2=键
  _kv_v=""
  [ -f "$1" ] || { printf '\n'; return 0; }
  while IFS='=' read -r _kv_k _kv_rest || [ -n "$_kv_k" ]; do
    if [ "$_kv_k" = "$2" ]; then _kv_v=$_kv_rest; break; fi
  done < "$1" 2>/dev/null
  printf '%s\n' "${_kv_v%"$_CR"}"
}
# r37: 日志大小门（与 adblock nora_logs_gate 同阈值）：daemon.log
# copytruncate，其余轮转。service 每分钟 tick 时顺手查一次。
svc_log_gate_one() { # $1=文件 $2=上限 $3=copytruncate|rotate
  [ -f "$1" ] || return 0
  _sg_sz=$(stat -c %s "$1" 2>/dev/null)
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
    *"/nora_adblock_temproot/service.sh"*) return 0 ;;
  esac
  return 1
}
_svc_try=0
while ! mkdir "$SVC_LOCK" 2>/dev/null; do
  if _nora_svc_lock_owner_alive; then
    exit 0
  fi
  # r69: owner 缺失/非法可能是对方刚 mkdir 还没写 owner（post-fs-data
  # 与管理器同时拉 service 正是这个窗口），旧逻辑直接 rm 对方新锁，
  # 双看护一起跑。锁龄 <3 秒先等，过期才按死锁清。
  _svc_owner=""
  [ -f "$SVC_LOCK/owner" ] && read -r _svc_owner _svc_owner_d < "$SVC_LOCK/owner" 2>/dev/null
  case "$_svc_owner" in
    ''|*[!0-9]*)
      _svc_lmt=$(stat -c %Y "$SVC_LOCK" 2>/dev/null); case "$_svc_lmt" in ''|*[!0-9]*) _svc_lmt=0 ;; esac
      _svc_epoch=$(date '+%s' 2>/dev/null); case "$_svc_epoch" in ''|*[!0-9]*) _svc_epoch=0 ;; esac
      if [ "$_svc_lmt" -gt 0 ] && [ "$_svc_epoch" -gt 0 ] && [ $((_svc_epoch - _svc_lmt)) -lt 3 ]; then
        sleep 1
        continue
      fi
      ;;
  esac
  rm -rf "$SVC_LOCK" 2>/dev/null
  sleep 1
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
  [ -f "$DATA/daemon.log" ] && _sl_sz=$(stat -c %s "$DATA/daemon.log" 2>/dev/null)
  case "$_sl_sz" in ''|*[!0-9]*) _sl_sz=0 ;; esac
  [ "$_sl_sz" -ge 4194304 ] && return 0
  printf '%s service: %s\n' "$(nora_now)" "$1" \
    >> "$DATA/daemon.log" 2>/dev/null
}

# r69: 看护循环绝不同步等 adblock 子命令。真机诊断（r68 开机）：
# post-fs-data 与 service 两路 ensure 并发、ensure 里 xtables 锁
# 竞争挂了 3-4 分钟，service 同步等 ensure 导致 watchdog/guard/
# 面板预热全堵死，守护死了也没人拉。ensure/guard/stop/预热全部
# 改异步单飞 + 有界回收：spawn 走守护二进制 --detach（setsid 独立
# 进程组 + 关全部 fd，超时 kill 进程组不误伤守护——守护是 ensure
# 再 detach 出去的独立 session），每轮循环 reap 收结果记账。
_ens_pid=0; _ens_since=0; _ens_killed=0
_guard_pid=0; _guard_since=0; _guard_killed=0
_stop_pid=0; _stop_since=0; _last_stop_try=0
_warm_pid=0; _warm_since=-100
svc_spawn() { # $1=日志文件 其余=命令；结果 pid 在 $_spawn_pid
  _sp_log=$1; shift
  if [ -x "$BIN" ]; then
    "$BIN" --detach --log "$_sp_log" -- "$@" </dev/null >/dev/null 2>&1 9<&- &
  elif command -v setsid >/dev/null 2>&1; then
    # 无二进制兜底也要独立 session，超时按进程组杀才有效
    setsid "$@" </dev/null >"$_sp_log" 2>&1 9<&- &
  else
    "$@" </dev/null >"$_sp_log" 2>&1 9<&- &
  fi
  _spawn_pid=$!
}
svc_ensure_spawn() { # $1=uptime now
  [ "$_ens_pid" != "0" ] && return 0
  rm -f "$DATA/.ensure.out" 2>/dev/null
  svc_spawn "$DATA/.ensure.out" sh "$MODDIR/adblock.sh" ensure
  _ens_pid=$_spawn_pid; _ens_since=$1; _ens_killed=0
}
svc_ensure_reap() { # $1=uptime now
  [ "$_ens_pid" = "0" ] && return 0
  if kill -0 "$_ens_pid" 2>/dev/null; then
    if [ $(($1 - _ens_since)) -gt 90 ] && [ "$_ens_killed" = "0" ]; then
      _ens_killed=1
      fail=$((fail + 1)); _ensure_ok=0; was_running=0
      svc_log "ensure hung >90s (pid=$_ens_pid), killing its process group (fail=$fail)"
      kill -TERM "-$_ens_pid" 2>/dev/null
    elif [ $(($1 - _ens_since)) -gt 100 ]; then
      kill -KILL "-$_ens_pid" 2>/dev/null
    fi
    return 0
  fi
  wait "$_ens_pid" 2>/dev/null; _er_rc=$?
  _ens_pid=0
  if [ "$_ens_killed" = "1" ]; then
    _ens_killed=0
    return 0
  fi
  if [ "$_er_rc" = "0" ]; then
    _ensure_ok=1; _last_ensure_ok=$1; was_running=1
  else
    _ensure_ok=0; was_running=0; fail=$((fail + 1))
    _er_out=""; [ -f "$DATA/.ensure.out" ] && IFS= read -r _er_out < "$DATA/.ensure.out" 2>/dev/null
    svc_log "ensure failed rc=$_er_rc (fail=$fail) ${_er_out}"
  fi
  return 0
}
svc_guard_reap() { # $1=uptime now
  [ "$_guard_pid" = "0" ] && return 0
  if kill -0 "$_guard_pid" 2>/dev/null; then
    if [ $(($1 - _guard_since)) -gt 30 ] && [ "$_guard_killed" = "0" ]; then
      _guard_killed=1
      svc_log "iprev-guard hung >30s (pid=$_guard_pid), killing its process group"
      kill -TERM "-$_guard_pid" 2>/dev/null
    elif [ $(($1 - _guard_since)) -gt 40 ]; then
      kill -KILL "-$_guard_pid" 2>/dev/null
    fi
    return 0
  fi
  wait "$_guard_pid" 2>/dev/null
  _guard_pid=0; _guard_killed=0
  _gout=""; [ -f "$DATA/.guard_poll.out" ] && _gout=$(cat "$DATA/.guard_poll.out" 2>/dev/null)
  if [ -n "$_gout" ] && [ "$_gout" != "$_last_guard_out" ]; then
    _last_guard_out=$_gout
    svc_log "iprev-guard: $_gout"
  fi
  return 0
}
svc_stop_reap() { # $1=uptime now
  [ "$_stop_pid" = "0" ] && return 0
  if kill -0 "$_stop_pid" 2>/dev/null; then
    if [ $(($1 - _stop_since)) -gt 60 ]; then
      svc_log "stop hung >60s (pid=$_stop_pid), killing its process group"
      kill -TERM "-$_stop_pid" 2>/dev/null
      [ $(($1 - _stop_since)) -gt 70 ] && kill -KILL "-$_stop_pid" 2>/dev/null
    fi
    return 0
  fi
  wait "$_stop_pid" 2>/dev/null
  _stop_pid=0
  return 0
}
nora_daemon_alive() {
  # fix55: pid/cmdline 内建 read（旧版 awk+tr 两 fork，5 秒一轮多次）
  _ap=""; [ -f "$DATA/daemon.pid" ] && read -r _ap _ap_d < "$DATA/daemon.pid" 2>/dev/null
  case "$_ap" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$_ap" 2>/dev/null || return 1
  _acl=""; IFS= read -r _acl < "/proc/$_ap/cmdline" 2>/dev/null
  case "$_acl" in *nora-adblockd*) return 0 ;; esac
  # cmdline 读不到（权限/NUL 截断）时退 /proc/<pid>/stat 的 comm 字段
  _ast=""; IFS= read -r _ast < "/proc/$_ap/stat" 2>/dev/null
  case "$_ast" in *"(nora-adblockd)"*) return 0 ;; esac
  return 1
}
svc_warm_reap() { # $1=uptime now
  [ "$_warm_pid" = "0" ] && return 0
  if kill -0 "$_warm_pid" 2>/dev/null; then
    if [ $(($1 - _warm_since)) -gt 120 ]; then
      svc_log "panel warm hung >120s (pid=$_warm_pid), killing its process group"
      kill -TERM "-$_warm_pid" 2>/dev/null
      [ $(($1 - _warm_since)) -gt 130 ] && kill -KILL "-$_warm_pid" 2>/dev/null
    fi
    return 0
  fi
  wait "$_warm_pid" 2>/dev/null
  _warm_pid=0
  return 0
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
    _orig=""; read -r _orig < "$_kp" 2>/dev/null
    case "$_orig" in
      ''|*[!0-9]*) ;;
      *) printf '%s=%s\n' "$_k" "$_orig" >> "$DATA/sysctl.orig" 2>/dev/null ;;
    esac
  fi
  [ -w "$_kp" ] && printf '%s\n' "$_v" > "$_kp" 2>/dev/null
done
_rm=""; read -r _rm < /proc/sys/net/core/rmem_max 2>/dev/null
_bl=""; read -r _bl < /proc/sys/net/core/netdev_max_backlog 2>/dev/null
svc_log "nfqueue buffers rmem_max=$_rm backlog=$_bl"
# 升级包可能是 0664；service.sh 会直接调用 --status，先补执行位。
[ -f "$BIN" ] && [ ! -x "$BIN" ] && chmod 755 "$BIN" 2>/dev/null

# fix54r2: 可中断 sleep——前台 sleep 时 dash/mksh 的 TERM trap 要等
# sleep 结束才执行，卸载 TERM 后锁迟迟不释放；sleep 后台 + wait 时
# trap 立即打断 wait，看护马上退出并清锁。
nora_sleep() {
  sleep "$1" &
  wait $! 2>/dev/null
}
# r69: 开机先异步拉守护，不等 boot_completed——早期拦截靠它，
# post-fs-data 不再另起一路 ensure 与这里并发抢 start_daemon。
# watchdog 退避计数跨重启清零：上次崩溃循环的 120 秒退避不该
# 让这次开机守护晚起两分钟（fail 计数本就是内存态从 0 起）。
printf '0\n' > "$DATA/.watchdog_backoff" 2>/dev/null
fail=0; _ensure_ok=1; was_running=0; _last_ensure_ok=0; _last_guard_out=""
svc_read_config
if nora_enabled; then
  svc_ensure_spawn "$(svc_uptime)"
fi
# r54: 等 boot_completed 有界。软重启 (越狱模式) 后该属性可能
# 不再置 1, 旧版无限等 = 看护永不起 = 守护没了。超时照常进循环。
# r63: uptime 已 >180s 说明不是冷开机早期（软重启/临时 root 手动
# 启动），boot_completed 可能永不置 1，不再堵看护。
# r69: 上限 120->90、尾睡 5->2；等待期间每 2 秒 reap ensure，
# ensure 结束而守护仍没起来且距上次 spawn >15 秒就再拉一次，
# 不把早期拉起成败押在单次 ensure 上。
_bc_up=$(svc_uptime)
if [ "$_bc_up" -le 180 ]; then
  _bc_wait=0
  until [ "$(getprop sys.boot_completed)" = "1" ]; do
    [ "$_bc_wait" -ge 90 ] && break
    nora_sleep 2; _bc_wait=$((_bc_wait + 2))
    _bc_now=$(svc_uptime)
    svc_read_config
    svc_ensure_reap "$_bc_now"
    if nora_enabled && [ "$_ens_pid" = "0" ] && [ $((_bc_now - _ens_since)) -ge 15 ] \
       && ! nora_daemon_alive; then
      svc_ensure_spawn "$_bc_now"
    fi
  done
  nora_sleep 2
fi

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

svc_read_config
# fix54r2: 开机调一次 iprev-boot（清 IP 层残留/按档位收敛/到期刷新），
# boot_completed 后、且只在 ENABLED=1 时（关状态不装链不刷新）。
# 后台跑：刷新可能要几十秒，不能堵看护循环。
if nora_enabled; then
  nora_detach sh "$MODDIR/adblock.sh" iprev-boot
fi

# 1.6.0-r37 开机先查一次私人 DNS（不等第一分钟 tick）；
# r40 WiFi 探测地址同理开机先对齐。
if nora_enabled; then
  nora_detach sh "$MODDIR/adblock.sh" private-dns-auto-tick
  nora_detach sh "$MODDIR/adblock.sh" wifi-captive-tick
fi

last_cloud_check=-3600
last_tick=0
# v1.0.6 云端自动更新 (每小时检查一次, 后台跑, 不阻塞看护循环):
# 触发条件 (任一): CLOUD_AUTO=1 且 blocklist 有效规则 <100 (空占位,
# 首次安装还没拉到规则, 尽快补拉一次); 或距上次成功更新超过
# CLOUD_INTERVAL_HOURS 小时。更新失败不重试刷屏, 不影响拦截。
cloud_check() {
  # fix54r2: ENABLED=0 时不自动更新（关状态不该有后台网络活动）。
  nora_enabled || return 0
  # r61: 用户 clear-cloud 后不自动拉回（手动 update-rules
  # 落盘清标记后才恢复自动更新）。
  [ -f "$DATA/.cloud_cleared" ] && return 0
  # §10：先探锁，别起第二个更新。锁里有活着的持有者时本轮直接跳过；
  # 锁里没 pid 或 pid 已死时，交给 update-rules 自己判死锁。
  lockdir="$DATA/.cloud_update.lock"
  if [ -d "$lockdir" ]; then
    hpid=""; [ -f "$lockdir/holder" ] && read -r hpid _h_d < "$lockdir/holder" 2>/dev/null
    case "$hpid" in
      ''|*[!0-9]*) : ;;
      *) kill -0 "$hpid" 2>/dev/null && return 0 ;;
    esac
  fi
  # 1.4.1-beta1：上一轮卡在 status=running 超过 15 分钟（进程被系统杀掉）
  # 时不再当成「正在跑」，自动更新不会从此永久停摆。
  _rstat=$(svc_kv "$DATA/cloud_status.txt" status)
  if [ "$_rstat" = "running" ]; then
    _rts=$(svc_kv "$DATA/cloud_status.txt" running_ts)
    _now2=$(date '+%s' 2>/dev/null); case "$_now2" in ''|*[!0-9]*) _now2=0 ;; esac
    case "$_rts" in ''|*[!0-9]*) _rts=0 ;; esac
    if [ "$_now2" -gt 0 ] && [ "$_rts" -gt 0 ] && [ $((_now2 - _rts)) -lt 900 ]; then
      return 0
    fi
  fi
  # fix54r2: 配置键精确读末行（防重复键/CRLF 读错）。
  [ "$_CFG_CLOUD_AUTO" = "0" ] && return 0
  [ "$_CFG_CLOUD_RULES" = "0" ] && return 0
  # 1.4.1-rulesync: 模块刚覆盖安装/升级过（customize.sh 写了 dirty=1）时，
  # 不等 CLOUD_INTERVAL_HOURS，立即补拉一次；15 分钟内不重复，避免
  # 云端真出问题时每次轮询都打网络。
  if [ "$(svc_kv "$DATA/rules_sync.state" dirty)" = "1" ]; then
    _rs_last=$(svc_kv "$DATA/cloud_status.txt" last_update_ts)
    case "$_rs_last" in ''|*[!0-9]*) _rs_last=0 ;; esac
    _rs_now=$(date '+%s' 2>/dev/null)
    case "$_rs_now" in ''|*[!0-9]*) _rs_now=0 ;; esac
    if [ "$_rs_now" -eq 0 ] || [ $((_rs_now - _rs_last)) -ge 900 ]; then
      nora_detach sh "$MODDIR/adblock.sh" update-rules
      return 0
    fi
  fi
  # 1.5.1-r2: 条数先读 counts.env 缓存；缺失时用文件大小门判空占位
  # （fix55: 不再 grep/wc 扫 15 万行名单，真名单 MB 级、占位几百字节）
  rules_n=$(svc_kv "$DATA/counts.env" block)
  case "$rules_n" in ''|*[!0-9]*)
    _bl_sz=$(stat -c %s "${NORA_LIST_DIR:-$MODDIR/data}/blocklist.txt" 2>/dev/null)
    case "$_bl_sz" in ''|*[!0-9]*) rules_n=0 ;; *) [ "$_bl_sz" -ge 20000 ] && rules_n=1000 || rules_n=0 ;; esac
    ;;
  esac
  if [ "$rules_n" -lt 100 ]; then
    nora_detach sh "$MODDIR/adblock.sh" update-rules
    return 0
  fi
  interval=$_CFG_CLOUD_INTERVAL
  case "$interval" in ''|*[!0-9]*) interval=12 ;; esac
  # 1.4.1-beta1：间隔计时只认「上次成功」的 last_success_ts，
  # 老状态文件没有该字段时回落到 last_update_ts。
  last_ts=$(svc_kv "$DATA/cloud_status.txt" last_success_ts)
  case "$last_ts" in
    ''|*[!0-9]*) last_ts=$(svc_kv "$DATA/cloud_status.txt" last_update_ts) ;;
  esac
  case "$last_ts" in
    ''|*[!0-9]*)
      nora_detach sh "$MODDIR/adblock.sh" update-rules
      return 0
      ;;
  esac
  now_s=$(date '+%s' 2>/dev/null)
  [ -z "$now_s" ] && return 0
  if [ $((now_s - last_ts)) -ge $((interval * 3600)) ]; then
    nora_detach sh "$MODDIR/adblock.sh" update-rules
  fi
}
# 看护循环是轮询式的, 绝不在 wait 上卡住: 只轮询守护存活, 死了再重拉,
# 每小时的云端检查每次循环都跑得到。

# 1.4.2-fix54：看护的活体判定看进程本身（pidfile 在 DATA + cmdline
# 含 nora-adblockd），--status 只做辅助。
# r37: quic_guard 5s 轮调（iprev-guard 内含 empty_guard + quic_guard
# fast，状态没变只验跳转）。守护刚死时 443 回落 ≤5s，不等 tick 60s；
# ensure 退避睡（15/30/60s）期间也靠它保持轮调，见循环尾分片睡。
_last_guard_force=0
svc_guard_poll() {
  # r69: 异步单飞（旧版同步捕获输出，守护死时每 5 秒同步跑一遍
  # iprev-guard，xtables 锁竞争时单轮就能堵看护几十秒）。
  _gp_now=$(svc_uptime)
  svc_guard_reap "$_gp_now"
  nora_enabled || return 0
  # r47 加速：稳态免 spawn。守护在跑时各档位 guard want 恒为 0
  # （ipblk_quic_guard 口径），且上轮已记 guard=0 时再调 iprev-guard
  # 只是重复确认——每 5 秒 spawn 一次 adblock+ipblk 纯耗 CPU。
  # 守护死了 / guard 还挂着（=1）才真调，443 回落时限不变。
  # r69: 稳态免 spawn 加 120 秒强制复验——状态文件说 guard=0 但链
  # 被外力清掉时，旧逻辑永远跳过、永不自愈。
  if nora_daemon_alive && [ -f "$DATA/ipblk.quicguard" ] \
     && [ $((_gp_now - _last_guard_force)) -lt 120 ]; then
    _qg_state=""; _qg_doq=""; _qg_doq_want=""
    while IFS= read -r _qg_line || [ -n "$_qg_line" ]; do
      case "$_qg_line" in
        guard=*) _qg_state=${_qg_line#guard=} ;;
        doq=*) _qg_doq=${_qg_line#doq=} ;;
        doq_want=*) _qg_doq_want=${_qg_line#doq_want=} ;;
      esac
    done < "$DATA/ipblk.quicguard" 2>/dev/null
    # fix55: DoQ 链也要在位（doq 与 doq_want 一致）才免 spawn；
    # 旧状态文件没有 doq 字段时真调一次补齐
    if [ "$_qg_state" = "0" ] && [ -n "$_qg_doq" ] && [ "$_qg_doq" = "$_qg_doq_want" ]; then
      return 0
    fi
  fi
  [ "$_guard_pid" != "0" ] && return 0
  _last_guard_force=$_gp_now
  rm -f "$DATA/.guard_poll.out" 2>/dev/null
  svc_spawn "$DATA/.guard_poll.out" sh "$MODDIR/adblock.sh" iprev-guard
  _guard_pid=$_spawn_pid; _guard_since=$_gp_now; _guard_killed=0
}
_last_lists_out=""
nora_maintain_active() {
  [ -f "$DATA/.maintain-stop" ] || return 1
  _ma_at=""; read -r _ma_at _ma_d < "$DATA/.maintain-stop" 2>/dev/null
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
_last_lists=0
_cooldown_until=0
_last_panel_warm=-100
_jb_warmed=0
# r69: 缓存龄（uptime 口径，与 panel.sh/adblock 同）。缺失/残缺/
# 跨重启（龄为负）一律 9999 逼重算。
svc_cache_age() { # $1=缓存 $2=.ts $3=now；结果在 $_ca_age
  _ca_age=9999
  [ -s "$1" ] || return 0
  _ca_ts=0; [ -f "$2" ] && read -r _ca_ts _ca_d < "$2" 2>/dev/null
  case "$_ca_ts" in ''|*[!0-9]*) return 0 ;; esac
  [ "$_ca_ts" -gt 0 ] || return 0
  _ca_age=$(($3 - _ca_ts))
  [ "$_ca_age" -lt 0 ] && _ca_age=9999
  return 0
}
# r69: epoch 口径缓存龄（status_slow/ipblk_status 用墙钟戳）。
svc_epoch_age() { # $1=文件 $2=键名(空=整文件是戳)；结果在 $_ea_age
  _ea_age=9999
  [ -f "$1" ] || return 0
  if [ -n "$2" ]; then
    _ea_ts=$(svc_kv "$1" "$2")
  else
    _ea_ts=""; read -r _ea_ts _ea_d < "$1" 2>/dev/null
  fi
  case "$_ea_ts" in ''|*[!0-9]*) return 0 ;; esac
  _ea_now=$(date '+%s' 2>/dev/null); case "$_ea_now" in ''|*[!0-9]*) return 0 ;; esac
  _ea_age=$((_ea_now - _ea_ts))
  [ "$_ea_age" -lt 0 ] && _ea_age=9999
  return 0
}
svc_panel_warm() { # $1=uptime now
  # r69: core 常热（龄>=40 就后台重算，不再等打开过面板才热——
  # 首开/久未开正是冷缓存同步算 2 秒的那次）；tools 最近打开过
  # 功能页（30 分钟内）同口径常热，没打开过龄>=300 才热一次，
  # 省电与首开速度折中，冷开有 panel.sh 骨架/影子兜底不等。
  # status_slow（龄>=25）/ipblk_status（龄>=50）同轮预热，
  # 与 core 重算串行在同一个后台 job 里：ipblk-status-refresh
  # 在 adblock 入口会清 panel 缓存（它不在只读白名单里），
  # 必须排在 panel-data 之前跑、panel 缓存最后落盘才不被清掉。
  # 旧版预热直接调 panel-data：缓存龄 <60 时 adblock 直接回缓存
  # 不重算，50 秒一轮的预热大半是白解析大脚本，缓存照样过期。
  svc_warm_reap "$1"
  [ $(($1 - _last_panel_warm)) -ge 20 ] || return 0
  _last_panel_warm=$1
  _jb_force=0
  # r53: 越狱模式 service 起来先预热 core+tools 一次 (软重启后首开
  # 面板命中缓存); 完全 root 不走。root_mode 缓存内建读。
  if [ "$_jb_warmed" = "0" ] && [ -f "$DATA/root_mode.state" ]; then
    _jcb=""; _jcm=""
    while IFS='=' read -r _jk _jv; do
      [ "$_jk" = "boot_id" ] && _jcb=$_jv
      [ "$_jk" = "root_mode" ] && _jcm=$_jv
    done < "$DATA/root_mode.state" 2>/dev/null
    _jbid=""; [ -f /proc/sys/kernel/random/boot_id ] && IFS= read -r _jbid < /proc/sys/kernel/random/boot_id 2>/dev/null
    if [ -n "$_jbid" ] && [ "$_jcb" != "$_jbid" ]; then
      : # 上次开机旧缓存，不锁死，等 status 刷新后下轮再判
    elif [ "$_jcm" = "jailbreak" ]; then
      _jb_warmed=1; _jb_force=1
    else
      _jb_warmed=1
    fi
  fi
  _need_core=0; _need_tools=0; _need_slow=0; _need_ipblk=0
  svc_cache_age "$DATA/.panel_core.cache" "$DATA/.panel_core.cache.ts" "$1"
  [ "$_ca_age" -ge 40 ] && _need_core=1
  _pto=0; [ -f "$DATA/.panel_tools_open" ] && read -r _pto _pto_d < "$DATA/.panel_tools_open" 2>/dev/null
  case "$_pto" in ''|*[!0-9]*) _pto=0 ;; esac
  svc_cache_age "$DATA/.panel_tools.cache" "$DATA/.panel_tools.cache.ts" "$1"
  if [ "$_pto" -gt 0 ] && [ $(($1 - _pto)) -ge 0 ] && [ $(($1 - _pto)) -lt 1800 ]; then
    [ "$_ca_age" -ge 40 ] && _need_tools=1
  else
    [ "$_ca_age" -ge 300 ] && _need_tools=1
  fi
  svc_epoch_age "$DATA/.status_slow.env" at
  [ "$_ea_age" -ge 25 ] && _need_slow=1
  svc_epoch_age "$DATA/.ipblk_status.cache.ts" ""
  [ "$_ea_age" -ge 50 ] && _need_ipblk=1
  if [ "$_jb_force" = "1" ]; then _need_core=1; _need_tools=1; fi
  # ipblk 预热会清 panel 缓存：清了就必须同轮重建 core（tools
  # 缓存原本存在也一并重建），不留冷缓存给下一次打开。
  if [ "$_need_ipblk" = "1" ]; then
    _need_core=1
    [ -s "$DATA/.panel_tools.cache" ] && _need_tools=1
  fi
  if [ "$_need_core" = "0" ] && [ "$_need_tools" = "0" ] \
     && [ "$_need_slow" = "0" ] && [ "$_need_ipblk" = "0" ]; then
    return 0
  fi
  [ "$_warm_pid" != "0" ] && return 0
  # 重算失败写不进缓存时退避：距上次 spawn <45 秒不再 spawn，
  # 防每 20 秒白算一遍大脚本。
  [ $(($1 - _warm_since)) -lt 45 ] && return 0
  # 删 .ts 逼 adblock 真重算（缓存本体保留，期间打开回旧值）；
  # nice 降优先级不与前台抢 CPU。
  svc_spawn /dev/null nice -n 10 sh -c '
    [ "$2" = "1" ] && sh "$1" status-slow-refresh >/dev/null 2>&1
    [ "$3" = "1" ] && sh "$1" ipblk-status-refresh >/dev/null 2>&1
    if [ "$4" = "1" ]; then rm -f "$6" 2>/dev/null; sh "$1" panel-data core >/dev/null 2>&1; fi
    if [ "$5" = "1" ]; then rm -f "$7" 2>/dev/null; sh "$1" panel-data tools >/dev/null 2>&1; fi
  ' _ "$MODDIR/adblock.sh" "$_need_slow" "$_need_ipblk" "$_need_core" "$_need_tools" \
    "$DATA/.panel_core.cache.ts" "$DATA/.panel_tools.cache.ts"
  _warm_pid=$_spawn_pid; _warm_since=$1
  return 0
}
svc_cooldown() {
  _cd_start=$(date '+%s' 2>/dev/null); case "$_cd_start" in ''|*[!0-9]*) _cd_start=0 ;; esac
  _cooldown_until=$(( $(svc_uptime) + 600 ))
  svc_log "crash-loop breaker: fail=$fail, cooling down 600s before next ensure (chains stay, queue-bypass fail-open)"
  while [ "$(svc_uptime)" -lt "$_cooldown_until" ] 2>/dev/null; do
    nora_sleep 5
    svc_read_config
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
    svc_ensure_reap "$(svc_uptime)"
    svc_panel_warm "$(svc_uptime)"
  done
  _cooldown_until=0
  svc_log "crash-loop breaker: cooldown over, half-open retry"
}
while true; do
  svc_read_config
  _loop_now=$(svc_uptime)
  # fix54r8: 维护标志期间看护不拉守护不重挂链（stop/customize 竞争）
  # r69: 维护期把在途 ensure 杀掉（它可能正要把守护拉回来与
  # force-stop 打架）；reap/预热照常，面板在维护期也不冷。
  if nora_maintain_active; then
    if [ "$_ens_pid" != "0" ]; then
      svc_log "maintain active, killing pending ensure pid=$_ens_pid"
      kill -TERM "-$_ens_pid" 2>/dev/null
      _ens_killed=1
    fi
    svc_ensure_reap "$_loop_now"
    svc_guard_reap "$_loop_now"
    svc_stop_reap "$_loop_now"
    svc_panel_warm "$_loop_now"
    nora_sleep 5; continue
  fi
  # fix54r2: ENABLED 精确 =1 才 ensure（P0-1：关状态看护绝不拉起守护，
  # watchdog 分支同样受此门，见下）。判定取 config 末行精确值。
  if nora_enabled; then
    # r47: 存活时长记账。旧版 ensure 一成功就 fail=0，守护起来
    # 几秒就崩、再被拉起的循环永远不触发退避。活满 120s 才清 fail；
    # 短命死亡记一次 fail（ensure 连败也记，见下）。
    svc_panel_warm "$_loop_now"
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
        svc_read_config
        _loop_now=$(svc_uptime)
        nora_maintain_active && continue
        nora_enabled || continue
      fi
    fi
    # ensure 先校验 pidfile 版本与 /proc/<pid>/exe，旧进程会被强停。
    # r47 加速：守护活着且 60s 内 ensure 成功过就免 spawn（版本
    # 校验最多迟 60s，升级路径有 customize force-stop/start 兜底）；
    # 守护一死 alive 判定立刻失效，下一轮马上 ensure，重拉不迟到。
    # r69: 异步单飞。旧版同步 ensure 且失败连跑三遍：ensure 在
    # xtables 锁竞争下能挂几分钟（r68 开机诊断），看护整轮堵死，
    # guard/watchdog/预热全停，守护死了也没人拉。现在 spawn 后
    # 立刻回循环，reap 收 rc 记账，>90 秒杀进程组记一次 fail，
    # 退避节奏（循环尾 s）不变。
    svc_ensure_reap "$_loop_now"
    if nora_daemon_alive && [ "$_last_ensure_ok" -gt 0 ] && [ $((_loop_now - _last_ensure_ok)) -lt 60 ]; then
      _ensure_ok=1
      was_running=1
    elif [ "$_ens_pid" != "0" ]; then
      : # ensure 在途，等 reap；守护存活记账已在上面处理
    else
      svc_ensure_spawn "$_loop_now"
    fi
    # 1.4.2-fix54：守护热重载会重下 NORA_ADBLOCK，把清单空时的 443
    # 直通规则冲掉，这里每轮补回。
    # fix54r2: guard/lists-ensure 只在 ENABLED=1 时调（关状态调
    # iprev-guard 会在档位 1 时装上 443 REJECT，等于关了还在拦）；
    # 输出捕获后只在内容变化时追加 daemon.log，不再每 5 秒灌一行。
    svc_guard_poll
    # r38 省电：lists-ensure 120s 节流。名单损坏恢复最多迟 120s，守护热重载与云端更新
    # 路径不受影响。
    # r69: counts.env 四份计数都够量就免 spawn（lists-ensure 入口
    # 在 adblock 会清 panel 缓存，健康时每 120 秒白清一次是面板
    # 冷算的来源之一）；真要跑也 detach 不堵循环（恢复动作
    # lists-ensure 自己写 daemon.log，不靠这里捕获输出）。
    if [ $((_loop_now - _last_lists)) -ge 120 ]; then
      _last_lists=$_loop_now
      _lc_block=$(svc_kv "$DATA/counts.env" block)
      _lc_allow=$(svc_kv "$DATA/counts.env" allow)
      _lc_wb=$(svc_kv "$DATA/counts.env" wild_block)
      _lc_wa=$(svc_kv "$DATA/counts.env" wild_allow)
      _lc_ok=1
      case "$_lc_block" in ''|*[!0-9]*) _lc_ok=0 ;; *) [ "$_lc_block" -ge 1000 ] || _lc_ok=0 ;; esac
      case "$_lc_allow" in ''|*[!0-9]*) _lc_ok=0 ;; *) [ "$_lc_allow" -ge 20 ] || _lc_ok=0 ;; esac
      case "$_lc_wb" in ''|*[!0-9]*) _lc_ok=0 ;; *) [ "$_lc_wb" -ge 5 ] || _lc_ok=0 ;; esac
      case "$_lc_wa" in ''|*[!0-9]*) _lc_ok=0 ;; *) [ "$_lc_wa" -ge 5 ] || _lc_ok=0 ;; esac
      if [ "$_lc_ok" = "0" ]; then
        svc_spawn /dev/null sh "$MODDIR/adblock.sh" lists-ensure
      fi
    fi
  else
    was_running=0
    fail=0
    _alive_since=0
    _ensure_ok=1
    # r69: 关开关时在途 ensure 先杀（防它把守护拉回来），面板
    # 缓存照常预热（关状态打开面板也要秒回）。
    if [ "$_ens_pid" != "0" ]; then
      kill -TERM "-$_ens_pid" 2>/dev/null
      _ens_killed=1
    fi
    svc_ensure_reap "$_loop_now"
    svc_panel_warm "$_loop_now"
    svc_stop_reap "$_loop_now"
    # 关状态收敛：config 已是 ENABLED=0 却还有守护在跑（面板关开关时
    # --stop 超时、或守护被别的路径拉起来过），看护负责停掉它。
    # fix54r2: 用修好的 $BIN 做 --status 辅助判定，主判定看 pidfile
    # 进程；停的逻辑调 adblock.sh stop（内含等退、强杀兜底与清链校验）。
    # r69: stop 异步单飞+30 秒节流（旧版同步 stop，清链在 xtables
    # 锁竞争下能堵看护几分钟）；BIN --status 辅助判定 60 秒一次
    # （旧版关状态每 5 秒 exec 一次守护二进制，纯耗电）。
    _ds_alive=0
    if nora_daemon_alive; then
      _ds_alive=1
    elif [ $((_loop_now - ${_last_bin_status:-0})) -ge 60 ]; then
      _last_bin_status=$_loop_now
      if [ -x "$BIN" ] && "$BIN" --status 2>/dev/null | grep -q '^running'; then
        _ds_alive=1
      fi
    fi
    if [ "$_ds_alive" = "1" ] && [ "$_stop_pid" = "0" ] \
       && [ $((_loop_now - _last_stop_try)) -ge 30 ]; then
      _last_stop_try=$_loop_now
      svc_spawn /dev/null sh "$MODDIR/adblock.sh" stop
      _stop_pid=$_spawn_pid; _stop_since=$_loop_now
    fi
  fi
  # fix54r2: IP 层周期刷新接上 iprev-tick（旧版全仓无调用方，
  # IPBLOCK_INTERVAL_H 定时刷新从不发生）。每分钟节流一次、后台跑
  # （tick 内部按间隔决定是否真刷新）；service 侧先查 ENABLED=1 才调。
  _tick_now=$_loop_now
  if [ "$_tick_now" -gt 0 ] && [ $((_tick_now - last_tick)) -ge 60 ]; then
    last_tick=$_tick_now
    # r38 省电：日志大小门 10 分钟查一次（原每分钟 wc 5 个文件）
    if [ $((_tick_now - ${_last_logs_gate:-0})) -ge 600 ]; then _last_logs_gate=$_tick_now; svc_logs_gate; fi
    if nora_enabled; then
      nora_detach sh "$MODDIR/adblock.sh" iprev-tick
      # r38 省电：夜间+私人DNS 合并一次 spawn（minute-tick），原每分钟两次大脚本；r40 WiFi 探测同 tick
      # r69: detach 不堵循环（旧版同步跑，内部 iptables/设置读写
      # 卡住时整轮看护迟到）。
      svc_spawn /dev/null sh "$MODDIR/adblock.sh" minute-tick
      # 1.6.0-r17 应用名全量增量解析: 每 12 小时后台一轮 (内部只解析缺的)
      if [ $((_tick_now - ${_last_appwarm:-0})) -ge 43200 ]; then
        _last_appwarm=$_tick_now
        nora_detach nice -n 10 sh "$MODDIR/adblock.sh" app-labels-warm
      fi
    fi
  fi
  # 1.4.2-fix12 watchdog：每 60 秒探一次，未监听就重启守护并记一条。
  # fix54r2: watchdog 同样受 ENABLED 门——关状态不探、不拉、不记重启。
  _wd_now=$_loop_now
  case "${_last_wd:-}" in ''|*[!0-9]*) _last_wd=0 ;; esac
  # r47: watchdog 不许绕过熔断（冷却中/连败到阈值时不另拉一份）。
  if [ "$_wd_now" -gt 0 ] && [ $((_wd_now - _last_wd)) -ge 60 ] && nora_enabled \
     && [ "$fail" -lt 8 ] && [ "$_wd_now" -ge "$_cooldown_until" ]; then
    _last_wd=$_wd_now
    if ! nora_daemon_alive && ! { [ -x "$BIN" ] && "$BIN" --status 2>&1 | grep -q '^running'; }; then
      _wd_bo=0; [ -f "$DATA/.watchdog_backoff" ] && read -r _wd_bo _wd_d < "$DATA/.watchdog_backoff" 2>/dev/null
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
      # r69: 异步 spawn（与主循环 ensure 单飞共用，不双跑）。
      if nora_enabled; then
        svc_ensure_reap "$(svc_uptime)"
        svc_ensure_spawn "$(svc_uptime)"
      fi
    else
      _wd_cur=""; [ -f "$DATA/.watchdog_backoff" ] && read -r _wd_cur _wd_d < "$DATA/.watchdog_backoff" 2>/dev/null
      [ "$_wd_cur" = "0" ] || printf '0\n' > "$DATA/.watchdog_backoff" 2>/dev/null
      case "${_last_alive_note:-}" in ''|*[!0-9]*) _last_alive_note=0 ;; esac
      if [ $((_wd_now - _last_alive_note)) -ge 1800 ]; then
        _last_alive_note=$_wd_now
        _wd_pid=""; [ -f "$DATA/daemon.pid" ] && read -r _wd_pid _wd_d < "$DATA/daemon.pid" 2>/dev/null
        svc_log "watchdog: daemon alive (pid $_wd_pid), skip restart"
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
  now_s=$_loop_now
  # 1.5.1-r2 自动更新调度：检查间隔从固定 1 小时改为——时钟未就绪
  # （开机 1970）不消耗检查名额、60 秒后再看；上轮更新失败时 10 分
  # 钟重试（开机网络没起来/瞬时抖动不用等满 1 小时）；正常成功后
  # 仍每小时检查是否到期。cloud_check 内部到期判断不变，不会刷屏
  # 下载：没到期直接返回。
  _cloud_gap=3600
  # r38 省电：cloud 结果 60s 缓存，原每 5s grep+cut 两个 fork
  if [ $((now_s - ${_cloud_result_at:-0})) -ge 60 ]; then _cloud_result_at=$now_s; _cloud_result=$(svc_kv "$DATA/cloud_status.txt" result); fi
  case "$_cloud_result" in ok|running|'') ;; *) _cloud_gap=600 ;; esac
  if [ $((now_s - last_cloud_check)) -ge "$_cloud_gap" ]; then
    # 时钟未就绪（开机 1970）不消耗检查名额、60 秒后再看（只在
    # 到期这一轮付一次 date，平时轮询零 date fork）
    _wall_now=$(date '+%s' 2>/dev/null); case "$_wall_now" in ''|*[!0-9]*) _wall_now=0 ;; esac
    if [ "$_wall_now" -gt 1704067200 ]; then
      last_cloud_check=$now_s
      cloud_check
    else
      last_cloud_check=$((now_s - _cloud_gap + 60))
    fi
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
