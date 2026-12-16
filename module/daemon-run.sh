#!/system/bin/sh
# 1.4.2-fix12：守护进程的退出记录器。
# 为什么需要它：daemon.log 里只剩一行 starting，进程没了却不知道是正常退出、
# 段错误还是被 OOM/lowmemorykiller SIGKILL（都是 rc=137/139）。把守护放在这层
# wrapper 里起，退出码与信号号一定落进 daemon.log。
# fix54r6: 与 service/adblock 同步 TZ POSIX 偏移串，daemon.log 时间统一本地
TZ=$(getprop persist.sys.timezone 2>/dev/null)
case "$TZ" in
  Asia/Shanghai|Asia/Chongqing|Asia/Harbin|Asia/Urumqi|Asia/Taipei|Asia/Hong_Kong|Asia/Macau|Asia/Singapore|Asia/Kuala_Lumpur|Asia/Manila|Asia/Brunei|Asia/Makassar|Australia/Perth|'') TZ=CST-8 ;;
  Asia/Tokyo|Asia/Seoul|Asia/Pyongyang|Asia/Dili|Asia/Jayapura) TZ=JST-9 ;;
  Asia/Bangkok|Asia/Jakarta|Asia/Ho_Chi_Minh|Asia/Saigon|Asia/Phnom_Penh|Asia/Vientiane) TZ=ICT-7 ;;
  Asia/Kolkata|Asia/Calcutta|Asia/Colombo) TZ=IST-5:30 ;;
  Asia/Dhaka) TZ=BST-6 ;;
  Asia/Karachi) TZ=PKT-5 ;;
  Asia/Dubai) TZ=GST-4 ;;
  UTC|Etc/UTC|GMT|Etc/GMT) TZ=UTC0 ;;
esac
export TZ
# r47: 与 service 同口径——开机早期时钟未就绪（年份<2024）不写假时间。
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
BIN="$1"
LOG="$2"
# fix54r2: ERR 默认路径在 LOG 兜底之后再派生，$2 为空时不再落到相对路径 ".stderr"；
# 数据目录统一 /data/adb/nora_adblock，不再用模块目录当数据目录。
[ -n "$LOG" ] || LOG=${NORA_DATA_DIR:-/data/adb/modules/nora_adblock/data}/daemon.log
export NORA_ADBLOCK_DIR="${NORA_DATA_DIR:-/data/adb/modules/nora_adblock/data}"
ERR="${3:-$LOG.stderr}"
[ -n "$BIN" ] || { echo "daemon-run: 缺少守护二进制路径" >&2; exit 2; }
[ -x "$BIN" ] || { echo "daemon-run: 守护二进制不可执行: $BIN" >&2; exit 2; }
# fix54r2: 日志目录不可写就非零退出，不再假装启动成功（守护输出无处落盘等于盲跑）。
for _f in "$LOG" "$ERR"; do
  _d=${_f%/*}; [ "$_d" = "$_f" ] && _d=.
  mkdir -p "$_d" 2>/dev/null
  if ! ( : >>"$_f" ) 2>/dev/null; then
    echo "daemon-run: 日志不可写: $_f" >&2
    exit 3
  fi
done
# r69: wrapper 单飞。两路 ensure 并发时两个 daemon-run 同时轮转
# daemon.log/stderr、同时拉守护，日志证据互相冲掉（r68 开机
# daemon.log 只剩两行 start、无退出行，无法定性）。锁等最多
# 10 秒：旧 wrapper 正在收尾（守护已死、写退出行）就等它释放；
# 超时仍被占说明旧守护大概率还活着，本轮直接退出不双拉——
# 守护自身 flock 也是单例，第二实例本就会被拒，提前退更干净。
# 锁龄/owner 异常按死锁清（owner 缺失给 3 秒写窗口）。
case "$LOG" in */*) _dr_data=${LOG%/*} ;; *) _dr_data=. ;; esac
_dr_lock="$_dr_data/.daemon-run.lock"
_dr_got=0; _dr_wait=0
while [ "$_dr_wait" -lt 50 ]; do
  if mkdir "$_dr_lock" 2>/dev/null; then _dr_got=1; break; fi
  _dr_owner=""; [ -f "$_dr_lock/owner" ] && read -r _dr_owner _dr_d < "$_dr_lock/owner" 2>/dev/null
  case "$_dr_owner" in
    ''|*[!0-9]*)
      _dr_mt=$(stat -c %Y "$_dr_lock" 2>/dev/null); case "$_dr_mt" in ''|*[!0-9]*) _dr_mt=0 ;; esac
      _dr_epoch=$(date '+%s' 2>/dev/null); case "$_dr_epoch" in ''|*[!0-9]*) _dr_epoch=0 ;; esac
      if [ "$_dr_mt" -gt 0 ] && [ "$_dr_epoch" -gt 0 ] && [ $((_dr_epoch - _dr_mt)) -gt 3 ]; then
        rm -rf "$_dr_lock" 2>/dev/null; continue
      fi
      ;;
    *)
      if ! kill -0 "$_dr_owner" 2>/dev/null; then
        rm -rf "$_dr_lock" 2>/dev/null; continue
      fi
      ;;
  esac
  sleep 0.2; _dr_wait=$((_dr_wait + 1))
done
if [ "$_dr_got" != "1" ]; then
  printf '%s daemon-run: another wrapper (pid=%s) still active after 10s, not starting a second daemon\n' \
    "$(nora_now)" "${_dr_owner:-?}" >>"$LOG" 2>/dev/null
  exit 0
fi
printf '%s %s\n' "$$" "$(date '+%s' 2>/dev/null)" > "$_dr_lock/owner" 2>/dev/null
# r69: wrapper pid 落盘，诊断能区分「守护死了 wrapper 还在等」
# 与「wrapper 一起被杀」（后者无退出行，指向 OOM/cgroup 强杀）。
printf '%s\n' "$$" > "$_dr_data/daemon-run.pid" 2>/dev/null
_dr_unlock() {
  _dr_cur=""; [ -f "$_dr_lock/owner" ] && read -r _dr_cur _dr_d < "$_dr_lock/owner" 2>/dev/null
  [ "$_dr_cur" = "$$" ] && rm -rf "$_dr_lock" 2>/dev/null
  _dr_cur=""; [ -f "$_dr_data/daemon-run.pid" ] && read -r _dr_cur _dr_d < "$_dr_data/daemon-run.pid" 2>/dev/null
  [ "$_dr_cur" = "$$" ] && rm -f "$_dr_data/daemon-run.pid" 2>/dev/null
  return 0
}
trap '_dr_unlock' EXIT
# fix54r2: stderr 按轮次分隔——上一轮留一份 .1，本轮从空文件开始，
# 回灌进 daemon.log 的就只是本轮的，不再把陈年 stderr 反复贴出来。
if [ -s "$ERR" ]; then
  # r47: 留两轮——崩溃循环快速重拉时只留 .1 会把上一轮崩因冲掉。
  [ -f "$ERR.1" ] && mv -f "$ERR.1" "$ERR.2" 2>/dev/null
  mv -f "$ERR" "$ERR.1" 2>/dev/null || : >"$ERR" 2>/dev/null
fi
printf '%s daemon-run: start pid=%s bin=%s\n' \
  "$(nora_now)" "$$" "$BIN" >>"$LOG" 2>/dev/null
printf '%s daemon-run: stderr 本轮开始 (wrapper pid=%s)\n' \
  "$(nora_now)" "$$" >>"$ERR" 2>/dev/null
_start_up=$(cut -d. -f1 /proc/uptime 2>/dev/null); case "$_start_up" in ''|*[!0-9]*) _start_up=0 ;; esac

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

"$BIN" --start </dev/null >>"$LOG" 2>>"$ERR" &
_child=$!
# fix54r2: 信号转发给子进程——stop 时杀 wrapper 必须能带走守护，
# 否则守护成孤儿继续占端口，下一轮启动 bind 失败。
_fwd() {
  kill -"$1" "$_child" 2>/dev/null
  # r47: TERM/INT 转发后守护若卡死不退，10 秒后强杀——否则 wrapper
  # 在 wait 上无限挂着，stop 路径还要靠外部枚举兜底。
  case "$1" in
    # r69: 强杀前验 cmdline 身份，防子进程已退、pid 被复用时误杀
    TERM|INT) ( exec </dev/null >/dev/null 2>&1 9<&-; nora_close_fds; sleep 10
      _kc=""; IFS= read -r _kc < "/proc/$_child/cmdline" 2>/dev/null
      case "$_kc" in *nora-adblockd*) kill -9 "$_child" 2>/dev/null ;; esac
    ) & ;;
  esac
}
trap '_fwd TERM' TERM
trap '_fwd INT' INT
trap '_fwd HUP' HUP
trap '_fwd USR1' USR1
trap '_fwd USR2' USR2
_rc=0
while :; do
  wait "$_child" 2>/dev/null
  _rc=$?
  # wait 被 trap 打断时子进程可能还活着，继续等它真退出
  kill -0 "$_child" 2>/dev/null || break
done
trap - TERM INT HUP USR1 USR2
# 1.4.2-fix14：stderr 同时回灌一份到 daemon.log（bind EADDRINUSE、fatal 这类
# 只有 stderr 里有），日志里就能直接看到原因，不用另开文件。
# fix54r2: 回灌的是本轮 stderr 的最后 20 行（旧注释写 first、实际 tail，口径对齐）。
# r47: 守护已退出、fd 已关，此时可安全轮转超限的 daemon.log
# （崩溃循环里守护自己的轮转来不及跑，shell 回灌会把日志无限撑大）。
_log_sz=$(wc -c < "$LOG" 2>/dev/null | tr -d ' '); case "$_log_sz" in ''|*[!0-9]*) _log_sz=0 ;; esac
if [ "$_log_sz" -ge 4194304 ]; then
  cp -f "$LOG" "$LOG.1" 2>/dev/null && : > "$LOG" 2>/dev/null
fi
if [ -s "$ERR" ]; then
  printf '%s daemon stderr (本轮最后 20 行):\n' "$(nora_now)" >>"$LOG" 2>/dev/null
  tail -n 20 "$ERR" >>"$LOG" 2>/dev/null
fi
if [ "$_rc" -gt 128 ]; then _sig=$((_rc - 128)); else _sig=0; fi
_end_up=$(cut -d. -f1 /proc/uptime 2>/dev/null); case "$_end_up" in ''|*[!0-9]*) _end_up=$_start_up ;; esac
_uptime_s=$((_end_up - _start_up)); [ "$_uptime_s" -lt 0 ] && _uptime_s=0
printf '%s daemon exited rc=%s signal=%s uptime=%ss%s\n' \
  "$(nora_now)" "$_rc" "$_sig" "$_uptime_s" \
  "$([ "$_sig" = "9" ] && echo ' (SIGKILL: 常见于 OOM/lowmemorykiller 或手动强杀)')" >>"$LOG" 2>/dev/null
# r47: 崩溃史单独一份小日志（daemon.log 轮转/重装不冲掉），
# 看护与面板排障一眼能看出是不是崩溃循环。64KB 封顶轮转一份。
case "$LOG" in */*) _crash="${LOG%/*}/daemon.crash.log" ;; *) _crash="daemon.crash.log" ;; esac
_csz=0; [ -f "$_crash" ] && _csz=$(wc -c < "$_crash" 2>/dev/null | tr -d ' ')
case "$_csz" in ''|*[!0-9]*) _csz=0 ;; esac
[ "$_csz" -ge 65536 ] && mv -f "$_crash" "$_crash.1" 2>/dev/null
printf '%s exit rc=%s signal=%s uptime=%ss wrapper=%s\n' \
  "$(nora_now)" "$_rc" "$_sig" "$_uptime_s" "$$" >>"$_crash" 2>/dev/null
# fix54r2: 退出码透传，不再无条件 exit 0 掩盖守护崩溃。
exit "$_rc"
