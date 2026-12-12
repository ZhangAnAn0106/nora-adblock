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

"$BIN" --start >>"$LOG" 2>>"$ERR" &
_child=$!
# fix54r2: 信号转发给子进程——stop 时杀 wrapper 必须能带走守护，
# 否则守护成孤儿继续占端口，下一轮启动 bind 失败。
_fwd() {
  kill -"$1" "$_child" 2>/dev/null
  # r47: TERM/INT 转发后守护若卡死不退，10 秒后强杀——否则 wrapper
  # 在 wait 上无限挂着，stop 路径还要靠外部枚举兜底。
  case "$1" in
    TERM|INT) ( sleep 10; kill -9 "$_child" 2>/dev/null ) >/dev/null 2>&1 & ;;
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
