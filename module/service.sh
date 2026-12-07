#!/system/bin/sh
# 开机拉起守护进程并看护：死了重拉（连续失败退避），ENABLED=0 时不拉；
# 且关状态要收敛：ENABLED=0 而守护还在跑时，看护主动把它停掉（v1.1.0）。
MODDIR=${0%/*}
DATA=/data/adb/nora_adblock
BIN="$MODDIR/nora-adblockd"
# 升级包可能是 0664；service.sh 会直接调用 --status，先补执行位。
[ -f "$BIN" ] && [ ! -x "$BIN" ] && chmod 755 "$BIN" 2>/dev/null

until [ "$(getprop sys.boot_completed)" = "1" ]; do
  sleep 2
done
sleep 5

fail=0
last_cloud_check=0
# v1.0.6 云端自动更新 (每小时检查一次, 后台跑, 不阻塞看护循环):
# 触发条件 (任一): CLOUD_AUTO=1 且 blocklist 有效规则 <100 (空占位,
# 首次安装还没拉到规则, 尽快补拉一次); 或距上次成功更新超过
# CLOUD_INTERVAL_HOURS 小时。更新失败不重试刷屏, 不影响拦截。
cloud_check() {
  # §10：先探锁，别起第二个更新。update-rules 本身要跑 20-60 秒，
  # 这期间每小时检查到点又起一个，第二个拿不到锁就 early_fail，
  # 会把第一个正在写的状态覆盖成「失败」并清掉 last_success。
  # 锁里有活着的持有者时本轮直接跳过；锁里没 pid 或 pid 已死时，
  # 交给 update-rules 自己判死锁。
  lockdir="$DATA/.cloud_update.lock"
  if [ -d "$lockdir" ]; then
    hpid=$(cut -d' ' -f1 < "$lockdir/holder" 2>/dev/null)
    case "$hpid" in
      ''|*[!0-9]*) : ;;
      *) kill -0 "$hpid" 2>/dev/null && return 0 ;;
    esac
  fi
  [ "$(grep '^CLOUD_AUTO=' "$DATA/config" 2>/dev/null | head -1 | cut -d= -f2)" = "0" ] && return 0
  [ "$(grep '^CLOUD_RULES=' "$DATA/config" 2>/dev/null | head -1 | cut -d= -f2)" = "0" ] && return 0
  rules_n=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/blocklist.txt" 2>/dev/null | wc -l | tr -d ' ')
  [ -z "$rules_n" ] && rules_n=0
  if [ "$rules_n" -lt 100 ]; then
    sh "$MODDIR/adblock.sh" update-rules >/dev/null 2>&1 &
    return 0
  fi
  interval=$(grep '^CLOUD_INTERVAL_HOURS=' "$DATA/config" 2>/dev/null | head -1 | cut -d= -f2)
  case "$interval" in ''|*[!0-9]*) interval=24 ;; esac
  last_ts=$(grep '^last_update_ts=' "$DATA/cloud_status.txt" 2>/dev/null | head -1 | cut -d= -f2)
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
# 看护循环是轮询式的, 绝不在 wait 上卡住: 旧版在拉起守护进程后
# wait "$dpid" 一直等到守护进程退出, 循环根本走不到后面的
# cloud_check, 所以重启后自动更新一直等不到守护进程死的那一天。
# 现在只轮询 --status, 死了再重拉, 每小时的云端检查每次循环都跑得到。
was_running=0
while true; do
  if grep -q '^ENABLED=1' "$DATA/config" 2>/dev/null; then
    # ensure 先校验 pidfile 版本与 /proc/<pid>/exe，旧进程会被强停。
    if sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1; then
      fail=0
      was_running=1
    else
      if [ "$was_running" = "1" ]; then
        fail=$((fail + 1))
        was_running=0
      fi
      # daemon.log 由守护进程自己写(受 LOGGING 开关与轮转管辖), 这里不再重定向
      sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1
      sleep 5
      if sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1; then
        fail=0
        was_running=1
      else
        fail=$((fail + 1))
        was_running=0
      fi
    fi
  else
    was_running=0
    # 关状态收敛：config 已是 ENABLED=0 却还有守护在跑（面板关开关时
    # --stop 超时、或守护被别的路径拉起来过），看护负责停掉它。停的
    # 逻辑不另写一份：直接调 adblock.sh 的 stop（内含等退、强杀兜底
    # 与 shell 清链校验），避免两套实现漂移。守护自身也会在约 2 秒
    # 的维护周期里感知 ENABLED=0 自退，这里是第二重保险。
    if "$BIN" --status 2>/dev/null | grep -q '^running'; then
      sh "$MODDIR/adblock.sh" stop >/dev/null 2>&1
    fi
  fi
  s=5
  [ "$fail" -ge 2 ] && s=15
  [ "$fail" -ge 4 ] && s=30
  [ "$fail" -ge 6 ] && s=60
  now_s=$(date '+%s' 2>/dev/null)
  if [ -n "$now_s" ] && [ $((now_s - last_cloud_check)) -ge 3600 ]; then
    last_cloud_check=$now_s
    cloud_check
  fi
  sleep "$s"
done
