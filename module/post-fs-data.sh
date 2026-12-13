#!/system/bin/sh
# 开机早期装链（v1.2.13）：service.sh 要等 boot_completed + 5s，之前
# 开机自启 App 的 DNS/SNI 全裸奔，广告 SDK 在启动阶段就把素材拉完了。
# post-fs-data 阶段 /data 已挂载、netfilter 可用，守护自己开队列并装链。
# 失败不阻塞开机：service.sh 仍会在 boot_completed 后拉起并自愈。
# fix54r2: 运行时 DATA 统一 /data/adb/nora_adblock（守护写死处），
# 模块目录只放代码+data/种子；允许 env NORA_DATA_DIR 覆盖（沙箱测试）。
# fix54r2: MODDIR 相对路径兜底（$0 无斜杠/相对路径时解析成绝对路径，
# 解析不到回落标准模块目录），避免在别的 cwd 下拼出错误路径。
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
export NORA_DATA_DIR="$DATA" NORA_ADBLOCK_DIR="$DATA" NORA_LIST_DIR="$DATA"

# fix54r2: 精确读 config 键（取末行、剥 CR/空白）。旧 grep '^ENABLED=1'
# 会把 ENABLED=10、重复键里靠前的一行也认成开。
nora_cfg() {
  [ -f "$DATA/config" ] || return 0
  awk -F= -v k="$1" '$1==k{v=substr($0,length(k)+2)} END{gsub(/[ \t\r]/,"",v); print v}' \
    "$DATA/config" 2>/dev/null
}
# r37: ENABLED 统一精确判定：缺键/空=默认开，只有恰好 "1" 才开。
nora_enabled() { _ne_v=$(nora_cfg ENABLED); [ -z "$_ne_v" ] || [ "$_ne_v" = "1" ]; }

# fix54r2: 迁移必须在起 service/守护之前完成（旧运行时文件从模块目录
# 搬到 DATA，守护一启动读的就是 DATA）。返回值要处理：失败不阻塞开机
# （DATA 里已有的数据照常能用），但记进 migrate.log 供面板/排障看，
# 下次开机或重装时 migrate 会幂等重试；源文件从不删除，不会越搬越少。
mkdir -p "$DATA" 2>/dev/null
# 1.5.1-r2: 同 service.sh，清 modules_update 毒目录（无 module.prop
# 的残留），防管理器下次开机把正式模块换成空壳。
case "$MODDIR" in
  */modules/*)
    _pfd_upd=$(printf '%s' "$MODDIR" | sed 's|/modules/|/modules_update/|')
    if [ -d "$_pfd_upd" ] && [ ! -f "$_pfd_upd/module.prop" ]; then
      rm -rf "$_pfd_upd" 2>/dev/null
    fi
    ;;
esac
if [ -f "$MODDIR/migrate.sh" ]; then
  ( . "$MODDIR/migrate.sh"; nora_migrate_data )
  _mig_rc=$?
  if [ "$_mig_rc" -ne 0 ]; then
    printf '%s post-fs-data: migrate rc=%s (continuing boot, will retry next boot)\n' \
      "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$_mig_rc" >> "$DATA/migrate.log" 2>/dev/null
  fi
fi

# fix54r2: 看护单例判重改查 service 锁（DATA/.service.lock 的 owner pid
# 存活 + cmdline 精确含本模块 service.sh 路径）。旧 ps|grep '[s]ervice\.sh'
# 会误认其他模块的 service.sh（本模块看护就不起了），也会漏认。
# 就算这里判错多起了一个，service.sh 自己的单例锁也会让后到者退出。
_nora_service_running() {
  [ -f "$DATA/.service.lock/owner" ] || return 1
  _sr_pid=$(cut -d' ' -f1 < "$DATA/.service.lock/owner" 2>/dev/null)
  case "$_sr_pid" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$_sr_pid" 2>/dev/null || return 1
  _sr_cmd=$(tr '\0' ' ' < "/proc/$_sr_pid/cmdline" 2>/dev/null)
  case "$_sr_cmd" in
    *"$MODDIR/service.sh"*) return 0 ;;
    *"/nora_adblock/service.sh"*) return 0 ;;
  esac
  return 1
}
if [ -f "$MODDIR/service.sh" ] && ! _nora_service_running; then
  ( setsid sh "$MODDIR/service.sh" >/dev/null 2>&1 & ) 2>/dev/null \
    || ( nohup sh "$MODDIR/service.sh" >/dev/null 2>&1 & )
fi

# r37: ENABLED 精确判定（缺键默认开、显式非 1 关）才早期拉守护。
nora_enabled || exit 0
# 不只看 pid 活不活，还要看它是不是当前二进制；旧进程会被 ensure 换掉。
sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1 &

# fix54r2: 开机补 IP 层/853 链，但按档位与开关精确判定，且不再用
# restart 与 ensure 竞态（旧版 sleep 后 restart 会把刚 ensure 起的守护
# 再重启一遍，两边抢 pidfile/链）：统一改 ensure 收敛，ensure 内部
# 已含版本校验与链自愈。853 检查读 $DATA/config（旧版读 $MODDIR/config，
# 那是模块目录里的残留/不存在，恒判不出 DOT 已开）。
# IP 层刷新只在 IPBLK_MODE=2（解析 Initial+IP 拦截）时调；
# 档位 1 的 443 拒绝由守护/service 的 iprev-guard 负责，0 不碰 443。
(
  sleep 12
  nora_enabled || exit 0
  # r50: 档位派生与 adblock 同口径（IPBLK_MODE 缺失退 QUIC_MODE）；
  # 不再拿 NORA_AD_IP 链名判在不在（nft 后端无此链、自定义链名也不
  # 叫这个名，旧判据在 nft 机每开机白跑全量 refresh、自定义链机漏补）。
  # iprev-ensure 自带 sync 早退，健康时秒退，清单空才真刷新。
  _pf_mode=$(nora_cfg IPBLK_MODE)
  case "$_pf_mode" in 0|1|2) ;; *) _pf_mode=$(nora_cfg QUIC_MODE) ;; esac
  if [ "$_pf_mode" = "2" ]; then
    setsid sh "$MODDIR/adblock.sh" iprev-ensure >/dev/null 2>&1
  fi
  if [ "$(nora_cfg DOT_FILTER)" = "1" ]; then
    if ! iptables -w 5 -t mangle -S NORA_ADBLOCK 2>/dev/null | grep -q -- '--dport 853'; then
      sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1
    fi
  fi
) &
exit 0
