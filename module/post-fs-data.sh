#!/system/bin/sh
exec </dev/null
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

# r66: 捕获 KernelSU 官方 runtime mode (ksud 由 supercall late-load
# 标志设置 env), 按 boot_id 落盘供无 env 上下文 (面板) 读取。
[ "${KSU_LATE_LOAD:-}" = "1" ] && KSU_RUNTIME_MODE=late-load
case "${KSU_RUNTIME_MODE:-}" in built-in|lkm|late-load)
  _kr_bid=""; [ -f /proc/sys/kernel/random/boot_id ] && IFS= read -r _kr_bid < /proc/sys/kernel/random/boot_id 2>/dev/null
  [ -n "$_kr_bid" ] && mkdir -p "$DATA" 2>/dev/null && printf 'boot_id=%s\nmode=%s\n' "$_kr_bid" "$KSU_RUNTIME_MODE" > "$DATA/.ksu_runtime" 2>/dev/null
  ;;
esac
[ "${KSU_LATE_LOAD:-}" = "1" ] && KSU_RUNTIME_MODE=late-load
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
      "$_nd_b" --detach -- "$@" </dev/null >/dev/null 2>&1 &
      return 0
    fi
  done
  ( exec </dev/null >/dev/null 2>&1; nora_close_fds
    if command -v setsid >/dev/null 2>&1; then setsid "$@" &
    elif command -v nohup >/dev/null 2>&1; then nohup "$@" &
    else "$@" & fi
  )
}

# r57: KSU 正常卸载: remove 在时只退出不拉守护, 不自卸载不删目录,
# 重启时管理器跑 uninstall.sh 并删模块目录。
case "$MODDIR" in
  */modules_update/*) ;;
  *)
    if [ -f "$MODDIR/remove" ] || [ -f /data/adb/modules/nora_adblock/remove ]; then
      exit 0
    fi
    ;;
esac
export NORA_DATA_DIR="$DATA" NORA_ADBLOCK_DIR="$DATA" NORA_LIST_DIR="$DATA"
# r63: 开机/软重启阶段不存在与 customize 并发，维护标志是上一轮
# 安装残留，清掉防守护被压 180 秒（越狱装完立刻软重启必中）。
rm -f "$DATA/.maintain-stop" /data/adb/modules/nora_adblock/data/.maintain-stop /data/adb/modules_update/nora_adblock/data/.maintain-stop 2>/dev/null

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
# r65: 开机阶段标记 (boot_id+uptime), root 模式识别用: 冷开机
# post-fs-data 时 uptime 小 = 持久 root 随开机加载; 越狱软重启
# 时 uptime 已大。只在正式模块目录写, staging 不写。
case "$MODDIR" in
  */modules_update/*) ;;
  *)
    _bs_up=0; read -r _bs_up _bs_d < /proc/uptime 2>/dev/null; _bs_up=${_bs_up%%.*}
    _bs_bid=""; [ -f /proc/sys/kernel/random/boot_id ] && IFS= read -r _bs_bid < /proc/sys/kernel/random/boot_id 2>/dev/null
    case "$_bs_up" in ''|*[!0-9]*) _bs_up=0 ;; esac
    [ -n "$_bs_bid" ] && printf 'boot_id=%s\nuptime=%s\n' "$_bs_bid" "$_bs_up" > "$DATA/.boot_stage" 2>/dev/null
    ;;
esac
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
  # r69: 迁移有界 20 秒。post-fs-data 同步等迁移，迁移卡住
  # （IO/锁）就拖住整个开机阶段；超时杀进程组照常开机，
  # migrate 幂等，下次开机/重装重试，源文件从不删除不丢数据。
  if [ -x "$MODDIR/nora-adblockd" ]; then
    "$MODDIR/nora-adblockd" --detach -- sh -c '. "$1/migrate.sh"; nora_migrate_data' _ "$MODDIR" </dev/null >/dev/null 2>&1 &
  elif command -v setsid >/dev/null 2>&1; then
    setsid sh -c '. "$1/migrate.sh"; nora_migrate_data' _ "$MODDIR" </dev/null >/dev/null 2>&1 &
  else
    sh -c '. "$1/migrate.sh"; nora_migrate_data' _ "$MODDIR" </dev/null >/dev/null 2>&1 &
  fi
  _mig_pid=$!
  _mig_w=0
  while kill -0 "$_mig_pid" 2>/dev/null && [ "$_mig_w" -lt 100 ]; do
    sleep 0.2; _mig_w=$((_mig_w + 1))
  done
  if kill -0 "$_mig_pid" 2>/dev/null; then
    kill -TERM "-$_mig_pid" 2>/dev/null; sleep 1; kill -KILL "-$_mig_pid" 2>/dev/null
    _mig_rc=124
  else
    wait "$_mig_pid" 2>/dev/null; _mig_rc=$?
  fi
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
# r69: 开机清上次开机的面板/status 缓存与死锁（只正式目录）。
# 缓存里 running=1 是上次开机的，panel.sh 靠负年龄识别要绕一圈；
# 直接清掉，service 预热在开机后几十秒内重建，进面板命中新值。
# 锁只清 holder 已死/非法的：restart 锁 stale 阈值 900 秒，
# 上次开机残留会让开机后 15 分钟内 restart 误报 busy。
case "$MODDIR" in
  */modules_update/*) ;;
  *)
    rm -f "$DATA/.panel_core.cache" "$DATA/.panel_core.cache.ts" \
      "$DATA/.panel_tools.cache" "$DATA/.panel_tools.cache.ts" \
      "$DATA/.panel_core.last" "$DATA/.panel_core.last.ts" \
      "$DATA/.panel_tools.last" "$DATA/.panel_tools.last.ts" \
      "$DATA/.status_slow.env" "$DATA/.ipblk_status.cache" \
      "$DATA/.ipblk_status.cache.ts" 2>/dev/null
    rm -rf "$DATA/.panel_core.lock" "$DATA/.panel_tools.lock" \
      "$DATA/.status_slow.lock" "$DATA/.ipblk_status.lock" 2>/dev/null
    for _lk_spec in ".restart.lock:pid" "config.lock:holder" ".cloud_update.lock:holder"; do
      _lk_dir="$DATA/${_lk_spec%%:*}"; _lk_file="${_lk_spec##*:}"
      [ -d "$_lk_dir" ] || continue
      _lk_pid=""; [ -f "$_lk_dir/$_lk_file" ] && read -r _lk_pid _lk_d < "$_lk_dir/$_lk_file" 2>/dev/null
      case "$_lk_pid" in
        ''|*[!0-9]*) rm -rf "$_lk_dir" 2>/dev/null ;;
        *) kill -0 "$_lk_pid" 2>/dev/null || rm -rf "$_lk_dir" 2>/dev/null ;;
      esac
    done
    ;;
esac
if [ -f "$MODDIR/service.sh" ] && ! _nora_service_running; then
  nora_detach sh "$MODDIR/service.sh"
fi

# r37: ENABLED 精确判定（缺键默认开、显式非 1 关）才早期拉守护。
nora_enabled || exit 0
# r69: 不再在这里另起一路 ensure。旧版 post-fs-data ensure 与
# service ensure 并发进 start_daemon（adblock ensure 无单飞锁）：
# 两边同时判无守护、轮转 daemon.log、detach 两个 daemon-run，
# 第二个守护被 flock 拒、第一个又被对方 stop_stale 逻辑误伤，
# r68 开机诊断守护没起来+ensure 挂 3-4 分钟就是这个竞态叠
# xtables 锁竞争。service 现在开机先异步 ensure 再等
# boot_completed，早期拦截不迟到且只有一路。service.sh 缺失
# （包损坏）才在这里兜底 ensure。
if [ ! -f "$MODDIR/service.sh" ]; then
  nora_detach sh "$MODDIR/adblock.sh" ensure
fi

# fix54r2: 开机补 IP 层/853 链，但按档位与开关精确判定，且不再用
# restart 与 ensure 竞态（旧版 sleep 后 restart 会把刚 ensure 起的守护
# 再重启一遍，两边抢 pidfile/链）：统一改 ensure 收敛，ensure 内部
# 已含版本校验与链自愈。853 检查读 $DATA/config（旧版读 $MODDIR/config，
# 那是模块目录里的残留/不存在，恒判不出 DOT 已开）。
# IP 层刷新只在 IPBLK_MODE=2（解析 Initial+IP 拦截）时调；
# 档位 1 的 443 拒绝由守护/service 的 iprev-guard 负责，0 不碰 443。
# r69: 延时补链走 --detach 独立 session（旧版子 shell 后台，
# mksh 关不掉 fd>=10，继承的开机管道 fd 一直占着）。
nora_detach sh -c '
  sleep 12
  DATA=$1; MODDIR=$2
  export NORA_DATA_DIR="$DATA" NORA_ADBLOCK_DIR="$DATA" NORA_LIST_DIR="$DATA"
  _pf_en=""
  if [ -f "$DATA/config" ]; then
    while IFS="=" read -r _k _v || [ -n "$_k" ]; do
      [ "$_k" = "ENABLED" ] && _pf_en=${_v%%[!0-9]*}
    done < "$DATA/config" 2>/dev/null
  fi
  case "$_pf_en" in ""|1) ;; *) exit 0 ;; esac
  _pf_mode=""; _pf_quic=""; _pf_dot=""
  if [ -f "$DATA/config" ]; then
    while IFS="=" read -r _k _v || [ -n "$_k" ]; do
      case "$_k" in
        IPBLK_MODE) _pf_mode=${_v%%[!0-9]*} ;;
        QUIC_MODE) _pf_quic=${_v%%[!0-9]*} ;;
        DOT_FILTER) _pf_dot=${_v%%[!0-9]*} ;;
      esac
    done < "$DATA/config" 2>/dev/null
  fi
  case "$_pf_mode" in 0|1|2) ;; *) _pf_mode=$_pf_quic ;; esac
  if [ "$_pf_mode" = "2" ]; then
    sh "$MODDIR/adblock.sh" iprev-ensure >/dev/null 2>&1
  fi
  if [ "$_pf_dot" = "1" ]; then
    if ! iptables -w 5 -t mangle -S NORA_ADBLOCK 2>/dev/null | grep -q -- "--dport 853"; then
      sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1
    fi
  fi
' _ "$DATA" "$MODDIR"
exit 0
