#!/system/bin/sh
# nora-adblockd WebUI 后端： sh adblock.sh <命令> [参数]
# 命令: status | recent | log | allow <域名> | get-userwhite | get-userblock
#       save-userwhite <base64> | save-userblock <base64>
#       list-begin <white|block|doh> | list-chunk <white|block|doh> <base64块> | list-commit <white|block|doh>
#       set <ENABLED|DNS_FILTER|SNI_FILTER|QUIC_FILTER|LOGGING|CLOUD_RULES|CLOUD_AUTO|THEME_MODE|MONET|LIQUID_GLASS|BLUR|PANEL_BG|PANEL_BG_OPACITY|DOT_FILTER|DOH_FILTER|DOH_WATCH|SNI_REASM|QUIC_MODE|QUIC_EXEMPT_PACKAGES|CLOUD_INTERVAL_HOURS|BLOCK_OBSERVE|BLOCK_OBSERVE_KEEP|BLOCK_OBSERVE_UID|TEMP_ALLOW_MIN|APPEAL_ENABLE|CONN_LOG|CONN_LOG_KEEP|CONN_LOG_MAX> <值> | start | stop
#       restart | force-restart | ensure | force-stop | daemon-state | dot-source | self-check | diag-export
#       dot-precheck | doh-check | doh-watch
#       get-sources | save-sources <base64> | update-rules | sources-status | clear-cloud
#       rules-verify | update-check | panel-data <core|tools|all|分段名>
#       get-observe [小时] | temp-allow <域名> [分钟] | appeal <域名> | appeals | conn-log [条数]
# 云端规则 (v1.0.7): update-rules 按 rule_sources.txt 拉 https 源, 解析后合并去重
# 写 blocklist.txt / whitelist.txt (内置快照已移除, 仓库里只有空占位)。
# 自建源主路走 jsDelivr, 失败时按顺序试国内镜像 (quantil/fastly)、
# Cloudflare 中转、备路 raw; 更新前先探本机代理, 代理可用时下载走代理。
# 计数数据源: $DATA/blocked_stats (与日志开关无关); daemon.log/blocked.log 受 LOGGING 管辖
# fix54r2: MODDIR 由 $0 推导；无斜杠调用（PATH 里直接跑 adblock.sh）时
# ${0%/*} 会得到文件名本身，改用 pwd 兜底。NORA_MODDIR 仅供沙箱测试覆盖。
if [ -n "${NORA_MODDIR:-}" ]; then
  MODDIR=$NORA_MODDIR
else
  case "$0" in
    */*) MODDIR=${0%/*}; [ -n "$MODDIR" ] || MODDIR=/ ;;
    *) MODDIR=$(pwd) ;;
  esac
fi
case "$MODDIR" in /*) ;; *) MODDIR=$(pwd)/$MODDIR ;; esac
MODDIR=${MODDIR%/}; [ -n "$MODDIR" ] || MODDIR=/
# 1.5.1-r3: KernelSU service 上下文 PATH 极简，curl/wget 在
# /data/adb/ksu/bin（或 magisk 目录）里找不到，真机实测云端下载
# 16 次全报「没有 curl/wget」。统一补 PATH；仍找不到时 fetch_url
# 回落守护内置 fetch 子命令，不再依赖系统下载器。
case ":$PATH:" in
  *:/data/adb/ksu/bin:*) ;;
  *) PATH="/data/adb/ksu/bin:/data/adb/magisk:/system/bin:/system/xbin:$PATH"; export PATH ;;
esac
# 1.4.2：daemon 的 starting 行原来落 UTC（Go time.Local 没有 TZ），
# migrate 行是 shell 本地时间，同一时刻差 8 小时。这里统一导出本地时区。
TZ=$(getprop persist.sys.timezone 2>/dev/null)
case "$TZ" in ''|*[!A-Za-z0-9/_+-]*) TZ=Asia/Shanghai ;; esac
# fix54r5: toybox/busybox date 在 KSU exec 环境里解析不了 Asia/Shanghai
# 这类 zone 名（tzdata 路径不可达），TZ 设了也按 UTC 输出（真机 16:37
# 显示 08:37）。已知时区直接换 POSIX 偏移串（符号与 UTC 偏移相反），
# date 不查 tzdata 也能算对；未知 zone 名保留原样。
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
# fix54r2: 运行时 DATA 统一 /data/adb/nora_adblock（守护二进制写死处），
# 模块目录只放代码 + data/ 种子。旧版 DATA=模块目录、靠软链与守护目录
# 打通，mv 覆盖软链即断链、两边各写一份（审查 P1-7）。NORA_DATA_DIR
# 仅供沙箱测试覆盖，默认不变。
DATA="${NORA_DATA_DIR:-$MODDIR/data}"
export NORA_DATA_DIR="$DATA" NORA_ADBLOCK_DIR="$DATA"
# r29: 云端黑/白名单（含通配）存模块目录 data/，卸载随模块删；
# 其余运行时状态仍在 DATA。NORA_LIST_DIR 仅供沙箱测试覆盖。
LISTDIR="${NORA_LIST_DIR:-$MODDIR/data}"
export NORA_LIST_DIR="$LISTDIR"

_CR=$(printf '\r')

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

# 1.4.2-fix54：KSU 面板/exec 环境里 TZ 常为空，date 就输出 UTC，于是「最近刷新」
# 比手机时间慢 8 小时（03:59 显示成 19:59，被当成「五小时没跑」）。这里补一次。
if [ -z "$TZ" ]; then
  _tz=$(getprop persist.sys.timezone 2>/dev/null)
  if [ -n "$_tz" ]; then TZ=$_tz; export TZ; fi
fi
BIN="$MODDIR/nora-adblockd"
# 1.4.2-fix26：IP 层（存在才 source，缺文件时主脚本照常跑）
# 1.5.1-r2 读取优化：ipblk.sh 164KB，每次 exec 都解析。面板高频只读
# 命令（日志/进度/名单/工具页取数）用不到 IP 层，跳过 source；其余
# 命令照常加载。跳过名单外的命令行为不变。
_nora_need_ipblk=1
case "$1" in
  panel-log|panel-timing|panel-probe|panel-log-tail|update-rules-state|\
  sources-progress|probe-sources-poll|probe-sources|get-*|save-*|\
  recent|top|log|conn-log|appeals|doh-watch|sources-status|dot-source)
    _nora_need_ipblk=0 ;;
  panel-data)
    case "${2:-core}" in tools|settings) _nora_need_ipblk=0 ;; esac ;;
esac
[ "$_nora_need_ipblk" = "1" ] && [ -f "$MODDIR/ipblk.sh" ] && . "$MODDIR/ipblk.sh"
# fix54r2: 删 nora_datadir_heal 建链逻辑（审查 P1-7）。改为一次性迁移：
# 模块目录里有实体运行时文件而 DATA 没有时搬过去；不覆盖 DATA 已有文件，
# 不删模块目录里没搬走的文件（代码/data 种子不在清单内，永不搬）。
# 迁移标记落 DATA/.datadir_migrated，之后每次进来只 stat 标记、零开销；
# DATA 被整体清掉时标记一起没了，下次会重新迁移，符合预期。
nora_datadir_migrate_once() {
  [ "$MODDIR" = "$DATA" ] && return 0
  mkdir -p "$DATA" 2>/dev/null || return 0
  [ -e "$DATA/.datadir_migrated" ] && return 0
  _mg_n=0
  for _mg_f in config rule_sources.txt \
               safety_whitelist.txt user_blocklist.txt user_whitelist.txt \
               doh_hosts.txt doh_nets.txt doh_state.txt doh.cache \
               counts.env run.state rules.env rules.meta rules_sync.state \
               rules_verify.txt blocked_stats blocked.log block_observe.tsv \
               boxproxy.state daemon.pid daemon.log daemon.log.1 daemon.log.2 \
               daemon.log.3 daemon.stderr restart.result restart.note \
               cloud_status.txt cloud_progress.txt update-rules.log \
               update-rules.done src_probe.txt src_probe.done \
               ipcache.tsv ipblk.net ipblock.state ipblk.refresh.log \
               ipblk.log panel.log panel_perf.log temp_allow.tsv \
               appeals.log conn.log doh_watch.log .binver; do
    _mg_src="$MODDIR/$_mg_f"
    _mg_dst="$DATA/$_mg_f"
    # fix54r2: DATA 侧若是旧 heal 留下的软链，先实体化（内容拷贝后
    # 断链），否则守护继续写穿到模块目录、双份分裂还在。断链直接删，
    # 下面再按缺失处理从模块目录搬。
    if [ -L "$_mg_dst" ]; then
      if [ -f "$_mg_dst" ] && cp -p "$_mg_dst" "$_mg_dst.tmp.$$" 2>/dev/null; then
        mv "$_mg_dst.tmp.$$" "$_mg_dst" 2>/dev/null && _mg_n=$((_mg_n + 1))
        rm -f "$_mg_dst.tmp.$$" 2>/dev/null
      else
        rm -f "$_mg_dst" "$_mg_dst.tmp.$$" 2>/dev/null
      fi
    fi
    # 只搬实体文件：软链是旧 heal 的残留，搬过去只会把断链带进 DATA。
    [ -f "$_mg_src" ] && [ ! -L "$_mg_src" ] || continue
    # DATA 已有（实体或软链）一律不覆盖；未搬的源文件原样留着。
    [ -e "$_mg_dst" ] || [ -L "$_mg_dst" ] && continue
    # ln 硬链是「目标不存在才成功」的原子操作，同文件系统下不会覆盖
    # 竞态中刚被别人写出的 DATA 文件；成功后再删源文件完成「搬」。
    if ln "$_mg_src" "$_mg_dst" 2>/dev/null; then
      rm -f "$_mg_src" 2>/dev/null
      _mg_n=$((_mg_n + 1))
    elif cp -p "$_mg_src" "$_mg_dst.tmp.$$" 2>/dev/null && [ ! -e "$_mg_dst" ]; then
      if mv "$_mg_dst.tmp.$$" "$_mg_dst" 2>/dev/null; then
        rm -f "$_mg_src" 2>/dev/null
        _mg_n=$((_mg_n + 1))
      else
        rm -f "$_mg_dst.tmp.$$" 2>/dev/null
      fi
    else
      rm -f "$_mg_dst.tmp.$$" 2>/dev/null
    fi
  done
  printf 'migrated=%s at=%s from=%s\n' "$_mg_n" "$(nora_now)" "$MODDIR" \
    > "$DATA/.datadir_migrated" 2>/dev/null
  return 0
}
nora_datadir_migrate_once
mkdir -p "$DATA" 2>/dev/null

# fix54r2: 锁 token（审查 P1-15）。token=pid-时间-随机，解锁/清锁前
# 校验 holder 里的 token 仍是自己的，防止删掉别人刚拿到的锁。
nora_rand_token() {
  _rt_r=$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
  case "$_rt_r" in ''|*[!0-9a-f]*) _rt_r=$(date '+%s%N' 2>/dev/null | tr -d ' \n') ;; esac
  printf '%s-%s-%s' "$$" "$(date '+%s' 2>/dev/null)" "${_rt_r:-0}"
}
# fix54r2: ipblk.sh 被 source，缺文件/旧版缺函数时调用方不能吃 rc127
# （审查 P2）。统一走守卫：函数不存在就当无事发生（status 另有提示）。
nora_ipblk_call() { # $1=函数名，其余为参数
  _ic_f=$1; shift
  if command -v "$_ic_f" >/dev/null 2>&1; then
    "$_ic_f" "$@"
  else
    return 0
  fi
}
nora_ipblk_status() {
  if command -v ipblk_status >/dev/null 2>&1; then
    ipblk_status
  else
    # fix54r2: ipblk.sh 缺失时 status 给明确键，不报 rc127 也不假装正常。
    echo "ipblk_missing=1"
    echo "ipblk_mode=$(nora_ipblk_mode)"
  fi
}
# fix54r2: 档位单一事实来源 IPBLK_MODE（审查 P1-8）：
#   0=关        -> QUIC_MODE=0, QUIC_FILTER=0, IPBLOCK_ENABLE=0
#   1=拒绝      -> QUIC_MODE=1, QUIC_FILTER=1, IPBLOCK_ENABLE=0
#   2=解析Initial+IP拦截 -> QUIC_MODE=2, QUIC_FILTER=1, IPBLOCK_ENABLE=1
# QUIC_MODE/QUIC_FILTER/IPBLOCK_ENABLE 只是派生键（守护/ipblk 侧读者用），
# 任何写路径都必须经 nora_mode_apply_config 同步四键，不许单独写派生键。
nora_ipblk_mode() {
  _nm=$(cfg_get_or IPBLK_MODE 1)
  case "$_nm" in 0|1|2) echo "$_nm" ;; *) echo 1 ;; esac
}
nora_mode_apply_config() { # $1=0|1|2；写 IPBLK_MODE 并同步派生键
  case "$1" in
    0) _ma_qm=0; _ma_qf=0; _ma_ie=0 ;;
    1) _ma_qm=1; _ma_qf=1; _ma_ie=0 ;;
    2) _ma_qm=2; _ma_qf=1; _ma_ie=1 ;;
    *) return 1 ;;
  esac
  cfg_set IPBLK_MODE "$1" || return 1
  cfg_set QUIC_MODE "$_ma_qm" || return 1
  cfg_set QUIC_FILTER "$_ma_qf" || return 1
  cfg_set IPBLOCK_ENABLE "$_ma_ie" || return 1
  return 0
}
# fix54r2: set 档位后触发 ipblk 收敛：mode2 后台 iprev-refresh 建表，
# mode<2 调 ipblk_off 清 IP 链，随后 ipblk_quic_guard 按新档位收敛 443。
# 总开关关着时只清不清装：guard 在 mode1/2 且守护没跑时会把 443 REJECT
# 装回来，与「关总开关」相悖，所以 ENABLED=0 时跳过 guard/refresh。
# fix54r10: IP 层重灌闭环。restart/force-restart/customize 的
# stop_daemon 会 ipblk_off 写 off 墓碑，旧逻辑重启后只触发全量
# iprev-refresh（建表器 240s 预算），apply 停在 off/applied=0 几分钟
# （真机 17:27:32 墓碑、17:29 仍 off）。清单还在就先 iprev-ensure
# 从现有清单秒级重灌（ensure 含 restore/缺清单才建表 + sync，sync
# 有单飞锁），到期刷新交给 service tick/worker，不再等建表。
nora_ipblk_reapply_bg() {
  [ "$(nora_ipblk_mode)" = "2" ] || return 0
  if command -v setsid >/dev/null 2>&1; then
    setsid sh -c 'sh "$1" iprev-ensure; echo "$(date "+%Y-%m-%d %H:%M:%S") ensure-all: iprev-ensure rc=$?" >> "$2"' _ "$MODDIR/adblock.sh" "$DATA/daemon.log" </dev/null >/dev/null 2>&1 &
  else
    ( sh "$MODDIR/adblock.sh" iprev-ensure >>"$DATA/daemon.log" 2>&1; echo "$(nora_now) ensure-all: iprev-ensure rc=$?" >> "$DATA/daemon.log" 2>/dev/null & )
  fi
  return 0
}
nora_mode_converge() { # $1=0|1|2
  if [ "$1" != "2" ] || ! nora_enabled; then
    nora_ipblk_call ipblk_off >/dev/null 2>&1
  fi
  nora_enabled || return 0
  if [ "$1" = "2" ]; then
    nora_ipblk_reapply_bg
  fi
  nora_ipblk_call ipblk_quic_guard >/dev/null 2>&1
  return 0
}
# fix54r2: 追加写文件前保证末尾有换行，否则新行会粘在旧行尾巴上
# （allow/appeal/clear-cloud 占位等，审查 P2）。
nora_ensure_trailing_newline() { # $1=文件
  [ -s "$1" ] || return 0
  _tn_last=$(tail -c 1 "$1" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
  [ "$_tn_last" = "0a" ] || printf '\n' >> "$1" 2>/dev/null
  return 0
}
# fix54r7: 小名单变更信号。allow/temp-allow/save-user*/list-commit
# 改完小名单后写 $DATA/reload.trigger，守护 fastTick（约 2 秒）消费
# 它并强制重读小名单（user 白/黑、安全、doh_hosts、temp_allow），
# 不等 15 秒 slowTick，也不重解析云端大名单。内容忽略。
nora_reload_trigger() {
  date '+%s' > "$DATA/reload.trigger" 2>/dev/null || : > "$DATA/reload.trigger" 2>/dev/null
  return 0
}
# fix54r2: 短临界区文件锁（allow/temp-allow/clear-cloud 等读-改-写，
# 审查 P1-15/P2）。holder="pid 时间 token"，解锁验 token；stale 只认
# holder 已死（短锁不设时间阈值，活着就等，最多等约 5 秒报错）。
# 用法: nora_file_lock_acquire <名字> 成功后 _NFL_TOKEN/_NFL_DIR 已设；
#       nora_file_lock_release 释放。同一进程只同时持一把短锁。
nora_file_lock_acquire() { # $1=锁名（[a-z0-9_]）
  _NFL_DIR="$DATA/.$1.lock"
  _NFL_TOKEN=$(nora_rand_token)
  _fl_i=0
  while ! mkdir "$_NFL_DIR" 2>/dev/null; do
    _fl_i=$((_fl_i + 1))
    [ "$_fl_i" -ge 50 ] && return 1
    _fl_h=$(cat "$_NFL_DIR/holder" 2>/dev/null </dev/null)
    _fl_pid=${_fl_h%% *}
    case "$_fl_pid" in
      ''|*[!0-9]*)
        if [ "$_fl_i" -ge 5 ]; then
          _fl_h2=$(cat "$_NFL_DIR/holder" 2>/dev/null </dev/null)
          if [ "$_fl_h2" = "$_fl_h" ]; then
            mv "$_NFL_DIR" "$_NFL_DIR.stale.$$" 2>/dev/null && rm -rf "$_NFL_DIR.stale.$$" 2>/dev/null
          fi
        fi
        ;;
      *)
        if ! kill -0 "$_fl_pid" 2>/dev/null; then
          _fl_h2=$(cat "$_NFL_DIR/holder" 2>/dev/null </dev/null)
          if [ "$_fl_h2" = "$_fl_h" ]; then
            mv "$_NFL_DIR" "$_NFL_DIR.stale.$$" 2>/dev/null && rm -rf "$_NFL_DIR.stale.$$" 2>/dev/null
          fi
        fi
        ;;
    esac
    sleep 0.1
  done
  printf '%s %s %s\n' "$$" "$(date '+%s' 2>/dev/null)" "$_NFL_TOKEN" > "$_NFL_DIR/holder" 2>/dev/null
  return 0
}
nora_file_lock_release() {
  [ -n "${_NFL_DIR:-}" ] || return 0
  _fl_h=$(cat "$_NFL_DIR/holder" 2>/dev/null </dev/null)
  case "$_fl_h" in
    *" ${_NFL_TOKEN:-__none__}") rm -rf "$_NFL_DIR" 2>/dev/null ;;
    *) : ;; # fix54r2: token 对不上说明锁已被接管，不删别人的锁。
  esac
  _NFL_DIR=""; _NFL_TOKEN=""
  return 0
}
nora_ensure_all() { # 1.4.2-fix54：装包后没任何一方拉起守护（service.sh 常不在 ps 里），
# 面板每打开一次就自愈一次：没跑就 start，名单缺失就拉云端。120s 节流防抖。
  # fix54r2: ENABLED=0 直接返回（审查 P0-1）：关了总开关再打开面板，
  # ensure_all 不许拉起守护、不许改配置。显式 start/set ENABLED 1 除外。
  nora_enabled || return 0
  nora_logs_gate
  _ea_st="$DATA/.ensure_all"
  _ea_last=$(cat "$_ea_st" 2>/dev/null </dev/null)
  case "$_ea_last" in ''|*[!0-9]*) _ea_last=0 ;; esac
  _ea_now=$(date +%s)
  [ $(( _ea_now - _ea_last )) -lt 120 ] && return 0
  printf '%s\n' "$_ea_now" > "$_ea_st" 2>/dev/null
  # fix54r2: 以前调 start 子命令，它先 cfg_set ENABLED 1——总开关关掉后
  # 打开面板就自动复活（审查 P0-1）。改调 start_daemon（自带 ENABLED 门）。
  is_running >/dev/null 2>&1 || start_daemon >/dev/null 2>&1
  nora_lists_ensure >/dev/null 2>&1
  # 1.4.2-fix54：装包后没有任何一方跑过解析建表，NORA_AD_IP 链根本不存在，
  # 面板就只能显示「0 条生效 / idle」。名单够长而链不在时自动拉起一轮解析。
  _ea_ip="$DATA/.ensure_iprev"
  _ea_il=$(cat "$_ea_ip" 2>/dev/null </dev/null)
  case "$_ea_il" in ''|*[!0-9]*) _ea_il=0 ;; esac
  _ea_bn2=$(wc -l < "$LISTDIR/blocklist.txt" 2>/dev/null | tr -d ' ')
  case "$_ea_bn2" in ''|*[!0-9]*) _ea_bn2=0 ;; esac
  # fix54r2: 只有档位 2（IP 拦截）才需要解析建表；mode!=2 不拉
  # iprev-refresh（审查 P1-8），免得关档位后链又被建回来。
  if [ "$(nora_ipblk_mode)" = "2" ] && [ "$_ea_bn2" -ge 1000 ] && [ $(( _ea_now - _ea_il )) -ge 120 ]; then
    # fix54r10: apply 是 off 墓碑（restart/customize 刚拆过）或链不在，
    # 都走 iprev-ensure 从现有清单重灌（秒级），不再只拉全量 refresh
    # 让 apply 停 off 几分钟。节流 600s→120s 与 ensure_all 同步。
    _ea_class=""; _ea_applied=0
    if [ -f "$DATA/ipblk.apply" ]; then
      while IFS='=' read -r _ea_k _ea_v; do
        case "$_ea_k" in
          state_class) _ea_class=$_ea_v ;;
          applied_total) _ea_applied=$_ea_v ;;
        esac
      done < "$DATA/ipblk.apply" 2>/dev/null
    fi
    case "$_ea_applied" in ''|*[!0-9]*) _ea_applied=0 ;; esac
    # r50: 不再拿 NORA_AD_IP 链存在与否判 IP 层在不在——nft 后端根本
    # 没有这条链、自定义 IPBLK_CHAIN4 也不叫这个名，旧判据让 nft 机
    # 每开一次面板就白跑一轮 ensure。改看 apply 状态（后端无关）。
    if [ "$_ea_class" = "off" ] || [ "$_ea_class" = "error" ] || [ "$_ea_applied" -le 0 ]; then
      printf '%s\n' "$_ea_now" > "$_ea_ip" 2>/dev/null
      echo "$(nora_now) ensure-all: IP 层未灌（state_class=${_ea_class:-none}），后台 ensure 重灌" >> "$DATA/daemon.log" 2>/dev/null
      nora_ipblk_reapply_bg
    fi
  fi
  return 0
}
nora_lists_ensure() {
  # r47: 四份云名单一起查（旧版只查 blocklist：whitelist/通配损坏
  # 或被冲成占位时没人恢复，白名单缺失=正常域名被误杀、通配缺失
  # =整族广告漏拦，都要等下轮定时更新才好）。恢复走 tmp+mv 原子
  # 落盘（旧版 cp 直写，守护热重载可能读到写一半的文件）并复验
  # 条数；本地备份救不回才触发云端更新（600s 节流，旧版节流戳在
  # 恢复尝试前就写，恢复失败也要等满 600s 才重试云端）。
  _le_need_cloud=0
  for _le_spec in "blocklist.txt 1000" "whitelist.txt 20" \
                  "block_wildcard.txt 5" "allow_wildcard.txt 5"; do
    set -- $_le_spec
    _le_f=$1; _le_min=$2; _le_path="$LISTDIR/$_le_f"
    _le_n=0
    [ -f "$_le_path" ] && _le_n=$(wc -l < "$_le_path" 2>/dev/null | tr -d ' ')
    case "$_le_n" in ''|*[!0-9]*) _le_n=0 ;; esac
    [ "$_le_n" -ge "$_le_min" ] && continue
    _le_fixed=0
    for _le_bk in "$_le_path.bak" "$_le_path.guard.bak"; do
      [ -f "$_le_bk" ] || continue
      _le_bn=$(wc -l < "$_le_bk" 2>/dev/null | tr -d ' ')
      case "$_le_bn" in ''|*[!0-9]*) _le_bn=0 ;; esac
      [ "$_le_bn" -ge "$_le_min" ] || continue
      if cp -f "$_le_bk" "$_le_path.restore.$$" 2>/dev/null \
         && mv -f "$_le_path.restore.$$" "$_le_path" 2>/dev/null; then
        _le_vn=$(wc -l < "$_le_path" 2>/dev/null | tr -d ' ')
        case "$_le_vn" in ''|*[!0-9]*) _le_vn=0 ;; esac
        if [ "$_le_vn" -ge "$_le_min" ]; then
          echo "$(nora_now) lists-ensure: $_le_f 已从 $_le_bk 恢复 $_le_vn 行" >> "$DATA/daemon.log" 2>/dev/null
          _le_fixed=1
          break
        fi
      fi
      rm -f "$_le_path.restore.$$" 2>/dev/null
    done
    [ "$_le_fixed" = "1" ] || _le_need_cloud=1
  done
  [ "$_le_need_cloud" = "1" ] || return 0
  _le_st="$DATA/.lists_ensure"
  _le_last=$(cat "$_le_st" 2>/dev/null </dev/null)
  case "$_le_last" in ''|*[!0-9]*) _le_last=0 ;; esac
  _le_now=$(date +%s)
  [ $(( _le_now - _le_last )) -lt 600 ] && return 1
  printf '%s\n' "$_le_now" > "$_le_st" 2>/dev/null
  echo "$(nora_now) lists-ensure: 云名单缺失/过短且本地备份救不回，自动补一次云端更新" >> "$DATA/daemon.log" 2>/dev/null
  sh "$MODDIR/adblock.sh" update-rules-bg >/dev/null 2>&1
  return 0
}
# 1.4.2-fix54：守护实际加载了多少条。面板的「拦截规则」只能信这个数——
# 磁盘 blocklist.txt 有 11.7 万行但守护 rules=0 的那一轮，磁盘数字就是谎报。
nora_loaded_rules() { # r37 P0: 日志轮转后 started 行在 .1/.2/.3，旧版只读
# daemon.log+stderr 报 0 误报自检 fail。证据优先级：
#   1) counts.env block= / blocked_stats rules=（守护重载/计数时写，
#      不随日志轮转消失；两份都在取 mtime 新的那份，防旧缓存盖新值）
#   2) 日志按时间序 .3→.2→.1→daemon.log→daemon.stderr 取最后匹配
#      （stderr 是本轮守护的，排最后；轮转份越小越新）。
  _rl_c=$(awk -F= '$1=="block"{v=$2} END{gsub(/[^0-9]/,"",v); print v+0}' "$DATA/counts.env" 2>/dev/null)
  # blocked_stats 是当日计数：date 不是今天的 rules= 是昨日残留，不采信
  _rl_b=$(awk -F= -v today="$(date '+%Y-%m-%d' 2>/dev/null)" '
    $1=="date"{d=$2} $1=="rules"{v=$2}
    END{ if (d != "" && today != "" && d != today) v=0; gsub(/[^0-9]/,"",v); print v+0 }' "$DATA/blocked_stats" 2>/dev/null)
  case "$_rl_c" in ''|*[!0-9]*) _rl_c=0 ;; esac
  case "$_rl_b" in ''|*[!0-9]*) _rl_b=0 ;; esac
  if [ "$_rl_c" -gt 0 ] && [ "$_rl_b" -gt 0 ]; then
    if [ "$DATA/blocked_stats" -nt "$DATA/counts.env" ]; then echo "$_rl_b"; else echo "$_rl_c"; fi
    return 0
  fi
  [ "$_rl_c" -gt 0 ] && { echo "$_rl_c"; return 0; }
  [ "$_rl_b" -gt 0 ] && { echo "$_rl_b"; return 0; }
  _rl=0
  for _f in "$DATA/daemon.log.3" "$DATA/daemon.log.2" "$DATA/daemon.log.1" \
            "$DATA/daemon.log" "$DATA/daemon.stderr"; do
    [ -f "$_f" ] || continue
    _v=$(grep -a -E 'started: version=|lists reloaded:' "$_f" 2>/dev/null \
         | sed -n 's/.*rules=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
    case "$_v" in ''|*[!0-9]*) ;; *) _rl="$_v" ;; esac
  done
  echo "$_rl"
}
nora_ip6_state() { if [ -x /system/bin/ip6tables ] || command -v ip6tables >/dev/null 2>&1; then echo ok; else echo missing; fi; }
nora_panel_build() { grep -a -m1 -o '1\.4\.2-fix[0-9]*' "$MODDIR/webroot/index.html" 2>/dev/null | head -1; }

# 1.3.6 P0：升级包/手工解压可能保留 0660 无执行位（1.3.5 包内脚本存
# 0660）；守护入口统一补一次。
ensure_bin_exec() {
  [ -f "$BIN" ] || return 1
  [ -x "$BIN" ] || chmod 755 "$BIN" 2>/dev/null
  [ -x "$BIN" ] || return 1
}

CFG="$DATA/config"
# 1.4.2-fix24：包内 data/config 是 57 键的完整默认表；$DATA/config 只有面板
# 写过的几键（真机 5 键）。读配置时模块目录优先、缺键用包内默认补全。
CFG_DEFAULT="$MODDIR/data/config"
SOURCES="$DATA/rule_sources.txt"
CLOUD_STATUS="$DATA/cloud_status.txt"

cfg_get() {
  # 1.4.2-fix24：先 $DATA/config，取不到再退包内 data/config 的默认值。
  # fix54r2: 重复键末行优先（与 sec_status 的 awk cfg[] 一致，旧版 head -1
  # 取首行、两处读出不同值）；剥行尾 \r（CRLF 配置）；空值语义：键存在
  # 但值为空 = 显式空值，直接返回空、不退默认表（cfg_get_or 才会把空
  # 当缺失用调用方默认值）。键不存在才退包内默认。
  # fix54r10: 内建 read 逐行找（config 约 60 行），零 fork。旧版
  # grep|tail 两 fork/次，status 一轮调几十次 cfg_get，真机 fork
  # 慢是 panel-data status 段 1.85s 的大头之一。
  _cg_found=0; _cg_raw=""
  for _cg_f in "$CFG" "$CFG_DEFAULT"; do
    [ -f "$_cg_f" ] || continue
    while IFS= read -r _cg_line || [ -n "$_cg_line" ]; do
      case "$_cg_line" in
        "$1="*) _cg_found=1; _cg_raw=${_cg_line#*=} ;;
      esac
    done < "$_cg_f" 2>/dev/null
    [ "$_cg_found" = "1" ] && break
  done
  _cg_raw=${_cg_raw%"$_CR"}
  printf '%s\n' "$_cg_raw"

}

# 1.4.2-fix24：把 $DATA/config（面板写过的键）与包内默认表合并，缺的键补全
# 并落盘（原文件备份成 config.cfg.bak）。合并结果行数不少于原文件才替换。
cfg_merge() {
  [ -f "$CFG_DEFAULT" ] || return 0
  # fix54r10: stamp 快路径——config 与默认表都没变（mtime+size）
  # 就跳过整轮 merge（panel-data 每 8s 调一次，旧版每轮锁+十余
  # fork+重写 config）。cfg_set 改 config 后 stamp 不符自动重跑。
  # r47: 签名带内容校验和。旧版只有 mtime(秒)+size：同秒同大小
  # 改档位（IPBLK_MODE=1->2 大小不变）会命中 stamp 跳过合并，
  # QUIC_MODE 等派生键不对齐，守护按旧档位跑=覆盖盲区。
  _cm_sig="$(stat -c '%Y-%s' "$CFG" 2>/dev/null)|$(cksum < "$CFG" 2>/dev/null)|$(cksum < "$CFG_DEFAULT" 2>/dev/null)"
  if [ -f "$DATA/.cfg_merge.stamp" ]; then
    _cm_old=""; IFS= read -r _cm_old < "$DATA/.cfg_merge.stamp" 2>/dev/null
    [ "$_cm_old" = "$_cm_sig" ] && return 0
  fi
  mkdir -p "$DATA" 2>/dev/null
  # fix54r2: cfg_merge 进 cfg_lock（审查 P1-15）：旧版无锁，与 cfg_set
  # 并发时 merge 的 mv 会盖掉刚写的开关。拿不到锁就跳过本轮合并
  # （panel-data 每打开都调，下次再补），不阻塞面板取数。
  cfg_lock || return 0
  # fix54r2: 记录合并前哪些安全键缺失。cfg_merge 补默认绝不许把
  # DOT_FILTER/DOH_FILTER 从 0 补成 1（绕过 precheck，审查 P0-2），
  # 也不许把缺失的 IPBLK_MODE 补成与 QUIC_MODE 不一致的值。
  _cm_had_dot=0; grep -q '^DOT_FILTER=' "$CFG" 2>/dev/null && _cm_had_dot=1
  _cm_had_doh=0; grep -q '^DOH_FILTER=' "$CFG" 2>/dev/null && _cm_had_doh=1
  _cm_had_mode=0; grep -q '^IPBLK_MODE=' "$CFG" 2>/dev/null && _cm_had_mode=1
  _cm_old_quic=$(grep '^QUIC_MODE=' "$CFG" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r')
  _cfg_merge_locked
  _cm_rc=$?
  if [ "$_cm_had_dot" = "0" ] && [ "$(cfg_get DOT_FILTER)" = "1" ]; then
    cfg_set DOT_FILTER 0 >/dev/null 2>&1
  fi
  if [ "$_cm_had_doh" = "0" ] && [ "$(cfg_get DOH_FILTER)" = "1" ]; then
    cfg_set DOH_FILTER 0 >/dev/null 2>&1
  fi
  # fix54r2: 合并补默认后按 IPBLK_MODE 单一来源校准派生键：默认表补进
  # 来的 QUIC_MODE 可能与用户 IPBLK_MODE 不一致（如 mode=2 缺 QUIC_MODE
  # 被补成 1）。只在不一致时写，日常零写盘。IPBLK_MODE 原本缺失时
  # 以原 QUIC_MODE 为准（都没有则默认 1）。
  if [ "$_cm_had_mode" = "0" ]; then
    case "$_cm_old_quic" in 0|1|2) _cm_mode=$_cm_old_quic ;; *) _cm_mode=1 ;; esac
  else
    _cm_mode=$(nora_ipblk_mode)
  fi
  case "$_cm_mode" in
    0) _cm_qm=0; _cm_qf=0; _cm_ie=0 ;;
    1) _cm_qm=1; _cm_qf=1; _cm_ie=0 ;;
    2) _cm_qm=2; _cm_qf=1; _cm_ie=1 ;;
  esac
  if [ "$(cfg_get IPBLK_MODE)" != "$_cm_mode" ] || [ "$(cfg_get QUIC_MODE)" != "$_cm_qm" ] \
     || [ "$(cfg_get QUIC_FILTER)" != "$_cm_qf" ] || [ "$(cfg_get IPBLOCK_ENABLE)" != "$_cm_ie" ]; then
    nora_mode_apply_config "$_cm_mode" >/dev/null 2>&1
  fi
  cfg_unlock
  # r47: 签名带内容校验和。旧版只有 mtime(秒)+size：同秒同大小
  # 改档位（IPBLK_MODE=1->2 大小不变）会命中 stamp 跳过合并，
  # QUIC_MODE 等派生键不对齐，守护按旧档位跑=覆盖盲区。
  _cm_sig="$(stat -c '%Y-%s' "$CFG" 2>/dev/null)|$(cksum < "$CFG" 2>/dev/null)|$(cksum < "$CFG_DEFAULT" 2>/dev/null)"
  printf '%s\n' "$_cm_sig" > "$DATA/.cfg_merge.stamp" 2>/dev/null
  return $_cm_rc
}
_cfg_merge_locked() {
  if [ ! -f "$CFG" ]; then
    cp -f "$CFG_DEFAULT" "$CFG" 2>/dev/null
    return 0
  fi
  _cm_tmp="$CFG.merge.$$"
  awk -v def="$CFG_DEFAULT" '
    {
      line = $0
      if (line ~ /^[A-Za-z_][A-Za-z0-9_]*=/) {
        k = substr(line, 1, index(line, "=") - 1)
        seen[k] = 1
        print line
        next
      }
      if (line ~ /^[[:space:]]*$/) next
      print line
    }
    END {
      while ((getline l < def) > 0) {
        if (l !~ /^[A-Za-z_][A-Za-z0-9_]*=/) continue
        k = substr(l, 1, index(l, "=") - 1)
        if (!(k in seen)) print l
      }
    }' "$CFG" > "$_cm_tmp" 2>/dev/null || { rm -f "$_cm_tmp" 2>/dev/null; return 0; }
  _cm_n=$(awk 'END { print NR + 0 }' "$_cm_tmp" 2>/dev/null)
  _cm_o=$(awk 'END { print NR + 0 }' "$CFG" 2>/dev/null)
  case "$_cm_n" in ''|*[!0-9]*) _cm_n=0 ;; esac
  case "$_cm_o" in ''|*[!0-9]*) _cm_o=0 ;; esac
  # fix54r10: 内容没变不 mv——旧版 panel-data 每轮（8s）重写 config，
  # mtime 一直变，守护热重载/计数缓存反复作废。
  if [ "$_cm_n" -gt 0 ] && [ "$_cm_n" -ge "$_cm_o" ] && ! cmp -s "$_cm_tmp" "$CFG" 2>/dev/null; then
    [ -f "$CFG.cfg.bak" ] || cp -f "$CFG" "$CFG.cfg.bak" 2>/dev/null
    mv -f "$_cm_tmp" "$CFG" 2>/dev/null
  else
    rm -f "$_cm_tmp" 2>/dev/null
  fi
}

# 缺键时的默认值必须与守护的 DefaultConfig 一致，否则面板显示与实际行为相反
cfg_get_or() { # $1=键 $2=默认值
  _cgv=$(cfg_get "$1")
  case "$_cgv" in '') echo "$2" ;; *) echo "$_cgv" ;; esac
}

# r37: ENABLED 统一精确判定（全仓同口径）：缺键/空 = 包内默认 1（开）；
# 显式值只有恰好 "1" 才算开，"0"/"10"/"yes"/垃圾值一律关。旧版
# adblock 只认 =0 为关、service/post/customize 只认 =1 为开，
# ENABLED=10 时两边打架、关后复活。status 输出也归一成 0/1。
nora_enabled() { [ "$(cfg_get_or ENABLED 1)" = "1" ]; }

# r37: 日志膨胀统一大小门。daemon.log 有守护 fd 持有，不能 mv
# （守护会继续写旧 inode），超门只 copytruncate（cp 到 .1 后原地
# 截断，append 模式写者不受影响，至多丢截断瞬间几行）；其余
# shell 独占日志直接轮转 .2→.3→.1。阈值与 svc_log 的 4MB 对齐。
nora_log_gate_one() { # $1=文件 $2=上限字节 $3=copytruncate|rotate
  [ -f "$1" ] || return 0
  _lg_sz=$(stat -c %s "$1" 2>/dev/null)
  case "$_lg_sz" in ''|*[!0-9]*) return 0 ;; esac
  [ "$_lg_sz" -lt "$2" ] && return 0
  if [ "$3" = "copytruncate" ]; then
    cp -f "$1" "$1.1" 2>/dev/null && : > "$1" 2>/dev/null
  else
    [ -f "$1.2" ] && mv -f "$1.2" "$1.3" 2>/dev/null
    [ -f "$1.1" ] && mv -f "$1.1" "$1.2" 2>/dev/null
    mv -f "$1" "$1.1" 2>/dev/null
  fi
  return 0
}
nora_logs_gate() {
  nora_log_gate_one "$DATA/daemon.log" 4194304 copytruncate
  nora_log_gate_one "$DATA/daemon.stderr" 524288 rotate
  nora_log_gate_one "$DATA/appeals.log" 524288 rotate
  nora_log_gate_one "$DATA/migrate.log" 262144 rotate
  nora_log_gate_one "$DATA/config.merge.log" 262144 rotate
  return 0
}

# Config writes used to share one "$CFG.tmp" file with no lock: two
# panel writes racing each other could clobber the temp file and lose
# one switch. Now each write uses its own temp file and a mkdir lock
# (with a dead-holder stale check, same pattern as the cloud lock).
cfg_lock() {
  # fix54r2: 锁 token 化（审查 P1-15）。holder="pid 时间 token"，
  # 解锁验 token；stale 只认 holder 已死（cfg 写是毫秒级短临界区，
  # 活着就等；等待上限约 10 秒，显著大于最长合法持有）。
  # 同进程重入计数：cfg_merge 持锁期间 cfg_set 校准派生键不再自锁死。
  if [ "${_CFG_LOCK_DEPTH:-0}" -gt 0 ] 2>/dev/null; then
    _CFG_LOCK_DEPTH=$((_CFG_LOCK_DEPTH + 1))
    return 0
  fi
  lock="$CFG.lock"
  _CFG_LOCK_TOKEN=$(nora_rand_token)
  i=0
  empty=0
  while ! mkdir "$lock" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -ge 100 ] && return 1
    holder=$(cat "$lock/holder" 2>/dev/null </dev/null)
    hpid=${holder%% *}
    case "$hpid" in
      ''|*[!0-9]*)
        # mkdir 成功到 holder 写入之间有窗口；连续 5 次（约 0.5s）仍
        # 为空/非法才按死锁清，清前复读比对 + mv 抢占，防删新锁。
        empty=$((empty + 1))
        if [ "$empty" -ge 5 ]; then
          _h2=$(cat "$lock/holder" 2>/dev/null </dev/null)
          if [ "$_h2" = "$holder" ]; then
            mv "$lock" "$lock.stale.$$" 2>/dev/null && rm -rf "$lock.stale.$$" 2>/dev/null
          fi
          empty=0
        fi
        ;;
      *)
        empty=0
        if ! kill -0 "$hpid" 2>/dev/null; then
          _h2=$(cat "$lock/holder" 2>/dev/null </dev/null)
          if [ "$_h2" = "$holder" ]; then
            mv "$lock" "$lock.stale.$$" 2>/dev/null && rm -rf "$lock.stale.$$" 2>/dev/null
          fi
          continue
        fi
        ;;
    esac
    sleep 0.1
  done
  printf '%s %s %s\n' "$$" "$(date '+%s' 2>/dev/null)" "$_CFG_LOCK_TOKEN" > "$lock/holder" 2>/dev/null
  _CFG_LOCK_DEPTH=1
  return 0
}
cfg_unlock() {
  # fix54r2: 只删 token 是自己的锁；不再清 EXIT trap——旧版 cfg_set 挂
  # trap 后 cfg_unlock 清 trap，会把 restart/cloud/list 的清理 trap
  # 一并抹掉（审查 P1-15 附带）。cfg_set 各路径显式解锁，不靠 trap。
  if [ "${_CFG_LOCK_DEPTH:-0}" -gt 1 ] 2>/dev/null; then
    _CFG_LOCK_DEPTH=$((_CFG_LOCK_DEPTH - 1))
    return 0
  fi
  _CFG_LOCK_DEPTH=0
  _cu_h=$(cat "$CFG.lock/holder" 2>/dev/null </dev/null)
  case "$_cu_h" in
    *" ${_CFG_LOCK_TOKEN:-__none__}") rm -rf "$CFG.lock" 2>/dev/null ;;
    *) : ;; # token 对不上：锁已被接管，不删别人的。
  esac
  _CFG_LOCK_TOKEN=""
  return 0
}

# §5：拿不到锁是错误，不再 `|| true` 吞掉。两个面板请求并发时，
# 后到的必须报错返回，而不是各自写临时文件、后写覆盖先写丢开关。
cfg_set() {
  if ! cfg_lock; then
    echo "error: config busy (another panel write in progress)" >&2
    return 1
  fi
  tmp="$CFG.tmp.$$"
  grep -v "^$1=" "$CFG" 2>/dev/null > "$tmp" || : > "$tmp"
  printf '%s=%s\n' "$1" "$2" >> "$tmp" || { rm -f "$tmp"; cfg_unlock; return 1; }
  sync
  if ! mv "$tmp" "$CFG"; then rm -f "$tmp"; cfg_unlock; return 1; fi
  cfg_unlock
  return 0
}

# fix54r2: config 已知键 + 值域校验（审查 P0-6 config-import 用；
# 与 set 子命令的白名单同源，另含 data/config 与 ipblk 侧的键）。
# 未知键返回 1，调用方丢弃并报告，绝不照单全收任意键。
cfg_known_key() { # $1=键
  case "$1" in
    ENABLED|DNS_FILTER|DNS_CAPTURE_ROOT|SNI_FILTER|QUIC_FILTER|LOGGING|\
    CLOUD_RULES|CLOUD_AUTO|MONET|LIQUID_GLASS|BLUR|DOT_FILTER|DOH_FILTER|\
    DOH_WATCH|SNI_REASM|BLOCK_OBSERVE|BLOCK_OBSERVE_UID|APPEAL_ENABLE|\
    CONN_LOG|IPBLOCK_ENABLE|IPBLK_NET_BYPASS|IPBLOCK_NEG_SEED|IPBLOCK_DOH|\
    IPBLOCK_NEG_FORCE|QUIC_INITIAL_KEEP|REQUIRE_EXACT_SYNC|RULE_DROP_GUARD|\
    BLOCK_OBSERVE_KEEP|IPBLK_MODE|IPBLK_MAX|TEMP_ALLOW_MIN|CONN_LOG_KEEP|\
    CONN_LOG_MAX|QUIC_MODE|QUIC_EXEMPT_PACKAGES|THEME_MODE|\
    CLOUD_INTERVAL_HOURS|PANEL_BG|PANEL_BG_OPACITY|PANEL_ACCENT|PANEL_BG_BLUR|PROXY_UIDS|PROXY_PACKAGES|PROXY_MARKS|PANEL_PORT|\
    RULE_DROP_GUARD_PCT|RULE_DROP_GUARD_MIN|IPBLK_CHAIN4|IPBLK_CHAIN6|\
    IPBLOCK_SET4|IPBLOCK_SET6|IPBLOCK_UPSTREAM|IPBLOCK_UPSTREAM2|\
    IPBLOCK_TTL_MIN|IPBLOCK_TTL_MAX|IPBLOCK_BUDGET_S|IPBLOCK_CONCURRENCY|\
    IPBLOCK_ALLOW_MAX|IPBLOCK_INTERVAL_H|IPBLOCK_NEG_TTL_S|\
    IPBLOCK_NEG_JITTER_S|CLOUD_LOCK_STALE_S|CLOUD_PROXY_WAIT_S|\
    CLOUD_UPDATE_MAX_S|RESTART_LOG_WAIT|QUICD_QUEUE) return 0 ;;
    *) return 1 ;;
  esac
}
cfg_value_ok() { # $1=键 $2=值；已知键且值在域内返回 0
  cfg_known_key "$1" || return 1
  case "$1" in
    ENABLED|DNS_FILTER|DNS_CAPTURE_ROOT|SNI_FILTER|QUIC_FILTER|LOGGING|\
    CLOUD_RULES|CLOUD_AUTO|MONET|LIQUID_GLASS|BLUR|DOT_FILTER|DOH_FILTER|\
    DOH_WATCH|SNI_REASM|BLOCK_OBSERVE|BLOCK_OBSERVE_UID|APPEAL_ENABLE|\
    CONN_LOG|IPBLOCK_ENABLE|IPBLK_NET_BYPASS|IPBLOCK_NEG_SEED|IPBLOCK_DOH|\
    IPBLOCK_NEG_FORCE|QUIC_INITIAL_KEEP|REQUIRE_EXACT_SYNC|RULE_DROP_GUARD)
      case "$2" in 0|1) return 0 ;; *) return 1 ;; esac ;;
    IPBLK_MODE|QUIC_MODE)
      case "$2" in 0|1|2) return 0 ;; *) return 1 ;; esac ;;
    THEME_MODE)
      case "$2" in auto|light|dark|oled|warm) return 0 ;; *) return 1 ;; esac ;;
    PANEL_BG)
      case "$2" in aurora|sunset|ocean|forest|graphite|none|custom) return 0 ;; *) return 1 ;; esac ;;
    PANEL_BG_OPACITY|PANEL_BG_BLUR)
      case "$2" in ''|*[!0-9]*|????*) return 1 ;; esac
      [ "$2" -le 100 ] ;;
    PANEL_ACCENT)
      case "$2" in ''|*[!0-9a-fA-F]*|???????*) return 1 ;; esac
      [ "${#2}" -eq 6 ] ;;
    QUIC_EXEMPT_PACKAGES|PROXY_PACKAGES)
      case "$2" in ''|*[!A-Za-z0-9._,]*|*,,*|,*|*,) [ -z "$2" ] && return 0; return 1 ;; *) return 0 ;; esac ;;
    PROXY_UIDS|PROXY_MARKS)
      case "$2" in ''|*[!0-9,]*|*,,*|,*|*,) return 1 ;; *) return 0 ;; esac ;;
    IPBLK_CHAIN4|IPBLK_CHAIN6|IPBLOCK_SET4|IPBLOCK_SET6)
      # 链名会拼进 iptables/restore，只认自家前缀的安全名（P1-19 防线）。
      case "$2" in NORA_*[!A-Z0-9_]*|NORA_) return 1 ;; NORA_*) [ "${#2}" -le 28 ] && return 0; return 1 ;; *) return 1 ;; esac ;;
    IPBLOCK_UPSTREAM|IPBLOCK_UPSTREAM2)
      case "$2" in ''|*[!A-Za-z0-9.-]*|.*|*..*|*.) return 1 ;; *.*) return 0 ;; *) return 1 ;; esac ;;
    *)
      # 其余已知键全是数值，逐键给范围（与 set 白名单一致处取同值）。
      case "$2" in ''|*[!0-9]*) return 1 ;; esac
      case "$1" in
        BLOCK_OBSERVE_KEEP) [ "$2" -ge 1 ] && [ "$2" -le 90 ] ;;
        IPBLK_MAX) [ "$2" -eq 0 ] || { [ "$2" -ge 32 ] && [ "$2" -le 65535 ]; } ;;
        TEMP_ALLOW_MIN) [ "$2" -le 1440 ] ;;
        CONN_LOG_KEEP) [ "$2" -ge 60 ] && [ "$2" -le 86400 ] ;;
        CONN_LOG_MAX) [ "$2" -ge 10 ] && [ "$2" -le 2000 ] ;;
        CLOUD_INTERVAL_HOURS|IPBLOCK_INTERVAL_H) [ "$2" -ge 1 ] && [ "$2" -le 720 ] ;;
        PANEL_PORT) [ "$2" -ge 1024 ] && [ "$2" -le 65535 ] ;;
        RULE_DROP_GUARD_PCT) [ "$2" -le 100 ] ;;
        RULE_DROP_GUARD_MIN|IPBLOCK_ALLOW_MAX) [ "$2" -le 1000000 ] ;;
        IPBLOCK_TTL_MIN|IPBLOCK_TTL_MAX|IPBLOCK_NEG_TTL_S) [ "$2" -le 604800 ] ;;
        IPBLOCK_BUDGET_S) [ "$2" -ge 1 ] && [ "$2" -le 600 ] ;;
        IPBLOCK_CONCURRENCY) [ "$2" -ge 1 ] && [ "$2" -le 256 ] ;;
        IPBLOCK_NEG_JITTER_S|CLOUD_LOCK_STALE_S|CLOUD_PROXY_WAIT_S|\
        CLOUD_UPDATE_MAX_S|RESTART_LOG_WAIT) [ "$2" -le 3600 ] ;;
        QUICD_QUEUE) [ "$2" -le 65535 ] ;;
        *) return 1 ;;
      esac ;;
  esac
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
  # fix54r10: stat 一次 fork 代 wc|tr 两 fork 且不读全文件。
  _fb=$(stat -c %s "$1" 2>/dev/null)
  case "$_fb" in ''|*[!0-9]*) echo 0 ;; *) echo "$_fb" ;; esac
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
    }' "$_f" > "$_f.norm.$$" 2>/dev/null || { rm -f "$_f.norm.$$"; return 1; }
  # fix54r2: norm 临时名带 $$，并发校验同一文件不再互相踩（审查 P2）。
  mv "$_f.norm.$$" "$_f"
}

# 支付/OTA 域硬拒绝：doh-check 与面板 list-commit 共用同一份守卫。
# 1.3.2 只有 doh-check 查，面板保存直接写文件，能把 alipay.com 存进端点表。
doh_deny_hit() { # $1=文件；命中则输出该行（供报错），未命中输出空
  grep -Eio '(^|\.)(alipay|tenpay|unionpay|wechat|weixin|xiaomi|oppo|oneplus|mi|heytap)\.com$' "$1" 2>/dev/null | head -1
}
# fix54r2: doh_hosts/doh_nets 校验抽成函数，doh-check 与 config-import
# 共用同一套（审查 P0-6：导入以前直接 cp 覆盖、零校验）。命中问题时
# 输出原因并返回 1；通过输出空返回 0。不修改被校验文件。
doh_hosts_bad() { # $1=doh_hosts 文件
  [ -s "$1" ] || { echo "doh_hosts 为空"; return 1; }
  _dh_bad=$(grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null | grep -vE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' | head -1)
  [ -n "$_dh_bad" ] && { echo "bad host line: $_dh_bad"; return 1; }
  _dh_hit=$(doh_deny_hit "$1")
  [ -n "$_dh_hit" ] && { echo "端点表里出现支付/OTA 域（$_dh_hit），会断支付与系统更新"; return 1; }
  return 0
}
doh_nets_bad() { # $1=doh_nets 文件（不存在视为无 IP 兜底，通过）
  [ -f "$1" ] || return 0
  # 语法 + 最小前缀双校验：v4 收 /24~/32，v6 收 /64~/128。IP 兜底规则
  # 一旦写宽（0.0.0.0/0）就会拒掉整片 HTTPS，宁可拒绝保存。
  _dn_bad=$(LC_ALL=C awk '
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
      }' "$1" 2>/dev/null)
  [ -n "$_dn_bad" ] && { echo "bad nets line: $_dn_bad"; return 1; }
  return 0
}
PIDFILE="$DATA/daemon.pid"

# 1.4.2 总开关卡顿（P1）：进程内常量只算一次，别在热路径里反复 fork。
#   _BRP -- 二进制真实路径。daemon_pid_owned 原先对每一个 pid 都算一遍
#           `readlink -f "$BIN"`，/proc 全扫 300+ 进程时就是 300 次多余的
#           fork，而 wait_stopped/start_daemon 每 0.2 秒就来一次全扫。
#   _CR  -- 行尾 \r。用参数展开剥掉，替掉 pidfile 读取里的 `tr -d '\r'`。
# 两者都是 shell 变量，$( ) 子 shell 会继承，不会因为一次子 shell 失效。
if [ -z "${_BRP:-}" ]; then
  _BRP=$(readlink -f "$BIN" 2>/dev/null)
  [ -n "$_BRP" ] || _BRP=$BIN
fi
[ -n "${_CR:-}" ] || _CR=$(printf '\r')

# §1：pid 文件有两种格式--旧 "123"、新 "123 987654"（pid +
# /proc/<pid>/stat 的 starttime，1.3.0 起）。只取第一行、只去行尾
# \r，绝不能 tr -d 空格：那会把 "123 987654" 并成 "123987654"。
pidfile_pid() {
  # 1.4.2：原来是 sed + tr 两个子进程，每次状态轮询都要起。改用内建
  # read + 参数展开，0 fork；格式（旧 "123"、新 "123 987654 1.4.1"）
  # 与 \r 容错都保持不变。
  pid=""
  [ -r "$PIDFILE" ] || return 0
  IFS= read -r pid < "$PIDFILE" 2>/dev/null
  pid=${pid%"$_CR"}
  pid=${pid%% *}
  case "$pid" in ''|*[!0-9]*) return 0 ;; esac
  echo "$pid"
}

# 确认 pid 确实属于本模块守护进程：/proc/<pid>/exe 必须是本模块的
# 二进制（去掉覆盖安装后 " (deleted)" 后缀再比；被覆盖的旧进程仍
# 算“自家守护”，只是不是当前二进制--归属与新旧是两回事）。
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
  # 1.4.2：_want 由脚本启动时算好（$_BRP），这里不再每次 fork 一个
  # `readlink -f`。这个函数在 /proc 全扫里按 pid 逐个调用。
  [ "$_exe" = "$_BRP" ] || [ "$_exe" = "$BIN" ] && return 0
  # fix54r53: 升级时旧守护 exe 在 modules/、新脚本 BIN 在
  # modules_update/（反之亦然），只认 $BIN 会把旧守护看成不存在，
  # TERM/KILL 阶梯永远打不到它，它还在 slowTick 自愈重装 ip6 链。
  case "$_exe" in
    */modules/nora_adblock/nora-adblockd|*/modules_update/nora_adblock/nora-adblockd) return 0 ;;
  esac
  return 1
}

# 三路枚举所有自家守护进程：pidfile pid（归属校验通过才算）+
# pidof + /proc 全扫，去重。pidfile 丢了/指死 pid 时，后两路兜底；
# pidof 的结果同样过归属校验（同名进程不一定是我们的二进制）。
daemon_pids() {
  # 1.4.2 总开关卡顿的真正主因就在这个函数：原来第三路「/proc 全扫」对
  # 每一个 pid 调一次 daemon_pid_owned，也就是每个 pid 两个子进程
  # （readlink /proc/<pid>/exe、readlink -f $BIN）。真机 300~600 个进程
  # 就是 600~1200 次 fork，单次调用 2~4 秒；而 wait_stopped/start_daemon
  # 每 0.2 秒调一次，于是「点总开关」要卡好几秒。
  # 现在：pidfile 路照旧（0 fork），pidof 路照旧，第三路改成一次
  # `ls -l /proc/[0-9]*/exe` 读完所有 exe 链接再由 awk 挑出本模块的
  # 那些 pid -- 同样覆盖全部 /proc，但只起 2 个进程，与进程数无关。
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
    ls -l /proc/[0-9]*/exe 2>/dev/null | awk -v want="$_BRP" -v want2="$BIN" '
      {
        p = index($0, " -> ")
        if (p == 0) next
        tgt = substr($0, p + 4)
        sub(/ \(deleted\)$/, "", tgt)
        if (tgt != want && tgt != want2 && tgt !~ /\/modules(_update)?\/nora_adblock\/nora-adblockd$/) next
        q = index($0, "/proc/")
        if (q == 0) next
        rest = substr($0, q + 6)
        sub(/\/exe.*$/, "", rest)
        if (rest ~ /^[0-9]+$/) print rest
      }'
  } | awk 'NF && $1 ~ /^[0-9]+$/ && !seen[$1]++'
}

current_pid() {
  pid=$(pidfile_pid)
  [ -n "$pid" ] || return 0
  daemon_pid_owned "$pid" && echo "$pid"
}

# 1.4.2：pidfile 不是唯一真相。并发 restart 时，后起的守护会先覆盖
# pidfile，再因 NFQUEUE 已被在跑的守护占用（open DNS queue failed: ...）
# 退出，退出时只删「写着自己 pid」的那份 pidfile -- 于是进程还活着、
# 队列还挂着，pidfile 却空了，面板据此判「未运行」。这里补一条 /proc
# 兜底：pidfile 不可用时用 daemon_pids() 三路枚举，命中就把 pidfile
# 按 pid/starttime/版本 重写回去。
pidfile_repair() { # $1=pid
  _rp=$1
  [ -n "$_rp" ] || return 1
  daemon_pid_owned "$_rp" || return 1
  _st=$(sed -n 's/^.*) //p' "/proc/$_rp/stat" 2>/dev/null | awk '{print $20}')
  _bv=$(binary_version 2>/dev/null)
  if [ -n "$_st" ] && [ -n "$_bv" ]; then
    printf '%s %s %s\n' "$_rp" "$_st" "$_bv" > "$PIDFILE" 2>/dev/null
  else
    printf '%s\n' "$_rp" > "$PIDFILE" 2>/dev/null
  fi
  return 0
}

# 1.4.2-fix14：8899 是否真的在监听。start 的成功判定、doctor 的诊断都要它。
# 1.4.2-fix15：daemon.log 里最后一条 starting 行写了 pid，进程还活着就算
# 起来了 —— 这是第三处独立证据（pidfile / ps / 日志），避免「明明起来却报
# did not start」。
log_started_pid() {
  _lsp=$(grep -a -h 'starting: version=' "$DATA/daemon.log.1" "$DATA/daemon.log" 2>/dev/null | tail -n 1 | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p')
  [ -n "$_lsp" ] || return 1
  kill -0 "$_lsp" 2>/dev/null || return 1
  printf '%s\n' "$_lsp"
}

panel_port_owner() { # 1.4.2-fix24：谁在监听面板端口（pid/进程名）
  _ppo_p=${PANEL_PORT:-$(cfg_get PANEL_PORT 2>/dev/null)}
  case "$_ppo_p" in ''|*[!0-9]*) _ppo_p=8891 ;; esac
  if command -v netstat >/dev/null 2>&1; then
    netstat -ltnp 2>/dev/null | awk -v p=":$_ppo_p" 'index($4,p)>0 {print $NF; exit}'
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnp 2>/dev/null | awk -v p=":$_ppo_p" 'index($4,p)>0 {print $NF; exit}'
  fi
}
panel_page_title() { # 1.4.2-fix24：端口上那份页面的 <title>，用来区分是不是本模块
  _ppt_p=${PANEL_PORT:-$(cfg_get PANEL_PORT 2>/dev/null)}
  case "$_ppt_p" in ''|*[!0-9]*) _ppt_p=8891 ;; esac
  command -v curl >/dev/null 2>&1 || return 1
  curl -s -m 3 "http://127.0.0.1:$_ppt_p/" 2>/dev/null | sed -n 's:.*<title>\([^<]*\)</title>.*:\1:p' | head -n 1
}
port_listening() {
  _pl_p=$(cfg_get_or PANEL_PORT 8891 2>/dev/null)
  case "$_pl_p" in ''|*[!0-9]*) _pl_p=8891 ;; esac
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk -v p=":$_pl_p" 'index($4,p)>0{found=1} END{exit !found}'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk -v p=":$_pl_p" 'index($4,p)>0{found=1} END{exit !found}'
  else
    grep -q ":$(printf '%04X' "$_pl_p")" /proc/net/tcp /proc/net/tcp6 2>/dev/null
  fi
}

is_running() {
  [ -n "$(current_pid)" ] && return 0
  _live=$(daemon_pids)
  [ -n "$_live" ] || return 1
  pidfile_repair "$(printf '%s\n' "$_live" | head -n1)" >/dev/null 2>&1
  return 0
}

# 最后一条 started 行才是“现在在跑什么”；旧版 grep -m1 取到最老一行，
# 真机显示 1.0.6 就是这么来的。1.3.4 M1：daemon.log 轮转后回退读
# daemon.log.1（.1 先传，daemon.log 后传，最后一条匹配才是最新的）。
# 只传存在的文件：awk 遇到不存在的第一个文件会直接 fatal，第二个
# 文件根本不读（沙箱 GNU awk 实测 rc=2），回退就失效了。
latest_started_version() {
  _lf=""
  # r37: 与 nora_loaded_rules 同口径，轮转份按 .3→.2→.1→当前时间序
  for _lfx in "$DATA/daemon.log.3" "$DATA/daemon.log.2" "$DATA/daemon.log.1" "$DATA/daemon.log"; do
    [ -f "$_lfx" ] && _lf="$_lf $_lfx"
  done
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
# 自检据此判 warn--这正是 1.3.3 黄条要暴露的状态。
running_version() {
  # 1.4.2-fix10：面板快取模式（NORA_NO_EXEC=1）下绝不 spawn 二进制--
  # 真机就是卡在 binary_version 里起 nora-adblockd --version 上（守护
  # 忙时那条 exec 会一直不返回，整个 panel-data 永远没有回包）。
  if [ -n "${NORA_NO_EXEC:-}" ]; then
    pidfile_version
    return 0
  fi
  current_daemon_ok || return 1
  pidfile_version
}

# 二进制版本：先 grep "parse-rules" 确认二进制认得 --version（1.3.0 起
# 的子命令；旧二进制没有这个 case 会落进默认分支直接启动守护，绝不能
# 裸调 --version），再校验输出确为 x.y.z 形才认。
binary_version() {
  # 1.4.2：原来每调一次就 grep 整个二进制（十几 MB）+ 真起一次守护进程。
  # 而 daemon_pid_is_current 在启动轮询里每 0.2 秒调它，status 里也要
  # 调 4~5 次 -- 这一项单独就能吃掉几百毫秒到一秒多。
  # 缓存两级：本 shell 进程内用 $_BVC；跨 $( ) 子 shell 用
  # $DATA/.binver（二进制比缓存新就作废，换包后必然重算）。
  _bvcf="$DATA/.binver"
  if [ -n "${_BVC:-}" ]; then printf '%s\n' "$_BVC"; return 0; fi
  # 1.4.2-fix10：面板取数走缓存文件，没有缓存就直接空返回，不 spawn 二进制
  if [ -n "${NORA_NO_EXEC:-}" ]; then
    [ -f "$_bvcf" ] && { _bvc=""; IFS= read -r _bvc < "$_bvcf" 2>/dev/null; printf '%s\n' "$_bvc"; }
    return 0
  fi
  if [ -f "$BIN" ] && [ -f "$_bvcf" ] && [ ! "$BIN" -nt "$_bvcf" ]; then
    _bvc=""
    IFS= read -r _bvc < "$_bvcf" 2>/dev/null
    _bvc=${_bvc%"$_CR"}
    case "$_bvc" in
      [0-9]*.[0-9]*.[0-9]*) _BVC=$_bvc; printf '%s\n' "$_bvc"; return 0 ;;
    esac
  fi
  ensure_bin_exec || return 1
  grep -q "parse-rules" "$BIN" 2>/dev/null || return 1
  _bv=$("$BIN" --version 2>/dev/null | head -1 | tr -d ' \r\n')
  case "$_bv" in
    [0-9]*.[0-9]*.[0-9]*)
      printf '%s\n' "$_bv" > "$_bvcf" 2>/dev/null
      _BVC=$_bv
      printf '%s\n' "$_bv" ;;
    *) return 1 ;;
  esac
}

module_version() {
  # fix54r10: 内建 read，零 fork（status 每轮调多次）。
  _mv=""
  while IFS= read -r _mv_l || [ -n "$_mv_l" ]; do
    case "$_mv_l" in version=*) _mv=${_mv_l#version=}; break ;; esac
  done < "$MODDIR/module.prop" 2>/dev/null
  _mv=${_mv%"$_CR"}
  printf '%s\n' "$_mv"
}

# daemon.pid 第三字段（pid starttime version）；旧 1.2.11 只有两字段。
pidfile_version() {
  # 1.4.2：原实现 sed + awk 两个子进程，且在 start_daemon 的 0.2 秒
  # 轮询里每轮都跑。改成内建 read + 字段切分，0 fork。
  _pvl=""
  [ -r "$PIDFILE" ] || return 0
  IFS= read -r _pvl < "$PIDFILE" 2>/dev/null
  set -- $_pvl
  printf '%s\n' "${3:-}"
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
# chain with it - filtering and blocking stats all silently stopped.
# Only the ENABLED on/off path (and start/stop) still pays
# this wait; filter switches are hot since v1.0.8 and never restart
# the daemon.
# 1.3.4: 只看 pidfile 是 1.3.3 黄条的根因--pidfile 丢了/指死 pid 时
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

# fix54r8: 维护标志——stop/force-stop/restart/customize 停守护期间，
# service 看护每 5 秒 ensure+iprev-guard 会把守护/链拉回来，与清链
# 竞争（真机「旧守护未能停止」「chain still hooked」）。标志带时间戳，
# 180 秒过期自动失效防 stale 永久抑制；start_daemon 显式启动清标志。
nora_maintain_file() { echo "$DATA/.maintain-stop"; }
# fix54r53: 升级刷包时 customize 在 modules_update 下跑 force-stop，
# DATA 是新目录，而旧 service 看护读的是旧 modules/.../data 的维护
# 标志——标志写不到旧目录，看护每 5 秒把守护/链拉回来与清链竞争，
# 真机残留 ip6tables mangle/filter 跳转清不掉（daemon did not stop）。
# 维护标志双写 modules 与 modules_update 两份 data，清除也双清。
nora_alt_moddir() {
  case "$MODDIR" in
    */modules_update/*) printf '%s\n' "$(printf '%s' "$MODDIR" | sed 's|/modules_update/|/modules/|')" ;;
    */modules/*) printf '%s\n' "$(printf '%s' "$MODDIR" | sed 's|/modules/|/modules_update/|')" ;;
    *) printf '%s\n' "$MODDIR" ;;
  esac
}
nora_maintain_set() {
  # 1.5.1-r2 根因修复：绝不在 modules_update 下建目录。r53 双写时
  # mkdir -p modules_update/nora_adblock/data，KernelSU 把它当待更新
  # 模块，下次开机用这个只有空 data 的目录替换正式模块——模块被换
  # 成空壳（真机实锤：删掉该目录重启模块即恢复）。副目录只在它本身
  # 已是完整模块（有 module.prop，即真待装更新/已装模块）时才写。
  mkdir -p "$DATA" 2>/dev/null
  printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$DATA/.maintain-stop.tmp.$$" 2>/dev/null \
    && mv -f "$DATA/.maintain-stop.tmp.$$" "$DATA/.maintain-stop" 2>/dev/null
  _ms_alt=$(nora_alt_moddir)
  if [ "$_ms_alt" != "$MODDIR" ] && [ -f "$_ms_alt/module.prop" ]; then
    mkdir -p "$_ms_alt/data" 2>/dev/null
    printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$_ms_alt/data/.maintain-stop.tmp.$$" 2>/dev/null \
      && mv -f "$_ms_alt/data/.maintain-stop.tmp.$$" "$_ms_alt/data/.maintain-stop" 2>/dev/null
  fi
  return 0
}
nora_maintain_clear() {
  rm -f "$(nora_maintain_file)" "$(nora_alt_moddir)/data/.maintain-stop" 2>/dev/null
  # 1.5.1-r2: 清掉旧版双写留下的毒目录（modules_update 下无
  # module.prop 的残留），防下次开机被管理器换成空壳。
  _mc_alt=$(nora_alt_moddir)
  case "$_mc_alt" in
    */modules_update/*)
      [ -d "$_mc_alt" ] && [ ! -f "$_mc_alt/module.prop" ] && rm -rf "$_mc_alt" 2>/dev/null
      ;;
  esac
  return 0
}
nora_maintain_active() {
  _ma_at=$(awk 'NR==1{print $1}' "$(nora_maintain_file)" 2>/dev/null)
  case "$_ma_at" in ''|*[!0-9]*) return 1 ;; esac
  _ma_now=$(date '+%s' 2>/dev/null); case "$_ma_now" in ''|*[!0-9]*) return 1 ;; esac
  [ $((_ma_now - _ma_at)) -ge 0 ] && [ $((_ma_now - _ma_at)) -lt 180 ]
}

# fix54r8: 自家链枚举按内核实况动态扫（分桶子链 NORA_AD_IP_a<hex> 等
# 不在静态清单里，清不掉也验不出）；静态清单打底 + -S 声明里
# NORA_[A-Z0-9_]+ 全收 + config 自定义链名。clear/chain_gone 共用。
nora_own_chains() {
  {
    printf '%s\n' NORA_ADBLOCK NORA_ADBLOCK_REJ NORA_AD_IP NORA_AD_IP_t NORA_AD_IP_n \
      NORA_AD_IP6 NORA_AD_IP6_t NORA_AD_IP6_n NORA_AD_443 NORA_AD_443_6 \
      NORA_AD_443_t NORA_AD_443_n NORA_AD_443_6_t NORA_AD_443_6_n NORA_QUIC_IP4 NORA_QUIC_IP6
    for _oc_k in IPBLK_CHAIN4 IPBLK_CHAIN6; do
      _oc_v=$(cfg_get "$_oc_k" 2>/dev/null)
      case "$_oc_v" in
        ''|*[!A-Za-z0-9_]*) : ;;
        *) printf '%s\n%s_t\n%s_n\n' "$_oc_v" "$_oc_v" "$_oc_v" ;;
      esac
    done
    for _oc_b in iptables ip6tables; do
      command -v "$_oc_b" >/dev/null 2>&1 || continue
      for _oc_t in filter mangle nat; do
        "$_oc_b" -w 5 -t "$_oc_t" -S 2>/dev/null | awk '$1=="-N" && $2 ~ /^NORA_[A-Za-z0-9_]+$/ {print $2}'
      done
    done
  } | awk '!seen[$0]++'
}
nora_is_own_chain() { # $1=链名
  case "$1" in ''|*[!A-Z0-9_]*) : ;; NORA_*) return 0 ;; esac
  for _oc_k in IPBLK_CHAIN4 IPBLK_CHAIN6; do
    _oc_v=$(cfg_get "$_oc_k" 2>/dev/null)
    [ -n "$_oc_v" ] || continue
    case "$1" in "$_oc_v"|"$_oc_v"_t|"$_oc_v"_n|"$_oc_v"_*) return 0 ;; esac
  done
  return 1
}
# shell 侧清链: 删 OUTPUT 跳转、flush 全部自家链（含分桶子链）、
# 按链名长度降序删链（子链先于入口），多轮到清不动为止。
clear_chain_shell() {
  _cc_pass=0
  while [ "$_cc_pass" -lt 3 ]; do
    _cc_pass=$((_cc_pass + 1))
    for b in iptables ip6tables; do
      command -v "$b" >/dev/null 2>&1 || continue
      for t in mangle filter nat; do
        _cc_i=0
        while [ "$_cc_i" -lt 64 ]; do
          _cc_line=$("$b" -w 5 -t "$t" -S OUTPUT 2>/dev/null | while IFS= read -r _cc_l; do
            case "$_cc_l" in
              "-A OUTPUT -j "*|"-A OUTPUT "*" -j "*)
                _cc_tg=${_cc_l##* -j }; _cc_tg=${_cc_tg%% *}
                if nora_is_own_chain "$_cc_tg"; then printf '%s\n' "$_cc_l"; break; fi
                ;;
            esac
          done)
          [ -n "$_cc_line" ] || break
          _cc_ok=0
          case "$_cc_line" in
            *'"'*) : ;;
            *)
              set -f
              set -- $_cc_line
              shift
              "$b" -w 5 -t "$t" -D "$@" 2>/dev/null && _cc_ok=1
              set +f
              ;;
          esac
          if [ "$_cc_ok" != "1" ]; then
            _cc_num=$("$b" -w 5 -t "$t" -L OUTPUT --line-numbers -n 2>/dev/null \
              | awk '$1 ~ /^[0-9]+$/ { for (i = 2; i <= NF; i++) if ($i ~ /^NORA_[A-Za-z0-9_]+$/) { print $1; exit } }')
            case "$_cc_num" in
              ''|*[!0-9]*) break ;;
              *) "$b" -w 5 -t "$t" -D OUTPUT "$_cc_num" 2>/dev/null || break ;;
            esac
          fi
          _cc_i=$((_cc_i + 1))
        done
      done
    done
    # fix54r53: 只 flush/删内核里实际存在的自家链（按残留清单逐
    # bin/table）。旧版每轮对 16+ 链名 × 2 bin × 3 表盲打约 200 次
    # iptables 调用，xtables 锁竞争下单轮就吃掉 customize 的 15 秒
    # 预算，ip6 链还没轮到就被判 still hooked。
    _cc_res=$(chain_residual | grep -v ':jump->')
    printf '%s\n' "$_cc_res" | while IFS=/ read -r _cc_b _cc_rest; do
      _cc_t=${_cc_rest%%:*}; _cc_ch=${_cc_rest#*:}
      case "$_cc_b" in iptables|ip6tables) ;; *) continue ;; esac
      case "$_cc_ch" in NORA_*) ;; *) continue ;; esac
      "$_cc_b" -w 5 -t "$_cc_t" -F "$_cc_ch" 2>/dev/null
    done
    printf '%s\n' "$_cc_res" | awk -F: '{print length($2), $0}' | sort -rn | cut -d' ' -f2- \
    | while IFS=/ read -r _cc_b _cc_rest; do
      _cc_t=${_cc_rest%%:*}; _cc_ch=${_cc_rest#*:}
      case "$_cc_b" in iptables|ip6tables) ;; *) continue ;; esac
      case "$_cc_ch" in NORA_*) ;; *) continue ;; esac
      "$_cc_b" -w 5 -t "$_cc_t" -X "$_cc_ch" 2>/dev/null
    done
    chain_gone && break
  done
  return 0
}
# fix54r8: 残留清单（错误信息透传用）：逐行 bin/table:链 或 jump->链
chain_residual() {
  for b in iptables ip6tables; do
    command -v "$b" >/dev/null 2>&1 || continue
    for t in mangle filter nat; do
      "$b" -w 5 -t "$t" -S 2>/dev/null | awk -v b="$b" -v t="$t" '
        $1 == "-N" && $2 ~ /^NORA_[A-Za-z0-9_]+$/ { print b "/" t ":" $2 }
        $1 == "-A" && $2 == "OUTPUT" {
          for (i = 3; i < NF; i++) if ($i == "-j" && $(i+1) ~ /^NORA_[A-Za-z0-9_]+$/) print b "/" t ":jump->" $(i+1)
        }'
    done
  done | awk '!seen[$0]++'
}
chain_gone() {
  [ -z "$(chain_residual)" ]
}

# stop_daemon 的兜底阶梯 (v1.1.0): --stop 只是发信号, 守护若卡在
# 队列关闭等路径上退不出来, 以前等满约 5 秒就只报 error 收场--
# config 已是 ENABLED=0、守护却还活着还在拦 (真机「总开关关不掉」)。
# 现在逐级加压: --stop → 等约 5 秒 → TERM → 等约 2 秒 → kill -9。
# fix54r2: 所有路径（包括正常退出）最后都清链+验链+清 IP 层
# （审查 P0-5）：旧版正常路径不清链不验链，IP 层链在关总开关时残留。
stop_daemon() {
  nora_maintain_set
  ensure_bin_exec && "$BIN" --stop >/dev/null 2>&1
  if ! wait_stopped; then
    # pidfile 单路径失效时（丢了/指死 pid），三路枚举全部候选再动手。
    _pids=$(daemon_pids)
    for pid in $_pids; do kill -TERM "$pid" 2>/dev/null; done
    if ! wait_stopped 15; then
      _pids=$(daemon_pids)
      for pid in $_pids; do kill -9 "$pid" 2>/dev/null; done
      wait_pids_gone "$_pids" 10
    fi
  fi
  if [ -n "$(daemon_pids)" ]; then
    echo "error: daemon still running after forced stop (pids=$(daemon_pids | tr '\n' ' '))" >&2
    return 1
  fi
  # fix54r2: 清 IP 层（ipblk_off，函数缺失守卫）+ shell 清全部自家链，
  # 验链通过才算停成功；pidfile 只删非自家/已死 pid 的残留。
  nora_ipblk_call ipblk_off >/dev/null 2>&1
  clear_chain_shell
  # fix54r53: 清链期间若守护被看护拉回（维护标志双写前旧看护读不到
  # 标志）或 slowTick 自愈重装了链，再杀一轮再清，最多三轮。
  _sd_round=0
  while ! chain_gone && [ "$_sd_round" -lt 3 ]; do
    _sd_round=$((_sd_round + 1))
    nora_maintain_set
    _pids=$(daemon_pids)
    for pid in $_pids; do kill -TERM "$pid" 2>/dev/null; done
    wait_stopped 10 || { _pids=$(daemon_pids); for pid in $_pids; do kill -9 "$pid" 2>/dev/null; done; wait_pids_gone "$_pids" 10; }
    clear_chain_shell
  done
  _sp=$(pidfile_pid)
  if [ -n "$_sp" ] && ! daemon_pid_owned "$_sp"; then
    rm -f "$PIDFILE"
  elif [ -z "$(daemon_pids)" ]; then
    rm -f "$PIDFILE"
  fi
  if ! chain_gone; then
    echo "error: chain still hooked after cleanup: $(chain_residual | tr '\n' ' ')" >&2
    return 1
  fi
  # fix54r2: ipblk_quic_guard 收敛只在总开关开着时做（restart 间隙的
  # 443 兜底）；ENABLED=0 时 guard 会把 443 REJECT 装回来，绝不能调。
  if nora_enabled; then
    nora_ipblk_call ipblk_quic_guard >/dev/null 2>&1
  fi
  return 0
}

# 1.4.2-fix54：守护原先继承 KSU 管理器的 cgroup（apps/uid_10393 + cpu:/foreground +
# cpuset:/top-app）。管理器在前台是 top-app，退后台就被降组甚至冻结，守护跟着停撚，
# NFQUEUE 积压丢包（daemon.log 里 netlink receive: no buffer space available），App 等
# 不到 DNS/443 回包就转圈。这里把 pid 迁到 system/uid_0（Android 给 root 进程的固定组，
# 不跟应用前后台走），并把 oom_score_adj 设为 -1000 防 lowmemorykiller（曾 rc=137）。
nora_shield_daemon() {
  _sh_p=$(head -n 1 "$PIDFILE" 2>/dev/null | cut -d' ' -f1)
  case "$_sh_p" in ''|*[!0-9]*) return 1 ;; esac
  [ -d "/proc/$_sh_p" ] || return 1
  # fix54r2: 迁 cgroup/设 oom -1000 前先验归属（审查 P1-17）：旧版按
  # pidfile 数字直接动手，pid 被复用时会误伤无关进程。
  daemon_pid_owned "$_sh_p" || return 1
  _sh_ok=""
  for _sh_g in /sys/fs/cgroup/system/uid_0 /sys/fs/cgroup/system /sys/fs/cgroup; do
    [ -f "$_sh_g/cgroup.procs" ] || continue
    if echo "$_sh_p" > "$_sh_g/cgroup.procs" 2>/dev/null; then _sh_ok=$_sh_g; break; fi
  done
  # v1 控制器：cpuset 回根（全核，不再吃 background 的核限制）、cpuctl 回根组
  for _sh_v in /dev/cpuset/tasks /dev/cpuctl/tasks; do
    [ -f "$_sh_v" ] && echo "$_sh_p" > "$_sh_v" 2>/dev/null
  done
  echo -1000 > "/proc/$_sh_p/oom_score_adj" 2>/dev/null
  _sh_cg=$(tr '\n' '|' < "/proc/$_sh_p/cgroup" 2>/dev/null)
  case "$_sh_cg" in
    *apps/uid_*) nora_ipblk_call ipblk_log "shield: pid=$_sh_p 仍在应用组（迁移失败，cgroup=$_sh_cg）" ;;
    *) nora_ipblk_call ipblk_log "shield: pid=$_sh_p 已迁到 ${_sh_ok:-未知}（cgroup=$_sh_cg）" ;;
  esac
  return 0
}
# 启动后异步等 pidfile 出现再迁移（不阻塞 start_daemon 的 5x/s 校验循环）
nora_shield_daemon_later() {
  _sl_i=0
  while [ "$_sl_i" -lt 40 ]; do
    [ -s "$PIDFILE" ] && break
    sleep 0.5; _sl_i=$((_sl_i + 1))
  done
  sleep 2
  nora_shield_daemon
}
start_daemon() {
  # fix54r2: ENABLED=0 直接返回、不拉起不改配置（审查 P0-1）。显式
  # start/set ENABLED 1 先写 config=1 再进来，不受此门影响；
  # force-restart 是显式动作、不走这里（见其分支注释）。
  if ! nora_enabled; then
    echo "disabled: ENABLED=0, not starting daemon" >&2
    return 0
  fi
  nora_maintain_clear
  # fix54r2: 判活前置（审查 P1-17）：恰好 1 个 current 且 0 个 stale
  # 直接返回，不轮转日志（旧版先 mv daemon.log，运行中守护的 fd 指向
  # 旧 inode，面板看不到新日志）、不等名单、不动任何东西。
  _all=$(daemon_pids)
  _cur=0; _stale=0
  for _p in $_all; do
    if daemon_pid_is_current "$_p"; then _cur=$((_cur + 1)); else _stale=1; fi
  done
  if [ "$_cur" = "1" ] && [ "$_stale" = "0" ]; then
    return 0
  fi
  # 1.4.2-fix54：日志保留 3 轮（以前只有 .1，重装/重启就把上几次启动证据冲没了）
  [ -f "$DATA/daemon.log.2" ] && mv -f "$DATA/daemon.log.2" "$DATA/daemon.log.3" 2>/dev/null
  [ -f "$DATA/daemon.log.1" ] && mv -f "$DATA/daemon.log.1" "$DATA/daemon.log.2" 2>/dev/null
  [ -s "$DATA/daemon.log" ] && mv -f "$DATA/daemon.log" "$DATA/daemon.log.1" 2>/dev/null
  # 1.4.2-fix54：名单没就绪就先等/自愈，不再用 rules=0 空跑一段全放行
  _sd_w=0
  while [ "$_sd_w" -lt 20 ]; do
    _sd_n=$(wc -l < "$LISTDIR/blocklist.txt" 2>/dev/null | tr -d ' ')
    case "$_sd_n" in ''|*[!0-9]*) _sd_n=0 ;; esac
    [ "$_sd_n" -ge 1000 ] && break
    [ "$_sd_w" -eq 0 ] && nora_lists_ensure >/dev/null 2>&1
    sleep 1
    _sd_w=$((_sd_w + 1))
  done
  echo "$(nora_now) start: lists ready lines=$_sd_n waited=${_sd_w}s" >> "$DATA/daemon.log" 2>/dev/null
  # 1.4.2-fix54：每次启动都补一次 cgroup 迁移（面板拉起与开机拉起两条路径都覆盖）
  nora_shield_daemon_later </dev/null >/dev/null 2>&1 &
  nora_lists_ensure </dev/null >/dev/null 2>&1 &
  ensure_bin_exec || { echo "error: binary missing or not executable: $BIN" >&2; return 1; }
  # 1.4.2-fix24：起守护前把 $DATA/config 与包内默认表合并，
  # 否则面板存过的几键会盖掉其余默认值（cfg_keys 只有 4–5）。
  cfg_merge
  # 有任何旧 pid 就先停干净（pidfile 丢了也一样），停不掉拒绝启动。
  if [ -n "$_all" ]; then
    echo "restarting stale daemon (pids=$(printf '%s' "$_all" | tr '\n' ' '), pidfile_version=$(pidfile_version), binary=$(binary_version))" >&2
    stop_daemon || { echo "error: cannot stop stale daemon" >&2; return 1; }
  fi
  _bv=$(binary_version)
  _mv=$(module_version)
  # 1.4.2-fix12：版本号文本不一致只警告，不再拒绝启动。
  if [ -n "$_mv" ] && [ -n "$_bv" ] && [ "$_bv" != "$_mv" ]; then
    echo "$(nora_now) start: warn version binary=$_bv module=$_mv (continuing)" >> "$DATA/daemon.log" 2>/dev/null
  fi
  # 1.4.2-fix16：抖音商城/订单保险丝（幂等，启动前跑一遍）
  [ -f "$MODDIR/ecom-guard.sh" ] && sh "$MODDIR/ecom-guard.sh" "$LISTDIR" "$DATA" >> "$DATA/daemon.log" 2>&1
  # 1.4.2-fix14：起之前先清干净残留（ps 里看不到、端口还占着那种）。
  _old=$(daemon_pids)
  _pb=$(port_listening && echo yes || echo no)
  if [ -n "$_old" ] || [ "$_pb" = "yes" ]; then
    echo "$(nora_now) start: cleaning old (pids=$(printf '%s' "$_old" | tr '\n' ' '), port_busy=$_pb)" >> "$DATA/daemon.log" 2>/dev/null
    for _op in $_old; do kill -9 "$_op" 2>/dev/null; done
    [ -n "$_old" ] && wait_pids_gone "$_old" 15
    _wr=0
    while port_listening && [ "$_wr" -lt 30 ]; do sleep 0.1; _wr=$((_wr + 1)); done
    if port_listening; then
      echo "$(nora_now) start: warn port still busy after 3s, trying anyway" >> "$DATA/daemon.log" 2>/dev/null
      echo "$(nora_now) start: port owner=$(panel_port_owner 2>/dev/null | head -n 1)（若是别的模块/应用在听，改 config 的 PANEL_PORT）" >> "$DATA/daemon.log" 2>/dev/null
    fi
    rm -f "$PIDFILE" 2>/dev/null
  fi
  : > "$DATA/daemon.stderr" 2>/dev/null
  # 1.4.2-fix12：走 daemon-run.sh 启动，退出码/信号写进 daemon.log
  if command -v setsid >/dev/null 2>&1; then
    setsid sh "$MODDIR/daemon-run.sh" "$BIN" "$DATA/daemon.log" "$DATA/daemon.stderr" >/dev/null 2>&1 &
  else
    nohup sh "$MODDIR/daemon-run.sh" "$BIN" "$DATA/daemon.log" "$DATA/daemon.stderr" >/dev/null 2>&1 &
  fi
  # fix54r2: 启动成功只认 daemon_pids 归属校验（审查 P1-17）。旧版
  # 「日志旧 pid 活着」或「端口被占」也算 ok，可假报成功；日志 pid
  # 不验归属、端口可能是别的进程在听，都不再作证据。
  i=0
  while [ "$i" -lt 25 ]; do
    _live=$(daemon_pids)
    if [ -n "$_live" ]; then
      _cp=$(printf '%s\n' "$_live" | head -n 1)
      [ -n "$(pidfile_pid)" ] || pidfile_repair "$_cp" >/dev/null 2>&1
      # fix54r2: 守护起来后按档位收敛 443（mode1 撤掉 stop 间隙的
      # guard 兜底链、mode2 保持 IP 层守卫），函数缺失守卫。
      nora_ipblk_call ipblk_quic_guard >/dev/null 2>&1
      return 0
    fi
    sleep 0.25
    i=$((i + 1))
  done
  _err1=$(head -n 1 "$DATA/daemon.stderr" 2>/dev/null | tr -d '\r')
  case "$_err1" in
    *"address already in use"*|*EADDRINUSE*)
      echo "error: 面板端口被占用（bind 失败）: $_err1" >&2
      echo "hint: 先 adblock.sh stop 再 start；仍占用就跑 adblock.sh panel-doctor 看 port_owner" >&2
      ;;
    *)
      [ -n "$_err1" ] && echo "error: 守护启动失败，stderr 首行: $_err1" >&2
      ;;
  esac
  echo "error: daemon did not start (pid=$(current_pid), binary_version=$_bv, log_version=$(latest_started_version))" >&2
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
  _alive=0; kill -0 "$_p" 2>/dev/null && _alive=1
  [ "$_alive" = "1" ] || { echo "daemon not alive: pid=$_p exe=$_exe"; return 1; }
  _bv=$(binary_version)
  _mv=$(module_version)
  _pv=$(pidfile_version)
  [ -n "$_bv" ] && [ "$_pv" = "$_bv" ] || { echo "pidfile version mismatch: pidfile=$_pv binary=$_bv"; return 1; }
  [ "$_bv" = "$_mv" ] || { echo "binary/module version mismatch: binary=$_bv module=$_mv"; return 1; }
  # 1.4.2-fix55: exe md5 must equal the module binary (skip when /proc read is denied)
  _emd5=$(md5sum "/proc/$_p/exe" 2>/dev/null | cut -d" " -f1)
  if [ -n "$_emd5" ]; then
    _bmd5=$(md5sum "$_want" 2>/dev/null | cut -d" " -f1)
    if [ -n "$_bmd5" ] && [ "$_emd5" != "$_bmd5" ]; then
      echo "exe md5 mismatch: running=$_emd5 module=$_bmd5"; return 1
    fi
  fi
  rm -f "$DATA/restart.note" 2>/dev/null
  if [ "$(cfg_get_or LOGGING 1)" = "0" ]; then
    return 0
  fi
  # 1.4.2-fix55: process alive + same exe + pidfile/binary/module versions equal
  # already prove the restart worked. The started line is written only after all
  # rules are installed (117k rules can take well over 30s on a real device), so
  # the log is a side note now, never a hard failure. Wait is configurable.
  _wait=$(cfg_get_or RESTART_LOG_WAIT 120)
  case "$_wait" in ''|*[!0-9]*) _wait=120 ;; esac
  _i=0
  _rv=""
  while [ "$_i" -lt "$_wait" ]; do
    _rv=$(latest_started_version)
    if [ -n "$_rv" ] && [ "$_rv" = "$_bv" ]; then
      return 0
    fi
    kill -0 "$_p" 2>/dev/null || { echo "daemon died during verify: pid=$_p log=$_rv"; return 1; }
    sleep 1
    _i=$((_i + 1))
  done
  _rv=$(latest_started_version)
  _tail=$(tail -n 15 "$DATA/daemon.log" 2>/dev/null | tr "\n" "|" | sed "s/|$//")
  [ -n "$_tail" ] || _tail="(daemon.log empty or missing)"
  echo "restart ok (log late): started line not written after ${_wait}s but pid=$_p alive, exe=$_exe, binary=$_bv module=$_mv pidfile=$_pv, log_version=${_rv:-<none>}" >&2
  printf "%s\n" "log late: started line missing after ${_wait}s; pid=$_p alive, exe+versions ok, log_version=${_rv:-<none>}" > "$DATA/restart.note" 2>/dev/null
  return 0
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
      if [ -f "$DATA/restart.note" ]; then echo "note=$(cat "$DATA/restart.note" 2>/dev/null </dev/null)"; rm -f "$DATA/restart.note" 2>/dev/null; fi
      _rp=$(current_pid)
      if [ -n "$_rp" ]; then echo "exe=$(readlink "/proc/$_rp/exe" 2>/dev/null)"; else echo "exe="; fi
      echo "at=$(nora_now)"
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
      echo "at=$(nora_now)"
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
    _n=$("$_b" -w 5 -t "$_table" -L "$_chain" -v -n 2>/dev/null | awk -v m="$_mark" '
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
    if "$_b" -w 5 -t mangle -S NORA_ADBLOCK 2>/dev/null | grep -q -- '--dport 853'; then
      echo 1; return 0
    fi
  done
  echo 0
}

dot_rule_source() {
  # 诚实性（1.3.4 F4）：dot_rule=independent 只有 dot_rule_present=1
  # 时才采信；无 iptables 启动时 rules.meta 仍写配置分支，但这里
  # 返回 missing--面板/自检不能把配置当成安装事实。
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

# ---- 面板批量取数用的分区函数（1.4.1-beta1）----
# 函数体就是原 case 分支正文，逐字搬运；单条命令仍走下面同名分支，
# panel-data 在一次 shell 里顺序调用它们，切一页不再起 7 个进程。
sec_doh_watch() {
  # 观察模式结果：按域名聚合（次数 + 最近一次 uid），面板「诊断」页用。
  # 日志格式是 "日期 时间 域名 uid"，所以域名是 $3、uid 是 $4。
  [ -f "$DATA/doh_watch.log" ] || { echo "none"; return 0; }
  _n=${1:-20}; case "$_n" in ''|*[!0-9]*) _n=20 ;; esac
  awk '{c[$3]++; u[$3]=$4} END {for (k in c) printf "%s %s %d\n", k, u[k], c[k]}' "$DATA/doh_watch.log" | sort -k3 -nr | head -n "$_n"
}

sec_get_doh() {
  cat "$DATA/doh_hosts.txt" 2>/dev/null </dev/null
}

sec_self_check() {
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
    echo "reason_version=binary=$_bin module=$_mod running=$_rv 面板=$(nora_panel_build)"
  else
    echo "check_version=warn"
    echo "reason_version=版本不一致：binary=${_bin:-?} module=${_mod:-?} running=${_rv:-?} log=${_run:-?}"
  fi
  echo "version_bin=$_bin"; echo "version_running=${_rv:-}"; echo "version_log=${_run:-}"; echo "version_module=$_mod"
  _ro=$(grep -m1 '^ok=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2)
  _lr=$(nora_loaded_rules)
  _ip6=$(nora_ip6_state)
  _bl=${_bl:-$(counts_cached block "$LISTDIR/blocklist.txt")}
  echo "rules_loaded=$_lr"
  echo "rules_disk=$_bl"
  echo "ip6tables=$_ip6"
  if [ "${_ro}" = "1" ] && [ "${_lr:-0}" -gt 0 ]; then
    echo "check_rules=ok"
    echo "reason_rules=loaded=$_lr"
  elif [ "${_lr:-0}" -eq 0 ] && [ "${_bl:-0}" -gt 0 ]; then
    # r37 P0: 无加载证据 ≠ 没加载。日志轮转/被清时证据会消失；
    # 守护在跑且 rules.env ok=1（链装上了）只判 warn/loaded_unknown，
    # 不判 fail 吓人。守护没跑或链没装上才是真 fail。
    if is_running && [ "${_ro}" = "1" ]; then
      echo "check_rules=warn"
      echo "reason_rules=loaded_unknown"
      echo "rules_loaded_unknown=1"
    else
      echo "check_rules=fail"
      echo "reason_rules=rules_not_loaded"
    fi
  elif [ "$_ip6" = "missing" ]; then
    echo "check_rules=warn"
    echo "reason_rules=missing_ip6tables"
  else
    case "$_ro" in 1) echo "check_rules=ok" ;; 0) echo "check_rules=fail" ;; *) echo "check_rules=skip" ;; esac
    echo "reason_rules=$(grep -m1 '^reason=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2-)"
  fi
  # 1.4.2-fix54：rules.env 是装包那一刻写下的，当时 /system/bin 未就绪 → ok=0 failed=10，
  # 之后守护重载成功也不会回写，面板就长期挂着「10 条没装进去」。链里已经有规则就自愈。
  _rr_ok=$(grep -m1 '^ok=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2)
  if [ "$_rr_ok" = "0" ]; then
    _rr_n4=$(iptables -w 5 -S NORA_ADBLOCK_REJ 2>/dev/null | grep -c '-A ')
    _rr_n6=$(ip6tables -w 5 -S NORA_ADBLOCK_REJ 2>/dev/null | grep -c '-A ')
    case "$_rr_n4" in ''|*[!0-9]*) _rr_n4=0 ;; esac
    case "$_rr_n6" in ''|*[!0-9]*) _rr_n6=0 ;; esac
    if [ "$_rr_n4" -ge 4 ] && [ "$_rr_n6" -ge 4 ]; then
      printf 'ok=1\nfailed=0\nreason=selfhealed\nat=%s\n' "$(date +%s)" > "$DATA/rules.env" 2>/dev/null
      echo "$(nora_now) rules.env 自愈：链内 v4=$_rr_n4 / v6=$_rr_n6 条，清除装包时的 ok=0" >> "$DATA/daemon.log" 2>/dev/null
    fi
  fi
  echo "rules_failed=$(grep -m1 '^failed=' "$DATA/rules.env" 2>/dev/null | cut -d= -f2)"
  _q=$(grep -c '^[[:space:]]*[01][[:space:]]' /proc/net/netfilter/nfnetlink_queue 2>/dev/null)
  case "$_q" in 2) echo "check_queues=ok" ;; '') echo "check_queues=skip" ;; *) echo "check_queues=warn" ;; esac
  case "$_q" in '') echo "reason_queues=nfnetlink_queue 不可读" ;; *) echo "reason_queues=queues=$_q" ;; esac
  _bl=$(counts_cached block "$LISTDIR/blocklist.txt")
  if [ "${_bl:-0}" -lt 1000 ]; then echo "check_blocklist=fail"; else echo "check_blocklist=ok"; fi
  echo "blocklist=$_bl"
  echo "reason_blocklist=blocklist=${_bl:-0}"
  if [ -f "$DATA/doh_hosts.txt" ] || [ -f "$DATA/doh_nets.txt" ]; then
    if sh "$0" doh-check >/dev/null 2>&1; then echo "check_doh=ok"; echo "reason_doh=ok"; else echo "check_doh=fail"; echo "reason_doh=doh-check 失败：见 doh_state.txt"; fi
  else
    # 1.4.2-fix54：DoH 默认就是关的（DOH_FILTER=0），这时本来就不需要 doh_hosts.txt/
    # doh_nets.txt。旧文案「无 DoH 规则文件」让人以为包漏带文件，实际是未启用。
    if [ "$(cfg_get_or DOH_FILTER 0)" = "1" ]; then
      echo "check_doh=warn"
      echo "reason_doh=DoH 拦截已开启但缺规则文件（doh_hosts.txt / doh_nets.txt），本轮没拦住；关掉再开会重新生成"
    else
      echo "check_doh=skip"
      echo "reason_doh=DoH 拦截未开启（DOH_FILTER=0）；要拦 DoH 就打开设置 → 拦截开关 → DoH 拦截"
    fi
  fi
  _df=$(cfg_get DOT_FILTER)
  if [ "${_df:-0}" = "1" ]; then
    _dp=$(dot_rule_present)
    _ds=$(dot_rule_source)
    echo "dot_rule_present=$_dp"; echo "dot_rule_source=$_ds"
    if sh "$0" dot-precheck 2>/dev/null | grep -q '^error:'; then
      echo "check_dot=fail"
    elif [ "$_dp" != "1" ]; then
      # 1.4.2-fix54：config=1 但内核没有 853 规则，不是「不安全」而是「没生效」——
      # 守护侧读不到同一份 config 时 dot=false，重启守护（配合软链修复）就会装上。
      echo "check_dot=warn"
      echo "reason_dot=config 已开但内核没有 853 规则（守护侧 dot=false，先重启守护）"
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
  # 1.4.1-beta1：只认 status= 这一个结论（它和 daemon.log 的 result= 同源）。
  # 旧版按 sources_fail/error 正则猜，白名单源单独失败、白名单沿用旧份那种
  # 「其实成功」的轮次被误判成失败，面板红字与日志里的 ok 互相矛盾。
  _cst=$(grep -m1 '^status=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  _cerr=$(grep -m1 '^error=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  _csf=$(grep -m1 '^sources_fail=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  _crs=$(grep -m1 '^running_since=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  case "$_cst" in
    ok) echo "check_cloud=ok"; echo "reason_cloud=ok" ;;
    partial) echo "check_cloud=warn"; echo "reason_cloud=部分成功：白名单源未拉到，沿用旧份（sources_fail=${_csf:-0}）" ;;
    fail) echo "check_cloud=warn"; echo "reason_cloud=${_cerr:-更新失败（旧名单保留）}" ;;
    busy) echo "check_cloud=warn"; echo "reason_cloud=另一轮更新正在进行（${_cerr:-busy}）" ;;
    running) echo "check_cloud=warn"; echo "reason_cloud=更新进行中（开始于 ${_crs:-?}）" ;;
    '') echo "check_cloud=skip"; echo "reason_cloud=无 cloud_status" ;;
    *) echo "check_cloud=warn"; echo "reason_cloud=未知状态 $_cst" ;;
  esac
}

# fix54r10: 慢计数缓存。真机 panel-data status 段 1.85s（沙箱 275ms）：
# connmark 6 次 iptables -L、ipt_live 全表 -L（TTL10s 与面板 8s 刷新
# 错位，隔轮全扫）、grep 全 /proc cmdline、awk 扫 daemon.log 全文、
# BIN --status spawn、observe wc/head——真机 fork+xtables 锁都慢。
# 这些改 30s TTL 落盘缓存，status 只读缓存；过期时后台单飞刷新，
# 本轮用旧值（status_slow_age 标年龄，不假装实时）。诊断要新值走
# NORA_STATUS_FRESH=1 或 adblock.sh status-slow-refresh 同步刷。
nora_status_slow_file() { echo "$DATA/.status_slow.env"; }
nora_status_slow_load() {
  # 读缓存进 _SS_* 变量；返回年龄秒（无缓存 9999）。
  _SS_at=0; _SS_connmark_allow=0; _SS_connmark_drop=0; _SS_connmark_filter_allow=0
  _SS_queue0=0; _SS_queue1=0; _SS_boxproxy=absent; _SS_proxy_uid=""
  _SS_running_version_log=""; _SS_observe_rows=0; _SS_observe_cols=0; _SS_observe_sample=""
  _SS_verdict_fail=0; _SS_ipblk_pkt4=0; _SS_ipblk_pkt6=0; _SS_ipblk_set_entries=""
  _SS_ipblk_chain_live4=""; _SS_ipblk_chain_live6=""; _SS_ipblk_rules4=""; _SS_ipblk_rules6=""
  _SS_ipblk_list_total=""
  _ssf=$(nora_status_slow_file)
  if [ -f "$_ssf" ]; then
    while IFS='=' read -r _ssk _ssv; do
      case "$_ssk" in
        at) _SS_at=$_ssv ;; connmark_allow_hits) _SS_connmark_allow=$_ssv ;;
        connmark_drop_hits) _SS_connmark_drop=$_ssv ;;
        connmark_filter_allow_hits) _SS_connmark_filter_allow=$_ssv ;;
        queue_0_drops) _SS_queue0=$_ssv ;; queue_1_drops) _SS_queue1=$_ssv ;;
        boxproxy) _SS_boxproxy=$_ssv ;; proxy_uid) _SS_proxy_uid=$_ssv ;;
        running_version_log) _SS_running_version_log=$_ssv ;;
        observe_rows) _SS_observe_rows=$_ssv ;; observe_cols) _SS_observe_cols=$_ssv ;;
        observe_sample) _SS_observe_sample=$_ssv ;; verdict_fail) _SS_verdict_fail=$_ssv ;;
        ipblk_pkt4) _SS_ipblk_pkt4=$_ssv ;; ipblk_pkt6) _SS_ipblk_pkt6=$_ssv ;;
        ipblk_set_entries) _SS_ipblk_set_entries=$_ssv ;;
        ipblk_chain_live4) _SS_ipblk_chain_live4=$_ssv ;;
        ipblk_chain_live6) _SS_ipblk_chain_live6=$_ssv ;;
        ipblk_rules4) _SS_ipblk_rules4=$_ssv ;; ipblk_rules6) _SS_ipblk_rules6=$_ssv ;;
        ipblk_list_total) _SS_ipblk_list_total=$_ssv ;;
      esac
    done < "$_ssf" 2>/dev/null
  fi
  case "$_SS_at" in ''|*[!0-9]*) _SS_at=0 ;; esac
  _ss_now=$(date '+%s' 2>/dev/null); case "$_ss_now" in ''|*[!0-9]*) _ss_now=0 ;; esac
  _SS_age=$((_ss_now - _SS_at))
  [ "$_SS_age" -lt 0 ] && _SS_age=9999
  [ "$_SS_at" = "0" ] && _SS_age=9999
  return 0
}
nora_status_slow_maybe_refresh() {
  # 过期（>30s）且非 fresh 模式：后台单飞刷新，本轮不等。
  [ -n "${NORA_STATUS_FRESH:-}" ] && return 0
  [ "${_SS_age:-9999}" -lt 30 ] && return 0
  _ssl="$DATA/.status_slow.lock"
  if [ -d "$_ssl" ]; then
    _ssla=$(( $(date '+%s' 2>/dev/null || echo 0) - $(stat -c %Y "$_ssl" 2>/dev/null || echo 0) ))
    [ "$_ssla" -lt 60 ] && return 0
    rm -rf "$_ssl" 2>/dev/null
  fi
  ( setsid sh "$MODDIR/adblock.sh" status-slow-refresh </dev/null >/dev/null 2>&1 & ) 2>/dev/null \
    || ( sh "$MODDIR/adblock.sh" status-slow-refresh </dev/null >/dev/null 2>&1 & )
  return 0
}
nora_status_slow_refresh() {
  _ssl="$DATA/.status_slow.lock"
  if ! mkdir "$_ssl" 2>/dev/null; then
    _ssla=$(( $(date '+%s' 2>/dev/null || echo 0) - $(stat -c %Y "$_ssl" 2>/dev/null || echo 0) ))
    [ "$_ssla" -lt 60 ] && return 0
    rm -rf "$_ssl" 2>/dev/null; mkdir "$_ssl" 2>/dev/null || return 0
  fi
  _sst="$(nora_status_slow_file).tmp.$$"
  # BoxProxy 检测（原 sec_status 内联逻辑，搬到慢刷新里）
  _bp=absent; _bp_uid=""
  if [ -f /data/adb/box/run/box.pid ]; then
    _bp_pid=$(tr -d ' \t\r\n' < /data/adb/box/run/box.pid 2>/dev/null)
    if [ -n "$_bp_pid" ] && [ -d "/proc/$_bp_pid" ]; then
      _bp_cmd=$(tr '\0' ' ' < "/proc/$_bp_pid/cmdline" 2>/dev/null)
      case "$_bp_cmd" in /data/adb/box/bin/*|"") _bp=present ;; esac
    fi
  fi
  if [ "$_bp" = "absent" ] && grep -q 'com.boxproxy.box/files/box/' /proc/[0-9]*/cmdline 2>/dev/null; then
    _bp=present
  fi
  [ "$_bp" = "present" ] && _bp_uid=$(awk '$1=="com.boxproxy.box"{print $2; exit}' /data/system/packages.list 2>/dev/null)
  _or=0; _oc=0; _os=""
  if [ -f "$DATA/block_observe.tsv" ]; then
    _or=$(wc -l < "$DATA/block_observe.tsv" 2>/dev/null | tr -d ' ')
    if [ -s "$DATA/block_observe.tsv" ]; then
      _oc=$(head -n 1 "$DATA/block_observe.tsv" | awk -F"$(printf '\t')" '{print NF}')
      _os=$(head -n 1 "$DATA/block_observe.tsv" | tr '\t' '|' | cut -c1-120)
    fi
  fi
  _vf=0
  if is_running; then
    _vf=$("$BIN" --status 2>/dev/null | sed -n 's/^verdict_fail=//p' | head -n 1)
    case "$_vf" in ''|*[!0-9]*) _vf=0 ;; esac
  fi
  _p4=0; _p6=0; _live=""; _cl4=""; _cl6=""; _r4=""; _r6=""; _lt=""
  if command -v ipblk_count4 >/dev/null 2>&1; then
    _p4=$(ipblk_count4); _p6=$(ipblk_count6); _live=$(ipblk_live_total)
    set -- $(ipblk_ipt_live 4); _cl4=${3:-}
    set -- $(ipblk_ipt_live 6); _cl6=${3:-}
    _r4=$(ipblk_rules_state 4); _r6=$(ipblk_rules_state 6); _lt=$(ipblk_list_total)
  fi
  {
    echo "at=$(date '+%s' 2>/dev/null)"
    echo "connmark_allow_hits=$(connmark_hits mangle 0x4e520001)"
    echo "connmark_drop_hits=$(connmark_hits mangle 0x4e520002)"
    echo "connmark_filter_allow_hits=$(connmark_hits filter 0x4e520001)"
    echo "queue_0_drops=$(queue_drops 0)"
    echo "queue_1_drops=$(queue_drops 1)"
    echo "boxproxy=$_bp"
    echo "proxy_uid=$_bp_uid"
    echo "running_version_log=$(latest_started_version)"
    echo "observe_rows=$_or"
    echo "observe_cols=$_oc"
    echo "observe_sample=$_os"
    echo "verdict_fail=$_vf"
    echo "ipblk_pkt4=$_p4"
    echo "ipblk_pkt6=$_p6"
    echo "ipblk_set_entries=$_live"
    echo "ipblk_chain_live4=$_cl4"
    echo "ipblk_chain_live6=$_cl6"
    echo "ipblk_rules4=$_r4"
    echo "ipblk_rules6=$_r6"
    echo "ipblk_list_total=$_lt"
  } > "$_sst" 2>/dev/null && mv -f "$_sst" "$(nora_status_slow_file)" 2>/dev/null || rm -f "$_sst" 2>/dev/null
  rm -rf "$_ssl" 2>/dev/null
  return 0
}

sec_status() {
  # 1.4.0 性能：原实现每个字段一个 $( ) 子 shell（cfg_get/grep/cut/wc
  # 各起一个进程），12 万行规则下 status 单次 440 ms 基本全是 fork 开销。
  # 改成一次 awk 读完 config/counts.env/rules.env/restart.result/
  # cloud_status/blocked_stats/八份名单后统一打印；shell 只留两次 wc。
  if is_running; then _run=1; else _run=0; fi
  # 1.4.2-beta：run.state 的 at_h 由守护进程写，它启动时环境里没有 TZ，
  # 落的是 UTC；restart.result 的 at 是 shell 的本地时间。两者直接比字符串
  # 会恒定差一个时区（真机：run_at 15:11:30 / restart at 23:11:30），面板
  # 显示的「运行时间」早 8 小时，且 superseded 的比较永远不成立。
  # 这里取一次本地 UTC 偏移（秒），统一放到 awk 里换算。
  _tzraw=$(date '+%z' 2>/dev/null)
  _tzoff=0
  case "$_tzraw" in
    [+-][0-9][0-9][0-9][0-9])
      # 先取绝对值再按符号相乘：dash 的算术里 "+08"/"08" 都不能直接参与运算。
      _tzsg=1
      case "$_tzraw" in -*) _tzsg=-1 ;; esac
      _tzb=${_tzraw#?}
      _tzh=${_tzb%??}; _tzm=${_tzb#??}
      _tzh=${_tzh#0}; _tzm=${_tzm#0}
      _tzoff=$(( _tzsg * ( ${_tzh:-0} * 3600 + ${_tzm:-0} * 60 ) ))
      ;;
  esac
  _dlb=$(file_bytes "$DATA/daemon.log")
  _blb=$(file_bytes "$DATA/blocked.log")
  _recalc=0
  for _lf in "$LISTDIR/blocklist.txt" "$LISTDIR/whitelist.txt" "$LISTDIR/block_wildcard.txt" "$LISTDIR/allow_wildcard.txt" \
             "$DATA/user_blocklist.txt" "$DATA/user_whitelist.txt" "$DATA/safety_whitelist.txt" "$DATA/doh_hosts.txt"; do
    [ -f "$DATA/counts.env" ] && [ -f "$_lf" ] && [ "$_lf" -nt "$DATA/counts.env" ] && _recalc=1
  done
  # 面板取数走缓存（避免每次 status 都重算 12 万行）；counts.env 缺失时仍现算
  if [ -n "${NORA_COUNTS_FAST:-}" ] && [ -f "$DATA/counts.env" ]; then
    _recalc=0
  fi
  _files=""
  for _lf in config counts.env rules.env restart.result run.state; do [ -f "$DATA/$_lf" ] && _files="$_files $DATA/$_lf"; done
  [ -f "$CLOUD_STATUS" ] && _files="$_files $CLOUD_STATUS"
  [ -f "$DATA/blocked_stats" ] && _files="$_files $DATA/blocked_stats"
  # 1.4.2-fix6：面板快取（NORA_COUNTS_FAST=1）时不再把 2.2MB 名单喂给 awk，
  # 只用 counts.env 里的缓存条数--status-fast 因此从 400ms+ 掉到几十毫秒。
  # 1.4.2-fix25：update-rules 结尾会 rm -f $DATA/counts.env，快取模式下就再没有
  # 任何条数可读，首页计数回到 0。这里只要 counts.env 不存在，即便是快取模式
  # 也把名单文件喂给 awk 现算，保证首页数字不会因为一次更新变成 0。
  if [ -z "${NORA_COUNTS_FAST:-}" ] || [ ! -f "$DATA/counts.env" ]; then
    for _lf in "$LISTDIR/blocklist.txt" "$LISTDIR/whitelist.txt" "$LISTDIR/block_wildcard.txt" "$LISTDIR/allow_wildcard.txt" \
               "$DATA/user_blocklist.txt" "$DATA/user_whitelist.txt" "$DATA/safety_whitelist.txt" "$DATA/doh_hosts.txt"; do
      [ -f "$_lf" ] && _files="$_files $_lf"
    done
  fi
  # shellcheck disable=SC2086
  # 1.4.2：原来 -v mver="$(module_version)" 写了两遍（多起 2 个子进程），
  # -v runv="$(running_version ...)" 里的 binary_version 现在也有缓存。
  # 1.4.2-fix19：awk 侧 cfg[] 依赖 FILENAME 匹配 config，某些机型/老的
  # config（带空格、CRLF、被面板写成别的键名）会让它整份读不到，于是
  # enabled=/dns_filter=/sni_filter= 全是空串。这里用 shell 再取一份真值，
  # awk 里 cfgv 拿不到就退回这份，绝不再输出空串。
  # fix54r10: _cv 改 cfg_get（内建 read 零 fork，旧版每键 sed|tail|tr）。
  awk -v run="$_run" -v dlb="$_dlb" -v blb="$_blb" -v recalc="$_recalc" -v data="$DATA" -v listdir="$LISTDIR" -v mver="$(module_version)" -v runv="$(running_version 2>/dev/null)" -v envE="$(cfg_get ENABLED)" -v envD="$(cfg_get DNS_FILTER)" -v envS="$(cfg_get SNI_FILTER)" -v curpid="$(pidfile_pid)" -v nowts="$(date '+%s' 2>/dev/null)" -v tzoff="$_tzoff" '
    function cfgv(k, d) { return (k in cfg && cfg[k] != "") ? cfg[k] : d }
    function cntv(k, f) {
      if (recalc == "0" && (k in cnt) && cnt[k] ~ /^[0-9]+$/) return cnt[k]
      _p = (f == "blocklist.txt" || f == "whitelist.txt" || f == "block_wildcard.txt" || f == "allow_wildcard.txt") ? listdir "/" f : data "/" f
      return (_p in n) ? n[_p] : 0
    }
    # 1.4.2-beta：墙钟字符串 <-> epoch。不依赖 date -d / mktime（toybox 上
    # 不一定有），用 Howard Hinnant 的 civil_from_days / days_from_civil。
    function civil_days(y, m, d,   yy, era, yoe, mp, doy, doe) {
      yy = (m <= 2) ? y - 1 : y
      era = int((yy >= 0 ? yy : yy - 399) / 400)
      yoe = yy - era * 400
      mp = (m > 2) ? m - 3 : m + 9
      doy = int((153 * mp + 2) / 5) + d - 1
      doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
      return era * 146097 + doe - 719468
    }
    function epoch_of(s,   p, n) {
      if (s == "") return ""
      n = split(s, p, /[^0-9]+/)
      if (n < 3) return ""
      if (n < 6) return civil_days(p[1] + 0, p[2] + 0, p[3] + 0) * 86400
      return civil_days(p[1] + 0, p[2] + 0, p[3] + 0) * 86400 + (p[4] + 0) * 3600 + (p[5] + 0) * 60 + (p[6] + 0)
    }
    function civil_str(days,   z, era, doe, yoe, y, doy, mp, d, m) {
      z = days + 719468
      era = int((z >= 0 ? z : z - 146096) / 146097)
      doe = z - era * 146097
      yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
      y = yoe + era * 400
      doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
      mp = int((5 * doy + 2) / 153)
      d = doy - int((153 * mp + 2) / 5) + 1
      m = (mp < 10) ? mp + 3 : mp - 9
      if (m <= 2) y++
      return sprintf("%04d-%02d-%02d", y, m, d)
    }
    function stamp(e,   days, secs) {
      days = int(e / 86400); secs = e - days * 86400
      if (secs < 0) { secs += 86400; days-- }
      return sprintf("%s %02d:%02d:%02d", civil_str(days), int(secs / 3600), int((secs % 3600) / 60), secs % 60)
    }
    FILENAME ~ /counts\.env$/       { split($0, p, "="); cnt[p[1]] = substr($0, index($0,"=")+1); next }
    FILENAME ~ /rules\.env$/        { split($0, p, "="); rl[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /restart\.result$/   { split($0, p, "="); rs[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /run\.state$/        { split($0, p, "="); rn[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /cloud_status\.txt$/ { split($0, p, "="); cs[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /blocked_stats$/      { split($0, p, "="); bs[p[1]]  = substr($0, index($0,"=")+1); next }
    FILENAME ~ /(list|wildcard|whitelist|doh_hosts)\.txt$/ {
      if ($0 ~ /^[ \t]*#/ || $0 ~ /^[ \t]*$/) next
      n[FILENAME]++; next
    }
    # fix54r2: 值剥行尾 \r，重复键末行优先（awk 顺序覆盖天然如此，
    # 与 cfg_get 一致）。
    # fix54r2: 只认 KEY= 行，注释/空行不进 cfg（旧版 cfg_keys 把注释也数了）
    FILENAME ~ /config$/ { if ($0 !~ /^[A-Za-z_][A-Za-z0-9_]*=/) next; split($0, p, "="); v = substr($0, index($0,"=")+1); sub(/\r$/, "", v); cfg[p[1]] = v; next }
    { next }
    END {
      print "running=" run
      print "cfg_keys=" length(cfg)
      _e = cfgv("ENABLED", envE); print "enabled=" ((_e == "" || _e == "1") ? "1" : "0")
      _df = cfgv("DNS_FILTER", envD); print "dns_filter=" ((_df != "") ? _df : "1")
      _sf = cfgv("SNI_FILTER", envS); print "sni_filter=" ((_sf != "") ? _sf : "1")
      print "dot_filter=" cfgv("DOT_FILTER", "0")
      print "doh_filter=" cfgv("DOH_FILTER", "0")
      print "doh_watch=" cfgv("DOH_WATCH", "1")
      print "sni_reasm=" cfgv("SNI_REASM", "1")
      # fix54r2: 档位以 IPBLK_MODE 为单一事实来源派生 QUIC_MODE
      # （0->0 / 1->1 / 2->2）；IPBLK_MODE 缺失/非法才退旧 QUIC_MODE。
      im = cfgv("IPBLK_MODE", "")
      if (im == "0" || im == "1" || im == "2") qm = im
      else {
        qm = cfgv("QUIC_MODE", "")
        if (qm == "") qm = (cfgv("QUIC_FILTER", "") == "0") ? "0" : "1"
        im = qm
      }
      print "ipblk_mode=" im
      print "quic_mode=" qm
      # 1.4.0：生效值必须以「真正在跑的那个二进制」为准。旧守护
      # （<1.4.0）会在 config.go 里把 2 钳回 1，面板若照抄配置就会
      # 显示「已开启 解析 Initial」而实际仍在 REJECT--真机上出现过。
      eff = qm
      if (qm == "2" && runv != mver) eff = "1"
      print "quic_mode_effective=" eff
      _qmn = (qm == "2" && eff == "1") ? "stale_daemon" : "-"; print "quic_mode_note=" _qmn
      print "rules_ok=" rl["ok"]
      print "rules_failed=" rl["failed"]
      print "rules_reason=" ((rl["reason"] == "") ? "-" : rl["reason"])
      print "restart_ok=" rs["ok"]
      print "restart_error=" ((rs["error"] == "") ? "-" : rs["error"])
      print "restart_pid=" rs["pid"]
      print "restart_exe=" rs["exe"]
      print "restart_running_version=" rs["running_version"]
      # 1.4.0：restart.result 是上一次「重启」留下的历史文件，刷包不会
      # 删它。它的 running_version 与当前 module.prop 不一致时，说明这
      # 条结果属于旧版本（真机上出现过显示 1.3.7 / 旧 pid 的情况），
      # 必须标记出来，面板不能把它当成「当前这次运行」。
      rv = rs["running_version"]
      # 1.4.0：版本对得上也不够--重启过后守护又起过一次，pid 就变了。
      # 真机上出现过「上次重启成功 · 1.4.0 · pid 13335」而当前是 2787。
      ver_stale = (rv != "" && rv != mver)
      pid_stale = (rs["pid"] != "" && curpid != "" && rs["pid"] != curpid)
      # 1.4.1：restart.result 只由「重启」命令写，开机/看护拉起的进程不会更新
      # 它。run.state 由守护自己每次启动重写：它的 pid 就是当前进程、版本
      # 也对得上时，restart.result 只是比这次启动更旧的一段历史，不是不匹配。
      rn_e = epoch_of(rn["at_h"]); rs_e = epoch_of(rs["at"])
      run_at_h = rn["at_h"]; rn_local = rn_e
      if (rn_e != "") {
        cand = rn_e + tzoff
        # run.state 的字符串本身若已晚于现在，说明守护写的就是本地时间（不是
        # UTC），此时不能再加偏移；正常 UTC 值（含补 10 分钟余量）才换算。
        if (nowts != "" && rn_e > nowts + 600) {
          rn_local = rn_e
        } else {
          rn_local = cand; run_at_h = stamp(cand)
        }
      }
      sup_common = (rs["ok"] == "1" && rn["pid"] != "" && rn["pid"] == curpid && rn["version"] == mver && rn["at_h"] != "")
      if (!sup_common) superseded = 0
      else if (rn_e != "" && rs_e != "") superseded = (rs["at"] == "" || rn_local >= rs_e)
      else superseded = (rs["at"] == "" || rn["at_h"] >= rs["at"])
      if (superseded) { ver_stale = 0; pid_stale = 0 }
      print "restart_stale=" ((rs["ok"] == "1" && (ver_stale || pid_stale)) ? "1" : "0")
      print "restart_stale_reason=" (ver_stale ? "version_mismatch" : (pid_stale ? "pid_mismatch" : ""))
      print "restart_superseded=" (superseded ? "1" : "0")
      print "run_pid=" rn["pid"]
      print "run_version=" rn["version"]
      print "run_at=" run_at_h
      print "dns_capture_root=" cfgv("DNS_CAPTURE_ROOT", "1")
      print "doh_hosts=" cntv("doh", "doh_hosts.txt")
      print "conn_log=" cfgv("CONN_LOG", "0")
      # fix54r2: quic_filter 同样由档位派生（mode0=0，其余=1），
      # 不再读可能过期的派生键原值。
      print "quic_filter=" ((qm == "0") ? "0" : "1")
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
      # fix54r2: 键名是 CLOUD_INTERVAL_HOURS（旧版读 CLOUD_INTERVAL_H，
      # 面板恒显示 24）；旧键只作回退。
      print "cloud_interval_h=" cfgv("CLOUD_INTERVAL_HOURS", cfgv("CLOUD_INTERVAL_H", "24"))
      print "theme_mode=" cfgv("THEME_MODE", "auto")
      print "monet=" cfgv("MONET", "1")
      print "liquid_glass=" cfgv("LIQUID_GLASS", "1")
      print "panel_bg=" cfgv("PANEL_BG", "aurora")
      print "panel_bg_opacity=" cfgv("PANEL_BG_OPACITY", "100")
      print "panel_accent=" cfgv("PANEL_ACCENT", "")
      print "panel_bg_blur=" cfgv("PANEL_BG_BLUR", "0")
      print "blur=" cfgv("BLUR", "1")
      print "cloud_updated=" cs["last_update"]
      print "cloud_status=" cs["status"]
      print "cloud_error=" cs["error"]
      print "guard_blocked=" ((cs["guard_blocked"] == "") ? "0" : cs["guard_blocked"])
      print "guard_reason=" cs["guard_reason"]
      print "rules_guard=" cfgv("RULE_DROP_GUARD", "1")
      print "rules_sync_ok=" cs["rules_sync_ok"]
      print "rules_sync_cloud=" cs["rules_sync_cloud"]
      print "rules_sync_local=" cs["rules_sync_local"]
      print "rules_sync_reason=" cs["rules_sync_reason"]
      print "rules_pruned=" cs["rules_pruned"]
      print "cloud_raw_lines=" cs["cloud_raw_lines"]
      print "cloud_parsed_lines=" cs["cloud_parsed_lines"]
      print "cloud_dedup_delta=" cs["cloud_dedup_delta"]
      print "today_total=" ((bs["total"] == "") ? "0" : bs["total"])
      print "today_unique=" ((bs["unique"] == "") ? "0" : bs["unique"])
      # fix54r27 拦截率口径: today_total(今日拦截) / today_judged(今日判定:
      # 守护实际判过的 DNS 域名 + SNI/QUIC 连接; 豁免/回环/Box 标记流量
      # 不进队列不计入分母, 与 WiFi AGH 的 DNS 查询拦截率同口径可比)
      _tj = bs["judged"] + 0; _tt = bs["total"] + 0
      print "today_judged=" _tj
      print "today_rate=" ((_tj > 0) ? sprintf("%.1f", _tt * 100 / _tj) : "0.0")
      # fix54r33 分层拦截率 DNS/SNI/QUIC
      split("dns sni quic doh", _layers, " ")
      for (_li in _layers) { _ln = _layers[_li]; _lj = bs["layer_" _ln "_judged"] + 0; _lb = bs["layer_" _ln "_blocked"] + 0; _lu = bs["layer_" _ln "_us_total"] + 0; print "layer_" _ln "_judged=" _lj; print "layer_" _ln "_blocked=" _lb; print "layer_" _ln "_rate=" ((_lj > 0) ? sprintf("%.1f", _lb * 100 / _lj) : "0.0"); print "layer_" _ln "_avg_us=" ((_lj > 0) ? sprintf("%d", _lu / _lj) : "0") }
      print "proxy_marks=" cfgv("PROXY_MARKS", "")
    }
  ' $_files 2>/dev/null
  # 1.4.1-rulesync: 同步状态（模块更新后是否已重新拉取）
  # fix54r10: 小文件内建 read 一次读完，不再 5 次 grep|cut。
  _rs_dirty=""; _rs_at=""; _rs_blk=""; _rv_miss=""; _rv_at=""
  if [ -f "$DATA/rules_sync.state" ]; then
    while IFS='=' read -r _rk _rv; do
      case "$_rk" in dirty) _rs_dirty=$_rv ;; synced_at) _rs_at=$_rv ;; synced_block) _rs_blk=$_rv ;; esac
    done < "$DATA/rules_sync.state" 2>/dev/null
  fi
  if [ -f "$DATA/rules_verify.txt" ]; then
    while IFS='=' read -r _rk _rv; do
      case "$_rk" in missing) _rv_miss=$_rv ;; at) _rv_at=$_rv ;; esac
    done < "$DATA/rules_verify.txt" 2>/dev/null
  fi
  echo "rules_sync_dirty=${_rs_dirty:-0}"
  echo "rules_synced_at=${_rs_at:-}"
  echo "rules_synced_block=${_rs_blk:-}"
  echo "rules_verify_missing=${_rv_miss:-}"
  echo "rules_verify_at=${_rv_at:-}"

  # fix54r10: 慢计数走 30s 缓存（BoxProxy /proc 扫描、connmark
  # iptables -L、daemon.log 全文、observe、BIN --status 都在
  # nora_status_slow_refresh 里）；过期后台刷新，本轮用旧值并标年龄。
  if [ -n "${NORA_STATUS_FRESH:-}" ]; then nora_status_slow_refresh; fi
  nora_status_slow_load
  nora_status_slow_maybe_refresh
  echo "status_slow_age=$_SS_age"
  bp=$_SS_boxproxy
  echo "boxproxy=$bp"
  if [ "$bp" = "present" ]; then
    echo "exemptions=on"
    echo "proxy_found=1"
    echo "proxy_uid=$_SS_proxy_uid"
  else
    echo "exemptions=off"
    echo "proxy_found=0"
    echo "proxy_uid="
  fi
  _stb=$(binary_version); _stv=$(running_version)
  echo "daemon_bin_version=$_stb"
  echo "running_version=$_stv"
  echo "running_version_log=$_SS_running_version_log"
  echo "module_version=$(module_version)"
  if [ -n "$_stv" ] && [ -n "$_stb" ] && [ "$_stv" != "$_stb" ]; then
    echo "daemon_stale=1"
    echo "daemon_stale_note=运行中的守护是 $_stv（pid $(current_pid)），当前二进制是 $_stb"
  else
    echo "daemon_stale=0"
    echo "daemon_stale_note="
  fi
  echo "daemon_pid=$(pidfile_pid)"
  _oo=$(cfg_get_or BLOCK_OBSERVE 1); [ -n "$_oo" ] || _oo=1
  echo "observe_on=$_oo"
  echo "observe_rows=$_SS_observe_rows"
  echo "observe_cols=$_SS_observe_cols"
  echo "observe_sample=$_SS_observe_sample"
  echo "queue_0_drops=$_SS_queue0"
  echo "queue_1_drops=$_SS_queue1"
  echo "connmark_allow_hits=$_SS_connmark_allow"
  echo "connmark_drop_hits=$_SS_connmark_drop"
  echo "connmark_filter_allow_hits=$_SS_connmark_filter_allow"
  echo "verdict_fail=$_SS_verdict_fail"
}

sec_top() {
  # 今日命中排行（blocked_stats，与 LOGGING 无关）。$2=条数。
  stats="$DATA/blocked_stats"
  [ -f "$stats" ] || { echo "none"; return 0; }
  _n=${1:-20}; case "$_n" in ''|*[!0-9]*) _n=20 ;; esac
  grep -v '=' "$stats" 2>/dev/null | awk '{ print $2, $1 }' | sort -k1 -nr | head -n "$_n" | awk '{ print $2, $1 }'
}

# fix54r55: 应用名缓存。自动读取应用列表 (packages.list uid->包名,
# cmd package list packages -f 包名->APK 路径), 守护 app-label 解析
# APK 的 application label (中文优先), 结果缓存 $DATA/app_labels.tsv
# (包名<TAB>apk路径<TAB>epoch<TAB>应用名; 应用名空=负缓存, 1 天内不重试;
# 正缓存 7 天后重解析, 覆盖应用更新改名)。解析失败面板回退包名。
app_label_bin() {
  if [ -x "$BIN" ]; then echo "$BIN"; return 0; fi
  case "$(uname -m 2>/dev/null)" in
    aarch64|arm64) _alb="$MODDIR/bin/nora-adblockd-arm64" ;;
    *) _alb="$MODDIR/bin/nora-adblockd-amd64" ;;
  esac
  [ -x "$_alb" ] && echo "$_alb"
}
app_label_resolve() {
  # $1=包名; 解析并写缓存。调用方已持锁。
  _al_pkg=$1
  _al_cache="$DATA/app_labels.tsv"
  _al_apk=$(cmd package list packages -f "$_al_pkg" 2>/dev/null </dev/null | awk -v p="=$_al_pkg" 'substr($0, length($0)-length(p)+1) == p { sub(/^package:/, ""); sub(/=[^=]*$/, ""); print; exit }')
  if [ -z "$_al_apk" ]; then
    _al_apk=$(pm path "$_al_pkg" 2>/dev/null </dev/null | sed -n 's/^package://p' | head -n 1)
  fi
  _al_label=""
  _al_bin=$(app_label_bin)
  if [ -n "$_al_apk" ] && [ -n "$_al_bin" ]; then
    if command -v timeout >/dev/null 2>&1; then
      _al_label=$(timeout 3 "$_al_bin" app-label "$_al_apk" 2>/dev/null </dev/null | head -n 1)
    else
      _al_label=$("$_al_bin" app-label "$_al_apk" 2>/dev/null </dev/null | head -n 1)
    fi
  fi
  _al_label=$(printf '%s' "$_al_label" | tr '\t\r\n' '   ' | cut -c 1-120)
  _al_now=$(date +%s 2>/dev/null); case "$_al_now" in ''|*[!0-9]*) _al_now=0 ;; esac
  mkdir -p "$DATA" 2>/dev/null
  _al_tmp="$_al_cache.tmp.$$"
  if [ -f "$_al_cache" ]; then
    awk -F '\t' -v p="$_al_pkg" '$1 != p' "$_al_cache" > "$_al_tmp" 2>/dev/null
  else
    : > "$_al_tmp"
  fi
  printf '%s\t%s\t%s\t%s\n' "$_al_pkg" "$_al_apk" "$_al_now" "$_al_label" >> "$_al_tmp"
  mv "$_al_tmp" "$_al_cache" 2>/dev/null || rm -f "$_al_tmp" 2>/dev/null
}

sec_recent() {
  # 数据源 blocked_stats (域名 次数 时间 来源uid, fix54r54 第4列 uid;
  # 旧格式无 uid 为 0)。输出 tab 分隔 (应用名可含空格):
  # 域名<TAB>次数<TAB>时间<TAB>uid<TAB>包名<TAB>应用名
  # 包名查不到为 -; 应用名查不到为空, 面板回退常用名/包名/域名推断。
  stats="$DATA/blocked_stats"
  [ -f "$stats" ] || return 0
  _rn=${1:-30}; case "$_rn" in ''|*[!0-9]*) _rn=30 ;; esac
  _pl=${NORA_PACKAGES_LIST:-/data/system/packages.list}
  [ -f "$_pl" ] || _pl=/dev/null
  _al_cache="$DATA/app_labels.tsv"
  [ -f "$_al_cache" ] || _al_cache=/dev/null
  _recent_awk() {
    awk -F '\t' -v plfile="$_pl" -v cachefile="$_al_cache" -v lim="$_rn" '
      BEGIN {
        while ((getline line < plfile) > 0) {
          n = split(line, a, " ")
          if (n >= 2 && (!(a[2] in pkg) || pkg[a[2]] ~ /^com\.android\./)) pkg[a[2]] = a[1]
        }
        close(plfile)
        while ((getline line < cachefile) > 0) {
          n = split(line, a, "\t")
          if (n >= 4) label[a[1]] = a[4]
        }
        close(cachefile)
      }
      {
        # blocked_stats 是空格分隔, 与 -F tab 不冲突: 手工切
        n = split($0, f, " ")
        if (n < 2 || index(f[1], "=")) next
        if (++c > lim) exit
        uid = (n >= 4 ? f[4] : 0)
        p = (uid in pkg) ? pkg[uid] : "-"
        printf "%s\t%s\t%s\t%s\t%s\t%s\n", f[1], f[2], (n >= 3 ? f[3] : 0), uid, p, (p in label ? label[p] : "")
      }
    ' "$stats" 2>/dev/null
  }
  _rows=$(_recent_awk)
  # 缺应用名的包 (uid>=10000) 同步解析, 最多 8 个, 结果进缓存;
  # 面板超时 8 秒, 单包 cmd+解析约百毫秒级, 缓存命中零开销。
  _now=$(date +%s 2>/dev/null); case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
  _missing=$(printf '%s\n' "$_rows" | awk -F '\t' -v cachefile="$_al_cache" -v now="$_now" '
    BEGIN {
      while ((getline line < cachefile) > 0) {
        n = split(line, a, "\t")
        if (n >= 3) { epoch[a[1]] = a[3]; lab[a[1]] = (n >= 4 ? a[4] : "") }
      }
      close(cachefile)
    }
    $4 >= 10000 && $5 != "-" && !seen[$5]++ {
      if (!($5 in epoch)) { print $5; next }
      age = now - epoch[$5]
      if (lab[$5] == "" && age >= 86400) print $5
      else if (lab[$5] != "" && age >= 604800) print $5
    }
  ' | head -n 8)
  if [ -n "$_missing" ]; then
    _lock="$DATA/.app_labels.lockdir"
    if mkdir "$_lock" 2>/dev/null; then
      for _mp in $_missing; do app_label_resolve "$_mp"; done
      rmdir "$_lock" 2>/dev/null
      _al_cache="$DATA/app_labels.tsv"
      [ -f "$_al_cache" ] || _al_cache=/dev/null
      _rows=$(_recent_awk)
    fi
  fi
  [ -n "$_rows" ] && printf '%s\n' "$_rows"
  return 0
}

sec_log() {
  _ln=${1:-200}
  case "$_ln" in ''|*[!0-9]*) _ln=200 ;; esac
  [ "$_ln" -gt 2000 ] && _ln=2000
  [ "$_ln" -lt 1 ] && _ln=200
  tail -n "$_ln" "$DATA/daemon.log" 2>/dev/null
  return 0
}

sec_get_userwhite() {
  cat "$DATA/user_whitelist.txt" 2>/dev/null </dev/null
}

sec_get_userblock() {
  cat "$DATA/user_blocklist.txt" 2>/dev/null </dev/null
}

sec_sources_status() {
  echo "cloud_source=$(cfg_get CLOUD_SOURCE)"
  if [ -f "$CLOUD_STATUS" ]; then
    cat "$CLOUD_STATUS" </dev/null
  else
    echo "last_update="
    echo "last_success="
    echo "status=never"
    echo "cloud_block=$(count_domains "$LISTDIR/blocklist.txt")"
    echo "cloud_allow=$(count_domains "$LISTDIR/whitelist.txt")"
    echo "cloud_block_wild=$(count_domains "$LISTDIR/block_wildcard.txt")"
    echo "cloud_allow_wild=$(count_domains "$LISTDIR/allow_wildcard.txt")"
    echo "sources_ok=0"
    echo "sources_fail=0"
  fi
}

sec_daemon_state() {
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
}

sec_get_observe() {
  # fix54r2: get-observe 统一输出聚合格式（与 panel-data observe 段
  # 相同）：rows=<n> / b=<小时>;t=<总数> / r=<小时>;d=<域名>;c=<次数>;
  # u=<uid>;p=<包名>。旧版逐行 epoch=... 前端刷新路径解析不了、趋势图
  # 变空（审查 P2）。逐行实现保留在下面备查，不再被调用。
  sec_observe_brief
  return 0
  # 1.4.0：一行一个域名记录，字段之间用 **分号** 分隔，
  #   epoch=499045;hour=2026-12-06 13;domain=a.com;uid=10374;pkg=;count=1
  #
  # 为什么不用空格/制表符：面板的 parseKV 是「整段输出 → 一个对象」的
  # 逐行 key=value 解析器，一行里塞多个 k=v 时它只会取到第一个键，
  # 其余全部丢失（真机上就是「文件里有 501 行，一行都没解析出来」）。
  # 分号不会出现在域名里，单行仍是 k=v 序列，前端用同一个解析器逐段切。
  [ -f "$DATA/block_observe.tsv" ] || { echo "none"; return 0; }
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
}

sec_observe_brief() {
  # 1.4.1-beta2：面板趋势用的**聚合**输出。旧版把 block_observe.tsv 末尾
  # 3000 行的每一条都吐给前端（实测 1502 行 / 131 KB），前端再 split 一遍、
  # 再按小时聚合一遍--切 tab 的那一次长任务主要就耗在这里。
  # 现在 awk 一趟同时算出每小时总数与该小时 Top10，面板只拿到约 264 行
  # （≈8 KB），前端不再聚合、不再逐行解析 1500 行。
  # 输出：rows=<解析到的行数> / b=<小时>;t=<该小时总次数>
  #       r=<小时>;d=<域名>;c=<次数>;u=<uid>;p=<包名>
  [ -f "$DATA/block_observe.tsv" ] || { echo "rows=0"; return 0; }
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
    NF == 5 { h = $2; d = $3; u = $4; c = $5 + 0 }
    NF == 4 { h = $1; d = $2; u = $3; c = $4 + 0 }
    NF != 4 && NF != 5 { next }
    {
      if (h == "") next
      rows++
      tot[h] += c
      k = h SUBSEP d
      cnt[k] += c
      if (!(k in ku)) ku[k] = u
    }
    END {
      printf "rows=%d\n", rows
      for (h in tot) printf "b=%s;t=%d\n", h, tot[h]
      for (h in tot) {
        for (i = 1; i <= 10; i++) { bt[i] = -1; bd[i] = ""; bu[i] = "" }
        for (k in cnt) {
          split(k, pp, SUBSEP)
          if (pp[1] != h) continue
          v = cnt[k]
          if (v <= bt[10]) continue
          for (i = 10; i >= 1; i--) {
            if (v > bt[i]) { bt[i + 1] = bt[i]; bd[i + 1] = bd[i]; bu[i + 1] = bu[i]; bt[i] = v; bd[i] = pp[2]; bu[i] = ku[k] }
          }
        }
        for (i = 1; i <= 10 && bd[i] != ""; i++)
          printf "r=%s;d=%s;c=%d;u=%s;p=%s\n", h, bd[i], bt[i], bu[i], pkg[bu[i]]
      }
    }
  '
}

sec_appeals() {
  tail -n 500 "$DATA/appeals.log" 2>/dev/null </dev/null
}

sec_conn_log() {
  # 连接日志（1.3.4 N4）：只读 tail，默认最近 200 条。
  _n=${1:-200}; case "$_n" in ''|*[!0-9]*) _n=200 ;; esac
  tail -n "$_n" "$DATA/conn.log" 2>/dev/null
}

# ---- 分区函数结束 ----

# fix54r11: 写操作清 panel core 缓存，下一次取数必是新值。
case "$1" in
  panel-data|panel-probe|panel-log|status|status-slow-refresh|iprev-status|iprev-diag|diag|get-*|*-status|*-check|recent|top|log|conn-log) ;;
  *) rm -f "$DATA/.panel_core.cache" "$DATA/.panel_tools.cache" 2>/dev/null ;;
esac

case "$1" in
dot-precheck)
  # 开启 DOT_FILTER 前的自检：系统私人 DNS 若正指向我们将要拦的端点，
  # 开了就是「连上了但没网」（Android 私人 DNS 是 fail-closed，不回退 53）。
  # 查的不只是 doh_hosts.txt：云端黑名单（1.3.0 起含 dns.google 等 DoH
  # 端点）与我的拦截同样会拦住 DoT 握手，所以三张拦截表都查；但我的放行
  # 与安全白名单能救回来（与守护 Blocked() 的优先级一致），先查放行。
  _in_list() { # $1=域名 $2=文件：精确命中或属于表内某域的子域
    [ -f "$2" ] && awk -v d="$1" '
      { sub(/#.*/, ""); gsub(/[ \t\r]/, ""); sub(/^!/, ""); if ($0 == "") next
        if ($0 == d || (length($0) < length(d) && substr(d, length(d)-length($0)) == "."$0)) hit = 1 }
      END { exit(hit ? 0 : 1) }' "$2"
  }
  _in_wild() { # $1=域名 $2=allow_wildcard.txt：简单通配（* -> .*，? -> .）
    [ -f "$2" ] || return 1
    LC_ALL=C awk -v d="$1" '
      { sub(/#.*/, ""); gsub(/[ \t\r]/, ""); sub(/^!/, ""); if ($0 == "") next
        p = $0
        gsub(/[.]/, "[.]", p); gsub(/\*/, ".*", p); gsub(/\?/, ".", p)
        if (d ~ "^" p "$") hit = 1 }
      END { exit(hit ? 0 : 1) }' "$2"
  }
  pd=$(settings get global private_dns_specifier 2>/dev/null | tr -d ' \r\n')
  pd=${pd%.} # fix54r46: 尾点归一化
  pm=$(settings get global private_dns_mode 2>/dev/null | tr -d ' \r\n')
  case "$pm" in hostname) ;; *) echo "ok: private_dns_mode=$pm（非 hostname，无断网风险）"; exit 0 ;; esac
  case "$pd" in ''|null)
    echo "warn: private_dns_mode=hostname 但没有 specifier，系统可能用自动模式"
    exit 0 ;;
  esac
  if _in_list "$pd" "$DATA/user_whitelist.txt" || _in_list "$pd" "$DATA/safety_whitelist.txt" \
     || _in_wild "$pd" "$DATA/safety_whitelist.txt" \
     || _in_wild "$pd" "$LISTDIR/allow_wildcard.txt"; then
    echo "ok: 系统私人 DNS = $pd（在放行名单/通配符里，不会被拦）"
    exit 0
  fi
  for _f in "$DATA/doh_hosts.txt" "$LISTDIR/blocklist.txt" "$DATA/user_blocklist.txt"; do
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
  # 1.4.2-fix54：缺表不再直接报错。面板打开「DoH 拦截」时表可能是空的（新装、清过云端），
  # 先用内置已知 DoH 端点 + 云端拦截名单里的 dns/doh/dot 域名生成一份，再走正常校验。
  if [ ! -s "$DATA/doh_hosts.txt" ]; then
    echo "$(nora_now) doh-check: 缺端点表，自动生成一份" >> "$DATA/daemon.log" 2>/dev/null
    {
      echo "# 由 nora-adblockd 自动生成（1.4.2-fix54）；可在设置里编辑"
      printf '%s\n' dns.google cloudflare-dns.com mozilla.cloudflare-dns.com dns.quad9.net \
        dns.nextdns.io doh.pub doh.360.cn dot.pub dns.alidns.com doh.tencent.com \
        dns.adguard.com dns.adguard-dns.com doh.opendns.com dns.google.com \
        sm2.doh.pub doh.onedns.net dot.onedns.net dot.360.cn freedns.controld.com \
        dns0.eu open.dns0.eu zero.dns0.eu kids.dns0.eu doh.sb dns.blokada.org \
        private.canadianshield.cira.ca protected.canadianshield.cira.ca \
        family.canadianshield.cira.ca doh.familyshield.opendns.com basic.rethinkdns.com
      sed 's/^!//' "$LISTDIR/blocklist.txt" 2>/dev/null | grep -aiE '(^|\.)(dns|doh|dot)[.-][a-z0-9.-]+$' | head -n 2000 # fix54r46: 剥 $important 标记
    } | awk 'NF && $0 !~ /^#/ { gsub(/^[ \t]+|[ \t]+$/, ""); if (!seen[$0]++) print }' > "$DATA/doh_hosts.tmp.$$" 2>/dev/null
    { echo "# 由 nora-adblockd 自动生成（1.4.2-fix54）；可在设置里编辑"; cat "$DATA/doh_hosts.tmp.$$" 2>/dev/null </dev/null; } > "$DATA/doh_hosts.txt.tmp.$$" \
      && mv "$DATA/doh_hosts.txt.tmp.$$" "$DATA/doh_hosts.txt"
    rm -f "$DATA/doh_hosts.tmp.$$" "$DATA/doh_hosts.txt.tmp.$$" 2>/dev/null
  fi
  [ -s "$DATA/doh_hosts.txt" ] || { echo "error: 端点表生成失败（blocklist.txt 可能还没拉下来，先在云端规则里点一次立即更新）"; exit 1; }
  # fix54r2: 与 config-import 共用 doh_hosts_bad/doh_nets_bad 同一套校验。
  err=$(doh_hosts_bad "$DATA/doh_hosts.txt")
  [ -z "$err" ] && err=$(doh_nets_bad "$DATA/doh_nets.txt")
  if [ -n "$err" ]; then echo "error: $err"; exit 1; fi
  _h=$(count_domains "$DATA/doh_hosts.txt")
  _n=$(grep -cvE '^[[:space:]]*(#|$)' "$DATA/doh_nets.txt" 2>/dev/null)
  case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
  { echo "hosts=$_h"; echo "nets=$_n"; echo "checked=$(nora_now)"; } > "$DATA/doh_state.tmp.$$" && mv "$DATA/doh_state.tmp.$$" "$DATA/doh_state.txt"
  echo "ok hosts=$_h nets=$_n"
  ;;
doh-watch) sec_doh_watch "$2" ;;
get-doh) sec_get_doh ;;
self-check) sec_self_check ;;
diag-export)
  # 打包现场；默认不含我的名单（含隐私），--with-lists 才带。
  _with=0; [ "$2" = "--with-lists" ] && _with=1
  # fix54r2: conn/observe/doh_watch 日志含上网痕迹，默认不导出，
  # --with-lists（或 --with-logs）才带（审查 P2）。
  [ "$2" = "--with-logs" ] && _with=1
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
  [ "$_with" = "1" ] && head -300 "$DATA/doh_watch.log" > "$_tmp/doh_watch.log.head" 2>/dev/null
  { echo "# mangle"; iptables -w 5 -t mangle -S NORA_ADBLOCK 2>/dev/null; echo "# filter"; iptables -w 5 -t filter -S NORA_ADBLOCK_REJ 2>/dev/null; } > "$_tmp/iptables.v4.txt"
  { echo "# mangle"; ip6tables -w 5 -t mangle -S NORA_ADBLOCK 2>/dev/null; echo "# filter"; ip6tables -w 5 -t filter -S NORA_ADBLOCK_REJ 2>/dev/null; } > "$_tmp/iptables.v6.txt"
  # 诊断要能看到 OUTPUT 跳转在不在、计数器多少：只导出自建链的 -S 看不见
  # 这个缺口（1.3.2 真机包就是这么漏掉的）。
  { echo "# OUTPUT v4"; iptables -w 5 -S OUTPUT 2>/dev/null; echo "# OUTPUT v6"; ip6tables -w 5 -S OUTPUT 2>/dev/null; } > "$_tmp/iptables.output.txt"
  { echo "# mangle"; iptables -w 5 -t mangle -L NORA_ADBLOCK -v -n 2>/dev/null; echo "# filter"; iptables -w 5 -t filter -L NORA_ADBLOCK_REJ -v -n 2>/dev/null; } > "$_tmp/iptables.counters.v4.txt"
  { echo "# mangle"; ip6tables -w 5 -t mangle -L NORA_ADBLOCK -v -n 2>/dev/null; echo "# filter"; ip6tables -w 5 -t filter -L NORA_ADBLOCK_REJ -v -n 2>/dev/null; } > "$_tmp/iptables.counters.v6.txt"
  cp -f "$MODDIR/module.prop" "$_tmp/module.prop" 2>/dev/null
  uname -a > "$_tmp/uname.txt" 2>/dev/null
  # 1.3.4 M2：补重启与版本对账的关键文件；process.txt 把 pidfile、
  # pid、exe、cmdline、启动 ticks、二进制 sha256、ps 快照放一起，
  # 一眼能看出“模块版本”与“实际在跑的进程”是不是同一个。
  cp -f "$DATA/rules.meta" "$DATA/restart.result" "$_tmp/" 2>/dev/null
  [ "$_with" = "1" ] && cp -f "$DATA/conn.log" "$DATA/block_observe.tsv" "$_tmp/" 2>/dev/null
  sh "$0" daemon-state > "$_tmp/daemon-state.txt" 2>/dev/null
  sh "$0" dot-source > "$_tmp/dot-source.txt" 2>/dev/null
  cp -f /proc/net/netfilter/nfnetlink_queue "$_tmp/nfnetlink_queue.txt" 2>/dev/null
  {
    echo "pidfile=$(cat "$DATA/daemon.pid" 2>/dev/null </dev/null)"
    _pp=$(pidfile_pid)
    echo "pid=$_pp"
    if [ -n "$_pp" ] && [ -d "/proc/$_pp" ]; then
      echo "exe=$(readlink "/proc/$_pp/exe" 2>/dev/null)"
      echo "cmdline=$(tr '\0' ' ' < "/proc/$_pp/cmdline" 2>/dev/null)"
      echo "start_ticks=$(sed 's/^.*) //' "/proc/$_pp/stat" 2>/dev/null | awk '{print $20}')"
      echo "stat=$(cat "/proc/$_pp/stat" 2>/dev/null </dev/null)"
    fi
    echo "binary_sha256=$(sha256sum "$BIN" 2>/dev/null | awk '{print $1}')"
    ps -o pid,ppid,etime,args -p "$_pp" 2>/dev/null
  } > "$_tmp/process.txt" 2>/dev/null
  [ "$_with" = "1" ] && cp -f "$DATA/user_whitelist.txt" "$DATA/user_blocklist.txt" "$_tmp/" 2>/dev/null
  # 1.5.1-r4 诊断全面化：这次下载故障靠猜 PATH/curl 猜了两轮。
  # 环境、云端状态、目录、网络、更多日志一次打包。
  {
    echo "date=$(date '+%Y-%m-%d %H:%M:%S %s' 2>/dev/null) uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
    echo "id=$(id 2>/dev/null)"
    echo "PATH=$PATH"
    echo "shell=$0"
    for _t in curl wget busybox tar gzip sha256sum iptables ip6tables ipset; do
      echo "$_t=$(command -v $_t 2>/dev/null || echo MISSING)"
    done
    echo "curl_version=$(curl --version 2>/dev/null | head -n 2 | tr '\n' ' ')"
    curl -sS --compressed --proto =https --proto-redir =https --max-filesize 8388608 --connect-timeout 1 --max-time 2 -o /dev/null https://127.0.0.1:1/ >/dev/null 2>"$_tmp/.curl_preflight.err"
    echo "curl_preflight_rc=$? err=$(head -c 200 "$_tmp/.curl_preflight.err" 2>/dev/null)"
    rm -f "$_tmp/.curl_preflight.err"
    echo "wget_version=$(wget --version 2>&1 | head -n 1)"
    echo "daemon_version=$("$BIN" --version 2>/dev/null)"
    echo "ksud=$(/data/adb/ksud --version 2>/dev/null || echo unknown)"
    echo "android=$(getprop ro.build.version.release 2>/dev/null) sdk=$(getprop ro.build.version.sdk 2>/dev/null) model=$(getprop ro.product.model 2>/dev/null)"
    echo "fingerprint=$(getprop ro.build.fingerprint 2>/dev/null)"
    df -h /data 2>/dev/null | tail -n 1
  } > "$_tmp/env.txt" 2>/dev/null
  {
    for _f in cloud_status.txt cloud_progress.txt rules_sync.state rule_sources.txt .src_last_ok ipblock.state ipblock.apply ipblock.backend boxproxy.state; do
      echo "== $_f"; cat "$DATA/$_f" 2>/dev/null | head -c 4000; echo
    done
    echo "== src_probe_ms_direct.cache"; cat "$DATA/src_probe_ms_direct.cache" 2>/dev/null
    echo "== src_probe_ms_proxy.cache"; cat "$DATA/src_probe_ms_proxy.cache" 2>/dev/null
  } > "$_tmp/cloud.txt" 2>/dev/null
  {
    echo "== MODDIR $MODDIR"; ls -la "$MODDIR" 2>/dev/null
    echo "== DATA $DATA"; ls -la "$DATA" 2>/dev/null
    echo "== modules"; ls -la /data/adb/modules/ 2>/dev/null
    echo "== modules_update"; ls -la /data/adb/modules_update/ 2>/dev/null
    echo "== modules_update/nora_adblock"; ls -la /data/adb/modules_update/nora_adblock/ 2>/dev/null
    echo "== restore backup"; ls -la /data/adb/.nora_adblock_restore/ /data/adb/.nora_adblock_restore/module/ 2>/dev/null
    echo "== post-fs-data.d"; ls -la /data/adb/post-fs-data.d/ 2>/dev/null
    echo "== service.d"; ls -la /data/adb/service.d/ 2>/dev/null
  } > "$_tmp/dirs.txt" 2>/dev/null
  {
    echo "private_dns_mode=$(settings get global private_dns_mode 2>/dev/null)"
    echo "private_dns_specifier=$(settings get global private_dns_specifier 2>/dev/null)"
    echo "== ip addr"; ip addr 2>/dev/null | head -n 60
    echo "== ip route"; ip route 2>/dev/null | head -n 30
    echo "== ip -6 route"; ip -6 route 2>/dev/null | head -n 30
    echo "== proxy env"; env 2>/dev/null | grep -i proxy
    echo "== boxproxy proc"; ps -A 2>/dev/null | grep -i boxproxy | grep -v grep
  } > "$_tmp/net.txt" 2>/dev/null
  for _l in panel.log panel_perf.log ipblock.log update-rules.log install.log daemon.stderr migrate.log conn.log appeals.log; do
    [ -f "$DATA/$_l" ] && tail -c 100000 "$DATA/$_l" > "$_tmp/$_l.tail" 2>/dev/null
  done
  # fix54r2: 导出文件名加随机后缀，同秒两次导出不再互相覆盖，
  # 也不让别的 App 预占同名文件（审查 P2）。
  _tar="$_out/nora-diag-$_ts-$(nora_rand_token).tar.gz"
  if ! tar -czf "$_tar" -C "$_tmp" . 2>/dev/null; then
    _tar="${_tar%.gz}"
    tar -cf "$_tar" -C "$_tmp" . 2>/dev/null || { rm -rf "$_tmp"; echo "error: tar failed"; exit 1; }
  fi
  rm -rf "$_tmp"
  _sha=$(sha256sum "$_tar" 2>/dev/null | awk '{print $1}')
  echo "ok:$_tar sha256:$_sha"
  ;;
status) sec_status; nora_ipblk_status ;;
# fix54r2: top/recent/log 传参（旧版 top 500 参数没传下去，展开全部
# 最多 20 条，审查 P2）。
top) sec_top "$2" ;;
recent) sec_recent "$2" ;;
log) sec_log "$2" ;;
allow)
  d=$(printf '%s' "$2" | tr 'A-Z' 'a-z' | sed 's|^https\?://||; s|/.*$||; s|:.*$||; s|\.$||')
  case "$d" in
    ''|*[!a-z0-9.-]*|.*|*..*|*.) echo "error: bad domain"; exit 1 ;;
  esac
  case "$d" in *.*) ;; *) echo "error: bad domain"; exit 1 ;; esac
  # fix54r2: 查-追加进短锁 + 追加前保证末尾换行（审查 P2）：并发
  # allow 不再重复写/粘行。
  nora_file_lock_acquire userwhite || { echo "error: list busy"; exit 1; }
  touch "$DATA/user_whitelist.txt"
  if grep -Fxq "$d" "$DATA/user_whitelist.txt"; then
    nora_file_lock_release
    nora_reload_trigger # fix54r7: 已在名单也催守护确认加载
    echo "ok: already reload=trigger eta_s=2"
  else
    nora_ensure_trailing_newline "$DATA/user_whitelist.txt"
    echo "$d" >> "$DATA/user_whitelist.txt"
    # fix54r9: 写后回读校验——真机 allow 8 条后文件为空且无人报错。
    # 写不进去（权限/空间/只读）必须当场 error，不假报 ok。
    if ! grep -Fxq "$d" "$DATA/user_whitelist.txt" 2>/dev/null; then
      nora_file_lock_release
      echo "error: allow write failed (check $DATA/user_whitelist.txt permission/space)"
      exit 1
    fi
    chmod 644 "$DATA/user_whitelist.txt" 2>/dev/null
    rm -f "$DATA/counts.env" # §11：名单变了，计数缓存失效
    nora_file_lock_release
    nora_reload_trigger # fix54r7
    echo "ok reload=trigger eta_s=2"
  fi
  ;;
get-userwhite) sec_get_userwhite ;;
get-userblock) sec_get_userblock ;;
save-userwhite|save-userblock)
  if [ "$1" = "save-userwhite" ]; then target="$DATA/user_whitelist.txt"; kind=white
  else target="$DATA/user_blocklist.txt"; kind=block; fi
  tmp="$target.tmp.$$"
  if printf '%s' "$2" | base64 -d > "$tmp" 2>/dev/null && [ "$(wc -c < "$tmp")" -lt 262144 ] && { [ -s "$tmp" ] || [ -z "$2" ]; }; then
    # §2：校验与归一化走 validate_list（与 list-commit 共用一份）；
    # 拦截名单里含 @@|| 例外行时直接报错，文件不动。
    if validate_list "$kind" "$tmp"; then
      # fix54r9: 非空名单被存成空（面板误读空后保存）先备份 .bak
      if [ -s "$target" ] && ! grep -qvE '^[[:space:]]*(#|$)' "$tmp" 2>/dev/null; then
        cp -f "$target" "$target.bak" 2>/dev/null
        echo "$(nora_now) save-user$kind: emptied non-empty list, backup $target.bak" >> "$DATA/daemon.log" 2>/dev/null
      fi
      mv "$tmp" "$target"
      rm -f "$DATA/counts.env" # §11：名单变了，计数缓存失效
      nora_reload_trigger # fix54r7
      echo "ok reload=trigger eta_s=2"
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
  # §3：分块上传--单块 base64 ≤ 6000 字符，绕开单参数 128KB 上限。
  # 旧 save-user* 保留（≤96KB 名单仍可用），新面板走这套。
  # kind=white → user_whitelist.txt；kind=block → user_blocklist.txt；
  # kind=doh → doh_hosts.txt（DoH 端点表，按 block 语义校验纯域名）。
  # doh_hosts.txt 改完约 2 秒内热重载（fix54r7 小名单 fastTick）；doh_nets.txt 没有面板编辑器，
  # 手改后守护 fastTick 看 mtime 变了就重下发规则（约 2 秒）。
  kind="$2"
  case "$kind" in white|block|doh) ;; *) echo "error: bad kind"; exit 1 ;; esac
  UP="$DATA/.upl"
  mkdir -p "$UP" || { echo "error: no tmpdir"; exit 1; }
  # 同一 kind 的上传是 begin→chunk*→commit 的多进程事务；用目录锁把
  # 两个面板/两个标签页的块串行化，避免 b64 交错拼坏名单。锁带时间戳，
  # 进程崩溃遗留的锁 10 分钟后可被下一次 begin 接管。
  # fix54r2: list 锁 token 化（审查 P1-15）。begin/chunk/commit 是
  # 多进程事务，token 存锁里：chunk 刷新心跳、commit 收尾删锁前都
  # 先比对 token 仍是本会话那把，防止 stale 接管后旧会话删新锁。
  # stale 阈值 600s 从最后一次 chunk 心跳算，显著大于块间间隔。
  list_lock_acquire() {
    _lk="$UP/$1.lock"
    if mkdir "$_lk" 2>/dev/null; then
      date +%s > "$_lk/ts" 2>/dev/null
      nora_rand_token > "$_lk/token" 2>/dev/null
      return 0
    fi
    _ts=$(cat "$_lk/ts" 2>/dev/null </dev/null)
    case "$_ts" in ''|*[!0-9]*) _ts=0 ;; esac
    _now=$(date +%s 2>/dev/null)
    case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
    if [ "$_ts" = "0" ] || { [ "$_now" -gt 0 ] && [ $((_now - _ts)) -gt 600 ]; }; then
      _old_tok=$(cat "$_lk/token" 2>/dev/null </dev/null)
      _old_ts=$(cat "$_lk/ts" 2>/dev/null </dev/null)
      if [ "$_old_ts" = "$_ts" ] && [ "$(cat "$_lk/token" 2>/dev/null </dev/null)" = "$_old_tok" ]; then
        mv "$_lk" "$_lk.stale.$$" 2>/dev/null && rm -rf "$_lk.stale.$$" 2>/dev/null
      fi
      mkdir "$_lk" 2>/dev/null || return 1
      date +%s > "$_lk/ts" 2>/dev/null
      nora_rand_token > "$_lk/token" 2>/dev/null
      return 0
    fi
    return 1
  }
  list_lock_release() { # $1=kind $2=期望 token
    _lk="$UP/$1.lock"
    [ -n "$2" ] && [ "$(cat "$_lk/token" 2>/dev/null </dev/null)" = "$2" ] && rm -rf "$_lk" 2>/dev/null
    return 0
  }
  case "$1" in
    list-begin)
      list_lock_acquire "$kind" || { echo "error: list busy"; exit 1; }
      : > "$UP/$kind.b64" || { list_lock_release "$kind" "$(cat "$UP/$kind.lock/token" 2>/dev/null </dev/null)"; echo "error: no tmpdir"; exit 1; }
      echo "ok" ;;
    list-chunk)
      [ -d "$UP/$kind.lock" ] || { echo "error: no upload session"; exit 1; }
      # fix54r2: 每块刷新心跳，stale 从最后活动算起。
      date +%s > "$UP/$kind.lock/ts" 2>/dev/null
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
      _lk_tok=$(cat "$_lk/token" 2>/dev/null </dev/null)
      # fix54r2: 收尾删锁前验 token（见 list_lock_release）。
      trap 'list_lock_release "$kind" "$_lk_tok"' EXIT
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
          # fix54r9: 同 save-user*，非空存空先备份 .bak 防误清
          if [ -s "$target" ] && ! grep -qvE '^[[:space:]]*(#|$)' "$tmp" 2>/dev/null; then
            cp -f "$target" "$target.bak" 2>/dev/null
            echo "$(nora_now) list-commit $2: emptied non-empty list, backup $target.bak" >> "$DATA/daemon.log" 2>/dev/null
          fi
          if mv "$tmp" "$target"; then
            rm -f "$DATA/counts.env" # §11：名单变了，计数缓存失效
            nora_reload_trigger # fix54r7: user/doh 小名单约 2 秒生效
            echo "ok reload=trigger eta_s=2"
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
    cat "$SOURCES" </dev/null
  elif [ -f "$MODDIR/data/rule_sources.txt" ]; then
    cat "$MODDIR/data/rule_sources.txt" </dev/null
  else
    echo "error: no rule_sources.txt"
    exit 1
  fi
  ;;
save-sources)
  # fix54r2: tmp 带 $$；base64 单独解码查退出码（旧版管道接 tr，
  # 退出码是 tr 的，解码失败也当成功，审查 P2）；接受 mirror 行
  # （包内默认源表就是 mirror 格式，旧版保存必失败）。
  tmp="$SOURCES.tmp.$$"
  tmp_raw="$SOURCES.raw.$$"
  if ! printf '%s' "$2" | base64 -d > "$tmp_raw" 2>/dev/null; then
    rm -f "$tmp" "$tmp_raw"
    echo "error: decode failed"
    exit 1
  fi
  tr -d '\r' < "$tmp_raw" > "$tmp" 2>/dev/null
  rm -f "$tmp_raw"
  if [ "$(wc -c < "$tmp" 2>/dev/null | tr -d ' ')" -lt 65536 ]; then
    # 每行非空非注释必须是 "block|allow https://..." 主源，或
    # "mirror block|allow https://... <线路名>"（线路名白名单字符，
    # 与 update-rules-bg --source 校验一致）；至少一条主源。
    nsrc=$(grep -c -E '^(block|allow) https://[^[:space:]]+$' "$tmp" 2>/dev/null | tr -d ' ')
    case "$nsrc" in ''|*[!0-9]*) nsrc=0 ;; esac
    if [ "$nsrc" -ge 1 ] && ! grep -v -e '^[[:space:]]*$' -e '^[[:space:]]*#' "$tmp" \
         | grep -vq -E '^(block|allow) https://[^[:space:]]+$|^mirror (block|allow) https://[^[:space:]]+ [A-Za-z0-9._-]+$'; then
      mv "$tmp" "$SOURCES"
      echo "ok"
    else
      rm -f "$tmp"
      echo "error: bad sources (need 'block|allow https://...' or 'mirror block|allow https://... name' lines only)"
      exit 1
    fi
  else
    rm -f "$tmp"
    echo "error: sources too big"
    exit 1
  fi
  ;;
sources-status) sec_sources_status ;;
probe-sources)
  # 1.4.1-fix 多镜像测速: 每个 block/allow 主源与每条 mirror 各发一次 1KB
  # 范围请求, 输出 TSV: kind<TAB>name<TAB>url<TAB>ms (-1=失败)。面板按线路
  # 合并显示, 选中的 name 通过 update-rules --source 传回来。
  _psrc="$DATA/.sources_view.$$"
  _build_view() {
    _bv_out=$1
    : > "$_bv_out"
    for _bv_f in "$MODDIR/data/rule_sources.txt" "$SOURCES"; do
      [ -f "$_bv_f" ] || continue
      while IFS= read -r _bv_l || [ -n "$_bv_l" ]; do
        _bv_l=$(printf '%s' "$_bv_l" | tr -d '\r')
        case "$_bv_l" in ''|'#'*) continue ;; esac
        case "$_bv_l" in
          'mirror '*) _bv_r=${_bv_l#mirror }; _bv_u=${_bv_r#* } ;;
          'block '*|'allow '*) _bv_u=${_bv_l#* } ;;
          *) continue ;;
        esac
        case "$_bv_u" in 'https://'*) ;; *) continue ;; esac
        _bv_dup=0
        while IFS= read -r _bv_e; do
          case "$_bv_e" in
            'mirror '*) _bv_r2=${_bv_e#mirror }; _bv_u2=${_bv_r2#* } ;;
            *) _bv_u2=${_bv_e#* } ;;
          esac
          [ "$_bv_u2" = "$_bv_u" ] && { _bv_dup=1; break; }
        done < "$_bv_out"
        [ "$_bv_dup" = "1" ] && continue
        printf '%s\n' "$_bv_l" >> "$_bv_out"
      done < "$_bv_f"
    done
  }
  _build_view "$_psrc"
  if [ ! -s "$_psrc" ]; then echo "error: no rule_sources.txt"; exit 1; fi
  if ! command -v curl >/dev/null 2>&1; then echo "error: curl not found"; exit 1; fi
  # r41 自动优先直连：先直连测速，任一线路通就用直连结果；
  # 直连全灭才探代理并经代理重测（旧版代理可用就走代理测速，
  # 与更新直连优先不一致、还白走代理流量）。
  _ptmp="$DATA/.probe_src.$$"
  rm -rf "$_ptmp" 2>/dev/null; mkdir -p "$_ptmp" 2>/dev/null
  _ps_route=direct
  unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
  # r40: 先收集条目（kind<TAB>name<TAB>url），同名线路只探一次
  # （优先 block 地址，allow 同主机同线路复用 ms，与 update-rules
  # 测速口径一致），6 线并行、connect 2s/max 3s，整轮封顶约
  # 2+3=5 秒（旧版 12 条串行 connect 4s/max 6s，死线吃 72 秒）。
  : > "$_ptmp/entries.txt"
  while IFS= read -r _pl || [ -n "$_pl" ]; do
    _pl=$(printf '%s' "$_pl" | tr -d '\r')
    case "$_pl" in ''|'#'*) continue ;; esac
    case "$_pl" in
      'mirror '*)
        _prest=${_pl#mirror }
        _pk=${_prest%% *}
        _prest=${_prest#* }
        _pu=${_prest%% *}
        _pn=${_prest#* }
        [ "$_pn" = "$_pu" ] && _pn=$(printf '%s' "$_pu" | sed -e 's#^https://##' -e 's#/.*##')
        ;;
      'block '*|'allow '*)
        _pk=${_pl%% *}; _pu=${_pl#* }; _pn=primary
        ;;
      *) continue ;;
    esac
    case "$_pu" in 'https://'*) ;; *) continue ;; esac
    case "$_pn" in ''|*[!A-Za-z0-9._-]*) continue ;; esac
    printf '%s\t%s\t%s\n' "$_pk" "$_pn" "$_pu" >> "$_ptmp/entries.txt"
  done < "$_psrc"
  rm -f "$_psrc" 2>/dev/null
  # 每名一条探针地址：block 优先，没有 block 才用 allow。
  awk -F"\t" '{ if (!($2 in u) || $1=="block") u[$2]=$3; if (!($2 in seen)) {seen[$2]=1; ord[++n]=$2} }
    END { for (i=1;i<=n;i++) printf "%s\t%s\n", ord[i], u[ord[i]] }' \
    "$_ptmp/entries.txt" > "$_ptmp/probe_list.txt" 2>/dev/null
  _ps_run() { # $1=route
  _ps_pids=""
  while IFS="$(printf '\t')" read -r _pn _pu; do
    [ -n "$_pu" ] || continue
    _ps_safe=$(printf '%s' "$_pn" | tr -c 'A-Za-z0-9._-' '_')
    (
      # fix54r2: 测速查 HTTP 状态（审查 P1-16）：404 响应最快也不能
      # 当最优线路；非 2xx/3xx 一律记 -1。--proto 限 https 不降级。
      if [ "$1" = "proxy" ]; then
        _pres=$(curl -sL --proto =https --proto-redir =https -o /dev/null --connect-timeout 2 -m 3 -r 0-1023 --proxy http://127.0.0.1:7890 -w '%{http_code} %{time_total}' "$_pu" 2>/dev/null)
      else
        _pres=$(curl -sL --proto =https --proto-redir =https -o /dev/null --connect-timeout 2 -m 3 -r 0-1023 --noproxy '*' -w '%{http_code} %{time_total}' "$_pu" 2>/dev/null)
      fi
      _pcode=${_pres%% *}; _ptime=${_pres##* }
      case "$_pcode" in 2??|3??) _pms=$(printf '%s' "$_ptime" | awk '{printf "%d", $1*1000}') ;; *) _pms=-1 ;; esac
      case "$_pms" in ''|*[!0-9-]*) _pms=-1 ;; esac
      printf '%s %s\n' "$_pn" "$_pms" > "$_ptmp/ms_${_ps_safe}.txt"
    ) &
    _ps_pids="$_ps_pids $!"
  done < "$_ptmp/probe_list.txt"
  for _ps_p in $_ps_pids; do wait "$_ps_p" 2>/dev/null; done
  }
  _ps_run direct
  _ps_any=$(awk '$2>=0{c++} END{print c+0}' "$_ptmp"/ms_*.txt 2>/dev/null </dev/null)
  case "$_ps_any" in ''|*[!0-9]*) _ps_any=0 ;; esac
  if [ "$_ps_any" = "0" ]; then
    _ps_i=0; _ps_pids=""
    for _ps_u in https://cdn.jsdelivr.net/ https://quantil.jsdelivr.net/ https://rules.1006.ccwu.cc/; do
      _ps_i=$((_ps_i + 1))
      ( curl -s --proto =https --proto-redir =https -o /dev/null --connect-timeout 1 -m 2 --proxy http://127.0.0.1:7890 -w "%{http_code}" "$_ps_u" > "$_ptmp/route_$_ps_i.txt" 2>/dev/null ) &
      _ps_pids="$_ps_pids $!"
    done
    for _ps_p in $_ps_pids; do wait "$_ps_p" 2>/dev/null; done
    for _ps_f in "$_ptmp"/route_*.txt; do
      [ -f "$_ps_f" ] || continue
      _ps_c=$(head -c 16 "$_ps_f" </dev/null 2>/dev/null)
      case "$_ps_c" in ''|000) ;; *) _ps_route=proxy; break ;; esac
    done
    if [ "$_ps_route" = "proxy" ]; then
      export http_proxy="http://127.0.0.1:7890" https_proxy="http://127.0.0.1:7890" HTTP_PROXY="http://127.0.0.1:7890" HTTPS_PROXY="http://127.0.0.1:7890"
      _ps_run proxy
    fi
  fi
  cat "$_ptmp"/ms_*.txt 2>/dev/null </dev/null | head -c 65536 > "$_ptmp/ms.txt"
  awk -F"\t" 'NR==FNR { split($0,a," "); ms[a[1]]=a[2]; next }
    { m=($2 in ms) ? ms[$2] : -1; printf "%s\t%s\t%s\t%s\n", $1, $2, $3, m }' \
    "$_ptmp/ms.txt" "$_ptmp/entries.txt" > "$_ptmp/result.txt" 2>/dev/null
  cat "$_ptmp/result.txt" </dev/null
  # r40 结果缓存（10 分钟）：面板重复打开/非强制测速直接回缓存；
  # 同时写 update-rules 的 ms 缓存，面板测完紧接着更新不用重测。
  _ps_epoch=$(date '+%s' 2>/dev/null); case "$_ps_epoch" in ''|*[!0-9]*) _ps_epoch=0 ;; esac
  { printf '# %s %s\n' "$_ps_epoch" "$_ps_route"; head -c 65536 "$_ptmp/result.txt" </dev/null; } \
    > "$DATA/src_probe_cache.txt.tmp.$$" 2>/dev/null && \
    mv "$DATA/src_probe_cache.txt.tmp.$$" "$DATA/src_probe_cache.txt" 2>/dev/null
  _ps_names=$(awk '{print $1}' "$_ptmp/ms.txt" 2>/dev/null | sort | tr '\n' ' ')
  { printf '%s\n%s\n' "$_ps_epoch" "$_ps_names"
    awk '{printf "%s %s\n", $1, ($2 < 0 ? 999999 : $2)}' "$_ptmp/ms.txt" 2>/dev/null; } \
    > "$DATA/src_probe_ms_${_ps_route}.cache.tmp.$$" 2>/dev/null && \
    mv "$DATA/src_probe_ms_${_ps_route}.cache.tmp.$$" "$DATA/src_probe_ms_${_ps_route}.cache" 2>/dev/null
  rm -rf "$_ptmp" 2>/dev/null
  ;;
sources-progress)
  # r41: aggregate per-kind progress (got/total/speed summed).
  _sp_got=0; _sp_tot=0; _sp_spd=0; _sp_src=""; _sp_route=""; _sp_any=0
  for _sp_k in block allow; do
    _sp_f="$DATA/cloud_progress_${_sp_k}.txt"
    [ -f "$_sp_f" ] || continue
    _sp_any=1
    while IFS='=' read -r _sp_key _sp_val; do
      case "$_sp_key" in
        got) case "$_sp_val" in ''|*[!0-9]*) ;; *) _sp_got=$((_sp_got + _sp_val)) ;; esac ;;
        total) case "$_sp_val" in ''|*[!0-9]*) ;; *) _sp_tot=$((_sp_tot + _sp_val)) ;; esac ;;
        speed_bps) case "$_sp_val" in ''|*[!0-9]*) ;; *) _sp_spd=$((_sp_spd + _sp_val)) ;; esac ;;
        source) [ "$_sp_k" = "block" ] && _sp_src=$_sp_val ;;
        route) _sp_route=$_sp_val ;;
      esac
    done < "$_sp_f"
  done
  if [ "$_sp_any" = "1" ] && [ -f "$DATA/cloud_progress.txt" ]; then
    _sp_phase=$(awk -F= '$1=="phase"{print $2; exit}' "$DATA/cloud_progress.txt" 2>/dev/null </dev/null)
  else _sp_phase=""; fi
  case "$_sp_phase" in
    done|fail) cat "$DATA/cloud_progress.txt" </dev/null ;;
    *)
      if [ "$_sp_any" = "1" ]; then
        _sp_pct=0; [ "$_sp_tot" -gt 0 ] && _sp_pct=$((_sp_got * 100 / _sp_tot))
        [ "$_sp_pct" -gt 99 ] && _sp_pct=99
        echo "phase=download"; echo "got=$_sp_got"; echo "total=$_sp_tot"
        echo "pct=$_sp_pct"; echo "speed_bps=$_sp_spd"
        echo "source=$_sp_src"; echo "route=$_sp_route"
      elif [ -f "$DATA/cloud_progress.txt" ]; then cat "$DATA/cloud_progress.txt" </dev/null
      else echo "phase=idle"; echo "pct=0"; echo "got=0"; echo "total=0"; echo "speed_bps=0"; fi ;;
  esac
  ;;
doctor)
  # 1.4.2-fix 环境自检：面板打不开时先跑这一条，一眼看出是数据目录、
  # webroot 权限、守护进程还是端口的问题。
  echo "data_dir=$DATA"
  if [ -d "$DATA" ]; then
    echo "data_dir_ok=1"
    echo "data_dir_perm=$(ls -ld "$DATA" 2>/dev/null | awk '{print $1, $3, $4}')"
    echo "data_dir_writable=$([ -w "$DATA" ] && echo 1 || echo 0)"
  else
    echo "data_dir_ok=0"
  fi
  echo "module_dir=$MODDIR"
  _web="$MODDIR/webroot/index.html"
  if [ -f "$_web" ]; then
    echo "webroot_ok=1"
    echo "webroot_bytes=$(wc -c < "$_web" 2>/dev/null | tr -d ' ')"
    echo "webroot_perm=$(ls -l "$_web" 2>/dev/null | awk '{print $1, $3, $4}')"
  else
    echo "webroot_ok=0"
    echo "webroot_path=$_web"
  fi
  if is_running; then echo "daemon=running"; else echo "daemon=stopped"; fi
  # 1.4.2-fix12：区分「守护自己退出」与「看护进程根本没跑」，并给出最近
  # 一次退出记录（daemon-run.sh 写的 rc/信号）。
  _svc_pid=$(ps -A 2>/dev/null | awk '/[s]ervice\.sh/{print $2; exit}')
  echo "service_pid=${_svc_pid:-none}"
  _last_exit=$(grep -a 'daemon exited' "$DATA/daemon.log" 2>/dev/null | tail -n 1)
  if [ -n "$_last_exit" ]; then
    echo "last_exit=$_last_exit"
  else
    echo "last_exit=(none: daemon.log 里没有退出记录)"
  fi
  _wd=$(grep -ac 'watchdog:' "$DATA/daemon.log" 2>/dev/null)
  echo "watchdog_restarts=${_wd:-0}"
  echo "daemon_pid=$(current_pid 2>/dev/null)"
  _port=${PANEL_PORT:-$(cfg_get PANEL_PORT)}
  case "$_port" in ''|*[!0-9]*) _port=8891 ;; esac
  echo "panel_port=$_port"
  echo "port_listening=$(port_listening && echo yes || echo no)"
  echo "port_owner=$(panel_port_owner 2>/dev/null | head -n 1)"
  echo "page_title=$(panel_page_title 2>/dev/null | head -n 1)"
  _stderr1=$(head -n 1 "$DATA/daemon.stderr" 2>/dev/null | tr -d '\r')
  echo "last_stderr=${_stderr1:(none)}"
  if ! is_running; then
    # 1.4.2-fix7：daemon 没跑时端口不可能在听，直接说清楚，别打印一行
    # 看着像「服务已起」的 listening 让人误判。
    echo "listening=skipped(daemon stopped; port_listening=$(port_listening && echo yes || echo no))"
    echo "daemon_hint=sh $MODDIR/adblock.sh start"
  elif command -v ss >/dev/null 2>&1; then
    echo "listening=$(ss -ltn 2>/dev/null | awk -v p=":$_port" 'index($4,p)>0{print $4}' | tr '\n' ' ')"
  elif command -v netstat >/dev/null 2>&1; then
    echo "listening=$(netstat -ltn 2>/dev/null | awk -v p=":$_port" 'index($4,p)>0{print $4}' | tr '\n' ' ')"
  else
    echo "listening=unknown(no ss/netstat)"
  fi
  _cr=$(cfg_get CLOUD_RULES)
  _da_bv=$(binary_version 2>/dev/null)
  _da_mv=$(module_version 2>/dev/null)
  if [ -n "$_da_bv" ] && [ -n "$_da_mv" ] && [ "$_da_bv" != "$_da_mv" ]; then
    echo "version_alignment=mismatch(binary=$_da_bv module=$_da_mv) 需对齐版本号，否则守护拒绝启动"
  else
    echo "version_alignment=ok(binary=${_da_bv:-?} module=${_da_mv:-?})"
  fi
  if [ -n "$_cr" ]; then
    echo "cloud_rules=$_cr"
  else
    # CLOUD_RULES 是「云端规则总开关」(1=启用/0=关闭)，不是订阅地址；
    # 缺这个键时按默认启用报，别打印成空值让人以为没配。
    echo "cloud_rules=unset(默认 1=启用)"
  fi
  # 1.4.2-fix9：$DATA 里没有源清单就从模块内置的一份补齐，doctor 不再只报
  # missing（面板与 update-rules 合并读取模块与 $DATA 两处，缺了也不致命，
  # 但诊断输出要有可用数字）。
  if [ ! -f "$DATA/rule_sources.txt" ] && [ -f "$MODDIR/data/rule_sources.txt" ]; then
    cp -f "$MODDIR/data/rule_sources.txt" "$DATA/rule_sources.txt" 2>/dev/null
  fi
  if [ -f "$DATA/rule_sources.txt" ]; then
    echo "rule_sources=$(grep -vc '^[[:space:]]*$' "$DATA/rule_sources.txt" 2>/dev/null) 行"
  elif [ -f "$MODDIR/data/rule_sources.txt" ]; then
    echo "rule_sources=$(grep -vc '^[[:space:]]*$' "$MODDIR/data/rule_sources.txt" 2>/dev/null) 行(模块内置)"
  else
    echo "rule_sources=缺失(内置默认源可用)"
  fi
  echo "cloud_lock=$([ -d "$DATA/.cloud_update.lock" ] && echo present || echo absent)"
  echo "blocklist_bytes=$(file_bytes "$LISTDIR/blocklist.txt")"
  echo "whitelist_bytes=$(file_bytes "$LISTDIR/whitelist.txt")"
  ;;
clear-cloud)
  # 写回空占位 (不是删文件): 守护进程热重载为空名单即不拦截;
  # 用户名单、备份与订阅源不动, 下次 update-rules 可重新拉取。
  # fix54r2: 与 update-rules 共用云端锁（.cloud_update.lock 同格式
  # holder），更新进行中清云端直接报 busy，不与落盘竞态（审查 P2）。
  if ! nora_file_lock_acquire cloud_update; then
    echo "error: cloud update running, try again later"
    exit 1
  fi
  for _cc_f in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
    if [ -f "$MODDIR/data/$_cc_f" ]; then
      : > "$LISTDIR/$_cc_f.tmp.$$" 2>/dev/null && mv "$LISTDIR/$_cc_f.tmp.$$" "$LISTDIR/$_cc_f"
    else
      printf '# 云端管理，由 update-rules 写入，勿手动改\n' > "$LISTDIR/$_cc_f.tmp.$$" && mv "$LISTDIR/$_cc_f.tmp.$$" "$LISTDIR/$_cc_f"
    fi
    # fix54r2: 占位/种子文件保证末尾换行，后续追加不粘行。
    nora_ensure_trailing_newline "$LISTDIR/$_cc_f"
  done
  rm -f "$CLOUD_STATUS"
  rm -f "$DATA/counts.env" # §11：规则清了，计数缓存失效
  echo "$(nora_now) cloud cleared: lists reset to empty placeholders" >> "$DATA/daemon.log" 2>/dev/null
  nora_file_lock_release
  echo "ok"
  ;;
clear-private-dns)
  settings put global private_dns_mode opportunistic 2>/dev/null
  settings put global private_dns_specifier "" 2>/dev/null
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
    echo "$(nora_now) dns cache flushed" >> "$DATA/daemon.log" 2>/dev/null
    echo "ok"
  else
    echo "error: ndc flush failed"
    exit 1
  fi
  ;;
update-rules-bg)
  # 1.4.2-fix54：面板不再同步等 update-rules（最长 5 分钟，会把桥占住）。
  # 这里只拉起后台并立即返回；结果写 update-rules.log，完成写 update-rules.done。
  # fix54r2: 参数不再拼进 sh -c 字符串（审查 P0-4 root 注入：线路名来自
  # rule_sources.txt，含 ;/$() 即可任意命令）。白名单校验后用
  # sh -c '...' sh "$@" 形式传参，参数永远是数据、不是代码。
  shift 1
  _bg_expect_src=0
  for _bg_a in "$@"; do
    if [ "$_bg_expect_src" = "1" ]; then
      case "$_bg_a" in ''|*[!A-Za-z0-9._-]*) echo "error: bad --source value"; exit 1 ;; esac
      _bg_expect_src=0
      continue
    fi
    case "$_bg_a" in
      --force) ;;
      --source) _bg_expect_src=1 ;;
      --source=*)
        _bg_v=${_bg_a#--source=}
        case "$_bg_v" in ''|*[!A-Za-z0-9._-]*) echo "error: bad --source value"; exit 1 ;; esac
        ;;
      *) echo "error: bad argument: $_bg_a"; exit 1 ;;
    esac
  done
  [ "$_bg_expect_src" = "1" ] && { echo "error: --source needs a value"; exit 1; }
  rm -f "$DATA/update-rules.done" "$DATA/update-rules.log" 2>/dev/null
  if command -v setsid >/dev/null 2>&1; then
    setsid sh -c '_m=$1; _log=$2; _done=$3; shift 3; sh "$_m" update-rules "$@" > "$_log" 2>&1; date +%s > "$_done"' \
      sh "$MODDIR/adblock.sh" "$DATA/update-rules.log" "$DATA/update-rules.done" "$@" </dev/null >/dev/null 2>&1 &
  else
    ( sh -c '_m=$1; _log=$2; _done=$3; shift 3; sh "$_m" update-rules "$@" > "$_log" 2>&1; date +%s > "$_done"' \
      sh "$MODDIR/adblock.sh" "$DATA/update-rules.log" "$DATA/update-rules.done" "$@" </dev/null >/dev/null 2>&1 & )
  fi
  echo "ok update_started=1 pid=$!"
  ;;
update-rules-state)
  if [ -f "$DATA/update-rules.done" ]; then echo "done=1"; else echo "done=0"; fi
  tail -n 6 "$DATA/update-rules.log" 2>/dev/null
  ;;
probe-sources-bg)
  # 1.4.2-fix54：测速同样改后台。r40 并行后整轮约 5 秒封顶。
  # fix54r2: 同 update-rules-bg，不拼 sh -c 字符串（审查 P0-4 同型
  # 注入面）；只接受可选 force 一个白名单参数。
  # r40: 非 force 且结果缓存 10 分钟内新鲜 → 直接回缓存、done 立
  # 即落盘，面板零等待；force（点「测速」）才真测。单飞锁防连
  # 点起两轮。
  _bg_force=0
  case "${2:-}" in '') ;; force) _bg_force=1 ;; *) echo "error: bad argument"; exit 1 ;; esac
  [ "$#" -le 2 ] || { echo "error: probe-sources-bg takes at most one argument"; exit 1; }
  if [ "$_bg_force" = "0" ] && [ -s "$DATA/src_probe_cache.txt" ]; then
    _bg_hdr=$(head -n 1 "$DATA/src_probe_cache.txt" </dev/null 2>/dev/null)
    _bg_epoch=$(printf '%s' "$_bg_hdr" | awk '{print $2}')
    _bg_now=$(date '+%s' 2>/dev/null)
    case "$_bg_epoch" in ''|*[!0-9]*) _bg_epoch=0 ;; esac
    case "$_bg_now" in ''|*[!0-9]*) _bg_now=0 ;; esac
    if [ "$_bg_epoch" -gt 0 ] && [ $((_bg_now - _bg_epoch)) -ge 0 ] && [ $((_bg_now - _bg_epoch)) -lt 600 ]; then
      tail -n +2 "$DATA/src_probe_cache.txt" </dev/null | head -c 65536 > "$DATA/src_probe.txt.tmp.$$" 2>/dev/null && \
        mv "$DATA/src_probe.txt.tmp.$$" "$DATA/src_probe.txt" 2>/dev/null
      date +%s > "$DATA/src_probe.done" 2>/dev/null
      echo "ok probe_cached=1 age_s=$((_bg_now - _bg_epoch))"
      exit 0
    fi
  fi
  if ! mkdir "$DATA/.src_probe.lock" 2>/dev/null; then
    echo "ok probe_started=0 busy=1"
    exit 0
  fi
  rm -f "$DATA/src_probe.done" "$DATA/src_probe.txt" 2>/dev/null
  if command -v setsid >/dev/null 2>&1; then
    setsid sh -c '_m=$1; _out=$2; _done=$3; _lock=$4; sh "$_m" probe-sources > "$_out" 2>&1; date +%s > "$_done"; rmdir "$_lock" 2>/dev/null' \
      sh "$MODDIR/adblock.sh" "$DATA/src_probe.txt" "$DATA/src_probe.done" "$DATA/.src_probe.lock" </dev/null >/dev/null 2>&1 &
  else
    ( sh -c '_m=$1; _out=$2; _done=$3; _lock=$4; sh "$_m" probe-sources > "$_out" 2>&1; date +%s > "$_done"; rmdir "$_lock" 2>/dev/null' \
      sh "$MODDIR/adblock.sh" "$DATA/src_probe.txt" "$DATA/src_probe.done" "$DATA/.src_probe.lock" </dev/null >/dev/null 2>&1 & )
  fi
  echo "ok probe_started=1 pid=$!"
  ;;
probe-sources-poll)
  if [ -f "$DATA/src_probe.done" ]; then echo "done=1"; else echo "done=0"; fi
  cat "$DATA/src_probe.txt" 2>/dev/null </dev/null
  ;;
update-rules)
    # 1.4.1-rulesync: --force 跳过数量陡降护栏（确认要接受这次减量时用）
    # 1.4.1-fix: --force 跳过数量陡降护栏; --source <线路名|URL> 指定从哪条
    # 镜像下载 (面板「下载源」单选); --retry-proxy 是「代理刚就绪、整轮重拉」
    # 的内部标记, 只允许重跑一次, 防止来回刷。
    force=0; PREF_SRC=""; retry_proxy=0
    shift 1
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --force) force=1 ;;
        --source)
          shift
          [ "$#" -gt 0 ] || { echo "error: --source needs a value"; exit 1; }
          PREF_SRC="$1" ;;
        --source=*) PREF_SRC=${1#--source=} ;;
        --retry-proxy) retry_proxy=1 ;;
        # fix54r2: 未知参数直接拒绝，不再静默吞掉（拼写错误/注入残片
        # 都应该当场暴露，而不是带着错参数跑完整轮更新）。
        *) echo "error: bad argument: $1"; exit 1 ;;
      esac
      shift
    done
    # fix54r2: --source 只认线路名白名单或 https URL（URL 不许含
    # 空格/引号/分号/反引号/$，防拼进任何后续命令）。
    # r39: 没传 --source 时认 config 手动源（自动更新也走手动线路）
    if [ -z "$PREF_SRC" ]; then
      _cs=$(cfg_get CLOUD_SOURCE)
      case "$_cs" in ''|auto) ;; *[!A-Za-z0-9._-]*) ;; *) PREF_SRC=$_cs ;; esac
    fi
    case "$PREF_SRC" in
      '') ;;
      *[!A-Za-z0-9._-]*)
        case "$PREF_SRC" in
          https://*)
            case "$PREF_SRC" in
              *' '*|*';'*|*'`'*|*'$'*|*'"'*|*"'"*|*'|'*|*'&'*)
                echo "error: bad --source value"; exit 1 ;;
            esac
            ;;
          *) echo "error: bad --source value"; exit 1 ;;
        esac
        ;;
    esac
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
  now=$(nora_now)
  now_ts=$(date '+%s' 2>/dev/null)
  i=0; ok_n=0; fail_n=0; go_all=1; parse_summary=""
  early_fail() {
    # $1 = 原因文本。写一份只有总览、没有分源行的状态, 面板直接显示原因。
    # 1.4.1-beta1：result= 与 status= 永远同一个值；last_success_ts 沿用
    # 上一次成功时刻--自动更新的 24 小时计时只看它，失败不再把计时清零。
    prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    prev_ok_ts=$(grep '^last_success_ts=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _efb=$(count_domains "$LISTDIR/blocklist.txt")
    _efa=$(count_domains "$LISTDIR/whitelist.txt")
    {
      echo "result=fail"
      echo "last_update=$now"
      echo "last_update_ts=$now_ts"
      echo "last_success=${prev_ok}"
      echo "last_success_ts=${prev_ok_ts}"
      echo "status=fail"
      echo "error=$1"
      echo "error_kind=${2:-config}"
      echo "error_hint=${3:-}"
      echo "cloud_block=$_efb"
      echo "cloud_allow=$_efa"
      echo "disk_block=$_efb"
      echo "disk_allow=$_efa"
      echo "cloud_block_wild=$(count_domains "$LISTDIR/block_wildcard.txt")"
      echo "cloud_allow_wild=$(count_domains "$LISTDIR/allow_wildcard.txt")"
      echo "sources_total=$i"
      echo "sources_ok=$ok_n"
      echo "sources_fail=$fail_n"
      echo "rules_signature=unsigned"
    } > "$CLOUD_STATUS.tmp.$$" && mv "$CLOUD_STATUS.tmp.$$" "$CLOUD_STATUS"
    echo "$now cloud update result=fail: $1" >> "$DATA/daemon.log" 2>/dev/null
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
      echo "result=busy"
      echo "last_update=${_prev_up}"
      echo "last_success=${_prev_ok}"
      echo "status=busy"
      echo "error=$1"
      echo "error_kind=lock"
      echo "error_hint=等这一轮跑完再重试；若长时间不动，锁会在持有进程退出或心跳超时后自动清掉"
      echo "busy_since=$now"
      echo "cloud_block=${_prev_cb}"
      echo "cloud_allow=${_prev_ca}"
      echo "cloud_block_wild=${_prev_cbw}"
      echo "cloud_allow_wild=${_prev_caw}"
      echo "sources_total=${_prev_tot}"
      echo "sources_ok=${_prev_okn}"
      echo "sources_fail=${_prev_fail}"
    } > "$CLOUD_STATUS.tmp.$$" && mv "$CLOUD_STATUS.tmp.$$" "$CLOUD_STATUS"
    echo "$now cloud update result=busy: $1" >> "$DATA/daemon.log" 2>/dev/null
    echo "error: $1"
    exit 1
  }
  if [ "$(cfg_get CLOUD_RULES)" = "0" ]; then
    early_fail "云端规则已关闭（CLOUD_RULES=0），未下载，旧名单保留" config "在面板打开云端规则后再更新"
  fi
  src="$SOURCES"
  [ -f "$src" ] || src="$MODDIR/data/rule_sources.txt"
  if [ ! -f "$src" ]; then
    early_fail "找不到订阅源清单 rule_sources.txt，未下载，旧名单保留" config "恢复订阅源清单后重试"
  fi
  # 锁: 拿不到时先看是不是死锁--锁里记着持有者 pid 与加锁时间,
  # pid 已死或锁超过 10 分钟就当死锁清掉再拿; 否则才是真的在跑。
  # (旧版死锁永不清: 一次被杀掉的更新会让之后每次更新都秒失败,
  #  且不写状态, 面板永远停在旧记录上, 刷新也没反应。)
  lockdir="$DATA/.cloud_update.lock"
  # fix54r2: 云端锁 token 化（审查 P1-15）。holder="pid 时间 token"，
  # 解锁验 token；stale 阈值 900s（显著大于整轮更新上限 180s），且
  # 只看 holder 存活 + 心跳时间：下载/解析/等待阶段都刷心跳，活锁
  # 永不被抢。CLOUD_LOCK_STALE_S 可调大、不可调小到 900 以下。
  _lock_stale_s=$(cfg_get CLOUD_LOCK_STALE_S)
  case "$_lock_stale_s" in ''|*[!0-9]*) _lock_stale_s=300 ;; esac
  [ "$_lock_stale_s" -gt 300 ] && _lock_stale_s=300
  _cloud_token=$(nora_rand_token)
  # fix54r2: fetch_note 在主 shell 预判（预取在子 shell 里设的变量
  # 传不回来，状态里会误报 curl）。
  if command -v curl >/dev/null 2>&1; then FETCH_NOTE=curl-https-only; else FETCH_NOTE=wget-no-proto-limit; fi
  cloud_unlock() {
    _cu_h=$(cat "$lockdir/holder" 2>/dev/null </dev/null)
    case "$_cu_h" in
      *" $_cloud_token") rm -rf "$lockdir" 2>/dev/null ;;
      *) : ;; # token 对不上：锁已被接管，不删别人的。
    esac
  }
  if ! mkdir "$lockdir" 2>/dev/null; then
    stale=0
    holder=$(cat "$lockdir/holder" 2>/dev/null </dev/null)
    hpid=${holder%% *}; _hrest=${holder#* }; hts=${_hrest%% *}
    case "$hts" in ''|*[!0-9]*) hts=0 ;; esac
    _hold_age=0
    if [ -n "$now_ts" ] && [ "$hts" -gt 0 ] 2>/dev/null; then _hold_age=$((now_ts - hts)); fi
    if [ "$_hold_age" -ge "$_lock_stale_s" ]; then stale=1; fi
    case "$hpid" in
      ''|*[!0-9]*)
        # holder 还没写完（mkdir 与写 holder 之间有竞态窗口）：锁目录
        # 很新时是刚启动的更新，不是死锁--旧版这里直接判 stale 抢锁，
        # 两轮更新会并发落盘。等几秒重读，仍无 holder 且目录已老才清。
        _lock_mt=$(stat -c %Y "$lockdir" 2>/dev/null || stat -f %m "$lockdir" 2>/dev/null)
        case "$_lock_mt" in ''|*[!0-9]*) _lock_mt=0 ;; esac
        _lock_age=$((now_ts - _lock_mt)); [ "$_lock_age" -lt 0 ] && _lock_age=0
        if [ "$_lock_age" -lt 30 ]; then
          _lw=0
          while [ "$_lw" -lt 5 ]; do
            sleep 1; _lw=$((_lw + 1))
            holder=$(cat "$lockdir/holder" 2>/dev/null </dev/null)
            [ -n "$holder" ] && break
          done
          hpid=${holder%% *}; _hrest=${holder#* }; hts=${_hrest%% *}
          case "$hts" in ''|*[!0-9]*) hts=0 ;; esac
          [ "$hts" -gt 0 ] && _hold_age=$((now_ts - hts))
          case "$hpid" in ''|*[!0-9]*) [ "$_lock_age" -ge 30 ] && stale=1 ;;
            *) kill -0 "$hpid" 2>/dev/null || stale=1 ;; esac
          # holder 仍为空但锁很新：宁可报 busy 也不抢活锁。
          [ -z "$holder" ] && [ "$stale" = "0" ] && busy_note "另一轮更新刚启动，稍后再试（锁）"
        else
          stale=1
        fi
        ;;
      *) kill -0 "$hpid" 2>/dev/null || stale=1 ;;
    esac
    [ "$hpid" = "$$" ] && stale=1
    if [ "$stale" = "1" ]; then
      echo "$now cloud update: clearing stale lock (holder=$holder age=${_hold_age}s limit=${_lock_stale_s}s)" >> "$DATA/daemon.log" 2>/dev/null
      # 清前复读比对 + mv 抢占，防删掉刚被别人接管的新锁。
      if [ "$(cat "$lockdir/holder" 2>/dev/null </dev/null)" = "$holder" ]; then
        mv "$lockdir" "$lockdir.stale.$$" 2>/dev/null && rm -rf "$lockdir.stale.$$" 2>/dev/null
      fi
      mkdir "$lockdir" 2>/dev/null || busy_note "另一轮更新正在进行，稍后再试（锁 holder=$holder）"
    else
      busy_note "另一轮更新正在进行（pid $hpid，已运行 ${_hold_age} 秒），稍后再试"
    fi
  fi
  printf '%s %s %s\n' "$$" "$now_ts" "$_cloud_token" > "$lockdir/holder"
  _upd_max=$(cfg_get CLOUD_UPDATE_MAX_S)
  # 默认 480s：六条镜像逐条换线 + 弱网放宽超时 + 代理迟到等待都要
  # 预算；旧默认 180s 光无条件等代理就吃掉一半。锁 stale 900s 仍
  # 显著大于它，心跳在每条线路尝试前后刷新，活锁不会被抢。
  case "$_upd_max" in ''|*[!0-9]*) _upd_max=180 ;; esac
  [ "$_upd_max" -lt 60 ] && _upd_max=60
  [ "$_upd_max" -gt 180 ] && _upd_max=180
  _upd_end=$(( now_ts + _upd_max ))
  _upd_left() {
    _ul=$(( _upd_end - $(date '+%s' 2>/dev/null) ))
    [ "$_ul" -lt 0 ] && _ul=0
    printf '%s' "$_ul"
  }
  # fix54r2: 心跳带 token，刷心跳不会把别人的锁改成自己的。
  _upd_beat() { printf '%s %s %s\n' "$$" "$(date '+%s' 2>/dev/null)" "$_cloud_token" > "$lockdir/holder" 2>/dev/null; }
  _upd_expired() {
    _ts=$(nora_now)
    echo "error: update timeout after ${_upd_max}s (deadline reached${1:+, phase=$1})" >&2
    echo "$_ts cloud update: timeout after ${_upd_max}s, phase=${1:-unknown}, lists kept" >> "$DATA/daemon.log" 2>/dev/null
    printf 'phase=fail\npct=0\ngot=0\ntotal=0\nerror=%s\n' "更新超时（${_upd_max} 秒），已保留旧名单" > "$DATA/cloud_progress.txt" 2>/dev/null
    # 超时也要落 cloud_status（旧版只写 progress，面板永远卡 running）。
    _prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    _prev_ok_ts=$(grep '^last_success_ts=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
    {
      echo "result=fail"
      echo "last_update=$now"
      echo "last_update_ts=$now_ts"
      echo "last_success=${_prev_ok}"
      echo "last_success_ts=${_prev_ok_ts}"
      echo "status=fail"
      echo "error=更新超时（${_upd_max} 秒，阶段 ${1:-unknown}），已保留旧名单"
      echo "error_kind=timeout"
      echo "error_hint=网络太慢或线路不通时换个网络重试；无代理时走直连即可，不用等代理"
      echo "cloud_block=$(count_domains "$LISTDIR/blocklist.txt")"
      echo "cloud_allow=$(count_domains "$LISTDIR/whitelist.txt")"
      echo "sources_total=${i:-0}"
      echo "sources_ok=${ok_n:-0}"
      echo "sources_fail=${fail_n:-0}"
      echo "rules_signature=unsigned"
    } > "$CLOUD_STATUS.tmp.$$" && mv "$CLOUD_STATUS.tmp.$$" "$CLOUD_STATUS"
    _upd_cleanup
    trap - EXIT INT TERM
    exit 1
  }
  # r29: 整轮看门狗。旧版 _upd_expired 从未被调用，180s 只是预算
  # 检查；某个子进程（如 cat 读 stdin）挂住时主 shell 在 wait 里
  # sigsuspend，预算检查永远跑不到，更新无限挂、锁不放。看门狗
  # 后台盯 deadline，到点杀主进程全部后代（/proc ppid 链，排除
  # 自己）再杀主进程，TERM 后 2s 不退补 KILL。正常结束由 EXIT
  # trap 杀看门狗。
  _upd_wd_pid=""
  _upd_cleanup() {
    # r31: 看门狗正在杀进程树时主进程 trap 不许反杀看门狗，
    # 否则 TERM 阶段后补 KILL 的机会没了，挂住的子进程残留。
    [ -f "$DATA/.upd_wd_killing.$$" ] || { [ -n "$_upd_wd_pid" ] && kill "$_upd_wd_pid" 2>/dev/null; }
    cloud_unlock
  }
  trap '_upd_cleanup' EXIT
  trap '_upd_cleanup; exit 143' INT TERM
  (
    trap - EXIT INT TERM
    _wd_main=$$
    read _wd_self _wd_dummy < /proc/self/stat 2>/dev/null; case "$_wd_self" in ''|*[!0-9]*) _wd_self=0 ;; esac
    while kill -0 "$_wd_main" 2>/dev/null; do
      _wd_now=$(date '+%s' 2>/dev/null); case "$_wd_now" in ''|*[!0-9]*) _wd_now=0 ;; esac
      [ "$_wd_now" -ge "$_upd_end" ] && break
      sleep 1
    done
    kill -0 "$_wd_main" 2>/dev/null || exit 0
    : > "$DATA/.upd_wd_killing.$_wd_main" 2>/dev/null
    echo "$(nora_now) cloud update: watchdog timeout after ${_upd_max}s, killing update process tree (main=$_wd_main), lists kept" >> "$DATA/daemon.log" 2>/dev/null
    printf 'phase=fail\npct=0\ngot=0\ntotal=0\nerror=%s\n' "更新超时（${_upd_max} 秒），已保留旧名单" > "$DATA/cloud_progress.txt" 2>/dev/null
    _wd_kill_tree() {
      _wd_sig=$1; _wd_frontier="$_wd_main"; _wd_all=""
      while [ -n "$_wd_frontier" ]; do
        _wd_next=""
        for _wd_d in /proc/[0-9]*; do
          _wd_p=${_wd_d#/proc/}
          [ "$_wd_p" = "$_wd_self" ] && continue
          _wd_st=$(head -c 4096 "$_wd_d/stat" </dev/null 2>/dev/null) || continue
          _wd_rest=${_wd_st##*) }
          set -- $_wd_rest
          _wd_ppid=${2:-0}
          case " $_wd_frontier " in *" $_wd_ppid "*)
            case " $_wd_all " in *" $_wd_p "*) ;; *) _wd_all="$_wd_all $_wd_p"; _wd_next="$_wd_next $_wd_p" ;; esac ;;
          esac
        done
        _wd_frontier=$_wd_next
      done
      for _wd_p in $_wd_all; do kill -"$_wd_sig" "$_wd_p" 2>/dev/null; done
      kill -"$_wd_sig" "$_wd_main" 2>/dev/null
    }
    _wd_kill_tree TERM
    sleep 2
    kill -0 "$_wd_main" 2>/dev/null && _wd_kill_tree KILL
    rm -f "$DATA/.upd_wd_killing.$_wd_main" 2>/dev/null
  ) </dev/null >/dev/null 2>&1 &
  _upd_wd_pid=$!
  echo "$now cloud update: watchdog armed pid=$_upd_wd_pid deadline=${_upd_max}s" >> "$DATA/daemon.log" 2>/dev/null
  # 1.4.1-beta1：一开跑就先落 status=running（上一轮的结果与计数原样保留），
  # 面板显示「更新中」而不是干等；客户端 180 秒超时后也不会再谎报「失败」。
  # 进程被杀时 running_since 留在盘上，面板与 service.sh 按超过 15 分钟判
  # 「上次更新中断」，不会永远卡在更新中。
  mark_running() {
    _mr_ts=$(date '+%s' 2>/dev/null); case "$_mr_ts" in ''|*[!0-9]*) _mr_ts=0 ;; esac
    {
      grep -v -e '^result=' -e '^status=' -e '^running_since=' -e '^running_pid=' -e '^running_ts=' -e '^error=' -e '^error_kind=' -e '^error_hint=' "$CLOUD_STATUS" 2>/dev/null
      echo "result=running"
      echo "status=running"
      echo "error="
      echo "running_since=$now"
      echo "running_ts=$_mr_ts"
      echo "running_pid=$$"
    } > "$CLOUD_STATUS.tmp.$$" && mv "$CLOUD_STATUS.tmp.$$" "$CLOUD_STATUS"
  }
  mark_running
  tmpdir="$DATA/.cloud_tmp.$$"
  rm -rf "$tmpdir"
  mkdir -p "$tmpdir" || early_fail "无法创建临时目录，未下载，旧名单保留" local "检查数据目录空间与权限"
  : > "$tmpdir/block_all.txt"
  : > "$tmpdir/allow_all.txt"
  : > "$tmpdir/block_wild_all.txt"
  : > "$tmpdir/allow_wild_all.txt"
  : > "$tmpdir/src_status.txt"
  # §4：下载限 8MB（当前规则 2.7MB 的 3 倍余量）。curl --max-filesize
  # 只在服务端给出 Content-Length 时提前中止，仍需下载后兜底检查；
  # 空文件或超限都算失败，源被投毒/指错大文件时不再把 /data 写满。
  # 路线状态：direct=直连（无代理也能下，jsDelivr 国内节点优先），
  # proxy=本机 127.0.0.1:7890。只在实测代理可用时才走 proxy，
  # 绝不无条件等代理（无代理用户旧版每轮先傻等 90 秒）。
  ROUTE=direct; PROXY_ON=0; PROXY_STATE=direct; ROUTES_TRIED=""
  FAIL_KIND=""; FAIL_HINT=""; ATTEMPTS_SUMMARY=""
  _set_route() {
    ROUTE=$1
    if [ "$1" = "proxy" ]; then
      PROXY_ON=1; PROXY_STATE=proxy
      export http_proxy="http://127.0.0.1:7890" https_proxy="http://127.0.0.1:7890" HTTP_PROXY="http://127.0.0.1:7890" HTTPS_PROXY="http://127.0.0.1:7890"
    else
      PROXY_ON=0; PROXY_STATE=direct
      # 直连必须真直连：清掉环境里继承的代理变量，curl 再加 --noproxy。
      unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    fi
    case " $ROUTES_TRIED " in *" $1 "*) ;; *) ROUTES_TRIED="${ROUTES_TRIED:+$ROUTES_TRIED }$1" ;; esac
  }
  # §4：下载限 8MB。fetch_url <url> <out> [kind] [probe_ms]
  # 超时按文件大小/弱网放宽但有上限：block 约 2.7MB 给 connect 12s/
  # max 90s（约 30KB/s 也能下完），allow 小文件 12s/45s；测速已失败
  # 的线路大概率是死的，只给短超时（6s/30s、6s/20s）快速换线，
  # 不让一条死线路吃掉整轮预算。低速停滞（block <2KB/s 持续 20s）
  # 提前中止换线。单次超时还受整轮剩余预算钳制（留 20s 收尾）。
  # 失败分类写 FETCH_KIND/FETCH_DETAIL/FETCH_HTTP/FETCH_RC/
  # FETCH_REMOTE，面板与日志据此说人话，不再只有一个 download failed。
  # 1.5.1-r3: curl 在但选项不支持（ksu curl rc=1 秒挂，真机实测）
  # 时整轮下载全灭。预检一次：用正式选项集打本地 1 端口，rc 1/2/3
  # = 选项/协议不支持，判不可用走内置下载器；rc 7 = 连不上（正常）。
  _curl_usable() {
    [ -n "${_CURL_USABLE:-}" ] && { [ "$_CURL_USABLE" = "1" ]; return; }
    if ! command -v curl >/dev/null 2>&1; then _CURL_USABLE=0; return 1; fi
    curl -sS --compressed --proto =https --proto-redir =https --max-filesize 8388608 --connect-timeout 1 --max-time 2 -o /dev/null https://127.0.0.1:1/ >/dev/null 2>&1
    case "$?" in 1|2|3) _CURL_USABLE=0; return 1 ;; *) _CURL_USABLE=1; return 0 ;; esac
  }
  fetch_url() {
    FETCH_KIND=""; FETCH_DETAIL=""; FETCH_HTTP=""; FETCH_RC=0; FETCH_REMOTE=""; FETCH_SRC_TIME=""; FETCH_ETAG=""
    [ -n "$1" ] || { FETCH_KIND=config; FETCH_DETAIL="空地址"; return 1; }
    case "$1" in -*) FETCH_KIND=config; FETCH_DETAIL="坏地址"; return 1 ;; esac
    # 只认 https，curl 限 --proto/--proto-redir 不许重定向降级到 http。
    case "$1" in https://*) ;; *) FETCH_KIND=config; FETCH_DETAIL="只允许 https"; return 1 ;; esac
    _fu_kind=${3:-block}; _fu_ms=${4:-0}
    case "$_fu_ms" in ''|*[!0-9]*) _fu_ms=0 ;; esac
    # r28: 单镜像上限 20s（代理后备 15s），死线路快速换线。
    if [ "$_fu_kind" = "allow" ]; then _fu_conn=6; _fu_max=15; _fu_speed=512
    else _fu_conn=6; _fu_max=20; _fu_speed=2048; fi
    [ "$ROUTE" = "proxy" ] && [ "$_fu_max" -gt 15 ] && _fu_max=15
    if [ "$_fu_ms" -ge 999999 ]; then
      _fu_conn=4
      if [ "$_fu_kind" = "allow" ]; then _fu_max=10; else _fu_max=12; fi
    fi
    _fu_left=$(_upd_left)
    _fu_cap=$((_fu_left - 20))
    if [ "$_fu_cap" -lt 10 ]; then
      FETCH_KIND=timeout; FETCH_DETAIL="整轮预算只剩 ${_fu_left} 秒"; return 1
    fi
    [ "$_fu_max" -gt "$_fu_cap" ] && _fu_max=$_fu_cap
    [ "$_fu_conn" -gt "$_fu_max" ] && _fu_conn=$_fu_max
    rm -f "$2" 2>/dev/null
    # 1.5.1-r2: GitHub API 线路要 raw Accept 头才回文件内容（否则回
    # JSON 元数据，解析 0 条被判嫌疑）。其余线路不带此头。
    _fu_hdr=""
    case "$1" in https://api.github.com/*) _fu_hdr="Accept: application/vnd.github.raw" ;; esac
    if _curl_usable; then
      # 不用 -f：要拿到 HTTP 状态码分类（403 被拦 / 404 源错 / 5xx
      # 服务端），-f 会把它们和超时压成同一个失败。状态码自己判。
      if [ "$ROUTE" = "proxy" ]; then
        _fu_out=$(curl -sSL --compressed --proto =https --proto-redir =https -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' ${_fu_hdr:+-H "$_fu_hdr"} -D "$2.hdr" --connect-timeout "$_fu_conn" --max-time "$_fu_max" --speed-limit "$_fu_speed" --speed-time 10 --max-filesize 8388608 --proxy http://127.0.0.1:7890 -o "$2" -w '%{http_code} %{remote_ip}' "$1" 2>/dev/null)
      else
        _fu_out=$(curl -sSL --compressed --proto =https --proto-redir =https -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' ${_fu_hdr:+-H "$_fu_hdr"} -D "$2.hdr" --connect-timeout "$_fu_conn" --max-time "$_fu_max" --speed-limit "$_fu_speed" --speed-time 10 --max-filesize 8388608 --noproxy '*' -o "$2" -w '%{http_code} %{remote_ip}' "$1" 2>/dev/null)
      fi
      FETCH_RC=$?
      FETCH_HTTP=${_fu_out%% *}; FETCH_REMOTE=${_fu_out##* }
      [ "$FETCH_REMOTE" = "$FETCH_HTTP" ] && FETCH_REMOTE=""
      case "$FETCH_HTTP" in ''|*[!0-9]*) FETCH_HTTP=000 ;; esac
    elif [ -x "$MODDIR/nora-adblockd" ]; then
      # 1.5.1-r3: 内置下载器兜底（https-only/8MB/重定向不降级）。
      FETCH_NOTE="builtin-fetch"
      if [ "$ROUTE" = "proxy" ]; then _fu_proxy="http://127.0.0.1:7890"; else _fu_proxy="-"; fi
      _fu_out=$("$MODDIR/nora-adblockd" fetch "$1" "$2" "$_fu_max" "$_fu_proxy" "$_fu_hdr" 2>>"$DATA/daemon.log")
      FETCH_RC=$?
      FETCH_HTTP=${_fu_out%% *}; FETCH_REMOTE=${_fu_out##* }
      [ "$FETCH_REMOTE" = "$FETCH_HTTP" ] && FETCH_REMOTE=""
      case "$FETCH_HTTP" in ''|*[!0-9]*) FETCH_HTTP=000 ;; esac
      [ "$FETCH_HTTP" != "000" ] && FETCH_RC=0
    elif command -v wget >/dev/null 2>&1; then
      FETCH_NOTE="wget-no-proto-limit"
      echo "$now cloud update: warn no curl, wget cannot limit redirect protocol; size checked after download" >> "$DATA/daemon.log" 2>/dev/null
      if [ "$ROUTE" = "proxy" ]; then
        wget -q --header="Cache-Control: no-cache" --tries=1 -T "$_fu_max" --timeout="$_fu_conn" -O "$2" "$1" 2>/dev/null
      else
        wget -q --no-proxy --header="Cache-Control: no-cache" --tries=1 -T "$_fu_max" --timeout="$_fu_conn" -O "$2" "$1" 2>/dev/null
      fi
      FETCH_RC=$?
      [ "$FETCH_RC" = "0" ] && FETCH_HTTP=200 || FETCH_HTTP=000
    else
      FETCH_KIND=config; FETCH_DETAIL="没有 curl/wget"; FETCH_RC=127; return 1
    fi
    # 证据型判定：直连时解析/连接落到占位地址才说被拦，不预设用户
    # 的代理模式（redir-host 下不会出现 198.18 段；出现了就是证据）。
    case "$FETCH_REMOTE" in
      198.18.*|198.19.*)
        if [ "$ROUTE" = "direct" ]; then
          FETCH_KIND=blocked; FETCH_DETAIL="下载域名解析到占位地址 $FETCH_REMOTE（198.18 段），直连被 DNS/代理模式映射拦住"
          return 1
        fi ;;
      0.0.0.0|127.0.0.1)
        if [ "$ROUTE" = "direct" ]; then
          FETCH_KIND=blocked; FETCH_DETAIL="下载域名解析到 $FETCH_REMOTE，像是被自家拦截/私人 DNS 拦住"
          return 1
        fi ;;
    esac
    if [ "$FETCH_RC" != "0" ]; then
      case "$FETCH_RC" in
        6) FETCH_KIND=dns; FETCH_DETAIL="DNS 解析失败（下载域名解析不到，可能是网络 DNS 不通或被拦截）" ;;
        7) if [ "$ROUTE" = "proxy" ]; then FETCH_KIND=proxy; FETCH_DETAIL="连不上本机代理 127.0.0.1:7890（代理未就绪）"
           else FETCH_KIND=network; FETCH_DETAIL="连接被拒绝/连不上服务器"; fi ;;
        28) FETCH_KIND=timeout; FETCH_DETAIL="下载超时（connect ${_fu_conn}s / max ${_fu_max}s，弱网或线路不通）" ;;
        18|56) FETCH_KIND=truncated; FETCH_DETAIL="下载中途断开，文件不完整（curl $FETCH_RC）" ;;
        35|51|58|59|60|77|83) FETCH_KIND=tls; FETCH_DETAIL="TLS 握手/证书失败（curl $FETCH_RC）" ;;
        63) FETCH_KIND=too_big; FETCH_DETAIL="文件超过 8MB 上限，已拒绝" ;;
        47) FETCH_KIND=http; FETCH_DETAIL="重定向次数过多" ;;
        *) FETCH_KIND=network; FETCH_DETAIL="下载失败（rc $FETCH_RC，HTTP $FETCH_HTTP）" ;;
      esac
      # HTTP 状态比 curl 码更具体时以状态为准（403/404/5xx）。
      case "$FETCH_HTTP" in
        403|451) FETCH_KIND=blocked; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP（被拦/拒绝访问）" ;;
        404|410) FETCH_KIND=http; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP（源地址不存在）" ;;
        502|503|504) if [ "$ROUTE" = "proxy" ]; then FETCH_KIND=proxy; FETCH_DETAIL="代理返回 HTTP $FETCH_HTTP（代理上游不通）"
                     else FETCH_KIND=http; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP" ; fi ;;
      esac
      return 1
    fi
    case "$FETCH_HTTP" in
      2??) ;;
      403|451) FETCH_KIND=blocked; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP（被拦/拒绝访问）"; return 1 ;;
      404|410) FETCH_KIND=http; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP（源地址不存在）"; return 1 ;;
      5??) if [ "$ROUTE" = "proxy" ]; then FETCH_KIND=proxy; FETCH_DETAIL="代理返回 HTTP $FETCH_HTTP（代理上游不通）"
           else FETCH_KIND=http; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP"; fi; return 1 ;;
      *) FETCH_KIND=http; FETCH_DETAIL="服务器返回 HTTP $FETCH_HTTP"; return 1 ;;
    esac
    _sz=$(wc -c < "$2" 2>/dev/null | tr -d ' ')
    case "$_sz" in ''|*[!0-9]*) FETCH_KIND=truncated; FETCH_DETAIL="下载文件读不到大小"; return 1 ;; esac
    if [ "$_sz" -le 0 ]; then FETCH_KIND=truncated; FETCH_DETAIL="下载到空文件"; return 1; fi
    if [ "$_sz" -gt 8388608 ]; then FETCH_KIND=too_big; FETCH_DETAIL="文件 $_sz 字节超过 8MB 上限，已拒绝"; return 1; fi
    # r32: 源版本时间（Last-Modified 优先，无则 Date）+ ETag，面板显示；
    # 只取最后一组响应头（重定向时前几组是跳转站的）。
    if [ -f "$2.hdr" ]; then
      FETCH_SRC_TIME=$(tr -d '\r' < "$2.hdr" 2>/dev/null | awk 'tolower($1)=="last-modified:"{sub(/^[^:]*:[ ]*/,""); lm=$0} tolower($1)=="date:"{sub(/^[^:]*:[ ]*/,""); dt=$0} END{print (lm!=""?lm:dt)}')
      FETCH_ETAG=$(tr -d '\r' < "$2.hdr" 2>/dev/null | awk 'tolower($1)=="etag:"{sub(/^[^:]*:[ ]*/,""); gsub(/"/,""); e=$0} END{print e}')
      rm -f "$2.hdr" 2>/dev/null
    fi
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
  # https://rules.1006.ccwu.cc/rules/<file>
  # (与 update.json 同一个 Worker, 同样回 Cache-Control: no-store,
  # 中转在边缘拉取, 不受手机直连 raw 常被拦的影响); 其余输出空。
  # 注意: 这里 sed 定界符用 # 而不用 |, 因为文件名分支要写 \| 交替;
  # 定界符是 | 时 \| 会被当成转义的定界符 (字面 |), 交替就失效了。
  relay_url() {
    printf '%s' "$1" | sed -n 's#^https://cdn.jsdelivr.net/gh/\([^/][^/]*\)/\([^/@][^@]*\)@\([^/][^/]*\)/\(blacklist\.txt\|whitelist\.txt\)$#https://rules.1006.ccwu.cc/rules/\4#p'
  }
  # 1.5.1-r2 api_url: GitHub API 原始内容线路（api.github.com，与
  # raw/jsDelivr 不同主机、内容实时）。六条旧线路里四条是 jsDelivr
  # 家族（cdn/quantil/fastly/0106 跳转），jsDelivr 一挂只剩 raw 与
  # relay；api 线路补独立出口。下载/测速需 Accept: raw 头，见
  # fetch_url 与测速处。未认证限额 60 次/小时/IP，更新频率远低于此。
  api_url() {
    printf '%s' "$1" | sed -n 's#^https://cdn.jsdelivr.net/gh/\([^/][^/]*\)/\([^/@][^@]*\)@\([^/][^/]*\)/\(.*\)$#https://api.github.com/repos/\1/\2/contents/\4?ref=\3#p'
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
    # fix54r7: 裸整域护栏丢弃数（见下方 awk guard 清单，与守护
    # parsecmd 同清单）。Go 路径若输出 guard=N 一并读回，没有就为 0。
    PARSE_GUARD_DROP=0
    parse_start=$(date +%s 2>/dev/null); parse_start=${parse_start:-0}
    if ensure_bin_exec && grep -q "parse-rules" "$BIN" 2>/dev/null && out=$("$BIN" parse-rules "$1" "$2" "$3" 2>/dev/null); then
      case "$out" in
        plain=*)
          parse_n=${out#plain=}; parse_n=${parse_n%% *}
          parse_nw=${out##*wild=}; parse_nw=${parse_nw%% *}
          case "$out" in
            *guard=*) parse_gd=${out##*guard=}; parse_gd=${parse_gd%% *} ;;
            *) parse_gd=0 ;;
          esac
          case "$parse_gd" in ''|*[!0-9]*) parse_gd=0 ;; esac
          case "$parse_n$parse_nw" in ''|*[!0-9]*) ;;
            *)
              PARSE_N=$parse_n; PARSE_NW=$parse_nw; PARSE_GO=1; PARSE_GUARD_DROP=$parse_gd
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
    # fix54r7: 护栏丢弃数走旁路文件（awk END 写、下面读回记日志）；
    # 抽 awk 做等价比对时不传 dropfile，END 里判空跳过，不报错。
    _parse_drop="$2.guarddrop"
    : > "$_parse_drop"
    # AWK-PARSER-BEGIN (parsecmd_test.go 从这里抽 awk 程序做等价比对)
    LC_ALL=C awk -v plain="$2" -v wild="$3" -v dropfile="$_parse_drop" '
      BEGIN {
        # fix54r7: 裸整域护栏，与守护 parsecmd 同清单。云端名单里恰
        # 等于清单的 plain 域（如 ||gifshow.com^）后缀匹配会杀掉整
        # 个 App（2026-12-12 快手核心被误杀实证），解析时直接丢弃
        # 并计数；子域规则（如 ||ulog.gifshow.com^、||e.kuaishou.com^）
        # 不受影响，照常保留。清单：快手 8 + 抖音 4 + 主流 App/支付/
        # 电商主域。改清单必须与守护 parsecmd 同步改。
        _g = "gifshow.com ksapisrv.com kwaizt.com kuaishouzt.com kwaishop.com kuaixiaodian.com wsukwai.com kwaicdn.com k-dyn.com yximgs.com kuaishou.com kwai.com douyin.com snssdk.com toutiao.com bytedance.com byteimg.com qq.com wechat.com alipay.com taobao.com tmall.com jd.com pinduoduo.com yangkeduo.com bilibili.com bilivideo.com weibo.com weibo.cn baidu.com"
        _ng = split(_g, _ga, " ")
        for (_gi = 1; _gi <= _ng; _gi++) { guard[_ga[_gi]] = 1; prot[_gi] = _ga[_gi] }
        # fix54r46: 共享后缀裸条目护栏（与守护 sharedSuffixDenylist 同表）：
        # ||cloudfront.net^ / ||github.io^ / ||com.cn^ 后缀匹配杀/放全部租户。
        _sh = "cloudfront.net github.io gitlab.io googleapis.com googleusercontent.com amazonaws.com amazonaws.com.cn akamai.net akamaiedge.net akamaized.net edgesuite.net edgekey.net fastly.net azureedge.net azurefd.net cloudflare.net githubusercontent.com appspot.com firebaseapp.com web.app netlify.app vercel.app herokuapp.com s3.amazonaws.com com.cn net.cn org.cn gov.cn co.uk com.tw com.hk co.jp co.kr com.au com.br"
        _ns = split(_sh, _sa, " ")
        for (_gi = 1; _gi <= _ns; _gi++) guard[_sa[_gi]] = 1
        guard_dropped = 0
      }
      function wild_equiv_prot(d,   re, i) {
        # fix54r46: 通配等效整域命中保护域（*gifshow.com* / *snssdk*）丢弃；
        # 窄通配（ads*.gifshow.com）不命中裸域，保留。与守护同口径。
        re = d; gsub(/[.]/, "[.]", re); gsub(/\*/, ".*", re); re = "^" re "$"
        for (i = 1; i <= _ng; i++)
          if (prot[i] ~ re && ("x." prot[i]) ~ re) return 1
        return 0
      }
      function valid_wild(d,   tlds, firstlab, nseg, seg, i, longest, lit, nlab, lab, cnt, specific) {
        # fix54r3: mirror daemon validWildcardPattern (list.go) so the
        # awk fallback cannot admit over-broad wildcards Go rejects.
        if (d == "" || length(d) > 253) return 0
        if (d ~ /[^a-z0-9.*-]/) return 0
        if (d !~ /[a-z0-9]/) return 0
        nseg = split(d, seg, "*")
        longest = 0
        for (i = 1; i <= nseg; i++) if (length(seg[i]) > longest) longest = length(seg[i])
        if (longest < 3) return 0
        lit = d; gsub(/\*/, "", lit)
        nlab = split(lit, lab, ".")
        cnt = 0; specific = 0
        tlds = " app arpa asia audio biz blog cc click cloud club cn com company corp dev digital download edu fun game games global gov group home host icu info int internal io lan link live local lol mail me media mil mobi name net network news online onion org photo pics play press pro run shop site space store stream systems tech today top tv video vip wang website wiki work world xin xyz zone "
        for (i = 1; i <= nlab; i++) {
          if (lab[i] == "") continue
          cnt++
          if (length(lab[i]) >= 3 && index(tlds, " " lab[i] " ") == 0) specific = 1
          if (cnt == 1) firstlab = lab[i]
        }
        if (cnt == 0) return 0
        if (cnt == 1) return (length(firstlab) >= 4 && index(tlds, " " firstlab " ") == 0)
        return specific
      }
      {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
        if ($0 == "") next
        if (substr($0, 1, 1) == "!" || substr($0, 1, 1) == "#") next
        if (substr($0, 1, 4) == "@@||") $0 = substr($0, 5)
        else if (substr($0, 1, 2) == "||") $0 = substr($0, 3)
        else if (substr($0, 1, 1) == "|") $0 = substr($0, 2)
        # fix54r46: $badfilter 丢弃（旧版反成拦截规则）；$important
        # 以 ! 前缀保留进输出，守护梯队认它压云端白。
        important = 0
        p = index($0, "$")
        if (p) {
          _no = split(substr($0, p + 1), _oa, ",")
          for (_oi = 1; _oi <= _no; _oi++) {
            if (_oa[_oi] == "badfilter") next
            if (_oa[_oi] == "important") important = 1
          }
        }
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
          if (!valid_wild(d)) next
          if (wild_equiv_prot(d)) { guard_dropped++; next }
          print (important ? "!" d : d) > wild
          next
        }
        if (d ~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) {
          # fix54r7/r46: 裸整域/共享后缀护栏——恰等于清单才丢，子域保留。
          if (d in guard) { guard_dropped++; next }
          print (important ? "!" d : d) > plain
        }
      }
      END { if (dropfile != "") print guard_dropped + 0 > dropfile }' "$1"
    # AWK-PARSER-END
    PARSE_N=$(wc -l < "$2" 2>/dev/null | tr -d ' ')
    PARSE_NW=$(wc -l < "$3" 2>/dev/null | tr -d ' ')
    case "$PARSE_N$PARSE_NW" in ''|*[!0-9]*) PARSE_N=0; PARSE_NW=0 ;; esac
    # fix54r7: 护栏计数读回 + 日志。DATA 未定义时（合并脚本抽函数
    # 在电脑上跑）只计数不写日志，set -u 下也不报错。
    PARSE_GUARD_DROP=$(head -c 64 "$_parse_drop" </dev/null 2>/dev/null | tr -d ' \r\n')
    case "$PARSE_GUARD_DROP" in ''|*[!0-9]*) PARSE_GUARD_DROP=0 ;; esac
    rm -f "$_parse_drop" 2>/dev/null
    if [ "$PARSE_GUARD_DROP" -gt 0 ] && [ -n "${DATA:-}" ] && [ -d "$DATA" ]; then
      echo "${now:-$(nora_now)} parse-rules(awk): dropped $PARSE_GUARD_DROP bare guard domains from $1" >> "$DATA/daemon.log" 2>/dev/null
    fi
    _now=$(date +%s 2>/dev/null); _now=${_now:-0}; PARSE_SECS=$((_now - parse_start)); [ "$PARSE_SECS" -lt 0 ] && PARSE_SECS=0
  }
  # 代理探测：只认一次真实代理往返（经代理拿到任何 HTTP 码都算可用）。
  # 依次试 cdn/quantil/relay 三个下载域，单个域被代理上游拦不误判
  # 代理没就绪；连接被拒绝（rc 7，本机没监听）立即判无代理，不等。
  _proxy_ready() {
    command -v curl >/dev/null 2>&1 || return 1
    for _pr_u in https://cdn.jsdelivr.net/ https://quantil.jsdelivr.net/ https://rules.1006.ccwu.cc/; do
      _pc=$(curl -s --proto =https --proto-redir =https -o /dev/null --connect-timeout 2 -m 3 --proxy http://127.0.0.1:7890 -w "%{http_code}" "$_pr_u" 2>/dev/null)
      _pr_rc=$?
      case "$_pc" in ''|000) ;; *) return 0 ;; esac
      [ "$_pr_rc" = "7" ] && return 1
    done
    return 1
  }
  # 代理迟到等待：只在直连整轮失败后才等（开机 Box 晚起 30-60s 的
  # 情形），无代理且直连能下时一秒不等。CLOUD_PROXY_WAIT_S 默认
  # 60s，0=不等；等待受整轮预算钳制，留出代理重试一轮的时间。
  _pw_s=$(cfg_get CLOUD_PROXY_WAIT_S)
  case "$_pw_s" in ''|*[!0-9]*) _pw_s=10 ;; esac
  [ "$_pw_s" -gt 15 ] && _pw_s=15
  _proxy_wait_done=0
  _wait_proxy() {
    [ "$_pw_s" -gt 0 ] 2>/dev/null || return 1
    _proxy_ready && return 0
    [ "$_proxy_wait_done" = "1" ] && return 1
    _proxy_wait_done=1
    _wp_max=$_pw_s
    _wp_cap=$(( $(_upd_left) - 60 ))
    [ "$_wp_cap" -lt 0 ] && _wp_cap=0
    [ "$_wp_max" -gt "$_wp_cap" ] && _wp_max=$_wp_cap
    [ "$_wp_max" -le 0 ] && return 1
    echo "$now cloud update: direct round failed, waiting up to ${_wp_max}s for proxy" >> "$DATA/daemon.log" 2>/dev/null
    _wp_el=0
    while [ "$_wp_el" -lt "$_wp_max" ]; do
      _upd_beat
      sleep 3
      _wp_el=$((_wp_el + 3))
      if _proxy_ready; then
        echo "$now cloud update: proxy ready after ${_wp_el}s wait" >> "$DATA/daemon.log" 2>/dev/null
        return 0
      fi
    done
    echo "$now cloud update: proxy still not ready after ${_wp_el}s" >> "$DATA/daemon.log" 2>/dev/null
    return 1
  }
  # r32: 全部下载地址加一次性时间戳破缓存（jsDelivr @main 分支边缘
  # 缓存最长约 12 小时，真机下到 117160 旧版而云端已 126240；raw/
  # relay/cloudflare 同样加，配合 no-cache 头）。注意 jsDelivr 可能
  # 忽略查询串，真正的兜底是下面 _dl_kind 的多源新鲜度比对。
  bust_url() {
    case "$1" in
      https://*)
        case "$1" in *\?*) printf '%s&v=%s' "$1" "$now_ts" ;; *) printf '%s?v=%s' "$1" "$now_ts" ;; esac ;;
      *) printf '%s' "$1" ;;
    esac
  }
  # 候选源视图 = module 发的那份 + $DATA 用户改动，按 URL 去重。
  _build_view() {
    _bv_out=$1
    : > "$_bv_out"
    for _bv_f in "$MODDIR/data/rule_sources.txt" "$SOURCES"; do
      [ -f "$_bv_f" ] || continue
      while IFS= read -r _bv_l || [ -n "$_bv_l" ]; do
        _bv_l=$(printf '%s' "$_bv_l" | tr -d '\r')
        case "$_bv_l" in ''|'#'*) continue ;; esac
        case "$_bv_l" in
          'mirror '*) _bv_r=${_bv_l#mirror }; _bv_u=${_bv_r#* } ;;
          'block '*|'allow '*) _bv_u=${_bv_l#* } ;;
          *) continue ;;
        esac
        case "$_bv_u" in 'https://'*) ;; *) continue ;; esac
        _bv_dup=0
        while IFS= read -r _bv_e; do
          case "$_bv_e" in
            'mirror '*) _bv_r2=${_bv_e#mirror }; _bv_u2=${_bv_r2#* } ;;
            *) _bv_u2=${_bv_e#* } ;;
          esac
          [ "$_bv_u2" = "$_bv_u" ] && { _bv_dup=1; break; }
        done < "$_bv_out"
        [ "$_bv_dup" = "1" ] && continue
        printf '%s\n' "$_bv_l" >> "$_bv_out"
      done < "$_bv_f"
    done
  }
  _sel_view="$DATA/.sources_view.$$"
  _build_view "$_sel_view"
  _orig_block=$(awk '$1=="block" {print $2; exit}' "$_sel_view" 2>/dev/null)
  _orig_allow=$(awk '$1=="allow" {print $2; exit}' "$_sel_view" 2>/dev/null)
  # 下载域名自家白名单兜底：六条镜像域名 + 订阅源里出现的全部主机，
  # 下载前确保在 safety_whitelist.txt 里（本地保险丝，优先级高于云端
  # 拦截）。旧版只靠云端白名单放行 cdn.jsdelivr.net--云端白名单一旦
  # 丢了这条或下载域进了黑名单，更新会被自家规则拦死、越更越下不
  # 到。种子文件已补齐六域，这里再自愈已有安装的运行时副本。
  _ensure_download_whitelist() {
    _edw_hosts="cdn.jsdelivr.net quantil.jsdelivr.net fastly.jsdelivr.net gcore.jsdelivr.net 0106.us.ci raw.githubusercontent.com api.github.com rules.1006.ccwu.cc nora-adblock-update.wazjy041006.workers.dev"
    if [ -s "$_sel_view" ]; then
      _edw_extra=$(awk '{for (i=1;i<=NF;i++) if ($i ~ /^https:\/\//) {u=$i; sub(/^https:\/\//,"",u); sub(/\/.*/,"",u); print u}}' "$_sel_view" 2>/dev/null | sort -u)
      for _edw_h in $_edw_extra; do
        case " $_edw_hosts " in *" $_edw_h "*) ;; *) _edw_hosts="$_edw_hosts $_edw_h" ;; esac
      done
    fi
    _edw_file="$DATA/safety_whitelist.txt"
    _edw_add=""
    for _edw_h in $_edw_hosts; do
      case "$_edw_h" in ''|*[!A-Za-z0-9.-]*) continue ;; esac
      grep -qx "$_edw_h" "$_edw_file" 2>/dev/null || _edw_add="$_edw_add $_edw_h"
    done
    [ -n "$_edw_add" ] || return 0
    _edw_tmp="$_edw_file.tmp.$$"
    if [ -f "$_edw_file" ]; then cp "$_edw_file" "$_edw_tmp" 2>/dev/null || return 0
    else printf '# 安全白名单（本地保险丝，不是规则集）\n' > "$_edw_tmp" || return 0; fi
    # 保证末尾换行再追加，不粘行。
    [ -s "$_edw_tmp" ] && [ -n "$(tail -c 1 "$_edw_tmp" 2>/dev/null)" ] && printf '\n' >> "$_edw_tmp"
    printf '# 云端规则下载域名（update-rules 自愈补齐，勿删：删了更新会被自家规则拦）\n' >> "$_edw_tmp"
    for _edw_h in $_edw_add; do printf '%s\n' "$_edw_h" >> "$_edw_tmp"; done
    if mv "$_edw_tmp" "$_edw_file" 2>/dev/null; then
      echo "$now cloud update: safety whitelist ensured download hosts:$_edw_add" >> "$DATA/daemon.log" 2>/dev/null
    else
      rm -f "$_edw_tmp" 2>/dev/null
    fi
  }
  _ensure_download_whitelist
  # 线路静态优先级（直连时）：jsDelivr 国内节点 cdn/quantil/fastly
  # 优先，cloudflare/relay 次之，raw 垫底。测速实测为主，静态序只
  # 做惩罚分与测速全失败时的排序--raw 直连常被墙，测速偶然快也不
  # 该抢在国内节点前面；走代理时不加惩罚，纯按实测。
  _cand_rank() {
    case "$1" in primary) echo 0 ;; quantil) echo 1 ;; fastly) echo 2 ;;
      gcore) echo 3 ;; cloudflare) echo 4 ;; relay) echo 5 ;;
      api) echo 6 ;; raw) echo 7 ;; *) echo 8 ;; esac
  }
  _cand_penalty() {
    [ "$ROUTE" = "proxy" ] && { echo 0; return; }
    case "$1" in primary|quantil|fastly|gcore) echo 0 ;;
      cloudflare|relay) echo 300 ;; api) echo 1500 ;; raw) echo 2000 ;; *) echo 500 ;; esac
  }
  # _build_candidates <kind> <out>: name<TAB>url。视图里该 kind 的
  # 全部线路 + 由主源派生的 quantil/fastly/relay/raw（用户把源表
  # 删到只剩主源时备路仍在）。按 URL 去重。
  _build_candidates() {
    _bc_kind=$1; _bc_out=$2
    : > "$_bc_out"
    while IFS= read -r _bc_l || [ -n "$_bc_l" ]; do
      _bc_l=$(printf '%s' "$_bc_l" | tr -d '\r')
      case "$_bc_l" in ''|'#'*) continue ;; esac
      case "$_bc_l" in
        "mirror $_bc_kind "*)
          _bc_r=${_bc_l#mirror "$_bc_kind" }
          _bc_u=${_bc_r%% *}; _bc_n=${_bc_r#* }
          [ "$_bc_n" = "$_bc_u" ] && _bc_n=mirror ;;
        "$_bc_kind "*)
          _bc_u=${_bc_l#* }; _bc_n=primary ;;
        *) continue ;;
      esac
      case "$_bc_u" in 'https://'*) ;; *) continue ;; esac
      case "$_bc_n" in ''|*[!A-Za-z0-9._-]*) _bc_n=mirror ;; esac
      awk -F"\t" -v u="$_bc_u" '$2==u{f=1} END{exit !f}' "$_bc_out" 2>/dev/null && continue
      printf '%s\t%s\n' "$_bc_n" "$_bc_u" >> "$_bc_out"
    done < "$_sel_view"
    case "$_bc_kind" in block) _bc_orig=$_orig_block ;; *) _bc_orig=$_orig_allow ;; esac
    if [ -n "$_bc_orig" ]; then
      for _bc_pair in "quantil $(cdn_url quantil.jsdelivr.net "$_bc_orig")" \
                      "fastly $(cdn_url fastly.jsdelivr.net "$_bc_orig")" \
                      "gcore $(cdn_url gcore.jsdelivr.net "$_bc_orig")" \
                      "relay $(relay_url "$_bc_orig")" \
                      "api $(api_url "$_bc_orig")" \
                      "raw $(fallback_url "$_bc_orig")"; do
        _bc_n=${_bc_pair%% *}; _bc_u=${_bc_pair#* }
        [ -n "$_bc_u" ] || continue
        case "$_bc_u" in 'https://'*) ;; *) continue ;; esac
        awk -F"\t" -v u="$_bc_u" '$2==u{f=1} END{exit !f}' "$_bc_out" 2>/dev/null && continue
        printf '%s\t%s\n' "$_bc_n" "$_bc_u" >> "$_bc_out"
      done
    fi
  }
  _build_candidates block "$tmpdir/cands_block.txt"
  _build_candidates allow "$tmpdir/cands_allow.txt"
  # 测速排序（按当前路线实测）：只测 block 候选（allow 同主机同线路，
  # 旧版 block/allow 各测 6 条串行、死线路光测速就吃 96 秒），六条
  # 并行探、每条 connect 2s/max 3s（r40 短超时），整轮封顶约 3 秒；
  # 结果缓存 10 分钟（按路线+线路名集合），重复更新/面板刚测完
  # 直接复用。结果按
  # 线路名映射到 allow。非 2xx/3xx 记失败（404 最快也不能胜出）。
  # 排序结果落 ordered_<kind>_<route>.txt：name<TAB>url<TAB>ms，
  # 换路线重试时按新路线重测，不拿直连测速套代理。
  _order_candidates() {
    _oc_probe_kind=block
    [ -s "$tmpdir/cands_block.txt" ] || _oc_probe_kind=allow
    : > "$tmpdir/probe_ms.txt"
    # r39: 手动选源时跳过测速，排序只认 PREF_SRC 置顶。
    # r40: ms 缓存新鲜（<600s）且线路名集合一致时复用，不重测。
    _oc_cache_hit=0
    if [ -z "${PREF_SRC:-}" ] && [ -s "$DATA/src_probe_ms_${ROUTE}.cache" ] && [ -s "$tmpdir/cands_${_oc_probe_kind}.txt" ]; then
      _oc_names=$(awk -F"\t" '{print $1}' "$tmpdir/cands_${_oc_probe_kind}.txt" 2>/dev/null | sort | tr '\n' ' ')
      _oc_c_epoch=$(head -n 1 "$DATA/src_probe_ms_${ROUTE}.cache" </dev/null 2>/dev/null)
      _oc_c_names=$(sed -n '2p' "$DATA/src_probe_ms_${ROUTE}.cache" </dev/null 2>/dev/null)
      _oc_now=$(date '+%s' 2>/dev/null)
      case "$_oc_c_epoch" in ''|*[!0-9]*) _oc_c_epoch=0 ;; esac
      case "$_oc_now" in ''|*[!0-9]*) _oc_now=0 ;; esac
      if [ "$_oc_c_names" = "$_oc_names" ] && [ "$_oc_c_epoch" -gt 0 ] && \
         [ $((_oc_now - _oc_c_epoch)) -ge 0 ] && [ $((_oc_now - _oc_c_epoch)) -lt 600 ]; then
        tail -n +3 "$DATA/src_probe_ms_${ROUTE}.cache" </dev/null | head -c 65536 > "$tmpdir/probe_ms.txt"
        [ -s "$tmpdir/probe_ms.txt" ] && _oc_cache_hit=1
      fi
    fi
    if [ "$_oc_cache_hit" = "0" ] && [ -z "${PREF_SRC:-}" ] && _curl_usable && [ -s "$tmpdir/cands_${_oc_probe_kind}.txt" ]; then
      _oc_pids=""
      while IFS="$(printf '\t')" read -r _oc_n _oc_u; do
        [ -n "$_oc_u" ] || continue
        _oc_safe=$(printf '%s' "$_oc_n" | tr -c 'A-Za-z0-9._-' '_')
        (
          _oc_hdr=""; case "$_oc_u" in https://api.github.com/*) _oc_hdr="Accept: application/vnd.github.raw" ;; esac
          if [ "$ROUTE" = "proxy" ]; then
            _r=$(curl -sL --proto =https --proto-redir =https ${_oc_hdr:+-H "$_oc_hdr"} -o /dev/null --connect-timeout 2 -m 3 -r 0-1023 --proxy http://127.0.0.1:7890 -w '%{http_code} %{time_total}' "$(bust_url "$_oc_u")" 2>/dev/null)
          else
            _r=$(curl -sL --proto =https --proto-redir =https ${_oc_hdr:+-H "$_oc_hdr"} -o /dev/null --connect-timeout 2 -m 3 -r 0-1023 --noproxy '*' -w '%{http_code} %{time_total}' "$(bust_url "$_oc_u")" 2>/dev/null)
          fi
          _c=${_r%% *}; _t=${_r##* }
          case "$_c" in 2??|3??) _m=$(printf '%s' "$_t" | awk '{printf "%d", $1*1000}') ;; *) _m=999999 ;; esac
          case "$_m" in ''|*[!0-9]*) _m=999999 ;; esac
          printf '%s %s\n' "$_oc_n" "$_m" > "$tmpdir/probe_r_${_oc_safe}.txt"
        ) &
        _oc_pids="$_oc_pids $!"
      done < "$tmpdir/cands_${_oc_probe_kind}.txt"
      for _oc_p in $_oc_pids; do wait "$_oc_p" 2>/dev/null; done
      # r31 根因：旧版 cat probe_*.txt > probe_ms.txt，glob 含输出
      # 文件本身，toybox cat 不做同文件检测，读多少写多少无限自
      # 追加（真机 cat R 状态烧 CPU、更新永不下载）。结果文件改
      # probe_r_* 前缀与汇总文件不重叠，汇总走 tmp+mv 并限量。
      cat "$tmpdir"/probe_r_*.txt 2>/dev/null </dev/null | head -c 65536 > "$tmpdir/probe_ms.txt.tmp"
      mv "$tmpdir/probe_ms.txt.tmp" "$tmpdir/probe_ms.txt" 2>/dev/null
      rm -f "$tmpdir"/probe_r_*.txt 2>/dev/null
      # r40: 落 ms 缓存供 10 分钟内重复更新/面板复用
      if [ -s "$tmpdir/probe_ms.txt" ]; then
        _oc_names=$(awk -F"\t" '{print $1}' "$tmpdir/cands_${_oc_probe_kind}.txt" 2>/dev/null | sort | tr '\n' ' ')
        { date '+%s' 2>/dev/null; printf '%s\n' "$_oc_names"; head -c 65536 "$tmpdir/probe_ms.txt" </dev/null; } \
          > "$DATA/src_probe_ms_${ROUTE}.cache.tmp.$$" 2>/dev/null && \
          mv "$DATA/src_probe_ms_${ROUTE}.cache.tmp.$$" "$DATA/src_probe_ms_${ROUTE}.cache" 2>/dev/null
      fi
    fi
    _oc_last_ok=$(head -n 1 "$DATA/.src_last_ok" 2>/dev/null </dev/null | tr -d '\r')
    case "$_oc_last_ok" in ''|*[!A-Za-z0-9._-]*) _oc_last_ok="" ;; esac
    _upd_beat
    for _oc_kind in block allow; do
      _oc_out="$tmpdir/ordered_${_oc_kind}_${ROUTE}.txt"
      : > "$_oc_out.raw"
      while IFS="$(printf '\t')" read -r _oc_n _oc_u; do
        [ -n "$_oc_u" ] || continue
        _oc_ms=$(awk -v n="$_oc_n" '$1==n {print $2; exit}' "$tmpdir/probe_ms.txt" 2>/dev/null)
        case "$_oc_ms" in ''|*[!0-9]*) _oc_ms=999999 ;; esac
        _oc_rank=$(_cand_rank "$_oc_n")
        if [ -n "$PREF_SRC" ] && { [ "$PREF_SRC" = "$_oc_n" ] || [ "$PREF_SRC" = "$_oc_u" ]; }; then
          _oc_score=-1000000
        elif [ "$_oc_ms" -ge 999999 ]; then
          _oc_score=$((999999 + _oc_rank * 1000 + $(_cand_penalty "$_oc_n")))
        else
          _oc_score=$((_oc_ms + $(_cand_penalty "$_oc_n")))
          # 1.5.1-r2 粘性：上次成功线路优先（测速 1KB 快不等于整文件
          # 稳，实证过的线路少翻车）。测速失败不享受。
          [ -n "${_oc_last_ok:-}" ] && [ "$_oc_n" = "$_oc_last_ok" ] && _oc_score=$((_oc_score - 600))
        fi
        printf '%s %s %s %s %s\n' "$_oc_score" "$_oc_rank" "$_oc_n" "$_oc_u" "$_oc_ms" >> "$_oc_out.raw"
      done < "$tmpdir/cands_${_oc_kind}.txt"
      sort -n -k1,1 -k2,2 "$_oc_out.raw" 2>/dev/null | awk '{printf "%s\t%s\t%s\n", $3, $4, $5}' > "$_oc_out"
      rm -f "$_oc_out.raw" 2>/dev/null
      # 1.5.1-r2 下载优化：权威源（relay/relayw/api/raw，内容实时）
      # 测速与最快镜像差距 ≤1000 分时权威源置顶，一次下载收工——旧
      # 逻辑先下镜像再下权威比对，3.3MB 下两遍。权威源慢很多时仍
      # 镜像先行+比对，新鲜度口径不变。手动选源不重排。
      if [ -z "${PREF_SRC:-}" ] && [ -s "$_oc_out" ]; then
        awk -F"\t" '
          { n[NR]=$1; u[NR]=$2; m[NR]=$3 }
          END {
            if (NR < 2) { for (i=1;i<=NR;i++) printf "%s\t%s\t%s\n", n[i], u[i], m[i]; exit }
            auth = 0
            for (i=1;i<=NR;i++) if (n[i]=="relay"||n[i]=="relayw"||n[i]=="api"||n[i]=="raw") { auth=i; break }
            if (auth > 1 && m[auth] < 999999 && m[1] < 999999 && m[auth] <= m[1] + 1000) {
              printf "%s\t%s\t%s\n", n[auth], u[auth], m[auth]
              for (i=1;i<=NR;i++) if (i != auth) printf "%s\t%s\t%s\n", n[i], u[i], m[i]
            } else {
              for (i=1;i<=NR;i++) printf "%s\t%s\t%s\n", n[i], u[i], m[i]
            }
          }' "$_oc_out" > "$_oc_out.re" 2>/dev/null && mv "$_oc_out.re" "$_oc_out" 2>/dev/null
      fi
    done
    echo "$now cloud update: route=$ROUTE order block=[$(awk '{printf "%s:%sms ", $1, $3}' "$tmpdir/ordered_block_${ROUTE}.txt" 2>/dev/null)] pref=${PREF_SRC:-auto}" >> "$DATA/daemon.log" 2>/dev/null
  }
  # 下载进度监控（面板轮询 cloud_progress.txt）。
  _prog_total() {
    if [ "$ROUTE" = "proxy" ]; then
      _pt=$(curl -sIL --proto =https --proto-redir =https --connect-timeout 3 -m 4 --proxy http://127.0.0.1:7890 "$1" 2>/dev/null | tr -d '\r' | awk '/^HTTP\// {code=$2; v=""} tolower($1)=="content-length:" {v=$2} END {if (code ~ /^[23]/ && v != "") print v}')
    else
      _pt=$(curl -sIL --proto =https --proto-redir =https --connect-timeout 3 -m 4 --noproxy '*' "$1" 2>/dev/null | tr -d '\r' | awk '/^HTTP\// {code=$2; v=""} tolower($1)=="content-length:" {v=$2} END {if (code ~ /^[23]/ && v != "") print v}')
    fi
    case "$_pt" in ''|*[!0-9]*) _pt=0 ;; esac
    printf '%s' "$_pt"
  }
  _prog_mon() {
    # r41: per-kind progress file (block/allow parallel no longer
    # overwrite each other) + smoothed speed; total is the previous
    # on-disk size estimate (compressed transfer, decompressed got).
    _mk=$1; _mn=$2; _md=$3; _mt=$4; _mflag=$5
    _mgc=0; _mprev=0; _mspd=0
    while [ ! -f "$_mflag" ] && [ "$_mgc" -lt 600 ]; do
      _mgc=$((_mgc + 1))
      if [ -f "$_md" ]; then _mg=$(wc -c < "$_md" 2>/dev/null | tr -d ' '); else _mg=0; fi
      case "$_mg" in ''|*[!0-9]*) _mg=0 ;; esac
      _mdelta=$((_mg - _mprev)); [ "$_mdelta" -lt 0 ] && _mdelta=0
      _mspd=$(( (_mspd + _mdelta) / 2 )); _mprev=$_mg
      _mp=0
      [ "$_mt" -gt 0 ] 2>/dev/null && _mp=$((_mg * 100 / _mt))
      [ "$_mp" -gt 99 ] && _mp=99
      {
        echo "phase=download"
        echo "kind=$_mk"
        echo "source=$_mn"
        echo "route=$ROUTE"
        echo "got=$_mg"
        echo "total=$_mt"
        echo "pct=$_mp"
        echo "speed_bps=$_mspd"
      } > "$DATA/cloud_progress_${_mk}.txt.tmp.$$" 2>/dev/null && mv "$DATA/cloud_progress_${_mk}.txt.tmp.$$" "$DATA/cloud_progress_${_mk}.txt" 2>/dev/null
      sleep 1
    done
  }
  _backoff_s=$(cfg_get CLOUD_RETRY_BACKOFF_S)
  case "$_backoff_s" in ''|*[!0-9]*) _backoff_s=1 ;; esac
  [ "$_backoff_s" -gt 10 ] && _backoff_s=10
  _prev_disk_block=$(count_domains "$LISTDIR/blocklist.txt")
  case "$_prev_disk_block" in ''|*[!0-9]*) _prev_disk_block=0 ;; esac
  # 失败人话（面板 error= 直接显示）：分类 + 试了几条/哪条路线 +
  # 旧名单保留。fake-ip 只在有证据（解析到 198.18 段）时才提，
  # 不预设用户当前是 fake-ip 还是 redir-host。
  _fail_human() { # $1=kind $2=fail_kind $3=detail $4=attempts
    _fh_what="拦截名单"; [ "$1" = "allow" ] && _fh_what="放行名单"
    _fh_routes="直连"; [ "$ROUTES_TRIED" = "proxy" ] && _fh_routes="代理"
    [ "$ROUTES_TRIED" = "direct proxy" ] || [ "$ROUTES_TRIED" = "proxy direct" ] && _fh_routes="直连+代理"
    case "$2" in
      blocked) echo "${_fh_what}下载被拦：$3。已试 $4 次（$_fh_routes），旧名单保留。下载域名已加入安全白名单，重试一次；还不行检查私人 DNS/代理的 DNS 模式是否把下载域名映射或拦掉" ;;
      proxy) echo "${_fh_what}下载失败：代理未就绪或上游不通（$3）。已试 $4 次（$_fh_routes），旧名单保留。等代理连通后重试；不用代理时关掉代理走直连也能下" ;;
      dns) echo "${_fh_what}下载失败：$3。已试 $4 次（$_fh_routes），旧名单保留。检查网络 DNS，或换个网络重试" ;;
      timeout) echo "${_fh_what}下载超时：$3。已试 $4 次（$_fh_routes），旧名单保留。网络太慢时换个网络/时段重试" ;;
      truncated) echo "${_fh_what}下载不完整：$3。已试 $4 次（$_fh_routes），旧名单保留，稍后重试" ;;
      guard) echo "${_fh_what}新名单条数异常，已拦截落盘：$3。旧名单保留；确认云端确实减量时用 update-rules --force 放行一次" ;;
      *) echo "${_fh_what}下载失败：$3。已试 $4 次（$_fh_routes），旧名单保留，检查网络后重试" ;;
    esac
  }
  # _dl_kind <kind> <idx>: 按当前路线测速序逐条试全部候选线路，
  # 一条失败自动换下一条（退避），每条至少一轮。下载到但条数异常
  # 少（截断/镜像旧文件：block <1000 或不到磁盘一半，allow <10）
  # 先记为嫌疑继续换线，全是嫌疑时用条数最多的一份交给后面的
  # shrink guard 裁决--guard 不放松，只是别让第一条坏镜像定生死。
  _dl_kind() {
    _dk_kind=$1; _dk_idx=$2
    _dk_ok=0; _dk_n=0; _dk_nw=0; _dk_via=""; _dk_url=""; _dk_bytes=0
    _dk_raw=0; _dk_sha=""; _dk_parse=awk; _dk_parse_secs=0; _dk_attempts=0
    _dk_fail_kind=network; _dk_fail_detail="没有可用线路"; _dk_suspect=0
    _dk_best_n=-1; _dk_best_via=""; _dk_best_url=""; _dk_best_bytes=0
    _dk_best_raw=0; _dk_best_sha=""; _dk_best_parse=awk; _dk_best_secs=0; _dk_best_nw=0
    _dk_src_time=""; _dk_best_time=""; _dk_fresh=unverified; _dk_best_suspect=1
    # r32 新鲜度比对：relay（Worker no-store）/raw 为权威源；镜像源
    # （jsDelivr 系/cloudflare）先下到不直接收工，留作 best 继续试
    # 权威源，两边条数取大（校验已过）；权威源全失败才用镜像份。
    # 用户手动选了线路（PREF_SRC）则尊重选择，不比对。
    _dk_auth_left=$(awk -F"\t" '$1=="relay" || $1=="relayw" || $1=="raw" || $1=="api" {c++} END{print c+0}' "$tmpdir/ordered_${_dk_kind}_${ROUTE}.txt" 2>/dev/null)
    case "$_dk_auth_left" in ''|*[!0-9]*) _dk_auth_left=0 ;; esac
    _dk_total=$(wc -l < "$tmpdir/ordered_${_dk_kind}_${ROUTE}.txt" 2>/dev/null | tr -d ' ')
    case "$_dk_total" in ''|*[!0-9]*) _dk_total=0 ;; esac
    _dk_seen=0
    while IFS="$(printf '\t')" read -r _dk_name _dk_curl_url _dk_ms; do
      [ -n "$_dk_curl_url" ] || continue
      _dk_seen=$((_dk_seen + 1))
      # r32: 已暂存一份镜像且权威源还没试时，其余镜像直接跳过
      # （同为 jsDelivr 缓存，多下无益），直奔 relay/raw 比对。
      if [ "$_dk_best_n" -ge 0 ] && [ "$_dk_best_suspect" = "0" ] && [ "$_dk_auth_left" -gt 0 ]; then
        case "$_dk_name" in relay|relayw|raw|api) ;; *) continue ;; esac
      fi
      [ -n "$_dk_url" ] || _dk_url=$_dk_curl_url
      if [ "$(_upd_left)" -le 25 ]; then
        _dk_fail_kind=timeout; _dk_fail_detail="整轮预算不足，未试完所有线路"
        break
      fi
      if [ "$_dk_attempts" -gt 0 ] && [ "$_backoff_s" -gt 0 ]; then
        _dk_sleep=$((_backoff_s * _dk_attempts)); [ "$_dk_sleep" -gt 5 ] && _dk_sleep=5
        sleep "$_dk_sleep"
      fi
      _dk_attempts=$((_dk_attempts + 1))
      case "$_dk_name" in relay|relayw|raw|api) [ "$_dk_auth_left" -gt 0 ] && _dk_auth_left=$((_dk_auth_left - 1)) ;; esac
      _upd_beat
      _dk_dl="$tmpdir/dl_${_dk_kind}_${_dk_name}"
      _dk_flag="$tmpdir/.prog_done_${_dk_kind}_${_dk_attempts}"
      rm -f "$_dk_flag" 2>/dev/null
      # r41: 总量用磁盘旧名单大小估（不 HEAD 探，零额外流量/等待）
      if [ "$_dk_kind" = "block" ]; then _dk_tot=$(wc -c < "$LISTDIR/blocklist.txt" 2>/dev/null | tr -d ' ')
      else _dk_tot=$(wc -c < "$LISTDIR/whitelist.txt" 2>/dev/null | tr -d ' '); fi
      case "$_dk_tot" in ''|*[!0-9]*) _dk_tot=0 ;; esac
      _prog_mon "$_dk_kind" "$_dk_name" "$_dk_dl" "$_dk_tot" "$_dk_flag" &
      _dk_mon=$!
      if fetch_url "$(bust_url "$_dk_curl_url")" "$_dk_dl" "$_dk_kind" "$_dk_ms"; then
        touch "$_dk_flag" 2>/dev/null; kill "$_dk_mon" 2>/dev/null; wait "$_dk_mon" 2>/dev/null
        parse_rules_file "$_dk_dl" "$tmpdir/parsed_${_dk_kind}_try" "$tmpdir/parsed_${_dk_kind}_try.wild"
        _dk_tn=$PARSE_N; _dk_tnw=$PARSE_NW
        _dk_ttime=$FETCH_SRC_TIME
        _dk_tbytes=$(wc -c < "$_dk_dl" 2>/dev/null | tr -d ' ')
        _dk_traw=$(wc -l < "$_dk_dl" 2>/dev/null | tr -d ' ')
        if command -v sha256sum >/dev/null 2>&1; then _dk_tsha=$(sha256sum "$_dk_dl" 2>/dev/null | cut -c1-16); else _dk_tsha=""; fi
        if [ "$PARSE_GO" = "1" ]; then _dk_tparse=go; else _dk_tparse=awk; fi
        if [ "$_dk_tn" -le 0 ]; then
          _dk_fail_kind=truncated; _dk_fail_detail="线路 $_dk_name 下载到文件但解析出 0 条（内容不对/被劫持页）"
          echo "$now cloud update: $_dk_kind via $_dk_name ($ROUTE) parsed 0, next mirror" >> "$DATA/daemon.log" 2>/dev/null
          continue
        fi
        _dk_sus=0
        if [ "$_dk_kind" = "block" ]; then
          [ "$_dk_tn" -lt 1000 ] && _dk_sus=1
          [ "$_prev_disk_block" -gt 2000 ] && [ $((_dk_tn * 2)) -lt "$_prev_disk_block" ] && _dk_sus=1
        else
          [ "$_dk_tn" -lt 10 ] && _dk_sus=1
        fi
        if [ "$_dk_sus" = "1" ] && [ "$_dk_seen" -lt "$_dk_total" ]; then
          echo "$now cloud update: $_dk_kind via $_dk_name ($ROUTE) only $_dk_tn rules (suspect truncated/stale), next mirror" >> "$DATA/daemon.log" 2>/dev/null
          if [ "$_dk_tn" -gt "$_dk_best_n" ]; then
            cp "$tmpdir/parsed_${_dk_kind}_try" "$tmpdir/parsed_${_dk_kind}_best" 2>/dev/null
            cp "$tmpdir/parsed_${_dk_kind}_try.wild" "$tmpdir/parsed_${_dk_kind}_best.wild" 2>/dev/null
            _dk_best_n=$_dk_tn; _dk_best_nw=$_dk_tnw; _dk_best_via=$_dk_name; _dk_best_url=$_dk_curl_url
            _dk_best_bytes=$_dk_tbytes; _dk_best_raw=$_dk_traw; _dk_best_sha=$_dk_tsha
            _dk_best_parse=$_dk_tparse; _dk_best_secs=$PARSE_SECS; _dk_best_time=$_dk_ttime; _dk_best_suspect=1
          fi
          _dk_fail_kind=guard; _dk_fail_detail="线路 $_dk_name 只解析出 $_dk_tn 条，明显少于现有名单"
          continue
        fi
        # 接受这一份（嫌疑但已是最后一条也接受，guard 后面裁决）。
        # r32: 镜像源先到且还有权威源未试 -> 暂存继续比对，不收工。
        case "$_dk_name" in relay|relayw|raw|api) _dk_auth=1 ;; *) _dk_auth=0 ;; esac
        if [ "$_dk_auth" = "0" ] && [ -z "${PREF_SRC:-}" ] && [ "$_dk_auth_left" -gt 0 ] && [ "$_dk_seen" -lt "$_dk_total" ]; then
          echo "$now cloud update: $_dk_kind via $_dk_name ($ROUTE) ok rules=$_dk_tn, checking authoritative source for fresher copy" >> "$DATA/daemon.log" 2>/dev/null
          if [ "$_dk_tn" -gt "$_dk_best_n" ]; then
            cp "$tmpdir/parsed_${_dk_kind}_try" "$tmpdir/parsed_${_dk_kind}_best" 2>/dev/null
            cp "$tmpdir/parsed_${_dk_kind}_try.wild" "$tmpdir/parsed_${_dk_kind}_best.wild" 2>/dev/null
            _dk_best_n=$_dk_tn; _dk_best_nw=$_dk_tnw; _dk_best_via=$_dk_name; _dk_best_url=$_dk_curl_url
            _dk_best_bytes=$_dk_tbytes; _dk_best_raw=$_dk_traw; _dk_best_sha=$_dk_tsha
            _dk_best_parse=$_dk_tparse; _dk_best_secs=$PARSE_SECS; _dk_best_time=$_dk_ttime; _dk_best_suspect=0
          fi
          _upd_beat
          continue
        fi
        # 权威源到手且镜像暂存条数更大 -> 镜像那份更新，用暂存。
        if [ "$_dk_auth" = "1" ] && [ "$_dk_best_n" -gt "$_dk_tn" ]; then
          echo "$now cloud update: $_dk_kind authoritative $_dk_name rules=$_dk_tn < mirror $_dk_best_via rules=$_dk_best_n, keep mirror copy" >> "$DATA/daemon.log" 2>/dev/null
          cp "$tmpdir/parsed_${_dk_kind}_best" "$tmpdir/parsed_${_dk_kind}" 2>/dev/null
          cp "$tmpdir/parsed_${_dk_kind}_best.wild" "$tmpdir/parsed_${_dk_kind}.wild" 2>/dev/null
          _dk_ok=1; _dk_n=$_dk_best_n; _dk_nw=$_dk_best_nw; _dk_via=$_dk_best_via; _dk_url=$_dk_best_url
          _dk_bytes=$_dk_best_bytes; _dk_raw=$_dk_best_raw; _dk_sha=$_dk_best_sha
          _dk_parse=$_dk_best_parse; _dk_parse_secs=$_dk_best_secs; _dk_suspect=0
          _dk_src_time=$_dk_best_time; _dk_fresh=verified_mirror_newer
          break
        fi
        cp "$tmpdir/parsed_${_dk_kind}_try" "$tmpdir/parsed_${_dk_kind}" 2>/dev/null
        cp "$tmpdir/parsed_${_dk_kind}_try.wild" "$tmpdir/parsed_${_dk_kind}.wild" 2>/dev/null
        _dk_ok=1; _dk_n=$_dk_tn; _dk_nw=$_dk_tnw; _dk_via=$_dk_name; _dk_url=$_dk_curl_url
        _dk_bytes=$_dk_tbytes; _dk_raw=$_dk_traw; _dk_sha=$_dk_tsha
        _dk_parse=$_dk_tparse; _dk_parse_secs=$PARSE_SECS; _dk_suspect=$_dk_sus
        _dk_src_time=$_dk_ttime
        if [ "$_dk_auth" = "1" ] && [ "$_dk_best_n" -ge 0 ]; then _dk_fresh=verified_authoritative
        elif [ "$_dk_auth" = "1" ]; then _dk_fresh=authoritative; fi
        echo "$now cloud update: $_dk_kind via $_dk_name ($ROUTE) ok rules=$_dk_tn bytes=$_dk_tbytes fresh=$_dk_fresh" >> "$DATA/daemon.log" 2>/dev/null
        break
      else
        touch "$_dk_flag" 2>/dev/null; kill "$_dk_mon" 2>/dev/null; wait "$_dk_mon" 2>/dev/null
        _dk_fail_kind=$FETCH_KIND; _dk_fail_detail="线路 $_dk_name：$FETCH_DETAIL"
        echo "$now cloud update: $_dk_kind via $_dk_name ($ROUTE) failed kind=$FETCH_KIND http=$FETCH_HTTP rc=$FETCH_RC $FETCH_DETAIL" >> "$DATA/daemon.log" 2>/dev/null
      fi
      _upd_beat
    done < "$tmpdir/ordered_${_dk_kind}_${ROUTE}.txt"
    if [ "$_dk_ok" = "0" ] && [ "$_dk_best_n" -gt 0 ]; then
      cp "$tmpdir/parsed_${_dk_kind}_best" "$tmpdir/parsed_${_dk_kind}" 2>/dev/null
      cp "$tmpdir/parsed_${_dk_kind}_best.wild" "$tmpdir/parsed_${_dk_kind}.wild" 2>/dev/null
      _dk_ok=1; _dk_n=$_dk_best_n; _dk_nw=$_dk_best_nw; _dk_via=$_dk_best_via; _dk_url=$_dk_best_url
      _dk_bytes=$_dk_best_bytes; _dk_raw=$_dk_best_raw; _dk_sha=$_dk_best_sha
      _dk_parse=$_dk_best_parse; _dk_parse_secs=$_dk_best_secs; _dk_suspect=$_dk_best_suspect
      _dk_src_time=$_dk_best_time; _dk_fresh=mirror_only_authoritative_failed
    fi
    # 1.5.1-r2: 记住成功线路，下轮排序粘性优先。
    if [ "$_dk_ok" = "1" ] && [ -n "$_dk_via" ]; then
      printf '%s\n' "$_dk_via" > "$DATA/.src_last_ok.tmp.$$" 2>/dev/null \
        && mv "$DATA/.src_last_ok.tmp.$$" "$DATA/.src_last_ok" 2>/dev/null
    fi
    ATTEMPTS_SUMMARY="${ATTEMPTS_SUMMARY:+$ATTEMPTS_SUMMARY }${_dk_kind}:route=$ROUTE,attempts=$_dk_attempts,via=${_dk_via:-none}"
    # 分源状态（字段与旧版兼容，新增 attempts/route/error_kind）。
    case "$_dk_kind" in block) _dk_orig=$_orig_block ;; *) _dk_orig=$_orig_allow ;; esac
    _dk_fb=$(fallback_url "${_dk_url:-$_dk_orig}"); [ -n "$_dk_fb" ] || _dk_fb=$(fallback_url "$_dk_orig")
    _dk_relay=$(relay_url "${_dk_url:-$_dk_orig}"); [ -n "$_dk_relay" ] || _dk_relay=$(relay_url "$_dk_orig")
    _dk_q=$(cdn_url quantil.jsdelivr.net "${_dk_url:-$_dk_orig}"); [ -n "$_dk_q" ] || _dk_q=$(cdn_url quantil.jsdelivr.net "$_dk_orig")
    _dk_f=$(cdn_url fastly.jsdelivr.net "${_dk_url:-$_dk_orig}"); [ -n "$_dk_f" ] || _dk_f=$(cdn_url fastly.jsdelivr.net "$_dk_orig")
    _dk_via_compat=$_dk_via; [ "$_dk_via_compat" = "raw" ] && _dk_via_compat=fallback
    {
      echo "src_${_dk_idx}_kind=$_dk_kind"
      echo "src_${_dk_idx}_url=$_dk_url"
      if [ "$_dk_ok" = "1" ]; then echo "src_${_dk_idx}_status=ok"; else echo "src_${_dk_idx}_status=fail"; fi
      echo "src_${_dk_idx}_count=$_dk_n"
      echo "src_${_dk_idx}_wild=$_dk_nw"
      echo "src_${_dk_idx}_parse=$_dk_parse"
      echo "src_${_dk_idx}_parse_secs=$_dk_parse_secs"
      echo "src_${_dk_idx}_bytes=$_dk_bytes"
      echo "src_${_dk_idx}_raw_lines=$_dk_raw"
      echo "src_${_dk_idx}_sha256=$_dk_sha"
      if [ "$_dk_ok" = "1" ]; then
        echo "src_${_dk_idx}_error="
        echo "src_${_dk_idx}_error_kind="
      else
        echo "src_${_dk_idx}_error=$(_fail_human "$_dk_kind" "$_dk_fail_kind" "$_dk_fail_detail" "$_dk_attempts")"
        echo "src_${_dk_idx}_error_kind=$_dk_fail_kind"
      fi
      echo "src_${_dk_idx}_via=${_dk_via_compat:-primary}"
      echo "src_${_dk_idx}_via_name=${_dk_via:-}"
      echo "src_${_dk_idx}_route=$ROUTE"
      echo "src_${_dk_idx}_attempts=$_dk_attempts"
      echo "src_${_dk_idx}_suspect=$_dk_suspect"
      echo "src_${_dk_idx}_fallback_url=$_dk_fb"
      echo "src_${_dk_idx}_relay_url=$_dk_relay"
      echo "src_${_dk_idx}_mirror_urls=$_dk_q $_dk_f"
      echo "src_${_dk_idx}_source_time=$_dk_src_time"
      echo "src_${_dk_idx}_fresh=$_dk_fresh"
    } > "$tmpdir/src_status_${_dk_kind}.txt"
    [ "$_dk_ok" = "1" ]
  }
  # _try_kind <kind> <idx>: 当前路线整轮换线；失败后换路线再整轮。
  # 直连失败 -> 等代理迟到（只等一次）-> 代理整轮 -> 还失败回直连
  # 退避再整轮（瞬时抖动）。代理先行失败 -> 直连整轮（无代理也能
  # 下，代理只是可选路线，不是前提）。
  _try_kind() {
    _tk_total=0
    # r41 智能路线：直连测速全灭（全 999999）且代理可用 -> 直接走
    # 代理，不逐条吃满直连超时；直连有任一通仍直连优先。
    if [ "$ROUTE" = "direct" ] && [ -z "${PREF_SRC:-}" ]; then
      _tk_direct_ok=$(awk -F"\t" '$3 < 999999 {c++} END{print c+0}' "$tmpdir/ordered_${1}_direct.txt" 2>/dev/null)
      case "$_tk_direct_ok" in ''|*[!0-9]*) _tk_direct_ok=1 ;; esac
      if [ "$_tk_direct_ok" = "0" ] && _proxy_ready; then
        echo "$now cloud update: direct probe all dead, switch proxy first ($1)" >> "$DATA/daemon.log" 2>/dev/null
        _set_route proxy
        [ -s "$tmpdir/ordered_${1}_proxy.txt" ] || _order_candidates
        _dl_kind "$1" "$2"; _tk_rc=$?; _tk_total=$((_tk_total + _dk_attempts))
        [ "$_tk_rc" = "0" ] && { _dk_attempts=$_tk_total; return 0; }
        _set_route direct
      fi
    fi
    _dl_kind "$1" "$2"; _tk_rc=$?; _tk_total=$((_tk_total + _dk_attempts))
    [ "$_tk_rc" = "0" ] && { _dk_attempts=$_tk_total; return 0; }
    if [ "$ROUTE" = "direct" ]; then
      if _wait_proxy; then
        _set_route proxy
        [ -s "$tmpdir/ordered_${1}_proxy.txt" ] || _order_candidates
        _dl_kind "$1" "$2"; _tk_rc=$?; _tk_total=$((_tk_total + _dk_attempts))
        [ "$_tk_rc" = "0" ] && { _dk_attempts=$_tk_total; return 0; }
        _set_route direct
      fi
      if [ "$(_upd_left)" -gt 60 ]; then
        [ "$_backoff_s" -gt 0 ] && sleep $((_backoff_s * 2))
        [ -s "$tmpdir/ordered_${1}_direct.txt" ] || _order_candidates
        _dl_kind "$1" "$2"; _tk_rc=$?; _tk_total=$((_tk_total + _dk_attempts))
        [ "$_tk_rc" = "0" ] && { _dk_attempts=$_tk_total; return 0; }
      fi
    else
      _set_route direct
      [ -s "$tmpdir/ordered_${1}_direct.txt" ] || _order_candidates
      _dl_kind "$1" "$2"; _tk_rc=$?; _tk_total=$((_tk_total + _dk_attempts))
      [ "$_tk_rc" = "0" ] && { _dk_attempts=$_tk_total; return 0; }
    fi
    _dk_attempts=$_tk_total
    return 1
  }
  # 起始路线：实测代理可用才走代理，否则立即直连，绝不先等代理。
  # --retry-proxy 是旧内部标记，语义保留为「先等代理再下」。
  # r28: 默认直连镜像优先（国内镜像），代理只作直连失败后的后备。
  _set_route direct
  echo "$now cloud update: start route=$ROUTE pref=${PREF_SRC:-auto}" >> "$DATA/daemon.log" 2>/dev/null
  _order_candidates
  echo "mirror_pref=${PREF_SRC:-auto}" >> "$tmpdir/src_status.txt"
  i=0; ok_n=0; fail_n=0; raw_total=0; go_all=1; parse_summary=""
  block_ok=0; allow_ok=0; block_fail_kind=""; allow_fail_kind=""
  block_fail_detail=""; allow_fail_detail=""; block_attempts=0; allow_attempts=0
  # r39: block/allow 并行下载（各写 parsed_<kind>/src_status_<kind>，
  # 路线切换在子 shell 内互不影响；ordered 文件已预生成，子 shell
  # 不再并发重测速）。结果经 result_<kind>.env 回主 shell。
  _run_kind() { # $1=kind $2=idx
    if _try_kind "$1" "$2"; then _rk_ok=1; else _rk_ok=0; fi
    {
      echo "ok=$_rk_ok"
      echo "parse=$_dk_parse"
      echo "parse_secs=$_dk_parse_secs"
      echo "raw=$_dk_raw"
      echo "attempts=$_dk_attempts"
      echo "fail_kind=$_dk_fail_kind"
      echo "fail_detail=$_dk_fail_detail"
    } > "$tmpdir/result_$1.env"
  }
  _kind_pids=""
  for _kind in block allow; do
    [ -s "$tmpdir/cands_${_kind}.txt" ] || continue
    i=$((i + 1))
    ( _run_kind "$_kind" "$i" ) &
    _kind_pids="$_kind_pids $!"
  done
  for _kp in $_kind_pids; do wait "$_kp" 2>/dev/null; done
  _upd_beat
  i=0
  for _kind in block allow; do
    [ -s "$tmpdir/cands_${_kind}.txt" ] || continue
    i=$((i + 1))
    _rk_ok=0; _rk_parse=awk; _rk_secs=0; _rk_raw=0; _rk_att=0; _rk_fk=""; _rk_fd=""
    if [ -f "$tmpdir/result_${_kind}.env" ]; then
      while IFS='=' read -r _rk_k _rk_v; do
        case "$_rk_k" in
          ok) _rk_ok=$_rk_v ;; parse) _rk_parse=$_rk_v ;;
          parse_secs) _rk_secs=$_rk_v ;; raw) _rk_raw=$_rk_v ;;
          attempts) _rk_att=$_rk_v ;; fail_kind) _rk_fk=$_rk_v ;;
          fail_detail) _rk_fd=$_rk_v ;;
        esac
      done < "$tmpdir/result_${_kind}.env"
    fi
    case "$_rk_raw" in ''|*[!0-9]*) _rk_raw=0 ;; esac
    case "$_rk_att" in ''|*[!0-9]*) _rk_att=0 ;; esac
    if [ "$_rk_ok" = "1" ]; then
      ok_n=$((ok_n + 1))
      [ "$_rk_parse" = "go" ] || go_all=0
      parse_summary="$parse_summary$_kind:$_rk_parse:${_rk_secs}s "
      raw_total=$((raw_total + _rk_raw))
      if [ "$_kind" = "block" ]; then block_ok=1; block_attempts=$_rk_att
      else allow_ok=1; allow_attempts=$_rk_att; fi
    else
      fail_n=$((fail_n + 1))
      if [ "$_kind" = "block" ]; then
        block_fail_kind=$_rk_fk; block_fail_detail=$_rk_fd; block_attempts=$_rk_att
      else
        allow_fail_kind=$_rk_fk; allow_fail_detail=$_rk_fd; allow_attempts=$_rk_att
      fi
    fi
    head -c 65536 "$tmpdir/src_status_${_kind}.txt" >> "$tmpdir/src_status.txt" 2>/dev/null </dev/null
  done
  # 合并输入：下到的 kind 用解析结果，没下到的为空（阈值/guard 后面
  # 裁决，旧名单此时还没动）。
  # r39: 合并零拷贝——parsed 直接改名成 *_all（旧版 head 全量拷贝
  # 3MB+ 再改名，纯浪费）；没下到的 kind 建空文件走阈值裁决。
  : > "$tmpdir/block_all.txt"; : > "$tmpdir/block_wild_all.txt"
  : > "$tmpdir/allow_all.txt"; : > "$tmpdir/allow_wild_all.txt"
  if [ "$block_ok" = "1" ]; then
    mv "$tmpdir/parsed_block" "$tmpdir/block_all.txt" 2>/dev/null
    mv "$tmpdir/parsed_block.wild" "$tmpdir/block_wild_all.txt" 2>/dev/null
  fi
  if [ "$allow_ok" = "1" ]; then
    mv "$tmpdir/parsed_allow" "$tmpdir/allow_all.txt" 2>/dev/null
    mv "$tmpdir/parsed_allow.wild" "$tmpdir/allow_wild_all.txt" 2>/dev/null
  fi
  [ "$ok_n" = "0" ] && go_all=0
  if [ "$block_ok" = "0" ] && [ -n "$block_fail_kind" ]; then
    FAIL_KIND=$block_fail_kind
    FAIL_HINT=$(_fail_human block "$block_fail_kind" "$block_fail_detail" "$block_attempts")
  elif [ "$allow_ok" = "0" ] && [ -n "$allow_fail_kind" ]; then
    FAIL_KIND=$allow_fail_kind
    FAIL_HINT=$(_fail_human allow "$allow_fail_kind" "$allow_fail_detail" "$allow_attempts")
  fi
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
  raw_total=${raw_total:-0}
  _upd_beat
  # fix54r2: 通配符约束（审查 P1-16）。Go 解析器路径不经过 awk 约束，
  # 所以合并后统一过滤两份 wild：最小长度、字面部分至少两个标签
  # （必须含点且不是 *.com/*com* 这类裸子串/TLD 封全网规则）。
  _filter_wild() { # $1=文件；输出丢弃条数
    [ -f "$1" ] || { echo 0; return 0; }
    LC_ALL=C awk -v dropfile="$1.drop" '
      function valid_wild(d,   tlds, firstlab, nseg, seg, i, longest, lit, nlab, lab, cnt, specific) {
        # fix54r3: mirror daemon validWildcardPattern (list.go) so the
        # awk fallback cannot admit over-broad wildcards Go rejects.
        if (d == "" || length(d) > 253) return 0
        if (d ~ /[^a-z0-9.*-]/) return 0
        if (d !~ /[a-z0-9]/) return 0
        nseg = split(d, seg, "*")
        longest = 0
        for (i = 1; i <= nseg; i++) if (length(seg[i]) > longest) longest = length(seg[i])
        if (longest < 3) return 0
        lit = d; gsub(/\*/, "", lit)
        nlab = split(lit, lab, ".")
        cnt = 0; specific = 0
        tlds = " app arpa asia audio biz blog cc click cloud club cn com company corp dev digital download edu fun game games global gov group home host icu info int internal io lan link live local lol mail me media mil mobi name net network news online onion org photo pics play press pro run shop site space store stream systems tech today top tv video vip wang website wiki work world xin xyz zone "
        for (i = 1; i <= nlab; i++) {
          if (lab[i] == "") continue
          cnt++
          if (length(lab[i]) >= 3 && index(tlds, " " lab[i] " ") == 0) specific = 1
          if (cnt == 1) firstlab = lab[i]
        }
        if (cnt == 0) return 0
        if (cnt == 1) return (length(firstlab) >= 4 && index(tlds, " " firstlab " ") == 0)
        return specific
      }
      BEGIN {
        _p = "gifshow.com ksapisrv.com kwaizt.com kuaishouzt.com kwaishop.com kuaixiaodian.com wsukwai.com kwaicdn.com k-dyn.com yximgs.com kuaishou.com kwai.com douyin.com snssdk.com toutiao.com bytedance.com byteimg.com qq.com wechat.com alipay.com taobao.com tmall.com jd.com pinduoduo.com yangkeduo.com bilibili.com bilivideo.com weibo.com weibo.cn baidu.com"
        _np = split(_p, _pa, " ")
      }
      function equiv_prot(d,   re, i) {
        re = d; gsub(/[.]/, "[.]", re); gsub(/\*/, ".*", re); re = "^" re "$"
        for (i = 1; i <= _np; i++)
          if (_pa[i] ~ re && ("x." _pa[i]) ~ re) return 1
        return 0
      }
      {
        d = $0
        # fix54r46: ! 前缀是 $important 标记，校验剥掉、输出保留；
        # 等效整域通配（*snssdk* 等）在此再拦一道。
        _imp = (substr(d, 1, 1) == "!")
        _bare = _imp ? substr(d, 2) : d
        if (valid_wild(_bare) && !equiv_prot(_bare)) print d; else dropped++
      }
      END { print dropped + 0 > dropfile }
    ' "$1" > "$1.filt" && mv "$1.filt" "$1"
    head -c 64 "$1.drop" 2>/dev/null </dev/null; rm -f "$1.drop" "$1.filt" 2>/dev/null
  }
  _wild_drop_b=$(_filter_wild "$tmpdir/block_wild_merged.txt")
  _wild_drop_a=$(_filter_wild "$tmpdir/allow_wild_merged.txt")
  case "$_wild_drop_b" in ''|*[!0-9]*) _wild_drop_b=0 ;; esac
  case "$_wild_drop_a" in ''|*[!0-9]*) _wild_drop_a=0 ;; esac
  [ $((_wild_drop_b + _wild_drop_a)) -gt 0 ] && \
    echo "$now cloud update: dropped over-broad wildcards block=$_wild_drop_b allow=$_wild_drop_a" >> "$DATA/daemon.log" 2>/dev/null
  block_n=$(wc -l < "$tmpdir/block_merged.txt" 2>/dev/null | tr -d ' ')
  allow_n=$(wc -l < "$tmpdir/allow_merged.txt" 2>/dev/null | tr -d ' ')
  wild_block_n=$(wc -l < "$tmpdir/block_wild_merged.txt" 2>/dev/null | tr -d ' ')
  wild_allow_n=$(wc -l < "$tmpdir/allow_wild_merged.txt" 2>/dev/null | tr -d ' ')
  # 1.4.1-rulesync: write_status 里要读「当前磁盘条数」--成功路径用
  # 刚回读的 _disk_after，失败路径（文件没动）现算一次。
  _disk_after_val() {
    if [ -n "${_disk_after:-}" ]; then printf '%s' "$_disk_after"; else count_domains "$LISTDIR/blocklist.txt"; fi
  }
  # 旧的成功时间 (失败时保留, 成功时更新)。
  prev_ok=$(grep '^last_success=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  prev_success_ts=$(grep '^last_success_ts=' "$CLOUD_STATUS" 2>/dev/null | cut -d= -f2-)
  write_status() {
    # 1.4.1-fix: 收尾时把下载进度置 done/fail, 面板看到就停轮询。
    if [ "$1" = "ok" ]; then
      printf 'phase=done\npct=100\ngot=0\ntotal=0\n' > "$DATA/cloud_progress.txt" 2>/dev/null
    else
      printf 'phase=fail\npct=0\ngot=0\ntotal=0\nerror=%s\n' "$2" > "$DATA/cloud_progress.txt" 2>/dev/null
    fi
    # $1 = ok|partial|fail, $2 = error 文本
    # 1.4.1-beta1 一次落地：status= 就是本轮最终结果，result= 写同一个值，
    # daemon.log 末尾那行也打印 result=；面板只读这份文件。日志、面板、
    # 磁盘三处从此不会各说一套（旧版成功时面板还按 sources_fail 判失败）。
    if [ "$1" = "fail" ]; then
      cb=$(count_domains "$LISTDIR/blocklist.txt")
      ca=$(count_domains "$LISTDIR/whitelist.txt")
      cbw=$(count_domains "$LISTDIR/block_wildcard.txt")
      caw=$(count_domains "$LISTDIR/allow_wildcard.txt")
      _ls_ts=${prev_success_ts:-}
    else
      cb=$block_n; ca=$allow_n; cbw=$wild_block_n; caw=$wild_allow_n
      # 白名单源单独失败时旧 whitelist.txt 保留，面板计数用磁盘真实条数。
      [ "${allow_short:-0}" = "1" ] && ca=${allow_kept_n:-$allow_n}
      _ls_ts=$now_ts
    fi
    _disk_b=$(_disk_after_val)
    if [ "$1" = "fail" ]; then _disk_a=$ca; else _disk_a=$(count_domains "$LISTDIR/whitelist.txt"); fi
    {
      echo "result=$1"
      echo "last_update=$now"
      echo "last_update_ts=$now_ts"
      if [ "$1" = "fail" ]; then echo "last_success=${prev_ok}"; else echo "last_success=$now"; fi
      echo "last_success_ts=${_ls_ts}"
      echo "status=$1"
      _ws_err=$2
      [ -z "$_ws_err" ] && [ "$1" != "ok" ] && _ws_err=${FAIL_HINT:-}
      echo "error=$_ws_err"
      if [ "$1" = "ok" ]; then echo "error_kind="; echo "error_hint="
      else echo "error_kind=${FAIL_KIND:-}"; echo "error_hint=${FAIL_HINT:-}"; fi
      echo "routes_tried=${ROUTES_TRIED:-$PROXY_STATE}"
      echo "attempts=${ATTEMPTS_SUMMARY:-}"
      echo "cloud_block=$cb"
      echo "cloud_allow=$ca"
      echo "disk_block=${_disk_b:-0}"
      echo "disk_allow=${_disk_a:-0}"
      echo "cloud_block_wild=$cbw"
      echo "cloud_allow_wild=$caw"
      echo "sources_total=$i"
      echo "sources_ok=$ok_n"
      echo "sources_fail=$fail_n"
      echo "proxy=$PROXY_STATE"
      echo "rules_sync_ok=${rules_sync_ok:-0}"
      echo "rules_sync_cloud=${block_n:-0}"
      echo "rules_sync_local=$(_disk_after_val)"
      echo "rules_sync_reason=${rules_sync_reason:-}"
      echo "rules_pruned=${rules_pruned:-0}"
      echo "cloud_raw_lines=${raw_total:-0}"
      echo "cloud_parsed_lines=$cb"
      echo "cloud_dedup_delta=$(( ${raw_total:-0} - ${cb:-0} ))"
      echo "guard_blocked=${guard_blocked:-0}"
      echo "guard_reason=${guard_reason:-}"
      # fix54r2: 规则无签名（审查 P1-16 缓解）：状态里明说未签名，
      # 面板/诊断不能把 https 传输当成内容签名。签名需上游配合。
      echo "rules_signature=unsigned"
      echo "rules_signature_note=上游未提供签名，仅 https 传输+条数护栏"
      echo "fetch_note=${FETCH_NOTE:-curl-https-only}"
      echo "wild_dropped=$(( ${_wild_drop_b:-0} + ${_wild_drop_a:-0} ))"
      head -c 262144 "$tmpdir/src_status.txt" 2>/dev/null </dev/null
    } > "$CLOUD_STATUS.tmp.$$" && mv "$CLOUD_STATUS.tmp.$$" "$CLOUD_STATUS"
  }

  # 1.4.1-rulesync: 数量陡降护栏。云端被人推错/回滚时（12-05 出现过
  # 125725 -> 13886 并持续约 24 小时），旧版会直接替换落盘，拦截面塌掉
  # 而面板没有任何提示。这里在落盘前与「当前磁盘上的 block 条数」比对：
  # 跌幅超过 RULE_DROP_GUARD_PCT%（默认 30%）且差额大于
  # RULE_DROP_GUARD_MIN 条（默认 1000）时整次拒绝，旧名单原样保留，
  # cloud_status 写 status=fail / guard_blocked=1 / guard_reason；
  # 确认要接受减量时用 adblock.sh update-rules --force 放行一次。
  guard_blocked=0
  guard_reason=""
  _guard_on=$(cfg_get RULE_DROP_GUARD); case "$_guard_on" in ''|*[!0-9]*) _guard_on=1 ;; esac
  _guard_pct=$(cfg_get RULE_DROP_GUARD_PCT); case "$_guard_pct" in ''|*[!0-9]*) _guard_pct=30 ;; esac
  _guard_min=$(cfg_get RULE_DROP_GUARD_MIN); case "$_guard_min" in ''|*[!0-9]*) _guard_min=1000 ;; esac
  if [ "$_guard_on" = "1" ] && [ "${force:-0}" != "1" ]; then
    _prev_disk=$(count_domains "$LISTDIR/blocklist.txt")
    case "$_prev_disk" in ''|*[!0-9]*) _prev_disk=0 ;; esac
    if [ "$_prev_disk" -gt 0 ]; then
      _guard_floor=$((_prev_disk * (100 - _guard_pct) / 100))
      [ "$_guard_floor" -lt "$_guard_min" ] && _guard_floor=$_guard_min
      if [ "$block_n" -gt 0 ] && [ "$block_n" -lt "$_guard_floor" ]; then
        guard_blocked=1
        guard_reason="block rules dropped $_prev_disk -> $block_n (floor $_guard_floor, guard ${_guard_pct}%)"
      fi
    fi
    # r47: 放行/通配骤降同样护栏（旧版只护 block：allow 从 786
    # 掉到 10 也照常落盘=大面积误杀，通配掉光=整族漏拦）。
    # allow_n<10 走 allow_short 沿用旧白名单路径，不在此拦整轮。
    if [ "$guard_blocked" != "1" ]; then
      _prev_allow=$(count_domains "$LISTDIR/whitelist.txt")
      case "$_prev_allow" in ''|*[!0-9]*) _prev_allow=0 ;; esac
      if [ "$allow_n" -ge 10 ] && [ "$_prev_allow" -gt 200 ] && [ $((allow_n * 2)) -lt "$_prev_allow" ]; then
        guard_blocked=1
        guard_reason="allow rules dropped $_prev_allow -> $allow_n (guard 50%)"
      fi
    fi
    if [ "$guard_blocked" != "1" ]; then
      _prev_wb=$(count_domains "$LISTDIR/block_wildcard.txt")
      _prev_wa=$(count_domains "$LISTDIR/allow_wildcard.txt")
      case "$_prev_wb" in ''|*[!0-9]*) _prev_wb=0 ;; esac
      case "$_prev_wa" in ''|*[!0-9]*) _prev_wa=0 ;; esac
      if { [ "$_prev_wb" -gt 100 ] && [ $((wild_block_n * 2)) -lt "$_prev_wb" ]; } \
         || { [ "$_prev_wa" -gt 100 ] && [ $((wild_allow_n * 2)) -lt "$_prev_wa" ]; }; then
        guard_blocked=1
        guard_reason="wildcard rules dropped block $_prev_wb -> $wild_block_n, allow $_prev_wa -> $wild_allow_n (guard 50%)"
      fi
    fi
  fi
  if [ "$guard_blocked" = "1" ]; then
    FAIL_KIND=guard
    FAIL_HINT=$(_fail_human block guard "新名单条数骤降（$guard_reason）" "$block_attempts")
    write_status fail "$FAIL_HINT（$guard_reason）"
    echo "$now cloud update result=fail: blocked by guard: $guard_reason (old lists kept) route=$PROXY_STATE" >> "$DATA/daemon.log" 2>/dev/null
    rm -rf "$tmpdir"; rm -f "$_sel_view" 2>/dev/null
    cloud_unlock
    echo "error: $FAIL_HINT"
    exit 1
  fi
  # 阈值: 合并后 block <1000 或 allow <10 即整体失败 (自建黑 1.3 万+，
  # 正常更新应远超阈值；低于阈值说明源坏了或下错了)。
  fail_reason=""
  allow_short=0
  allow_kept_n=0
  # fix54r2: wild/allow 条数护栏（审查 P1-16）：通配或白名单异常
  # 膨胀（源被投毒/指错文件）时整轮拒绝，--force 可放行一次。
  if [ "${force:-0}" != "1" ] && { [ "$wild_block_n" -gt 20000 ] || [ "$wild_allow_n" -gt 20000 ] || [ "$allow_n" -gt 50000 ]; }; then
    FAIL_KIND=guard; FAIL_HINT="新名单通配/放行条数异常膨胀（通配拦截 $wild_block_n、通配放行 $wild_allow_n、放行 $allow_n），已拦截落盘，旧名单保留；确认无误时用 update-rules --force 放行一次"
    fail_reason="$FAIL_HINT"
  elif [ "$block_n" -lt 1000 ]; then
    fail_reason="${FAIL_HINT:-拦截名单下载失败：只拿到 $block_n 条（不足 1000），旧名单保留}"
  elif [ "$allow_n" -lt 10 ]; then
    # 1.4.2：白名单（放行）源单独失败时不再整轮 exit 1。真机 12-07
    # 20:53 的情形是 allow 源走直连拉不下来 → allow=0 → 旧逻辑把整次
    # 更新判死（面板红字「更新规则失败」），黑名单明明已经拉到 11.7 万条。
    # 现在：黑名单/通配符照常落盘，白名单这一份保留旧文件不动（写空会
    # 把本该放行的站点全部误杀），状态里 cloud_allow 用磁盘真实条数。
    # 只有旧白名单本身也不足 10 条（真的没得保）才继续判失败。
    allow_short=1
    allow_kept_n=$(count_domains "$LISTDIR/whitelist.txt")
    case "$allow_kept_n" in ''|*[!0-9]*) allow_kept_n=0 ;; esac
    if [ "$allow_kept_n" -lt 10 ]; then
      fail_reason="${FAIL_HINT:-放行名单下载失败：只拿到 $allow_n 条且旧放行名单只有 $allow_kept_n 条，旧名单保留}"
    fi
  fi
  # 代理迟到/换路线重试已在 _try_kind 内完成（直连整轮失败后等
  # 代理、代理整轮、回直连退避整轮），不再 exec 整进程重跑--旧版
  # exec 会丢 --source、重置整轮预算，且只在 fail_reason 时触发，
  # guard/partial 都等不到那次机会。
  if [ -n "$fail_reason" ]; then
    write_status fail "$fail_reason"
    echo "$now cloud update result=fail: $fail_reason (old lists kept) route=$PROXY_STATE" >> "$DATA/daemon.log" 2>/dev/null
    rm -rf "$tmpdir"
    cloud_unlock
    echo "error: $fail_reason"
    exit 1
  fi
  # fix54r2: 落盘事务化（审查 P1-16）。旧版四份名单逐个 mv，中途
  # 失败不回滚，守护热重载能读到新黑+旧白的中间态。现在四文件先全
  # 写 tmp 并校验条数，再统一 mv；任一步失败用 .bak 全量回滚。
  _disk_before=$(count_domains "$LISTDIR/blocklist.txt")
  case "$_disk_before" in ''|*[!0-9]*) _disk_before=0 ;; esac
  _sha_body() {
    if command -v sha256sum >/dev/null 2>&1; then
      grep -v '^#' "$1" 2>/dev/null | sha256sum | cut -c1-16
    fi
  }
  _old_sha=$(_sha_body "$LISTDIR/blocklist.txt")
  _upd_beat
  _tx_had=""
  _tx_bak_fail=""
  for _tx_f in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
    if [ -f "$LISTDIR/$_tx_f" ]; then
      # r47: 备份失败必须在动旧名单前中止（旧版 cp 失败照常往下，
      # 回滚时拿陈年 .bak 顶替或回滚不动，中间态直接生效）。
      if cp "$LISTDIR/$_tx_f" "$LISTDIR/$_tx_f.bak" 2>/dev/null \
         && [ "$(wc -c < "$LISTDIR/$_tx_f.bak" 2>/dev/null | tr -d ' ')" = "$(wc -c < "$LISTDIR/$_tx_f" 2>/dev/null | tr -d ' ')" ]; then
        _tx_had="$_tx_had $_tx_f"
      else
        _tx_bak_fail=$_tx_f
      fi
    fi
  done
  if [ -n "$_tx_bak_fail" ]; then
    FAIL_KIND=local; FAIL_HINT="落盘前备份 $_tx_bak_fail 失败（空间/权限），旧名单保留未动"
    write_status fail "$FAIL_HINT"
    echo "$now cloud update result=fail: backup $_tx_bak_fail failed, old lists kept" >> "$DATA/daemon.log" 2>/dev/null
    rm -rf "$tmpdir"; cloud_unlock
    echo "error: backup $_tx_bak_fail failed (old lists kept)"
    exit 1
  fi
  _tx_rollback() {
    for _tx_f in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
      case " $_tx_had " in
        *" $_tx_f "*)
          cp "$LISTDIR/$_tx_f.bak" "$LISTDIR/$_tx_f.rollback.$$" 2>/dev/null \
            && mv "$LISTDIR/$_tx_f.rollback.$$" "$LISTDIR/$_tx_f" 2>/dev/null
          rm -f "$LISTDIR/$_tx_f.rollback.$$" 2>/dev/null
          ;;
        *) rm -f "$LISTDIR/$_tx_f" 2>/dev/null ;;
      esac
      rm -f "$LISTDIR/$_tx_f.tmp.$$" 2>/dev/null
    done
  }
  _tx_fail=""
  {
    echo "# 云端规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    echo "# 来源：rule_sources.txt（自建 ad-dns-rules，走 jsDelivr、国内镜像、中转、备路 raw）"
    head -c 16777216 "$tmpdir/block_merged.txt" </dev/null
  } > "$LISTDIR/blocklist.txt.tmp.$$" || _tx_fail="stage blocklist failed"
  if [ "${allow_short:-0}" = "1" ]; then
    # allow 源本轮没拉下来：whitelist staging 用旧文件副本，四文件
    # 仍走同一事务（内容不变，只换 mtime 触发热重载）。
    echo "$now cloud update: allow source short (allow=$allow_n sources_fail=$fail_n) - whitelist.txt kept" >> "$DATA/daemon.log" 2>/dev/null
    if [ -f "$LISTDIR/whitelist.txt" ]; then
      cp "$LISTDIR/whitelist.txt" "$LISTDIR/whitelist.txt.tmp.$$" || _tx_fail="stage whitelist failed"
    else
      printf '# 云端规则（update-rules 生成，勿手动改）\n' > "$LISTDIR/whitelist.txt.tmp.$$" || _tx_fail="stage whitelist failed"
    fi
  else
    {
      echo "# 云端规则（update-rules 生成，勿手动改）"
      echo "# 更新时间：$now"
      echo "# 来源：rule_sources.txt（自建 ad-dns-rules 白名单，走 jsDelivr、国内镜像、中转、备路 raw）"
      head -c 16777216 "$tmpdir/allow_merged.txt" </dev/null
    } > "$LISTDIR/whitelist.txt.tmp.$$" || _tx_fail="stage whitelist failed"
  fi
  {
    echo "# 云端通配符规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    head -c 16777216 "$tmpdir/block_wild_merged.txt" </dev/null
  } > "$LISTDIR/block_wildcard.txt.tmp.$$" || _tx_fail="stage block_wildcard failed"
  {
    echo "# 云端通配符规则（update-rules 生成，勿手动改）"
    echo "# 更新时间：$now"
    head -c 16777216 "$tmpdir/allow_wild_merged.txt" </dev/null
  } > "$LISTDIR/allow_wildcard.txt.tmp.$$" || _tx_fail="stage allow_wildcard failed"
  # staging 校验：条数与合并结果一致才允许统一 mv。
  if [ -z "$_tx_fail" ]; then
    _tx_bn=$(count_domains "$LISTDIR/blocklist.txt.tmp.$$")
    _tx_an=$(count_domains "$LISTDIR/whitelist.txt.tmp.$$")
    _tx_bw=$(count_domains "$LISTDIR/block_wildcard.txt.tmp.$$")
    _tx_aw=$(count_domains "$LISTDIR/allow_wildcard.txt.tmp.$$")
    if [ "$_tx_bn" != "$block_n" ] || [ "$_tx_bn" -lt 1000 ]; then
      _tx_fail="stage verify failed (block=$_tx_bn want=$block_n)"
    elif [ "${allow_short:-0}" != "1" ] && [ "$_tx_an" != "$allow_n" ]; then
      _tx_fail="stage verify failed (allow=$_tx_an want=$allow_n)"
    elif [ "$_tx_bw" != "$wild_block_n" ] || [ "$_tx_aw" != "$wild_allow_n" ]; then
      _tx_fail="stage verify failed (wild_block=$_tx_bw wild_allow=$_tx_aw)"
    fi
  fi
  if [ -n "$_tx_fail" ]; then
    for _tx_f in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
      rm -f "$LISTDIR/$_tx_f.tmp.$$" 2>/dev/null
    done
    FAIL_KIND=local; FAIL_HINT="落盘失败（$_tx_fail），旧名单保留"; write_status fail "$FAIL_HINT"
    rm -rf "$tmpdir"; cloud_unlock
    echo "error: $_tx_fail"
    exit 1
  fi
  _upd_beat
  for _tx_f in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
    if ! mv "$LISTDIR/$_tx_f.tmp.$$" "$LISTDIR/$_tx_f"; then
      _tx_fail="replace $_tx_f failed"
      break
    fi
  done
  if [ -z "$_tx_fail" ]; then
    _n=$(count_domains "$LISTDIR/blocklist.txt")
    case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
    [ "$_n" -lt 1000 ] && _tx_fail="post-write verify failed (block=$_n)"
  fi
  if [ -n "$_tx_fail" ]; then
    # fix54r2: 任一 mv/校验失败，四文件全量回滚到 .bak，不留中间态。
    _tx_rollback
    FAIL_KIND=local; FAIL_HINT="落盘失败已回滚（$_tx_fail），旧名单保留"; write_status fail "$FAIL_HINT"
    echo "$now cloud update result=fail: $_tx_fail, rolled back to .bak" >> "$DATA/daemon.log" 2>/dev/null
    rm -rf "$tmpdir"; cloud_unlock
    echo "error: $_tx_fail (rolled back)"
    exit 1
  fi
  rm -f "$DATA/counts.env" # §11：规则变了，计数缓存失效（守护 15 秒内重建）
  # 1.4.2-beta：write_status 原来写在这里，而 rules_sync_ok / rules_pruned
  # 要等下面的对账与裁剪才算出来，落进 cloud_status.txt 的是空默认值--
  # 真机上表现为日志 sync_ok=1、云端与本地都 117162，面板却一直报
  # 「规则同步校验失败」。改为对账完成后再落盘（见本段末尾）。
  # 1.4.1-rulesync: 本次同步完成，清掉 customize.sh 落的 dirty 标记，
  # 记下同步到的版本与条数，供 status 判断「模块更新后是否真的重新拉过」。
  _modver=$(grep '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2)
  {
    echo "dirty=0"
    echo "reason=synced"
    echo "synced_at=$now"
    echo "synced_block=$block_n"
    echo "module_version=$_modver"
  } > "$DATA/rules_sync.state.tmp.$$" && mv "$DATA/rules_sync.state.tmp.$$" "$DATA/rules_sync.state"
  # 1.4.1-rulesync: 每次更新都做一次「本地 == 云端」的硬对账，并把
  # 本地多余的域名自动删掉。
  # blocklist.txt 本来整份由云端重建；真机上仍出现过「本地比云端多
  # 出旧条目」（旧文件部分写入 / 跨源合并残留 / 面板手工加过域名）。
  # 这里不再相信「刚 mv 过」：用本次下载解析出的云端集合做一次裁剪，
  # 只保留云端有的域名，删除条数写进日志与 status（rules_pruned）。
  # 想保留手工条目请写 user_blocklist.txt--那份不会被裁剪。
  # fix54r2: REQUIRE_EXACT_SYNC 读 config（旧版读环境变量，config
  # 写 0 无效，审查 P2）。缺键默认 1。
  if [ "$(cfg_get_or REQUIRE_EXACT_SYNC 1)" = "1" ]; then
    LC_ALL=C sort -u "$tmpdir/block_merged.txt" > "$tmpdir/cloud_exact.txt" 2>/dev/null
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$LISTDIR/blocklist.txt" 2>/dev/null | LC_ALL=C sort -u > "$tmpdir/disk_exact.txt"
    LC_ALL=C comm -13 "$tmpdir/cloud_exact.txt" "$tmpdir/disk_exact.txt" > "$tmpdir/extra_domains.txt" 2>/dev/null
    rules_pruned=$(wc -l < "$tmpdir/extra_domains.txt" 2>/dev/null | tr -d ' ')
    case "$rules_pruned" in ''|*[!0-9]*) rules_pruned=0 ;; esac
    if [ "$rules_pruned" -gt 0 ]; then
      {
        echo "# 云端规则（update-rules 生成，勿手动改）"
        echo "# 更新时间：$now"
        echo "# 来源：rule_sources.txt（自建 ad-dns-rules，走 jsDelivr、国内镜像、中转、备路 raw）"
        echo "# 本次自动删除本地多余条目：$rules_pruned 条（云端没有）"
        head -c 16777216 "$tmpdir/cloud_exact.txt" </dev/null
      } > "$LISTDIR/blocklist.txt.prune.$$" && mv "$LISTDIR/blocklist.txt.prune.$$" "$LISTDIR/blocklist.txt"
      echo "$now cloud update: pruned $rules_pruned extra domain(s) not present upstream" >> "$DATA/daemon.log" 2>/dev/null
    fi
  else
    rules_pruned=0
  fi
  _disk_after=$(count_domains "$LISTDIR/blocklist.txt")
  case "$_disk_after" in ''|*[!0-9]*) _disk_after=0 ;; esac
  if [ "$_disk_after" = "$block_n" ]; then
    rules_sync_ok=1
    rules_sync_reason=""
  else
    rules_sync_ok=0
    rules_sync_reason="local $_disk_after != cloud $block_n after write"
    echo "$now cloud update: post-write mismatch: local=$_disk_after cloud=$block_n" >> "$DATA/daemon.log" 2>/dev/null
  fi
  # 1.4.2-beta：此时 rules_sync_ok / rules_sync_local(_disk_after) /
  # rules_pruned 都已就绪，再落 cloud_status.txt，保证面板读到的同步状态
  # 与本次实际写入的名单自洽。
  # 1.4.1-beta1：最终结果只有一个来源。白名单源这轮没拉到、沿用旧份时
  # 记 partial（不是 ok、也不是 fail）：面板显示「部分成功，白名单沿用
  # 旧份」，自检按 partial=注意，日志与状态写的是同一个值。
  if [ "${allow_short:-0}" = "1" ]; then _final=partial; else _final=ok; fi
  # 1.4.2-fix24：先跑抖音电商保险丝，再判空。原来判空在 guard 之前，
  # guard 把名单写成 0 字节也照样 write_status ok（真机就是这样丢的 117,316 行）。
  if [ -f "$MODDIR/ecom-guard.sh" ]; then
    sh "$MODDIR/ecom-guard.sh" "$LISTDIR" "$DATA" >> "$DATA/daemon.log" 2>&1
    _guard_rc=$?
    _disk_after=$(count_domains "$LISTDIR/blocklist.txt" 2>/dev/null || echo "$_disk_after")
    case "$_disk_after" in ''|*[!0-9]*) _disk_after=0 ;; esac
    echo "$now cloud update: ecom-guard rc=$_guard_rc disk_block=$_disk_after" >> "$DATA/daemon.log" 2>/dev/null
  fi
  # 1.4.2-fix7：落盘为 0 字节绝不能报 ok（原来就是这样「日志说成功、文件空」）
  _disk_bytes=$(file_bytes "$LISTDIR/blocklist.txt")
  case "$_disk_bytes" in ''|*[!0-9]*) _disk_bytes=0 ;; esac
  # 1.4.2-fix24：guard 之后仍为 0 字节就先从备份恢复，恢复不了才记 fail。
  if [ "$_disk_bytes" = "0" ] || [ "$_disk_after" = "0" ]; then
    for _bk in "$LISTDIR/blocklist.txt.guard.bak" "$LISTDIR/blocklist.txt.bak" "$LISTDIR/blocklist.txt.prune.bak"; do
      if [ -s "$_bk" ]; then
        cp -f "$_bk" "$LISTDIR/blocklist.txt" 2>/dev/null
        _disk_bytes=$(file_bytes "$LISTDIR/blocklist.txt")
        _disk_after=$(count_domains "$LISTDIR/blocklist.txt" 2>/dev/null || echo 0)
        case "$_disk_after" in ''|*[!0-9]*) _disk_after=0 ;; esac
        echo "$now cloud update: restored blocklist from $_bk (bytes=$_disk_bytes lines=$_disk_after)" >> "$DATA/daemon.log" 2>/dev/null
        break
      fi
    done
  fi
  if [ "$_disk_bytes" = "0" ] || [ "$_disk_after" = "0" ]; then
    _final=fail
    FAIL_KIND=local; FAIL_HINT="名单落盘后为空，已尝试从备份恢复，检查数据目录空间与权限"
    echo "$now cloud update: blocklist empty on disk (bytes=$_disk_bytes lines=$_disk_after), kept old lists" >> "$DATA/daemon.log" 2>/dev/null
  fi
  write_status "$_final" "" 
  # 1.4.2-fix8：写完 phase 立刻清锁，别等 trap -- 真机出现过 phase 写完、
  # 锁还挂着，下一次更新被「另一轮正在进行」挡住。
  cloud_unlock
  # 1.4.1-rulesync: 规则真的变了就显式让守护进程重读一次。
  # 热重载按 mtime 判定，但真机上反复出现「文件已落盘、内存集合与
  # 面板计数仍是旧的，只有卸载重装（进程重启）才拉到真实数量」。
  # 这里不赌 mtime：内容指纹变了就后台 restart 一次（restart 会重读
  # 列表、重写 counts.env 与 run.state），面板数字随即与磁盘一致。
  # 1.4.2-fix16 / fix24：保险丝已在写盘后、判空之前跑过（见上面），
  # 这里不再重复调用，避免同一轮跑两遍。
  _new_sha=$(_sha_body "$LISTDIR/blocklist.txt")
  if [ -n "$_old_sha" ] && [ "$_old_sha" != "$_new_sha" ]; then
    # fix54r2: 总开关关着时不自动 restart 拉起守护（审查 P0-1）。
    if ! nora_enabled; then
      echo "$now cloud update: rules changed but ENABLED=0, daemon not restarted" >> "$DATA/daemon.log" 2>/dev/null
    else
      echo "$now cloud update: rules changed ($_old_sha -> $_new_sha), restarting daemon to reload" >> "$DATA/daemon.log" 2>/dev/null
      ( sh "$MODDIR/adblock.sh" restart >/dev/null 2>&1 & )
    fi
  fi
  echo "$now cloud update result=$_final: block=$block_n allow=$allow_n wild_block=$wild_block_n wild_allow=$wild_allow_n disk_block=$_disk_after disk_allow=$(count_domains "$LISTDIR/whitelist.txt") allow_short=${allow_short:-0} pruned=${rules_pruned:-0} sync_ok=${rules_sync_ok:-0} sources_ok=$ok_n sources_fail=$fail_n parse=[$parse_summary] route=$PROXY_STATE" >> "$DATA/daemon.log" 2>/dev/null
  rm -rf "$tmpdir"
  cloud_unlock
  rm -f "$_sel_view" "$_sel_pick" 2>/dev/null
  echo "ok block=$block_n allow=$allow_n wild_block=$wild_block_n wild_allow=$wild_allow_n signature=unsigned"
  ;;
rules-verify)
    # 1.4.1-rulesync: 对账。重新下载云端 block 源（带 cache-buster），用
    # 与 update-rules 相同的解析器（守护进程 parse-rules）还原成纯域名
    # 集合，再与本地 blocklist.txt 做差集，回答「拉回来的到底是不是
    # 云端仓库里那份」：missing=云端有本地没有，extra=本地有云端没有。
    _rv_tmp="$DATA/.rules_verify_tmp.$$"
    rm -rf "$_rv_tmp"; mkdir -p "$_rv_tmp" || { echo "error: cannot create tmpdir"; exit 1; }
    _rv_src="$SOURCES"; [ -f "$_rv_src" ] || _rv_src="$MODDIR/data/rule_sources.txt"
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$LISTDIR/blocklist.txt" 2>/dev/null | LC_ALL=C sort -u > "$_rv_tmp/local.txt"
    : > "$_rv_tmp/cloud_all.txt"
    _rv_n=0; _rv_ok=0; _rv_raw=0; _rv_sha=""
    while IFS= read -r _l || [ -n "$_l" ]; do
      _l=$(printf '%s' "$_l" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/\r$//')
      case "$_l" in ''|'#'*) continue ;; esac
      _k=${_l%% *}; _u=${_l#* }
      [ "$_k" = "block" ] || continue
      _rv_n=$((_rv_n + 1))
      case "$_u" in *\?*) _b="$_u&v=$(date +%s)" ;; *) _b="$_u?v=$(date +%s)" ;; esac
      _f="$_rv_tmp/dl_$_rv_n"
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto =https --proto-redir =https --max-time 60 --max-filesize 8388608 -o "$_f" "$_b" 2>/dev/null || { echo "src_${_rv_n}_status=fail"; continue; }
      else
        # fix54r2: 无 curl 时 wget 限不了重定向协议，下完查大小。
        wget -q -T 60 -O "$_f" "$_b" 2>/dev/null || { echo "src_${_rv_n}_status=fail"; continue; }
        [ "$(wc -c < "$_f" 2>/dev/null | tr -d ' ')" -le 8388608 ] 2>/dev/null || { echo "src_${_rv_n}_status=too_big"; continue; }
      fi
      [ -s "$_f" ] || { echo "src_${_rv_n}_status=empty"; continue; }
      _rv_ok=$((_rv_ok + 1))
      _rv_raw=$((_rv_raw + $(wc -l < "$_f" 2>/dev/null | tr -d ' ')))
      [ -n "$_rv_sha" ] || { command -v sha256sum >/dev/null 2>&1 && _rv_sha=$(sha256sum "$_f" | cut -c1-16); }
      if ensure_bin_exec 2>/dev/null && grep -q "parse-rules" "$BIN" 2>/dev/null; then
        "$BIN" parse-rules "$_f" "$_rv_tmp/p_$_rv_n" "$_rv_tmp/p_$_rv_n.wild" >/dev/null 2>&1
      else
        echo "error: binary parse-rules unavailable"
        rm -rf "$_rv_tmp"; exit 1
      fi
      [ -f "$_rv_tmp/p_$_rv_n" ] && head -c 16777216 "$_rv_tmp/p_$_rv_n" >> "$_rv_tmp/cloud_all.txt" </dev/null
    done < "$_rv_src"
    LC_ALL=C sort -u "$_rv_tmp/cloud_all.txt" > "$_rv_tmp/cloud.txt"
    _rv_parsed=$(wc -l < "$_rv_tmp/cloud.txt" 2>/dev/null | tr -d ' ')
    _rv_local=$(wc -l < "$_rv_tmp/local.txt" 2>/dev/null | tr -d ' ')
    LC_ALL=C comm -23 "$_rv_tmp/cloud.txt" "$_rv_tmp/local.txt" > "$_rv_tmp/missing.txt" 2>/dev/null
    LC_ALL=C comm -13 "$_rv_tmp/cloud.txt" "$_rv_tmp/local.txt" > "$_rv_tmp/extra.txt" 2>/dev/null
    _rv_missing=$(wc -l < "$_rv_tmp/missing.txt" 2>/dev/null | tr -d ' ')
    _rv_extra=$(wc -l < "$_rv_tmp/extra.txt" 2>/dev/null | tr -d ' ')
    {
      echo "at=$(date '+%Y-%m-%d %H:%M:%S')"
      echo "sources=$_rv_n"
      echo "sources_ok=$_rv_ok"
      echo "cloud_raw_lines=$_rv_raw"
      echo "cloud_parsed=$_rv_parsed"
      echo "local=$_rv_local"
      echo "missing=$_rv_missing"
      echo "extra=$_rv_extra"
      echo "sha256=$_rv_sha"
      echo "--- missing（云端有、本地没有）---"
      head -10 "$_rv_tmp/missing.txt" 2>/dev/null
      echo "--- extra（本地有、云端没有）---"
      head -10 "$_rv_tmp/extra.txt" 2>/dev/null
    } > "$DATA/rules_verify.txt"
    echo "verify sources_ok=$_rv_ok/$_rv_n cloud_raw_lines=$_rv_raw cloud_parsed=$_rv_parsed local=$_rv_local missing=$_rv_missing extra=$_rv_extra"
    rm -rf "$_rv_tmp"
    ;;
update-check)
  # 1.4.1-updatefix: KSU 更新链自检。读 module.prop 的 updateJson 拉一次远端
  # JSON，把本地/远端的 version、versionCode、zipUrl、changelog 并排打出来，
  # 直接回答「为什么管理器不提示更新」。
  # 判据：KSU 只比 versionCode；远端必须「字段齐全 + 是 https 绝对地址 +
  # versionCode 严格大于本地」三者同时成立才会出现更新提示。
  # 为什么要带 cache-buster：jsDelivr 对 @分支 引用有边缘缓存（官方最长
  # 12h），KSU 自己也会把 updateJson 的响应用 Cache-Control 缓存住，
  # 上一次拉到「无更新」后一直拿旧结果，只有换 URL 才能重新回源。
  # fix54r2: module.prop 只认 $MODDIR，不再硬编码模块目录兜底。
  _uc_mp="$MODDIR/module.prop"
  [ -f "$_uc_mp" ] || { echo "error: module.prop not found"; exit 1; }
  _uc_ver=$(grep -m1 '^version=' "$_uc_mp" 2>/dev/null | cut -d= -f2- | tr -d '\r ')
  _uc_code=$(grep -m1 '^versionCode=' "$_uc_mp" 2>/dev/null | cut -d= -f2- | tr -d '\r ')
  _uc_id=$(grep -m1 '^id=' "$_uc_mp" 2>/dev/null | cut -d= -f2- | tr -d '\r ')
  _uc_url=$(grep -m1 '^updateJson=' "$_uc_mp" 2>/dev/null | cut -d= -f2- | tr -d '\r')
  echo "local_version=${_uc_ver:-<missing>}"
  echo "local_versionCode=${_uc_code:-<missing>}"
  echo "module_id=${_uc_id:-<missing>}"
  echo "updateJson=$_uc_url"
  case "$_uc_url" in
    https://*) ;;
    '') echo "result=bad_updatejson（module.prop 里没有 updateJson）"; exit 1 ;;
    *) echo "result=bad_updatejson（必须是 https 绝对地址）"; exit 1 ;;
  esac
  _uc_tmp="$DATA/.update_check.json.$$"
  rm -f "$_uc_tmp"
  case "$_uc_url" in
    *\?*) _uc_fetch="$_uc_url&_=$(date +%s)" ;;
    *) _uc_fetch="$_uc_url?_=$(date +%s)" ;;
  esac
  _uc_http=""
  if command -v curl >/dev/null 2>&1; then
    _uc_http=$(curl -sS --proto =https --proto-redir =https -o "$_uc_tmp" -m 15 -w '%{http_code}' "$_uc_fetch" 2>/dev/null)
  elif command -v wget >/dev/null 2>&1; then
    if wget -q -T 15 -O "$_uc_tmp" "$_uc_fetch" 2>/dev/null; then _uc_http=200; else _uc_http=000; fi
  else
    echo "result=no_downloader（机器上既没有 curl 也没有 wget）"
    exit 1
  fi
  echo "http_status=${_uc_http:-000}"
  [ -s "$_uc_tmp" ] || { echo "result=fetch_failed（updateJson 拉不到内容）"; rm -f "$_uc_tmp"; exit 1; }
  # 无 jq 的机器上按 JSON 的 k:v 形态取值；update.json 是单层对象，够用。
  _uc_field() { # $1=键名
    grep -o "\"$1\"[[:space:]]*:[[:space:]]*\(\"[^\"]*\"\|[0-9][0-9]*\)" "$_uc_tmp" 2>/dev/null \
      | head -1 | sed 's/^[^:]*:[[:space:]]*//; s/^"//; s/"$//'
  }
  _rc_ver=$(_uc_field version)
  _rc_code=$(_uc_field versionCode)
  _rc_zip=$(_uc_field zipUrl)
  _rc_log=$(_uc_field changelog)
  echo "remote_version=${_rc_ver:-<missing>}"
  echo "remote_versionCode=${_rc_code:-<missing>}"
  echo "remote_zipUrl=${_rc_zip:-<missing>}"
  echo "remote_changelog=${_rc_log:-<missing>}"
  _uc_bad=""
  [ -n "$_rc_ver" ] || _uc_bad="$_uc_bad version"
  case "$_rc_code" in ''|*[!0-9]*) _uc_bad="$_uc_bad versionCode" ;; esac
  case "$_rc_zip" in https://*) ;; *) _uc_bad="$_uc_bad zipUrl" ;; esac
  case "$_rc_log" in https://*) ;; *) _uc_bad="$_uc_bad changelog" ;; esac
  if [ -n "$_uc_bad" ]; then
    echo "result=bad_json（以下字段缺失或不是 https 地址:$_uc_bad）"
    rm -f "$_uc_tmp"
    exit 1
  fi
  # zipUrl 必须真的能下载，否则管理器的「更新」按钮点下去就是 404。
  _uc_zip_http=""
  if command -v curl >/dev/null 2>&1; then
    _uc_zip_http=$(curl -sIL --proto =https --proto-redir =https -o /dev/null -m 20 -w '%{http_code}' "$_rc_zip" 2>/dev/null)
    echo "zipUrl_http_status=${_uc_zip_http:-000}"
  fi
  case "$_uc_zip_http" in
    ''|2??|3??) ;;
    *) echo "result=bad_zipurl（zipUrl 返回 $_uc_zip_http，Release 附件可能没上传）"; rm -f "$_uc_tmp"; exit 1 ;;
  esac
  case "$_uc_code" in ''|*[!0-9]*) _uc_code=0 ;; esac
  if [ "$_rc_code" -gt "$_uc_code" ]; then
    echo "result=update_available（远端 $_rc_ver/$_rc_code > 本地 $_uc_ver/$_uc_code）"
  elif [ "$_rc_code" -eq "$_uc_code" ]; then
    echo "result=up_to_date（两边 versionCode 都是 $_rc_code；KSU 只在远端更大时提示，相等就静默）"
  else
    echo "result=remote_older（远端 $_rc_code < 本地 $_uc_code，管理器永远不会提示）"
  fi
  rm -f "$_uc_tmp"
  ;;
set)
  key="$2"; val="$3"
  case "$key" in
    ENABLED|DNS_FILTER|DNS_CAPTURE_ROOT|SNI_FILTER|QUIC_FILTER|LOGGING|CLOUD_RULES|CLOUD_AUTO|MONET|LIQUID_GLASS|BLUR)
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
    IPBLK_MODE)
      # 1.4.2-fix26：IP 拦截档位（0 关闭 / 1 拒绝 / 2 IP 拦截）
      case "$val" in 0|1|2) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    IPBLK_MAX)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -ne 0 ] && { [ "$val" -lt 32 ] || [ "$val" -gt 65535 ]; }; then echo "error: bad value"; exit 1; fi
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
      case "$val" in auto|light|dark|oled|warm) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    PANEL_BG)
      case "$val" in aurora|sunset|ocean|forest|graphite|none|custom) ;; *) echo "error: bad value"; exit 1 ;; esac
      ;;
    PANEL_BG_OPACITY|PANEL_BG_BLUR)
      case "$val" in ''|*[!0-9]*|????*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -gt 100 ]; then echo "error: bad value"; exit 1; fi
      ;;
    PANEL_ACCENT)
      case "$val" in ''|*[!0-9a-fA-F]*|???????*) echo "error: bad value"; exit 1 ;; esac
      if [ "${#val}" -ne 6 ]; then echo "error: bad value"; exit 1; fi
      ;;
    CLOUD_SOURCE)
      # r39: 手动下载源落 config（auto=自动测速选；其余为线路名白名单字符）
      case "$val" in auto) ;; ''|*[!A-Za-z0-9._-]*) echo "error: bad value"; exit 1 ;; esac
      ;;
    CLOUD_INTERVAL_HOURS)
      case "$val" in ''|*[!0-9]*) echo "error: bad value"; exit 1 ;; esac
      if [ "$val" -lt 1 ] || [ "$val" -gt 720 ]; then echo "error: bad value"; exit 1; fi
      ;;
    *) echo "error: bad key"; exit 1 ;;
  esac
  # fix54r2: set DOT_FILTER 1 前强制 dot-precheck、set DOH_FILTER 1
  # 前强制 doh-check（审查 P0-2）。失败拒绝保存、不写 config（无须
  # 回滚，因为还没写）；旧版只有面板手动拨开关时才预检，默认配置/
  # 导入/cfg_merge 都能绕过。关（0）不预检，随时能关。
  if [ "$key" = "DOT_FILTER" ] && [ "$val" = "1" ]; then
    _pre=$(sh "$MODDIR/adblock.sh" dot-precheck 2>&1) || {
      echo "error: dot-precheck failed, DOT_FILTER not saved: $_pre"
      exit 1
    }
  fi
  if [ "$key" = "DOH_FILTER" ] && [ "$val" = "1" ]; then
    _pre=$(sh "$MODDIR/adblock.sh" doh-check 2>&1) || {
      echo "error: doh-check failed, DOH_FILTER not saved: $_pre"
      exit 1
    }
  fi
  # fix54r2: 档位单一事实来源（审查 P1-8）。set QUIC_MODE v 与
  # set IPBLK_MODE v 等价；set QUIC_FILTER 0/1 映射 IPBLK_MODE 0/1。
  # 三者都写 IPBLK_MODE 并同步派生 QUIC_MODE/QUIC_FILTER/
  # IPBLOCK_ENABLE（映射见 nora_mode_apply_config），写后触发收敛。
  case "$key" in
    QUIC_MODE|IPBLK_MODE|QUIC_FILTER)
      # r50: QUIC_FILTER=1 只表示「QUIC 过滤开」，档位 2 本就开着，
      # 不能映射成档位 1 把 IP 拦截降掉；=0 才关档位。
      if [ "$key" = "QUIC_FILTER" ] && [ "$val" = "1" ] && [ "$(nora_ipblk_mode)" = "2" ]; then
        val=2
      fi
      nora_mode_apply_config "$val" || { echo "error: save config failed"; exit 1; }
      nora_mode_converge "$val"
      echo "ok"
      exit 0
      ;;
  esac
  cfg_set "$key" "$val" || { echo "error: save config failed"; exit 1; }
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
    # fix54r2: 开总开关成功后按当前档位收敛 IP 层（关时 stop_daemon
    # 已清链，mode2 需要重新建表、mode<2 需要 guard 对齐）。
    [ "$val" = "1" ] && nora_mode_converge "$(nora_ipblk_mode)"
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
  if nora_maintain_active; then echo "ok maintain"; exit 0; fi
  # 看护/开机入口：当前二进制在跑就什么都不做，否则走 start_daemon
  # 的身份校验（旧进程会被强停、半装状态拒绝启动）。
  # fix54r2: ENABLED=0 直接返回（审查 P0-1），不拉起、不改配置。
  if ! nora_enabled; then
    echo "ok disabled"
    exit 0
  fi
  if current_daemon_ok; then
    # 1.4.0：刷包只换文件不换进程，而 exe 路径判定在部分内核上不可靠
    # （已删除的 exe 不一定带 " (deleted)"）。再用版本兜底：运行中的
    # 守护版本与当前二进制不同 -- 一律重启，让新版本接管。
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
daemon-state) sec_daemon_state ;;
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
restart-verify)
  # 1.4.2-fix55 read-only: run restart_verify only, never stop/start the daemon
  restart_verify; _vrc=$?; echo "verify_rc=$_vrc"; exit $_vrc
  ;;
restart)
  # 普通重启：stop_daemon + start_daemon + restart_verify，结果写
  # restart.result。面板状态卡“重启守护”走这里，不做二次确认。
  # 1.4.2：并发重启串行化。update-rules 成功后会在后台起一个 restart，
  # 面板按钮 / ensure / diagnose 又各起一个；两个 restart 交错时会出现
  # 「A 停掉 B 刚起的守护、B 把 pidfile 覆盖成马上就要退出的 pid」，
  # 结果进程在跑、队列在挂、pidfile 却空 -- 面板显示「未运行」。后来者
  # 直接返回 busy（面板仍按 ok 显示，因为已有一次重启在跑）。
  # fix54r2: ENABLED=0 时 restart 只停不拉并明确报错（审查 P0-1）：
  # 普通 restart 不是显式开机动作，不许绕过总开关把守护拉回来。
  # 想开请先 set ENABLED 1 / start；force-restart 才是显式例外。
  if ! nora_enabled; then
    stop_daemon >/dev/null 2>&1
    write_restart_result error "ENABLED=0: daemon stopped, not restarted"
    echo "error: ENABLED=0, daemon stopped and not restarted (use set ENABLED 1 to turn on)"
    exit 1
  fi
  # fix54r2: restart 锁 token 化（审查 P1-15）。holder 带 token，
  # 解锁验 token；stale 阈值 900s（restart_verify 最长等日志 120s+
  # 停/启，旧阈值 120s 小于最长合法持有、会抢活锁），且 holder
  # 活着永不抢。
  _rlock="$DATA/.restart.lock"
  _rlock_token=$(nora_rand_token)
  restart_unlock() {
    [ "$(cat "$_rlock/token" 2>/dev/null </dev/null)" = "$_rlock_token" ] && rm -rf "$_rlock" 2>/dev/null
    return 0
  }
  if ! mkdir "$_rlock" 2>/dev/null; then
    _rts=$(cat "$_rlock/at" 2>/dev/null </dev/null)
    _rpid=$(cat "$_rlock/pid" 2>/dev/null </dev/null)
    _nowts=$(date '+%s' 2>/dev/null)
    _rstale=0
    case "$_rts" in ''|*[!0-9]*) _rstale=1 ;; *) [ $((_nowts - _rts)) -ge 900 ] && _rstale=1 ;; esac
    if [ "$_rstale" = "0" ] && [ -n "$_rpid" ]; then kill -0 "$_rpid" 2>/dev/null || _rstale=1; fi
    case "$_rpid" in ''|*[!0-9]*) _rstale=1 ;; esac
    if [ "$_rstale" = "1" ]; then
      _rold_tok=$(cat "$_rlock/token" 2>/dev/null </dev/null)
      if [ "$(cat "$_rlock/token" 2>/dev/null </dev/null)" = "$_rold_tok" ]; then
        mv "$_rlock" "$_rlock.stale.$$" 2>/dev/null && rm -rf "$_rlock.stale.$$" 2>/dev/null
      fi
      mkdir "$_rlock" 2>/dev/null || { echo "error: restart busy"; exit 1; }
    else
      echo "busy: restart already running (pid=${_rpid:-?})"
      exit 0
    fi
  fi
  echo "$$" > "$_rlock/pid" 2>/dev/null
  date '+%s' > "$_rlock/at" 2>/dev/null
  printf '%s\n' "$_rlock_token" > "$_rlock/token" 2>/dev/null
  trap 'restart_unlock' EXIT
  _rerr=""
  if ! _serr=$(stop_daemon 2>&1); then _rerr="stop failed: $_serr"; fi
  if [ -z "$_rerr" ] && ! start_daemon; then _rerr="start failed"; fi
  if [ -z "$_rerr" ]; then
    if _verr=$(restart_verify 2>&1); then
      write_restart_result ok
      # fix54r10: stop_daemon 已 ipblk_off 写墓碑，重启成功立刻从
      # 现有清单重灌，不等全量建表/service tick。
      nora_ipblk_reapply_bg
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
  # fix54r2: force-restart 是显式动作，不查 ENABLED（审查 P0-1 例外，
  # 写明在此）：用户点它就是要把守护拉起来，即使 config 里 ENABLED=0
  # 也不改 config、不假装总开关已开；下次 ensure 仍受 ENABLED 门。
  if [ "$(id -u 2>/dev/null)" != "0" ]; then
    write_restart_result error "需要 root：请在 KernelSU/APatch/Magisk 的 WebUI 中运行"
    echo "error: 需要 root：请在 KernelSU/APatch/Magisk 的 WebUI 中运行"
    exit 1
  fi
  nora_maintain_set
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
  # 运行时目录是 /data/adb/nora_adblock，真正的锁在 $DATA/.cloud_update.lock；
  # 守护进程自己的 $DATA/log/lspd.lock 不在清理范围，绝不动。
  # fix54r2: 清死锁前复读 holder 全文比对（token 化后防删新锁），
  # restart 锁的 holder 在 pid 文件里，一并按 pid 存活清理。
  for _lk in "$CFG.lock" "$DATA/.cloud_update.lock"; do
    if [ -d "$_lk" ]; then
      _lh=$(cat "$_lk/holder" 2>/dev/null </dev/null)
      _hp=${_lh%% *}
      case "$_hp" in
        ''|*[!0-9]*)
          [ "$(cat "$_lk/holder" 2>/dev/null </dev/null)" = "$_lh" ] && rm -rf "$_lk" ;;
        *)
          kill -0 "$_hp" 2>/dev/null || { [ "$(cat "$_lk/holder" 2>/dev/null </dev/null)" = "$_lh" ] && rm -rf "$_lk"; } ;;
      esac
    fi
  done
  if [ -d "$DATA/.restart.lock" ]; then
    _rp2=$(cat "$DATA/.restart.lock/pid" 2>/dev/null </dev/null)
    case "$_rp2" in ''|*[!0-9]*) rm -rf "$DATA/.restart.lock" ;;
      *) kill -0 "$_rp2" 2>/dev/null || rm -rf "$DATA/.restart.lock" ;; esac
  fi
  rm -f "$DATA/rules.env" "$DATA/rules.meta" "$DATA/restart.result"
  # fix54r2: 清 IP 层 + 全部自家链并验链（审查 P0-5）。
  nora_ipblk_call ipblk_off >/dev/null 2>&1
  clear_chain_shell
  # fix54r53: 清链期间若守护被看护拉回（维护标志双写前旧看护读不到
  # 标志）或 slowTick 自愈重装了链，再杀一轮再清，最多三轮。
  _sd_round=0
  while ! chain_gone && [ "$_sd_round" -lt 3 ]; do
    _sd_round=$((_sd_round + 1))
    nora_maintain_set
    _pids=$(daemon_pids)
    for pid in $_pids; do kill -TERM "$pid" 2>/dev/null; done
    wait_stopped 10 || { _pids=$(daemon_pids); for pid in $_pids; do kill -9 "$pid" 2>/dev/null; done; wait_pids_gone "$_pids" 10; }
    clear_chain_shell
  done
  if ! chain_gone; then
    _res=$(chain_residual | tr '\n' ' ')
    write_restart_result error "chain still hooked after cleanup: $_res"
    echo "error: chain still hooked after cleanup: $_res"
    exit 1
  fi
  nora_maintain_clear
  # 1.4.2-fix12：走 daemon-run.sh 启动，退出码/信号写进 daemon.log
  if command -v setsid >/dev/null 2>&1; then
    setsid sh "$MODDIR/daemon-run.sh" "$BIN" "$DATA/daemon.log" "$DATA/daemon.stderr" >/dev/null 2>&1 &
  else
    nohup sh "$MODDIR/daemon-run.sh" "$BIN" "$DATA/daemon.log" "$DATA/daemon.stderr" >/dev/null 2>&1 &
  fi
  i=0
  while [ "$i" -lt 25 ]; do
    if current_daemon_ok; then break; fi
    sleep 0.2
    i=$((i + 1))
  done
  if _verr=$(restart_verify 2>&1); then
    write_restart_result ok
    # fix54r2: 拉起成功后按档位收敛 443/IP 层（函数缺失守卫）。
    # force-restart 是显式动作，即使 ENABLED=0 也按档位收敛，
    # 所以不走带 ENABLED 门的 nora_mode_converge。
    # fix54r10: 同 restart，先 ensure 重灌现有清单（旧逻辑只跑全量
    # refresh，apply 停 off 几分钟）。
    nora_ipblk_reapply_bg
    nora_ipblk_call ipblk_quic_guard >/dev/null 2>&1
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
  # fix54r2: block_observe.tsv 是 5 列 epoch/hour/domain/uid/count，
  # uid=$4、count=$5（旧版按 4 列取 $2/$4，输出垃圾，审查 P2）；
  # 兼容旧 4 列 hour/domain/uid/count。
  awk -F'\t' '{ if (NF==5) c[$4]+=$5; else if (NF==4) c[$3]+=$4 } END{for(u in c) print u"\t"c[u]}' "$DATA/block_observe.tsv" 2>/dev/null \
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
  # fix54r2: 导出名加随机后缀，防同秒覆盖/被预占（import 按
  # nora-config-*.tar.gz 取最新，仍匹配）。
  _tar="$_out/nora-config-$_ts-$(nora_rand_token).tar.gz"
  tar -czf "$_tar" -C "$_tmp" . 2>/dev/null || { rm -rf "$_tmp"; echo "error: tar failed"; exit 1; }
  rm -rf "$_tmp"
  echo "ok:$_tar"
  ;;
config-import)
  # fix54r2: 解 tar 零校验修复（审查 P0-6）。解压前 tar -tzf 白名单
  # （仅可选 ./ 前缀 + 5 个普通文件名，拒绝 ../、绝对路径、链接
  # 条目）；导入 config 只接受已知键+值域校验，未知键丢弃并报告；
  # doh/user 名单走 validate_list/doh 校验。任一文件校验失败整单
  # 中止、不覆盖任何原文件；全部通过才备份+落盘，落盘失败回滚。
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
  _src_sz=$(wc -c < "$_src" 2>/dev/null | tr -d ' ')
  case "$_src_sz" in ''|*[!0-9]*) _src_sz=0 ;; esac
  [ "$_src_sz" -gt 0 ] && [ "$_src_sz" -le 2097152 ] || { echo "error: backup size out of range ($_src_sz)"; exit 1; }
  _tmp="$DATA/.cfgimp.$$"; mkdir -p "$_tmp" || { echo "error: no tmpdir"; exit 1; }
  # --- 解压前白名单校验 ---
  if ! tar -tzf "$_src" > "$_tmp/.entries" 2>/dev/null; then
    rm -rf "$_tmp"; echo "error: cannot list archive"; exit 1
  fi
  if ! tar -tvzf "$_src" > "$_tmp/.ventries" 2>/dev/null; then
    rm -rf "$_tmp"; echo "error: cannot list archive (verbose)"; exit 1
  fi
  _imp_bad=""
  _imp_seen=" "
  while IFS= read -r _e || [ -n "$_e" ]; do
    _e=$(printf '%s' "$_e" | tr -d '\r')
    case "$_e" in
      ''|./|.) continue ;;
      /*|*../*|../*|*..\*) _imp_bad="$_e"; break ;;
    esac
    _en=${_e#./}
    case "$_en" in
      config|user_whitelist.txt|user_blocklist.txt|doh_hosts.txt|doh_nets.txt) ;;
      *) _imp_bad="$_e"; break ;;
    esac
    case "$_imp_seen" in *" $_en "*) _imp_bad="duplicate $_e"; break ;; esac
    _imp_seen="$_imp_seen$_en "
  done < "$_tmp/.entries"
  if [ -z "$_imp_bad" ]; then
    # 链接/设备等非普通文件条目一律拒绝（tar -tv 首字符 l/h/c/b/p）。
    while IFS= read -r _ve || [ -n "$_ve" ]; do
      _vt=$(printf '%s' "$_ve" | cut -c1)
      case "$_vt" in
        -|d) ;;
        *) _imp_bad="non-regular entry: $_ve"; break ;;
      esac
    done < "$_tmp/.ventries"
  fi
  if [ -n "$_imp_bad" ]; then
    rm -rf "$_tmp"
    echo "error: archive rejected (bad entry: $_imp_bad)"
    exit 1
  fi
  tar -xzf "$_src" -C "$_tmp" 2>/dev/null || { rm -rf "$_tmp"; echo "error: extract failed"; exit 1; }
  rm -f "$_tmp/.entries" "$_tmp/.ventries"
  # 解出后复核：必须是普通文件、不是软链、大小在限内。
  for _f in config user_whitelist.txt user_blocklist.txt doh_hosts.txt doh_nets.txt; do
    [ -e "$_tmp/$_f" ] || continue
    if [ ! -f "$_tmp/$_f" ] || [ -L "$_tmp/$_f" ]; then
      rm -rf "$_tmp"; echo "error: archive rejected ($_f is not a regular file)"; exit 1
    fi
    _fsz=$(wc -c < "$_tmp/$_f" 2>/dev/null | tr -d ' ')
    case "$_fsz" in ''|*[!0-9]*) _fsz=0 ;; esac
    if [ "$_fsz" -gt 262144 ]; then
      rm -rf "$_tmp"; echo "error: archive rejected ($_f too big: $_fsz)"; exit 1
    fi
  done
  # --- 逐文件校验（全部通过才落盘） ---
  _imp_dropped=""
  _imp_notes=""
  if [ -f "$_tmp/config" ]; then
    : > "$_tmp/config.clean"
    while IFS= read -r _line || [ -n "$_line" ]; do
      _line=$(printf '%s' "$_line" | tr -d '\r')
      case "$_line" in ''|'#'*) continue ;; esac
      case "$_line" in *=*) ;; *) _imp_dropped="$_imp_dropped [$_line]"; continue ;; esac
      _k=${_line%%=*}; _v=${_line#*=}
      if cfg_value_ok "$_k" "$_v"; then
        # 重复键末行优先：先删旧行再追加，与 cfg_get 语义一致。
        grep -v "^$_k=" "$_tmp/config.clean" > "$_tmp/config.clean.tmp" 2>/dev/null
        mv "$_tmp/config.clean.tmp" "$_tmp/config.clean"
        printf '%s=%s\n' "$_k" "$_v" >> "$_tmp/config.clean"
      else
        _imp_dropped="$_imp_dropped $_k"
      fi
    done < "$_tmp/config"
    if [ ! -s "$_tmp/config.clean" ]; then
      rm -rf "$_tmp"
      echo "error: import config has no valid keys (dropped:$_imp_dropped), nothing overwritten"
      exit 1
    fi
    # 档位归一：IPBLK_MODE 为单一来源；只有 QUIC_MODE/QUIC_FILTER
    # 时映射成 IPBLK_MODE。派生键按映射重写，不信导入的派生值。
    _imp_mode=$(grep '^IPBLK_MODE=' "$_tmp/config.clean" | cut -d= -f2)
    [ -n "$_imp_mode" ] || _imp_mode=$(grep '^QUIC_MODE=' "$_tmp/config.clean" | cut -d= -f2)
    [ -n "$_imp_mode" ] || _imp_mode=$(grep '^QUIC_FILTER=' "$_tmp/config.clean" | cut -d= -f2)
    # r50: 导入包里没有任何档位键时保留当前档位。整份 config 被替换后
    # 缺键会退包内默认档位 1，档位 2 被静默降级、档位 0 被静默开启。
    [ -n "$_imp_mode" ] || _imp_mode=$(nora_ipblk_mode)
    if [ -n "$_imp_mode" ]; then
      case "$_imp_mode" in
        0) _iqm=0; _iqf=0; _iie=0 ;;
        1) _iqm=1; _iqf=1; _iie=0 ;;
        2) _iqm=2; _iqf=1; _iie=1 ;;
      esac
      grep -v -e '^IPBLK_MODE=' -e '^QUIC_MODE=' -e '^QUIC_FILTER=' -e '^IPBLOCK_ENABLE=' \
        "$_tmp/config.clean" > "$_tmp/config.clean.tmp" 2>/dev/null
      mv "$_tmp/config.clean.tmp" "$_tmp/config.clean"
      printf 'IPBLK_MODE=%s\nQUIC_MODE=%s\nQUIC_FILTER=%s\nIPBLOCK_ENABLE=%s\n' \
        "$_imp_mode" "$_iqm" "$_iqf" "$_iie" >> "$_tmp/config.clean"
      _imp_notes="$_imp_notes mode=$_imp_mode"
    fi
    # fix54r2: 导入不能绕过 DOT/DOH 安全门（审查 P0-2）：预检不过
    # 就把该键降为 0 并报告，而不是照单全收把网断掉。
    if grep -q '^DOT_FILTER=1$' "$_tmp/config.clean"; then
      if ! sh "$MODDIR/adblock.sh" dot-precheck >/dev/null 2>&1; then
        sed -i 's/^DOT_FILTER=1$/DOT_FILTER=0/' "$_tmp/config.clean" 2>/dev/null
        _imp_notes="$_imp_notes DOT_FILTER=0(dot-precheck failed)"
      fi
    fi
    mv "$_tmp/config.clean" "$_tmp/config"
  fi
  _imp_fail=""
  if [ -f "$_tmp/user_whitelist.txt" ]; then
    validate_list white "$_tmp/user_whitelist.txt" || _imp_fail="user_whitelist.txt invalid"
  fi
  if [ -z "$_imp_fail" ] && [ -f "$_tmp/user_blocklist.txt" ]; then
    validate_list block "$_tmp/user_blocklist.txt" || _imp_fail="user_blocklist.txt invalid"
  fi
  if [ -z "$_imp_fail" ] && [ -f "$_tmp/doh_hosts.txt" ]; then
    _e2=$(doh_hosts_bad "$_tmp/doh_hosts.txt")
    [ -n "$_e2" ] && _imp_fail="doh_hosts.txt invalid: $_e2"
  fi
  if [ -z "$_imp_fail" ] && [ -f "$_tmp/doh_nets.txt" ]; then
    _e2=$(doh_nets_bad "$_tmp/doh_nets.txt")
    [ -n "$_e2" ] && _imp_fail="doh_nets.txt invalid: $_e2"
  fi
  # DOH_FILTER=1 但导入与现有都没有可用端点表：降为 0 并报告。
  if [ -z "$_imp_fail" ] && [ -f "$_tmp/config" ] && grep -q '^DOH_FILTER=1$' "$_tmp/config"; then
    _dh_src="$_tmp/doh_hosts.txt"
    [ -f "$_dh_src" ] || _dh_src="$DATA/doh_hosts.txt"
    if [ -n "$(doh_hosts_bad "$_dh_src" 2>/dev/null)" ]; then
      sed -i 's/^DOH_FILTER=1$/DOH_FILTER=0/' "$_tmp/config" 2>/dev/null
      _imp_notes="$_imp_notes DOH_FILTER=0(no valid doh_hosts)"
    fi
  fi
  if [ -n "$_imp_fail" ]; then
    rm -rf "$_tmp"
    echo "error: import validation failed ($_imp_fail), nothing overwritten"
    exit 1
  fi
  # --- 备份 + 落盘（config 进 cfg_lock，失败回滚） ---
  _ts=$(date +%Y%m%d-%H%M%S 2>/dev/null)
  _imp_bak="$_ts-$$"
  cfg_lock || { rm -rf "$_tmp"; echo "error: config busy"; exit 1; }
  _imp_done=""
  _imp_rc=0
  for _f in config user_whitelist.txt user_blocklist.txt doh_hosts.txt doh_nets.txt; do
    [ -f "$_tmp/$_f" ] || continue
    [ -f "$DATA/$_f" ] && cp -f "$DATA/$_f" "$DATA/$_f.$_imp_bak.bak" 2>/dev/null
    if cp -f "$_tmp/$_f" "$DATA/$_f.tmp.$$" 2>/dev/null && mv "$DATA/$_f.tmp.$$" "$DATA/$_f" 2>/dev/null; then
      _imp_done="$_imp_done $_f"
    else
      rm -f "$DATA/$_f.tmp.$$" 2>/dev/null
      _imp_rc=1
      break
    fi
  done
  if [ "$_imp_rc" != "0" ]; then
    for _f in $_imp_done; do
      [ -f "$DATA/$_f.$_imp_bak.bak" ] && cp -f "$DATA/$_f.$_imp_bak.bak" "$DATA/$_f" 2>/dev/null
    done
    cfg_unlock
    rm -rf "$_tmp"
    echo "error: import write failed, rolled back"
    exit 1
  fi
  cfg_unlock
  rm -rf "$_tmp"; rm -f "$DATA/counts.env"
  # 导入 ENABLED=0 明确关：停守护清链；档位键在导入里则收敛一次。
  case " $_imp_done " in
    *" config "*)
      if ! nora_enabled; then
        stop_daemon >/dev/null 2>&1
        _imp_notes="$_imp_notes daemon-stopped(ENABLED=0)"
      elif [ -n "${_imp_mode:-}" ]; then
        nora_mode_converge "$_imp_mode"
      fi
      ;;
  esac
  echo "ok: restored from $_src files:$_imp_done dropped_keys:${_imp_dropped:-none} notes:${_imp_notes:-none}"
  ;;
get-observe) sec_get_observe ;;
temp-allow)
  # 临时放行（1.3.4 N3）：写 temp_allow.tsv（domain expire_ts），
  # 守护约 2 秒内热加载（fix54r7）；不写 user_whitelist.txt，到期自动恢复拦截。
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
  # fix54r2: 读-改-写进短锁（审查 P2），并发 temp-allow 不丢条目；
  # awk 重写保证每行以换行结尾。
  nora_file_lock_acquire tempallow || { echo "error: list busy"; exit 1; }
  _tmp="$DATA/temp_allow.tsv.tmp.$$"
  { awk -v now="$_now" -F'\t' 'NF==2 && $2 > now { print }' "$DATA/temp_allow.tsv" 2>/dev/null; printf '%s\t%s\n' "$d" "$_exp"; } > "$_tmp" && mv "$_tmp" "$DATA/temp_allow.tsv"
  _ta_rc=$?
  nora_file_lock_release
  [ "$_ta_rc" = "0" ] || { echo "error: temp-allow write failed"; exit 1; }
  nora_reload_trigger # fix54r7
  echo "ok expire=$_exp reload=trigger eta_s=2"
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
  # fix54r2: 5 列 epoch/hour/domain/uid/count，domain=$3、uid=$4
  # （旧版按 4 列取，uid 恒错，审查 P2）；兼容旧 4 列。
  _auid=$(awk -F'\t' -v dom="$d" 'NF==5 && $3==dom {u=$4} NF==4 && $2==dom {u=$3} END {print u+0}' "$DATA/block_observe.tsv" 2>/dev/null)
  _alast=$(grep -F -m1 "$d " "$DATA/blocked_stats" 2>/dev/null | awk '{print $3}')
  nora_log_gate_one "$DATA/appeals.log" 524288 rotate
  nora_ensure_trailing_newline "$DATA/appeals.log"
  echo "$(nora_now) $d uid=${_auid:-0} last=${_alast:-0}" >> "$DATA/appeals.log"
  echo "ok"
  ;;
appeals) sec_appeals ;;
conn-log) sec_conn_log "$2" ;;
panel-probe)
  # 1.4.2-fix20：页面启动探针。index.html 一加载就调这个，用来区分
  # 「页面没加载」「页面加载了但 exec 不可用」「exec 可用但 panel-data 没调」。
  _pp_msg=$(printf '%s' "${2:-?}" | tr -d '\r' | head -c 200)
  # 1.4.2-fix24：探针顺带回页面自己的字节数 / sha256 / 生成时间，前端直接显示，
  # 用户一眼就能核对「装的是不是这一版」，不用再靠 adb 猜。
  # fix54r2: webroot 是代码、在 MODDIR；DATA 分离后旧路径恒缺失。
  _pp_idx="$MODDIR/webroot/index.html"
  _pp_bytes=$(wc -c < "$_pp_idx" 2>/dev/null | tr -d ' ')
  _pp_sha=$(sha256sum "$_pp_idx" 2>/dev/null | cut -d' ' -f1)
  [ -n "$_pp_sha" ] || _pp_sha=$(md5sum "$_pp_idx" 2>/dev/null | cut -d' ' -f1)
  _pp_mt=$(date -r "$_pp_idx" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '?')
  printf '%s panel-probe build=%s msg=%s index_bytes=%s index_sha=%s index_mtime=%s\n' \
    "$(nora_now)" "1.4.2-fix54" "$_pp_msg" \
    "${_pp_bytes:-?}" "${_pp_sha:-?}" "$_pp_mt" >> "$DATA/panel.log" 2>/dev/null
  echo "probe-ok build=1.4.2-fix54 msg=$_pp_msg index_bytes=${_pp_bytes:-?} index_sha=${_pp_sha:-?} index_mtime=$_pp_mt"
  ;;
panel-doctor)
  # 1.4.2-fix20：一条命令看全「装的是哪一版、页面特征、探针有没有写进来」。
  echo "build=1.4.2-fix54"
  echo "data=$DATA"
  for _f in adblock.sh webroot/index.html module.prop ecom-guard.sh; do
    if [ -f "$MODDIR/$_f" ]; then
      printf '%s bytes=%s mtime=%s\n' "$_f" "$(wc -c < "$MODDIR/$_f" 2>/dev/null | tr -d ' ')" \
        "$(date -r "$MODDIR/$_f" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '?')"
    else
      echo "$_f MISSING"
    fi
  done
  if [ -f "$DATA/panel.log" ]; then
    echo "panel_log=lines=$(wc -l < "$DATA/panel.log" 2>/dev/null | tr -d ' ')"
  else
    echo "panel_log=missing（前端一次都没跑过 exec）"
  fi
  echo "--- 校验和 ---"
  for _f in webroot/index.html adblock.sh; do
    if [ -f "$MODDIR/$_f" ]; then
      _sz=$(wc -c < "$MODDIR/$_f" 2>/dev/null | tr -d ' ')
      _h=$(sha256sum "$MODDIR/$_f" 2>/dev/null | cut -d' ' -f1)
      [ -n "$_h" ] || _h=$(md5sum "$MODDIR/$_f" 2>/dev/null | cut -d' ' -f1)
      echo "$_f bytes=$_sz sha256=$_h"
    else
      echo "$_f MISSING"
    fi
  done
  echo "--- index.html 特征 ---"
  for _k in panel-data panel-log-tail splitSections probeTag ksu.exec; do
    echo "$_k=$(grep -c "$_k" "$MODDIR/webroot/index.html" 2>/dev/null || echo 0)"
  done
  echo "--- adblock.sh 特征 ---"
  for _k in "panel-data args=" "panel-log-tail)" "panel-probe)" "panel-doctor)"; do
    echo "$_k=$(grep -cF "$_k" "$MODDIR/adblock.sh" 2>/dev/null || echo 0)"
  done
  echo "--- panel.log 尾部 ---"
  tail -n 10 "$DATA/panel.log" 2>/dev/null || echo "(no panel.log)"
  echo "--- 同名页面副本 ---"
  find /data/adb/modules -maxdepth 3 -name index.html 2>/dev/null | head -10
  ;;
panel-log-tail)
  # 1.4.2-fix18：面板失败时直接看 panel.log 尾部（panel-data 的调用方式/
  # 耗时/退出码/stdout 首 200 字节/stderr 首行都在里面）。
  _plt="$DATA/panel.log"
  if [ -f "$_plt" ]; then
    echo "path=$_plt lines=$(wc -l < "$_plt" 2>/dev/null | tr -d ' ')"
    tail -n 30 "$_plt" 2>/dev/null
  else
    echo "path=$_plt lines=0"
    echo "(panel.log 还没有内容：面板还没触发过 panel-data，或 DATA 路径不对)"
  fi
  ;;
domain-check)
  # 1.4.2-fix17：自查某个域名当前是放行还是拦截、命中的是哪条规则。
  shift
  _dc=$(printf '%s' "${1:-}" | tr 'A-Z' 'a-z')
  _dc=${_dc#*://}
  _dc=${_dc%%/*}
  _dc=$(printf '%s' "$_dc" | tr -d ' \r')
  while :; do case "$_dc" in *. ) _dc=${_dc%.} ;; *) break ;; esac; done
  if [ -z "$_dc" ]; then
    echo "error: 用法: adblock.sh domain-check <域名>"
    exit 1
  fi
  _dc_scan() { # $1=文件 $2=层名；命中则打印层/行/规则
    [ -f "$1" ] || return 1
    # fix54r2: 后缀匹配与守护语义一致（审查 P2）：父域规则拦子域，
    # 旧版只认精确相等、父域被拦时子域报 allow。通配行按 glob 匹配。
    awk -v d="$_dc" -v lbl="$2" '
      { raw = $0
        line = tolower($0)
        sub(/#.*/, "", line)
        gsub(/^[ \t]+|[ \t]+$/, "", line)
        if (line == "") next
        gsub(/^@@\|\|/, "", line)
        gsub(/^\|\|/, "", line)
        sub(/\^.*/, "", line)
        sub(/\$.*/, "", line)
        sub(/\.$/, "", line)
        if (line == "") next
        hit = 0
        if (index(line, "*")) {
          pat = line
          gsub(/[.]/, "[.]", pat); gsub(/\*/, ".*", pat); gsub(/\?/, ".", pat)
          if (d ~ ("^" pat "$")) hit = 1
        } else {
          sub(/^\./, "", line)
          if (line == d) hit = 1
          else if (length(line) < length(d) && substr(d, length(d) - length(line)) == "." line) hit = 1
        }
        if (hit) {
          printf "matched_layer=%s\nmatched_line=%d\nmatched_rule=%s\n", lbl, NR, raw
          found = 1
          exit
        }
      }
      END { exit !found }' "$1"
  }
  echo "domain=$_dc"
  if is_running >/dev/null 2>&1; then echo "daemon=running"; else echo "daemon=stopped"; fi
  _dc_verdict="allow"
  _dc_hit=""
  # fix54r2: 补 allow_wildcard 与 doh_hosts 两层（旧版漏查，
  # 通配放行/DoH 端点命中都报 none）。
  for _pair in \
    "user_whitelist.txt|我的放行|allow" \
    "safety_whitelist.txt|安全白名单|allow" \
    "$LISTDIR/allow_wildcard.txt|云端放行通配|allow" \
    "user_blocklist.txt|我的拦截|block" \
    "$LISTDIR/whitelist.txt|云端放行|allow" \
    "$LISTDIR/block_wildcard.txt|云端拦截通配|block" \
    "$LISTDIR/blocklist.txt|云端拦截|block" \
    "doh_hosts.txt|DoH端点表|block"; do
    _f=${_pair%%|*}; _rest=${_pair#*|}; _n=${_rest%%|*}; _v=${_rest##*|}
    case "$_f" in /*) _fp=$_f ;; *) _fp="$DATA/$_f" ;; esac
    _r=$(_dc_scan "$_fp" "$_n" 2>/dev/null)
    if [ -n "$_r" ]; then
      printf '%s\n' "$_r"
      _dc_verdict=$_v
      _dc_hit=1
      break
    fi
  done
  [ -n "$_dc_hit" ] || echo "matched_layer=none（没有名单命中）"
  echo "verdict=$_dc_verdict"
  case "$_dc_verdict" in
    allow) echo "hint=放行；若仍打不开，问题不在域名名单（查代理 / DNS / 应用缓存）" ;;
    # fix54r2: 提示命令改真实存在的 allow（旧版 add-white 不存在）。
    block) echo "hint=被拦截。放行请 adblock.sh allow $_dc（守护热重载，无需重启）" ;;
  esac
  echo "blocklist=$(count_domains "$LISTDIR/blocklist.txt") whitelist=$(count_domains "$LISTDIR/whitelist.txt") safety=$(count_domains "$DATA/safety_whitelist.txt")"
  ;;
ecom-guard)
  # 1.4.2-fix17：手动跑抖音电商保险丝（幂等），再重载规则。
  [ -f "$MODDIR/ecom-guard.sh" ] && sh "$MODDIR/ecom-guard.sh" "$LISTDIR" "$DATA"
  echo "hint=执行 adblock.sh restart 让守护重读名单"
  ;;
start)
  # fix54r2: 显式 start 先写 ENABLED=1 再拉起，不受 ENABLED 门影响。
  cfg_set ENABLED 1 || { echo "error: save config failed"; exit 1; }
  if start_daemon; then
    nora_mode_converge "$(nora_ipblk_mode)"
    echo "ok"
  else
    # 1.4.2-fix13：版本号对不上时给出明确原因，不要只丢一句 start failed
    _sv_bv=$(binary_version 2>/dev/null)
    _sv_mv=$(module_version 2>/dev/null)
    echo "error: start failed" >&2
    if [ -n "$_sv_bv" ] && [ -n "$_sv_mv" ] && [ "$_sv_bv" != "$_sv_mv" ]; then
      echo "error: 二进制与 module.prop 版本不一致（binary=$_sv_bv module=$_sv_mv），需对齐版本号：把 module.prop 的 version 改成 $_sv_bv，或换成 $_sv_mv 的 nora-adblockd" >&2
      echo "hint: 只改 module.prop 不改二进制会一直起不来；doctor 里看 version_alignment" >&2
    else
      echo "error: 守护进程没能起来（看 daemon.log 末尾，或执行 adblock.sh doctor）" >&2
    fi
    exit 1
  fi
  ;;
stop)
  cfg_set ENABLED 0 || { echo "error: save config failed"; exit 1; }
  stop_daemon && echo "ok" || { echo "error: daemon did not stop"; exit 1; }
  ;;
panel-timing)
  # 1.4.1-beta3：面板把切页时序打点交回来落盘，出问题只要导出诊断就能看，
  # 不用连着电脑抓 logcat。
  #   落盘: adblock.sh panel-timing 'tap=12;paint=13;...'
  #   查看: adblock.sh panel-timing show
  _pf="$DATA/panel_perf.log"
  # fix54r2: case 分支里不能 return（非函数内，mksh 报错后继续往下
  # 写，审查 P2），改 if/else 结构。
  if [ "$2" = "show" ] || [ -z "$2" ]; then
    if [ -f "$_pf" ]; then tail -n 20 "$_pf"; else echo "none"; fi
  else
    [ -f "$_pf" ] || : > "$_pf" 2>/dev/null
    printf '%s %s\n' "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" "$2" >> "$_pf" 2>/dev/null
    _ln=$(wc -l < "$_pf" 2>/dev/null | tr -d ' ')
    case "$_ln" in ''|*[!0-9]*) _ln=0 ;; esac
    if [ "$_ln" -gt 200 ]; then
      tail -n 200 "$_pf" > "$_pf.tmp.$$" 2>/dev/null && mv -f "$_pf.tmp.$$" "$_pf" 2>/dev/null
    fi
    echo ok
  fi
  ;;
status-fast)
  # 1.4.2-fix6：面板首屏专用。只读 counts.env 缓存，绝不在请求里重算
  # 12 万行名单；缓存缺失时先快速落一份，之后就只是读文件。
  if [ ! -f "$DATA/counts.env" ]; then
    # fix54r2: counts.env 键名与读者对齐（审查 P2）：counts_cached/
    # sec_status 读 block/allow/wild_block/wild_allow，旧版写
    # cloud_*，快取模式计数回 0。cloud_* 别名一并写，兼容旧读者。
    {
      printf 'block=%s\nallow=%s\nwild_block=%s\nwild_allow=%s\n' \
        "$(count_domains "$LISTDIR/blocklist.txt")" \
        "$(count_domains "$LISTDIR/whitelist.txt")" \
        "$(count_domains "$LISTDIR/block_wildcard.txt")" \
        "$(count_domains "$LISTDIR/allow_wildcard.txt")"
      printf 'user_block=%s\nuser_white=%s\nsafety=%s\ndoh=%s\n' \
        "$(count_domains "$DATA/user_blocklist.txt")" \
        "$(count_domains "$DATA/user_whitelist.txt")" \
        "$(count_domains "$DATA/safety_whitelist.txt")" \
        "$(count_domains "$DATA/doh_hosts.txt")"
    } > "$DATA/counts.env.tmp.$$" 2>/dev/null && mv "$DATA/counts.env.tmp.$$" "$DATA/counts.env" 2>/dev/null
  fi
  cfg_merge
  NORA_COUNTS_FAST=1
  export NORA_COUNTS_FAST
  sec_status; nora_ipblk_status
  ;;
panel-log)
  # 面板把前端异常写到 $DATA/panel.log（保留最近 200 行），排查「请求
  # 没回包/渲染抛异常」时不用连 adb。
  _pl_msg="$2"
  [ -n "$_pl_msg" ] || _pl_msg="(empty)"
  printf '%s %s\n' "$(nora_now)" "$_pl_msg" >> "$DATA/panel.log" 2>/dev/null
  if [ -f "$DATA/panel.log" ] && [ "$(wc -l < "$DATA/panel.log" 2>/dev/null | tr -d ' ')" -gt 400 ]; then
    tail -n 200 "$DATA/panel.log" > "$DATA/panel.log.tmp.$$" 2>/dev/null && mv -f "$DATA/panel.log.tmp.$$" "$DATA/panel.log" 2>/dev/null
  fi
  echo ok
  ;;
counts)
  # 只要计数：一次读 counts.env，几十毫秒级，供面板拆请求用
  # 1.4.2-fix25：counts.env 缺失时不要直接报 0（update-rules 结尾会
  # rm -f 它），统一走 counts_cached：文件缺失或比名单旧都现数名单。
  echo "cloud_block=$(counts_cached block "$LISTDIR/blocklist.txt")"
  echo "cloud_allow=$(counts_cached allow "$LISTDIR/whitelist.txt")"
  echo "cloud_block_wild=$(counts_cached wild_block "$LISTDIR/block_wildcard.txt")"
  echo "cloud_allow_wild=$(counts_cached wild_allow "$LISTDIR/allow_wildcard.txt")"
  echo "rules_loaded=$(nora_loaded_rules)"
  echo "ip6tables=$(nora_ip6_state)"
  echo "dot_rule_present=$(dot_rule_present)"
  ;;
panel-data)
  # 1.5.1-r2: 先解析分区并查缓存，命中直接回——旧版缓存检查在
  # ensure_all+cfg_merge 之后，命中也要付一遍后台 ensure 与配置合并
  # 签名（stat+两次 cksum+fork），打开面板肉眼可见地慢。ensure 改
  # 60 秒节流、cfg_merge 只在缓存未命中时跑。分区解析在下方。
  # 1.4.2-fix3：面板取数用 counts.env 缓存值，不在每次请求里重算 12 万行名单
  # （blocklist.txt 2.2MB，现算一遍要好几秒，会把整个 panel-data 顶到超时，
  # 首屏的「最近拦截」就是这样卡在读取中的）。守护热重载会自己刷新 counts.env。
  NORA_COUNTS_FAST=1
  export NORA_COUNTS_FAST
  # 1.4.2-fix10：面板取数不 spawn 任何子进程（尤其是守护二进制），
  # 全部走 counts.env / .binver / pidfile 这些现成文件。
  NORA_NO_EXEC=1
  export NORA_NO_EXEC
  # 1.4.1-beta1 面板批量取数：一个 shell 进程里连续输出多段数据，段首
  # 是 @@sec:<名字> 行（lists/top/doh 里再带 @@item:<名字> 子段）。
  # 旧版切到工具页要并发起 7 个 sh（log/白/黑/云端/排行/自检/申诉），
  # 每次都要重新解析 2600 行脚本 + 读 config，手机上就是切页卡顿的主因。
  # 用法: panel-data core|tools|all|<逗号分隔的分区名>
  _pd_fmt=sections
  _pd_secs=${2:-core}
  # --json 只是换输出格式，分区名仍走下面同一套映射
  if [ "$_pd_secs" = "--json" ]; then _pd_fmt=json; _pd_secs=${3:-core}; fi
  case "$_pd_secs" in
    core) _pd_list="status recent" ;;
    tools) _pd_list="cloud lists top observe appeals doh" ;;
    settings) _pd_list="" ;;
    all) _pd_list="status recent cloud lists top observe appeals doh" ;;
    *) _pd_list=$(printf '%s' "$_pd_secs" | tr ',' ' ') ;;
  esac
  # 1.4.2-fix18：panel-data 的真实执行情况落盘 —— 调用方式、耗时、退出码、
  # stdout 首 200 字节、stderr 首行。面板报「加载不出来」时不用连 adb。
  # fix54r11: core 输出 12s 落盘缓存（fix54r13: TTL 对齐 8s 刷新间隔，4s 永远不命中）。真机 status 段每轮 1-2.1s（几十次
  # fork + xtables 锁竞争，沙箱计数降了真机没降）；面板 8s 刷新，4s 内
  # 重复请求直接回缓存（切页/连点不再每下全算），过期才重算并回填。
  # 任何写操作命令在入口清缓存（见脚本顶部），不拿旧数骗人。
  # 1.5.1-r2: core/tools 双缓存（12s），命中零计算直接回。写操作在
  # 脚本入口清两份缓存（见 panel core 缓存清理处），不拿旧数骗人。
  _pd_cache=""
  case "$_pd_secs" in
    core) _pd_cache="$DATA/.panel_core.cache" ;;
    tools) _pd_cache="$DATA/.panel_tools.cache" ;;
  esac
  if [ -n "$_pd_cache" ] && [ "$_pd_fmt" = "sections" ] && [ -f "$_pd_cache" ]; then
    _pd_cts=$(cat "$_pd_cache.ts" 2>/dev/null </dev/null); case "$_pd_cts" in ''|*[!0-9]*) _pd_cts=0 ;; esac
    _pd_cage=$(( $(date '+%s' 2>/dev/null || echo 0) - _pd_cts ))
    if [ "$_pd_cage" -ge 0 ] && [ "$_pd_cage" -lt 60 ]; then
      cat "$_pd_cache" 2>/dev/null </dev/null
      exit 0
    fi
  fi
  # 缓存未命中才做重活：ensure 节流 60s（守护/名单自检），cfg_merge
  # 合并默认键（stamp 快路径，配置没变时只付签名成本）。
  _pd_ens_ts=$(cat "$DATA/.panel_ensure.stamp" 2>/dev/null </dev/null); case "$_pd_ens_ts" in ''|*[!0-9]*) _pd_ens_ts=0 ;; esac
  if [ $(( $(date '+%s' 2>/dev/null || echo 0) - _pd_ens_ts )) -ge 60 ]; then
    date '+%s' > "$DATA/.panel_ensure.stamp" 2>/dev/null
    nora_ensure_all </dev/null >/dev/null 2>&1 &
  fi
  cfg_merge
  _pd_t0=$(date '+%s' 2>/dev/null)
  _pd_ns0=$(date '+%s%N' 2>/dev/null); case "$_pd_ns0" in ''|*[!0-9]*) _pd_ns0=$((_pd_t0 * 1000000000)) ;; esac
  _pd_secs_ms=""
  {
  for _pd_s in $_pd_list; do
    _pd_s0=$(date '+%s%N' 2>/dev/null); case "$_pd_s0" in ''|*[!0-9]*) _pd_s0=$(date '+%s' 2>/dev/null)000000000 ;; esac
    printf '@@sec:%s\n' "$_pd_s"
    case "$_pd_s" in
      status) sec_status; nora_ipblk_status ;;
      daemon) sec_daemon_state ;;
      recent) sec_recent ;;
      cloud) sec_sources_status ;;
      lists)
        printf '@@item:userwhite\n'; sec_get_userwhite
        printf '@@item:userblock\n'; sec_get_userblock
        printf '@@item:doh\n'; sec_get_doh
        ;;
      top) printf '@@item:top\n'; sec_top 500 ;;
      observe) sec_observe_brief ;;
      appeals) sec_appeals ;;
      doh) printf '@@item:dohwatch\n'; sec_doh_watch 20 ;;
      *) echo "error: bad section $_pd_s" ;;
    esac
    _pd_s1=$(date '+%s%N' 2>/dev/null); case "$_pd_s1" in ''|*[!0-9]*) _pd_s1=$(date '+%s' 2>/dev/null)000000000 ;; esac
    printf '@@secms:%s=%s\n' "$_pd_s" $(( (_pd_s1 - _pd_s0) / 1000000 )) >&2
  done
  } > "$DATA/.panel_data.out.$$" 2> "$DATA/.panel_data.err.$$"
  _pd_secs_ms=$(grep '^@@secms:' "$DATA/.panel_data.err.$$" 2>/dev/null | sed 's/^@@secms://' | tr '\n' ',' | sed 's/,$//')
  grep -v '^@@secms:' "$DATA/.panel_data.err.$$" > "$DATA/.panel_data.err2.$$" 2>/dev/null; mv "$DATA/.panel_data.err2.$$" "$DATA/.panel_data.err.$$" 2>/dev/null
  _pd_rc=$?
  # 1.4.2-fix19：--json 输出合法 JSON（默认仍是 @@sec: 分段，webroot 用的就是
  # 分段格式）。两种格式都由同一个 shell 进程产出，数字/字符串都带上。
  if [ "$_pd_fmt" = "json" ]; then
    awk '
      function esc(s) {
        gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\t/, " ", s)
        gsub(/\r/, "", s); return s
      }
      /^@@sec:/ { sec = substr($0, 7); order[++ns] = sec; next }
      /^@@item:/ { item = substr($0, 7); next }
      {
        if (sec == "") next
        p = index($0, "=")
        if (p > 1) {
          k = substr($0, 1, p - 1); v = substr($0, p + 1)
          gsub(/[^A-Za-z0-9_.-]/, "_", k)
          kv[sec, k] = v; keys[sec] = keys[sec] k "\n"
        } else {
          raw[sec] = raw[sec] $0 "\n"
        }
        next
      }
      END {
        printf "{"
        for (i = 1; i <= ns; i++) {
          s = order[i]
          if (i > 1) printf ","
          printf "\"%s\":{", esc(s)
          m = split(keys[s], ks, "\n")
          first = 1
          for (j = 1; j <= m; j++) {
            if (ks[j] == "") continue
            if (!first) printf ","
            printf "\"%s\":\"%s\"", esc(ks[j]), esc(kv[s, ks[j]])
            first = 0
          }
          if (raw[s] != "") {
            if (!first) printf ","
            printf "\"__raw__\":\"%s\"", esc(raw[s])
          }
          printf "}"
        }
        printf "}\n"
      }' "$DATA/.panel_data.out.$$" 2>/dev/null
  else
    cat "$DATA/.panel_data.out.$$" 2>/dev/null </dev/null
    if [ -n "$_pd_cache" ]; then
      cp -f "$DATA/.panel_data.out.$$" "$_pd_cache.tmp.$$" 2>/dev/null \
        && mv -f "$_pd_cache.tmp.$$" "$_pd_cache" 2>/dev/null \
        && date '+%s' > "$_pd_cache.ts" 2>/dev/null \
        || rm -f "$_pd_cache.tmp.$$" 2>/dev/null
    fi
  fi
  _pd_ns1=$(date '+%s%N' 2>/dev/null); case "$_pd_ns1" in ''|*[!0-9]*) _pd_ns1=$(date '+%s' 2>/dev/null)000000000 ;; esac
  _pd_ms=$(( (_pd_ns1 - _pd_ns0) / 1000000 ))
  _pd_bytes=$(wc -c < "$DATA/.panel_data.out.$$" 2>/dev/null | tr -d ' ')
  _pd_head=$(head -c 200 "$DATA/.panel_data.out.$$" 2>/dev/null | tr '\n' '|' | tr -d '\r')
  _pd_err=$(head -n 1 "$DATA/.panel_data.err.$$" 2>/dev/null | tr -d '\r')
  _pd_ck=$(sed -n 's/^cfg_keys=//p' "$DATA/.panel_data.out.$$" 2>/dev/null | head -n 1)
  # fix54r6: 外部 /system/bin/printf 在环境+参数超限时 Argument list
  # too long（真机 stderr 刷屏）；改 shell 内建 echo 拼串，head/err 截断。
  _pd_err=$(printf '%s' "$_pd_err" | cut -c1-160)
  echo "$(nora_now) panel-data args=$_pd_secs format=$_pd_fmt ms=$_pd_ms secs_ms=${_pd_secs_ms:-} rc=$_pd_rc bytes=${_pd_bytes:-0} cfg_keys=${_pd_ck:-?} head=${_pd_head:-(empty)} stderr=${_pd_err:-(none)}" >> "$DATA/panel.log" 2>/dev/null
  _pl_n=$(wc -l < "$DATA/panel.log" 2>/dev/null | tr -d ' ')
  case "$_pl_n" in ''|*[!0-9]*) _pl_n=0 ;; esac
  if [ "$_pl_n" -gt 200 ]; then
    tail -n 200 "$DATA/panel.log" > "$DATA/panel.log.tmp.$$" 2>/dev/null && mv -f "$DATA/panel.log.tmp.$$" "$DATA/panel.log" 2>/dev/null
  fi
  rm -f "$DATA/.panel_data.out.$$" "$DATA/.panel_data.err.$$" 2>/dev/null
  ;;
# fix54r2: iprev-* 全部守卫 ipblk 函数存在性（审查 P2）：ipblk.sh
# 缺失时给明确 error，不报 rc127。status 类走 nora_ipblk_status。
# r37: iprev 写入口统一 ENABLED=1 门（函数内还有一层，防绕过 dispatch
# 直调）；off/flush/status/diag 是清理/只读，不设门。关总开关后
# tick/ensure/boot/sync/refresh/guard/restore 一律不复活 IP 层与 443 链。
iprev-ensure)   if ! nora_enabled; then nora_ipblk_call ipblk_off >/dev/null 2>&1; echo "ok disabled"; exit 0; fi; if command -v ipblk_ensure >/dev/null 2>&1; then ipblk_ensure; _ie_rc=$?; nora_ipblk_call ipblk_quic_guard >/dev/null 2>&1; [ "$_ie_rc" = "0" ] && echo ok || exit 1; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-tick)     if nora_maintain_active; then echo "ok maintain"; exit 0; fi; if ! nora_enabled; then echo "ok disabled"; exit 0; fi; if command -v ipblk_tick_wrap >/dev/null 2>&1; then ipblk_tick_wrap && echo ok; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-boot|ipblk-boot) if ! nora_enabled; then echo "ok disabled"; exit 0; fi; if command -v ipblk_boot >/dev/null 2>&1; then ipblk_boot; else echo "error: ipblk.sh missing"; exit 1; fi ;;
quic-residue-clean) if command -v quic_residue_clean >/dev/null 2>&1; then quic_residue_clean; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-status)   nora_ipblk_status ;;
status-slow-refresh) nora_status_slow_refresh; echo ok ;;
iprev-sync)     if ! nora_enabled; then echo "ok disabled"; exit 0; fi; if command -v ipblk_sync >/dev/null 2>&1; then ipblk_sync && echo ok; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-refresh)  if ! nora_enabled; then echo "error: ENABLED!=1（总开关关着，不刷新 IP 层）"; exit 1; fi; if command -v ipblk_refresh >/dev/null 2>&1; then ipblk_refresh; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-worker)   if ! nora_enabled; then echo "ok disabled"; exit 0; fi; if command -v ipblk_refresh_worker >/dev/null 2>&1; then ipblk_refresh_worker; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-guard)    if nora_maintain_active; then echo "ok maintain"; exit 0; fi; if ! nora_enabled; then nora_ipblk_call ipblk_quic_guard >/dev/null 2>&1; echo "ok disabled"; exit 0; fi; if command -v ipblk_empty_guard >/dev/null 2>&1; then ipblk_empty_guard "${2:-auto}"; nora_ipblk_call ipblk_quic_guard fast; else echo "error: ipblk.sh missing"; exit 1; fi ;;
lists-ensure)   nora_maintain_active || nora_lists_ensure ;;
daemon-shield)  nora_shield_daemon; nora_ipblk_call ipblk_empty_guard auto ;;
iprev-restore)  if ! nora_enabled; then echo "ok disabled"; exit 0; fi; if command -v ipblk_apply >/dev/null 2>&1; then ipblk_apply >/dev/null 2>&1; echo ok; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-off)      if command -v ipblk_off >/dev/null 2>&1; then ipblk_off; echo ok; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-flush)    if command -v ipblk_flush >/dev/null 2>&1; then ipblk_flush; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-backend)  if ! nora_enabled; then echo "ok disabled"; exit 0; fi; if command -v ipblk_backend >/dev/null 2>&1; then ipblk_backend; else echo "error: ipblk.sh missing"; exit 1; fi ;;
iprev-diag)     if command -v ipblk_diag >/dev/null 2>&1; then ipblk_diag; else echo "error: ipblk.sh missing"; exit 1; fi ;;
netcheck|iprev-netcheck) if ! nora_enabled; then echo "error: ENABLED!=1（总开关关着，不做旁路自检）"; exit 1; fi; if command -v ipblk_netcheck >/dev/null 2>&1; then ipblk_netcheck; else echo "error: ipblk.sh missing"; exit 1; fi ;;
*)
  echo "error: unknown command"
  exit 1
  ;;
esac
