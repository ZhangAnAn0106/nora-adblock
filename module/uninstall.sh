#!/system/bin/sh
# 卸载时停看护/worker/守护，清干净全部自家 iptables 链与旁路路由，
# 再把数据目录整个删掉（卸载就干净，不留残留）。
# fix54r2: 本脚本自包含——链名写死枚举，不 source ipblk.sh（卸载时
# 模块目录可能已被管理器处理掉一半，source 不到就全清不了）。
# fix54r2: 运行时 DATA 统一 /data/adb/nora_adblock；允许 env
# NORA_DATA_DIR 覆盖（沙箱测试）。顺序不能乱：先杀看护（不然它会把
# 守护重新拉起），再停守护，清链/旁路/sysctl，备份，最后删目录。
# fix54r2: MODDIR 相对路径兜底。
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
OLD_DATA=${NORA_OLD_DATA_DIR:-/data/adb/nora_adblock}
LEGACY=${NORA_LEGACY_MODULE_DIR:-/data/adb/modules/nora_adblock}
BIN="$MODDIR/nora-adblockd"

# r61: staging 误跑保护前置、零副作用。升级时管理器可能误跑
# modules_update staging 里的 uninstall.sh（已装模块还在、无
# remove 标记）——旧逻辑把 staging 判定放在脚本末尾，前面已经
# 杀守护、清链、删 DATA，误跑一次等于真卸载。判定必须在任何
# 副作用（settings/杀进程/清链/删目录）之前：staging 且已装
# 模块存在且三处都无 remove 标记 -> 直接退出，什么都不动。
# 有 remove 标记 = 真卸载（管理器可能从 staging 跑），照常全清。
_r61_staging=0
case "$MODDIR" in
  */modules_update/nora_adblock)
    _r61_installed="${MODDIR%/modules_update/nora_adblock}/modules/nora_adblock"
    if [ -f "$_r61_installed/module.prop" ] \
       && [ ! -f "$MODDIR/remove" ] \
       && [ ! -f "$_r61_installed/remove" ]; then
      _r61_staging=1
    fi
    ;;
esac
[ "$_r61_staging" = "1" ] && exit 0

# r40: WiFi 探测地址恢复系统默认（只删本模块写过的值）。
if command -v settings >/dev/null 2>&1; then
  for _wc_pair in \
    "captive_portal_mode 1" \
    "captive_portal_use_https 1" \
    "captive_portal_detection_enabled 1" \
    "captive_portal_server conn1.oppomobile.com" \
    "captive_portal_http_url http://conn1.oppomobile.com/generate_204" \
    "captive_portal_https_url https://conn1.oppomobile.com/generate_204" \
    "captive_portal_fallback_url https://conn2.oppomobile.com/generate_204" \
    "captive_portal_other_fallback_urls https://connectivitycheck.platform.hicloud.com/generate_204,https://connectivitycheck.coloros.com/generate_204"
  do
    _wc_key=${_wc_pair%% *}; _wc_val=${_wc_pair#* }
    [ "$(settings get global "$_wc_key" 2>/dev/null | tr -d '\r\n')" = "$_wc_val" ] && \
      settings delete global "$_wc_key" >/dev/null 2>&1
  done
fi

# fix54r2: 删目录前先把要用的记录读出来（config 里的自定义链名/上游、
# ipblk.net 记的旁路表号）。读不到就用写死默认值，绝不因为读不到而跳过清理。
nora_cfg() {
  [ -f "$DATA/config" ] || return 0
  awk -F= -v k="$1" '$1==k{v=substr($0,length(k)+2)} END{gsub(/[ \t\r]/,"",v); print v}' \
    "$DATA/config" 2>/dev/null
}
_CHAIN4=$(nora_cfg IPBLK_CHAIN4); _CHAIN6=$(nora_cfg IPBLK_CHAIN6)
# fix54r2: 自定义链名只认安全字符集，防 config 被写坏时拼进 iptables 参数。
case "$_CHAIN4" in ''|*[!A-Za-z0-9_]*) _CHAIN4=NORA_AD_IP ;; esac
case "$_CHAIN6" in ''|*[!A-Za-z0-9_]*) _CHAIN6=NORA_AD_IP6 ;; esac
_UP1=$(nora_cfg IPBLOCK_UPSTREAM); _UP2=$(nora_cfg IPBLOCK_UPSTREAM2)
case "$_UP1" in ''|*[!0-9a-fA-F:.]*) _UP1=223.5.5.5 ;; esac
case "$_UP2" in ''|*[!0-9a-fA-F:.]*) _UP2=119.29.29.29 ;; esac
_QNUM=$(nora_cfg QUICD_QUEUE)
case "$_QNUM" in ''|*[!0-9]*) _QNUM=47 ;; esac
_NET_TABLE=""
if [ -f "$DATA/ipblk.net" ]; then
  _NET_TABLE=$(awk -F= '$1=="net_table"{v=$2} END{gsub(/[ \t\r]/,"",v); print v}' \
    "$DATA/ipblk.net" 2>/dev/null)
fi

# fix54r2: 按 cmdline 精确匹配本模块进程并停掉（看护 service.sh、
# IP 层 refresh worker、云端 update-rules、守护 wrapper）。
# 只认带本模块路径（$MODDIR 或 .../nora_adblock/）的 cmdline，
# 不误杀其他模块同名脚本；先 TERM 等 3 秒，活着的再 KILL。
nora_kill_ours() {
  _ko_pids=""
  for _ko_d in /proc/[0-9]*; do
    _ko_pid=${_ko_d#/proc/}
    [ "$_ko_pid" = "$$" ] && continue
    _ko_cmd=$(tr '\0' ' ' < "$_ko_d/cmdline" 2>/dev/null)
    [ -n "$_ko_cmd" ] || continue
    case "$_ko_cmd" in
      *"$MODDIR/service.sh"*|*"/nora_adblock/service.sh"*|*"/nora_adblock_temproot/service.sh"*) ;;
      *"$MODDIR/daemon-run.sh"*|*"/nora_adblock/daemon-run.sh"*|*"/nora_adblock_temproot/daemon-run.sh"*) ;;
      *"/nora_adblock_temproot/adblock.sh"*) ;;
      *"/nora_adblock_temproot/nora-ipblock"*) ;;
      *"/nora_adblock/adblock.sh"*"iprev-worker"*) ;;
      *"/nora_adblock/adblock.sh"*"iprev-refresh"*) ;;
      *"/nora_adblock/adblock.sh"*"iprev-tick"*) ;;
      *"/nora_adblock/adblock.sh"*"update-rules"*) ;;
      *"/nora_adblock/adblock.sh"*"probe-sources"*) ;;
      *"$MODDIR/nora-ipblock"*|*"/nora_adblock/nora-ipblock"*) ;;
      *) continue ;;
    esac
    _ko_pids="$_ko_pids $_ko_pid"
  done
  [ -n "$_ko_pids" ] || return 0
  for _ko_pid in $_ko_pids; do kill -TERM "$_ko_pid" 2>/dev/null; done
  _ko_i=0
  while [ "$_ko_i" -lt 3 ]; do
    _ko_alive=0
    for _ko_pid in $_ko_pids; do
      kill -0 "$_ko_pid" 2>/dev/null && _ko_alive=1
    done
    [ "$_ko_alive" = "0" ] && break
    sleep 1
    _ko_i=$((_ko_i + 1))
  done
  for _ko_pid in $_ko_pids; do
    kill -0 "$_ko_pid" 2>/dev/null && kill -KILL "$_ko_pid" 2>/dev/null
  done
  return 0
}
# r54: 先写维护标志防看护在卸载期间把守护/链拉回来 (180s 过期)
mkdir -p "$DATA" 2>/dev/null
printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$DATA/.maintain-stop" 2>/dev/null
nora_kill_ours

# fix54r2: 停守护。直接 exec 前补执行位；二进制不在/--stop 失败时，
# 按 pidfile 验 cmdline 后 TERM→KILL 兜底（不按裸 pid 乱杀，防 pid 复用）。
[ -f "$BIN" ] && [ ! -x "$BIN" ] && chmod 755 "$BIN" 2>/dev/null
[ -x "$BIN" ] && "$BIN" --stop >/dev/null 2>&1
_dp=$(awk 'NR==1{print $1}' "$DATA/daemon.pid" 2>/dev/null)
case "$_dp" in
  ''|*[!0-9]*) ;;
  *)
    if kill -0 "$_dp" 2>/dev/null; then
      _dcmd=$(tr '\0' ' ' < "/proc/$_dp/cmdline" 2>/dev/null)
      case "$_dcmd" in
        *nora-adblockd*)
          kill -TERM "$_dp" 2>/dev/null
          sleep 2
          kill -0 "$_dp" 2>/dev/null && kill -KILL "$_dp" 2>/dev/null
          ;;
      esac
    fi
    ;;
esac
# fix54r2: 守护停掉后 wrapper 可能还在等子进程，再扫一遍收尾。
nora_kill_ours

# fix54r2: 清全部自家链（v4/v6 × filter/mangle/nat）。链名枚举写死：
# 主链 NORA_ADBLOCK(mangle)/NORA_ADBLOCK_REJ(filter)、IP 层
# NORA_AD_IP(_t 暂存/_n 旧代)/NORA_AD_IP6(_t/_n)、443 拒绝
# NORA_AD_443/NORA_AD_443_6、旧版 NORA_QUIC_IP4/6，外加 config 里
# 自定义的 IPBLK_CHAIN4/6 及其 _t/_n。旧版只删前两条，卸载后
# QUIC 仍被 IP 链/443 链拒，只能重启或手删。
# 删跳转不猜规则形状：解析 -S OUTPUT 里以「-j 链名」结尾的行，
# 逐 token 校验字符集后原样 -D（带 -p/--dport/-m mark 的跳转都能删），
# 循环到删不动为止（跳转可能被插过多次）；再 -F/-X 链本身。
nora_del_chain() { # $1=iptables|ip6tables $2=表 $3=链
  _dc_bin=$1; _dc_tab=$2; _dc_ch=$3
  for _dc_hook in OUTPUT INPUT; do
  _dc_i=0
  while [ "$_dc_i" -lt 16 ]; do
    _dc_line=$("$_dc_bin" -w 5 -t "$_dc_tab" -S "$_dc_hook" 2>/dev/null \
      | awk -v c="-j $_dc_ch" '{ if (index($0, c) == length($0) - length(c) + 1) { print; exit } }')
    [ -n "$_dc_line" ] || break
    _dc_rest=${_dc_line#-A }
    [ "$_dc_rest" != "$_dc_line" ] || break
    # fix54r2: token 白名单校验，含引号/分号等怪字符的行不拼命令。
    case "$_dc_rest" in *[!A-Za-z0-9_./:+@\ -]*) break ;; esac
    set -f
    # shellcheck disable=SC2086
    set -- $_dc_rest
    set +f
    "$_dc_bin" -w 5 -t "$_dc_tab" -D "$@" >/dev/null 2>&1 || break
    _dc_i=$((_dc_i + 1))
  done
  # fix54r2: 解析不到时的兜底：裸跳转形状再试删几次。
  _dc_i=0
  while [ "$_dc_i" -lt 4 ]; do
    "$_dc_bin" -w 5 -t "$_dc_tab" -D "$_dc_hook" -j "$_dc_ch" >/dev/null 2>&1 || break
    _dc_i=$((_dc_i + 1))
  done
  done
  "$_dc_bin" -w 5 -t "$_dc_tab" -F "$_dc_ch" >/dev/null 2>&1
  "$_dc_bin" -w 5 -t "$_dc_tab" -X "$_dc_ch" >/dev/null 2>&1
  return 0
}
for _bin in iptables ip6tables; do
  command -v "$_bin" >/dev/null 2>&1 || continue
  for _tab in filter mangle nat; do
    for _ch in NORA_ADBLOCK NORA_ADBLOCK_IN NORA_ADBLOCK_REJ \
               NORA_AD_IP NORA_AD_IP_t NORA_AD_IP_n \
               NORA_AD_IP6 NORA_AD_IP6_t NORA_AD_IP6_n \
               NORA_AD_443 NORA_AD_443_6 \
               NORA_AD_DOQ NORA_AD_DOQ6 \
               NORA_QUIC_IP4 NORA_QUIC_IP6 \
               NORA_APP_UID NORA_APP_UID6 \
               "$_CHAIN4" "${_CHAIN4}_t" "${_CHAIN4}_n" \
               "$_CHAIN6" "${_CHAIN6}_t" "${_CHAIN6}_n"; do
      nora_del_chain "$_bin" "$_tab" "$_ch"
    done
  done
  # fix54r2: 旧「解析 Initial」引擎残留在 OUTPUT 上的直挂规则
  # （443→NFQUEUE 无消费者会让 QUIC 全挂、mark 豁免 RETURN）。
  _i=0
  while [ "$_i" -lt 8 ]; do
    "$_bin" -w 5 -t filter -D OUTPUT -p udp --dport 443 -j NFQUEUE \
      --queue-num "$_QNUM" --queue-bypass >/dev/null 2>&1 || break
    _i=$((_i + 1))
  done
  # r47: 无 --queue-bypass 的旧残留同删（队列无消费者时丢包不直通）
  _i=0
  while [ "$_i" -lt 8 ]; do
    "$_bin" -w 5 -t filter -D OUTPUT -p udp --dport 443 -j NFQUEUE \
      --queue-num "$_QNUM" >/dev/null 2>&1 || break
    _i=$((_i + 1))
  done
  for _m in 16777216 33554432 50331648; do
    _i=0
    while [ "$_i" -lt 4 ]; do
      "$_bin" -w 5 -t filter -D OUTPUT -p udp --dport 443 -m mark --mark "$_m" \
        -j RETURN >/dev/null 2>&1 || break
      _i=$((_i + 1))
    done
  done
done
# fix54r4: 分桶子链枚举清理——子链名 <base截20>_<a|t><hex>，从 -S 声明里
# 按模式枚举（默认链名与 config 自定义链名都算），逐条删跳转+flush+删链。
for _bin in iptables ip6tables; do
  command -v "$_bin" >/dev/null 2>&1 || continue
  for _base in NORA_AD_IP NORA_AD_IP6 "$_CHAIN4" "$_CHAIN6"; do
    _p=$(printf '%s' "$_base" | cut -c1-20)
    for _sub in $($_bin -w 5 -t filter -S 2>/dev/null | awk -v p="$_p" '
      $1 == "-N" { c = $2
        if (substr(c, 1, length(p) + 2) == p "_a" || substr(c, 1, length(p) + 2) == p "_t") {
          rest = substr(c, length(p) + 3)
          if (rest ~ /^[0-9a-f]+$/) print c } }'); do
      nora_del_chain "$_bin" filter "$_sub"
    done
  done
done
# fix54r8: 内核实况动态枚举全部 NORA_* 链（含分桶 n 代/443 guard 子链）
for _bin in iptables ip6tables; do
  command -v "$_bin" >/dev/null 2>&1 || continue
  for _tab in filter mangle nat; do
    for _ch in $($_bin -w 5 -t "$_tab" -S 2>/dev/null | awk '$1=="-N" && $2 ~ /^NORA_[A-Za-z0-9_]+$/ {print $2}'); do
      nora_del_chain "$_bin" "$_tab" "$_ch"
    done
  done
done
# fix54r25: ipset/nft 是活后端，集合（含暂存）/表全拆。ipset 优先模块
# 内置静态版（系统可能没命令），旧 eBPF 残留由守护 --ebpf-detach 摘掉。
[ -x "$MODDIR/nora-adblockd" ] && "$MODDIR/nora-adblockd" --ebpf-detach >/dev/null 2>&1
_IPSET_BIN=""
if [ -x "$MODDIR/ipset" ]; then _IPSET_BIN="$MODDIR/ipset"
elif command -v ipset >/dev/null 2>&1; then _IPSET_BIN=ipset; fi
if [ -n "$_IPSET_BIN" ]; then
  for _sn in NORA_AD_IP NORA_AD_IP6 NORA_AD_IP_t NORA_AD_IP6_t NORA_QP_SET; do
    "$_IPSET_BIN" destroy "$_sn" >/dev/null 2>&1
  done
fi
if command -v nft >/dev/null 2>&1; then
  nft delete table inet nora_quic_ip >/dev/null 2>&1
  nft delete table inet nora_qp_probe >/dev/null 2>&1
fi

# fix54r2: 旁路（解析时绕代理）残留：nat RETURN + mangle MARK 规则、
# ip rule fwmark 0x51b0、策略路由表。路由表只 flush 自己记录过的
# （$DATA/ipblk.net 的 net_table，且须在自家候选表号 5199/5299/5399/5499
# 内）；读不到记录时只按 fwmark 0x51b0 删 ip rule、绝不 flush 任何表
# （旧 ipblk_net_routes_off 无条件 flush 四张表，会清掉别人 VPN 的表）。
for _u in "$_UP1" "$_UP2"; do
  case "$_u" in *:*) _bin=ip6tables ;; *) _bin=iptables ;; esac
  command -v "$_bin" >/dev/null 2>&1 || continue
  for _pr in udp tcp; do
    _i=0
    while [ "$_i" -lt 4 ]; do
      "$_bin" -w 5 -t mangle -D OUTPUT -d "$_u" -p "$_pr" --dport 53 \
        -m owner --uid-owner 0 -j MARK --set-mark 0x51b0 >/dev/null 2>&1 || break
      _i=$((_i + 1))
    done
    _i=0
    while [ "$_i" -lt 4 ]; do
      "$_bin" -w 5 -t nat -D OUTPUT -d "$_u" -p "$_pr" --dport 53 \
        -m owner --uid-owner 0 -j RETURN >/dev/null 2>&1 || break
      _i=$((_i + 1))
    done
  done
done
_ip=$(command -v ip 2>/dev/null)
[ -n "$_ip" ] || { [ -x /system/bin/ip ] && _ip=/system/bin/ip; }
if [ -n "$_ip" ]; then
  for _fam in "" "-6"; do
    _i=0
    while [ "$_i" -lt 8 ]; do
      # shellcheck disable=SC2086
      _pref=$("$_ip" $_fam rule show 2>/dev/null \
        | sed -n 's/^\([0-9][0-9]*\):.*fwmark 0x51b0.*/\1/p' | head -1)
      [ -n "$_pref" ] || break
      # shellcheck disable=SC2086
      "$_ip" $_fam rule del pref "$_pref" >/dev/null 2>&1 || break
      _i=$((_i + 1))
    done
  done
  case "$_NET_TABLE" in
    5199|5299|5399|5499)
      "$_ip" -4 route flush table "$_NET_TABLE" >/dev/null 2>&1
      "$_ip" -6 route flush table "$_NET_TABLE" >/dev/null 2>&1
      ;;
    *)
      # fix54r2: 无自家表号记录——只删了上面的 fwmark 规则，表内容
      # 无人引用后无害，重启即清；不冒险 flush 可能是别人的表。
      ;;
  esac
fi

# fix54r2: sysctl 还原。service.sh 抬 nfqueue 缓冲前把原值记在
# $DATA/sysctl.orig，这里按白名单键逐个写回。没有记录文件（旧版
# 装的/没跑过 service）就不动——这些是运行时值，重启自动恢复默认。
if [ -f "$DATA/sysctl.orig" ]; then
  while IFS='=' read -r _sk _sv; do
    case "$_sk" in
      net.core.rmem_max|net.core.rmem_default|net.core.wmem_max|\
      net.core.wmem_default|net.core.netdev_max_backlog) ;;
      *) continue ;;
    esac
    _sv=$(printf '%s' "$_sv" | tr -d ' \t\r')
    case "$_sv" in ''|*[!0-9]*) continue ;; esac
    _sp="/proc/sys/$(printf '%s' "$_sk" | tr '.' '/')"
    [ -w "$_sp" ] && printf '%s\n' "$_sv" > "$_sp" 2>/dev/null
  done < "$DATA/sysctl.orig"
fi

# fix54r2: 删数据前备份用户名单与配置。备份目录 mktemp -d 随机名 +
# chmod 700（旧版固定日期名、默认权限，别的 App 能猜到路径读名单）。
# 名单优先从 DATA 拿，DATA 没有再从旧模块目录拿。
BK=$(mktemp -d "${TMPDIR:-/data/local/tmp}/nora_adblock_backup.XXXXXX" 2>/dev/null)
if [ -n "$BK" ] && [ -d "$BK" ]; then
  chmod 700 "$BK" 2>/dev/null
  for _f in user_blocklist.txt user_whitelist.txt config; do
    if [ -f "$DATA/$_f" ]; then
      cp -f "$DATA/$_f" "$BK/$_f" 2>/dev/null
    elif [ -f "$LEGACY/$_f" ]; then
      cp -f "$LEGACY/$_f" "$BK/$_f" 2>/dev/null
    fi
  done
  chmod 600 "$BK"/* 2>/dev/null
  [ -f "$BK/config" ] && echo "名单与配置已备份到 $BK（重装后可拷回 $DATA）"
fi

# fix54r2: 最后删 DATA 与模块数据残留。DATA 路径做长度/根目录护栏；
# 旧模块目录与当前 MODDIR 不同时（modules_update 场景）整目录删，
# 相同时只删运行时残留文件、代码目录留给管理器收尾删除
# （脚本正从那里执行，整目录自删不可靠）。
# 1.5.1-r1: 绝不整目录删模块目录。实测重启后模块目录被删空只剩空壳：
# 管理器升级换目录时若误跑 staging 里的 uninstall.sh，旧逻辑
# rm -rf "$LEGACY"（=已装模块目录）会把模块内容全删。卸载只删
# data/ 数据与运行时残留，代码目录留给管理器收尾。
case "$DATA" in
  */nora_adblock/data|/data/adb/nora_adblock)
    [ -L "$DATA" ] && rm -f "$DATA" 2>/dev/null || rm -rf "$DATA" 2>/dev/null ;;
esac
case "$OLD_DATA" in
  /data/adb/nora_adblock)
    [ -L "$OLD_DATA" ] && rm -f "$OLD_DATA" 2>/dev/null || rm -rf "$OLD_DATA" 2>/dev/null ;;
esac
if [ -n "$LEGACY" ] && [ "$LEGACY" != "$MODDIR" ] && [ -d "$LEGACY/data" ]; then
  case "$LEGACY" in
    */modules/nora_adblock) rm -rf "$LEGACY/data" 2>/dev/null ;;
  esac
fi
# r58: 自愈已去掉; 真卸载仍清旧自愈备份与恢复脚本残留。
# staging 误跑已在脚本顶部零副作用退出 (r61), 这里只剩真卸载。
_r54_staging=0
case "$MODDIR" in
  */modules_update/nora_adblock)
    [ -f /data/adb/modules/nora_adblock/module.prop ] && _r54_staging=1 ;;
esac
# r56: remove 标记在 = 真卸载, staging 例外不成立 (待装更新+卸载时
# 管理器可能从 staging 跑 uninstall, 旧逻辑漏删备份/staging 复活)。
_r56_remove=0
if [ -f "$MODDIR/remove" ] || [ -f /data/adb/modules/nora_adblock/remove ] \
   || [ -f /data/adb/modules_update/nora_adblock/remove ]; then
  _r56_remove=1; _r54_staging=0
fi
if [ "$_r54_staging" = "0" ]; then
  rm -f /data/adb/post-fs-data.d/nora-adblock-restore.sh 2>/dev/null
  rm -rf /data/adb/.nora_adblock_restore 2>/dev/null
  if [ "$_r56_remove" = "1" ]; then
    # 真卸载: 待装更新整目录删, 防开机换目录复活
    rm -rf /data/adb/modules_update/nora_adblock 2>/dev/null
  elif [ -d /data/adb/modules_update/nora_adblock ] && [ ! -f /data/adb/modules_update/nora_adblock/module.prop ]; then
    # 清待更新残留 (无 module.prop 的毒目录/旧 staging), 防开机换空壳
    rm -rf /data/adb/modules_update/nora_adblock 2>/dev/null
  fi
  rm -rf /data/adb/nora_adblock_temproot 2>/dev/null
fi
rm -f "$MODDIR/.migrated" "$MODDIR/.service.lock/owner" 2>/dev/null
rmdir "$MODDIR/.service.lock" 2>/dev/null
exit 0
