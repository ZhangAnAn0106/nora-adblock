#!/system/bin/sh
# ============================================================================
# 1.4.2-fix26：IP 拦截层（从 1.4.1-fix2 整块并入，独立成文件，方便回滚）
#    - 建表器 nora-ipblock：把拦截名单里的域名用直连上游解析成 A/AAAA，
#      结果落 data/ipblock.list；脚本再按 iptables/ip6tables 逐条链灌进内核，
#      挂在 OUTPUT 上先丢「可安全丢弃」的目标 IP（root 的包最先 RETURN）。
#    - 旁路：让模块自己发往上游 DNS 的包从物理口出去，绕开 tun 型代理。
#    - fix26 改动：IPBLK_MAX 默认 512 → 8192（0 = 不截断），
#      旁路判定改用 `ip route get <上游> mark` 看内核路由，不再被 tun 的
#      198.18 假地址判 fail 回滚；旁路判 fail 也不回滚已建的表/规则。
#    由 adblock.sh 在定义 MODDIR/DATA/BIN 之后 source。
# ============================================================================
# fix54r2: 运行时 DATA 统一 /data/adb/nora_adblock；调用方已定义则用调用方的，
# 没定义才兜底，绝不拿模块目录当数据目录。
DATA=${DATA:-${NORA_DATA_DIR:-/data/adb/modules/nora_adblock/data}}
# r29: 云端名单在模块目录 data/（adblock.sh source 本文件时已设 LISTDIR）
LISTDIR=${LISTDIR:-${NORA_LIST_DIR:-/data/adb/modules/nora_adblock/data}}

# r37: 总开关精确判定，与 adblock.sh nora_enabled / service / post /
# customize 同口径：缺键/空=默认开，显式值只有恰好 "1" 才开。
# tick/ensure/boot/refresh/worker/sync/apply/guard 入口都过这道门，
# 关总开关后任何周期路径都不许把 IP 层/443 链装回来（清理路径除外）。
ipblk_master_enabled() {
  if command -v cfg_get_or >/dev/null 2>&1; then
    [ "$(cfg_get_or ENABLED 1)" = "1" ]
    return $?
  fi
  _me_v=$(awk -F= '$1=="ENABLED"{v=$2} END{gsub(/[ \t\r]/,"",v); print v}' "$DATA/config" 2>/dev/null)
  [ -z "$_me_v" ] || [ "$_me_v" = "1" ]
}

# r60 按应用放行/拦截（IP 层）：app_rules.tsv（包名 uid allow|block）。
# 有效规则按 uid 收敛：同 uid 多包（共享 uid）只认一条，后设覆盖前设
# （文件里同 uid 冲突时末行胜，与守护/面板读取口径一致）；uid<10000
# （系统/root）与畸形行一律不认。双开 uid=userId*100000+appId 是独立
# uid，天然分开判定，不做任何折算。
# 两层落地：
#   a) 专用链 NORA_APP_UID/6 无条件挂 filter OUTPUT：block uid 全端口
#      REJECT（整应用拦截，含直连 IP/非 443 端口），allow uid RETURN。
#      不随 IPBLK_MODE 档位走——档位只管 IP 名单层，用户显式设的按
#      应用规则在档位 0/1 也要生效；只受总开关 ENABLED 管。
#   b) 三后端入口链（ipset/iptables 分桶/nft）在 IP DROP 前加 owner
#      规则：allow RETURN（其域名 IP 在清单里也不拦）、block DROP。
#      allow 只 RETURN 不 ACCEPT：不绕过系统 OUTPUT 其它链，靠入口链
#      自己的 RETURN 放行 IP 层；443/DoQ 守护链同样加 allow RETURN。
# 硬限制：owner 只认本机进程 uid——流量被代理进程封装转发（tun/
# eBPF 重定向后以代理 uid 出网）时认不出原应用；netd 代发 DNS 同理
# （uid=0/系统），那部分靠守护域名学习同步兜底，脚本侧无解。
ipblk_app_chain() { if [ "$1" = "6" ]; then echo NORA_APP_UID6; else echo NORA_APP_UID; fi; }
ipblk_app_rules_effective() { # → "uid allow|block" 逐行，uid 升序，同 uid 末行胜
  [ -f "$DATA/app_rules.tsv" ] || return 0
  awk -F'[ \t]+' '
    { sub(/\r$/, "", $3) }
    $1 ~ /^#/ || NF < 3 { next }
    $2 !~ /^[0-9]+$/ || length($2) > 9 || $2 + 0 < 10000 { next }
    $3 != "allow" && $3 != "block" { next }
    { m[$2 + 0] = $3 }
    END { for (u in m) print u, m[u] }
  ' "$DATA/app_rules.tsv" 2>/dev/null | sort -n
  return 0
}
ipblk_app_sig() { # 有效规则签名（sync/apply 判重灌用；空规则也有稳定值）
  ipblk_app_rules_effective | cksum 2>/dev/null | awk '{print $1"-"$2}'
}
ipblk_app_off() { # 拆专用链（总开关关/卸载收敛；rules_off 不拆，见其注释）
  for _ao_f in 4 6; do
    _ao_b=$(ipblk_ipt_bin "$_ao_f")
    command -v "$_ao_b" >/dev/null 2>&1 && ipblk_ipt_drop "$_ao_b" "$(ipblk_app_chain "$_ao_f")" >/dev/null 2>&1
  done
  rm -f "$DATA/.ipblk.appstate" 2>/dev/null
  return 0
}
ipblk_app_sync() { # 专用 uid 链与 app_rules.tsv 对齐；签名没变且跳转在位零重建
  if ! ipblk_master_enabled; then ipblk_app_off; return 0; fi
  _as_eff=$(ipblk_app_rules_effective)
  _as_sig=$(printf '%s\n' "$_as_eff" | cksum 2>/dev/null | awk '{print $1"-"$2}')
  _as_avail=""
  for _as_f in 4 6; do
    command -v "$(ipblk_ipt_bin "$_as_f")" >/dev/null 2>&1 && _as_avail="$_as_avail$_as_f"
  done
  _as_state="$_as_sig|$_as_avail"
  _as_prev=""; [ -f "$DATA/.ipblk.appstate" ] && read -r _as_prev < "$DATA/.ipblk.appstate" 2>/dev/null
  if [ "$_as_state" = "$_as_prev" ]; then
    # r69: 锁忙时不验跳转（每条 -C -w 5 等满），签名没变先放行，
    # 下轮锁空了再验；不写假状态。
    ipblk_ipt_lock_ok || return 0
    # 签名没变只验跳转（被外力清掉就落到下面重建）；无规则时验无残留跳转
    _as_ok=1
    for _as_f in 4 6; do
      _as_b=$(ipblk_ipt_bin "$_as_f"); _as_ch=$(ipblk_app_chain "$_as_f")
      command -v "$_as_b" >/dev/null 2>&1 || continue
      if [ -n "$_as_eff" ]; then
        "$_as_b" -w 5 -t filter -C OUTPUT -j "$_as_ch" >/dev/null 2>&1 || _as_ok=0
      else
        "$_as_b" -w 5 -t filter -C OUTPUT -j "$_as_ch" >/dev/null 2>&1 && _as_ok=0
      fi
    done
    [ "$_as_ok" = "1" ] && return 0
  fi
  # r69: 锁忙不重建、不写 appstate，下轮重试（旧版几十条 -w 5 堵死）
  ipblk_ipt_lock_ok || return 1
  _as_fail=""; _as_hard=""
  _as_na=0; _as_nb=0
  for _as_f in 4 6; do
    _as_b=$(ipblk_ipt_bin "$_as_f"); _as_ch=$(ipblk_app_chain "$_as_f")
    if ! command -v "$_as_b" >/dev/null 2>&1; then
      # 该家族没 iptables：v6 还能靠 nft 入口规则（档位 2+nft 后端），
      # 这里如实记日志但不让整轮失败反复重建另一家族。
      [ -n "$_as_eff" ] && _as_fail="$_as_fail $_as_b缺失"
      continue
    fi
    if [ -z "$_as_eff" ]; then
      ipblk_ipt_drop "$_as_b" "$_as_ch" >/dev/null 2>&1
      continue
    fi
    "$_as_b" -w 5 -t filter -N "$_as_ch" >/dev/null 2>&1
    "$_as_b" -w 5 -t filter -F "$_as_ch" >/dev/null 2>&1
    printf '%s\n' "$_as_eff" > "$DATA/.ipblk.app.$$"
    while read -r _as_uid _as_mode; do
      case "$_as_uid" in ''|*[!0-9]*) continue ;; esac
      if [ "$_as_mode" = "allow" ]; then
        "$_as_b" -w 5 -t filter -A "$_as_ch" -m owner --uid-owner "$_as_uid" -j RETURN >/dev/null 2>&1 || { _as_fail="$_as_fail $_as_b:uid$_as_uid"; _as_hard=1; }
      elif [ "$_as_f" = "6" ]; then
        "$_as_b" -w 5 -t filter -A "$_as_ch" -m owner --uid-owner "$_as_uid" -j REJECT --reject-with icmp6-port-unreachable >/dev/null 2>&1 || { _as_fail="$_as_fail $_as_b:uid$_as_uid"; _as_hard=1; }
      else
        "$_as_b" -w 5 -t filter -A "$_as_ch" -m owner --uid-owner "$_as_uid" -j REJECT --reject-with icmp-port-unreachable >/dev/null 2>&1 || { _as_fail="$_as_fail $_as_b:uid$_as_uid"; _as_hard=1; }
      fi
    done < "$DATA/.ipblk.app.$$"
    rm -f "$DATA/.ipblk.app.$$" 2>/dev/null
    ipblk_ipt_clean_jumps "$_as_b" "$_as_ch"
    "$_as_b" -w 5 -t filter -I OUTPUT 1 -j "$_as_ch" >/dev/null 2>&1 || { _as_fail="$_as_fail $_as_b:jump"; _as_hard=1; }
    _as_live=$("$_as_b" -w 5 -t filter -S "$_as_ch" 2>/dev/null | grep -c "^-A $_as_ch ")
    _as_want=$(printf '%s\n' "$_as_eff" | grep -c .)
    [ "$_as_live" = "$_as_want" ] || { _as_fail="$_as_fail $_as_b:$_as_live/$_as_want"; _as_hard=1; }
  done
  _as_na=$(printf '%s\n' "$_as_eff" | grep -c ' allow$'); _as_nb=$(printf '%s\n' "$_as_eff" | grep -c ' block$')
  case "$_as_na" in ''|*[!0-9]*) _as_na=0 ;; esac
  case "$_as_nb" in ''|*[!0-9]*) _as_nb=0 ;; esac
  # r61: 硬失败不记成功。旧逻辑无条件写 appstate：部分 uid
  # 规则没装上也记成功，下轮签名相同+跳转在位直接 return 0，
  # 缺失规则永不重试（block 的应用照样联网/allow 的照样被拦）。
  # 硬失败删 appstate 并返回非零，下轮 tick/apply 重建。
  # iptables 二进制缺失是软失败：avail 已进 state 签名，
  # 二进制出现后签名变化自然重建，不因此每轮重建另一家族。
  if [ -n "$_as_hard" ]; then
    rm -f "$DATA/.ipblk.appstate" 2>/dev/null
  else
    printf '%s\n' "$_as_state" > "$DATA/.ipblk.appstate" 2>/dev/null
  fi
  if [ "${_as_prev%%|*}" != "$_as_sig" ]; then
    ipblk_log "按应用 uid 链已对齐 allow=$_as_na block=$_as_nb${_as_fail:+ 失败:$_as_fail}"
    # 443/DoQ 守护链里也有 allow RETURN/block DROP，规则变了且守护链
    # 在位时强制重建一次（不在位时下次装链自然读新规则，不白拆装）。
    if [ "$(ipblk_quicguard_get guard)" = "1" ] || [ "$(ipblk_quicguard_get doq)" = "1" ]; then
      ipblk_quic_guard >/dev/null 2>&1
    fi
  elif [ -n "$_as_fail" ]; then
    ipblk_log "按应用 uid 链重建仍有失败:$_as_fail（下轮重试）"
  fi
  [ -z "$_as_hard" ]
}

# fix54r25: 内置静态 ipset（bin/ipset-<arch>，customize 复制为 $MODDIR/ipset）。
# 系统没 ipset 命令的手机也能走 ipset 后端（hash:net 集合匹配，与 BoxProxy
# 的 eBPF 不冲突）；内核不支持 ipset/-m set 时探测如实失败、降级 iptables。
# 解析顺序：模块内置 > 系统命令。裸 ipset 调用统一走下面这个函数。
ipblk_ipset_bin() {
  if [ -n "${MODDIR:-}" ] && [ -x "$MODDIR/ipset" ]; then echo "$MODDIR/ipset"; return 0; fi
  if [ -n "${MODDIR:-}" ]; then
    case "$(uname -m 2>/dev/null)" in
      aarch64|arm64) [ -x "$MODDIR/bin/ipset-arm64" ] && { echo "$MODDIR/bin/ipset-arm64"; return 0; } ;;
      x86_64|amd64) [ -x "$MODDIR/bin/ipset-amd64" ] && { echo "$MODDIR/bin/ipset-amd64"; return 0; } ;;
    esac
  fi
  for _ib in /system/bin/ipset /system/xbin/ipset /usr/sbin/ipset /sbin/ipset /usr/bin/ipset; do
    [ -x "$_ib" ] && { echo "$_ib"; return 0; }
  done
  echo missing
}
ipset() {
  _ipset_bin=$(ipblk_ipset_bin)
  [ "$_ipset_bin" != "missing" ] || return 127
  "$_ipset_bin" "$@"
}

[ -n "${_CR:-}" ] || _CR=$(printf '\r')

# fix54r2: 链名校验——只许 [A-Za-z0-9_]{1,28}（iptables 链名上限 28），
# config 里写坏/被注入的值回默认链名，拼进 restore/iptables 参数前先过这一关。
ipblk_valid_chain() { # $1=候选 $2=默认
  case "$1" in ''|*[!A-Za-z0-9_]*) echo "$2"; return 0 ;; esac
  [ "${#1}" -le 28 ] && echo "$1" || echo "$2"
}
# fix54r2: 上游/探针 IP 严格校验，防选项注入（-x 开头）与畸形地址进 iptables/ip 参数
ipblk_valid_ip() { # $1=IP → 0 合法
  case "$1" in
    *:*)
      case "$1" in *[!0-9a-fA-F:.]*|*:::*|.*|*:.*) return 1 ;; esac
      # 每组 1-4 位 hex，:: 至多一处，组数 <=8（粗校验，精确校验在 gather 的 awk 里）
      printf '%s' "$1" | awk -F: '{ if (NF > 9) exit 1; for (i=1;i<=NF;i++) { if ($i ~ /\./) { if (i != NF) exit 1; m=split($i,a,"."); if (m != 4) exit 1; for (j=1;j<=4;j++) if (a[j] == "" || length(a[j]) > 3 || a[j]+0 > 255) exit 1 } else if ($i != "" && (length($i) > 4 || $i ~ /[^0-9a-fA-F]/)) exit 1 } exit 0 }'
      return $? ;;
    *)
      case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
      printf '%s' "$1" | awk -F. 'NF==4{ for(i=1;i<=4;i++){ if($i==""||length($i)>3||$i+0>255) exit 1 } exit 0 } {exit 1}'
      return $? ;;
  esac
}
# fix54r2: pid 归属校验——pid 复用时 cmdline 对不上就不认（杀/判活前都过这一关）
ipblk_pid_is_worker() { # $1=pid
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$1" 2>/dev/null || return 1
  if [ -r "/proc/$1/cmdline" ]; then
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -qE 'iprev-worker|adblock\.sh|nora-ipblock' && return 0
    return 1
  fi
  return 0
}
# fix54r2: 停 refresh worker（off/rules_off 用）：只杀 cmdline 对得上的 pid，
# 不杀自己；杀完清 pidfile 与 refresh 锁。
ipblk_stop_worker() {
  _sw_pid=$(cat "$DATA/ipblk.refresh.pid" 2>/dev/null)
  case "$_sw_pid" in ''|*[!0-9]*) _sw_pid="" ;; esac
  if [ -n "$_sw_pid" ] && [ "$_sw_pid" != "$$" ] && ipblk_pid_is_worker "$_sw_pid"; then
    kill -TERM "$_sw_pid" 2>/dev/null
    _sw_i=0
    while [ "$_sw_i" -lt 5 ] && kill -0 "$_sw_pid" 2>/dev/null; do sleep 1; _sw_i=$((_sw_i + 1)); done
    kill -0 "$_sw_pid" 2>/dev/null && kill -9 "$_sw_pid" 2>/dev/null
    ipblk_log "fix54r2: 已停 refresh worker pid=$_sw_pid"
  fi
  # 自己就是 worker 时不清自己的 pidfile/锁（trap 收尾会清），免得误报已停
  if [ "$_sw_pid" != "$$" ]; then
    rm -f "$DATA/ipblk.refresh.pid" 2>/dev/null
    rm -rf "$DATA/ipblk.refresh.lock" 2>/dev/null
  fi
  return 0
}

# 就整条剔除、失败域名只跳过并计数；结果写成 data/ipblock.list。脚本再按
# ipset 集合 > nftables 命名集合 > iptables/ip6tables 逐条链 的顺序灌进内核，挂在
# OUTPUT 上先丢「可安全丢弃」的目标 IP（root 的包最先 RETURN，免得拦掉模块自己的解析）。
ipblk_log() {
  [ -d "$DATA" ] || return 0
  printf '%s %s\n' "$(nora_now)" "$1" >> "$DATA/ipblk.log" 2>/dev/null
  # fix55: 大小门代替每条日志 wc -l 全文件（200 行约 32KB，超了才 tail）
  _ln=$(stat -c %s "$DATA/ipblk.log" 2>/dev/null)
  case "$_ln" in ''|*[!0-9]*) ;; *)
    if [ "$_ln" -gt 32768 ]; then
      tail -n 200 "$DATA/ipblk.log" > "$DATA/ipblk.log.tmp" 2>/dev/null \
        && mv -f "$DATA/ipblk.log.tmp" "$DATA/ipblk.log" 2>/dev/null
    fi
    ;;
  esac
  return 0
}
# 建表器位置：customize.sh 会把它复制成 $MODDIR/nora-ipblock（包内本来在 bin/ 下按 ABI 分包）。
# 1.4.2-fix54：被 source 时 TZ 可能为空，date 会走 UTC（真机 15:43 显示 07:43）
if [ -z "$TZ" ]; then
  TZ=$(getprop persist.sys.timezone 2>/dev/null)
  [ -n "$TZ" ] || TZ=Asia/Shanghai
fi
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
ipblk_bin() {
  [ -x "$MODDIR/nora-ipblock" ] && { echo "$MODDIR/nora-ipblock"; return 0; }
  for _c in "$MODDIR/bin/nora-ipblock-arm64" "$MODDIR/bin/nora-ipblock-amd64"; do
    [ -x "$_c" ] && { echo "$_c"; return 0; }
  done
  echo missing
}
# 跑一次建表器：$1=--refresh|--restore|--flush|--status。输出原样透出（面板/日志用）。
ipblk_builder() {
  _bin=$(ipblk_bin)
  [ "$_bin" != "missing" ] || { echo "error: nora-ipblock missing"; return 1; }
  IPBLOCK_BUDGET_S=$(cfg_get_or IPBLOCK_BUDGET_S 20); IPBLOCK_CONCURRENCY=$(cfg_get_or IPBLOCK_CONCURRENCY 16)
  # fix54r2: 并发数钳 1..128、预算钳 5..3600，config 写坏不把设备打爆
  case "$IPBLOCK_CONCURRENCY" in ''|*[!0-9]*) IPBLOCK_CONCURRENCY=16 ;; esac
  [ "$IPBLOCK_CONCURRENCY" -lt 1 ] && IPBLOCK_CONCURRENCY=1
  [ "$IPBLOCK_CONCURRENCY" -gt 128 ] && IPBLOCK_CONCURRENCY=128
  case "$IPBLOCK_BUDGET_S" in ''|*[!0-9]*) IPBLOCK_BUDGET_S=20 ;; esac
  [ "$IPBLOCK_BUDGET_S" -lt 5 ] && IPBLOCK_BUDGET_S=5
  [ "$IPBLOCK_BUDGET_S" -gt 3600 ] && IPBLOCK_BUDGET_S=3600
  export IPBLOCK_BUDGET_S IPBLOCK_CONCURRENCY
  # fix54r2: builder 外层 timeout（预算+30s），建表器卡死不拖死调用方
  if command -v timeout >/dev/null 2>&1; then
    _out=$(timeout $((IPBLOCK_BUDGET_S + 30)) "$_bin" -data "$DATA" "$1" 2>&1); _rc=$?
  else
    _out=$("$_bin" -data "$DATA" "$1" 2>&1); _rc=$?
  fi
  ipblk_log "builder $1 rc=$_rc ${_out}"
  printf '%s\n' "$_out"
  return $_rc
}
ipblk_list_ready() { [ -f "$(ipblk_list)" ] && return 0; return 1; }
ipblk_build_field() { # $1=state 文件 $2=键
  # fix54r2: 值清洗 CR，state 文件写坏不把换行带进 status 输出
  grep -m1 "^$2=" "$1" 2>/dev/null | cut -d= -f2- | tr -d '\r'
}
# 档位（IPBLK_MODE：0 关闭 / 1 拒绝（默认）/ 2 解析Initial+IP拦截）是单一事实来源。
# fix54r2: ipblk 侧不再派生改写 QUIC_MODE（旧逻辑 0/2 档写 QUIC_MODE=0 与
# adblock.sh 的同步方向打架）；QUIC_MODE 派生值由 adblock.sh set IPBLK_MODE 时
# 同步写（0→0，1→1，2→2）。这里只写 IPBLK_MODE 本身。
# fix54r2: 默认值与 config 对齐为 1，config 缺键/写坏都回 1。
ipblk_mode() { _m=$(cfg_get_or IPBLK_MODE 1); case "$_m" in 0|1|2) echo "$_m" ;; *) echo 1 ;; esac; }
ipblk_mode_set() {
  _im="$1"
  case "$_im" in 0|1|2) ;; *) _im=1 ;; esac
  # fix54r2: 与 adblock.sh set 同口径同步四键（IPBLK_MODE 事实来源，
  # QUIC_MODE/QUIC_FILTER/IPBLOCK_ENABLE 派生），不再删 QUIC_FILTER 行
  # 造成派生键缺失、守护与面板读到不同档位。
  cfg_set IPBLK_MODE "$_im" >/dev/null 2>&1
  cfg_set QUIC_MODE "$_im" >/dev/null 2>&1
  case "$_im" in
    0) cfg_set QUIC_FILTER 0 >/dev/null 2>&1; cfg_set IPBLOCK_ENABLE 0 >/dev/null 2>&1 ;;
    1) cfg_set QUIC_FILTER 1 >/dev/null 2>&1; cfg_set IPBLOCK_ENABLE 0 >/dev/null 2>&1 ;;
    2) cfg_set QUIC_FILTER 1 >/dev/null 2>&1; cfg_set IPBLOCK_ENABLE 1 >/dev/null 2>&1 ;;
  esac
  return 0
}
# 距上一次真刷新是否已经超过 IPBLOCK_INTERVAL_H 小时（没跑过就认为该跑）。
# fix55-taskB: 默认间隔 6h->2h；且名单（拦截/放行/safety/allow通配）
# 比上轮刷新新时立即到期——云端更新后新域名不用等满间隔才进 IP
# 基数。刷新本身有 worker 锁防双起、预算/并发钳制不变，不刷爆。
ipblk_due() {
  # fix54r35: 清单为空或上轮 restore=no_cache（缓存被清/新装）立即到期，
  # 不等间隔——restore 会刷新 last_epoch，旧逻辑据此判未到期，清单
  # 空着等满 2 小时（真机 note=no_cache、内核生效 4 条）。
  [ "$(ipblk_list_total)" -le 0 ] && return 0
  [ "$(ipblk_build_field "$DATA/ipblock.state" note)" = "no_cache" ] && return 0
  _iv=$(cfg_get_or IPBLOCK_INTERVAL_H 2); case "$_iv" in ''|*[!0-9]*) _iv=2 ;; esac
  [ "$_iv" -lt 1 ] && _iv=1
  _le=$(ipblk_build_field "$DATA/ipblock.state" last_epoch)
  case "$_le" in ''|*[!0-9]*) return 0 ;; esac
  for _df in "$LISTDIR/blocklist.txt" "$DATA/user_blocklist.txt" \
             "$LISTDIR/whitelist.txt" "$DATA/user_whitelist.txt" \
             "$DATA/safety_whitelist.txt" "$DATA/app_allow_domains.txt" "$LISTDIR/allow_wildcard.txt"; do
    _dm=$(stat -c %Y "$_df" 2>/dev/null); case "$_dm" in ''|*[!0-9]*) continue ;; esac
    [ "$_dm" -gt "$_le" ] && return 0
  done
  _now=$(date +%s 2>/dev/null); case "$_now" in ''|*[!0-9]*) return 0 ;; esac
  [ $((_now - _le)) -ge $((_iv * 3600)) ] && return 0
  return 1
}
# 起模块 / 换档位时收敛一次：清单不在就先用缓存恢复（没有缓存才真跑一轮），再对齐内核。
ipblk_apply_mark() { # $1=state_class $2=note：apply 状态机落盘（off/applying/error 可见，不装死）
  { echo "updated=$(nora_now)"; echo "backend=$(ipblk_backend_cached)"
    echo "applied4=0"; echo "applied6=0"; echo "applied_total=0"
    echo "apply_ok=0"; echo "state_class=$1"
    echo "state_text=$2"; echo "apply_note=$2"
  } > "$(ipblk_apply_file).tmp.$$" 2>/dev/null && mv -f "$(ipblk_apply_file).tmp.$$" "$(ipblk_apply_file)" 2>/dev/null
  return 0
}
# fix55: 关状态收敛只做一次。旧版每分钟 tick 的 ensure 在档位<2 时
# 都跑一遍 rules_off（停 worker、ebpf-detach spawn、逐链 -S OUTPUT
# 全表扫删跳转），随后 tick 尾 guard 再把 443/DoQ 链重建——每分钟
# 一轮拆装+全表扫。apply 已是 off 墓碑且戳里记的档位没变就跳过；
# 档位切换走 converge/ipblk_off（会更新戳），开机时 apply 不是
# off 墓碑也会真清一次，残留不会因为跳过而常驻。
ipblk_ensure_off_once() { # $1=戳值（档位或 off）
  _eo_stamp="$DATA/.ipblk.offstamp"
  _eo_prev=""; _eo_at=0
  [ -f "$_eo_stamp" ] && read -r _eo_prev _eo_at < "$_eo_stamp" 2>/dev/null
  case "$_eo_at" in ''|*[!0-9]*) _eo_at=0 ;; esac
  _eo_now=$(date '+%s' 2>/dev/null); case "$_eo_now" in ''|*[!0-9]*) _eo_now=0 ;; esac
  _eo_cls=$(ipblk_apply_field state_class)
  # 戳 1 小时内有效：残留链被外力装回时最迟 1 小时被清（guard 链
  # 随后由 tick 尾 fast 重建，空窗秒级）
  if [ "$_eo_prev" = "$1" ] && [ "$_eo_cls" = "off" ] && [ "$_eo_now" -gt 0 ] \
     && [ $((_eo_now - _eo_at)) -ge 0 ] && [ $((_eo_now - _eo_at)) -lt 3600 ]; then return 0; fi
  # r69: 锁忙不收敛不写戳（写了戳 1 小时内不再清，残留链常驻）
  ipblk_ipt_lock_ok || return 0
  ipblk_rules_off >/dev/null 2>&1
  ipblk_ipt_off_all >/dev/null 2>&1
  printf '%s %s\n' "$1" "$_eo_now" > "$_eo_stamp" 2>/dev/null
  return 0
}
ipblk_ensure() {
  if ! ipblk_master_enabled; then
    # r37: 关总开关只收敛清理，绝不灌链/刷新（防关后复活）
    ipblk_app_off
    ipblk_ensure_off_once off
    if [ "$(ipblk_quicguard_get guard)" != "0" ] || [ "$(ipblk_quicguard_get doq)" != "0" ]; then
      ipblk_quicguard_put 0 "总开关关：IP 层与 443 守护链已清" 0 0
    fi
    return 0
  fi
  # r60: 按应用 uid 链独立于 IP 档位，ensure 每轮先对齐（签名没变只
  # 验跳转）；档位 0/1 时 IP 名单层照旧收敛关，app 规则不跟着关。
  ipblk_app_sync >/dev/null 2>&1
  if [ "$(ipblk_enabled)" != "1" ]; then
    ipblk_ensure_off_once "$(ipblk_mode)"
    return 0
  fi
  # fix54r10: safety/用户放行名单比清单新（升级补了快手 CDN 豁免）
  # 时先 restore 从缓存重建清单——buildList 会剔除被 safety 覆盖
  # 域名的旧缓存 IP，否则旧清单里的 CDN IP 继续被 IP 层丢。
  if ipblk_list_ready; then
    for _ie_w in "$DATA/safety_whitelist.txt" "$DATA/user_whitelist.txt" "$DATA/app_allow_domains.txt" "$LISTDIR/whitelist.txt"; do
      if [ -f "$_ie_w" ] && [ "$_ie_w" -nt "$(ipblk_list)" ]; then
        ipblk_builder --restore >/dev/null 2>&1
        break
      fi
    done
  fi
  if ! ipblk_list_ready; then
    ipblk_builder --restore >/dev/null 2>&1
  fi
  # fix54r35: 清单文件在但为空（no_cache/负缓存种满）同样要真解析；
  # 后台 worker 跑（ipblk_refresh 自带锁防双起），ensure/tick/面板不卡。
  if [ "$(ipblk_list_total)" -le 0 ] && [ "$(ipblk_domain_base)" -gt 0 ]; then
    ipblk_refresh >/dev/null 2>&1
  fi
  ipblk_net_filter >/dev/null 2>&1
  # fix54r15: 灌装前写 applying、灌完核对 applied；失败写 error 带原因，
  # 不再停在 off 墓碑装死（真机重启 3 分钟 apply 仍 off 且无任何日志）。
  _ie_cls=$(grep -m1 '^state_class=' "$(ipblk_apply_file)" 2>/dev/null | cut -d= -f2-)
  [ "$_ie_cls" = "off" ] && ipblk_apply_mark applying "IP 层灌装中（applying）"
  ipblk_sync
  _ie_rc=$?
  _ie_tot=$(grep -m1 '^applied_total=' "$(ipblk_apply_file)" 2>/dev/null | cut -d= -f2-)
  case "$_ie_tot" in ''|*[!0-9]*) _ie_tot=0 ;; esac
  if [ "$_ie_rc" != "0" ] || [ "$_ie_tot" -le 0 ]; then
    ipblk_log "ensure 灌装未完成 rc=$_ie_rc applied=$_ie_tot backend=$(ipblk_backend_cached)"
    _ie_cls=$(grep -m1 '^state_class=' "$(ipblk_apply_file)" 2>/dev/null | cut -d= -f2-)
    _ie_err=$(grep -m1 '^apply_error=' "$(ipblk_apply_file)" 2>/dev/null | cut -d= -f2-)
    # fix54r24: apply 已带具体失败原因时不覆盖成笼统 rc=1（原因会被抹掉）
    if [ -n "$_ie_err" ]; then ipblk_log "ensure 灌装失败原因：$_ie_err"
    else case "$_ie_cls" in applying|off|error|"") ipblk_apply_mark error "IP 层灌装失败 rc=$_ie_rc applied=$_ie_tot（下轮 tick 自动重试）" ;; esac; fi
    return 1
  fi
  # fix55: 健康 ensure 不记日志（每分钟一条灌装完成纯刷屏+写盘；
  # 失败/状态变化上面已记，applied 以 ipblk.apply 为准）
  return 0
}
# service.sh 每分钟调一次：先收敛，再按间隔（或面板的「立即刷新」标记）跑一轮解析。
ipblk_tick() {
  # r37: ENABLED 门 + quic_guard 提到 tick 开头（守护刚死时 443
  # 回落不等 ensure/刷新跑完；fast 路径状态没变只验跳转，不全表扫）。
  if ! ipblk_master_enabled; then
    ipblk_app_off
    ipblk_quic_guard fast >/dev/null 2>&1
    return 0
  fi
  ipblk_quic_guard fast >/dev/null 2>&1
  ipblk_ensure
  [ "$(ipblk_enabled)" = "1" ] || return 0
  if [ -f "$DATA/ipblk.refresh" ] || ipblk_due; then
    # r37 P1: 只调 ipblk_refresh（worker+锁+预算下限+旁路+neg_seed+
    # sync+empty_guard 全在 worker 里）。旧版 tick 直跑 builder
    # --refresh，绕过 worker 锁与 240s 预算下限（builder 默认预算
    # 20s 量级），与面板刷新并发双跑、预算截断假覆盖。
    if ipblk_refresh >/dev/null 2>&1; then
      rm -f "$DATA/ipblk.refresh" 2>/dev/null
    fi
  fi
  return 0
}

# 上一版（1.4.1-beta24 / beta25）的「解析 Initial」引擎残留：二进制、进程、443 上那条
# NFQUEUE 队列规则、豁免 RETURN 规则、状态文件、配置键。模块不再带引擎，这些东西留着
# 会让 UDP 443 没有消费者（Android 上就是「有网但打不开任何走 QUIC 的 App」）。
# 安装（customize.sh）、开机（service.sh）、卸载（uninstall.sh）三处都会调它，逐条记录。
quic_residue_clean() {
  _qn=$(cfg_get_or QUICD_QUEUE 47)
  case "$_qn" in ''|*[!0-9]*) _qn=47 ;; esac
  _hit=0
  for _f in "$MODDIR/nora-quicd" "$MODDIR/bin/nora-quicd-arm64" "$MODDIR/bin/nora-quicd-amd64"; do
    [ -e "$_f" ] && { rm -f "$_f" 2>/dev/null; ipblk_log "清残留：删除引擎二进制 ${_f#"$MODDIR"/}"; _hit=1; }
  done
  for _p in $(pidof nora-quicd 2>/dev/null); do
    kill -9 "$_p" 2>/dev/null && { ipblk_log "清残留：停掉还在跑的 nora-quicd（pid $_p）"; _hit=1; }
  done
  for _f in "$DATA/quicd.pid" "$DATA/quic.state" "$DATA/quicd.exempt" "$DATA/quicd.log" "$DATA/quic.fallback"; do
    [ -e "$_f" ] && { rm -f "$_f" 2>/dev/null; ipblk_log "清残留：删除引擎状态文件 ${_f##*/}"; _hit=1; }
  done
  for _b in iptables ip6tables; do
    command -v "$_b" >/dev/null 2>&1 || continue
    _n=0
    # fix54r2: 循环删到删不动为止，不限条数
    while "$_b" -w 5 -t filter -D OUTPUT -p udp --dport 443 -j NFQUEUE --queue-num "$_qn" --queue-bypass >/dev/null 2>&1; do
      _n=$((_n + 1))
    done
    # r47: 无 --queue-bypass 的旧残留也要删——那种规则在队列无
    # 消费者时直接丢包（不 fail-open），只删 bypass 版等于没清。
    while "$_b" -w 5 -t filter -D OUTPUT -p udp --dport 443 -j NFQUEUE --queue-num "$_qn" >/dev/null 2>&1; do
      _n=$((_n + 1))
    done
    [ "$_n" -gt 0 ] && { ipblk_log "清残留：删除 $_b 上 443→NFQUEUE(queue $_qn) 规则 $_n 条"; _hit=1; }
    for _m in 16777216 33554432 50331648; do
      _n=0
      # fix54r2: 循环删到删不动为止，不限条数
      while "$_b" -w 5 -t filter -D OUTPUT -p udp --dport 443 -m mark --mark "$_m" -j RETURN >/dev/null 2>&1; do
        _n=$((_n + 1))
      done
      [ "$_n" -gt 0 ] && { ipblk_log "清残留：删除 $_b 上 443 标记 $_m 的豁免 RETURN 规则 $_n 条"; _hit=1; }
    done
  done
  if [ -f "$DATA/config" ] && grep -qE '^(QUICD_QUEUE|QUIC_ENGINE|QUIC_DECRYPT|QUIC_IPREV|QUIC_QUEUE|QUIC_MEMO_TTL_S|IP_TABLE_TTL_MAX|QUIC_FILTER|IPREV_MODE|IPREV_ENABLE|IPREV_BACKEND|IPREV_MAX|IPREV_TCP|IPREV_CHAIN4|IPREV_CHAIN6|IPREV_SET4|IPREV_SET6|IPREV_INTERVAL_H|IPREV_UPSTREAM|IPREV_UPSTREAM2|IPREV_TTL_MIN|IPREV_TTL_MAX|IPREV_BUDGET_S|IPREV_CONCURRENCY|IPREV_ALLOW_MAX|IPBLK_BACKEND|IPBLK_TCP|IPBLK_SET4|IPBLK_SET6|IPBLK_TTL_MIN|IPBLK_TTL_MAX|IPBLK_BUDGET_S|IPBLK_CONCURRENCY|IPBLK_ALLOW_MAX|IPBLK_ENABLE)=' "$DATA/config" 2>/dev/null; then
    _b0=$(wc -l < "$DATA/config" 2>/dev/null | tr -d ' ')
    _tmp="$DATA/config.quicclean.$$"
    awk '/^(QUICD_QUEUE|QUIC_ENGINE|QUIC_DECRYPT|QUIC_IPREV|QUIC_QUEUE|QUIC_MEMO_TTL_S|IP_TABLE_TTL_MAX|QUIC_FILTER|IPREV_MODE|IPREV_ENABLE|IPREV_BACKEND|IPREV_MAX|IPREV_TCP|IPREV_CHAIN4|IPREV_CHAIN6|IPREV_SET4|IPREV_SET6|IPREV_INTERVAL_H|IPREV_UPSTREAM|IPREV_UPSTREAM2|IPREV_TTL_MIN|IPREV_TTL_MAX|IPREV_BUDGET_S|IPREV_CONCURRENCY|IPREV_ALLOW_MAX|IPBLK_BACKEND|IPBLK_TCP|IPBLK_SET4|IPBLK_SET6|IPBLK_TTL_MIN|IPBLK_TTL_MAX|IPBLK_BUDGET_S|IPBLK_CONCURRENCY|IPBLK_ALLOW_MAX|IPBLK_ENABLE)=/{next} {print}' \
      "$DATA/config" > "$_tmp" 2>/dev/null
    if [ -s "$_tmp" ]; then
      mv "$_tmp" "$DATA/config" 2>/dev/null || rm -f "$_tmp"
      _b1=$(wc -l < "$DATA/config" 2>/dev/null | tr -d ' ')
      case "$_b0$_b1" in ''|*[!0-9]*) ;; *)
        [ "$_b1" -lt "$_b0" ] && { ipblk_log "清残留：清掉 config 里的引擎键 $((_b0 - _b1)) 行"; _hit=1; }
        ;;
      esac
    else
      rm -f "$_tmp"
    fi
  fi
  # 旧版（beta24~beta30）残留：这一层用过 ipset 集合、nft 命名集合，也用 iprev.* 记状态。
  # fix54r4: ipset/nft 已是活后端，当前后端是它时不拆（拆了下轮 sync 虽会重灌，
  # 但中间有空窗）；只拆非当前后端的残留。
  [ "$(ipblk_backend_cached)" = "ipset" ] || ipblk_ipset_off >/dev/null 2>&1
  [ "$(ipblk_backend_cached)" = "nft" ] || ipblk_nft_off >/dev/null 2>&1
  _r5=""
  for _rf in "$DATA/iprev.apply" "$DATA/iprev.backend" "$DATA/iprev.scope" "$DATA/iprev.refresh" \
            "$DATA/iprev.fallback" "$DATA/iprev.log" "$DATA/iprev.ipt.batch" "$DATA/iprev.ipt.swap" \
            "$DATA/ipblock.apply" "$DATA/ipblock.backend" "$DATA/ipblock.log" "$DATA/ipblock.fallback"; do
    [ -e "$_rf" ] && { rm -f "$_rf" 2>/dev/null; _r5="$_r5 ${_rf##*/}"; _hit=1; }
  done
  for _rf in "$DATA"/quicd.*; do
    [ -e "$_rf" ] && { rm -f "$_rf" 2>/dev/null; _r5="$_r5 ${_rf##*/}"; _hit=1; }
  done
  [ -n "$_r5" ] && ipblk_log "清残留：删掉旧版状态文件$_r5"
  [ "$_hit" = "1" ] && echo "ok cleaned=1（明细在 data/ipblk.log）" || echo "ok cleaned=0"
}

# ---------- IP 拦截那一层：内核快路径（三种后端） ----------
# 建表器 nora-ipblock 把「只被拦截域名用过、且没有任何放行侧域名用过」的 IP 写成
# data/ipblock.list；这里把它灌进内核并挂到 OUTPUT 上先丢（-I OUTPUT 1，压在这条链
# 自己的跳转最前面；模块里没有 NFQUEUE 规则了，所以 443 上只有这一条快路径）。
# 三种后端按顺序挑：ipset 集合 > nftables 命名集合 > iptables/ip6tables 逐条链
# （内容链每条 -d <IP>/32 -j DROP，v6 用 /128；刷新时先把新链灌满、再换 OUTPUT 上的
# 跳转，所以刷新期间不会出现空窗）。三条都不行时面板如实报不可用并给出逐项诊断结论，
# 不静默失效；此时引擎内表仍然照判，只是少了这层快路径。
ipblk_set4() { echo NORA_AD_IP; }

ipblk_set6() { echo NORA_AD_IP6; }

ipblk_chain4() { echo NORA_QUIC_IP4; }
ipblk_chain6() { echo NORA_QUIC_IP6; }
# fix54r2: 链名限 [A-Za-z0-9_]{1,28}，非法回默认，防 config 注入 restore/iptables 参数
ipblk_ichain4() { ipblk_valid_chain "$(cfg_get_or IPBLK_CHAIN4 NORA_AD_IP)" NORA_AD_IP; }
ipblk_ichain6() { ipblk_valid_chain "$(cfg_get_or IPBLK_CHAIN6 NORA_AD_IP6)" NORA_AD_IP6; }
ipblk_nft_table() { echo nora_quic_ip; }
ipblk_backend_file() { echo "$DATA/ipblk.backend"; }
ipblk_apply_file() { echo "$DATA/ipblk.apply"; }
ipblk_list() { echo "$DATA/ipblock.list"; }
ipblk_max() { # 1.4.2-fix26：默认上限 512 → 8192
  _m=$(cat "$DATA/ipblk.maxovr" 2>/dev/null | head -1); case "$_m" in ''|*[!0-9]*) _m=0 ;; esac
  [ "$_m" -eq 0 ] && _m=$(cfg_get_or IPBLK_MAX 8192)
  case "$_m" in ''|*[!0-9]*) _m=8192 ;; esac
  # fix54r2: 0（不截断）与超大值都钳到硬上限 16384——restore 失败回退逐条 -A 时
  # 数万条会把 apply 拖到分钟级且中途被杀留半套链，硬上限防这个尾巴
  if [ "$_m" -eq 0 ] || [ "$_m" -gt 16384 ]; then _m=16384; fi
  echo "$_m"; }
# 作用范围（fix54r27）：TCP443+UDP443 一起管（原只 UDP443，TCP 广告连接
# 漏过 IP 层、拦截率低）。清单 IP 已剔除 safety/放行域名解析结果，
# 入口链 root + Box fwmark 豁免不变。scope 字符串变更触发 sync 重灌。
ipblk_tcp() { echo 1; }

ipblk_scope() { echo "udp443+tcp443+alt-https+udp-alt-r50"; } # r50: scope 字符串变更触发 sync 重灌，顺带清陈旧端口规则

ipblk_scope_file() { echo "$DATA/ipblk.scope"; }
ipblk_scope_items() { printf 'udp 443\nudp 8443\nudp 2053\nudp 2083\nudp 2087\nudp 2096\ntcp 443\ntcp 8443\ntcp 2053\ntcp 2083\ntcp 2087\ntcp 2096\n'; } # r49: udp alt 与守护 quicPorts 对齐（443/8443/2053/2083/2087/2096），三后端共用此清单；80/853 永不加

# 摘跳转时用全集：作用范围收窄（比如关掉 TCP）时，旧那代链上的 tcp 跳转也要摘干净，
# 否则会留下指向已删链的跳转。
ipblk_scope_all_items() { printf 'udp 443\nudp 8443\nudp 2053\nudp 2083\nudp 2087\nudp 2096\ntcp 443\ntcp 8443\ntcp 2053\ntcp 2083\ntcp 2087\ntcp 2096\ntcp 80\n'; }

# 探测结果缓存进文件（开机期间不会变），IPBLK_REPROBE=1 强制重探。
# 选后端的顺序：ipset 集合 > nftables 命名集合 > iptables/ip6tables 逐条链。
# fix54r2: backend 探测结果落盘缓存。probe 是写操作（真往 OUTPUT 头插跳转），
# status/diag 只读缓存（ipblk_backend_cached），真探测只发生在 apply/sync 路径
# 且缓存缺失或 IPBLK_REPROBE=1 时；探测链被杀残留的清理在 boot/off 路径。
# fix54r5: 缓存带格式版本+模块 versionCode。r3 时代旧缓存（无 probe_ebpf
# 等新字段）让 r4 刷入后永不重探、eBPF 根本没试过。版本不符/缺新字段
# 一律作废为 unknown，apply/sync 路径自动重探；status 只读不探。
IPBLK_BACKEND_CACHE_VER=3
ipblk_module_code() {
  _mc_v=""
  while IFS='=' read -r _mc_k _mc_rest; do
    [ "$_mc_k" = "versionCode" ] && { _mc_v=${_mc_rest%"$_CR"}; break; }
  done < "$MODDIR/module.prop" 2>/dev/null
  printf '%s\n' "$_mc_v"
}
# r69: backend 缓存一趟内建读完（旧版 grep x4 + module_code 三 fork，
# status/quic_guard 每轮都付）
_IPBLK_BACKEND_CACHE=""
ipblk_backend_cache_load() {
  _IPBLK_BACKEND_CACHE=unknown
  _bf="$DATA/ipblk.backend"; [ -f "$_bf" ] || return 0
  _cv=""; _mc=""; _bc=""; _has_ipset=0; _has_nft=0
  while IFS='=' read -r _bk3 _bv3; do
    _bv3=${_bv3%"$_CR"}
    case "$_bk3" in
      cache_ver) _cv=$_bv3 ;;
      module_code) _mc=$_bv3 ;;
      backend) _bc=$_bv3 ;;
      probe_ipset) _has_ipset=1 ;;
      probe_nft) _has_nft=1 ;;
    esac
  done < "$_bf" 2>/dev/null
  [ "$_cv" = "$IPBLK_BACKEND_CACHE_VER" ] || return 0
  [ -n "$_mc" ] && [ "$_mc" = "$(ipblk_module_code)" ] || return 0
  [ "$_has_ipset" = "1" ] && [ "$_has_nft" = "1" ] || return 0
  case "$_bc" in ipset|nft|iptables|none) _IPBLK_BACKEND_CACHE=$_bc ;; esac
  return 0
}
ipblk_backend_cache_valid() { # 0=缓存可用 1=作废（旧格式/版本变更/缺字段）
  ipblk_backend_cache_load
  [ "$_IPBLK_BACKEND_CACHE" != "unknown" ]
}
ipblk_backend_cached() { # 只读：ipset / nft / iptables / none / unknown（没探过或缓存作废）
  ipblk_backend_cache_load
  printf '%s\n' "$_IPBLK_BACKEND_CACHE"
}
ipblk_probe_why() { # $1=ipset|nft|iptables → 缓存里的失败原因（只读）
  grep -m1 "^why_$1=" "$(ipblk_backend_file)" 2>/dev/null | cut -d= -f2- | tr -d '\r'
}
ipblk_backend_cache_put() { # $1=backend $2=probe4 $3=probe6 $4=ipset结果 $5=nft结果 $6=why_ipset $7=why_nft $8=why_iptables
  _bf=$(ipblk_backend_file); _bt="$_bf.tmp.$$"
  {
    echo "cache_ver=$IPBLK_BACKEND_CACHE_VER"
    echo "module_code=$(ipblk_module_code)"
    echo "backend=$1"
    echo "probe4=$2"
    echo "probe6=$3"
    echo "probe_ipset=$4"
    echo "probe_nft=$5"
    echo "probe_iptables=$2"
    printf 'why_ipset=%s\n' "$(printf '%s' "$6" | tr -d '\r\n')"
    printf 'why_nft=%s\n' "$(printf '%s' "$7" | tr -d '\r\n')"
    printf 'why_iptables=%s\n' "$(printf '%s' "$8" | tr -d '\r\n')"
    if [ "$3" = "ok" ]; then echo "ipt6=1"; else echo "ipt6=0"; fi
    echo "probed_at=$(nora_now)"
    echo "probed_epoch=$(date '+%s' 2>/dev/null)"
  } > "$_bt" 2>/dev/null && mv -f "$_bt" "$_bf" 2>/dev/null || rm -f "$_bt" 2>/dev/null
  return 0
}
# fix54r4: 多后端探测恢复——ipset 集合 > nft 命名集合 > iptables 分桶链 > 无后端。
# 有的手机没有 iptables（或内核拒建链），旧逻辑直接 backend=none 档位2失效。
# 探测必须真建真挂试：命令在≠内核支持（Android nf_tables 后端 -m set 会被拒）。
# 只在 apply/sync 路径真探、结果落盘缓存，status/diag 只读缓存（r2 纪律不变）。
# 输出一行 "ok" 或 "fail:<原因>"。
ipblk_probe_ipset() {
  [ "$(ipblk_ipset_bin)" != "missing" ] || { echo "fail:ipset 命令缺失"; return 0; }
  command -v iptables >/dev/null 2>&1 || { echo "fail:有 ipset 但没有 iptables 挂 -m set 规则"; return 0; }
  _ps=NORA_QP_SET; _pc=NORA_QP_SETCH
  ipset destroy "$_ps" >/dev/null 2>&1
  _e=$(ipset create "$_ps" hash:net family inet maxelem 1024 2>&1) || { echo "fail:ipset 建集合被拒（$(printf '%s' "$_e" | head -1)）"; return 0; }
  ipset add "$_ps" 127.0.0.1/32 >/dev/null 2>&1
  iptables -w 5 -t filter -D OUTPUT -p udp --dport 443 -j "$_pc" >/dev/null 2>&1
  iptables -w 5 -t filter -F "$_pc" >/dev/null 2>&1; iptables -w 5 -t filter -X "$_pc" >/dev/null 2>&1
  _ok=0; _why=""
  if iptables -w 5 -t filter -N "$_pc" >/dev/null 2>&1; then
    _e=$(iptables -w 5 -t filter -A "$_pc" -m set --match-set "$_ps" dst -j DROP 2>&1)
    if [ $? -eq 0 ]; then
      if iptables -w 5 -t filter -I OUTPUT 1 -p udp --dport 443 -j "$_pc" >/dev/null 2>&1; then
        iptables -w 5 -t filter -S OUTPUT 2>/dev/null | grep -q -- "-j $_pc\$" && _ok=1
        iptables -w 5 -t filter -D OUTPUT -p udp --dport 443 -j "$_pc" >/dev/null 2>&1
      else _why="OUTPUT 跳转挂不上"; fi
    else _why="-m set 规则被内核拒（$(printf '%s' "$_e" | head -1)）"; fi
  else _why="探测链建不起来"; fi
  iptables -w 5 -t filter -F "$_pc" >/dev/null 2>&1; iptables -w 5 -t filter -X "$_pc" >/dev/null 2>&1
  ipset destroy "$_ps" >/dev/null 2>&1
  [ "$_ok" = "1" ] && echo ok || echo "fail:$_why"
}
ipblk_probe_nft() {
  command -v nft >/dev/null 2>&1 || { echo "fail:nft 命令缺失"; return 0; }
  _pt=nora_qp_probe
  nft delete table inet "$_pt" >/dev/null 2>&1
  _e=$(nft add table inet "$_pt" 2>&1) || { echo "fail:nft 建表被拒（$(printf '%s' "$_e" | head -1)）"; return 0; }
  _ok=0; _why=""
  if nft add set inet "$_pt" qp4 '{ type ipv4_addr; flags interval; }' >/dev/null 2>&1 \
     && nft add element inet "$_pt" qp4 '{ 127.0.0.1 }' >/dev/null 2>&1 \
     && nft add chain inet "$_pt" output '{ type filter hook output priority -10; policy accept; }' >/dev/null 2>&1; then
    _e=$(nft add rule inet "$_pt" output meta skuid 0 accept 2>&1)
    if [ $? -eq 0 ] && nft add rule inet "$_pt" output udp dport 443 ip daddr @qp4 counter drop >/dev/null 2>&1; then
      nft list chain inet "$_pt" output 2>/dev/null | grep -q '@qp4' && _ok=1
      [ "$_ok" = "1" ] || _why="nft 规则挂上但读不回来"
    else _why="nft 规则被拒（$(printf '%s' "$_e" | head -1)）"; fi
  else _why="nft 集合/链建不起来（内核可能没开 nf_tables）"; fi
  nft delete table inet "$_pt" >/dev/null 2>&1
  [ "$_ok" = "1" ] && echo ok || echo "fail:$_why"
}
ipblk_backend() {
  # r37: 关总开关不真探测（探测要往 OUTPUT 插跳转）；只回缓存值。
  if ! ipblk_master_enabled; then ipblk_backend_cached; return 0; fi
  # fix54r25: 后端链 ipset(内置静态) > nft > iptables 分桶 > 无后端（守护
  # QUIC 解析兜底）。eBPF 路径与共存实验已删除，不再与 BoxProxy 抢 tc。
  if [ "${IPBLK_REPROBE:-0}" != "1" ]; then
    _bc=$(ipblk_backend_cached)
    if [ "$_bc" != "unknown" ]; then
      # 非首选路且探测超 7 天就重探（环境可能变了）；ipset 已是首选不折腾。
      if [ "$_bc" != "ipset" ]; then
        _pe=$(grep -m1 '^probed_epoch=' "$(ipblk_backend_file)" 2>/dev/null | cut -d= -f2- | tr -d '\r')
        case "$_pe" in ''|*[!0-9]*) _pe=0 ;; esac
        _now=$(date '+%s' 2>/dev/null); case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
        if [ "$_pe" -gt 0 ] && [ $((_now - _pe)) -lt 604800 ]; then echo "$_bc"; return 0; fi
        [ "$_pe" -gt 0 ] || { echo "$_bc"; return 0; }
      else
        echo "$_bc"; return 0
      fi
    fi
  fi
  _rs=$(ipblk_probe_ipset); _rn=$(ipblk_probe_nft)
  _p4=fail; _p6=fail; _wi=""
  if [ "$(ipblk_probe_ipt)" = "iptables" ]; then _p4=ok; else
    command -v iptables >/dev/null 2>&1 && _wi="能执行 iptables 但建链/挂跳转被内核拒" || _wi="iptables 命令缺失"
  fi
  ipblk_probe_ipt6 >/dev/null 2>&1 && _p6=ok
  _ws=""; case "$_rs" in ok) ;; *) _ws=${_rs#fail:} ;; esac
  _wn=""; case "$_rn" in ok) ;; *) _wn=${_rn#fail:} ;; esac
  _bk=none
  if [ "$_rs" = "ok" ]; then _bk=ipset
  elif [ "$_rn" = "ok" ]; then _bk=nft
  elif [ "$_p4" = "ok" ] || [ "$_p6" = "ok" ]; then _bk=iptables; fi
  ipblk_backend_cache_put "$_bk" "$_p4" "$_p6" "${_rs%%:*}" "${_rn%%:*}" "$_ws" "$_wn" "$_wi"
  echo "$_bk"
}

# fix54r2: 只读缓存版，status/label 用，不建链
ipblk_ipt6_cached() {
  if grep -q "^ipt6=1" "$(ipblk_backend_file)" 2>/dev/null; then echo 1; else echo 0; fi
}
ipblk_ipt6_ok() {
  # fix54r2: 先读缓存；没探过才真探一次并写回缓存（apply 路径用）
  if grep -q "^ipt6=" "$(ipblk_backend_file)" 2>/dev/null; then ipblk_ipt6_cached; return 0; fi
  ipblk_backend >/dev/null 2>&1
  ipblk_ipt6_cached
}

# ipset 探测：不能只看命令在不在。Android 12 起 iptables 常是 nf_tables 后端，
# -m set 会被内核拒掉，装了 ipset 也没用。真建集合、真挂一条规则试一次。


# iptables 逐条链探测：完全不依赖 ipset / nft / -m set，只要能建链、能加一条
# -d … -j DROP、能挂到 OUTPUT 上再拆掉就算可用（Android 原生环境通常只有 iptables）。
ipblk_probe_ipt() {
  command -v iptables >/dev/null 2>&1 || { echo none; return; }
  _p="NORA_QP_IPT4"
  iptables -w 5 -t filter -D OUTPUT -j "$_p" >/dev/null 2>&1
  iptables -w 5 -t filter -F "$_p" >/dev/null 2>&1
  iptables -w 5 -t filter -X "$_p" >/dev/null 2>&1
  iptables -w 5 -t filter -N "$_p" >/dev/null 2>&1 || { echo none; return; }
  _iok=0
  if iptables -w 5 -t filter -A "$_p" -d 127.0.0.1/32 -j DROP >/dev/null 2>&1; then
    if iptables -w 5 -t filter -I OUTPUT 1 -j "$_p" >/dev/null 2>&1; then
      iptables -w 5 -t filter -S OUTPUT 2>/dev/null | awk -v c="-j $_p" '{ if (index($0, c) == length($0) - length(c) + 1) f = 1 } END { exit(f ? 0 : 1) }' && _iok=1
      iptables -w 5 -t filter -D OUTPUT -j "$_p" >/dev/null 2>&1
    fi
  fi
  iptables -w 5 -t filter -F "$_p" >/dev/null 2>&1
  iptables -w 5 -t filter -X "$_p" >/dev/null 2>&1
  [ "$_iok" = "1" ] && echo iptables || echo none
}

ipblk_probe_ipt6() {
  command -v ip6tables >/dev/null 2>&1 || return 1
  _p="NORA_QP_IPT6"
  ip6tables -w 5 -t filter -D OUTPUT -j "$_p" >/dev/null 2>&1
  ip6tables -w 5 -t filter -F "$_p" >/dev/null 2>&1
  ip6tables -w 5 -t filter -X "$_p" >/dev/null 2>&1
  ip6tables -w 5 -t filter -N "$_p" >/dev/null 2>&1 || return 1
  _iok=1
  ip6tables -w 5 -t filter -A "$_p" -d ::1/128 -j DROP >/dev/null 2>&1 || _iok=0
  ip6tables -w 5 -t filter -F "$_p" >/dev/null 2>&1
  ip6tables -w 5 -t filter -X "$_p" >/dev/null 2>&1
  [ "$_iok" = "1" ] && return 0
  return 1
}
# nft 侧：表/集合/链只建一次，规则已存在就不重建——重建会把计数器清零。


# 单独拆「另外两种」后端用的小开关：换后端时必须把上一轮那一层拆掉，否则它会继续
# 丢包（面板却已经报新后端）。注意不要顺手拆当前后端——iptables 那条链要留着给
# 逐条链的原子换跳转用。
ipblk_ipset_off() {
  # fix54r4: ipset 是活后端——拆规则链（v4/v6 入口链+暂存）再 destroy 正式/暂存集合。
  # 先摘链上 -m set 规则，集合被引用时 destroy 会失败。
  # 当前后端是 iptables 分桶链时入口链是活的，不在这里拆（rules_off 的 ipt_off_all 会拆）
  if [ "$(ipblk_backend_cached)" != "iptables" ] && command -v iptables >/dev/null 2>&1; then
    ipblk_ipt_drop iptables "$(ipblk_ichain4)" >/dev/null 2>&1
    ipblk_ipt_drop iptables "$(ipblk_ichain4)_t" >/dev/null 2>&1
  fi
  if [ "$(ipblk_backend_cached)" != "iptables" ] && command -v ip6tables >/dev/null 2>&1; then
    ipblk_ipt_drop ip6tables "$(ipblk_ichain6)" >/dev/null 2>&1
    ipblk_ipt_drop ip6tables "$(ipblk_ichain6)_t" >/dev/null 2>&1
  fi
  [ "$(ipblk_ipset_bin)" != "missing" ] || return 0
  for _sn in NORA_AD_IP NORA_AD_IP6 NORA_AD_IP_t NORA_AD_IP6_t NORA_QP_SET; do
    ipset destroy "$_sn" >/dev/null 2>&1
  done
  return 0
}

ipblk_nft_off() {
  # fix54r4: nft 是活后端——删整表（集合+链一起没），含探测残留表。
  command -v nft >/dev/null 2>&1 || return 0
  nft delete table inet "$(ipblk_nft_table)" >/dev/null 2>&1
  nft delete table inet nora_qp_probe >/dev/null 2>&1
  return 0
}

# fix54r2: 探测链被杀残留清理（probe 中途被杀会留 OUTPUT 跳转+DROP 链）。
# 只在 boot/off 路径调用，status 不做写操作。
ipblk_probe_residue_clean() {
  for _pb in iptables ip6tables; do
    command -v "$_pb" >/dev/null 2>&1 || continue
    for _pc in NORA_QP_IPT4 NORA_QP_IPT6 NORA_QP_SETCH; do
      ipblk_ipt_drop "$_pb" "$_pc"
    done
  done
  return 0
}

ipblk_rules_off() {
  # fix54r4: 三后端全拆（ipset 集合、nft 表、iptables 分桶子链），不管当前用哪个。
  # fix54r2 (P0-5): 关档位/关模块/回落/卸载统一清全部——内容链 base/_t/_n（v4+v6）、
  # NORA_AD_443* 守护链、旧代 NORA_QUIC_IP*、探测残留链、ipset/nft 残留、
  # 旁路 nat/MARK/ip rule/策略路由表，并停 refresh worker。
  # 注意调用顺序：清掉 443 守护链后，tick/boot 必须在收敛之后再跑 ipblk_quic_guard
  # 按档位决定要不要重建（tick_wrap/boot 已按此顺序）。
  # r60: 按应用 uid 专用链不在这里拆——它独立于 IP 档位/后端，换档位、
  # 换后端、清单刷新都不许把用户显式 app 规则拆掉；总开关关走
  # ipblk_app_off，停守护/卸载走 clear_chain_shell/动态枚举。
  ipblk_stop_worker >/dev/null 2>&1
  # fix54r25: eBPF 路径已删除；这里只做旧版残留清理——mark 规则摘掉、
  # 守护 --ebpf-detach 摘掉 r24 以前可能挂着的 tc/cgroup 程序，防升级后
  # 旧 filter 继续与 BoxProxy 冲突。重复执行无害。
  ipblk_mark_cleanup >/dev/null 2>&1
  _eb_bin=${BIN:-$MODDIR/nora-adblockd}
  [ -x "$_eb_bin" ] && "$_eb_bin" --ebpf-detach >/dev/null 2>&1
  ipblk_net_bypass_off >/dev/null 2>&1
  ipblk_ipt_off_all >/dev/null 2>&1
  ipblk_ipset_off
  ipblk_nft_off
  ipblk_probe_residue_clean >/dev/null 2>&1
  for _lc in NORA_QUIC_IP4 NORA_QUIC_IP6 NORA_AD_443 NORA_AD_443_6 NORA_AD_DOQ NORA_AD_DOQ6; do
    if command -v iptables >/dev/null 2>&1; then
      ipblk_ipt_drop iptables "$_lc"
    fi
    if command -v ip6tables >/dev/null 2>&1; then
      ipblk_ipt_drop ip6tables "$_lc"
    fi
  done
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$(ipblk_nft_table)" >/dev/null 2>&1
    nft delete table inet nora_qp_probe >/dev/null 2>&1
  fi
  return 0
}


# ---- 第三种后端：iptables / ip6tables 逐条链 ----
# 内容链（默认 NORA_AD_IP / NORA_AD_IP6）里每条一个 IP：-d <IP>/32 -j DROP（v6 用 /128）。
# 刷新时先建「另一代」链（<链名>_n）并灌满，再用一次 restore 事务把 OUTPUT 上的跳转
# 从旧链换到新链并删掉旧链——换的那一下是原子的，所以不会出现空窗或短暂全放行。
ipblk_ipt_bin() { if [ "$1" = "6" ]; then echo ip6tables; else echo iptables; fi; }
ipblk_ipt_chain() { if [ "$1" = "6" ]; then ipblk_ichain6; else ipblk_ichain4; fi; }

ipblk_ipt_active() { # $1=4|6 → 当前被 OUTPUT 引用的内容链名（没有就输出空行）
  _ia_bin=$(ipblk_ipt_bin "$1"); _ia_ch=$(ipblk_ipt_chain "$1")
  if ! command -v "$_ia_bin" >/dev/null 2>&1; then echo ""; return 0; fi
  for _ia_c in "$_ia_ch" "${_ia_ch}_t" "${_ia_ch}_n"; do
    if "$_ia_bin" -w 5 -t filter -S OUTPUT 2>/dev/null | awk -v c="-j $_ia_c" '{ if (index($0, c) == length($0) - length(c) + 1) f = 1 } END { exit(f ? 0 : 1) }'; then
      echo "$_ia_c"; return 0
    fi
  done
  echo ""
}

ipblk_ipt_total() { # $1=4|6 → 清单里该家族的总条数（未截断）
  _f=$(ipblk_list); [ -f "$_f" ] || { echo 0; return 0; }
  if [ "$1" = "6" ]; then
    _n=$(awk -F'\t' '$1=="6" && $2!=""' "$_f" 2>/dev/null | grep -c .); else
    _n=$(awk -F'\t' '$1=="4" && $2!=""' "$_f" 2>/dev/null | grep -c .); fi
  case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
  echo "$_n"
}

ipblk_ipt_gather() { # $1=4|6 → 该家族聚合后的 CIDR 列表（addr/plen，换行分隔）
  _f=$(ipblk_list); _m=$(ipblk_max)
  [ -f "$_f" ] || return 0
  # fix54r2 (P1-19): 严格 IPv4/IPv6 正则过滤后才许进 restore 文件——拒绝
  # "...."、"1.2.3.4.5"、含空格/分号/任意非 IP 字符的行，缓存被写坏也不注入。
  # fix54r4: 校验后排序去重，再做 CIDR 精确聚合——只合并完全覆盖的相邻
  # /32（v6 /128）兄弟块，覆盖集合与聚合前逐 IP 一致，绝不扩大拦截范围。
  # 上限 IPBLK_MAX 按聚合前 IP 条数截断（与旧口径一致）。
  if [ "$1" = "6" ]; then
    awk -F'\t' -v max="$_m" '
      function valid4(ip,   n,a,i) {
        if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
        n = split(ip, a, "."); if (n != 4) return 0
        for (i = 1; i <= 4; i++) {
          if (length(a[i]) > 3) return 0
          if (length(a[i]) > 1 && substr(a[i], 1, 1) == "0") return 0
          if (a[i] + 0 > 255) return 0
        }
        return 1
      }
      function expand6(ip,   n,a,i,groups,empty,head,tail,out,k,v4) {
        if (ip !~ /^[0-9a-fA-F:.]+$/) return ""
        if (ip ~ /:::/) return ""
        if (ip ~ /^:[^:]/) return ""
        if (ip ~ /[^:]:$/) return ""
        if (gsub(/::/, "::", ip) > 1) return ""
        # v4 尾巴转两组 hex
        if (index(ip, ".") > 0) {
          n = split(ip, a, ":"); v4 = a[n]
          if (!valid4(v4)) return ""
          split(v4, a, ".")
          ip = substr(ip, 1, length(ip) - length(v4)) sprintf("%x:%x", a[1] * 256 + a[2], a[3] * 256 + a[4])
        }
        n = split(ip, a, ":"); groups = 0; empty = 0
        for (i = 1; i <= n; i++) {
          if (a[i] == "") { empty++; continue }
          if (a[i] !~ /^[0-9a-fA-F]+$/ || length(a[i]) > 4) return "" # fix54r11: toybox awk 不支持 {1,4} 区间量词，旧写法真机全拒、v6 gather 恒空
          groups++
        }
        if (empty == 0 && groups != 8) return ""
        if (empty > 0 && groups > 7) return ""
        head = ""; tail = ""; k = 0
        for (i = 1; i <= n; i++) {
          if (a[i] == "") { k = 1; continue }
          if (k == 0) head = head (head == "" ? "" : ":") a[i]
          else tail = tail (tail == "" ? "" : ":") a[i]
        }
        out = head
        for (i = groups; i < 8; i++) out = out (out == "" ? "" : ":") "0"
        if (tail != "") out = out ":" tail
        # 统一小写补零，排序即数值序
        n = split(out, a, ":"); out = ""
        for (i = 1; i <= 8; i++) out = out (i > 1 ? ":" : "") sprintf("%04s", tolower(a[i]))
        gsub(/ /, "0", out)
        return out
      }
      $1 == "6" && $2 != "" {
        e = expand6($2)
        if (e == "" || e == "0000:0000:0000:0000:0000:0000:0000:0000") next
        print e
        if (++cnt >= max) exit
      }' "$_f" 2>/dev/null | sort -u | awk '
      function hexv(h,   v,i,c) { v = 0; for (i = 1; i <= length(h); i++) { c = index("0123456789abcdef", substr(h, i, 1)) - 1; v = v * 16 + c } return v }
      function parse(ip, L,   n,a,i) { n = split(ip, a, ":"); for (i = 1; i <= 8; i++) L[i] = hexv(a[i]) }
      function fmt(L,   o,i) { o = ""; for (i = 1; i <= 8; i++) o = o (i > 1 ? ":" : "") sprintf("%x", L[i]); return o }
      function sibling(x, y, plen,   A,B,idx,bit,i) {
        parse(x, A); parse(y, B)
        idx = int((plen - 1) / 16) + 1
        bit = 1; for (i = 0; i < 15 - ((plen - 1) % 16); i++) bit *= 2
        if (int(A[idx] / bit) % 2 != 0) return 0
        if (int(B[idx] / bit) % 2 != 1) return 0
        for (i = 1; i <= 8; i++) {
          if (i == idx) { if (A[i] + bit != B[i]) return 0 }
          else if (A[i] != B[i]) return 0
        }
        return 1
      }
      { top++; addr[top] = $0; plen[top] = 128
        while (top >= 2 && plen[top] == plen[top - 1] && sibling(addr[top - 1], addr[top], plen[top])) {
          top--; plen[top]--
        }
      }
      END { for (i = 1; i <= top; i++) print addr[i] "/" plen[i] }'
  else
    awk -F'\t' -v max="$_m" '
      function valid4(ip,   n,a,i) {
        if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
        n = split(ip, a, "."); if (n != 4) return 0
        for (i = 1; i <= 4; i++) {
          if (length(a[i]) > 3) return 0
          if (length(a[i]) > 1 && substr(a[i], 1, 1) == "0") return 0
          if (a[i] + 0 > 255) return 0
        }
        return 1
      }
      $1 == "4" && $2 != "" {
        if ($2 == "0.0.0.0" || !valid4($2)) next
        print $2
        if (++cnt >= max) exit
      }' "$_f" 2>/dev/null | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n -u | awk '
      function n2ip(n) { return int(n / 16777216) % 256 "." int(n / 65536) % 256 "." int(n / 256) % 256 "." n % 256 }
      { split($0, a, "."); v = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]
        top++; addr[top] = v; plen[top] = 32
        while (top >= 2 && plen[top] == plen[top - 1]) {
          sz = 1; for (i = 0; i < 32 - plen[top]; i++) sz *= 2
          if (addr[top - 1] + sz != addr[top]) break
          if (addr[top - 1] % (sz * 2) != 0) break
          top--; plen[top]--
        }
      }
      END { for (i = 1; i <= top; i++) print n2ip(addr[i]) "/" plen[i] }'
  fi
}

# —— 内容链灌装 / 计数 / 跳转清理（都只用 iptables 逐条链，不碰 ipset / nftables）——
# fix54r4 分桶子链：入口链（正式 base / 暂存 base_t）只做 uid0 豁免 + 按前缀
# 分发，DROP 规则在子链里。v4：入口 -/4→中层链，-/8→叶链，叶桶 >64 条再按
# /16 拆；v6：入口 -/8→中层，-/16→叶，叶桶 >64 按 /24 拆。每包比较次数从
# 线性扫几千条降到几十以内。子链命名 <P>_<gen><hex>：P=base 截 20 字符，
# gen=a 正式 / t 暂存 / n 旧代，hex 为分桶前缀——统一可枚举，清理不残留，
# 总长 ≤26 不超 iptables 28 字符限。
ipblk_bucket_pat() { # $1=入口链名 → "<P> <gen>"
  case "$1" in
    *_t) _bp_base=${1%_t}; _bp_gen=t ;;
    *_n) _bp_base=${1%_n}; _bp_gen=n ;;
    *) _bp_base=$1; _bp_gen=a ;;
  esac
  printf '%s %s\n' "$(printf '%s' "$_bp_base" | cut -c1-20)" "$_bp_gen"
}
ipblk_ipt_subchains() { # $1=bin $2=入口链名 → 现存子链名（逐行）
  set -- "$1" $(ipblk_bucket_pat "$2")
  "$1" -w 5 -t filter -S 2>/dev/null | awk -v p="$2_$3" '
    $1 == "-N" { c = $2; if (substr(c, 1, length(p)) == p) { rest = substr(c, length(p) + 1); if (rest ~ /^[0-9a-f]+$/) print c } }'
}
ipblk_ipt_count() { # $1=bin $2=入口链 → 入口+全部子链的 DROP 条数
  [ -n "$2" ] || { echo 0; return 0; }
  set -- "$1" "$2" $(ipblk_bucket_pat "$2")
  _ic=$("$1" -w 5 -t filter -S 2>/dev/null | awk -v e="$2" -v p="$3_$4" '
    $1 == "-A" && $NF == "DROP" && $(NF - 1) == "-j" && $0 !~ /--uid-owner/ {
      c = $2
      if (c == e) { n++; next }
      if (substr(c, 1, length(p)) == p && substr(c, length(p) + 1) ~ /^[0-9a-f]+$/) n++
    }
    END { print n + 0 }')
  case "$_ic" in ''|*[!0-9]*) _ic=0 ;; esac
  echo "$_ic"
}
# fix54r5: 内核实况快照（条数+丢包+活动链），3 秒短缓存。面板每次刷新
# 原来要跑 6+ 次 iptables -w 5 -S OUTPUT / -L 全表扫（5853 条规则 + xtables
# 锁等待）是刷新卡顿主因；现在每家族最多 2 次调用、3 秒内零调用。
# 输出 "<entries> <drop_pkts> <active_chain>"。
ipblk_ipt_live() { # $1=4|6
  # fix54r6: 单次 -L 全表同时数条目+丢包+活动链（旧版 -S + -L 两次全表
  # x2 家族=4 次 xtables 锁等待，是 status 1.4-2.1s 主因）；缓存 TTL
  # 3s->10s 与面板 6s 刷新对齐（3s 时每轮刷新都过期等于没缓存）。
  _lv_bin=$(ipblk_ipt_bin "$1"); _lv_ch=$(ipblk_ipt_chain "$1")
  _lv_cf="$DATA/.ipblk.counts.$1"
  _lv_now=$(date '+%s' 2>/dev/null); case "$_lv_now" in ''|*[!0-9]*) _lv_now=0 ;; esac
  if [ -f "$_lv_cf" ]; then
    read -r _lv_at _lv_e _lv_d _lv_act < "$_lv_cf" 2>/dev/null
    case "$_lv_at" in ''|*[!0-9]*) _lv_at=0 ;; esac
    if [ $((_lv_now - _lv_at)) -ge 0 ] && [ $((_lv_now - _lv_at)) -lt 30 ]; then
      echo "${_lv_e:-0} ${_lv_d:-0} ${_lv_act:-}"; return 0
    fi
  fi
  if ! command -v "$_lv_bin" >/dev/null 2>&1; then echo "0 0 "; return 0; fi
  set -- "$_lv_bin" "$_lv_ch" $(ipblk_bucket_pat "$_lv_ch")
  _lv_out=$("$_lv_bin" -w 1 -t filter -L -v -x -n 2>/dev/null | awk -v ch="$_lv_ch" -v p="$3_" '
    $1 == "Chain" { cur = $2; next }
    cur == "OUTPUT" && ($3 == ch || $3 == ch "_t" || $3 == ch "_n") {
      if ($3 == ch) act = ch; else if (act == "") act = $3
      next
    }
    $3 == "DROP" && $0 !~ /owner/ {
      c = cur
      # gen 字母在 p 末尾：正式 a / 暂存 t / 旧代 n 三代子链都数，
      # 但只数与活动代一致的那代，避免双代并存时翻倍
      g = substr(c, length(p) + 1, 1)
      rest = substr(c, length(p) + 2)
      if (c == ch || c == ch "_t" || c == ch "_n") { e++; d += $1 }
      else if (substr(c, 1, length(p)) == p && g ~ /^[atn]$/ && rest ~ /^[0-9a-f]+$/) {
        if (g == "a") { ea++; da += $1 }
        else if (g == "t") { et++; dt += $1 }
        else { en++; dn += $1 }
      }
    }
    END {
      if (act == ch) { e += ea; d += da }
      else if (act == ch "_t") { e += et; d += dt }
      else if (act == ch "_n") { e += en; d += dn }
      else { e = 0; d = 0 }
      printf "%d %d %s", e, d, act
    }')
  set -- $_lv_out
  _lv_e=${1:-0}; _lv_d=${2:-0}; _lv_act=${3:-}
  case "$_lv_e" in ''|*[!0-9]*) _lv_e=0 ;; esac
  case "$_lv_d" in ''|*[!0-9]*) _lv_d=0 ;; esac
  printf '%s %s %s %s\n' "$_lv_now" "$_lv_e" "$_lv_d" "$_lv_act" > "$_lv_cf.tmp.$$" 2>/dev/null \
    && mv -f "$_lv_cf.tmp.$$" "$_lv_cf" 2>/dev/null || rm -f "$_lv_cf.tmp.$$" 2>/dev/null
  echo "$_lv_e $_lv_d $_lv_act"
}
# fix54r5: 内核生效总条数（按后端读实况，不信 apply 文件旧值）
ipblk_live_total() {
  case "$(ipblk_backend_cached)" in
    nft)
      _lt_n=$(nft list sets inet "$(ipblk_nft_table)" 2>/dev/null | grep -c 'element') 
      _lt_a=$(ipblk_apply_field applied_total); case "$_lt_a" in ''|*[!0-9]*) _lt_a=0 ;; esac
      echo "$_lt_a" ;;
    *)
      set -- $(ipblk_ipt_live 4); _lt_e4=${1:-0}
      set -- $(ipblk_ipt_live 6); _lt_e6=${1:-0}
      case "$_lt_e4" in ''|*[!0-9]*) _lt_e4=0 ;; esac
      case "$_lt_e6" in ''|*[!0-9]*) _lt_e6=0 ;; esac
      echo $((_lt_e4 + _lt_e6)) ;;
  esac
}
ipblk_ipt_jump_items() { # $1=bin $2=链 → 从 OUTPUT 反推 "<proto> <dport>" 跳转项
  "$1" -w 5 -t filter -S OUTPUT 2>/dev/null | grep -E -- "-j $2\$" \
    | sed -n 's/.*-p \([a-z0-9]*\) .*--dport \([0-9]*\) .*/\1 \2/p'
  return 0
}
ipblk_ipt_clean_jumps() { # $1=bin $2=链 → 把指向该链的跳转全部删掉（含重复条目）
  # fix54r2: 按 -S OUTPUT 全文逐条找（末两字段恰为 -j <链>），按规则号删，
  # 循环到删不动为止——不限 8 条、不限带 -p/--dport 的形态（裸 -j 跳转也删）。
  # 链名先过校验，防把任意字符串拼进匹配。
  _cj_ch=$(ipblk_valid_chain "$2" "")
  [ -n "$_cj_ch" ] || return 0
  command -v "$1" >/dev/null 2>&1 || return 0
  while :; do
    _cj_num=$("$1" -w 5 -t filter -S OUTPUT 2>/dev/null | awk -v c="$_cj_ch" '
      $1 == "-A" && $2 == "OUTPUT" { n++; if ($(NF-1) == "-j" && $NF == c) { print n; exit } }')
    case "$_cj_num" in ''|*[!0-9]*) break ;; esac
    "$1" -w 5 -t filter -D OUTPUT "$_cj_num" >/dev/null 2>&1 || break
  done
  return 0
}
ipblk_ipt_drop() { # $1=bin $2=入口链 → 删跳转 + 清空并删入口链与全部子链
  ipblk_ipt_clean_jumps "$1" "$2"
  _id_subs=$(ipblk_ipt_subchains "$1" "$2")
  "$1" -w 5 -t filter -F "$2" >/dev/null 2>&1
  for _id_c in $_id_subs; do "$1" -w 5 -t filter -F "$_id_c" >/dev/null 2>&1; done
  for _id_c in $_id_subs; do "$1" -w 5 -t filter -X "$_id_c" >/dev/null 2>&1; done
  "$1" -w 5 -t filter -X "$2" >/dev/null 2>&1
  return 0
}
ipblk_apply_field() { awk -F= -v k="$1" '$1==k{v=substr($0,index($0,"=")+1); gsub(/\r/,"",v); print v; exit}' "$DATA/ipblk.apply" 2>/dev/null; }
ipblk_apply2_field() { awk -F= -v k="$1" '$1==k{v=substr($0,index($0,"=")+1); gsub(/\r/,"",v); print v; exit}' "$DATA/ipblock.state" 2>/dev/null; }
ipblk_list_total() {
  # fix55: 条数缓存——缓存文件比清单新就直接读（tick/due/ensure
  # 每分钟多次调用，旧版每次 grep 全清单）。清单一重写 mtime 变新，
  # 缓存自动失效重算并回填。
  _lt_f=$(ipblk_list); _lt_cf="$DATA/.ipblk.listtotal"
  if [ -f "$_lt_f" ] && [ -f "$_lt_cf" ] && [ "$_lt_cf" -nt "$_lt_f" ]; then
    read -r _lt_t < "$_lt_cf" 2>/dev/null
    case "$_lt_t" in ''|*[!0-9]*) ;; *) echo "$_lt_t"; return 0 ;; esac
  fi
  if [ -f "$_lt_f" ]; then _lt_t=$(grep -c '^[46]' "$_lt_f" 2>/dev/null); else _lt_t=0; fi
  case "$_lt_t" in ''|*[!0-9]*) _lt_t=0 ;; esac
  [ -f "$_lt_f" ] && printf '%s\n' "$_lt_t" > "$_lt_cf.tmp.$$" 2>/dev/null && mv -f "$_lt_cf.tmp.$$" "$_lt_cf" 2>/dev/null
  echo "$_lt_t"
}

# r69: xtables 锁探针。锁被挂死的 netd iptables-restore 占住时
# （diag1734：ip6tables-restore 挂 4 分钟、iptables-restore 挂
# 3 分钟），每条 iptables -w 5 都等满 5 秒：quic_guard fast 验
# 跳转 32 条 -C = 160 秒、app_sync/empty_guard 同理，service
# 看护与 ensure 全堵在里面，守护没人拉、443 链也没装上。
# 先探锁（-w 1，只看是不是 lock 错误，链不存在算锁可用），
# 忙就整轮跳过保留旧状态，下轮 5 秒轮调重试；进程内缓存 3 秒。
_IPT_LOCK_OK=""; _IPT_LOCK_AT=0
ipblk_ipt_lock_ok() {
  _lk_up=0; read -r _lk_up _lk_d < /proc/uptime 2>/dev/null; _lk_up=${_lk_up%%.*}
  case "$_lk_up" in ''|*[!0-9]*) _lk_up=0 ;; esac
  if [ -n "$_IPT_LOCK_OK" ] && [ $((_lk_up - _IPT_LOCK_AT)) -ge 0 ] && [ $((_lk_up - _IPT_LOCK_AT)) -lt 3 ]; then
    [ "$_IPT_LOCK_OK" = "1" ]
    return $?
  fi
  _IPT_LOCK_AT=$_lk_up
  command -v iptables >/dev/null 2>&1 || { _IPT_LOCK_OK=1; return 0; }
  _lk_err=$(iptables -w 1 -t filter -L NORA_AD_443 -n 2>&1 >/dev/null)
  case "$_lk_err" in
    *lock*|*Lock*|*"Resource temporarily unavailable"*)
      _IPT_LOCK_OK=0
      _lk_stamp="$DATA/.ipt_lock_busy.stamp"
      _lk_last=0; [ -f "$_lk_stamp" ] && read -r _lk_last _lk_d < "$_lk_stamp" 2>/dev/null
      case "$_lk_last" in ''|*[!0-9]*) _lk_last=0 ;; esac
      if [ $((_lk_up - _lk_last)) -ge 60 ] || [ $((_lk_up - _lk_last)) -lt 0 ]; then
        printf '%s\n' "$_lk_up" > "$_lk_stamp" 2>/dev/null
        ipblk_log "xtables 锁被占（$_lk_err），本轮跳过 iptables 收敛，下轮重试"
      fi
      return 1 ;;
    *) _IPT_LOCK_OK=1; return 0 ;;
  esac
}
# 面板/诊断用的三态判定：解析未运行 / 解析被代理劫持 / 清单为空 / 运行中
# r69: 不再 spawn 守护 --status（guard 高频路径）；is_running 带
# 节流且 pidfile 丢失时全扫兜底，语义不降级。
ipblk_daemon_up() {
  if command -v is_running >/dev/null 2>&1; then is_running; return $?; fi
  ipblk_daemon_up_fast
}
# r37: 5s 轮调的快速判活——读 pidfile+cmdline，不 spawn 二进制。
ipblk_daemon_up_fast() {
  _du_pid=$(awk 'NR==1{print $1}' "$DATA/daemon.pid" 2>/dev/null)
  case "$_du_pid" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$_du_pid" 2>/dev/null || return 1
  case "$(tr '\0' ' ' < "/proc/$_du_pid/cmdline" 2>/dev/null)" in
    *nora-adblockd*) return 0 ;;
    *) return 1 ;;
  esac
}
ipblk_quicguard_put() { # $1=guard $2=note $3=doq $4=doq_want
  printf 'guard=%s\ndoq=%s\ndoq_want=%s\nnote=%s\nupdated=%s\n' "$1" "${3:-0}" "${4:-0}" "$2" "$(nora_now)" > "$DATA/ipblk.quicguard" 2>/dev/null
}
ipblk_quicguard_get() { awk -F= -v k="$1" '$1==k{v=substr($0,index($0,"=")+1); gsub(/\r/,"",v); print v; exit}' "$DATA/ipblk.quicguard" 2>/dev/null; }
ipblk_quic_guard_chain() { if [ "$1" = "6" ]; then echo NORA_AD_443_6; else echo NORA_AD_443; fi; }
ipblk_doq_chain() { if [ "$1" = "6" ]; then echo NORA_AD_DOQ6; else echo NORA_AD_DOQ; fi; }
# fix55 DoQ 覆盖：DOT_FILTER 开 + 档位 1 时，UDP 853/784（DNS-over-QUIC）
# 由模块自己在内核侧 REJECT——守护档位 1 只拒 QUIC 端口、DOT 只进队列
# 判 TCP 853，DoQ 原来整条漏过。装链前过系统解析器预检（与 dot-precheck
# 同口径）：私人 DNS 是 hostname 模式且解析器在拦截表里（又不在放行表）
# 时不装，防系统解析被自己掐断；opportunistic/off 不受影响（UDP 853
# 被拒只会回落 DoT/53）。预检结果缓存 120 秒，guard 高频轮调不反复
# spawn settings/扫大名单；hostname 模式才扫名单（私人 DNS 自动切换
# 开着时恒为 opportunistic，零扫描）。
ipblk_doq_precheck_ok() {
  _dp_stamp="$DATA/.doq_precheck"
  _dp_now=$(date '+%s' 2>/dev/null); case "$_dp_now" in ''|*[!0-9]*) _dp_now=0 ;; esac
  if [ -f "$_dp_stamp" ]; then
    read -r _dp_at _dp_res _dp_why < "$_dp_stamp" 2>/dev/null
    case "$_dp_at" in ''|*[!0-9]*) _dp_at=0 ;; esac
    if [ "$_dp_now" -gt 0 ] && [ $((_dp_now - _dp_at)) -ge 0 ] && [ $((_dp_now - _dp_at)) -lt 120 ]; then
      _doq_why=$_dp_why
      [ "$_dp_res" = "ok" ] && return 0 || return 1
    fi
  fi
  _dp_res=ok; _doq_why="-"
  if command -v settings >/dev/null 2>&1; then
    _dp_pm=$(settings get global private_dns_mode 2>/dev/null | tr -d ' \r\n')
    if [ "$_dp_pm" = "hostname" ]; then
      _dp_pd=$(settings get global private_dns_specifier 2>/dev/null | tr -d ' \r\n')
      _dp_pd=${_dp_pd%.}
      case "$_dp_pd" in ''|null) : ;;
        *)
          _dp_in() { # $1=域名 $2=文件：精确或子域命中
            [ -f "$2" ] && awk -v d="$1" '
              { sub(/#.*/, ""); gsub(/[ \t\r]/, ""); sub(/^!/, ""); if ($0 == "") next
                if ($0 == d || (length($0) < length(d) && substr(d, length(d)-length($0)) == "."$0)) hit = 1 }
              END { exit(hit ? 0 : 1) }' "$2" 2>/dev/null
          }
          if _dp_in "$_dp_pd" "$DATA/user_whitelist.txt" || _dp_in "$_dp_pd" "$DATA/safety_whitelist.txt"; then
            _doq_why="系统私人 DNS $_dp_pd 在放行表"
          else
            for _dp_f in "$DATA/doh_hosts.txt" "$LISTDIR/blocklist.txt" "$DATA/user_blocklist.txt"; do
              if _dp_in "$_dp_pd" "$_dp_f"; then
                _dp_res=blocked; _doq_why="系统私人 DNS $_dp_pd 在拦截表，DoQ 拒绝不装防断网"
                break
              fi
            done
          fi
          ;;
      esac
    fi
  fi
  [ "$_dp_now" -gt 0 ] && printf '%s %s %s\n' "$_dp_now" "$_dp_res" "$_doq_why" > "$_dp_stamp" 2>/dev/null
  [ "$_dp_res" = "ok" ]
}

# 解析/守护起不来时的档位回落：档位 1（或 2 档回落 1）而守护没在跑时，模块自己在内核侧
# 拒绝 UDP 443，让 App 回 TCP。只用 iptables 逐条链 + REJECT，**不用 NFQUEUE、不碰 ipset/nft**。
ipblk_quic_guard() { # $1=fast: service 5s 轮调/tick 开头用，状态没变不全表扫
  # r69: 锁忙整轮跳过、保留旧状态文件（不假报已收敛），下轮重试
  ipblk_ipt_lock_ok || return 0
  _qg_fast=0; [ "${1:-}" = "fast" ] && _qg_fast=1
  _qg_m=$(ipblk_mode); _qg_run=0
  if [ "$_qg_fast" = "1" ]; then ipblk_daemon_up_fast && _qg_run=1; else ipblk_daemon_up && _qg_run=1; fi
  # fix54r4: 无任何后端时不反复试 iptables 刷日志——明确降级记状态就返回，
  # UDP443 由守护 QUIC 解析（mode2）/拒绝（mode1 守护在跑）兜底。
  if [ "$_qg_m" != "0" ] && ipblk_master_enabled && [ "$(ipblk_backend_cached)" = "none" ]; then
    # r50: 后端变 none 前装上的 guard 链不能留着——只写 guard=0 不拆链，
    # 守护恢复后链仍挂 OUTPUT 第 1 位全拒 UDP，判定永远进不了队列。
    for _qg_f in 4 6; do
      _qg_b=$(ipblk_ipt_bin "$_qg_f")
      if command -v "$_qg_b" >/dev/null 2>&1; then
        ipblk_ipt_drop "$_qg_b" "$(ipblk_quic_guard_chain "$_qg_f")"
        ipblk_ipt_drop "$_qg_b" "$(ipblk_doq_chain "$_qg_f")"
      fi
    done
    ipblk_quicguard_put 0 "无可用内核后端（$(ipblk_backend_all_why)）：IP 层降级，UDP443 由守护 QUIC 解析兜底" 0 0
    return 0
  fi
  _qg_want=0; _qg_note="-"
  case "$_qg_m" in
    0) _qg_want=0; _qg_note="档位 0：不拦 UDP 443" ;;
    1)
      if [ "$_qg_run" = "1" ]; then _qg_want=0; _qg_note="档位 1：守护在跑，UDP 443 由守护拒绝"
      else _qg_want=1; _qg_note="档位 1 而守护没在跑：模块自己在内核侧拒绝 UDP 443，让 App 回 TCP"; fi ;;
    *)
      _qg_ap=$(ipblk_apply_field applied_total); case "$_qg_ap" in ''|*[!0-9]*) _qg_ap=0 ;; esac
      if [ "$_qg_ap" = "0" ]; then
        # fix54r2: applied 文件没回写时数内核活动链（v4+v6），链名为空不数
        for _qg_f2 in 4 6; do
          _qg_act=$(ipblk_ipt_active "$_qg_f2")
          if [ -n "$_qg_act" ]; then
            _qg_c=$(ipblk_ipt_count "$(ipblk_ipt_bin "$_qg_f2")" "$_qg_act")
            case "$_qg_c" in ''|*[!0-9]*) _qg_c=0 ;; esac
            _qg_ap=$((_qg_ap + _qg_c))
          fi
        done
      fi
      # fix54r2 (P1-11): 档位 2 且 IP 层生效（applied>0）时 want=0，不再恒 REJECT
      # 全部 UDP 443（那等于选 IP 拦截=全拒 QUIC）；applied=0 才回落 want=1。
      # 守护在跑时同样 want=0（与档位 1 对齐）：档位 2 的判定在守护
      # NFQUEUE（QueueQUIC），guard 链挂 filter OUTPUT 第 1 位全拒会
      # 抢在队列前把 UDP 443 全 REJECT，applied 灌装窗口（applying/
      # 重启墓碑 applied=0）内 layer_quic_judged 恒 0。IP 层没起来
      # 只降级 IP 拦截，QUIC SNI 判定照常，不全拒。
      if [ "$_qg_run" = "1" ]; then _qg_want=0; _qg_note="档位 2：守护在跑，UDP 443 由守护解析 Initial 判定（IP 层生效 $_qg_ap 条），不全拒"
      elif [ "$_qg_ap" -gt 0 ]; then _qg_want=0; _qg_note="档位 2：IP 层在工作（生效 $_qg_ap 条），不全拒 UDP 443"
      else _qg_want=1; _qg_note="档位 2 但守护未跑且 IP 层没起来：按档位回落，内核侧拒绝 UDP 443 让 App 回 TCP"; fi ;;
  esac
  # r37: 总开关关 = want 恒 0（拆链），任何调用方都装不回来。
  _qg_master=1
  if ! ipblk_master_enabled; then
    _qg_master=0
    _qg_want=0; _qg_note="总开关关：不拦 UDP 443，守护链已清"
  fi
  # fix55: DoQ 独立于 443 guard——守护在跑时 guard=0，但档位 1+DOT 开
  # 时 UDP 853/784 仍要拒（守护不判 DoQ）。档位 2 由守护 QUIC 解析
  # 判定覆盖、档位 0 不拦，都不装 DoQ 链。
  _qg_doq_want=0; _doq_why="-"
  if [ "$_qg_master" = "1" ] && [ "$_qg_m" = "1" ] && [ "$(cfg_get_or DOT_FILTER 0)" = "1" ]; then
    if ipblk_doq_precheck_ok; then
      _qg_doq_want=1
      _qg_note="$_qg_note；DoQ UDP 853/784 已拒绝（DOT 开+档位 1）"
    else
      _qg_note="$_qg_note；$_doq_why"
    fi
  fi
  _qg_prev=$(ipblk_quicguard_get guard)
  _qg_prev_doq=$(ipblk_quicguard_get doq)
  # r50: guard 回落端口与守护 quicPorts 对齐（旧版只拒 443，守护一死
  # alt 端口 QUIC 全漏，档位 1 的拒绝语义只剩一半）。
  _qg_ports="443 8443 2053 2083 2087 2096"
  _qg_doq_ports="853 784"
  if [ "$_qg_fast" = "1" ] && [ "$_qg_want" = "$_qg_prev" ] && [ "$_qg_doq_want" = "$_qg_prev_doq" ]; then
    # 状态没变：只验跳转（want=1 全在 / want=0 全不在，残留就落到
    # 下面真拆），不重建链、不全表扫。443 与 DoQ 两条链同口径。
    _qg_ok=1
    for _qg_spec in "guard $_qg_want $_qg_ports" "doq $_qg_doq_want $_qg_doq_ports"; do
      set -- $_qg_spec; _qg_kind=$1; _qg_w=$2; shift 2
      for _qg_f in 4 6; do
        _qg_b=$(ipblk_ipt_bin "$_qg_f")
        if [ "$_qg_kind" = "doq" ]; then _qg_ch=$(ipblk_doq_chain "$_qg_f"); else _qg_ch=$(ipblk_quic_guard_chain "$_qg_f"); fi
        command -v "$_qg_b" >/dev/null 2>&1 || continue
        for _qg_p in "$@"; do
          if [ "$_qg_w" = "1" ]; then
            "$_qg_b" -w 5 -t filter -C OUTPUT -p udp --dport "$_qg_p" -j "$_qg_ch" >/dev/null 2>&1 || _qg_ok=0
          else
            "$_qg_b" -w 5 -t filter -C OUTPUT -p udp --dport "$_qg_p" -j "$_qg_ch" >/dev/null 2>&1 && _qg_ok=0
          fi
        done
      done
    done
    [ "$_qg_ok" = "1" ] && return 0
  fi
  for _qg_spec in "guard $_qg_want $_qg_ports" "doq $_qg_doq_want $_qg_doq_ports"; do
    set -- $_qg_spec; _qg_kind=$1; _qg_w=$2; shift 2
    for _qg_f in 4 6; do
      _qg_b=$(ipblk_ipt_bin "$_qg_f")
      if [ "$_qg_kind" = "doq" ]; then _qg_ch=$(ipblk_doq_chain "$_qg_f"); else _qg_ch=$(ipblk_quic_guard_chain "$_qg_f"); fi
      command -v "$_qg_b" >/dev/null 2>&1 || continue
      if [ "$_qg_w" = "1" ]; then
        ipblk_ipt_clean_jumps "$_qg_b" "$_qg_ch"
        "$_qg_b" -w 5 -t filter -N "$_qg_ch" >/dev/null 2>&1
        "$_qg_b" -w 5 -t filter -F "$_qg_ch" >/dev/null 2>&1
        # r60: 按应用规则排在端口 REJECT 前——allow 应用的 UDP443/DoQ
        # 不被守护链误拒（RETURN 回 OUTPUT 继续走其余判定），block 应用
        # 直接 DROP。规则变化时 ipblk_app_sync 会强制重建本链。
        ipblk_app_rules_effective | while read -r _qg_uid _qg_mode; do
          case "$_qg_uid" in ''|*[!0-9]*) continue ;; esac
          if [ "$_qg_mode" = "allow" ]; then
            "$_qg_b" -w 5 -t filter -A "$_qg_ch" -m owner --uid-owner "$_qg_uid" -j RETURN >/dev/null 2>&1
          else
            "$_qg_b" -w 5 -t filter -A "$_qg_ch" -m owner --uid-owner "$_qg_uid" -j DROP >/dev/null 2>&1
          fi
        done
        for _qg_p in "$@"; do
          if [ "$_qg_f" = "6" ]; then
            "$_qg_b" -w 5 -t filter -A "$_qg_ch" -p udp --dport "$_qg_p" -j REJECT --reject-with icmp6-port-unreachable >/dev/null 2>&1
          else
            "$_qg_b" -w 5 -t filter -A "$_qg_ch" -p udp --dport "$_qg_p" -j REJECT --reject-with icmp-port-unreachable >/dev/null 2>&1
          fi
          "$_qg_b" -w 5 -t filter -C OUTPUT -p udp --dport "$_qg_p" -j "$_qg_ch" >/dev/null 2>&1 \
            || "$_qg_b" -w 5 -t filter -I OUTPUT 1 -p udp --dport "$_qg_p" -j "$_qg_ch" >/dev/null 2>&1
        done
      else
        ipblk_ipt_drop "$_qg_b" "$_qg_ch"
      fi
    done
  done
  # r69: 装/拆后验跳转再写状态。旧版 iptables 全失败也写 want，
  # 面板显示「已拒绝 UDP443」而内核根本没链（diag1734 OUTPUT 无
  # NORA 跳转、note 却称已拒绝）。验首端口每家族，失败如实写
  # 实际状态，下轮 fast 轮调 want!=prev 自动重试。
  _qg_actual=$_qg_want; _qg_doq_actual=$_qg_doq_want
  for _qg_spec in "guard $_qg_want 443" "doq $_qg_doq_want 853"; do
    set -- $_qg_spec; _qg_kind=$1; _qg_w=$2; _qg_p=$3
    for _qg_f in 4 6; do
      _qg_b=$(ipblk_ipt_bin "$_qg_f")
      if [ "$_qg_kind" = "doq" ]; then _qg_ch=$(ipblk_doq_chain "$_qg_f"); else _qg_ch=$(ipblk_quic_guard_chain "$_qg_f"); fi
      command -v "$_qg_b" >/dev/null 2>&1 || continue
      if [ "$_qg_w" = "1" ]; then
        if ! "$_qg_b" -w 2 -t filter -C OUTPUT -p udp --dport "$_qg_p" -j "$_qg_ch" >/dev/null 2>&1; then
          if [ "$_qg_kind" = "doq" ]; then _qg_doq_actual=0; else _qg_actual=0; fi
          _qg_note="$_qg_note；guard 链装载失败（$_qg_b 跳转不在位，下轮重试）"
        fi
      else
        if "$_qg_b" -w 2 -t filter -C OUTPUT -p udp --dport "$_qg_p" -j "$_qg_ch" >/dev/null 2>&1; then
          if [ "$_qg_kind" = "doq" ]; then _qg_doq_actual=1; else _qg_actual=1; fi
          _qg_note="$_qg_note；guard 链拆除未完成（$_qg_b 跳转残留，下轮重试）"
        fi
      fi
    done
  done
  ipblk_quicguard_put "$_qg_actual" "$_qg_note" "$_qg_doq_actual" "$_qg_doq_want"
  # fix54r4: 只在状态变化时记日志，tick 每分钟调不刷屏
  if [ "$_qg_actual" = "1" ] && [ "$_qg_prev" != "1" ]; then
    ipblk_log "档位回落：内核侧拒绝 UDP 443（$_qg_note）"
  fi
  if [ "$_qg_doq_actual" = "1" ] && [ "$_qg_prev_doq" != "1" ]; then
    ipblk_log "DoQ 覆盖：内核侧拒绝 UDP 853/784（DOT 开+档位 1，系统解析器预检通过）"
  fi
  return 0
}

ipblk_state_class() {
  _ran=$(ipblk_apply2_field last_epoch); case "$_ran" in ''|*[!0-9]*) _ran=0 ;; esac
  if [ "$_ran" -le 0 ]; then echo idle; return 0; fi
  _hi=$(ipblk_net_get net_hijacked); _fk=$(ipblk_net_get net_fake)
  case "$_fk" in ''|*[!0-9]*) _fk=0 ;; esac
  # 1.4.2-fix54：假地址与「出口被劫持」是两回事。以前只要 net_fake>0 就判 hijacked，
  # 于是同页出现 state_class=hijacked、net_hijacked=0、verdict 正常三个互相打架的说法。
  # fix54r6: net_hijacked 是旧探测残留时与 verdict 打架（bypass=on 显示
  # 出口正常却 class=hijacked）；以 net_bypass 为准，fail 才算劫持。
  if [ "$(ipblk_net_get net_bypass)" = "fail" ]; then echo hijacked; return 0; fi
  # 1.4.2-fix54：真机只剩 14 个假地址时也被判成 fake，卡片副标题却是空的。
  # 假地址变成零星残留就不再当作异常状态，只有成片出现（>50）才标 fake。
  if [ "$_fk" -gt 50 ]; then echo fake; return 0; fi
  if [ "$(ipblk_list_total)" -le 0 ]; then echo empty; return 0; fi
  echo running
}

ipblk_state_text() { # 1.4.2-fix54：口径统一——入库/内核/剔除各带标签，不再出现「内核生效 0 条」去和 list4/list6 打架
  _t=$(ipblk_list_total)
  # fix54r5: 内核生效数读实况快照，与卡片 set_entries 同源，不再读
  # apply 文件旧值（曾出现卡片 0 / 文案 5853 打架）。
  # fix54r6: $1 可传已知的生效总数（apply 写状态时传 _a4+_a6），避免
  # 灌装刚完成时读到旧计数缓存只算出一半（真机 5198 显示成 1285）。
  _ap=${1:-}
  case "$_ap" in ''|*[!0-9]*) _ap=$(ipblk_live_total) ;; esac
  case "$_ap" in ''|*[!0-9]*) _ap=0 ;; esac
  _fk=$(ipblk_net_get net_fake); case "$_fk" in ''|*[!0-9]*) _fk=0 ;; esac
  if [ "$_ap" -gt 0 ]; then _aps="内核生效 $_ap 条（聚合后）"; else _aps="内核未生效（0 条）"; fi
  _fks=""
  [ "$_fk" -gt 0 ] && _fks="；已剔除假地址 $_fk 个"
  case "$(ipblk_state_class)" in
    idle) echo "解析未运行：还没查过上游；入库 $_t 条，$_aps" ;;
    hijacked) echo "解析完成：入库 $_t 条，$_aps$_fks" ;;
    empty) echo "清单为空：解析跑过但没有可用条目；$_aps；$(ipblk_build_reason)" ;;
    running) echo "解析正常：入库 $_t 条，$_aps" ;;
  esac
}

# 清单空/解析没跑过时，5 分钟就重试一轮（正常间隔还是 IPBLOCK_INTERVAL_H）
ipblk_empty_retry() {
  _mk="$DATA/ipblk.lastretry"; _now=$(date '+%s' 2>/dev/null); case "$_now" in ''|*[!0-9]*) return 0 ;; esac
  _last=$(cat "$_mk" 2>/dev/null); case "$_last" in ''|*[!0-9]*) _last=0 ;; esac
  if [ $((_now - _last)) -ge 300 ]; then
    echo "$_now" > "$_mk" 2>/dev/null
    ipblk_log "清单空/解析还没跑过：5 分钟重试一轮解析"
    ipblk_refresh
  fi
  return 0
}
ipblk_tick_wrap() {
  # r37: 关总开关 tick 只做 443 链清理收敛，不拿 tick 锁不 ensure。
  if ! ipblk_master_enabled; then ipblk_app_off; ipblk_quic_guard fast >/dev/null 2>&1; return 0; fi
  # fix54r2 (P1-15): tick 锁移 $DATA（不再 /data/local/tmp），owner 写 pid+token，
  # 函数内显式解锁、不设 trap 污染调用方；stale 只回收锁主已死或超龄的锁。
  _tl="$DATA/nora_tick.lock"
  _ttok="$$-$(date +%s 2>/dev/null)"
  if ! mkdir "$_tl" 2>/dev/null; then
    _towner=$(cat "$_tl/owner" 2>/dev/null); _tpid=${_towner%%-*}
    case "$_tpid" in ''|*[!0-9]*) _tpid=0 ;; esac
    _tage=$(( $(date +%s 2>/dev/null || echo 0) - $(stat -c %Y "$_tl" 2>/dev/null || echo 0) ))
    if ! kill -0 "$_tpid" 2>/dev/null || [ "$_tage" -gt 600 ]; then # fix54r15: 锁主已死立刻回收（旧逻辑等满180s，开机tick被杀后3分钟没人灌）
      rm -rf "$_tl" 2>/dev/null
      mkdir "$_tl" 2>/dev/null || return 0
    else
      return 0
    fi
  fi
  printf '%s\n' "$_ttok" > "$_tl/owner" 2>/dev/null
  # fix54r2: 先收敛（rules_off 会清 443 守护链）再 quic_guard 按档位重建，
  # 顺序反了档位 1 守护没跑时刚建的 REJECT 链会被 ensure 清掉。
  ipblk_tick
  _trc=$?
  case "$(ipblk_state_class)" in idle|empty) ipblk_empty_retry ;; esac
  # fix55: tick 尾 guard 走 fast（want 没变只验跳转）；旧版非 fast
  # 每分钟无条件拆链重建 443 链。applied 变化导致 want 翻转时
  # fast 路径 want!=prev 照样真装/真拆，不迟到。
  ipblk_quic_guard fast
  # fix54r2: 只删自己那把锁（token 校验）
  [ "$(cat "$_tl/owner" 2>/dev/null)" = "$_ttok" ] && rm -rf "$_tl" 2>/dev/null
  return $_trc
}
ipblk_boot() { # 开机：清残留 → 兜底对齐 → 按档位守 443 → 立刻跑一轮（清单空/没跑过/过期）
  quic_residue_clean >/dev/null 2>&1
  if ! ipblk_master_enabled; then
    ipblk_app_off
    ipblk_probe_residue_clean >/dev/null 2>&1
    ipblk_rules_off >/dev/null 2>&1
    ipblk_ipt_off_all >/dev/null 2>&1
    ipblk_quicguard_put 0 "总开关关：开机不装 IP 层/443 链"
    return 0
  fi
  # fix54r2: 探测链被杀残留只在 boot/off 路径清，status 不做写操作
  ipblk_probe_residue_clean >/dev/null 2>&1
  ipblk_ensure >/dev/null 2>&1
  # fix54r2: quic_guard 放在 ensure 之后（ensure 的 rules_off 会清 443 链）
  ipblk_quic_guard
  _cls=$(ipblk_state_class)
  if [ "$_cls" = "idle" ] || [ "$_cls" = "empty" ] || ipblk_due; then
    ipblk_log "开机：立刻跑一轮解析（当前 $_cls）"
    ipblk_refresh
  else
    ipblk_log "开机：缓存可用，跳过上游查询（当前 $_cls）"
    ipblk_apply
  fi
  # fix54r2: apply 后 applied 数变了，再对齐一次 443 守护链
  ipblk_quic_guard
  return 0
}
ipblk_ipt_fill() { # $1=bin $2=入口链 $3=家族 $4=CIDR 列表（addr/plen 换行分隔）→ 分桶灌满
  _fi_b=$1; _fi_c=$2; _fi_fm=$3; _fi_ipl=$4
  # fix54r2 (P1-19): 链名进 restore 前再校验一遍，非法直接拒灌
  [ "$(ipblk_valid_chain "$_fi_c" "")" = "$_fi_c" ] || return 1
  set -- $_fi_b $(ipblk_bucket_pat "$_fi_c"); _fi_p=$2; _fi_gen=$3
  _fi_bf="$DATA/ipblk.ipt.fill.$$"
  _fi_subs="$DATA/ipblk.ipt.subs.$$"
  _fi_app="$DATA/ipblk.ipt.app.$$"
  ipblk_app_rules_effective > "$_fi_app" 2>/dev/null
  # fix54r4: awk 生成分桶 restore 文件。入口链 uid0 RETURN 最先，其后本层
  # DROP（聚合出的大网段），最后分发跳转；中层/叶链同理 DROP 在分发之前，
  # 保证大网段不被分发绕过。CIDR 再过一遍严格校验，防调用方直传注入。
  printf '%s\n' "$_fi_ipl" | awk -v entry="$_fi_c" -v P="$_fi_p" -v gen="$_fi_gen" -v fm="$_fi_fm" -v subsfile="$_fi_subs" -v appfile="$_fi_app" '
    BEGIN { while ((getline al < appfile) > 0) { split(al, ap, " "); if (ap[1] ~ /^[0-9]+$/ && (ap[2] == "allow" || ap[2] == "block")) { na++; auid[na] = ap[1]; amode[na] = ap[2] } } close(appfile) }
    function hexv(h,   v,i) { v = 0; for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }
    function addrule(chain, rule) { rules[chain] = rules[chain] rule "\n"; chains[chain] = 1 }
    function dispatch(chain, dst, target, weight,   k) {
      k = chain SUBSEP dst
      if (k in seen) return
      seen[k] = 1; chains[target] = 1
      nd++; dchain[nd] = chain; ddst[nd] = dst; dtgt[nd] = target; dw[nd] = weight
    }
    {
      if (fm == "6") {
        if ($0 !~ /^[0-9a-f:]+\/[0-9]+$/) next
        split($0, pp, "/"); plen = pp[2] + 0
        if (plen < 0 || plen > 128) next
        n = split(pp[1], h, ":"); if (n != 8) next
        h1 = hexv(h[1]); h2 = hexv(h[2])
        cnt++; addr[cnt] = pp[1]; pl[cnt] = plen; b1[cnt] = h1; b2[cnt] = h2
        if (plen >= 16) leafcnt[h1]++
        if (plen >= 24) leaf2cnt[h1 ":" int(h2 / 256)]++
        if (plen >= 32) leaf3cnt[h1 ":" h2]++
        midcnt[int(h1 / 256)]++
      } else {
        if ($0 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) next
        split($0, pp, "/"); plen = pp[2] + 0
        if (plen < 0 || plen > 32) next
        split(pp[1], o, ".")
        if (o[1] > 255 || o[2] > 255 || o[3] > 255 || o[4] > 255) next
        cnt++; addr[cnt] = pp[1]; pl[cnt] = plen; b1[cnt] = o[1] + 0; b2[cnt] = o[2] + 0; b3[cnt] = o[3] + 0
        if (plen >= 8) leafcnt[o[1] + 0]++
        if (plen >= 16) leaf2cnt[(o[1] + 0) ":" (o[2] + 0)]++
        if (plen >= 24) leaf3cnt[(o[1] + 0) ":" (o[2] + 0) ":" (o[3] + 0)]++
        midcnt[int((o[1] + 0) / 16)]++
      }
    }
    END {
      pre = P "_" gen
      for (i = 1; i <= cnt; i++) {
        if (fm == "6") {
          mid = pre sprintf("%02x", int(b1[i] / 256))
          leaf = pre sprintf("%04x", b1[i])
          leaf2 = pre sprintf("%04x%02x", b1[i], int(b2[i] / 256))
          leaf3 = pre sprintf("%04x%04x", b1[i], b2[i])
          if (pl[i] < 8) chain = entry
          else if (pl[i] < 16) chain = mid
          else if (leafcnt[b1[i]] > 64 && leaf2cnt[b1[i] ":" int(b2[i] / 256)] > 32 && pl[i] >= 32) chain = leaf3
          else if (leafcnt[b1[i]] > 64 && leaf2cnt[b1[i] ":" int(b2[i] / 256)] > 32) chain = leaf2
          else if (leafcnt[b1[i]] > 64 && pl[i] >= 24) chain = leaf2
          else if (leafcnt[b1[i]] > 64) chain = mid
          else chain = leaf
          if (chain != entry) dispatch(entry, sprintf("%x00::/8", int(b1[i] / 256)), mid, midcnt[int(b1[i] / 256)])
          if (chain == leaf) dispatch(mid, sprintf("%x::/16", b1[i]), leaf, leafcnt[b1[i]])
          if (chain == leaf2 || chain == leaf3) dispatch(mid, sprintf("%x:%x00::/24", b1[i], int(b2[i] / 256)), leaf2, leaf2cnt[b1[i] ":" int(b2[i] / 256)])
          if (chain == leaf3) dispatch(leaf2, sprintf("%x:%x::/32", b1[i], b2[i]), leaf3, leaf3cnt[b1[i] ":" b2[i]])
        } else {
          mid = pre sprintf("%x", int(b1[i] / 16))
          leaf = pre sprintf("%02x", b1[i])
          leaf2 = pre sprintf("%02x%02x", b1[i], b2[i])
          leaf3 = pre sprintf("%02x%02x%02x", b1[i], b2[i], b3[i])
          if (pl[i] < 4) chain = entry
          else if (pl[i] < 8) chain = mid
          else if (leafcnt[b1[i]] > 64 && leaf2cnt[b1[i] ":" b2[i]] > 32 && pl[i] >= 24) chain = leaf3
          else if (leafcnt[b1[i]] > 64 && leaf2cnt[b1[i] ":" b2[i]] > 32) chain = leaf2
          else if (leafcnt[b1[i]] > 64 && pl[i] >= 16) chain = leaf2
          else if (leafcnt[b1[i]] > 64) chain = mid
          else chain = leaf
          if (chain != entry) dispatch(entry, int(b1[i] / 16) * 16 ".0.0.0/4", mid, midcnt[int(b1[i] / 16)])
          if (chain == leaf) dispatch(mid, b1[i] ".0.0.0/8", leaf, leafcnt[b1[i]])
          if (chain == leaf2 || chain == leaf3) dispatch(mid, b1[i] "." b2[i] ".0.0/16", leaf2, leaf2cnt[b1[i] ":" b2[i]])
          if (chain == leaf3) dispatch(leaf2, b1[i] "." b2[i] "." b3[i] ".0/24", leaf3, leaf3cnt[b1[i] ":" b2[i] ":" b3[i]])
        }
        addrule(chain, "-A " chain " -d " addr[i] "/" pl[i] " -j DROP")
      }
      # 子链名排序（插入排序，几百条量级）
      nc = 0
      for (c in chains) if (c != entry) clist[++nc] = c
      for (i = 2; i <= nc; i++) { t = clist[i]; j = i - 1; while (j >= 1 && clist[j] > t) { clist[j + 1] = clist[j]; j-- } clist[j + 1] = t }
      print "*filter"
      print ":" entry " - [0:0]"
      for (i = 1; i <= nc; i++) { print ":" clist[i] " - [0:0]"; print clist[i] > subsfile }
      print "-F " entry
      for (i = 1; i <= nc; i++) print "-F " clist[i]
      print "-A " entry " -m mark --mark 16777216/16777216 -j RETURN"
      print "-A " entry " -m mark --mark 33554432/33554432 -j RETURN"
      print "-A " entry " -m mark --mark 50331648/50331648 -j RETURN"
      print "-A " entry " -m owner --uid-owner 0 -j RETURN"
      # r60: 按应用 owner 规则在 IP DROP/分发前——allow 放行（其域名
      # IP 在清单里也不拦），block 整应用 DROP（scope 端口内）。
      for (ai = 1; ai <= na; ai++) print "-A " entry " -m owner --uid-owner " auid[ai] " -j " (amode[ai] == "allow" ? "RETURN" : "DROP")
      # 分发规则按桶大小降序，热点桶先匹配，平均扫描再降一截
      for (i = 2; i <= nd; i++) {
        tc = dchain[i]; td = ddst[i]; tt = dtgt[i]; tw = dw[i]; j = i - 1
        while (j >= 1 && dw[j] < tw) { dchain[j+1]=dchain[j]; ddst[j+1]=ddst[j]; dtgt[j+1]=dtgt[j]; dw[j+1]=dw[j]; j-- }
        dchain[j+1]=tc; ddst[j+1]=td; dtgt[j+1]=tt; dw[j+1]=tw
      }
      printf "%s", rules[entry]
      for (i = 1; i <= nd; i++) if (dchain[i] == entry) print "-A " entry " -d " ddst[i] " -j " dtgt[i]
      for (i = 1; i <= nc; i++) {
        printf "%s", rules[clist[i]]
        for (k = 1; k <= nd; k++) if (dchain[k] == clist[i]) print "-A " clist[i] " -d " ddst[k] " -j " dtgt[k]
      }
      print "COMMIT"
    }' > "$_fi_bf" 2>/dev/null
  [ -f "$_fi_subs" ] || : > "$_fi_subs"
  _fi_ok=0
  if [ -s "$_fi_bf" ] && command -v "${_fi_b}-restore" >/dev/null 2>&1; then
    # fix54r5: r4 只跑了 -n 测试模式就置 ok，规则根本没灌进内核（真机
    # 重启后链里 0 条、applied=0）。先 -n 验格式，再真 restore 事务灌装；
    # 任一步失败落到下面逐条执行兜底。
    _fi_err=$("${_fi_b}-restore" -w 5 -n < "$_fi_bf" 2>&1 >/dev/null) && _fi_err=$("${_fi_b}-restore" -w 5 < "$_fi_bf" 2>&1 >/dev/null) && _fi_ok=1
    [ "$_fi_ok" = "1" ] || ipblk_log "${_fi_b}-restore 灌装失败（转逐条兜底）：$(printf '%s' "$_fi_err" | head -1)"
  fi
  if [ "$_fi_ok" != "1" ]; then
    # restore 不可用：按同一份规则文件逐条执行（生成内容已校验，词拆分安全）
    "$_fi_b" -w 5 -t filter -N "$_fi_c" >/dev/null 2>&1
    while read -r _fi_sc; do
      [ -n "$_fi_sc" ] && "$_fi_b" -w 5 -t filter -N "$_fi_sc" >/dev/null 2>&1
    done < "$_fi_subs"
    "$_fi_b" -w 5 -t filter -F "$_fi_c" >/dev/null 2>&1
    while read -r _fi_sc; do
      [ -n "$_fi_sc" ] && "$_fi_b" -w 5 -t filter -F "$_fi_sc" >/dev/null 2>&1
    done < "$_fi_subs"
    while read -r _fi_l; do
      case "$_fi_l" in '-A '*) "$_fi_b" -w 5 -t filter $_fi_l >/dev/null 2>&1 ;; esac
    done < "$_fi_bf"
  fi
  # 清掉本代旧子链里这次没用上的（已无引用，flush 后删，不残留）
  for _fi_old in $(ipblk_ipt_subchains "$_fi_b" "$_fi_c"); do
    grep -qx "$_fi_old" "$_fi_subs" 2>/dev/null && continue
    "$_fi_b" -w 5 -t filter -F "$_fi_old" >/dev/null 2>&1
    "$_fi_b" -w 5 -t filter -X "$_fi_old" >/dev/null 2>&1
  done
  rm -f "$_fi_bf" "$_fi_subs" "$_fi_app" 2>/dev/null
  return 0
}

ipblk_ipt_apply_fam() { # $1=4|6 → "<实际生效条数>|ok" 或 "<条数>|error:…"
  # 事务顺序（每步可回滚；任何瞬间 OUTPUT 上至少有一条跳转指在「有规则」的链上）：
  #   0) 清掉指在暂存链上的残留跳转（避免后面 -D 匹配不上）
  #   1) 新的 IP 灌进暂存链 <正式链>_t（此刻它没被引用，灌它不影响正在生效的规则）
  #   2) 跳转切到暂存链（正式链的旧跳转先留着：两条链内容一样，多挂一条不会误伤）
  #   3) 拆掉指在正式链（以及旧代链）上的旧跳转 → 正式链清空重建并灌满
  #      这一步失败就**回滚**：正式链按旧规则恢复、跳转仍指正式链、暂存链删掉
  #   4) 收尾：OUTPUT 上只留指向正式链的跳转，删掉暂存链与旧代链
  #   5) 自检：OUTPUT 指着的必须是正式链，链里条数要与实际生效条数一致
  _af_fam=$1
  _af_bin=$(ipblk_ipt_bin "$_af_fam"); _af_ch=$(ipblk_ipt_chain "$_af_fam"); _af_st="${_af_ch}_t"
  if ! command -v "$_af_bin" >/dev/null 2>&1; then echo "0|skip:没有 $_af_bin"; return 0; fi
  _af_ips=$(ipblk_ipt_gather "$_af_fam")
  _af_need=0; [ -n "$_af_ips" ] && _af_need=$(printf '%s\n' "$_af_ips" | grep -c .)
  case "$_af_need" in ''|*[!0-9]*) _af_need=0 ;; esac
  _af_old=$(ipblk_ipt_active "$_af_fam")
  _af_jitems=""; _af_oldrules=""
  if [ -n "$_af_old" ]; then
    _af_jitems=$(ipblk_ipt_jump_items "$_af_bin" "$_af_old")
    # fix54r4: 回滚要恢复入口+全部子链规则（分桶后只存入口会丢 DROP）
    set -- $_af_bin $(ipblk_bucket_pat "$_af_old")
    _af_oldrules=$("$_af_bin" -w 5 -t filter -S 2>/dev/null | awk -v e="$_af_old" -v p="$2_$3" '$1=="-A" && ($2==e || (substr($2,1,length(p))==p && substr($2,length(p)+1) ~ /^[0-9a-f]+$/))')
  fi
  # r50: 跳转项只认当前 scope。旧版现成跳转 ∪ scope 把历史 tcp80
  # 跳转永久保留（与 nft 全量重建、ipset scope 清单不一致，80 本说
  # 永不加）；事务里 clean_jumps 会摘掉全部旧跳转，再按 scope 重挂。
  _af_items=$(ipblk_scope_items)
  if [ "$_af_need" = "0" ]; then
    # 这一家族清单里一条都没有：不挂跳转，把这一层收干净（面板按「清单为空」显示，不当正常运行）
    ipblk_ipt_drop "$_af_bin" "$_af_st"
    ipblk_ipt_drop "$_af_bin" "$_af_ch"
    for _af_o in "${_af_ch}_n"; do ipblk_ipt_drop "$_af_bin" "$_af_o"; done
    echo "0|ok"
    return 0
  fi
  ipblk_ipt_clean_jumps "$_af_bin" "$_af_st"
  ipblk_ipt_fill "$_af_bin" "$_af_st" "$_af_fam" "$_af_ips"
  _af_sv=$(ipblk_ipt_count "$_af_bin" "$_af_st")
  case "$_af_sv" in ''|*[!0-9]*) _af_sv=0 ;; esac
  if [ "$_af_sv" -lt "$_af_need" ]; then
    ipblk_ipt_drop "$_af_bin" "$_af_st"
    echo "$(ipblk_ipt_count "$_af_bin" "$_af_old")|error:暂存链只灌进 $_af_sv/$_af_need 条（上一条可用链没动）"
    return 0
  fi
  _af_fail=""
  printf '%s\n' "$_af_items" > "$DATA/ipblk.ipt.items.$$"
  while read -r _af_p _af_d; do
    [ -n "$_af_p" ] && [ -n "$_af_d" ] || continue
    "$_af_bin" -w 5 -t filter -I OUTPUT 1 -p "$_af_p" --dport "$_af_d" -j "$_af_st" >/dev/null 2>&1 \
      || _af_fail="暂存链跳转没挂上"
  done < "$DATA/ipblk.ipt.items.$$"
  rm -f "$DATA/ipblk.ipt.items.$$" 2>/dev/null
  if [ -z "$_af_fail" ] && [ -z "$(ipblk_ipt_jump_items "$_af_bin" "$_af_st")" ]; then _af_fail="暂存链跳转没挂上"; fi
  if [ -n "$_af_fail" ]; then
    ipblk_ipt_drop "$_af_bin" "$_af_st"
    echo "$(ipblk_ipt_count "$_af_bin" "$_af_old")|error:$_af_fail（上一条可用链没动）"
    return 0
  fi
  for _af_o in "$_af_ch" "${_af_ch}_n"; do
    ipblk_ipt_clean_jumps "$_af_bin" "$_af_o"
  done
  ipblk_ipt_fill "$_af_bin" "$_af_ch" "$_af_fam" "$_af_ips"
  _af_cv=$(ipblk_ipt_count "$_af_bin" "$_af_ch")
  case "$_af_cv" in ''|*[!0-9]*) _af_cv=0 ;; esac
  if [ "$_af_cv" -lt "$_af_need" ]; then
    # 回滚到上一条可用链：正式链恢复旧规则，跳转仍指正式链，暂存链删掉
    # fix54r4: 先清正式代全部子链再逐条回放旧规则（链不存在先建）
    for _af_sc in $(ipblk_ipt_subchains "$_af_bin" "$_af_ch"); do
      "$_af_bin" -w 5 -t filter -F "$_af_sc" >/dev/null 2>&1
    done
    "$_af_bin" -w 5 -t filter -F "$_af_ch" >/dev/null 2>&1
    printf '%s\n' "$_af_oldrules" | while read -r _af_l; do
      case "$_af_l" in '-A '*)
        _af_cn=$(printf '%s' "$_af_l" | cut -d' ' -f2)
        "$_af_bin" -w 5 -t filter -N "$_af_cn" >/dev/null 2>&1
        "$_af_bin" -w 5 -t filter $_af_l >/dev/null 2>&1 ;;
      esac
    done
    printf '%s\n' "$_af_items" > "$DATA/ipblk.ipt.items.$$"
    while read -r _af_p _af_d; do
      [ -n "$_af_p" ] && [ -n "$_af_d" ] || continue
      "$_af_bin" -w 5 -t filter -C OUTPUT -p "$_af_p" --dport "$_af_d" -j "$_af_ch" >/dev/null 2>&1 \
        || "$_af_bin" -w 5 -t filter -I OUTPUT 1 -p "$_af_p" --dport "$_af_d" -j "$_af_ch" >/dev/null 2>&1
    done < "$DATA/ipblk.ipt.items.$$"
    rm -f "$DATA/ipblk.ipt.items.$$" 2>/dev/null
    ipblk_ipt_drop "$_af_bin" "$_af_st"
    echo "$(ipblk_ipt_count "$_af_bin" "$_af_ch")|error:正式链只灌进 $_af_cv/$_af_need 条，已回滚到上一条可用链"
    return 0
  fi
  # 收尾：OUTPUT 上只留指向正式链的跳转；删掉暂存链与旧代链
  printf '%s\n' "$_af_items" > "$DATA/ipblk.ipt.items.$$"
  while read -r _af_p _af_d; do
    [ -n "$_af_p" ] && [ -n "$_af_d" ] || continue
    "$_af_bin" -w 5 -t filter -C OUTPUT -p "$_af_p" --dport "$_af_d" -j "$_af_ch" >/dev/null 2>&1 \
      || "$_af_bin" -w 5 -t filter -I OUTPUT 1 -p "$_af_p" --dport "$_af_d" -j "$_af_ch" >/dev/null 2>&1
  done < "$DATA/ipblk.ipt.items.$$"
  rm -f "$DATA/ipblk.ipt.items.$$" 2>/dev/null
  ipblk_ipt_drop "$_af_bin" "$_af_st"
  for _af_o in "${_af_ch}_n" "${_af_ch}_t"; do ipblk_ipt_drop "$_af_bin" "$_af_o"; done
  _af_live=$(ipblk_ipt_count "$_af_bin" "$_af_ch")
  _af_act=$(ipblk_ipt_active "$_af_fam")
  _af_actn=$(ipblk_ipt_count "$_af_bin" "$_af_act")
  case "$_af_actn" in ''|*[!0-9]*) _af_actn=0 ;; esac
  if [ "$_af_act" != "$_af_ch" ] || [ "$_af_live" -lt "$_af_need" ]; then
    # 自洽修复：正式链有货就把跳转指回正式链；两条都空就收干净
    if [ "$_af_live" -ge "$_af_need" ]; then
      printf '%s\n' "$_af_items" > "$DATA/ipblk.ipt.items.$$"
      while read -r _af_p _af_d; do
        [ -n "$_af_p" ] && [ -n "$_af_d" ] || continue
        "$_af_bin" -w 5 -t filter -C OUTPUT -p "$_af_p" --dport "$_af_d" -j "$_af_ch" >/dev/null 2>&1 \
          || "$_af_bin" -w 5 -t filter -I OUTPUT 1 -p "$_af_p" --dport "$_af_d" -j "$_af_ch" >/dev/null 2>&1
      done < "$DATA/ipblk.ipt.items.$$"
      rm -f "$DATA/ipblk.ipt.items.$$" 2>/dev/null
      _af_act=$(ipblk_ipt_active "$_af_fam")
      if [ "$_af_act" = "$_af_ch" ]; then echo "$_af_live|ok"; return 0; fi
    fi
    ipblk_ipt_drop "$_af_bin" "$_af_st"
    echo "$_af_live|error:OUTPUT 现在指着 ${_af_act:-空}（$_af_actn 条），不是正式链 $_af_ch"
    return 0
  fi
  echo "$_af_live|ok"
  return 0
}

# 自洽修复：如果 OUTPUT 上残留了指向非正式链的跳转（旧版半套状态），把它们收掉；
# 正式链有货就把跳转指回正式链；两条都空就把这一层清干净。
ipblk_norm_ret() { ipblk_ipt_active "$1" 2>/dev/null | head -1; }

ipblk_ipt_off_fam() { # $1=4|6
  # fix54r2 (P0-5): base/_t/_n 三代链 + 本家族 NORA_AD_443* 守护链全清，
  # 跳转按 -S OUTPUT 全文逐条删到删不动（clean_jumps），不再只删固定形态/条数。
  _bin=$(ipblk_ipt_bin "$1"); _ch=$(ipblk_ipt_chain "$1")
  if ! command -v "$_bin" >/dev/null 2>&1; then return 0; fi
  for _c in "$_ch" "${_ch}_t" "${_ch}_n" "$(ipblk_quic_guard_chain "$1")" "$(ipblk_doq_chain "$1")"; do
    ipblk_ipt_drop "$_bin" "$_c"
  done
  return 0
}

ipblk_ipt_off_all() { ipblk_ipt_off_fam 4; ipblk_ipt_off_fam 6; return 0; }

# 命令在哪一层：/system/bin /system/xbin /vendor/bin、模块自带 system/bin，再退回 PATH。
ipblk_which() {
  _n="$1"
  for _d in /system/bin /system/xbin /vendor/bin "$MODDIR/system/bin" /system/sbin /sbin /usr/bin /usr/sbin; do
    if [ -x "$_d/$_n" ]; then echo "$_d/$_n"; return 0; fi
  done
  _p=$(command -v "$_n" 2>/dev/null)
  if [ -n "$_p" ]; then echo "$_p"; return 0; fi
  echo missing
}

ipblk_backend_why() { # $1=ipset|nft|iptables → 一句人话原因（只读缓存）
  case "$1" in
    ipset|nft|iptables)
      _w=$(ipblk_probe_why "$1")
      [ -n "$_w" ] && { echo "$_w"; return 0; }
      echo "-"
      ;;
    *) echo "-" ;;
  esac
}
ipblk_backend_all_why() {
  echo "ipset：$(ipblk_backend_why ipset)；nft：$(ipblk_backend_why nft)；iptables：$(ipblk_backend_why iptables)"
}
ipblk_backend_label() { # $1=后端 → 面板/诊断用的名字
  case "$1" in
    unknown) echo "未探测（下轮 sync/apply 时探测）" ;;
    ipset) echo "ipset 集合（hash:net，内置）" ;;
    nft) echo "nftables 命名集合" ;;
    iptables) if [ "$(ipblk_ipt6_cached)" = "1" ]; then echo "iptables 分桶链（v4 + v6）"; else echo "iptables 分桶链（只有 v4，没有可用 ip6tables）"; fi ;;
    none) echo "无可用后端（IP 层降级，守护 QUIC 解析兜底）" ;;
    *) echo "不可用" ;;
  esac
}

# 内核层丢了多少包：ipset 后端读链上规则的包数，nft 后端读规则里的 counter，
# 逐条链后端读活动链里各条 DROP 规则的包数（v4/v6 分开算）。
ipblk_count4() { # 内核丢弃计数，按当前后端读（fix54r5: iptables/ipset 走快照含子链）
  case "$(ipblk_backend_cached)" in
    nft) nft list chain inet "$(ipblk_nft_table)" output 2>/dev/null | awk '/@ip4 /{for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}' | head -1 ;;
    *) set -- $(ipblk_ipt_live 4); echo "${2:-0}" ;;
  esac
}
ipblk_count6() {
  case "$(ipblk_backend_cached)" in
    nft) nft list chain inet "$(ipblk_nft_table)" output 2>/dev/null | awk '/@ip6 /{for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}' | head -1 ;;
    *) set -- $(ipblk_ipt_live 6); echo "${2:-0}" ;;
  esac
}

ipblk_rules_state() { # $1=4|6
  # fix54r2: 只读缓存判后端，status 路径不触发真探测；unknown 时按活动链判
  # r50: 完整 scope 才算在位。旧版 >=1 条跳转/规则就算健康，某个端口
  # 跳转被清掉后 sync 早退永不修复，该端口 IP 层长期漏拦。scope 共
  # 12 项（udp/tcp × 6 端口），三后端同口径数满 12。
  _rs_need=$(ipblk_scope_items | grep -c .)
  case "$_rs_need" in ''|*[!0-9]*|0) _rs_need=12 ;; esac
  case "$(ipblk_backend_cached)" in
    ipset)
      if [ "$1" = "4" ]; then
        _rvs=$(iptables -w 1 -t filter -S OUTPUT 2>/dev/null | grep -c -- "-j $(ipblk_ichain4)\$")
      else
        command -v ip6tables >/dev/null 2>&1 || { echo 0; return; }
        _rvs=$(ip6tables -w 1 -t filter -S OUTPUT 2>/dev/null | grep -c -- "-j $(ipblk_ichain6)\$")
      fi
      case "$_rvs" in ''|*[!0-9]*) _rvs=0 ;; esac
      [ "$_rvs" -ge "$_rs_need" ] && echo 1 || echo 0
      ;;
    nft)
      if [ "$1" = "4" ]; then _vs=ip4; else _vs=ip6; fi
      _rvs=$(nft list chain inet "$(ipblk_nft_table)" output 2>/dev/null | grep -c "@$_vs ")
      case "$_rvs" in ''|*[!0-9]*) _rvs=0 ;; esac
      [ "$_rvs" -ge "$_rs_need" ] && echo 1 || echo 0
      ;;
    iptables|unknown)
      _rs_bin=$(ipblk_ipt_bin "$1"); _rs_ch=$(ipblk_ipt_chain "$1")
      command -v "$_rs_bin" >/dev/null 2>&1 || { echo 0; return; }
      _rvs=$("$_rs_bin" -w 1 -t filter -S OUTPUT 2>/dev/null | grep -c -- "-j $_rs_ch\$")
      case "$_rvs" in ''|*[!0-9]*) _rvs=0 ;; esac
      [ "$_rvs" -ge "$_rs_need" ] && echo 1 || echo 0
      ;;
    *) echo 0 ;;
  esac
}

# 把建表器写出的清单（data/ipblock.list，格式：家族<TAB>IP）灌进内核。三种后端都「先清后加」，
# 没刷新过（文件还不存在）当成空清单，不算失败。逐条链后端还会按 IPBLK_MAX 截断。
# fix54r25: ipset / nft 两路集合灌装（iptables 分桶在别处）。applied 口径统一为内核规则/条目数
# （聚合后 CIDR 条数），list4/list6 仍是清单 IP 条数，面板分开显示不打架。
ipblk_set_name() { if [ "$1" = "6" ]; then echo NORA_AD_IP6; else echo NORA_AD_IP; fi; }

ipblk_ipset_ensure_chain() { # $1=bin $2=入口链 $3=集合名
  # fix54r27: TCP443+UDP443 双跳；入口链头 Box fwmark + root 豁免在 DROP 前
  # r50: 与 iptables/nft 两路对齐——豁免必须排在链头、scope 外的陈旧
  # DROP/跳转必须清掉。旧版只补缺失规则：豁免若被旧代链排在 DROP 后
  # 就永远在后面（Box/root 流量被 DROP），历史 tcp80 等陈旧 DROP 也
  # 永久保留。先删陈旧 DROP 与陈旧跳转，再校豁免顺序，最后补 scope。
  "$1" -w 5 -t filter -N "$2" >/dev/null 2>&1
  _ec_scope=";$(ipblk_scope_items | tr '\n' ';')"
  "$1" -w 5 -t filter -S "$2" 2>/dev/null | while read -r _ec_l; do
    case "$_ec_l" in
      "-A $2 -p "*" --dport "*" -m set --match-set $3 dst -j DROP")
        _ec_rest=${_ec_l#-A "$2" -p }
        _ec_p=${_ec_rest%% *}; _ec_rest=${_ec_rest#*--dport }; _ec_port=${_ec_rest%% *}
        case "$_ec_scope" in
          *";$_ec_p $_ec_port;"*) : ;;
          *) "$1" -w 5 -t filter -D "$2" -p "$_ec_p" --dport "$_ec_port" -m set --match-set "$3" dst -j DROP >/dev/null 2>&1 ;;
        esac
        ;;
    esac
  done
  while :; do
    _ec_num=$("$1" -w 5 -t filter -S OUTPUT 2>/dev/null | awk -v c="$2" -v scope="$_ec_scope" '
      $1 == "-A" && $2 == "OUTPUT" { n++
        if ($(NF-1) == "-j" && $NF == c) {
          p = ""; d = ""
          for (i = 3; i < NF; i++) { if ($i == "-p") p = $(i+1); if ($i == "--dport") d = $(i+1) }
          if (index(scope, ";" p " " d ";") == 0) { print n; exit }
        } }')
    case "$_ec_num" in ''|*[!0-9]*) break ;; esac
    "$1" -w 5 -t filter -D OUTPUT "$_ec_num" >/dev/null 2>&1 || break
  done
  # 豁免顺序校验：前 4 条 -A 必须是 3 条 mark RETURN + 1 条 uid0 RETURN
  _ec_head=$("$1" -w 5 -t filter -S "$2" 2>/dev/null | awk '$1=="-A"{n++; if (n<=4) print} n==4{exit}')
  _ec_marks=$(printf '%s\n' "$_ec_head" | grep -c -- '-m mark --mark .* -j RETURN')
  _ec_owner=$(printf '%s\n' "$_ec_head" | grep -c -- '-m owner --uid-owner 0 -j RETURN')
  if [ "$_ec_marks" != "3" ] || [ "$_ec_owner" != "1" ]; then
    for _ec_m in 16777216 33554432 50331648; do
      while "$1" -w 5 -t filter -D "$2" -m mark --mark "$_ec_m/$_ec_m" -j RETURN >/dev/null 2>&1; do :; done
    done
    while "$1" -w 5 -t filter -D "$2" -m owner --uid-owner 0 -j RETURN >/dev/null 2>&1; do :; done
    "$1" -w 5 -t filter -I "$2" 1 -m owner --uid-owner 0 -j RETURN >/dev/null 2>&1
    for _ec_m in 50331648 33554432 16777216; do
      "$1" -w 5 -t filter -I "$2" 1 -m mark --mark "$_ec_m/$_ec_m" -j RETURN >/dev/null 2>&1
    done
  fi
  # r60: 按应用 owner 规则——先删全部非 root 的旧 owner 规则（防陈旧
  # uid/排在 set DROP 后），再按有效规则插到豁免头（前 4 条）之后、
  # set DROP 之前：allow RETURN、block DROP。
  "$1" -w 5 -t filter -S "$2" 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "--uid-owner") print $(i + 1) }' | sort -u | while read -r _ec_uid; do
    case "$_ec_uid" in ''|*[!0-9]*|0) continue ;; esac
    while "$1" -w 5 -t filter -D "$2" -m owner --uid-owner "$_ec_uid" -j RETURN >/dev/null 2>&1; do :; done
    while "$1" -w 5 -t filter -D "$2" -m owner --uid-owner "$_ec_uid" -j DROP >/dev/null 2>&1; do :; done
  done
  _ec_pos=5
  ipblk_app_rules_effective > "$DATA/.ipblk.app.$$" 2>/dev/null
  while read -r _ec_uid _ec_mode; do
    case "$_ec_uid" in ''|*[!0-9]*) continue ;; esac
    if [ "$_ec_mode" = "allow" ]; then _ec_tgt=RETURN; else _ec_tgt=DROP; fi
    "$1" -w 5 -t filter -I "$2" "$_ec_pos" -m owner --uid-owner "$_ec_uid" -j "$_ec_tgt" >/dev/null 2>&1 && _ec_pos=$((_ec_pos + 1))
  done < "$DATA/.ipblk.app.$$"
  rm -f "$DATA/.ipblk.app.$$" 2>/dev/null
  ipblk_scope_items | while read -r _ec_p _ec_port; do # r48 alt-HTTPS
    "$1" -w 5 -t filter -C "$2" -p "$_ec_p" --dport "$_ec_port" -m set --match-set "$3" dst -j DROP >/dev/null 2>&1 \
      || "$1" -w 5 -t filter -A "$2" -p "$_ec_p" --dport "$_ec_port" -m set --match-set "$3" dst -j DROP >/dev/null 2>&1
    "$1" -w 5 -t filter -C OUTPUT -p "$_ec_p" --dport "$_ec_port" -j "$2" >/dev/null 2>&1 \
      || "$1" -w 5 -t filter -I OUTPUT 1 -p "$_ec_p" --dport "$_ec_port" -j "$2" >/dev/null 2>&1
  done
}
ipblk_ipset_apply_fam() { # $1=4|6 → "<条数>|ok" / "<条数>|error:…"
  _sf_fam=$1; _sf_bin=$(ipblk_ipt_bin "$_sf_fam"); _sf_ch=$(ipblk_ipt_chain "$_sf_fam")
  _sf_set=$(ipblk_set_name "$_sf_fam"); _sf_tmp="${_sf_set}_t"
  [ "$(ipblk_ipset_bin)" != "missing" ] || { echo "0|error:ipset 命令缺失"; return 0; }
  command -v "$_sf_bin" >/dev/null 2>&1 || { echo "0|skip:没有 $_sf_bin"; return 0; }
  _sf_cidrs=$(ipblk_ipt_gather "$_sf_fam")
  _sf_need=0; [ -n "$_sf_cidrs" ] && _sf_need=$(printf '%s\n' "$_sf_cidrs" | grep -c .)
  case "$_sf_need" in ''|*[!0-9]*) _sf_need=0 ;; esac
  if [ "$_sf_fam" = "6" ]; then _sf_family=inet6; else _sf_family=inet; fi
  # hash:net 吃聚合 CIDR（hash:ip 只收单 IP，与聚合结果不对齐）
  ipset create "$_sf_set" hash:net family "$_sf_family" maxelem 16384 -exist >/dev/null 2>&1
  _sf_rf="$DATA/ipblk.ipset.restore.$$"
  {
    echo "create $_sf_tmp hash:net family $_sf_family maxelem 16384 -exist"
    echo "flush $_sf_tmp"
    printf '%s\n' "$_sf_cidrs" | while read -r _sf_c; do
      [ -n "$_sf_c" ] && echo "add $_sf_tmp $_sf_c -exist"
    done
    echo "swap $_sf_tmp $_sf_set"
    echo "destroy $_sf_tmp"
  } > "$_sf_rf" 2>/dev/null
  if ! ipset restore -exist < "$_sf_rf" >/dev/null 2>&1; then
    rm -f "$_sf_rf" 2>/dev/null; ipset destroy "$_sf_tmp" >/dev/null 2>&1
    echo "0|error:ipset restore 灌装失败"; return 0
  fi
  rm -f "$_sf_rf" 2>/dev/null
  ipblk_ipset_ensure_chain "$_sf_bin" "$_sf_ch" "$_sf_set"
  _sf_live=$(ipset list "$_sf_set" 2>/dev/null | awk '/^Members:/{f=1;next} f&&NF{n++} END{print n+0}')
  case "$_sf_live" in ''|*[!0-9]*) _sf_live=0 ;; esac
  if [ "$_sf_live" -lt "$_sf_need" ]; then
    echo "$_sf_live|error:ipset 集合只灌进 $_sf_live/$_sf_need 条"; return 0
  fi
  echo "$_sf_live|ok"
}

ipblk_nft_apply() { # → "<v4>|<v6>|ok" / "<v4>|<v6>|error:…"
  _nf_tab=$(ipblk_nft_table)
  command -v nft >/dev/null 2>&1 || { echo "0|0|error:nft 命令缺失"; return 0; }
  _nf_c4=$(ipblk_ipt_gather 4); _nf_c6=$(ipblk_ipt_gather 6)
  _nf_n4=0; [ -n "$_nf_c4" ] && _nf_n4=$(printf '%s\n' "$_nf_c4" | grep -c .)
  _nf_n6=0; [ -n "$_nf_c6" ] && _nf_n6=$(printf '%s\n' "$_nf_c6" | grep -c .)
  case "$_nf_n4" in ''|*[!0-9]*) _nf_n4=0 ;; esac
  case "$_nf_n6" in ''|*[!0-9]*) _nf_n6=0 ;; esac
  nft add table inet "$_nf_tab" >/dev/null 2>&1
  nft add set inet "$_nf_tab" ip4 '{ type ipv4_addr; flags interval; }' >/dev/null 2>&1
  nft add set inet "$_nf_tab" ip6 '{ type ipv6_addr; flags interval; }' >/dev/null 2>&1
  nft add chain inet "$_nf_tab" output '{ type filter hook output priority -10; policy accept; }' >/dev/null 2>&1
  _nf_f="$DATA/ipblk.nft.$$"
  {
    echo "flush set inet $_nf_tab ip4"
    echo "flush set inet $_nf_tab ip6"
    if [ "$_nf_n4" -gt 0 ]; then
      printf 'add element inet %s ip4 { %s }\n' "$_nf_tab" "$(printf '%s' "$_nf_c4" | tr '\n' ',' | sed 's/,$//;s/,/, /g')"
    fi
    if [ "$_nf_n6" -gt 0 ]; then
      printf 'add element inet %s ip6 { %s }\n' "$_nf_tab" "$(printf '%s' "$_nf_c6" | tr '\n' ',' | sed 's/,$//;s/,/, /g')"
    fi
    echo "flush chain inet $_nf_tab output"
    echo "add rule inet $_nf_tab output meta mark & 16777216 == 16777216 accept"
    echo "add rule inet $_nf_tab output meta mark & 33554432 == 33554432 accept"
    echo "add rule inet $_nf_tab output meta mark & 50331648 == 50331648 accept"
    echo "add rule inet $_nf_tab output meta skuid 0 accept"
    # r60: 按应用 skuid 规则在 scope DROP 前且不限端口——allow accept
    # （只放行本 nft 链，iptables 侧靠专用链 RETURN+入口 RETURN）、
    # block counter drop 整应用（含直连 IP/非 scope 端口）。
    ipblk_app_rules_effective | while read -r _nf_uid _nf_mode; do
      case "$_nf_uid" in ''|*[!0-9]*) continue ;; esac
      if [ "$_nf_mode" = "allow" ]; then
        echo "add rule inet $_nf_tab output meta skuid $_nf_uid accept"
      else
        echo "add rule inet $_nf_tab output meta skuid $_nf_uid counter drop"
      fi
    done
    ipblk_scope_items | while read -r _nf_p _nf_port; do # r48 alt-HTTPS
      echo "add rule inet $_nf_tab output $_nf_p dport $_nf_port ip daddr @ip4 counter drop"
      echo "add rule inet $_nf_tab output $_nf_p dport $_nf_port ip6 daddr @ip6 counter drop"
    done
  } > "$_nf_f" 2>/dev/null
  if ! nft -f "$_nf_f" >/dev/null 2>&1; then
    rm -f "$_nf_f" 2>/dev/null
    echo "0|0|error:nft -f 事务灌装失败"; return 0
  fi
  rm -f "$_nf_f" 2>/dev/null
  echo "$_nf_n4|$_nf_n6|ok"
}

# fix54r25: 旧 eBPF mark 豁免残留清理（只删规则，不再打 mark）。
ipblk_mark_cleanup() {
  _mc_uids="0"
  _mc_bu=$(stat -c %u /data/data/com.boxproxy.box 2>/dev/null)
  case "$_mc_bu" in ''|*[!0-9]*|0) ;; *) _mc_uids="0 $_mc_bu" ;; esac
  for _mb in iptables ip6tables; do
    command -v "$_mb" >/dev/null 2>&1 || continue
    for _mu in $_mc_uids; do
      while "$_mb" -w 5 -t mangle -D OUTPUT -m owner --uid-owner "$_mu" -j MARK --set-xmark 0x4e520010/0x4e520010 >/dev/null 2>&1; do :; done
    done
  done
  return 0
}

ipblk_apply() {
  ipblk_master_enabled || return 1 # r37: 关总开关不灌链
  # r61: app_sync 硬失败并入 apply 错误（apply_ok=0 下轮重试），
  # 不再吞掉——旧版 uid 链缺规则 apply 还报成功。
  _app_err=""
  ipblk_app_sync >/dev/null 2>&1 || _app_err="app_uid_chain_sync_failed"
  # fix54r2 (P1-19): apply 前强制 net_filter，假地址/保留段不进内核链
  ipblk_net_filter >/dev/null 2>&1
  _f=$(ipblk_list)
  _a4=0; _a6=0; _err="$_app_err"; _note=""; _cap=$(ipblk_max); _i6=0
  _v4=0; _v6=0; _cut=0
  if [ ! -f "$_f" ]; then
    _note="no_list"
  elif [ "$(ipblk_backend)" = "none" ]; then
    # fix54r4: 无任何后端明确降级——applied=0 如实报，UDP443 由守护 QUIC
    # 解析（mode2 NFQUEUE 判 SNI）兜底，绝不假报生效。
    _err="no_backend：ipset/nft/iptables 三路都不可用，IP 层未生效，UDP443 由守护 QUIC 解析兜底"
  else
    _v4=$(awk -F'\t' '$1=="4" && $2!=""' "$_f" 2>/dev/null | grep -c .)
    _v6=$(awk -F'\t' '$1=="6" && $2!=""' "$_f" 2>/dev/null | grep -c .)
    case "$_v4" in ''|*[!0-9]*) _v4=0 ;; esac
    case "$_v6" in ''|*[!0-9]*) _v6=0 ;; esac
    [ "$(ipblk_ipt6_ok)" = "1" ] && _i6=1
    _bk=$(ipblk_backend_cached)
    # fix54r4: 换后端先拆非当前后端残留，防两层同时丢包/计数打架
    case "$_bk" in
      ipset) ipblk_nft_off >/dev/null 2>&1 ;;
      nft) ipblk_ipset_off >/dev/null 2>&1; ipblk_ipt_off_all >/dev/null 2>&1 ;;
      iptables) ipblk_ipset_off >/dev/null 2>&1; ipblk_nft_off >/dev/null 2>&1 ;;
    esac
    case "$_bk" in
      nft)
        _r=$(ipblk_nft_apply)
        _a4=$(printf '%s' "$_r" | cut -d'|' -f1); _a6=$(printf '%s' "$_r" | cut -d'|' -f2)
        _m=$(printf '%s' "$_r" | cut -d'|' -f3-)
        case "$_a4" in ''|*[!0-9]*) _a4=0 ;; esac
        case "$_a6" in ''|*[!0-9]*) _a6=0 ;; esac
        _i6=1
        [ "$_m" = "ok" ] || _err="$_m"
        ;;
      ipset)
        _r4=$(ipblk_ipset_apply_fam 4); _a4=$(printf '%s' "$_r4" | sed 's/|.*//'); _m4=$(printf '%s' "$_r4" | sed 's/^[^|]*|//')
        case "$_a4" in ''|*[!0-9]*) _a4=0 ;; esac
        _m6="skip:没有可用 ip6tables"
        if [ "$_i6" = "1" ]; then
          _r6=$(ipblk_ipset_apply_fam 6); _a6=$(printf '%s' "$_r6" | sed 's/|.*//'); _m6=$(printf '%s' "$_r6" | sed 's/^[^|]*|//')
          case "$_a6" in ''|*[!0-9]*) _a6=0 ;; esac
        fi
        case "$_m4" in ok) ;; *) _err="${_m4:-ipset_failed}" ;; esac
        case "$_m6" in ok|skip*) ;; *) [ -z "$_err" ] && _err="$_m6" ;; esac
        ;;
      *)
        _r4=$(ipblk_ipt_apply_fam 4); _a4=$(printf '%s' "$_r4" | sed 's/|.*//'); _m4=$(printf '%s' "$_r4" | sed 's/^[^|]*|//')
        case "$_a4" in ''|*[!0-9]*) _a4=0 ;; esac
        _m6="skip:没有可用 ip6tables"
        if [ "$_i6" = "1" ]; then
          _r6=$(ipblk_ipt_apply_fam 6); _a6=$(printf '%s' "$_r6" | sed 's/|.*//'); _m6=$(printf '%s' "$_r6" | sed 's/^[^|]*|//')
          case "$_a6" in ''|*[!0-9]*) _a6=0 ;; esac
        fi
        case "$_m4" in ok) ;; *) _err="${_m4:-ipt4_failed}" ;; esac
        case "$_m6" in ok|skip*) ;; *) [ -z "$_err" ] && _err="$_m6" ;; esac
        ;;
    esac
    # fix54r4: cap_dropped 只算上限截断；聚合减少的条数单独在 note 里说，
    # applied 是聚合后内核条目数，list 是清单 IP 数，两口径不混。
    [ "$_v4" -gt "$_cap" ] && _cut=$((_cut + _v4 - _cap))
    [ "$_v6" -gt "$_cap" ] && _cut=$((_cut + _v6 - _cap))
    # fix54r11: 清单有货但一族灌出 0 且没报错 = 静默失败（如 v6 gather
    # 被 toybox awk 区间量词全拒），必须如实报 error，不许 apply_ok=1。
    if [ -z "$_err" ] && [ "$_v4" -gt 0 ] && [ "$_a4" = "0" ]; then _err="v4 清单 $_v4 条但内核生效 0 条（灌装静默失败）"; fi
    if [ -z "$_err" ] && [ "$_i6" = "1" ] && [ "$_v6" -gt 0 ] && [ "$_a6" = "0" ]; then _err="v6 清单 $_v6 条但内核生效 0 条（灌装静默失败）"; fi
    _note="$(ipblk_backend_label "$_bk")：清单 v4 $_v4 / v6 $_v6 条 IP，上限 $_cap → 内核生效 v4 $_a4 / v6 $_a6 条（聚合后）"
    [ "$_cut" -gt 0 ] && _note="$_note，因上限被截掉 $_cut 条"
    [ "$_i6" = "0" ] && _note="$_note；v6 这条没动（没有可用 ip6tables）"
  fi
  rm -f "$DATA/.ipblk.counts.4" "$DATA/.ipblk.counts.6" 2>/dev/null # fix54r6: 灌装后计数缓存作废
  # r61: app uid 链硬失败合并进 _err（分支里 _err 可能被覆写）
  if [ -n "$_app_err" ]; then
    case " $_err " in *" $_app_err "*) ;; *) _err="${_err:+$_err }$_app_err" ;; esac
  fi
  _ok=0; [ -z "$_err" ] && _ok=1
  # fix54r24: 灌装失败原因人话落 ipblk.log（真机只见 rc=1 无从下手）
  [ "$_ok" = "1" ] || ipblk_log "IP 灌装失败 backend=$(ipblk_backend_cached) applied=$((_a4 + _a6)) 原因：${_err:-未知}"
  # fix54r9: 原子落盘（tmp+mv）+ 补 list_hash（sync 一直读它判
  # 是否重灌，apply 从没写过，每轮 sync 都白重灌一遍）。
  _ap_tmp="$(ipblk_apply_file).tmp.$$"
  {
    echo "updated=$(nora_now)"
    echo "backend=$(ipblk_backend_cached)"
    echo "max=$_cap"
    echo "ipt6=$_i6"
    echo "chain4=$(ipblk_ipt_active 4)"
    echo "chain6=$(ipblk_ipt_active 6)"
    echo "list4=$_v4"
    echo "list6=$_v6"
    echo "cap_dropped=$_cut"
    echo "apply_ok=$_ok"
    echo "applied4=$_a4"
    echo "applied6=$_a6"
    echo "applied_total=$((_a4 + _a6))"
    echo "apply_error=$_err"
    echo "official4=$(ipblk_ichain4)"
    echo "official6=$(ipblk_ichain6)"
    echo "state_class=$(ipblk_state_class)"
    echo "state_text=$(ipblk_state_text $((_a4 + _a6)))"
    echo "apply_note=$_note"
    echo "list_hash=$(cksum "$(ipblk_list)" 2>/dev/null | awk '{print $1"-"$2}')"
    echo "app_sig=$(ipblk_app_sig)"
    echo "app_allow_uids=$(ipblk_app_rules_effective | awk '$2=="allow"{printf "%s%s", (n++ ? "," : ""), $1}')"
    echo "app_block_uids=$(ipblk_app_rules_effective | awk '$2=="block"{printf "%s%s", (n++ ? "," : ""), $1}')"
  } > "$_ap_tmp" 2>/dev/null && mv -f "$_ap_tmp" "$(ipblk_apply_file)" 2>/dev/null || rm -f "$_ap_tmp" 2>/dev/null
  [ "$_ok" = "1" ]
}

# 同步：清单、作用范围、后端、上限只要有一个变了就重灌一遍（service.sh 定时调）。
# 都没变就不动，免得每次刷新都把集合清一遍、把内核那侧的统计口径搞乱。
# ===== 代理旁路：解析拦截名单时必须拿到真实 IP（1.4.1-beta32）=====
# 手机开着 tun 型代理（FlClash 等）时，模块自己直连上游的 DNS 查询会被代理劫持，拿回来
# 的是 198.18.0.0/15 这类假地址（fake-ip），灌进内核规则等于什么都没拦。做法：把模块自己
# （root）发往上游的 DNS 包打一个 mark，再加一条优先级高于代理的 ip rule，让这些包按物理
# 网络（wlan/rmnet/eth）的路由表出去，从而绕开 tun；只在建表器要查上游的那一小段时间挂着，
# 跑完立刻拆掉，不留常驻规则。加完规则还会用探针域名真的解析一次来验证有没有绕开。
ipblk_ip() {
  if command -v ip >/dev/null 2>&1; then command -v ip; return 0; fi
  if [ -x /system/bin/ip ]; then echo /system/bin/ip; return 0; fi
  return 1
}
ipblk_upstreams() {

  # 1.4.2-fix54：优先用体检后挑定的出口（env），没体检过才回落 config。
  for _u in "${IPBLOCK_UPSTREAM:-$(cfg_get_or IPBLOCK_UPSTREAM 223.5.5.5)}" "${IPBLOCK_UPSTREAM2:-$(cfg_get_or IPBLOCK_UPSTREAM2 119.29.29.29)}"; do
    # fix54r2: 上游值严格 IP 校验，防选项注入（-j/-t 开头）与畸形地址进 iptables 参数
    ipblk_valid_ip "$_u" || continue
    printf '%s\n' "$_u"
  done | sort -u
}
ipblk_net_mark() { echo 0x51b0; }
ipblk_net_state_file() { echo "$DATA/ipblk.net"; }
ipblk_net_domain() { echo "${IPBLK_NET_PROBE_DOMAIN:-ad.doubleclick.net}"; }
# 给面板/诊断看得懂的一句话判决：这次解析到底有没有被代理劫持
ipblk_net_verdict() {
  case "$(ipblk_net_get net_bypass)" in

    on)   _vf=$(ipblk_net_get net_fake); case "$_vf" in ''|*[!0-9]*) _vf=0 ;; esac
          echo "DNS 出口正常：解析从物理网络 $(ipblk_net_get net_egress) 出去，绕开 tun；本轮另有 $_vf 个域名返回 198.18/0.0.0.0/127.x 假地址，已逐条剔除（规则只在建表期间挂着，跑完已拆）" ;;
    fail) echo "解析出口异常：旁路没绕开代理出口（$(ipblk_net_get net_note)）；假地址已逐条剔除，redir-host 下被拦域名返回空解析属正常" ;;
    off)  echo "旁路已关（IPBLK_NET_BYPASS=0）：解析走系统默认出口，假地址/本机地址会被整条滤掉" ;;
    *)    echo "还没有跑过解析，当前是否被劫持未知" ;;
  esac
}
# 合并写入一个字段：net_bypass / net_dev / net_table / net_note / net_fake / net_probe_direct / net_probe_bypass
ipblk_net_put() {
  # fix54r2: 键限 [A-Za-z0-9_]、值清洗换行/CR，状态文件不被注入多行键值
  case "$1" in ''|*[!A-Za-z0-9_]*) return 0 ;; esac
  _npv=$(printf '%s' "$2" | tr -d '\r\n')
  # fix55: 值没变不重写状态文件（net_filter 每分钟写 net_fake 两次）
  [ "$(ipblk_net_get "$1")" = "$_npv" ] && return 0
  _nff=$(ipblk_net_state_file); _tmp="$_nff.tmp.$$"
  { if [ -f "$_nff" ]; then grep -v "^$1=" "$_nff" 2>/dev/null; fi; printf '%s=%s\n' "$1" "$_npv"; } > "$_tmp" 2>/dev/null && mv "$_tmp" "$_nff" 2>/dev/null || rm -f "$_tmp" 2>/dev/null
  return 0
}
_NET_SNAP=0
ipblk_net_snapshot() {
  _NET_net_bypass=""; _NET_net_dev=""; _NET_net_table=""; _NET_net_note=""
  _NET_net_fake=""; _NET_net_egress=""; _NET_net_hijacked=""; _NET_net_active=""
  _NET_net_probe_domain=""; _NET_net_probe_direct=""; _NET_net_probe_bypass=""
  if [ -f "$DATA/ipblk.net" ]; then
    while IFS='=' read -r _ns_k _ns_v; do
      case "$_ns_k" in
        net_bypass|net_dev|net_table|net_note|net_fake|net_egress|net_hijacked|net_active|net_probe_domain|net_probe_direct|net_probe_bypass)
          _ns_v=${_ns_v%"$_CR"}; eval "_NET_$_ns_k=\$_ns_v" ;;
      esac
    done < "$DATA/ipblk.net" 2>/dev/null
  fi
  _NET_SNAP=1
  return 0
}
ipblk_net_get() { # fix54r10: 内建 read 零 fork（status 每轮调十余次）
  # r69: 快照命中直接打印，不再每键重读 ipblk.net
  if [ "${_NET_SNAP:-0}" = "1" ]; then
    case "$1" in
      net_bypass|net_dev|net_table|net_note|net_fake|net_egress|net_hijacked|net_active|net_probe_domain|net_probe_direct|net_probe_bypass)
        eval "printf '%s\\n' \"\$_NET_$1\""; return 0 ;;
    esac
  fi
  _ng_v=""
  while IFS='=' read -r _ng_k _ng_rest; do
    if [ "$_ng_k" = "$1" ]; then _ng_v=$_ng_rest; break; fi
  done < "$DATA/ipblk.net" 2>/dev/null
  printf '%s\n' "${_ng_v%"$_CR"}"
}
# 假地址 / 不可路由地址：代理的 fake-ip 池、保留段、RFC1918、组播、链路本地等
ipblk_is_bogus_ip() {
  # fix54r2 (P1-19): 补大写 v6（先转小写）、::ffff:127.* 映射地址、TEST-NET
  # 文档段、240/4 保留段；与 net_filter 的 awk bogus() 同步。
  _bi=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
  case "$_bi" in
    '') return 0 ;;
    *:*)
      case "$_bi" in ::|::1|0:*|fc*:*|fd*:*|fe8*:*|fe9*:*|fea*:*|feb*:*|ff*:*|2001:db8:*|64:ff9b::*) return 0 ;; esac
      case "$_bi" in
        ::ffff:*)
          _bm=${_bi#::ffff:}
          case "$_bm" in
            *.*) ipblk_is_bogus_ip "$_bm" && return 0 ;;
            7f*:*|0:0|a00:*|c0a8:*|a9fe:*|c612:*|c613:*) return 0 ;;
          esac ;;
      esac
      return 1 ;;
    *)
      case "$_bi" in
        0.*|10.*|127.*|169.254.*|192.168.*|198.18.*|198.19.*|255.*) return 0 ;;
        192.0.2.*|198.51.100.*|203.0.113.*) return 0 ;;
        22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*) return 0 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[0-9][0-9].*|100.12[0-7].*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
      esac
      return 1 ;;
  esac
}
# 找出物理网络：从 ip rule 列出各路由表，找到默认路由落在物理接口上的那张表
ipblk_net_probe() {
  # 找物理网络（排除 tun/utun/ppp/wg 这类虚拟接口）：先看各路由表的默认路由，再退回
  # 直接看接口本身（有 IPv4 地址且不是虚拟接口）。输出：table dev gw src
  _ipb=$(ipblk_ip) || return 1
  _tabs=$("$_ipb" rule show 2>/dev/null | sed -n 's/.*lookup \([^ ]*\).*/\1/p' | sort -u)
  for _t in $_tabs main; do
    _l=$("$_ipb" -4 route show table "$_t" 2>/dev/null | awk '$1=="default"{print; exit}')
    [ -n "$_l" ] || continue
    _d=$(printf '%s\n' "$_l" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
    _isvirt "$_d" && continue
    _g=$(printf '%s\n' "$_l" | sed -n 's/.* via \([^ ]*\).*/\1/p')
    printf '%s %s %s %s\n' "$_t" "$_d" "$_g" "$(ipblk_dev_ip "$_d")"
    return 0
  done
  return 1
}
# 1.4.2-fix26：旁路是否真的生效，用「带 mark 的路由查询」判定，不再拿域名解析结果判。
# 原因：tun 型代理会返回 198.18.x 假地址，解析永远「像被劫持」，表 5199 建好也会被
# 判 fail 回滚；内核路由才是事实——带 mark 的包从物理口出就说明绕开了。
ipblk_route_ok() { # $1=上游 IP $2=mark $3=物理 dev
  _ipb=$(ipblk_ip) || return 1
  _rg=$("$_ipb" route get "$1" mark "$2" 2>/dev/null | head -1)
  [ -n "$_rg" ] || return 1
  case "$_rg" in *"dev $3"*) return 0 ;; esac
  return 1
}
# 虚拟接口判断（tun/utun/ppp/wg/vpn/tap/clash/dummy 之类一律不要）
_isvirt() {
  case "$1" in ''|tun*|utun*|ppp*|wg*|vpn*|tap*|clash*|dummy*|*tun*|ip6tnl*|sit*|gre*|erspan*) return 0 ;; esac
  return 1
}
ipblk_dev_ip() { # $1=dev → 第一个 IPv4 地址
  _ipb=$(ipblk_ip) || return 0
  "$_ipb" -4 -o addr show dev "$1" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1
}
# 我们自己的策略路由表（先找一个空的，免得和系统的表撞车）
ipblk_net_table() {
  _ipb=$(ipblk_ip) || { echo 5199; return 0; }
  for _t in 5199 5299 5399 5499; do
    if [ -z "$("$_ipb" -4 route show table "$_t" 2>/dev/null)" ]; then echo "$_t"; return 0; fi
  done
  echo 5199
}
ipblk_net_routes_off() { # 拆掉我们自己的策略路由表
  # fix54r2 (P1-18): 只 flush 自己落盘记录的表（net_table 值先过白名单校验），
  # 不再无条件 flush 5199/5299/5399/5499 四张——别的 VPN/代理用了这些表号
  # 会被误清。记录缺失/非法就一张都不 flush。
  _ipb=$(ipblk_ip) || return 0
  _t=$(ipblk_net_get net_table)
  case "$_t" in 5199|5299|5399|5499) ;; *) return 0 ;; esac
  # fix54r2: 再核对这张表确实是我们的——有 fwmark 规则指向它，或表里只有
  # 指向已记录上游的明细路由；对不上（表已被别人接管）就不 flush。
  _mk=$(ipblk_net_mark)
  if ! "$_ipb" rule show 2>/dev/null | grep -q "fwmark $_mk.*lookup $_t"; then
    _ups_rec=$(ipblk_net_get net_upstreams | tr ',' ' ')
    _foreign=0
    for _rl in $("$_ipb" -4 route show table "$_t" 2>/dev/null | awk '{print $1}'); do
      case " $_ups_rec " in *" ${_rl%/*} "*) ;; *) _foreign=1 ;; esac
    done
    if [ "$_foreign" = "1" ]; then
      ipblk_log "fix54r2: 表 $_t 里有非本模块路由且无 fwmark 规则指向它，跳过 flush"
      return 0
    fi
  fi
  "$_ipb" -4 route flush table "$_t" >/dev/null 2>&1
  "$_ipb" -6 route flush table "$_t" >/dev/null 2>&1
  return 0
}
ipblk_net_vpns() {
  _ipb=$(ipblk_ip) || return 0
  "$_ipb" -o link show 2>/dev/null | awk -F': ' '{print $2}' | awk -F'@' '{print $1}' \
    | grep -E '^(tun|utun|ppp|wg|clash|vpn|tap)' | tr '\n' ' '
}
# 用建表器本身做一个「单域名真实解析」探针（临时数据目录，不动正式表）
ipblk_probe_ip() {
  # fix54r2: 探针域名先校验字符集，防把任意内容写进临时 blocklist
  case "$1" in ''|*[!A-Za-z0-9._-]*) return 1 ;; esac
  _bin=$(ipblk_bin)
  [ "$_bin" != "missing" ] || return 1
  _pd="$DATA/.netprobe.$$"
  mkdir -p "$_pd" 2>/dev/null || return 1
  printf '%s\n' "$1" > "$_pd/blocklist.txt" 2>/dev/null
  : > "$_pd/whitelist.txt" 2>/dev/null
  # fix54r2: 探针建表器外层 timeout 30s
  if command -v timeout >/dev/null 2>&1; then
    timeout 30 "$_bin" -data "$_pd" --refresh >/dev/null 2>&1
  else
    "$_bin" -data "$_pd" --refresh >/dev/null 2>&1
  fi
  _pi=$(awk -F'\t' '$1=="4"{print $2; exit}' "$_pd/ipblock.list" 2>/dev/null)
  rm -rf "$_pd" 2>/dev/null
  [ -n "$_pi" ] && printf '%s\n' "$_pi"
  return 0
}
ipblk_net_bypass_on() {
  # 目标：让模块自己（root）发往上游 DNS 的包**从物理网络出去**，绕开 tun 型代理。
  # 只用 ip / iptables（不碰 ipset / nftables），三层一起上：
  #   1) nat OUTPUT 最前面给这批包 RETURN —— 代理常用 REDIRECT/DNAT 把 53 端口透明劫持到
  #      它自己的 DNS，RETURN 让这批包跳过后面所有 nat 规则（单这一条就能把查询还给上游）；
  #   2) mangle OUTPUT 给这批包打 mark（等价于进程自己 setsockopt(SO_MARK)）；
  #   3) 自建策略路由表，把上游 IP 显式指到物理接口 + 物理网关（等价于 SO_BINDTODEVICE 的
  #      出口效果），再加 ip rule 把带 mark 的包导进去；优先级从 1000 往上试，每试一档都
  #      **真的解析一次**来判定有没有绕开（拿到的还是假地址就删掉换下一档）。
  if [ "$(cfg_get_or IPBLK_NET_BYPASS 1)" != "1" ]; then
    ipblk_net_put net_bypass off; ipblk_net_put net_note "配置里关了旁路（IPBLK_NET_BYPASS=0）"; return 1
  fi
  _ipb=$(ipblk_ip) || { ipblk_net_put net_bypass fail; ipblk_net_put net_note "没有 ip 命令，没法做策略路由"; return 1; }
  _ups=$(ipblk_upstreams); _cnt=0; _loc=0
  for _u in $_ups; do
    _cnt=$((_cnt + 1))
    case "$_u" in 127.*|0.0.0.0|::1) _loc=$((_loc + 1)) ;; esac
  done
  _np=$(ipblk_net_probe) || { ipblk_net_put net_bypass fail; ipblk_net_put net_note "找不到物理网络（流量可能全被代理接管）"; return 1; }
  set -- $_np; _tab_phys=$1; _dev=$2; _gw=$3; _src=$4
  _tab=$(ipblk_net_table); _mk=$(ipblk_net_mark); _mkd=0; _nd=0
  # fix54r2 (P1-18): 挂规则前先落盘记录表号与本轮上游——进程被杀后 off 路径
  # 靠这份记录精确拆除（只 flush 记录表、清改过上游的旧规则）。
  ipblk_net_put net_table "$_tab"
  ipblk_net_put net_upstreams "$(printf '%s' "$_ups" | tr '\n' ',' | sed 's/,$//')"
  ipblk_net_put net_dev "$_dev"
  for _u in $_ups; do
    case "$_u" in *:*) _b=ip6tables ;; *) _b=iptables ;; esac
    command -v "$_b" >/dev/null 2>&1 || continue
    for _pr in udp tcp; do
      "$_b" -w 5 -t nat -D OUTPUT -d "$_u" -p "$_pr" --dport 53 -m owner --uid-owner 0 -j RETURN >/dev/null 2>&1
      "$_b" -w 5 -t nat -I OUTPUT 1 -d "$_u" -p "$_pr" --dport 53 -m owner --uid-owner 0 -j RETURN >/dev/null 2>&1 && _nd=1
      "$_b" -w 5 -t mangle -D OUTPUT -d "$_u" -p "$_pr" --dport 53 -m owner --uid-owner 0 -j MARK --set-mark "$_mk" >/dev/null 2>&1
      "$_b" -w 5 -t mangle -A OUTPUT -d "$_u" -p "$_pr" --dport 53 -m owner --uid-owner 0 -j MARK --set-mark "$_mk" >/dev/null 2>&1 && _mkd=1
    done
  done
  _pref=""; _ok=0; _pi=""
  if [ "$_mkd" != "1" ] && [ "$_nd" != "1" ]; then
    ipblk_net_put net_bypass fail; ipblk_net_put net_note "nat / mangle 都用不了，无法绕开代理"
    ipblk_net_routes_off; ipblk_net_put net_dev "$_dev"; ipblk_net_put net_table "$_tab"
    return 1
  fi
  if [ "$_loc" = "$_cnt" ]; then
    # 上游本来就是本机地址（自检/测试场景）：只用 nat/mangle，不需要策略路由
    _pi=$(ipblk_probe_ip "$(ipblk_net_domain)")
    [ -n "$_pi" ] && ! ipblk_is_bogus_ip "$_pi" && _ok=1
  else
    _r4=0; _r6=0
    for _u in $_ups; do
      case "$_u" in
        *:*) "$_ipb" -6 route add "$_u/128" dev "$_dev" table "$_tab" >/dev/null 2>&1 && _r6=$((_r6 + 1)) ;;
        *)   if [ -n "$_gw" ]; then
               "$_ipb" -4 route add "$_u/32" via "$_gw" dev "$_dev" onlink table "$_tab" >/dev/null 2>&1 && _r4=$((_r4 + 1))
             else
               "$_ipb" -4 route add "$_u/32" dev "$_dev" table "$_tab" >/dev/null 2>&1 && _r4=$((_r4 + 1))
             fi ;;
      esac
    done
    if [ "$_r4" = "0" ] && [ "$_r6" = "0" ]; then
      # 加不了明细路由不代表没救：nat 前置（绕透明 DNS 劫持）本身可能已经够用 → 还是先真解析一次
      _pi=$(ipblk_probe_ip "$(ipblk_net_domain)")
      [ -n "$_pi" ] && ! ipblk_is_bogus_ip "$_pi" && _ok=1
    else
      _u4=""
      for _u in $_ups; do case "$_u" in *:*) ;; *) _u4="$_u"; break ;; esac; done
      [ -n "$_u4" ] || _u4=$(printf '%s\n' $_ups | head -1)
      for _p in 1000 500 100 8000 4000; do
        "$_ipb" rule add fwmark "$_mk/0xffff" lookup "$_tab" pref "$_p" >/dev/null 2>&1 || continue
        # 1.4.2-fix26：先看内核路由（带 mark 是否从物理口出），再顺手记一次解析结果
        if ipblk_route_ok "$_u4" "$_mk" "$_dev"; then
          _pi=$(ipblk_probe_ip "$(ipblk_net_domain)" 2>/dev/null)
          _ok=1; _pref="$_p"; break
        fi
        _pi=$(ipblk_probe_ip "$(ipblk_net_domain)")
        if [ -n "$_pi" ] && ! ipblk_is_bogus_ip "$_pi"; then _ok=1; _pref="$_p"; break; fi
        "$_ipb" rule del pref "$_p" >/dev/null 2>&1
      done
    fi
  fi
  ipblk_net_put net_dev "$_dev"; ipblk_net_put net_table "$_tab"; ipblk_net_put net_gw "$_gw"
  ipblk_net_put net_src "$_src"; ipblk_net_put net_nat "$_nd"; ipblk_net_put net_mark "$_mkd"
  ipblk_net_put net_pref "$_pref"
  if [ "$_ok" = "1" ]; then
    ipblk_net_put net_bypass on; ipblk_net_put net_hijacked 0; ipblk_net_put net_active 1
    if [ -n "$_pref" ]; then _eg="$_dev（表 $_tab / pref $_pref）"; else _eg="$_dev（nat 前置）"; fi
    ipblk_net_put net_egress "$_eg"; ipblk_net_put net_note "-"
    ipblk_log "代理旁路：DNS 从 $_dev 出去（$_eg，nat=$_nd mark=$_mkd），探针 $(ipblk_net_domain)→$_pi"
    return 0
  fi
  ipblk_net_bypass_off >/dev/null 2>&1
  ipblk_net_put net_bypass fail; ipblk_net_put net_hijacked 1; ipblk_net_put net_active 0
  ipblk_net_put net_egress "仍走代理（没有一条物理出口生效）"
  ipblk_net_put net_note "nat/mangle/策略路由都挂了，仍然拿到假地址（$(ipblk_net_domain)→${_pi:-无应答}）"
  ipblk_log "代理旁路：全部尝试失败，DNS 仍被代理劫持"
  return 1
}
ipblk_net_bypass_off() {
  # fix54r2 (P1-18): 删 ip rule 前校验 lookup 表与落盘记录一致（记录缺失时
  # 只认 5199/5299/5399/5499 白名单表）；nat/mangle 规则按 -S OUTPUT 枚举
  # 删除，改过上游后旧上游的规则也能清掉，不只清当前 config 的上游。
  _ipb=$(ipblk_ip) || return 0
  _mk=$(ipblk_net_mark)
  _rec_tab=$(ipblk_net_get net_table)
  while :; do
    _rule=$("$_ipb" rule show 2>/dev/null | grep "fwmark $_mk" | head -1)
    [ -n "$_rule" ] || break
    _pr=$(printf '%s' "$_rule" | sed -n 's/^\([0-9][0-9]*\):.*/\1/p')
    _lk=$(printf '%s' "$_rule" | sed -n 's/.*lookup \([^ ]*\).*/\1/p')
    case "$_rec_tab" in
      5199|5299|5399|5499) [ "$_lk" = "$_rec_tab" ] || break ;;
      *) case "$_lk" in 5199|5299|5399|5499) ;; *) break ;; esac ;;
    esac
    [ -n "$_pr" ] || break
    "$_ipb" rule del pref "$_pr" >/dev/null 2>&1 || break
  done
  ipblk_net_routes_off
  # 枚举删除 nat RETURN / mangle MARK 的 53 端口 uid0 规则（含旧上游残留）
  for _b in iptables ip6tables; do
    command -v "$_b" >/dev/null 2>&1 || continue
    for _tbl in nat mangle; do
      while :; do
        _num=$("$_b" -w 5 -t "$_tbl" -S OUTPUT 2>/dev/null | awk -v tbl="$_tbl" '
          $1 == "-A" && $2 == "OUTPUT" {
            n++
            if ($0 ~ /--dport 53/ && $0 ~ /--uid-owner 0/ && $0 ~ /-d /) {
              if (tbl == "nat" && $0 ~ /-j RETURN$/) { print n; exit }
              if (tbl == "mangle" && $0 ~ /-j MARK/ && ($0 ~ /51b0/ || $0 ~ /20912/)) { print n; exit }
            }
          }')
        case "$_num" in ''|*[!0-9]*) break ;; esac
        "$_b" -w 5 -t "$_tbl" -D OUTPUT "$_num" >/dev/null 2>&1 || break
      done
    done
  done
  ipblk_net_put net_active 0
  return 0
}
# 兜底过滤：万一还是进来了假地址 / 不可路由地址，直接从清单和缓存里剔掉（免得白占 IPBLK_MAX 条上限）
ipblk_net_filter() {
  # fix55: mtime+size 戳——清单与 ipcache 都没变就直接返回。旧版
  # 每分钟 tick 都逐行重写 ipblock.list（每行一个 tr fork）+ awk
  # 重写 ipcache 并无条件 mv，mtime 每分钟刷新还连带触发下游
  # 到期/重灌判定。过滤改 awk 一遍；写 tmp 后内容无变化不 mv。
  _lf=$(ipblk_list); _cf="$DATA/ipcache.tsv"; _fd=0; _cfd=0
  _nf_sig="$(stat -c '%Y-%s' "$_lf" 2>/dev/null)|$(stat -c '%Y-%s' "$_cf" 2>/dev/null)"
  _nf_stamp="$DATA/.netfilter.stamp"
  if [ -f "$_nf_stamp" ]; then
    read -r _nf_prev < "$_nf_stamp" 2>/dev/null
    if [ "$_nf_prev" = "$_nf_sig" ] && [ -n "$(ipblk_net_get net_fake)" ]; then
      return 0
    fi
  fi
  if [ -s "$_lf" ]; then
    _tmp="$_lf.tmp.$$"
    awk -v dropfile="$_tmp.drop" '
      function bogus(ip,   low,m) {
        # 与 ipblk_is_bogus_ip 同步——大写 v6、::ffff:127.*、TEST-NET、240/4
        if (ip == "") return 1
        low = tolower(ip)
        if (index(low, ":") > 0) {
          if (low == "::" || low == "::1" || low ~ /^0:/ || low ~ /^(fc|fd|ff)/ || low ~ /^fe[89ab]/ || low ~ /^2001:db8:/ || low ~ /^64:ff9b::/) return 1
          if (low ~ /^::ffff:/) { m = substr(low, 8); if (index(m, ".") > 0) return bogus(m); if (m ~ /^(7f|a00|c0a8|a9fe|c612|c613)/) return 1 }
          return 0
        }
        if (low ~ /^(0\.|10\.|127\.|169\.254\.|192\.168\.|198\.18\.|198\.19\.|255\.)/) return 1
        if (low ~ /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/) return 1
        if (low ~ /^(22[4-9]\.|23[0-9]\.|24[0-9]\.|25[0-5]\.)/) return 1
        if (low ~ /^100\.(6[4-9]|[7-9][0-9]|1[0-2][0-7])\./) return 1
        if (low ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) return 1
        return 0
      }
      /^#/ || NF == 0 { print; next }
      NF < 2 || bogus($2) { dropped++; next }
      { printf "%s\t%s\n", $1, $2 }
      END { print dropped + 0 > dropfile }
    ' "$_lf" > "$_tmp" 2>/dev/null
    _arc=$?
    if [ "$_arc" -eq 0 ] && [ -f "$_tmp" ]; then
      read -r _fd < "$_tmp.drop" 2>/dev/null; case "$_fd" in ''|*[!0-9]*) _fd=0 ;; esac
      if cmp -s "$_tmp" "$_lf" 2>/dev/null; then rm -f "$_tmp" 2>/dev/null
      else mv "$_tmp" "$_lf" 2>/dev/null || rm -f "$_tmp" 2>/dev/null; fi
    else
      ipblk_log "net_filter 清单 awk 失败 rc=$_arc，保留原清单"
      rm -f "$_tmp" 2>/dev/null; _fd=0
    fi
    rm -f "$_tmp.drop" 2>/dev/null
  fi
  if [ -s "$_cf" ]; then
    _tmp="$_cf.tmp.$$"
    awk -v now="$(date +%s)" -v dropfile="$_tmp.drop" 'BEGIN{FS="\t"}
      function bogus(ip,   low,m) {
        # 与 ipblk_is_bogus_ip 同步——大写 v6、::ffff:127.*、TEST-NET、240/4
        if (ip == "") return 1
        low = tolower(ip)
        if (index(low, ":") > 0) {
          if (low == "::" || low == "::1" || low ~ /^0:/ || low ~ /^(fc|fd|ff)/ || low ~ /^fe[89ab]/ || low ~ /^2001:db8:/ || low ~ /^64:ff9b::/) return 1
          if (low ~ /^::ffff:/) { m = substr(low, 8); if (index(m, ".") > 0) return bogus(m); if (m ~ /^(7f|a00|c0a8|a9fe|c612|c613)/) return 1 }
          return 0
        }
        if (low ~ /^(0\.|10\.|127\.|169\.254\.|192\.168\.|198\.18\.|198\.19\.|255\.)/) return 1
        if (low ~ /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/) return 1
        if (low ~ /^(22[4-9]\.|23[0-9]\.|24[0-9]\.|25[0-5]\.)/) return 1
        if (low ~ /^100\.(6[4-9]|[7-9][0-9]|1[0-2][0-7])\./) return 1
        if (low ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) return 1
        return 0
      }
      /^#/ || NF < 2 { print; next }
      {
        ip = $2; eqt = $3
        if (ip == "0.0.0.0" || ip == "::") { if (eqt ~ /^[0-9]+$/ && eqt + 0 <= now) { dropped++; next } print; next }
        if (bogus(ip)) { dropped++; next }
        print
      }
      END { print dropped + 0 > dropfile }' "$_cf" > "$_tmp" 2>/dev/null
    _arc=$?
    # fix54r2: awk 失败不覆盖缓存（旧逻辑无条件 mv，awk 挂了就把 ipcache 清空）
    if [ "$_arc" -eq 0 ] && [ -f "$_tmp" ]; then
      read -r _cfd < "$_tmp.drop" 2>/dev/null; case "$_cfd" in ''|*[!0-9]*) _cfd=0 ;; esac
      if cmp -s "$_tmp" "$_cf" 2>/dev/null; then rm -f "$_tmp" 2>/dev/null
      else mv "$_tmp" "$_cf" 2>/dev/null || rm -f "$_tmp" 2>/dev/null; fi
    else
      ipblk_log "fix54r2: net_filter 缓存 awk 失败 rc=$_arc，保留原 ipcache"
      rm -f "$_tmp" 2>/dev/null
      _cfd=0
    fi
    rm -f "$_tmp.drop" 2>/dev/null
  fi
  ipblk_net_put net_fake "$_fd"
  ipblk_net_put net_fake_cache "$_cfd"
  # 戳记过滤后的 mtime+size，下轮没变直接返回
  printf '%s\n' "$(stat -c '%Y-%s' "$_lf" 2>/dev/null)|$(stat -c '%Y-%s' "$_cf" 2>/dev/null)" > "$_nf_stamp" 2>/dev/null
  [ "$_fd" -gt 0 ] && ipblk_log "过滤假地址：清单里剔掉 $_fd 条（缓存 $_cfd 条）"
  return 0
}
# 自检：把「不带旁路」和「带旁路」两条路都真的跑一遍，直接给出结论
ipblk_netcheck() {
  _bin=$(ipblk_bin); _pd=$(ipblk_net_domain)
  echo "ipblk-netcheck 解析链路自检"
  echo "建表器：$_bin"
  _ipb=$(ipblk_ip) && echo "ip 命令：$_ipb" || echo "ip 命令：缺失（旁路不可用）"
  echo "虚拟接口：$(ipblk_net_vpns)"
  _np=$(ipblk_net_probe) && { set -- $_np; echo "物理网络：dev=$2 table=$1 gw=$3"; } || echo "物理网络：没找到（可能全部流量都被代理接管）"
  echo "上游：$(ipblk_upstreams | tr '\n' ' ')"
  ipblk_net_bypass_off >/dev/null 2>&1
  _d=$(ipblk_probe_ip "$_pd")
  _db=2; ipblk_is_bogus_ip "$_d" && _db=1
  echo "不带旁路解析 $_pd → ${_d:-（没解析到）}$([ "$_db" = "1" ] && echo '   ← 假地址/不可路由：查询被代理劫持')"
  ipblk_net_bypass_on >/dev/null 2>&1
  _b=$(ipblk_probe_ip "$_pd")
  _bb=2; ipblk_is_bogus_ip "$_b" && _bb=1
  ipblk_net_put net_probe_direct "$_d"
  ipblk_net_put net_probe_bypass "$_b"
  ipblk_net_put net_probe_domain "$_pd"
  echo "带旁路解析   $_pd → ${_b:-（没解析到）}$([ "$_bb" = "2" ] && echo '   ← 真实地址：旁路生效')"
  _nb=$(ipblk_net_get net_bypass); _nd=$(ipblk_net_get net_dev); _nt=$(ipblk_net_get net_table)
  echo "旁路状态：${_nb:-未知}$([ -n "$_nd" ] && echo "（dev=$_nd table=$_nt）")"
  [ -n "$(ipblk_net_get net_note)" ] && [ "$(ipblk_net_get net_note)" != "-" ] && echo "旁路备注：$(ipblk_net_get net_note)"
  if [ "$_db" = "1" ] && [ "$_bb" = "2" ]; then
    echo "结论：代理确实会劫持解析，旁路有效——正式建表会走旁路。"
  elif [ "$_db" = "2" ] && [ "$_bb" = "2" ]; then
    echo "结论：现在解析结果本来就是真实地址（代理可能没劫持 DNS，或 fake-ip 已关）。"
  else
    echo "结论：代理已切到 redir-host，被拦域名直接返回空解析（NXDOMAIN，这里显示「没解析到」），
不再返回 198.18 假地址；代码里的 fake-ip 判断只作为旧模式兼容保留，零星 8 个属残留，不影响建表。"
  fi
  _keep_bypass=$(ipblk_net_get net_bypass); _keep_hi=$(ipblk_net_get net_hijacked); _keep_eg=$(ipblk_net_get net_egress)
  _keep_note=$(ipblk_net_get net_note); _keep_pref=$(ipblk_net_get net_pref)
  ipblk_net_bypass_off >/dev/null 2>&1
  ipblk_net_put net_bypass "$_keep_bypass"; ipblk_net_put net_hijacked "$_keep_hi"; ipblk_net_put net_egress "$_keep_eg"
  ipblk_net_put net_note "$_keep_note"; ipblk_net_put net_pref "$_keep_pref"
  echo "（自检结束，探路规则与临时文件都已清掉）"
  return 0
}

ipblk_doh_merge() { # 把 DoH 解析结果（data/doh.cache）并进 IP 清单（建表器不看这个文件）
  _df="$DATA/doh.cache"; _lf=$(ipblk_list)
  [ -s "$_df" ] && [ -f "$_lf" ] || return 0
  # fix55: mtime+size 戳——doh.cache 与清单都没变不重复 sort 全清单
  _dm_sig="$(stat -c '%Y-%s' "$_df" 2>/dev/null)|$(stat -c '%Y-%s' "$_lf" 2>/dev/null)"
  _dm_stamp="$DATA/.dohmerge.stamp"
  if [ -f "$_dm_stamp" ]; then
    read -r _dm_prev < "$_dm_stamp" 2>/dev/null
    [ "$_dm_prev" = "$_dm_sig" ] && return 0
  fi
  _dnw=$(date +%s)
  # fix54r2: DoH 缓存并入前同样只收 IP 字符集、临时名带 $$、结果非空才替换
  { head -1 "$_lf"
    { tail -n +2 "$_lf"; awk -F'\t' -v n="$_dnw" '$1=="b" && $3+0 > n && $2 ~ /^[0-9a-fA-F:.]+$/ && $2 !~ /:::/ && $2 !~ /\.\./ { print (index($2, ":") > 0 ? "6" : "4") "\t" $2 }' "$_df" 2>/dev/null; } | sort -u
  } > "$_lf.dh.$$" 2>/dev/null
  if [ -s "$_lf.dh.$$" ] && ! cmp -s "$_lf.dh.$$" "$_lf" 2>/dev/null; then
    mv "$_lf.dh.$$" "$_lf" 2>/dev/null || rm -f "$_lf.dh.$$"
  else
    rm -f "$_lf.dh.$$" 2>/dev/null
  fi
  printf '%s\n' "$(stat -c '%Y-%s' "$_df" 2>/dev/null)|$(stat -c '%Y-%s' "$_lf" 2>/dev/null)" > "$_dm_stamp" 2>/dev/null
  return 0
}
ipblk_sync_locked() {
  if ! ipblk_master_enabled; then
    ipblk_app_off
    ipblk_rules_off >/dev/null 2>&1; ipblk_ipt_off_all >/dev/null 2>&1; return 0
  fi
  ipblk_doh_merge >/dev/null 2>&1
  # 档位是这一层唯一的事实来源：只有「IP 拦截」(2) 才工作。
  # r60: 按应用 uid 链独立于档位，sync 直调（iprev-sync）也要对齐。
  ipblk_app_sync >/dev/null 2>&1
  [ "$(ipblk_enabled)" = "1" ] || { ipblk_rules_off >/dev/null 2>&1; ipblk_ipt_off_all >/dev/null 2>&1; ipblk_app_sync >/dev/null 2>&1; return 0; }
  _bk=$(ipblk_backend)
  if [ "$_bk" = "none" ]; then
    ipblk_app_sync >/dev/null 2>&1 # r60: IP 后端全挂时 uid 专用链仍尽量生效
    # fix54r2: 后端不行只落盘原因、记状态，不写回 IPBLK_MODE=1 改用户档位
    # （面板下拉下方与卡里红字都读这条原因；修好后下轮 sync 自动清）。
    ipblock_fallback "无可用后端（$(ipblk_backend_all_why)）：IP 层降级，UDP443 由守护 QUIC 解析兜底，档位保持 2"
    return 0
  fi
  ipblock_fallback_clear
  _f=$(ipblk_list)
  _ap=$(ipblk_apply_file)
  # apply 文件内建一次读齐（旧版每字段 grep|cut 两 fork，sync 每分钟跑）
  _last_hash=""; _bk_last=""; _cap_last=""; _ap_class=""; _ap_tot=0; _ap_ok=""; _ap_app=""
  if [ -f "$_ap" ]; then
    while IFS='=' read -r _ak _av || [ -n "$_ak" ]; do
      case "$_ak" in
        list_hash) _last_hash=${_av%"$_CR"} ;;
        backend) _bk_last=${_av%"$_CR"} ;;
        max) _cap_last=${_av%"$_CR"} ;;
        state_class) _ap_class=${_av%"$_CR"} ;;
        applied_total) _ap_tot=${_av%"$_CR"} ;;
        apply_ok) _ap_ok=${_av%"$_CR"} ;;
        app_sig) _ap_app=${_av%"$_CR"} ;;
      esac
    done < "$_ap" 2>/dev/null
  fi
  case "$_ap_tot" in ''|*[!0-9]*) _ap_tot=0 ;; esac
  _sc=$(ipblk_scope); _sc_last=""; [ -f "$(ipblk_scope_file)" ] && read -r _sc_last < "$(ipblk_scope_file)" 2>/dev/null
  _cap=$(ipblk_max)
  _list_n=$(ipblk_list_total)
  # fix54r10/r23: off 墓碑/applied=0/apply_ok!=1/error/applying
  # 一律不健康，必须真 apply，不许走任何早退。
  _ap_healthy=1
  if [ "$_list_n" -gt 0 ] && { [ "$_ap_tot" -le 0 ] || [ "$_ap_ok" != "1" ]; }; then _ap_healthy=0; fi
  case "$_ap_class" in off|error|applying) _ap_healthy=0 ;; esac
  if [ "$_bk" != "$_bk_last" ]; then
    ipblk_log "后端切换 ${_bk_last:-none} -> $_bk，强制重灌"
    rm -f "$DATA/.ipblk.counts.4" "$DATA/.ipblk.counts.6" 2>/dev/null
  fi
  # fix55: 验证戳——清单（mtime+size）/后端/scope/上限/链名/applied
  # 都没变且 10 分钟内验过（rules_state 全表扫 OUTPUT 确认跳转在位
  # 或刚 apply 成功），跳过 -S 全表导出、cksum 与计数。任一变化
  # 或戳过期就真验；跳转被外力清掉最迟 10 分钟被发现重灌。
  _app_sig=$(ipblk_app_sig)
  _sy_sig="$(stat -c '%Y-%s' "$_f" 2>/dev/null)|$_bk|$_sc|$_cap|$(ipblk_ichain4)|$(ipblk_ichain6)|$_ap_tot|$_app_sig"
  _sy_stamp="$DATA/.ipblk.syncstamp"
  _sy_now=$(date '+%s' 2>/dev/null); case "$_sy_now" in ''|*[!0-9]*) _sy_now=0 ;; esac
  if [ "$_ap_healthy" = "1" ] && [ "$_bk" = "$_bk_last" ] && [ "$_sc" = "$_sc_last" ] && [ "$_cap" = "$_cap_last" ] && [ -f "$_sy_stamp" ]; then
    read -r _sy_at _sy_prev < "$_sy_stamp" 2>/dev/null
    case "$_sy_at" in ''|*[!0-9]*) _sy_at=0 ;; esac
    if [ "$_sy_prev" = "$_sy_sig" ] && [ "$_sy_now" -gt 0 ] \
       && [ $((_sy_now - _sy_at)) -ge 0 ] && [ $((_sy_now - _sy_at)) -lt 600 ]; then
      return 0
    fi
  fi
  _now_hash=""
  [ -f "$_f" ] && _now_hash=$(cksum "$_f" 2>/dev/null | awk '{print $1"-"$2}')
  _rs=$(ipblk_rules_state 4)
  # fix54r2 (P1-12): v6 链缺失也修复——清单有 v6 且 ip6tables 可用但 v6 跳转
  # 不在，就不能因为 v4 正常而跳过 apply
  _rs6=1
  if [ "$(ipblk_ipt6_cached)" = "1" ]; then
    _l6n=$(awk -F'\t' '$1=="6" && $2!=""{n++} END{print n+0}' "$_f" 2>/dev/null)
    case "$_l6n" in ''|*[!0-9]*) _l6n=0 ;; esac
    if [ "$_l6n" -gt 0 ]; then _rs6=$(ipblk_rules_state 6); fi
  fi
  # r60: app_rules 变了（签名与上次 apply 落盘不一致）必须重灌入口链，
  # 否则入口 owner 规则停在旧 uid 上（专用链已即时对齐，入口靠这里）。
  if [ "$_ap_healthy" = "1" ] && [ "$_now_hash" = "$_last_hash" ] && [ "$_rs" = "1" ] && [ "$_rs6" = "1" ] && [ "$_sc" = "$_sc_last" ] \
     && [ "$_bk" = "$_bk_last" ] && [ "$_cap" = "$_cap_last" ] && [ "$_app_sig" = "$_ap_app" ]; then
    printf '%s %s\n' "$_sy_now" "$_sy_sig" > "$_sy_stamp" 2>/dev/null
    return 0
  fi
  # fix54r2 (P1-12): 只 apply 一次（旧逻辑无条件连跑两遍，双倍灌链）
  ipblk_apply
  _ap_rc=$?
  _ap_tot2=$(grep -m1 '^applied_total=' "$_ap" 2>/dev/null | cut -d= -f2-)
  case "$_ap_tot2" in ''|*[!0-9]*) _ap_tot2=0 ;; esac
  if [ "$(ipblk_list_total)" -gt 0 ] && [ "$_ap_tot2" -le 0 ]; then
    ipblk_log "sync 灌装后 applied=0 backend=$_bk rc=$_ap_rc（如实 error，下轮重试）"
    _cls2=$(grep -m1 '^state_class=' "$_ap" 2>/dev/null | cut -d= -f2-)
    _err2=$(grep -m1 '^apply_error=' "$_ap" 2>/dev/null | cut -d= -f2-)
    if [ -n "$_err2" ]; then ipblk_log "sync 灌装失败原因：$_err2"
    else case "$_cls2" in error) ;; *) ipblk_apply_mark error "IP 层灌装失败 applied=0 backend=$_bk（下轮 tick 自动重试）" ;; esac; fi
    return 1
  fi
  [ "$_ap_rc" = "0" ] || return 1
  # fix54r2: scope 落盘，上面 _sc_last 的比较才有意义（旧逻辑从不写、恒不相等）
  printf '%s\n' "$_sc" > "$(ipblk_scope_file)" 2>/dev/null
  # apply 内 net_filter 可能改过清单，hash 按落盘后现算
  [ -f "$_f" ] && _now_hash=$(cksum "$_f" 2>/dev/null | awk '{print $1"-"$2}')
  if [ -f "$_ap" ]; then
    grep -v '^list_hash=' "$_ap" > "$_ap.tmp.$$" 2>/dev/null
    printf 'list_hash=%s\n' "$_now_hash" >> "$_ap.tmp.$$" 2>/dev/null
    mv -f "$_ap.tmp.$$" "$_ap" 2>/dev/null || rm -f "$_ap.tmp.$$" 2>/dev/null
  fi
  # fix55: apply 成功即已验证，写戳供下 10 分钟跳过全表扫
  _sy_sig="$(stat -c '%Y-%s' "$_f" 2>/dev/null)|$_bk|$_sc|$_cap|$(ipblk_ichain4)|$(ipblk_ichain6)|$_ap_tot2|$(ipblk_app_sig)"
  printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$_sy_sig" > "$_sy_stamp" 2>/dev/null
  return 0
}

# fix54r10: sync 单飞锁。customize 后台 sync、service tick ensure、
# restart 后重灌、worker 完成 sync 可能并发，双灌链/apply 互踩。
# 拿不到锁等最多约 10s（对方灌完本轮早退判定自然成立），锁主已死
# 或锁龄 >180s 回收。
ipblk_sync() {
  _sl="$DATA/ipblk.sync.lock"
  _stok="$$-$(date '+%s' 2>/dev/null)"
  _sw=0
  while ! mkdir "$_sl" 2>/dev/null; do
    _sowner=$(cat "$_sl/owner" 2>/dev/null); _spid=${_sowner%%-*}
    case "$_spid" in ''|*[!0-9]*) _spid=0 ;; esac
    _sage=$(( $(date '+%s' 2>/dev/null || echo 0) - $(stat -c %Y "$_sl" 2>/dev/null || echo 0) ))
    # fix54r26: owner 缺失/畸形(_spid=0)立即回收(kill -0 0 查的是进程组永远成功,旧逻辑永不回收);锁主已死立即回收
    if [ "$_spid" = "0" ] || [ "$_sage" -gt 180 ] || ! kill -0 "$_spid" 2>/dev/null; then
      ipblk_log "sync 锁回收 owner_pid=$_spid age=${_sage}s"
      rm -rf "$_sl" 2>/dev/null; continue
    fi
    [ "$_sw" -ge 20 ] && { ipblk_log "sync 锁等待超时 owner_pid=$_spid age=${_sage}s（对方灌装中），本轮如实失败下轮重试"; return 1; }
    sleep 0.5 2>/dev/null || sleep 1
    _sw=$((_sw + 1))
  done
  printf '%s\n' "$_stok" > "$_sl/owner" 2>/dev/null
  ipblk_sync_locked
  _src=$?
  [ "$(cat "$_sl/owner" 2>/dev/null)" = "$_stok" ] && rm -rf "$_sl" 2>/dev/null
  return $_src
}

ipblk_neg_seed() { # 把上一轮没解析出来的域名写一条短期负缓存（0.0.0.0 标记），下轮只重试过期项
  # fix54r2 (P1-15): doh 锁移 $DATA 且带过期——mkdir 锁+owner token，锁龄 >1800s
  # 或锁主已死可回收（旧逻辑 /data/local/tmp 普通文件锁，被杀后永久卡死 DoH 填充）
  if [ "$(cfg_get_or IPBLOCK_DOH 0)" = "1" ] && [ -x "$MODDIR/dohfill.sh" ]; then
    _dl="$DATA/nora_doh.lock"; _ds="$DATA/nora_doh.stamp"
    _dage=$(( $(date +%s 2>/dev/null || echo 0) - $(stat -c %Y "$_ds" 2>/dev/null || echo 0) ))
    if [ "$_dage" -gt 1200 ]; then
      if [ -d "$_dl" ]; then
        _downer=$(cat "$_dl/owner" 2>/dev/null); _dpid=${_downer%%-*}
        case "$_dpid" in ''|*[!0-9]*) _dpid=0 ;; esac
        _dlage=$(( $(date +%s 2>/dev/null || echo 0) - $(stat -c %Y "$_dl" 2>/dev/null || echo 0) ))
        if [ "$_dlage" -gt 1800 ] || ! kill -0 "$_dpid" 2>/dev/null; then rm -rf "$_dl" 2>/dev/null; fi
      fi
      if mkdir "$_dl" 2>/dev/null; then
        _dtok="$$-$(date +%s 2>/dev/null)"
        printf '%s\n' "$_dtok" > "$_dl/owner" 2>/dev/null
        ( exec </dev/null; nora_close_fds; sh "$MODDIR/dohfill.sh" >>"$DATA/doh.log" 2>&1
          date +%s > "$DATA/nora_doh.stamp" 2>/dev/null
          [ "$(cat "$DATA/nora_doh.lock/owner" 2>/dev/null)" = "$_dtok" ] && rm -rf "$DATA/nora_doh.lock" 2>/dev/null
        ) >/dev/null 2>&1 &
      fi
    fi
  fi
  _ck="$DATA/ipcache.tsv"; _bl="$LISTDIR/blocklist.txt"

  # 1.4.2-fix54：负缓存默认开启。原先这一行要求 config 里 IPBLOCK_NEG_SEED=1，
  # 而真机 config 写的是 0，于是每轮刷新都把 10.9 万域名重新查一遍（fail 占 96%）。
  # 要关就写 IPBLOCK_NEG_FORCE=0。另：上一轮若是 budget_exhausted，说明有一批
  # 域名根本没轮到查，此时不能把它们记成「失败」，否则会被负缓存长期跳过。
  [ "$(cfg_get_or IPBLOCK_NEG_FORCE 1)" = "0" ] && return 0
  # fix54r35: 只给刚跑完的真解析轮次收尾：本轮 queried=0（没查过/
  # 全命中）或 budget_exhausted（没轮到的不算失败）都不种。旧逻辑
  # 解析前种、且只看上一轮 prev，新域名从未被查就被种成负缓存。
  _ns_log="$DATA/ipblk.refresh.log"
  [ -f "$_ns_log" ] || return 0
  grep -q budget_exhausted "$_ns_log" 2>/dev/null && return 0
  _ns_q=$(sed -n 's/.*queried=\([0-9][0-9]*\).*/\1/p' "$_ns_log" 2>/dev/null | head -1)
  case "$_ns_q" in ''|0) return 0 ;; esac
  grep -qE '^[ab]\t[1-9]' "$DATA/ipcache.tsv" 2>/dev/null || return 0

  # 1.4.2-fix54：上一轮若已出现假地址（出口被代理接管），也不许把失败种进负缓存，
  # 否则真实域名会被当成「解析不出来」长期跳过。
  case "$(ipblk_net_get net_fake)" in ''|0) ;; *) return 0 ;; esac
  [ -f "$_ck" ] && [ -f "$_bl" ] || return 0

  # fix55-taskB: 负缓存重试提速 1h+rand24h -> 30min+rand6h。失败域
  # (占九成)旧口径最长 25h 不重试, IP 基数长期缺口; 新口径仍有
  # 抖动摊开、且受刷新间隔/worker 锁门控, 不会同刻刷爆上游。
  # 这两键不在默认 config 表里, 改 shell 默认对存量机直接生效。
  _now=$(date +%s); _ttl=$(cfg_get_or IPBLOCK_NEG_TTL_S 1800); case "$_ttl" in ''|*[!0-9]*) _ttl=1800 ;; esac
  _jit=$(cfg_get_or IPBLOCK_NEG_JITTER_S 21600); case "$_jit" in ''|*[!0-9]*) _jit=21600 ;; esac
  # fix54r46: 剥 $important 的 ! 标记、跳注释行（旧版把 !domain 与 # 都种成负缓存垃圾行）
  awk -F'\t' -v n="$_now" -v t="$_ttl" -v j="$_jit" 'FNR==NR{ if($0 !~ /^#/ && NF>=4) seen[$4]=1; next } { d=$1; sub(/^!/, "", d); if(d!="" && d !~ /^#/ && !(d in seen)){ seen[d]=1; printf "b\t0.0.0.0\t%d\t%s\n", n+t+int(rand()*j), d } }' "$_ck" "$_bl" > "$DATA/.neg.new" 2>/dev/null
  [ -s "$DATA/.neg.new" ] && cat "$DATA/.neg.new" >> "$_ck"
  rm -f "$DATA/.neg.new" 2>/dev/null
  return 0
}

# 面板「立即刷新」（1.4.2-fix29）：改成后台跑。117k 域名一轮 90 秒以上，同步等会被超时护掉，
# 进程死掉后清单与 iptables 都不会落盘，面板就只能看到 0。这里只拉起后台并立刻返回，
# 日志写 ipblk.refresh.log，完成写 ipblk.refresh.done，面板按 ipblk_build_last_run 变化判断成功。

# 1.4.2-fix54：解析出口体检。真机实测（busybox nslookup 直连）：
#   223.5.5.5  -> doubleclick.net 得真实 192.178.163.x，可用
#   119.29.29.29 -> ad.doubleclick.net 得 198.18.0.190，是 tun 假地址，被代理接管
# 面板那句「解析被代理劫持、滤掉 9535 个」就是 UPSTREAM2 造成的。这里用金丝雀
# 域名把 config 里的出口和两个公共 DNS 各探一次，只留回真实地址的，写进 env，
# 后面的 ipblk_upstreams / 旁路路由 / nora-ipblock 都用挑出来的出口。
ipblk_dns_egress_pick() {
  command -v busybox >/dev/null 2>&1 || { ipblk_log "dns egress: 没有 busybox，跳过出口体检"; return 1; }
  _canary=$(ipblk_net_domain)
  # fix54r2: 金丝雀域名与上游值都先校验，防选项注入进 nslookup 参数
  case "$_canary" in ''|*[!A-Za-z0-9._-]*) ipblk_log "dns egress: 探针域名非法，跳过体检"; return 1 ;; esac
  # fix54r2: 不再拿境外 DNS（8.8.8.8/1.1.1.1）静默兜底——候选只用 config 上游
  # 与国内公共 DNS；全不可用就保持 config 原样并记日志，不悄悄换出口。
  _cands="$(cfg_get_or IPBLOCK_UPSTREAM 223.5.5.5) $(cfg_get_or IPBLOCK_UPSTREAM2 119.29.29.29) 223.5.5.5 119.29.29.29"
  _good=""
  for _u in $_cands; do
    case " $_good " in *" $_u "*) continue ;; esac
    ipblk_valid_ip "$_u" || { ipblk_log "dns egress probe: 上游值非法已跳过: $_u"; continue; }
    # fix54r2: nslookup 加超时（timeout 命令存在时 5s），不卡刷新轮次
    if command -v timeout >/dev/null 2>&1; then
      _r=$(timeout 5 busybox nslookup "$_canary" "$_u" 2>/dev/null | awk '/^Address [0-9]+:/{print $3; exit}')
    else
      _r=$(busybox nslookup "$_canary" "$_u" 2>/dev/null | awk '/^Address [0-9]+:/{print $3; exit}')
    fi
    case "${_r:-}" in
      '') _v=dead ;;
      *) if ipblk_is_bogus_ip "$_r"; then _v=fake; else _v=ok; fi ;;
    esac
    ipblk_log "dns egress probe: $_u -> ${_r:-none} [$_v]"
    [ "$_v" = ok ] && _good="$_good $_u"
  done
  set -- $_good
  if [ $# -eq 0 ]; then
    ipblk_log "dns egress: 没有可用出口（都失败或都回假地址），保持 config 原样，不用境外 DNS 兜底"
    return 1
  fi
  IPBLOCK_UPSTREAM=$1
  if [ $# -ge 2 ]; then IPBLOCK_UPSTREAM2=$2; else IPBLOCK_UPSTREAM2=$1; fi
  export IPBLOCK_UPSTREAM IPBLOCK_UPSTREAM2
  ipblk_log "dns egress: 选用$_good"
  return 0
}
ipblk_domain_base() { # 本轮解析的域名基数（= blocklist 里的有效域名行数）
  _db_f="$LISTDIR/blocklist.txt"
  [ -f "$_db_f" ] || { echo 0; return 0; }
  # fix54r5: 按 mtime+size 缓存——status 每轮扫 11.7 万行是卡顿一环
  # fix54r16: 缓存自愈——签名/计数格式或量级对不上（截断、写坏、
  # toybox stat 不可靠）一律重算并原子重写，不拿残基数建表。
  _db_sig=$(stat -c '%Y-%s' "$_db_f" 2>/dev/null)
  _db_size=${_db_sig##*-}
  case "$_db_size" in ''|*[!0-9]*) _db_size=0 ;; esac
  case "$_db_sig" in *[!0-9-]*|'') _db_sig="" ;; esac
  _db_cf="$DATA/.ipblk.domain_base"
  if [ -n "$_db_sig" ] && [ -f "$_db_cf" ]; then
    read -r _db_cs _db_cn _db_extra < "$_db_cf" 2>/dev/null
    if [ "$_db_cs" = "$_db_sig" ] && [ -z "${_db_extra:-}" ]; then
      case "$_db_cn" in
        ''|*[!0-9]*) ;;
        *)
          # 量级校验：平均每行域名至少 ~16 字节，基数*64<size 必是残缓存
          if [ "$_db_size" -gt 65536 ] && [ $((_db_cn * 64)) -lt "$_db_size" ]; then
            ipblk_log "domain_base 缓存异常（size=$_db_size base=$_db_cn），重算自愈"
          elif [ "$_db_size" -gt 0 ] && [ "$_db_cn" -eq 0 ]; then
            ipblk_log "domain_base 缓存异常（size=$_db_size base=0），重算自愈"
          else
            echo "$_db_cn"; return 0
          fi
          ;;
      esac
    fi
  fi
  _db_n=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$_db_f" 2>/dev/null | wc -l | tr -d ' ')
  case "$_db_n" in ''|*[!0-9]*) _db_n=0 ;; esac
  if [ -n "$_db_sig" ]; then
    printf '%s %s\n' "$_db_sig" "$_db_n" > "$_db_cf.tmp.$$" 2>/dev/null && mv -f "$_db_cf.tmp.$$" "$_db_cf" 2>/dev/null
    rm -f "$_db_cf.tmp.$$" 2>/dev/null
  fi
  echo "$_db_n"
}
ipblk_build_reason() { # 1.4.2-fix54：产出为 0 时说清是哪种 0
  # r69: status_compute 已读过 state/domain_base 时复用，不再
  # grep|cut|tr 五遍 + domain_base 重算
  if [ "${_BF_LOADED:-0}" = "1" ]; then
    _br_base=${_dbb:-0}; case "$_br_base" in ''|*[!0-9]*) _br_base=$(ipblk_domain_base) ;; esac
    _br_q=$_bf_queried; case "$_br_q" in ''|*[!0-9]*) _br_q=0 ;; esac
    _br_i4=$_bf_ips4; case "$_br_i4" in ''|*[!0-9]*) _br_i4=0 ;; esac
    _br_i6=$_bf_ips6; case "$_br_i6" in ''|*[!0-9]*) _br_i6=0 ;; esac
    _br_note=$_bf_note
    _br_last=$_bf_last_run
  else
    _br_base=$(ipblk_domain_base)
    _br_bs="$DATA/ipblock.state"
    _br_q=$(ipblk_build_field "$_br_bs" queried); case "$_br_q" in ''|*[!0-9]*) _br_q=0 ;; esac
    _br_i4=$(ipblk_build_field "$_br_bs" ips4); case "$_br_i4" in ''|*[!0-9]*) _br_i4=0 ;; esac
    _br_i6=$(ipblk_build_field "$_br_bs" ips6); case "$_br_i6" in ''|*[!0-9]*) _br_i6=0 ;; esac
    _br_note=$(ipblk_build_field "$_br_bs" note)
    _br_last=$(ipblk_build_field "$_br_bs" last_run)
  fi
  _br_fake=$(ipblk_net_get net_fake); case "$_br_fake" in ''|*[!0-9]*) _br_fake=0 ;; esac
  _br_ips=$((_br_i4 + _br_i6))
  if [ "$_br_base" -lt 1 ]; then
    echo "域名基数为 0：blocklist.txt 不存在或为空（装完/云端清表后还没更新规则），本轮不会查上游"
    return 0
  fi
  case "$_br_last" in '')
    echo "还没开跑：没有可用的解析记录（点「立即刷新」）"; return 0 ;;
  esac
  if [ "$_br_q" -lt 1 ]; then
    case "$_br_note" in
      no_domains) echo "域名基数为 0，本轮已跳过（不再空转）" ;;
      budget_exhausted) echo "预算截断：还没查到任何域名就到预算，可加大 IPBLOCK_BUDGET_S" ;;
      *) echo "本轮没查任何域名（note=${_br_note:-空}）" ;;
    esac
    return 0
  fi
  if [ "$_br_ips" -lt 1 ]; then
    if [ "$_br_fake" -gt 0 ]; then
      echo "出口返回全是假地址：$_br_fake 个域名拿到 198.18/0.0.0.0/127.x，已逐条剔除（换 IPBLOCK_UPSTREAM）"
    elif [ "$_br_note" = "budget_exhausted" ]; then
      echo "预算截断：查了 $_br_q 个域名，预算用完时还没产出可用地址"
    else
      echo "查了 $_br_q 个域名，全部无解析结果（NXDOMAIN/超时，note=${_br_note:-空}）"
    fi
    return 0
  fi
  echo "解析产出正常：$_br_ips 条"
}
ipblk_empty_guard() { # 只清理旧版死规则，不再绕过 UDP443 判定
  # r69: 锁忙跳过（残留清理不紧急，下轮 guard 再清）
  ipblk_ipt_lock_ok || { echo "empty_guard=off list_ips=0 list_src=lock_busy"; return 0; }
  # r37: 关总开关仍清残留（删除操作不复活），但不扫域名基数。
  # 旧版往 mangle NORA_ADBLOCK 头插 udp443 RETURN 想“清单空时放行”，
  # 但 QUIC NFQUEUE 在 filter 表 NORA_ADBLOCK_REJ，mangle RETURN
  # 绕不过 filter 队列——死规则 + 误导日志。且 IP 清单空不等于
  # 域名黑名单空，QUIC SNI 判定不依赖 IP 清单，不该绕过。现在
  # 恒 want=0：只删旧版留下的 tcp/udp443 RETURN 残留。
  _eg_mode="${1:-auto}"
  _eg_t=$(ipblk_list_total); case "$_eg_t" in ''|*[!0-9]*) _eg_t=0 ;; esac
  if [ "$_eg_t" -eq 0 ]; then _eg_t=$(ipblk_domain_base); case "$_eg_t" in ''|*[!0-9]*) _eg_t=0 ;; esac; fi
  _eg_want=0
  _eg_chg=0
  for _eg_c in iptables ip6tables; do
    command -v "$_eg_c" >/dev/null 2>&1 || continue
    # fix54r2: iptables 调用全加 -w 等锁，不与守护/apply 抢 xtables 锁失败
    "$_eg_c" -w 5 -t mangle -S NORA_ADBLOCK >/dev/null 2>&1 || continue
    # 旧版留下的 tcp/udp443 RETURN 残留顺手清掉（见函数头注释）。
    while "$_eg_c" -w 5 -t mangle -C NORA_ADBLOCK -p tcp --dport 443 -j RETURN >/dev/null 2>&1; do
      "$_eg_c" -w 5 -t mangle -D NORA_ADBLOCK -p tcp --dport 443 -j RETURN >/dev/null 2>&1 || break
      _eg_chg=1
    done
    while "$_eg_c" -w 5 -t mangle -C NORA_ADBLOCK -p udp --dport 443 -j RETURN >/dev/null 2>&1; do
      "$_eg_c" -w 5 -t mangle -D NORA_ADBLOCK -p udp --dport 443 -j RETURN >/dev/null 2>&1 || break
      _eg_chg=1
    done
  done
  if [ "$_eg_want" = "1" ]; then _eg_now=on; else _eg_now=off; fi
  _eg_st="$DATA/ipblk.emptyguard"
  _eg_prev=$(cat "$_eg_st" 2>/dev/null)
  if [ "$_eg_now" != "$_eg_prev" ]; then
    ipblk_log "empty guard: 已停用绕过（清单 $_eg_t 条），udp443 照常进守护队列判定"
    printf '%s\n' "$_eg_now" > "$_eg_st" 2>/dev/null
  fi
  [ "$_eg_chg" = "1" ] && ipblk_log "empty guard: 内核规则已更新（$_eg_now）"
  echo "empty_guard=$_eg_now list_ips=$_eg_t list_src=ipblock.list（解析轮次交替时条数会跳，属正常）"
}

ipblk_shield_worker() { # 1.4.2-fix54：worker 从面板拉起时会寄居在 KSU 应用组，被冻结在 do_freezer_trap
  _pw="$1"
  # fix54r2: pid 先验数字，防把任意字符串拼进 /proc 路径
  case "$_pw" in ''|*[!0-9]*) return 0 ;; esac
  echo -1000 > "/proc/$_pw/oom_score_adj" 2>/dev/null
  for _cg in /sys/fs/cgroup/system/uid_0/cgroup.procs /dev/cpuset/tasks /dev/cpuctl/tasks; do
    [ -w "$_cg" ] || continue
    printf '%s\n' "$_pw" > "$_cg" 2>/dev/null && break
  done
  grep -q . "/proc/$_pw/cgroup" 2>/dev/null && echo "$(nora_now) worker shield: pid=$_pw $(tr '\n' ' ' < "/proc/$_pw/cgroup" 2>/dev/null)" >> "$DATA/ipblk.log" 2>/dev/null
  return 0
}
ipblk_worker_trap() { # 超时/被杀也要在 ipblk.refresh.log 里留话
  _rc=$?
  # fix54r2 (P1-18): worker 退出/被杀时拆旁路、清自己的 pidfile 与 refresh 锁，
  # 不留 nat/MARK/ip rule 常驻（SIGKILL 兜不住，靠 off/boot 清理）。
  ipblk_net_bypass_off >/dev/null 2>&1
  if [ "$(cat "$DATA/ipblk.refresh.pid" 2>/dev/null)" = "$$" ]; then
    rm -f "$DATA/ipblk.refresh.pid" 2>/dev/null
  fi
  _wt_owner=$(cat "$DATA/ipblk.refresh.lock/owner" 2>/dev/null)
  case "$_wt_owner" in "$$"|"$$-"*|*" pid=$$"|*" pid=$$ "*) rm -rf "$DATA/ipblk.refresh.lock" 2>/dev/null ;; esac
  if [ ! -f "$DATA/ipblk.refresh.done" ]; then
    printf 'aborted=1 rc=%s pid=%s at=%s\n' "$_rc" "$$" "$(date '+%Y-%m-%d %H:%M:%S')" > "$DATA/ipblk.refresh.log" 2>/dev/null
  fi
  return 0
}

ipblk_refresh_worker() {
  ipblk_master_enabled || return 0 # r37: 关总开关 worker 不开跑
  # fix54r2 (P1-15/16/17): refresh mkdir 锁防双起。ipblk_refresh 拉起时已占锁
  # 并经 env 传 token，worker 凭 token 接管；直接调 worker 时自己抢锁，
  # 抢不到说明已有 worker 在跑，直接退出。
  _wl="$DATA/ipblk.refresh.lock"
  _wowner=$(cat "$_wl/owner" 2>/dev/null)
  if [ -n "${IPBLK_REFRESH_TOKEN:-}" ] && [ "${_wowner##*token=}" = "$IPBLK_REFRESH_TOKEN" ]; then
    printf 'pid=%s token=%s\n' "$$" "$IPBLK_REFRESH_TOKEN" > "$_wl/owner" 2>/dev/null
  elif mkdir "$_wl" 2>/dev/null; then
    printf 'pid=%s token=direct-%s\n' "$$" "$$" > "$_wl/owner" 2>/dev/null
  else
    _wpid=$(printf '%s' "$_wowner" | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p')
    if [ -n "$_wpid" ] && ipblk_pid_is_worker "$_wpid"; then
      ipblk_log "fix54r2: refresh 已有 worker pid=$_wpid，本次退出防双起"
      return 0
    fi
    rm -rf "$_wl" 2>/dev/null
    mkdir "$_wl" 2>/dev/null || return 0
    printf 'pid=%s token=direct-%s\n' "$$" "$$" > "$_wl/owner" 2>/dev/null
  fi
  echo "$$" > "$DATA/ipblk.refresh.pid" 2>/dev/null
  ipblk_shield_worker $$
  # fix54r2: INT/TERM/HUP 先收尾再退出，EXIT 做旁路/pidfile/锁清理
  trap 'ipblk_worker_trap' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  _bin=$(ipblk_bin)
  [ "$_bin" != "missing" ] || { ipblk_log "refresh skipped: nora-ipblock missing"; return 1; }
  _db_n=$(ipblk_domain_base)
  if [ "$_db_n" -lt 1 ]; then
    # 1.4.2-fix54：名单为空时跑 --refresh 只是空转（真机那轮只查了 20 个域名、ips=0）
    ipblk_log "refresh skipped: 域名基数为 0（blocklist.txt 缺失/为空）"
    printf 'skip=1 reason=no_domains base=0 at=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" > "$DATA/ipblk.refresh.log" 2>/dev/null
    {
      echo "last_run=$(date '+%Y-%m-%d %H:%M:%S')"
      echo "kind=refresh"
      echo "ok=0"
      echo "note=no_domains"
      echo "domains_block=0"
      echo "queried=0"
      echo "query_ok=0"
      echo "query_fail=0"
      echo "fail_domains=0"
      echo "ips4=0"
      echo "ips6=0"
      echo "ips_vetoed=0"
    } > "$DATA/ipblock.state" 2>/dev/null
    if ipblk_master_enabled; then ipblk_sync >/dev/null 2>&1 || true; else ipblk_off >/dev/null 2>&1; fi
    ipblk_empty_guard auto >/dev/null 2>&1
    date '+%s' > "$DATA/ipblk.refresh.done" 2>/dev/null
    # fix54r2: pidfile/锁由 EXIT trap 按归属清理，这里不无条件删
    return 0
  fi
  # fix54r35: neg_seed 移到解析之后（见函数注释）。解析前种负缓存会把
  # 从未查过的新域名（云端扩源 +2.2 万）全种成失败，refresh 全部命中
  # 跳过、queried=0、清单为空——真机 no_cache/生效 4 条的根因。
  ipblk_net_bypass_on >/dev/null 2>&1
  ipblk_dns_egress_pick >/dev/null 2>&1
  IPBLOCK_BUDGET_S=$(cfg_get_or IPBLOCK_BUDGET_S 150)

  IPBLOCK_CONCURRENCY=$(cfg_get_or IPBLOCK_CONCURRENCY 32)
  # 1.4.2-fix54：预算下限 240 秒。真机 config 里 IPBLOCK_BUDGET_S=60，后台这一轮
  # 到 60 秒就 budget_exhausted，117k 域名永远跑不完（上一轮 queried=109664 /
  # fail=108033 就是被它截断的）。刷新已经是后台任务，不受面板超时约束，可以跑满。
  case "$IPBLOCK_BUDGET_S" in ''|*[!0-9]*) IPBLOCK_BUDGET_S=240 ;; esac
  [ "$IPBLOCK_BUDGET_S" -lt 240 ] && IPBLOCK_BUDGET_S=240
  case "$IPBLOCK_CONCURRENCY" in ''|*[!0-9]*) IPBLOCK_CONCURRENCY=96 ;; esac
  # fix54r35: 并发下限 64（存量 config=32 是旧默认，14.8 万域名一轮
  # 太慢；A/AAAA 已并行，96 并发 UDP 查询手机可承受，上限仍 128）
  [ "$IPBLOCK_CONCURRENCY" -lt 64 ] && IPBLOCK_CONCURRENCY=64
  [ "$IPBLOCK_CONCURRENCY" -gt 128 ] && IPBLOCK_CONCURRENCY=128
  export IPBLOCK_BUDGET_S IPBLOCK_CONCURRENCY
  ipblk_log "refresh params: budget=${IPBLOCK_BUDGET_S}s conc=${IPBLOCK_CONCURRENCY} neg_force=$(cfg_get_or IPBLOCK_NEG_FORCE 1)"
  # fix54r2: builder 外层 timeout（预算+60s），卡死不占着 refresh 锁不放
  if command -v timeout >/dev/null 2>&1; then
    _out=$(timeout $((IPBLOCK_BUDGET_S + 60)) "$_bin" -data "$DATA" --refresh 2>&1); _rc=$?
  else
    _out=$("$_bin" -data "$DATA" --refresh 2>&1); _rc=$?
  fi
  ipblk_net_bypass_off >/dev/null 2>&1
  ipblk_net_filter >/dev/null 2>&1
  ipblk_log "refresh rc=$_rc ${_out}"
  case "$_out" in
    *note=kept_old*) ipblk_log "refresh 本轮解析大面积失败/清单将刷小，已保留旧清单不覆盖（下轮自动重试）" ;;
  esac
  printf '%s\n' "$_out" > "$DATA/ipblk.refresh.log" 2>/dev/null
  ipblk_neg_seed >/dev/null 2>&1
  # r37: 刷新途中关总开关，收尾只清理不灌链
  if ipblk_master_enabled; then ipblk_sync >/dev/null 2>&1 || true; else ipblk_off >/dev/null 2>&1; fi
  ipblk_empty_guard auto >/dev/null 2>&1
  date '+%s' > "$DATA/ipblk.refresh.done" 2>/dev/null
  # fix54r2: pidfile/锁/旁路由 EXIT trap 按归属清理
  return 0
}
ipblk_refresh() {
  ipblk_master_enabled || { echo "error: ENABLED!=1（总开关关着，不刷新 IP 层）"; return 1; }
  [ "$(ipblk_enabled)" = "1" ] || {
    echo "error: 当前档位不是「IP 拦截」（在上面的下拉里选第 2 项，卡里的开关也跟着它）"; return 1
  }
  _bin=$(ipblk_bin)
  [ "$_bin" != "missing" ] || { echo "error: nora-ipblock missing"; return 1; }
  _rp="$DATA/ipblk.refresh.pid"
  _rl="$DATA/ipblk.refresh.lock"
  # fix54r2 (P1-15/16/17): mkdir 锁防双起（旧逻辑只看 pidfile，两个并发
  # refresh 都能通过检查双起）；pid 复用用 cmdline 校验，不认无关进程。
  if ! mkdir "$_rl" 2>/dev/null; then
    _rop=$(cat "$_rp" 2>/dev/null)
    case "$_rop" in ''|*[!0-9]*) _rop="" ;; esac
    if [ -z "$_rop" ]; then
      _rop=$(sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' "$_rl/owner" 2>/dev/null)
    fi
    if [ -n "$_rop" ] && ipblk_pid_is_worker "$_rop"; then
      echo "ok refresh_running=1 pid=$_rop"; return 0
    fi
    # 锁主已死或 pid 被复用：回收 stale 锁重试一次
    rm -rf "$_rl" 2>/dev/null; rm -f "$_rp" 2>/dev/null
    mkdir "$_rl" 2>/dev/null || { echo "ok refresh_running=1 pid=${_rop:-unknown}"; return 0; }
  fi
  _rtok="$$-$(date +%s 2>/dev/null)"
  printf 'pid=%s token=%s\n' "$$" "$_rtok" > "$_rl/owner" 2>/dev/null
  # 1.4.2-fix54：留一份上轮日志，供负缓存判定 budget_exhausted 用。
  [ -f "$DATA/ipblk.refresh.log" ] && cp -f "$DATA/ipblk.refresh.log" "$DATA/ipblk.refresh.prev" 2>/dev/null
  rm -f "$DATA/ipblk.refresh.done" "$DATA/ipblk.refresh.log" 2>/dev/null
  IPBLK_REFRESH_TOKEN="$_rtok"; export IPBLK_REFRESH_TOKEN
  # r62: worker 长驻（解析预算分钟级），必须关全部继承 fd，
  # 否则从安装/面板拉起时占管道不 EOF。pid 由子 shell 回写。
  ( exec </dev/null >/dev/null 2>&1; nora_close_fds; export IPBLK_REFRESH_TOKEN
    if command -v setsid >/dev/null 2>&1; then
      setsid sh "$MODDIR/adblock.sh" iprev-worker &
    else
      trap '' HUP; ipblk_refresh_worker &
    fi
    printf '%s\n' "$!" > "$_rp" 2>/dev/null
  )
  _np=$(cat "$_rp" 2>/dev/null); case "$_np" in ''|*[!0-9]*) _np=0 ;; esac
  unset IPBLK_REFRESH_TOKEN
  echo "ok refresh_started=1 pid=$_np"
}

# 拆干净（换档位 / 关模块 / 卸载）。
ipblk_off() {
  # fix54r2 (P0-5): rules_off 已含 base/_t/_n、NORA_AD_443*、旁路、停 worker；
  # 这里再清状态文件并把 quic_guard 状态记为关。
  ipblk_rules_off >/dev/null 2>&1
  ipblk_ipt_off_all >/dev/null 2>&1
  # r60: off 是 IP 名单层收敛（换档位也走这里），按应用 uid 链按总
  # 开关对齐：开着保留/重装，关着拆掉。停守护另有 clear_chain_shell。
  ipblk_app_sync >/dev/null 2>&1
  printf '%s %s\n' "$(ipblk_mode)" "$(date '+%s' 2>/dev/null)" > "$DATA/.ipblk.offstamp" 2>/dev/null
  ipblk_quicguard_put 0 "off：IP 层已拆干净" 0 0
  # fix54r9: apply 文件不删，写 off 墓碑——真机诊断 cat 不到文件
  # 分不清「没灌过/被删/路径错」；面板读 applied=0+state=off 如实。
  { echo "updated=$(nora_now)"; echo "backend=$(ipblk_backend_cached)"
    echo "applied4=0"; echo "applied6=0"; echo "applied_total=0"
    echo "apply_ok=0"; echo "state_class=off"
    echo "state_text=IP 层已关闭（off）"; echo "apply_note=off：IP 层已拆干净"
  } > "$(ipblk_apply_file).tmp.$$" 2>/dev/null && mv -f "$(ipblk_apply_file).tmp.$$" "$(ipblk_apply_file)" 2>/dev/null
  rm -f "$DATA/ipblk.refresh" "$(ipblk_scope_file)" 2>/dev/null
  return 0
}

# 档位是不是「IP 拦截」（2）——这一层唯一的事实来源，也是面板那张卡开关的状态。
ipblk_enabled() { [ "$(ipblk_mode)" = "2" ] && echo 1 || echo 0; }

ipblock_fallback_file() { echo "$DATA/ipblock.fallback"; }
ipblock_fallback_reason() { head -1 "$(ipblock_fallback_file)" 2>/dev/null | tr -d '\r'; }
ipblock_fallback_clear() { rm -f "$(ipblock_fallback_file)" 2>/dev/null; return 0; }
ipblock_fallback_state() {
  if [ -f "$(ipblock_fallback_file)" ]; then
    echo "ipblk_fallback=1"
    echo "ipblk_fallback_reason=$(ipblock_fallback_reason)"
  else
    echo "ipblk_fallback=0"
    echo "ipblk_fallback_reason="
  fi
}

# 后端三条都不行：按「不要静默显示开启」处理——原因落盘记状态，不改用户档位。
# fix54r2: 旧逻辑写回 IPBLK_MODE=1，probe 一次失败就把用户选的档位永久改掉。
ipblock_fallback() {
  _why=$(printf '%s' "$1" | tr -d '\r\n')
  [ "$(ipblk_enabled)" = "1" ] || return 0
  _prev=$(ipblock_fallback_reason)
  printf '%s\n' "$_why" > "$(ipblock_fallback_file)" 2>/dev/null
  # fix54r2: probe/后端失败不永久改用户档位——不写回 IPBLK_MODE=1，只记状态；
  # 内核残留链清掉，443 由 quic_guard 在 applied=0 时回落 REJECT 兜底。
  # 用户档位仍是 2，修好后端后下轮 sync 成功会自动清掉 fallback 提示。
  ipblk_rules_off >/dev/null 2>&1
  ipblk_ipt_off_all >/dev/null 2>&1
  ipblk_app_sync >/dev/null 2>&1 # r60: 后端回落不拆按应用 uid 链
  [ "$_prev" = "$_why" ] || ipblk_log "IP 拦截回落状态：$_why（档位保持 2 未改写，443 由 quic_guard 回落拒绝兜底）"
  return 0
}

ipblk_flush() {
  ipblk_rules_off >/dev/null 2>&1
  ipblk_ipt_off_all >/dev/null 2>&1
  ipblk_app_sync >/dev/null 2>&1 # r60: flush 只清 IP 清单层，app 规则保留
  _bin=$(ipblk_bin)
  [ "$_bin" != "missing" ] && "$_bin" -data "$DATA" --flush >/dev/null 2>&1
  rm -f "$(ipblk_apply_file)" "$DATA/ipblk.refresh" "$(ipblk_scope_file)" "$DATA/ipblk.backend" \
        "$DATA/ipblk.ipt.batch" "$DATA/ipblk.ipt.swap" 2>/dev/null
  echo "ok flushed=1"
}

# 面板要的一份合并输出：后端可用性 + 表条目/刷新时间 + 分项计数 + 不可用原因。
ipblk_status_compute() {
  # r69: cfg 定向快照一趟 + net 快照一趟（旧版 cfg_get 十余次全扫
  # config、net_get 每键重读 ipblk.net）
  if command -v cfg_snapshot_keys >/dev/null 2>&1; then
    cfg_snapshot_keys IPBLK_MODE IPBLOCK_INTERVAL_H IPBLOCK_UPSTREAM IPBLOCK_UPSTREAM2 IPBLK_CHAIN4 IPBLK_CHAIN6 IPBLK_MAX ENABLED DOT_FILTER
  fi
  ipblk_net_snapshot
  # fix54r2 (P1-19): status 只读探测缓存，不再真往 OUTPUT 插跳转探测
  ipblk_backend_cache_load; _bk=$_IPBLK_BACKEND_CACHE
  echo "ipblk_mode=$(ipblk_mode)"
  echo "ipblk_enable=$(ipblk_enabled)"
  echo "ipblk_scope=$(ipblk_scope)"
  echo "ipblk_backend=$_bk"
  echo "ipblk_backend_label=$(ipblk_backend_label "$_bk")"
  echo "ipblk_max=$(ipblk_max)"
  echo "ipblk_ipt6=$(ipblk_ipt6_cached)"
  echo "ipblk_chain4=$(ipblk_ichain4)"
  echo "ipblk_chain6=$(ipblk_ichain6)"
  echo "ipblk_interval_h=$(cfg_get_or IPBLOCK_INTERVAL_H 2)"
  echo "ipblk_upstream=$(cfg_get_or IPBLOCK_UPSTREAM 223.5.5.5)"
  echo "ipblk_upstream2=$(cfg_get_or IPBLOCK_UPSTREAM2 119.29.29.29)"
  # 建表器的状态（data/ipblock.state）：面板的「失败域名 / 连坐剔除 / 条目」都从这里读。
  _bs="$DATA/ipblock.state"
  # fix54r6: state 文件一次读完（旧版每字段一个 awk fork，17+ 次）
  _bf_last_run=""; _bf_queried=""; _bf_fail_domains=""; _bf_note=""; _bf_kind=""
  _bf_ok=""; _bf_query_ok=""; _bf_query_fail=""; _bf_fail_nodata=""
  _bf_fail_examples=""; _bf_domains_block=""; _bf_ips4=""; _bf_ips6=""
  _bf_ips_vetoed=""; _bf_cache_total=""
  if [ -f "$_bs" ]; then
    while IFS='=' read -r _bk2 _bv2; do
      case "$_bk2" in
        last_run) _bf_last_run=$_bv2 ;; queried) _bf_queried=$_bv2 ;;
        fail_domains) _bf_fail_domains=$_bv2 ;; note) _bf_note=$_bv2 ;;
        kind) _bf_kind=$_bv2 ;; ok) _bf_ok=$_bv2 ;;
        query_ok) _bf_query_ok=$_bv2 ;; query_fail) _bf_query_fail=$_bv2 ;;
        fail_nodata) _bf_fail_nodata=$_bv2 ;; fail_examples) _bf_fail_examples=$_bv2 ;;
        domains_block) _bf_domains_block=$_bv2 ;; ips4) _bf_ips4=$_bv2 ;;
        ips6) _bf_ips6=$_bv2 ;; ips_vetoed) _bf_ips_vetoed=$_bv2 ;;
        cache_total) _bf_cache_total=$_bv2 ;;
      esac
    done < "$_bs"
  fi
  _BF_LOADED=1
  _lr_raw=$_bf_last_run
  # 1.4.2-fix54：状态里的 last_run 会写成未来时间（真机 04:42 显示成 12-12 10:42），
  # 完成标记 .done 是 date +%s 的 epoch，与时区无关，有它就以它为准。
  _lr_dn=""; [ -f "$DATA/ipblk.refresh.done" ] && read -r _lr_dn _lr_d < "$DATA/ipblk.refresh.done" 2>/dev/null
  case "$_lr_dn" in ''|*[!0-9]*) _lr_dn="" ;; esac
  _lr_fmt=""
  [ -n "$_lr_dn" ] && _lr_fmt=$(date -d @$_lr_dn '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
  if [ -n "$_lr_dn" ]; then
    echo "ipblk_build_last_run=$_lr_fmt"
    echo "ipblk_build_last_run_src=done"
  else
    echo "ipblk_build_last_run=$_lr_raw"
    echo "ipblk_build_last_run_src=state"
  fi
  echo "ipblk_build_last_done=$_lr_fmt"
  _bq=$_bf_queried; case "$_bq" in ''|*[!0-9]*) _bq=0 ;; esac
  _bf=$_bf_fail_domains; case "$_bf" in ''|*[!0-9]*) _bf=0 ;; esac
  _bb=$(ipblk_domain_base); _dbb=$_bb; case "$_bb" in ''|*[!0-9]*) _bb=0 ;; esac
  echo "ipblk_fail_unqueried=$(( _bb - _bq > 0 ? _bb - _bq : 0 ))"
  echo "ipblk_fail_note=$_bf_note"
  echo "ipblk_build_kind=$_bf_kind"
  echo "ipblk_build_ok=$_bf_ok"
  echo "ipblk_build_note=$_bf_note"
  echo "ipblk_build_queried=$_bf_queried"
  echo "ipblk_build_query_ok=$_bf_query_ok"
  echo "ipblk_build_query_fail=$_bf_query_fail"
  echo "ipblk_build_fail_domains=$_bf_fail_domains"
  echo "ipblk_build_fail_nodata=$_bf_fail_nodata"
  echo "ipblk_build_fail_examples=$_bf_fail_examples"
  echo "ipblk_build_domains_block=$_bf_domains_block"
  echo "ipblk_build_ips4=$_bf_ips4"
  echo "ipblk_build_ips6=$_bf_ips6"
  echo "ipblk_build_vetoed=$_bf_ips_vetoed"
  echo "ipblk_build_cache_total=$_bf_cache_total"
  echo "ipblk_build_reason=$(ipblk_build_reason)"
  echo "ipblk_domain_base=$_dbb"
  echo "ipblk_bin=$([ "$(ipblk_bin)" != "missing" ] && echo ok || echo missing)"
  # fix54r2: apply 文件输出去重（同键只出第一次）+ 只放行合法键名行、清洗 CR，
  # 状态文件写坏不把重复键/注入行带进面板解析
  # fix54r10: apply 一次 awk 读完（旧版 awk + 2 次 grep|cut）；
  # 内核实况（pkt/live/rules/chain/list_total）走 adblock.sh 的
  # 30s 慢计数缓存，status 不再每轮 ipt_live 全表 -L。缓存缺失时
  # 生效数退 apply 的 applied_total（不假报 0），年龄见
  # status_slow_age。NORA_STATUS_FRESH=1 时现算。
  _ap_out=""; _c4=""; _cd=0; _ap_total=""
  if [ -f "$(ipblk_apply_file)" ]; then
    _ap_out=$(awk -F= '$1 ~ /^[A-Za-z0-9_]+$/ && !seen[$1]++ { gsub(/\r/, ""); print }' "$(ipblk_apply_file)" 2>/dev/null)
    printf '%s\n' "$_ap_out"
    _old_ifs=$IFS; IFS='
'
    for _ap_l in $_ap_out; do
      case "$_ap_l" in
        chain4=*) [ -z "$_c4" ] && _c4=${_ap_l#chain4=} ;;
        cap_dropped=*) [ -z "$_cd" ] && _cd=${_ap_l#cap_dropped=} ;;
        applied_total=*) [ -z "$_ap_total" ] && _ap_total=${_ap_l#applied_total=} ;;
      esac
    done
    IFS=$_old_ifs
  fi
  case "$_cd" in ''|*[!0-9]*) _cd=0 ;; esac
  if [ -n "${NORA_STATUS_FRESH:-}" ] || ! command -v nora_status_slow_load >/dev/null 2>&1; then
    echo "ipblk_rules4=$(ipblk_rules_state 4)"
    echo "ipblk_rules6=$(ipblk_rules_state 6)"
    [ -n "$_c4" ] && echo "ipblk_chain_name=$_c4"
    echo "ipblk_cap_dropped=$_cd"
    echo "ipblk_list_total=$(ipblk_list_total)"
    _p4=$(ipblk_count4); case "$_p4" in ''|*[!0-9]*) _p4=0 ;; esac
    _p6=$(ipblk_count6); case "$_p6" in ''|*[!0-9]*) _p6=0 ;; esac
    echo "ipblk_pkt4=$_p4"
    echo "ipblk_pkt6=$_p6"
    _live=$(ipblk_live_total); case "$_live" in ''|*[!0-9]*) _live=0 ;; esac
    echo "ipblk_set_entries=$_live"
    echo "applied_total=$_live"
  else
    nora_status_slow_load
    nora_status_slow_maybe_refresh
    echo "ipblk_rules4=${_SS_ipblk_rules4:-0}"
    echo "ipblk_rules6=${_SS_ipblk_rules6:-0}"
    [ -n "$_c4" ] && echo "ipblk_chain_name=$_c4"
    echo "ipblk_cap_dropped=$_cd"
    echo "ipblk_list_total=${_SS_ipblk_list_total:-0}"
    echo "ipblk_pkt4=${_SS_ipblk_pkt4:-0}"
    echo "ipblk_pkt6=${_SS_ipblk_pkt6:-0}"
    _live=${_SS_ipblk_set_entries:-}
    case "$_live" in ''|*[!0-9]*) _live=${_ap_total:-0} ;; esac
    case "$_live" in ''|*[!0-9]*) _live=0 ;; esac
    echo "ipblk_set_entries=$_live"
    echo "applied_total=$_live"
  fi
  ipblock_fallback_state
  if [ "$(ipblk_enabled)" != "1" ]; then
    echo "ipblk_unavailable=0"
    echo "ipblk_reason=档位不是第 2 项「IP 拦截」（在上面的下拉里选它，卡里的开关也跟着它）"
  elif [ -f "$(ipblock_fallback_file)" ]; then
    # fix54r2: fallback 只记状态不改档位，文案不再说「已回落到拒绝档」
    echo "ipblk_unavailable=1"
    echo "ipblk_reason=IP 拦截后端起不来（档位保持 2，443 由守护 QUIC 解析/内核回落拒绝兜底）：$(ipblock_fallback_reason)"
  elif [ "$_bk" = "none" ]; then
    echo "ipblk_unavailable=1"
    echo "ipblk_reason=无可用后端（$(ipblk_backend_all_why)）：IP 层降级，UDP443 由守护 QUIC 解析兜底；点「诊断」看逐项结论"
  elif [ "$_bk" = "unknown" ]; then
    echo "ipblk_unavailable=0"
    echo "ipblk_reason=后端还没探测过（下轮 sync/apply 时探测并缓存）"
  else
    echo "ipblk_unavailable=0"
    echo "ipblk_reason=-"
  fi
  _nb=$(ipblk_net_get net_bypass); case "$_nb" in ''|off) _nb=off ;; esac
  echo "ipblk_net_bypass=$_nb"
  echo "ipblk_net_dev=$(ipblk_net_get net_dev)"
  echo "ipblk_net_table=$(ipblk_net_get net_table)"
  echo "ipblk_net_fake=$(ipblk_net_get net_fake)"
  echo "ipblk_net_note=$(ipblk_net_get net_note)"
  echo "ipblk_net_egress=$(ipblk_net_get net_egress)"
  echo "ipblk_net_hijacked=$(ipblk_net_get net_hijacked)"
  echo "ipblk_net_active=$(ipblk_net_get net_active)"
  echo "ipblk_net_verdict=$(ipblk_net_verdict)"
  echo "ipblk_state_class=$(ipblk_state_class)"
  echo "ipblk_state_text=$(ipblk_state_text "$_live")"
  # r69: app 计数一趟 awk（旧版 effective 全算两遍 + grep 两遍）；
  # quicguard 状态一趟内建读（旧版每键 awk 一遍）
  _au_counts=$(ipblk_app_rules_effective | awk '$2=="allow"{a++} $2=="block"{b++} END{print a+0, b+0}')
  set -- $_au_counts
  echo "app_uid_allow=${1:-0}"
  echo "app_uid_block=${2:-0}"
  echo "app_uid_chain4=NORA_APP_UID"
  echo "app_uid_chain6=NORA_APP_UID6"
  _qg_g=""; _qg_d=""; _qg_n=""
  if [ -f "$DATA/ipblk.quicguard" ]; then
    while IFS='=' read -r _qg_k _qg_v; do
      case "$_qg_k" in guard) _qg_g=${_qg_v%"$_CR"} ;; doq) _qg_d=${_qg_v%"$_CR"} ;; note) _qg_n=$_qg_v ;; esac
    done < "$DATA/ipblk.quicguard" 2>/dev/null
  fi
  echo "ipblk_quic_guard=$_qg_g"
  echo "ipblk_doq_guard=$_qg_d"
  echo "ipblk_quic_guard_note=$_qg_n"
  if [ -n "${NORA_STATUS_FRESH:-}" ] || ! command -v nora_status_slow_load >/dev/null 2>&1; then
    set -- $(ipblk_ipt_live 4); echo "ipblk_chain_live4=${3:-}"
    set -- $(ipblk_ipt_live 6); echo "ipblk_chain_live6=${3:-}"
  else
    echo "ipblk_chain_live4=${_SS_ipblk_chain_live4:-}"
    echo "ipblk_chain_live6=${_SS_ipblk_chain_live6:-}"
  fi
  # fix54r2: ipblk_net_reason 只输出一次（旧逻辑先出 "-" 再出真值，键重复）
  _nr="-"
  if [ "$_nb" = "fail" ]; then
    _nf=$(ipblk_net_get net_fake); case "$_nf" in ''|*[!0-9]*) _nf=0 ;; esac
    _nr=$(ipblk_net_get net_note)
    [ "$_nf" -gt 0 ] && _nr="解析被代理劫持（已滤掉 $_nf 个假地址）：$(ipblk_net_get net_note)"
  fi
  echo "ipblk_net_reason=$_nr"
}

# ---- 诊断：逐项结论，而不是一句英文错误码 ----
ipblk_diag_chain() { # $1=命令 $2=链名 → ok / fail:原文
  if ! command -v "$1" >/dev/null 2>&1; then echo "fail:命令缺失"; return 0; fi
  _e=$("$1" -w 5 -t filter -N "$2" 2>&1)
  if [ $? -ne 0 ]; then echo "fail:建链被拒（$(printf '%s' "$_e" | head -1)）"; return 0; fi
  _e=$("$1" -w 5 -t filter -A "$2" -j RETURN 2>&1)
  if [ $? -ne 0 ]; then
    "$1" -w 5 -t filter -X "$2" >/dev/null 2>&1
    echo "fail:加 -j RETURN 被拒（$(printf '%s' "$_e" | head -1)）"; return 0
  fi
  "$1" -w 5 -t filter -F "$2" >/dev/null 2>&1
  "$1" -w 5 -t filter -X "$2" >/dev/null 2>&1
  echo ok
}

ipblk_diag_mset() { # $1=命令 $2=测试链名 → ok / rejected:原文 / skip:原文
  if ! command -v "$1" >/dev/null 2>&1; then echo "fail:命令缺失"; return 0; fi
  _e=$("$1" -w 5 -t filter -N "$2" 2>&1)
  if [ $? -ne 0 ]; then
    echo "skip:测试链建不起来，-m set 的结论不可信（$(printf '%s' "$_e" | head -1)）"; return 0
  fi
  _e=$("$1" -w 5 -t filter -A "$2" -m set --match-set NORA_QP_MS dst -j RETURN 2>&1)
  _rc=$?
  "$1" -w 5 -t filter -F "$2" >/dev/null 2>&1
  "$1" -w 5 -t filter -X "$2" >/dev/null 2>&1
  if [ "$_rc" = "0" ]; then echo "ok:-m set 可用（内核装了 ip_set）"; return 0; fi
  case "$_e" in
    *"No chain/target/match"*|*"no chain/target/match"*)
      echo "rejected:$_e ← 这是内核没有 ip_set 的 set 匹配（模块没装或没加载），不是 iptables 命令的问题" ;;
    *) echo "rejected:$_e" ;;
  esac
}


ipblk_diag() {
  # 只有一条主线，诊断也只查这一条：命令在不在、能不能建链挂跳转、清单与规则条数对不对。
  # 输出按「键=值」逐行给面板（面板有名字表），第一行是 summary=。
  _sum="$(ipblk_backend_label "$(ipblk_backend_cached)")"
  _o=""
  if command -v iptables >/dev/null 2>&1; then
    _o="path_iptables=$(command -v iptables)"
    _o="$_o
iptables_version=$(iptables -w 5 --version 2>&1 | head -1)"
    # fix54r2 (P1-19): diag 只读探测缓存，不真往 OUTPUT 插跳转（面板循环拉
    # diag 时旧逻辑每轮建/删链）；没探过就如实说，下轮 sync/apply 会探。
    case "$(grep -m1 '^probe4=' "$(ipblk_backend_file)" 2>/dev/null | cut -d= -f2-)" in
      ok)
        _o="$_o
probe_iptables=ok（探测缓存：建链并往 OUTPUT 挂跳转都成功）"
        ;;
      fail)
        _o="$_o
probe_iptables=fail（探测缓存：能执行 iptables，但建链或挂跳转被内核拒了）" ;;
      *)
        _o="$_o
probe_iptables=unknown（还没探测过，下轮 sync/apply 时探测并缓存）" ;;
    esac
  else
    _o="path_iptables=命令缺失（PATH 与 /system/bin、/system/xbin、/vendor/bin 里都没有）
probe_iptables=fail（命令缺失）"
  fi
  if command -v ip6tables >/dev/null 2>&1; then
    _o="$_o
path_ip6tables=$(command -v ip6tables)
ip6tables_version=$(ip6tables -w 5 --version 2>&1 | head -1)"
    case "$(grep -m1 '^probe6=' "$(ipblk_backend_file)" 2>/dev/null | cut -d= -f2-)" in
      ok) _o="$_o
probe_iptables6=ok（探测缓存：建链通过）" ;;
      fail) _o="$_o
probe_iptables6=fail（探测缓存：建链失败，v6 这条不会挂）" ;;
      *) _o="$_o
probe_iptables6=unknown（还没探测过）" ;;
    esac
  else
    _o="$_o
path_ip6tables=命令缺失（IPv4 照常工作，只是不拦 IPv6）"
  fi
  _o="$_o
mode=$(ipblk_mode)
scope=$(ipblk_scope)（tcp/udp 443/8443/2053/2083/2087/2096）
max=$(ipblk_max)"
  _n4=$(ipblk_ipt_gather 4 | grep -c .); _n6=$(ipblk_ipt_gather 6 | grep -c .)
  _o="$_o
list4=$_n4
list6=$_n6
chain4=$(ipblk_ichain4)
chain6=$(ipblk_ichain6)
chain_active=$(ipblk_ipt_active 4)
drop4=$(ipblk_count4)
drop6=$(ipblk_count6)
net_bypass=$(ipblk_net_get net_bypass)
net_dev=$(ipblk_net_get net_dev)
net_table=$(ipblk_net_get net_table)
net_fake=$(ipblk_net_get net_fake)
net_note=$(ipblk_net_get net_note)
net_egress=$(ipblk_net_get net_egress)
net_hijacked=$(ipblk_net_get net_hijacked)
net_verdict=$(ipblk_net_verdict)
net_pref=$(ipblk_net_get net_pref)
net_gw=$(ipblk_net_get net_gw)
net_src=$(ipblk_net_get net_src)
net_nat=$(ipblk_net_get net_nat)
net_mark=$(ipblk_net_get net_mark)
state_class=$(ipblk_state_class)
state_text=$(ipblk_state_text)
chain_official4=$(ipblk_ichain4)
chain_official6=$(ipblk_ichain6)
chain_live4=$(ipblk_ipt_active 4)
chain_live6=$(ipblk_ipt_active 6)
quic_guard=$(ipblk_quicguard_get guard)
doq_guard=$(ipblk_quicguard_get doq)
quic_guard_note=$(ipblk_quicguard_get note)
net_domain=$(ipblk_net_get net_probe_domain)
probe_direct=$(ipblk_net_get net_probe_direct)
probe_bypass=$(ipblk_net_get net_probe_bypass)
netcheck=要现场再跑一次解析自检（临时挂规则、跑完自动拆）：sh $MODDIR/adblock.sh netcheck
backend=$(ipblk_backend_cached)
backend_label=$(ipblk_backend_label "$(ipblk_backend_cached)")
probe_ipset=$(grep -m1 '^probe_ipset=' "$(ipblk_backend_file)" 2>/dev/null | cut -d= -f2-)（$(ipblk_backend_why ipset)）
probe_nft=$(grep -m1 '^probe_nft=' "$(ipblk_backend_file)" 2>/dev/null | cut -d= -f2-)（$(ipblk_backend_why nft)）
probe_iptables_why=$(ipblk_backend_why iptables)"
  cmd_out="$_sum
$_o"
  # 1.4.1-beta32 修：诊断内容要真的打出来（面板读的就是这条命令的 stdout）
  printf '%s\n' "$cmd_out"
  return 0
}

# 1.5.2-r5: ipblk 状态段缓存 20s。原实现每轮几十次子 shell fork，
# 是 panel-data status 段 1.4s 的大头；字段变化慢，20s 缓存无感。
ipblk_status() {
  _isc="$DATA/.ipblk_status.cache"
  if [ -z "${NORA_STATUS_FRESH:-}" ]; then
    if [ -f "$_isc" ]; then
      _its=0; [ -f "$_isc.ts" ] && read -r _its _its_d < "$_isc.ts" 2>/dev/null
      case "$_its" in ''|*[!0-9]*) _its=0 ;; esac
      _inow=${_NORA_NOW_EPOCH:-}
      case "$_inow" in ''|*[!0-9]*|0) _inow=$(date '+%s' 2>/dev/null || echo 0) ;; esac
      _iage=$((_inow - _its))
      cat "$_isc"
      if [ "$_iage" -ge 60 ]; then nora_detach sh "$MODDIR/adblock.sh" ipblk-status-refresh; fi
      return 0
    fi
    # r68: 冷缓存不现算（iptables -w 等锁曾把 status 拖到 4.5s）：
    # 回骨架，后台单飞现算落缓存，下轮读真值。
    nora_detach sh "$MODDIR/adblock.sh" ipblk-status-refresh
    echo "ipblk_mode=$(ipblk_mode 2>/dev/null || echo 1)"
    echo "ipblk_set_entries=0"; echo "applied_total=0"
    echo "ipblk_pkt4=0"; echo "ipblk_pkt6=0"
    echo "ipblk_state_text=读取中…"
    return 0
  fi
  ipblk_status_compute > "$_isc.tmp.$$" 2>/dev/null
  mv -f "$_isc.tmp.$$" "$_isc" 2>/dev/null
  date '+%s' > "$_isc.ts" 2>/dev/null
  cat "$_isc"
}
