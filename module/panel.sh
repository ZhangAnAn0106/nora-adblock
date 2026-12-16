#!/system/bin/sh
# 面板取数小入口：缓存命中直接回，避免每次解析 334KB 的 adblock.sh。
# 低端机打开面板几秒的主因就是大脚本解析；这里只读缓存文件。
# r69: 缓存被写操作清掉（adblock 入口对一切非只读命令删 panel 缓存，
# service 的 ensure/guard/minute-tick 等内部命令也算写操作，真机
# core 每轮同步算 2.3 秒就是这么来的）时，先回影子旧值/骨架 +
# 后台单飞重算，不再同步等 adblock 算完。接口不变。
MODDIR=${0%/*}
DATA="$MODDIR/data"
# r62: 关全部继承 fd（不只 3-20），只在子 shell 调用，
# 防后台重算占面板/安装管道不 EOF。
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
# fix55: uptime 内建读（旧版 date+cat 两 fork）；打开戳与缓存 .ts
# 都记 uptime 秒（adblock panel-data 同口径），旧 epoch 戳年龄为负
# 自动按过期处理并重写。
_nora_uptime() {
  _nu=0; read -r _nu _nu_d < /proc/uptime 2>/dev/null; _nu=${_nu%%.*}
  case "$_nu" in ''|*[!0-9]*) _nu=0 ;; esac
  printf '%s' "$_nu"
}
_nora_stamp_touch() { # $1=戳文件 $2=uptime now：30 秒内不重复写盘
  _st=0; [ -f "$1" ] && read -r _st _st_d < "$1" 2>/dev/null
  case "$_st" in ''|*[!0-9]*) _st=0 ;; esac
  if [ "$_st" -le 0 ] || [ "$_st" -gt "$2" ] || [ $(($2 - _st)) -ge 30 ]; then
    echo "$2" > "$1" 2>/dev/null
  fi
}
# r69: 后台单飞重算。$1=core|tools $2=缓存文件 $3=uptime now。
# 抢到锁才删 .ts 逼 adblock 真重算（旧逻辑越狱 refresh_age=15 时
# adblock 见缓存龄 <60 直接回缓存不重算，每次打开白解析一遍大脚本，
# 缓存龄永远压不下来）；缓存文件本体保留，期间打开面板回旧值。
# 死锁回收口径与 adblock nora_panel_lock_try 一致。
_nora_panel_bg() {
  _bg_lock="$DATA/.panel_$1.lock"
  _bg_got=0
  if mkdir "$_bg_lock" 2>/dev/null; then
    _bg_got=1
  else
    _lo_pid=0; _lo_at=0
    [ -f "$_bg_lock/owner" ] && read -r _lo_pid _lo_at < "$_bg_lock/owner" 2>/dev/null
    case "$_lo_pid" in ''|*[!0-9]*) _lo_pid=0 ;; esac
    case "$_lo_at" in ''|*[!0-9]*) _lo_at=0 ;; esac
    _lo_age=$(($3 - _lo_at))
    _lo_dead=0
    if [ "$_lo_pid" -le 0 ] || [ "$_lo_at" -le 0 ] || [ "$_lo_at" -gt "$3" ]; then
      _lo_mt=$(stat -c %Y "$_bg_lock" 2>/dev/null); case "$_lo_mt" in ''|*[!0-9]*) _lo_mt=0 ;; esac
      _lo_epoch=$(date '+%s' 2>/dev/null); case "$_lo_epoch" in ''|*[!0-9]*) _lo_epoch=0 ;; esac
      if [ "$_lo_mt" -gt 0 ] && [ "$_lo_epoch" -gt 0 ] && [ $((_lo_epoch - _lo_mt)) -gt 15 ]; then
        _lo_dead=1
      fi
    elif [ "$_lo_age" -gt 120 ] || { [ "$_lo_age" -gt 15 ] && ! kill -0 "$_lo_pid" 2>/dev/null; }; then
      _lo_dead=1
    fi
    if [ "$_lo_dead" = "1" ]; then
      rm -rf "$_bg_lock" 2>/dev/null
      mkdir "$_bg_lock" 2>/dev/null && _bg_got=1
    fi
  fi
  [ "$_bg_got" = "1" ] || return 0
  printf '%s %s\n' "$$" "$3" > "$_bg_lock/owner" 2>/dev/null
  rm -f "$2.ts" 2>/dev/null
  NORA_PANEL_LOCK_HELD=$1
  NORA_PANEL_LOCK_DIR=$_bg_lock
  export NORA_PANEL_LOCK_HELD NORA_PANEL_LOCK_DIR
  # r69: 走守护二进制 --detach（setsid+关全部 fd>2+exec），
  # mksh 关不掉 fd>=10，shell 版 detach 漏面板桥管道；
  # 无二进制才退 shell 版。owner pid 回写真 pid（--detach 原地 exec）。
  if [ -x "$MODDIR/nora-adblockd" ]; then
    "$MODDIR/nora-adblockd" --detach -- sh -c 'trap '\''rm -rf "$NORA_PANEL_LOCK_DIR"'\'' EXIT; sh "$1" panel-data "$2"' sh "$MODDIR/adblock.sh" "$1" </dev/null >/dev/null 2>&1 &
    printf '%s %s\n' "$!" "$3" > "$_bg_lock/owner" 2>/dev/null
  else
    ( exec </dev/null >/dev/null 2>&1; nora_close_fds
      if command -v setsid >/dev/null 2>&1; then
        setsid sh -c 'trap '\''rm -rf "$NORA_PANEL_LOCK_DIR"'\'' EXIT; sh "$1" panel-data "$2"' sh "$MODDIR/adblock.sh" "$1" &
      else
        nohup sh -c 'trap '\''rm -rf "$NORA_PANEL_LOCK_DIR"'\'' EXIT; sh "$1" panel-data "$2"' sh "$MODDIR/adblock.sh" "$1" &
      fi
      printf '%s %s\n' "$!" "$3" > "$_bg_lock/owner" 2>/dev/null
    )
  fi
}
# r69: 骨架（冷缓存且无影子时先回，后台重算下一轮 poll 补真值）。
# 字段口径同 adblock panel-data 兜底段；running/enabled/rules 用
# 内建读现成文件填真值，不闪假「未运行」。
_nora_panel_skeleton() { # $1=core|tools
  if [ "$1" = "tools" ]; then
    printf '@@sec:cloud\n@@sec:lists\n@@item:userwhite\n@@item:userblock\n@@item:doh\n@@sec:top\n@@item:top\n@@sec:observe\n@@sec:appeals\n@@sec:doh\n@@item:dohwatch\n@@sec:apps\n'
    return 0
  fi
  _sk_run=0; _sk_pid=""
  if [ -f "$DATA/daemon.pid" ]; then
    read -r _sk_pid _sk_d < "$DATA/daemon.pid" 2>/dev/null
    case "$_sk_pid" in ''|*[!0-9]*) _sk_pid="" ;; esac
    if [ -n "$_sk_pid" ] && kill -0 "$_sk_pid" 2>/dev/null; then
      _sk_cmd=""; IFS= read -r _sk_cmd < "/proc/$_sk_pid/cmdline" 2>/dev/null
      case "$_sk_cmd" in *nora-adblockd*) _sk_run=1 ;; esac
    fi
  fi
  [ "$_sk_run" = "1" ] || _sk_pid=""
  _sk_en=1; _sk_keys=0
  if [ -f "$DATA/config" ]; then
    while IFS='=' read -r _sk_k _sk_v || [ -n "$_sk_k" ]; do
      case "$_sk_k" in ''|'#'*) ;; *) _sk_keys=$((_sk_keys + 1)) ;; esac
      [ "$_sk_k" = "ENABLED" ] && _sk_en=$_sk_v
    done < "$DATA/config" 2>/dev/null
  fi
  case "$_sk_en" in 1) ;; ''|*[!0-9]*) _sk_en=1 ;; *) _sk_en=0 ;; esac
  _sk_rules=0; _sk_white=0
  if [ -f "$DATA/counts.env" ]; then
    while IFS='=' read -r _sk_k _sk_v || [ -n "$_sk_k" ]; do
      case "$_sk_k" in
        block) _sk_rules=$_sk_v ;;
        allow) _sk_white=$_sk_v ;;
      esac
    done < "$DATA/counts.env" 2>/dev/null
  fi
  case "$_sk_rules" in ''|*[!0-9]*) _sk_rules=0 ;; esac
  case "$_sk_white" in ''|*[!0-9]*) _sk_white=0 ;; esac
  _sk_mv=""
  if [ -f "$MODDIR/module.prop" ]; then
    while IFS='=' read -r _sk_k _sk_v || [ -n "$_sk_k" ]; do
      [ "$_sk_k" = "version" ] && { _sk_mv=$_sk_v; break; }
    done < "$MODDIR/module.prop" 2>/dev/null
  fi
  printf '@@sec:status\nrunning=%s\nenabled=%s\ncfg_keys=%s\ntoday_total=0\ntoday_unique=0\ntoday_judged=0\ntoday_rate=0.0\nrules=%s\nwhitelist=%s\nuser_rules=0\nuser_whitelist=0\ncloud_block_wild=0\ncloud_allow_wild=0\nmodule_version=%s\ndaemon_bin_version=%s\ndaemon_pid=%s\nstatus_fallback=1\n@@sec:recent\n' \
    "$_sk_run" "$_sk_en" "$_sk_keys" "$_sk_rules" "$_sk_white" "$_sk_mv" "$_sk_mv" "$_sk_pid"
}
if [ "$1" = "panel-data" ]; then
  _now=$(_nora_uptime)
  # r53: 越狱模式读 root_mode 缓存 (内建读), 后台刷新阈值更短,
  # 缓存常热; 完全 root 行为不变。
  _jb=0
  if [ -f "$DATA/root_mode.state" ]; then
    _cb=""; _cm=""
    while IFS='=' read -r _k _v; do
      [ "$_k" = "boot_id" ] && _cb=$_v
      [ "$_k" = "root_mode" ] && _cm=$_v
    done < "$DATA/root_mode.state" 2>/dev/null
    _bid=""; [ -f /proc/sys/kernel/random/boot_id ] && IFS= read -r _bid < /proc/sys/kernel/random/boot_id 2>/dev/null
    # r63: boot_id 不符是上次开机的旧模式，不认
    if [ -z "$_bid" ] || [ "$_cb" = "$_bid" ]; then [ "$_cm" = "jailbreak" ] && _jb=1; fi
  fi
  # r69: refresh_age 60->40（service 预热同口径），缓存龄压在
  # adblock 60 秒 TTL 内轮换，打开时基本是新值；越狱 15 不变。
  _refresh_age=40; [ "$_jb" = "1" ] && _refresh_age=15
  _nora_stamp_touch "$DATA/.panel_open" "$_now"
  # fix55: tools 预热只认最近打开过功能页（service 读这个戳）
  [ "$2" = "tools" ] && _nora_stamp_touch "$DATA/.panel_tools_open" "$_now"
  case "$2" in
    core) _c="$DATA/.panel_core.cache" ;;
    tools) _c="$DATA/.panel_tools.cache" ;;
    *) _c="" ;;
  esac
  if [ -n "$_c" ]; then
    _shadow="$DATA/.panel_$2.last"
    # r61: 空缓存当 miss（旧逻辑回空且 .ts 新鲜永不重算）
    # r62: 非空但首行不是 @@sec: 的残缺缓存同样当 miss 并删掉，
    # 否则面板拿到无段数据、运行状态空白且永不重算。
    if [ -s "$_c" ]; then
      _ch=""; IFS= read -r _ch < "$_c" 2>/dev/null; _ch=${_ch%"$(printf '\r')"}
      case "$_ch" in
        '@@sec:'*) ;;
        *) rm -f "$_c" "$_c.ts" 2>/dev/null ;;
      esac
    fi
    _ts=0
    if [ -s "$_c" ]; then
      [ -f "$_c.ts" ] && read -r _ts _ts_d < "$_c.ts" 2>/dev/null
      case "$_ts" in ''|*[!0-9]*) _ts=0 ;; esac
      _age=$((_now - _ts))
      # r63: 年龄为负=跨完整重启的陈旧缓存（上次开机 running=1），
      # 不上屏；影子同理删掉，落到骨架+后台重算。
      if [ "$_age" -lt 0 ]; then
        rm -f "$_c" "$_c.ts" "$_shadow" "$_shadow.ts" 2>/dev/null
        _ts=0
      fi
    fi
    if [ -s "$_c" ]; then
      # 缓存命中零重算：直接回；过期只后台重算不挡本次。
      cat "$_c"
      # r69: 影子副本只在缓存比影子新时更新（cp 5-7KB 不是每开必付）。
      # 写操作清缓存不清影子，下次打开先回影子旧值+后台重算。
      if [ "$_ts" -gt 0 ]; then
        _sts=0; [ -f "$_shadow.ts" ] && read -r _sts _sts_d < "$_shadow.ts" 2>/dev/null
        case "$_sts" in ''|*[!0-9]*) _sts=0 ;; esac
        if [ "$_ts" -gt "$_sts" ]; then
          cp -f "$_c" "$_shadow.tmp.$$" 2>/dev/null \
            && mv -f "$_shadow.tmp.$$" "$_shadow" 2>/dev/null \
            && echo "$_ts" > "$_shadow.ts" 2>/dev/null \
            || rm -f "$_shadow.tmp.$$" 2>/dev/null
        fi
      fi
      [ "$_age" -ge "$_refresh_age" ] && _nora_panel_bg "$2" "$_c" "$_now"
      exit 0
    fi
    # r69: 缓存缺失（被写操作清/刚装完/跨重启）。影子在 300 秒内
    # 且期间没有配置/守护状态文件被写过（写操作清缓存正是为了
    # 不拿旧数骗人，这几个 mtime 比影子新就说明有真变化）就先回
    # 影子旧值；否则回骨架。两种都后台单飞重算，本次不等。
    _use_shadow=0
    if [ -s "$_shadow" ]; then
      _sch=""; IFS= read -r _sch < "$_shadow" 2>/dev/null; _sch=${_sch%"$(printf '\r')"}
      case "$_sch" in
        '@@sec:'*)
          _sts=0; [ -f "$_shadow.ts" ] && read -r _sts _sts_d < "$_shadow.ts" 2>/dev/null
          case "$_sts" in ''|*[!0-9]*) _sts=0 ;; esac
          _sage=$((_now - _sts))
          if [ "$_sts" -gt 0 ] && [ "$_sage" -ge 0 ] && [ "$_sage" -lt 300 ]; then
            _use_shadow=1
            _smt=$(stat -c %Y "$_shadow" 2>/dev/null)
            case "$_smt" in ''|*[!0-9]*) _smt=0 ;; esac
            if [ "$_smt" -gt 0 ]; then
              for _wf in "$DATA/config" "$DATA/daemon.pid" "$DATA/restart.result" "$DATA/rules_sync.state"; do
                _wmt=$(stat -c %Y "$_wf" 2>/dev/null)
                case "$_wmt" in ''|*[!0-9]*) continue ;; esac
                if [ "$_wmt" -gt "$_smt" ]; then _use_shadow=0; break; fi
              done
            fi
          elif [ "$_sage" -lt 0 ]; then
            rm -f "$_shadow" "$_shadow.ts" 2>/dev/null
          fi
          ;;
        *) rm -f "$_shadow" "$_shadow.ts" 2>/dev/null ;;
      esac
    fi
    if [ "$_use_shadow" = "1" ]; then
      cat "$_shadow"
    else
      _nora_panel_skeleton "$2"
    fi
    _nora_panel_bg "$2" "$_c" "$_now"
    # r53: 越狱模式 core 冷缓存时顺手后台预热 tools, 切功能页不冷算
    if [ "$2" = "core" ] && [ "$_jb" = "1" ]; then
      _nora_panel_bg tools "$DATA/.panel_tools.cache" "$_now"
    fi
    exit 0
  fi
fi
exec sh "$MODDIR/adblock.sh" "$@"
