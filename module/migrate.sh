#!/system/bin/sh
# r30: 旧文件不用了——不迁旧名单/日志/大文件，绝不卡安装/开机。
# 只快速抢救小文件 config/user 名单/safety（每文件 <=256KB，dd 限量读，
# 目标已有不覆盖）；云端黑白名单安装后自动云端下载，失败种子兜底。
# 旧目录改名后后台删除（改名瞬间完成，大目录删除不阻塞）。
# env: NORA_DATA_DIR=目标 NORA_OLD_DATA_DIR=旧目录 NORA_LEGACY_MODULE_DIR=旧模块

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

_nora_mig_log() {
  # r37: migrate.log 大小门 256KB 轮转（留 .1/.2/.3），不无限涨。
  _ml_sz=$(stat -c %s "$_mig_new/migrate.log" 2>/dev/null)
  case "$_ml_sz" in ''|*[!0-9]*) _ml_sz=0 ;; esac
  if [ "$_ml_sz" -ge 262144 ]; then
    [ -f "$_mig_new/migrate.log.2" ] && mv -f "$_mig_new/migrate.log.2" "$_mig_new/migrate.log.3" 2>/dev/null
    [ -f "$_mig_new/migrate.log.1" ] && mv -f "$_mig_new/migrate.log.1" "$_mig_new/migrate.log.2" 2>/dev/null
    mv -f "$_mig_new/migrate.log" "$_mig_new/migrate.log.1" 2>/dev/null
  fi
  printf '%s migrate(r30): %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$1" >> "$_mig_new/migrate.log" 2>/dev/null
}
_nora_mig_say() {
  # r38: 只进日志，安装界面不刷屏
  _nora_mig_log "$1"
}
# 限量抢救：dd 最多读 256KB，源再大也瞬间返回；超限文件直接放弃。
_nora_mig_salvage() {
  _ms_src=$1; _ms_dst=$2
  [ -f "$_ms_src" ] || return 0
  [ -s "$_ms_dst" ] && return 0
  _ms_sz=$(stat -c %s "$_ms_src" 2>/dev/null)
  case "$_ms_sz" in ''|*[!0-9]*) _ms_sz=999999999 ;; esac
  if [ "$_ms_sz" -gt 1048576 ]; then
    _nora_mig_say "放弃过大的旧文件 ${_ms_src##*/}（$_ms_sz 字节），用种子"
    return 0
  fi
  _ms_tmp="$_ms_dst.mig.$$"
  if dd if="$_ms_src" of="$_ms_tmp" bs=65536 count=16 2>/dev/null && [ -s "$_ms_tmp" ]; then
    mv -f "$_ms_tmp" "$_ms_dst" 2>/dev/null && _mig_n=$((_mig_n + 1))
  fi
  rm -f "$_ms_tmp" 2>/dev/null
  return 0
}
_nora_mig_abandon_old() {
  # 1.5.1-r1: 旧路径是软链时只删链本身，绝不 rm -rf 跟随到目标
  # （旧版软链指向模块目录时，toybox rm -rf 会删空模块目录内容）。
  if [ -L "$_mig_old" ]; then rm -f "$_mig_old" 2>/dev/null; return 0; fi
  [ -d "$_mig_old" ] || return 0
  [ "$_mig_old" = "$_mig_new" ] && return 0
  case "$_mig_old" in
    /data/adb/nora_adblock|*/nora_adblock_old|*/old_data|*/old) ;;
    *) _nora_mig_log "path guard, old dir kept: $_mig_old"; return 0 ;;
  esac
  _mig_trash="${_mig_old}.delete.$$"
  if mv "$_mig_old" "$_mig_trash" 2>/dev/null; then
    ( exec </dev/null >/dev/null 2>&1; nora_close_fds; rm -rf "$_mig_trash" & )
    _nora_mig_say "旧目录已移除（后台删除，不卡安装）"
  else
    ( exec </dev/null >/dev/null 2>&1; nora_close_fds; rm -rf "$_mig_old" & )
    _nora_mig_say "旧目录后台删除中（不卡安装）"
  fi
}
nora_migrate_data() {
  _mig_new=${NORA_DATA_DIR:-/data/adb/modules/nora_adblock/data}
  _mig_old=${NORA_OLD_DATA_DIR:-/data/adb/nora_adblock}
  _mig_legacy=${NORA_LEGACY_MODULE_DIR:-/data/adb/modules/nora_adblock}
  mkdir -p "$_mig_new" 2>/dev/null || return 0
  _mig_n=0
  _nora_mig_say "旧数据处理：只保留小配置，名单云端下载"
  # r50: doh 表与订阅源一并抢救——旧名单只救 config/user/safety，
  # 用户改过的 DoH 端点/网段与订阅源在旧目录迁移时整份丢、只剩种子。
  # r16: 夜间状态/override 与按应用规则一并抢救——旧版清单没有，
  # 夜间切档中刷包升级后状态丢失、档位永久停 1 恢复不到 2。
  # r61: 一次性迁移标记是空文件，_nora_mig_salvage 的 [ -s ]
  # 判定搬不过去，升级后一次性迁移重跑。标记单独抢救：
  # 源存在、目标缺失就 touch（内容无意义，存在即已迁移）。
  for _mk in .r27_dns_capture_migrated .r13_ip_defaults_migrated .fix55_defaults_migrated .datadir_migrated; do
    [ -e "$_mig_new/$_mk" ] && continue
    if [ -f "$_mig_old/$_mk" ] || [ -f "$_mig_legacy/data/$_mk" ]; then
      : > "$_mig_new/$_mk" 2>/dev/null && _mig_n=$((_mig_n + 1))
    fi
  done
  for _f in config user_blocklist.txt user_whitelist.txt safety_whitelist.txt doh_hosts.txt doh_nets.txt rule_sources.txt .night_ip.state .night_ip.override app_rules.tsv app_labels.tsv app_domains.tsv app_allow_domains.txt app_allow_sync.tsv blocked_stats block_observe.tsv hour_stats.tsv root_mode.user; do
    _nora_mig_salvage "$_mig_old/$_f" "$_mig_new/$_f"
    # 旧模块 data/ 同名小文件次优先（云端名单不在此列）
    _nora_mig_salvage "$_mig_legacy/data/$_f" "$_mig_new/$_f"
  done
  _nora_mig_abandon_old
  chmod 755 "$_mig_new" 2>/dev/null
  _nora_mig_log "done salvaged=$_mig_n -> $_mig_new (cloud lists via download, seed fallback)"
  return 0
}
case "$0" in
  *migrate.sh) nora_migrate_data; exit 0 ;;
esac
