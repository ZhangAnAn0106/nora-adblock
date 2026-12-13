#!/system/bin/sh
# r30: 旧文件不用了——不迁旧名单/日志/大文件，绝不卡安装/开机。
# 只快速抢救小文件 config/user 名单/safety（每文件 <=256KB，dd 限量读，
# 目标已有不覆盖）；云端黑白名单安装后自动云端下载，失败种子兜底。
# 旧目录改名后后台删除（改名瞬间完成，大目录删除不阻塞）。
# env: NORA_DATA_DIR=目标 NORA_OLD_DATA_DIR=旧目录 NORA_LEGACY_MODULE_DIR=旧模块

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
  if [ "$_ms_sz" -gt 262144 ]; then
    _nora_mig_say "放弃过大的旧文件 ${_ms_src##*/}（$_ms_sz 字节），用种子"
    return 0
  fi
  _ms_tmp="$_ms_dst.mig.$$"
  if dd if="$_ms_src" of="$_ms_tmp" bs=65536 count=4 2>/dev/null && [ -s "$_ms_tmp" ]; then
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
    ( rm -rf "$_mig_trash" >/dev/null 2>&1 & )
    _nora_mig_say "旧目录已移除（后台删除，不卡安装）"
  else
    ( rm -rf "$_mig_old" >/dev/null 2>&1 & )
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
  for _f in config user_blocklist.txt user_whitelist.txt safety_whitelist.txt doh_hosts.txt doh_nets.txt rule_sources.txt; do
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
