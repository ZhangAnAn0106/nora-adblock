#!/system/bin/sh
# 面板取数小入口：缓存命中直接回，避免每次解析 334KB 的 adblock.sh。
# 低端机打开面板几秒的主因就是大脚本解析；这里只读缓存文件。
MODDIR=${0%/*}
DATA="$MODDIR/data"
date '+%s' > "$DATA/.panel_open" 2>/dev/null
if [ "$1" = "panel-data" ]; then
  case "$2" in
    core) _c="$DATA/.panel_core.cache" ;;
    tools) _c="$DATA/.panel_tools.cache" ;;
    *) _c="" ;;
  esac
  if [ -n "$_c" ] && [ -f "$_c" ]; then
    _ts=$(cat "$_c.ts" 2>/dev/null)
    case "$_ts" in ''|*[!0-9]*) _ts=0 ;; esac
    _age=$(( $(date '+%s' 2>/dev/null || echo 0) - _ts ))
    # 有缓存就先回旧数据秒开，后台刷新下一轮就是新的
    cat "$_c"
    if [ "$_age" -ge 60 ]; then
      nohup sh "$MODDIR/adblock.sh" panel-data "$2" >/dev/null 2>&1 &
    fi
    exit 0
  fi
fi
exec sh "$MODDIR/adblock.sh" "$@"
