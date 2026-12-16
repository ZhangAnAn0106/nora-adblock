#!/system/bin/sh
# r77: hot install 后运行（新版已换入 modules/）。
# r76 守护起不来根因：force-stop 落 .maintain-stop 压看护 180 秒，
# 旧看护还占 .service.lock，新 service 直接退出；且旧看护脚本文件
# 已被新版替换，运行中 sh 按偏移读新文件不可靠。修：停旧守护后
# 杀旧看护、清维护标志与看护锁，再拉新看护并有界验证守护起来，
# 没起来直接 adblock.sh start 兜底。stdin 已是 /dev/null。
# r79: 同 customize，保存原 stdin、结束恢复，防吃/关死完成标记。
# r81: 看护/守护 detach 时 stdout/stderr 落 hotinstall.log 并关 fd9
# （保存的 stdin 副本），不继承安装器 stdout 管道写端，界面能 EOF。
exec 9<&0 </dev/null
case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=$(pwd) ;;
esac
case "$MODDIR" in
  /*) ;;
  *) MODDIR=$(cd "$MODDIR" 2>/dev/null && pwd) || MODDIR=/data/adb/modules/nora_adblock ;;
esac
[ -f "$MODDIR/adblock.sh" ] || MODDIR=/data/adb/modules/nora_adblock
DATA="$MODDIR/data"
echo "- hot install: 切换到新版守护"
BIN="$MODDIR/nora-adblockd"
[ -x "$BIN" ] || BIN="$MODDIR/bin/nora-adblockd-arm64"
bounded() {
  _b_t=$1; shift
  if [ -x "$BIN" ]; then
    "$BIN" --bounded "$_b_t" --log /dev/null -- "$@" </dev/null >/dev/null 2>&1 9<&-
  else
    "$@" </dev/null >/dev/null 2>&1 9<&-
  fi
}
detach() {
  mkdir -p "$DATA" 2>/dev/null
  if [ -x "$BIN" ]; then
    "$BIN" --detach --log "$DATA/hotinstall.log" -- "$@" </dev/null >>"$DATA/hotinstall.log" 2>&1 9<&- &
  elif command -v setsid >/dev/null 2>&1; then
    setsid "$@" </dev/null >>"$DATA/hotinstall.log" 2>&1 9<&- &
  elif command -v nohup >/dev/null 2>&1; then
    nohup "$@" </dev/null >>"$DATA/hotinstall.log" 2>&1 9<&- &
  else
    "$@" </dev/null >>"$DATA/hotinstall.log" 2>&1 9<&- &
  fi
}
# 界限必须盖过 clear_chain_shell 的 25 秒总时限 + stop 阶梯：
# 旧界限 20 秒会在清链中途把 force-stop 整组杀掉，链半删、
# 旧守护可能还没死，新守护随即与残留进程互 flush/删链
# （vivo 越狱：mangle 链消失、REJ 117/364）。
bounded 40 sh "$MODDIR/adblock.sh" force-stop
# 双轨互斥：另一轨（temproot 独立轨 / modules 轨）的守护有
# 自己的 data 目录与单例锁，只停本轨挡不住它在新守护建链
# 时按自愈逻辑重下发/清链。两轨都停，数据保留。
for _other in /data/adb/modules/nora_adblock /data/adb/nora_adblock_temproot; do
  [ "$_other" = "$MODDIR" ] && continue
  [ -f "$_other/adblock.sh" ] || continue
  echo "- hot install: 停止另一轨守护 ($_other)"
  bounded 40 env NORA_DATA_DIR="$_other/data" NORA_ADBLOCK_DIR="$_other/data" NORA_LIST_DIR="$_other/data" sh "$_other/adblock.sh" force-stop
done
# force-stop 被界限杀掉时旧守护可能残留：新守护启动前必须
# 确认没有任何 nora-adblockd 还活着，否则双守护互拆链。
# exe 模式带尾随 *：二进制被新版替换后 readlink 带 " (deleted)"。
kill_stale_daemons() {
  _ks_sig=$1
  for _p in /proc/[0-9]*; do
    _exe=$(readlink "$_p/exe" 2>/dev/null)
    case "$_exe" in
      */nora_adblock/nora-adblockd*|*/nora_adblock/bin/nora-adblockd-arm64*|*/nora_adblock_temproot/nora-adblockd*|*/nora_adblock_temproot/bin/nora-adblockd-arm64*)
        kill "$_ks_sig" "${_p#/proc/}" 2>/dev/null ;;
    esac
  done
}
# r82: 先杀看护再杀守护。旧顺序杀守护期间看护 ensure 会把
# 旧守护拉回来占 NFQUEUE，新守护 bind EPERM 退出清链。
if [ -f "$DATA/.service.lock/owner" ]; then
  _o_pid=$(cut -d' ' -f1 < "$DATA/.service.lock/owner" 2>/dev/null)
  case "$_o_pid" in ''|*[!0-9]*) ;; *) kill "$_o_pid" 2>/dev/null ;; esac
fi
for _p in /proc/[0-9]*; do
  _c=$(tr '\0' ' ' < "$_p/cmdline" 2>/dev/null)
  case "$_c" in
    *"/nora_adblock/service.sh"*|*"/nora_adblock_temproot/service.sh"*)
      kill "${_p#/proc/}" 2>/dev/null ;;
  esac
done
kill_stale_daemons -TERM
# 给旧守护留出清链退出的时间（legacy 逐条删链慢），最多 5 秒
_w=0
while [ "$_w" -lt 25 ]; do
  _alive=0
  for _p in /proc/[0-9]*; do
    _exe=$(readlink "$_p/exe" 2>/dev/null)
    case "$_exe" in
      */nora_adblock/nora-adblockd*|*/nora_adblock/bin/nora-adblockd-arm64*|*/nora_adblock_temproot/nora-adblockd*|*/nora_adblock_temproot/bin/nora-adblockd-arm64*)
        _alive=1 ;;
    esac
  done
  [ "$_alive" = "0" ] && break
  sleep 0.2; _w=$((_w + 1))
done
kill_stale_daemons -KILL
# r82: 等旧守护进程真消失（队列释放）再拉新看护，最多 5 秒
_w=0
while [ "$_w" -lt 25 ]; do
  _alive=0
  for _p in /proc/[0-9]*; do
    _exe=$(readlink "$_p/exe" 2>/dev/null)
    case "$_exe" in
      */nora_adblock/nora-adblockd*|*/nora_adblock/bin/nora-adblockd-arm64*|*/nora_adblock_temproot/nora-adblockd*|*/nora_adblock_temproot/bin/nora-adblockd-arm64*)
        _alive=1 ;;
    esac
  done
  [ "$_alive" = "0" ] && break
  sleep 0.2; _w=$((_w + 1))
done
if [ -f "$DATA/.service.lock/owner" ]; then
  _o_pid=$(cut -d' ' -f1 < "$DATA/.service.lock/owner" 2>/dev/null)
  case "$_o_pid" in ''|*[!0-9]*) ;; *) kill "$_o_pid" 2>/dev/null ;; esac
fi
for _p in /proc/[0-9]*; do
  _c=$(tr '\0' ' ' < "$_p/cmdline" 2>/dev/null)
  case "$_c" in
    *"/nora_adblock/service.sh"*|*"/nora_adblock_temproot/service.sh"*)
      kill "${_p#/proc/}" 2>/dev/null ;;
  esac
done
sleep 1
rm -f "$DATA/.maintain-stop" 2>/dev/null
rm -rf "$DATA/.service.lock" 2>/dev/null
detach sh "$MODDIR/service.sh"
daemon_alive() {
  _d_pid=""
  [ -f "$DATA/daemon.pid" ] && read -r _d_pid _d_rest < "$DATA/daemon.pid" 2>/dev/null
  case "$_d_pid" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$_d_pid" 2>/dev/null || return 1
  _d_cmd=$(tr '\0' ' ' < "/proc/$_d_pid/cmdline" 2>/dev/null)
  case "$_d_cmd" in *nora-adblockd*) return 0 ;; esac
  return 1
}
_w=0
while [ "$_w" -lt 50 ]; do
  daemon_alive && break
  sleep 0.2; _w=$((_w + 1))
done
# r82: 装完必须自动运行，不让用户手动重启守护。看护没拉起
# 就直接 start，最多三轮（清维护标志+退避文件），每轮等确认。
_try=0
while ! daemon_alive && [ "$_try" -lt 3 ]; do
  rm -f "$DATA/.maintain-stop" "$DATA/.ensure_backoff" 2>/dev/null
  bounded 25 sh "$MODDIR/adblock.sh" start
  _w=0
  while [ "$_w" -lt 50 ]; do
    daemon_alive && break
    sleep 0.2; _w=$((_w + 1))
  done
  _try=$((_try + 1))
done
if daemon_alive; then
  echo "- hot install: 新版守护已运行 (pid=$_d_pid)"
  # 守护活着不等于链挂上了：legacy 逐条建链（v4+v6 上千次
  # iptables 调用）慢，且建链可能被外力 flush。等 mangle
  # OUTPUT 跳转真正入内核再报完成，最多 30 秒；没挂上如实
  # 报，守护自愈（60 秒探针）会重下发，不要假报成功。
  chains_hooked() {
    _ch_ok=1
    for _b in iptables ip6tables; do
      command -v "$_b" >/dev/null 2>&1 || continue
      "$_b" -w 2 -t mangle -C OUTPUT -j NORA_ADBLOCK >/dev/null 2>&1 || _ch_ok=0
    done
    [ "$_ch_ok" = "1" ]
  }
  _w=0
  while [ "$_w" -lt 60 ]; do
    chains_hooked && break
    daemon_alive || break
    sleep 0.5; _w=$((_w + 1))
  done
  if chains_hooked; then
    _rej=""
    iptables -w 2 -t filter -C OUTPUT -j NORA_ADBLOCK_REJ >/dev/null 2>&1 && _rej="，filter REJECT 链已挂"
    echo "- hot install: iptables 链已重建并挂上 OUTPUT$_rej"
  else
    echo "! hot install: 守护已运行但 mangle 链跳转未确认入内核，守护自愈将重下发；稍后看面板 rules 状态"
  fi
else
  echo "! hot install: 守护未确认启动，看护后台重试中；仍不行选软重启"
fi
exec <&9 9<&-
exit 0
