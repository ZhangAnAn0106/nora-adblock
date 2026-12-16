#!/system/bin/sh
# 1.6.0-r52: 临时 root 适配 (Sesame Timer 等, 重启失效) + root 模式识别。
# 越狱模式 (late-load) 也可以直接在 KernelSU 管理器里安装本模块 zip,
# 装完软重启 (管理器里选软重启, 或 sh temproot.sh soft-reboot) 即可加载
# 模块与面板, 临时 root 不丢; 完整重启才失效, 需重跑临时 root + 软重启。
# 完全 root (KernelSU/Magisk/APatch) 不走这里, 行为不变。
# 临时 root 用法: 解压模块包到任意目录, 以 root 运行:
#   sh temproot.sh install   首次安装到 /data/adb/nora_adblock_temproot 并启动
#   sh /data/adb/nora_adblock_temproot/temproot.sh start   每次开机重跑临时 root 后启动
#   sh /data/adb/nora_adblock_temproot/temproot.sh stop|status|mode|soft-reboot
# 数据 (规则/配置/统计) 在安装目录 data/ 下, 重启保留。
case "$0" in */*) SELFDIR=${0%/*} ;; *) SELFDIR=. ;; esac
case "$SELFDIR" in /*) ;; *) SELFDIR=$(cd "$SELFDIR" 2>/dev/null && pwd) ;; esac
DEST=/data/adb/nora_adblock_temproot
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
[ -n "${NORA_TEMPROOT_DEST:-}" ] && DEST=$NORA_TEMPROOT_DEST

root_mode() {
  # r52: 统一走 adblock.sh root-mode (越狱/LKM/GKI/Magisk/APatch 识别)
  for _a in "$DEST/adblock.sh" "$SELFDIR/adblock.sh"; do
    if [ -f "$_a" ]; then
      _m=$(sh "$_a" root-mode 2>/dev/null | sed -n 's/^root_mode=//p' | head -n 1)
      [ -n "$_m" ] && { echo "$_m"; return; }
    fi
  done
  echo unknown
}

do_soft_reboot() {
  need_root
  for _k in /data/adb/ksud /data/adb/ksu/bin/ksud; do
    [ -x "$_k" ] && exec "$_k" soft-reboot
  done
  command -v ksud >/dev/null 2>&1 && exec ksud soft-reboot
  echo "找不到 ksud: 在 KernelSU 管理器里选软重启"; exit 1
}

need_root() {
  [ "$(id -u 2>/dev/null)" = "0" ] || { echo "需要 root: 先跑临时 root 再执行"; exit 1; }
}

# r69: 有界运行（$1=秒数 其余=命令，输出丢弃，返回 rc，超时 124
# 杀进程组）。force-stop/stop 在 xtables 锁竞争下能挂几分钟，
# 旧版同步等 = install/stop 界面无限挂。走 --detach 独立
# session 才能按组杀且不占调用方管道。
nora_bounded() {
  _nb_secs=$1; shift
  _nb_bin=""
  for _nb_b in "$DEST/nora-adblockd" "$SELFDIR/nora-adblockd" "$SELFDIR/bin/nora-adblockd-arm64"; do
    [ -x "$_nb_b" ] && { _nb_bin=$_nb_b; break; }
  done
  if [ -n "$_nb_bin" ]; then
    "$_nb_bin" --detach -- "$@" </dev/null >/dev/null 2>&1 &
  elif command -v setsid >/dev/null 2>&1; then
    setsid "$@" </dev/null >/dev/null 2>&1 &
  else
    "$@" </dev/null >/dev/null 2>&1 &
  fi
  _nb_pid=$!
  _nb_w=0; _nb_max=$((_nb_secs * 5))
  while kill -0 "$_nb_pid" 2>/dev/null && [ "$_nb_w" -lt "$_nb_max" ]; do
    sleep 0.2; _nb_w=$((_nb_w + 1))
  done
  if kill -0 "$_nb_pid" 2>/dev/null; then
    kill -TERM "-$_nb_pid" 2>/dev/null; sleep 1; kill -KILL "-$_nb_pid" 2>/dev/null
    wait "$_nb_pid" 2>/dev/null
    return 124
  fi
  wait "$_nb_pid" 2>/dev/null
  return $?
}
# r69: 停 temproot 看护并等退（验 cmdline 身份），防覆盖文件时
# 看护 ensure 把守护拉回来/脚本读到一半被截断。
nora_stop_watchdog() {
  _sw_lock="$DEST/data/.service.lock/owner"
  [ -f "$_sw_lock" ] || return 0
  _sw_pid=$(cut -d' ' -f1 < "$_sw_lock" 2>/dev/null)
  case "$_sw_pid" in ''|*[!0-9]*) return 0 ;; esac
  _sw_cmd=$(tr '\0' ' ' < "/proc/$_sw_pid/cmdline" 2>/dev/null)
  case "$_sw_cmd" in *nora_adblock_temproot/service.sh*) ;; *) return 0 ;; esac
  kill "$_sw_pid" 2>/dev/null
  _sw_w=0
  while kill -0 "$_sw_pid" 2>/dev/null && [ "$_sw_w" -lt 25 ]; do
    sleep 0.2; _sw_w=$((_sw_w + 1))
  done
  if kill -0 "$_sw_pid" 2>/dev/null; then
    _sw_cmd=$(tr '\0' ' ' < "/proc/$_sw_pid/cmdline" 2>/dev/null)
    case "$_sw_cmd" in *nora_adblock_temproot/service.sh*) kill -9 "$_sw_pid" 2>/dev/null ;; esac
  fi
  return 0
}

do_install() {
  need_root
  [ -f "$SELFDIR/module.prop" ] || { echo "请在模块解压目录里运行 install"; exit 1; }
  # r69: 覆盖前先落维护标志+停看护+有界停旧守护。旧版只同步
  # force-stop（能挂几分钟），看护还在每 5 秒 ensure，覆盖到
  # 一半守护又被拉起、cp 截断正在执行的脚本/二进制
  # （ETXTBSY 静默失败还报安装成功，跑的仍是旧二进制）。
  mkdir -p "$DEST/data" || exit 1
  printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$DEST/data/.maintain-stop" 2>/dev/null
  nora_stop_watchdog
  if [ -f "$DEST/adblock.sh" ]; then
    nora_bounded 25 env NORA_DATA_DIR="$DEST/data" NORA_ADBLOCK_DIR="$DEST/data" NORA_LIST_DIR="$DEST/data" sh "$DEST/adblock.sh" force-stop
    _di_rc=$?
    if [ "$_di_rc" != "0" ]; then
      echo "警告: 旧守护未能在 25 秒内停止 (rc=$_di_rc)，继续覆盖，启动后以新版为准；若拦截异常请重启后重跑 start"
    fi
  fi
  # 代码覆盖更新, data/ 已有文件保留 (规则配置统计不丢)。
  # r69: 文件 tmp+mv 原子替换（运行中 shell/守护保持旧 inode，
  # 不读到截断文件）；目录整包换（webroot/bin 先拷临时目录再 mv）。
  _di_fail=0
  for _f in "$SELFDIR"/*; do
    _b=${_f##*/}
    [ "$_b" = "data" ] && continue
    if [ -d "$_f" ]; then
      rm -rf "$DEST/.${_b}.new.$$" 2>/dev/null
      if cp -rf "$_f" "$DEST/.${_b}.new.$$" 2>/dev/null; then
        rm -rf "$DEST/.${_b}.old.$$" 2>/dev/null
        [ -e "$DEST/$_b" ] && mv -f "$DEST/$_b" "$DEST/.${_b}.old.$$" 2>/dev/null
        if mv -f "$DEST/.${_b}.new.$$" "$DEST/$_b" 2>/dev/null; then
          rm -rf "$DEST/.${_b}.old.$$" 2>/dev/null
        else
          [ -e "$DEST/.${_b}.old.$$" ] && mv -f "$DEST/.${_b}.old.$$" "$DEST/$_b" 2>/dev/null
          _di_fail=1; echo "警告: 目录 $_b 覆盖失败，保留旧版"
        fi
      else
        rm -rf "$DEST/.${_b}.new.$$" 2>/dev/null
        _di_fail=1; echo "警告: 目录 $_b 复制失败，保留旧版"
      fi
    else
      if cp -f "$_f" "$DEST/.${_b}.new.$$" 2>/dev/null \
         && mv -f "$DEST/.${_b}.new.$$" "$DEST/$_b" 2>/dev/null; then
        :
      else
        rm -f "$DEST/.${_b}.new.$$" 2>/dev/null
        _di_fail=1; echo "警告: 文件 $_b 覆盖失败，保留旧版"
      fi
    fi
  done
  for _f in "$SELFDIR"/data/*; do
    _b=${_f##*/}
    [ -e "$DEST/data/$_b" ] || cp -f "$_f" "$DEST/data/$_b" 2>/dev/null
  done
  for _pair in "nora-adblockd-arm64 nora-adblockd" "nora-ipblock-arm64 nora-ipblock" "ipset-arm64 ipset"; do
    set -- $_pair
    if [ -f "$DEST/bin/$1" ]; then
      cp -f "$DEST/bin/$1" "$DEST/.$2.new.$$" 2>/dev/null \
        && mv -f "$DEST/.$2.new.$$" "$DEST/$2" 2>/dev/null \
        || { rm -f "$DEST/.$2.new.$$" 2>/dev/null; _di_fail=1; echo "警告: $2 覆盖失败，保留旧版"; }
    fi
  done
  chmod 755 "$DEST"/*.sh "$DEST/nora-adblockd" "$DEST/nora-ipblock" "$DEST/ipset" 2>/dev/null
  [ -x "$DEST/nora-adblockd" ] || { echo "安装失败: 守护二进制不可执行"; exit 1; }
  # r69: 二进制真能跑再启动（有界 --version），坏包明确报错不假装成功
  _di_ver="${TMPDIR:-/data/local/tmp}/nora_temproot_ver.$$"
  rm -f "$_di_ver" 2>/dev/null
  "$DEST/nora-adblockd" --detach --log "$_di_ver" -- "$DEST/nora-adblockd" --version </dev/null >/dev/null 2>&1 &
  _di_vpid=$!; _di_vw=0
  while kill -0 "$_di_vpid" 2>/dev/null && [ "$_di_vw" -lt 25 ]; do sleep 0.2; _di_vw=$((_di_vw + 1)); done
  if kill -0 "$_di_vpid" 2>/dev/null; then
    kill -KILL "-$_di_vpid" 2>/dev/null; wait "$_di_vpid" 2>/dev/null
    echo "安装失败: 守护二进制 --version 5 秒无响应（包损坏/架构不符）"; rm -f "$_di_ver" 2>/dev/null; exit 1
  fi
  wait "$_di_vpid" 2>/dev/null
  _di_vout=""; [ -f "$_di_ver" ] && IFS= read -r _di_vout < "$_di_ver" 2>/dev/null
  rm -f "$_di_ver" 2>/dev/null
  case "$_di_vout" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "安装失败: 守护二进制 --version 输出异常: ${_di_vout:-无输出}（包损坏/架构不符）"; exit 1 ;;
  esac
  [ "$_di_fail" = "1" ] && echo "警告: 部分文件覆盖失败（见上），其余已更新"
  echo "已安装到 $DEST (root_mode=$(root_mode))"
  # r69: 先启动再后台拉云规则（旧版更新与启动并发，update-rules
  # 的 restart 与 start 抢守护）；不拿种子名单假生效。
  do_start
  _di_start_rc=$?
  nora_detach env NORA_DATA_DIR="$DEST/data" NORA_ADBLOCK_DIR="$DEST/data" NORA_LIST_DIR="$DEST/data" sh "$DEST/adblock.sh" update-rules
  return $_di_start_rc
}

do_start() {
  need_root
  [ -f "$DEST/service.sh" ] || { echo "未安装, 先运行 install"; exit 1; }
  # r63: 显式 start 恢复 ENABLED=1（stop 写 0 后 start 不回来是旧 bug），
  # 直接 ensure 拉守护不等看护 boot 等待，看护同时拉起保活。
  rm -f "$DEST/data/.maintain-stop" 2>/dev/null
  nora_detach env NORA_DATA_DIR="$DEST/data" NORA_ADBLOCK_DIR="$DEST/data" NORA_LIST_DIR="$DEST/data" sh "$DEST/adblock.sh" start
  nora_detach sh "$DEST/service.sh"
  # r69: 轮询 pidfile 内建判活（旧版每秒同步跑 adblock status，
  # status 本身能挂几秒，15 秒上限形同虚设）。有界 20 秒。
  _i=0
  while [ $_i -lt 20 ]; do
    sleep 1; _i=$((_i+1))
    _ds_pid=""
    [ -f "$DEST/data/daemon.pid" ] && read -r _ds_pid _ds_d < "$DEST/data/daemon.pid" 2>/dev/null
    case "$_ds_pid" in ''|*[!0-9]*) continue ;; esac
    kill -0 "$_ds_pid" 2>/dev/null || continue
    _ds_cmd=""; IFS= read -r _ds_cmd < "/proc/$_ds_pid/cmdline" 2>/dev/null
    case "$_ds_cmd" in
      *nora-adblockd*)
        echo "启动成功: 守护运行中 (pid=$_ds_pid), 拦截生效 (重启后需重跑临时 root 再 start)"
        return 0
        ;;
    esac
  done
  echo "启动未确认: 守护 20 秒内没起来，看 $DEST/data/daemon.log 末尾；看护仍在后台重试，稍后 sh $DEST/temproot.sh status 复查"
  return 1
}

do_stop() {
  need_root
  # r69: 有界停（旧版同步 stop 能挂几分钟）；先停看护防它把
  # 守护拉回来，再停守护。
  printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$DEST/data/.maintain-stop" 2>/dev/null
  nora_stop_watchdog
  nora_bounded 25 env NORA_DATA_DIR="$DEST/data" NORA_ADBLOCK_DIR="$DEST/data" NORA_LIST_DIR="$DEST/data" sh "$DEST/adblock.sh" stop
  _dst_rc=$?
  if [ "$_dst_rc" = "0" ]; then
    echo "已停止（start 可恢复）"
  else
    echo "停止未确认 (rc=$_dst_rc)：看 $DEST/data/daemon.log；维护标志 180 秒内看护不会拉回"
    return 1
  fi
}
do_uninstall() {
  need_root
  printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$DEST/data/.maintain-stop" 2>/dev/null
  nora_stop_watchdog
  if [ -f "$DEST/adblock.sh" ]; then
    nora_bounded 25 env NORA_DATA_DIR="$DEST/data" NORA_ADBLOCK_DIR="$DEST/data" NORA_LIST_DIR="$DEST/data" sh "$DEST/adblock.sh" force-stop
    _du_rc=$?
    [ "$_du_rc" != "0" ] && echo "警告: 守护未能在 25 秒内停止 (rc=$_du_rc)，继续删目录；链残留重启后消失"
  fi
  rm -rf "$DEST" 2>/dev/null
  if [ -e "$DEST" ]; then
    echo "卸载未完成: $DEST 仍存在（有进程占着？重启后手动删）"
    return 1
  fi
  echo "已卸载 temproot 独立轨"
}

case "${1:-status}" in
  install) do_install ;;
  start) do_start ;;
  stop) do_stop ;;
  uninstall) do_uninstall ;;
  diag) env NORA_DATA_DIR="$DEST/data" NORA_ADBLOCK_DIR="$DEST/data" NORA_LIST_DIR="$DEST/data" sh "$DEST/adblock.sh" diag-export ;;
  mode) root_mode ;;
  soft-reboot) do_soft_reboot ;;
  status)
    echo "root_mode=$(root_mode)"
    [ -f "$DEST/adblock.sh" ] && sh "$DEST/adblock.sh" status 2>/dev/null | grep -E '^running=|^state_class='
    ;;
  *) echo "用法: temproot.sh install|start|stop|status|mode|soft-reboot|uninstall"; exit 2 ;;
esac
