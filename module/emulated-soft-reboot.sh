#!/system/bin/sh
# r52: KernelSU 软重启清理。ksud soft-reboot 停用户空间前运行本脚本
# (阻塞上限约 5 秒): 只停守护清链, 不改 ENABLED, 软重启后 service
# 阶段按原开关重新拉起。越狱模式靠软重启加载模块, 这一步保证旧守护
# 不与新一轮 service 打架。
case "$0" in */*) MODDIR=${0%/*} ;; *) MODDIR=/data/adb/modules/nora_adblock ;; esac
# r57: remove 在时也只做下面停守护清链, 不自卸载不删目录;
# 卸载走 KSU 正常流程 (重启时管理器处理)。
[ -f "$MODDIR/adblock.sh" ] || exit 0
# r63: 先停看护（验 cmdline），防旧看护在软重启后继续用旧代码跑、
# 与新 service 双看护；再停守护清链。
for _lk in "$MODDIR/data/.service.lock/owner" /data/adb/modules/nora_adblock/data/.service.lock/owner /data/adb/modules_update/nora_adblock/data/.service.lock/owner; do
  [ -f "$_lk" ] || continue
  _wp=$(cut -d' ' -f1 < "$_lk" 2>/dev/null)
  case "$_wp" in ''|*[!0-9]*) continue ;; esac
  _wc=$(tr '\0' ' ' < "/proc/$_wp/cmdline" 2>/dev/null)
  case "$_wc" in *nora_adblock/service.sh*|*nora_adblock_temproot/service.sh*) kill "$_wp" 2>/dev/null ;; esac
done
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
( exec </dev/null >/dev/null 2>&1; nora_close_fds; exec sh "$MODDIR/adblock.sh" force-stop ) &
_p=$!
_i=0
while [ $_i -lt 4 ]; do
  kill -0 "$_p" 2>/dev/null || break
  sleep 1; _i=$((_i+1))
done
kill "$_p" 2>/dev/null
# r54: force-stop 写的维护标志 (180s) 必须清掉, 否则软重启后新
# service 看到维护态不拉守护, 守护"没了"。
rm -f "$MODDIR/data/.panel_core.cache" "$MODDIR/data/.panel_tools.cache" /data/adb/modules/nora_adblock/data/.panel_core.cache /data/adb/modules/nora_adblock/data/.panel_tools.cache 2>/dev/null
rm -f "$MODDIR/data/.maintain-stop" /data/adb/modules/nora_adblock/data/.maintain-stop /data/adb/modules_update/nora_adblock/data/.maintain-stop 2>/dev/null
exit 0
