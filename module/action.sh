#!/system/bin/sh
# Magisk 下点模块的 Action 按钮打开面板; KSU / APatch 请用管理器自带的面板入口。
MODDIR=${0%/*}
# fix54r2: $0 不带斜杠时 MODDIR 会变成脚本名本身，兜底为当前目录
[ "$MODDIR" = "$0" ] && MODDIR=.
WEBUI_PKG=io.github.a13e300.ksuwebui

# fix54r2: Magisk 环境下 /data/adb/ksu 可能是旧 KSU 的残留目录，不能据此误判为
# KernelSU 而拒绝打开面板。MAGISK_VER 非空 = 当前是 Magisk 在跑 action.sh，
# 此时只认环境变量、不认残留目录；MAGISK_VER 为空才用目录存在性兜底判断。
_is_ksu=0; _is_apatch=0
[ "$KSU" = "true" ] && _is_ksu=1
[ "$APATCH" = "true" ] && _is_apatch=1
if [ -z "$MAGISK_VER" ]; then
  [ -d /data/adb/ksu ] && _is_ksu=1
  [ -d /data/adb/apatch ] && _is_apatch=1
fi
if [ "$_is_ksu" = "1" ] || [ "$_is_apatch" = "1" ]; then
  echo "请在 KernelSU / APatch 管理器里打开本模块的 WebUI 面板。"
  exit 0
fi

# fix54r2: 包名精确匹配整行 "package:<pkg>"，子串命中（如同前缀的别的包）不算已装
_pkg_installed() {
  pm list packages 2>/dev/null | grep -qxF "package:$WEBUI_PKG"
}

if ! _pkg_installed; then
  if [ -f "$MODDIR/webui.apk" ]; then
    APK_DIR="${TMPDIR:-/data/local/tmp}"
    mkdir -p "$APK_DIR" 2>/dev/null
    # fix54r2: 临时名带 pid+时间戳，避免固定名被别的进程预占/抢读
    APK_TMP="$APK_DIR/webui.$$.$(date +%s 2>/dev/null).apk"
    _src_sz=$(wc -c < "$MODDIR/webui.apk" 2>/dev/null | tr -d ' ')
    # fix54r2: cp 成功且大小与源一致才 pm install，半截文件不送去装
    if cp "$MODDIR/webui.apk" "$APK_TMP" 2>/dev/null \
       && [ -s "$APK_TMP" ] \
       && [ "$(wc -c < "$APK_TMP" 2>/dev/null | tr -d ' ')" = "$_src_sz" ]; then
      _inst_out=$(pm install "$APK_TMP" 2>&1)
      _inst_rc=$?
      case "$_inst_out" in
        *Success*) ;;
        *) [ "$_inst_rc" = "0" ] || echo "KSU WebUI 安装失败：$_inst_out" ;;
      esac
    else
      echo "webui.apk 复制失败（源大小 ${_src_sz:-未知}），未尝试安装。"
    fi
    rm -f "$APK_TMP"
  fi
fi

if _pkg_installed; then
  if /system/bin/am start -n io.github.a13e300.ksuwebui/.WebUIActivity --es id nora_adblock >/dev/null 2>&1; then
    echo "正在打开面板…"
    exit 0
  fi
  echo "KSU WebUI 已装但面板拉起失败，请在 KSU WebUI 里手动打开本模块。"
  exit 1
else
  echo "未装 KSU WebUI，面板打不开。请手动安装：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
  exit 1
fi
