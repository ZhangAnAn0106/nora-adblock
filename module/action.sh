#!/system/bin/sh
# Magisk 下点模块的 Action 按钮打开面板; KSU / APatch 请用管理器自带的面板入口。
MODDIR=${0%/*}
WEBUI_PKG=io.github.a13e300.ksuwebui

if [ "$KSU" = "true" ] || [ -d /data/adb/ksu ] || [ "$APATCH" = "true" ] || [ -d /data/adb/apatch ]; then
  echo "请在 KernelSU / APatch 管理器里打开本模块的 WebUI 面板。"
  exit 0
fi

if ! pm list packages 2>/dev/null | grep -qF "$WEBUI_PKG"; then
  if [ -f "$MODDIR/webui.apk" ]; then
    APK_DIR="${TMPDIR:-/data/local/tmp}"
    mkdir -p "$APK_DIR" 2>/dev/null
    APK_TMP="$APK_DIR/webui.apk"
    cp "$MODDIR/webui.apk" "$APK_TMP" 2>/dev/null
    pm install "$APK_TMP" >/dev/null 2>&1
    rm -f "$APK_TMP"
  fi
fi

if pm list packages 2>/dev/null | grep -qF "$WEBUI_PKG"; then
  /system/bin/am start -n io.github.a13e300.ksuwebui/.WebUIActivity --es id nora_adblock >/dev/null 2>&1
  echo "正在打开面板…"
else
  echo "未装 KSU WebUI，面板打不开。请手动安装：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
fi
