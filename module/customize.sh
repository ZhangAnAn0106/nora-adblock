# r148 全 Rust：customize 被安装器 source，只能留入口；保留/判定/
# 临时 root 直接 ksud soft-reboot 全在 Rust customize-install。
exec </dev/null
MODULE_HOT_INSTALL_REQUEST=false
MODULE_HOT_RUN_SCRIPT=
REPLACE=
REMOVE=
if [ -n "$MODPATH" ]; then
  for _nora_b in nora-adblockd-arm64 nora-ipblock-arm64 ipset-arm64; do
    [ -f "$MODPATH/bin/$_nora_b" ] && chmod 755 "$MODPATH/bin/$_nora_b" 2>/dev/null
  done
  if [ -x "$MODPATH/bin/nora-adblockd-arm64" ]; then
    "$MODPATH/bin/nora-adblockd-arm64" customize-install "$MODPATH"
  else
    ui_print "- nora-adblockd binary missing"
  fi
  unset _nora_b
fi
return 0
