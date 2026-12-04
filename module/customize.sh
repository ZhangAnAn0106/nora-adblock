#!/system/bin/sh
# 广告拦截（自研 NFQUEUE）安装脚本
# 只带 arm64 二进制；配置与名单只在缺失时播种，已有文件一律不覆盖。
# 安装界面只留注意事项与检测：播种、补行静默进行，不逐条打印。

if [ "$ARCH" != "arm64" ] && [ "$ARCH" != "" ]; then
  abort "仅支持 arm64 设备（当前: $ARCH）"
fi

DATA=/data/adb/nora_adblock
mkdir -p "$DATA"

seed() {
  if [ ! -f "$DATA/$1" ]; then
    cp "$MODPATH/data/$1" "$DATA/$1"
  fi
}

seed config
# v1.0.2 新增 LOGGING 键: 已有 config 缺这行时只补一行, 不动其它配置
if [ -f "$DATA/config" ] && ! grep -q '^LOGGING=' "$DATA/config"; then
  echo "LOGGING=1" >> "$DATA/config"
fi
# v1.0.5 新增 QUIC_FILTER 键: 已有 config 缺这行时只补一行, 不动其它配置
if [ -f "$DATA/config" ] && ! grep -q '^QUIC_FILTER=' "$DATA/config"; then
  echo "QUIC_FILTER=1" >> "$DATA/config"
fi
# v1.0.6 新增云端更新键: 已有 config 缺这行时只补一行, 不动其它配置
if [ -f "$DATA/config" ]; then
  if ! grep -q '^CLOUD_RULES=' "$DATA/config"; then
    echo "CLOUD_RULES=1" >> "$DATA/config"
  fi
  if ! grep -q '^CLOUD_AUTO=' "$DATA/config"; then
    echo "CLOUD_AUTO=1" >> "$DATA/config"
  fi
  if ! grep -q '^CLOUD_INTERVAL_HOURS=' "$DATA/config"; then
    echo "CLOUD_INTERVAL_HOURS=24" >> "$DATA/config"
  fi
fi
# v1.0.10 新增主题键: 已有 config 缺这行时只补一行, 不动其它配置
if [ -f "$DATA/config" ]; then
  if ! grep -q '^THEME_MODE=' "$DATA/config"; then
    echo "THEME_MODE=auto" >> "$DATA/config"
  fi
  if ! grep -q '^MONET=' "$DATA/config"; then
    echo "MONET=1" >> "$DATA/config"
  fi
  if ! grep -q '^LIQUID_GLASS=' "$DATA/config"; then
    echo "LIQUID_GLASS=1" >> "$DATA/config"
  fi
  if ! grep -q '^BLUR=' "$DATA/config"; then
    echo "BLUR=1" >> "$DATA/config"
  fi
fi
# 公开版不生成 capture_stats: 清掉从其它版本刷过来时留下的残留文件,
# 并从已有 config 里删掉 CAPTURE 一行 (本版守护进程不读这个键)。
rm -f "$DATA/capture_stats" "$DATA/capture_stats.tmp"
if [ -f "$DATA/config" ] && grep -q '^CAPTURE=' "$DATA/config"; then
  grep -v '^CAPTURE=' "$DATA/config" > "$DATA/config.tmpc" && mv "$DATA/config.tmpc" "$DATA/config"
fi
# v1.0.6: 内置快照已移除, blocklist.txt / whitelist.txt 是云端下载的
# 名单, 仓库里只有空占位。安装/升级一律只播种 (缺失时写占位), 绝不覆盖
# $DATA 里已下载的规则；用户自己的名单与安全白名单同样只播种不覆盖。
# 云端规则文件 (rule_sources.txt / cloud_status.txt / .bak 备份) 一律保留,
# 升级绝不删除——删掉它们等于丢掉已下载的规则。(旧版下线云订阅时的清理块已删。)
seed blocklist.txt
seed whitelist.txt
seed block_wildcard.txt
seed allow_wildcard.txt
seed safety_whitelist.txt
seed rule_sources.txt
# v1.0.9: 已有订阅源是 raw 地址时 (1.0.6 旧版) 升级自动迁到 jsDelivr。
# (1.0.7 只改了包内默认, seed 不覆盖已有文件, 老用户升级后订阅源还是 raw,
#  在国内直连超时, 更新一直失败。)
if [ -f "$DATA/rule_sources.txt" ] && grep -q 'raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules' "$DATA/rule_sources.txt" 2>/dev/null; then
  sed 's|https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/|https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/|g' "$DATA/rule_sources.txt" > "$DATA/rule_sources.txt.tmp" && mv "$DATA/rule_sources.txt.tmp" "$DATA/rule_sources.txt"
  ui_print "- 已把订阅源 raw 地址迁移为 jsDelivr"
fi
# v1.0.11: 拦截规则只留自建，升级时把已有订阅源里的 anti-AD 行删掉。
if [ -f "$DATA/rule_sources.txt" ] && grep -q 'anti-ad.net' "$DATA/rule_sources.txt" 2>/dev/null; then
  grep -v 'anti-ad.net' "$DATA/rule_sources.txt" > "$DATA/rule_sources.txt.tmp" && mv "$DATA/rule_sources.txt.tmp" "$DATA/rule_sources.txt"
  ui_print "- 已从订阅源移除 anti-AD（只留自建规则）"
fi
seed user_blocklist.txt
seed user_whitelist.txt

# v1.0.3: 安装时检测 BoxProxy 是否存在, 结果写运行状态 boxproxy.state
# (不是用户配置; 守护进程每次启动还会复查, 装/卸 BoxProxy 自动跟随)。
# 豁免按需启用: 没装 BoxProxy 就不下发它的 mark/应用 uid 豁免规则。
BP_PKG=com.boxproxy.box
BP_STATE=absent
if pm path "$BP_PKG" >/dev/null 2>&1; then
  BP_STATE=present
elif grep -q "^$BP_PKG " /data/system/packages.list 2>/dev/null; then
  BP_STATE=present
elif [ -d "/data/data/$BP_PKG" ]; then
  BP_STATE=present
fi
if [ "$BP_STATE" = "present" ]; then BP_EXEMPT=on; else BP_EXEMPT=off; fi
{
  echo "boxproxy=$BP_STATE"
  echo "exemptions=$BP_EXEMPT"
  echo "checked=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
} > "$DATA/boxproxy.state"
chmod 644 "$DATA/boxproxy.state" 2>/dev/null


# v1.2.3: 安装时检测 root 方案: KernelSU / APatch / Magisk。
# Magisk 本身没有面板入口, 面板要靠 KSU WebUI 才能打开, 因此 Magisk 下
# 自动安装随包附带的 KSU WebUI (io.github.a13e300.ksuwebui, 5ec1cff v1.0)。
# 检测结果写 $DATA/root_manager, 供以后参考 (不是用户配置)。
ROOT_MGR=unknown
if [ "$KSU" = "true" ]; then
  ROOT_MGR=kernelsu
elif [ "$APATCH" = "true" ]; then
  ROOT_MGR=apatch
elif [ -n "$MAGISK_VER_CODE" ] || [ -n "$MAGISK_VER" ]; then
  ROOT_MGR=magisk
elif [ -d /data/adb/ksu ]; then
  ROOT_MGR=kernelsu
elif [ -d /data/adb/apatch ]; then
  ROOT_MGR=apatch
elif command -v magisk >/dev/null 2>&1; then
  ROOT_MGR=magisk
fi
echo "manager=$ROOT_MGR" > "$DATA/root_manager"
chmod 644 "$DATA/root_manager" 2>/dev/null

WEBUI_PKG=io.github.a13e300.ksuwebui
WEBUI_OK=0
if [ "$ROOT_MGR" = "magisk" ]; then
  if pm list packages 2>/dev/null | grep -q "$WEBUI_PKG"; then
    WEBUI_OK=1
  elif [ -f "$MODPATH/webui.apk" ]; then
    ui_print "- Magisk 没有自带面板入口，正在安装 KSU WebUI…"
    APK_TMP="${TMPDIR:-/data/local/tmp}/webui.apk"
    cp "$MODPATH/webui.apk" "$APK_TMP" 2>/dev/null
    pm install "$APK_TMP" >/dev/null 2>&1
    rm -f "$APK_TMP"
    if pm list packages 2>/dev/null | grep -q "$WEBUI_PKG"; then
      WEBUI_OK=1
    fi
  fi
  if [ "$WEBUI_OK" = "1" ]; then
    ui_print "- 面板可用：打开 KSU WebUI，点本模块即可打开面板；或在 Magisk 里点模块的 Action 按钮"
  else
    ui_print "- KSU WebUI 未装上：面板打不开，模块本身不受影响"
    ui_print "  请手动安装 KSU WebUI 再打开面板：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
  fi
elif [ "$ROOT_MGR" = "kernelsu" ] || [ "$ROOT_MGR" = "apatch" ]; then
  ui_print "- 检测到 $ROOT_MGR：面板在管理器模块页直接打开"
else
  ui_print "- 未识别 root 方案：面板请在 KernelSU / APatch 管理器里打开，Magisk 需另装 KSU WebUI"
fi

chmod 755 "$MODPATH/nora-adblockd" "$MODPATH/adblock.sh" "$MODPATH/service.sh" "$MODPATH/uninstall.sh" 2>/dev/null
chmod 644 "$DATA/config" "$DATA/blocklist.txt" "$DATA/whitelist.txt" "$DATA/block_wildcard.txt" "$DATA/allow_wildcard.txt" "$DATA/safety_whitelist.txt" "$DATA/rule_sources.txt" "$DATA/user_blocklist.txt" "$DATA/user_whitelist.txt" 2>/dev/null

ui_print "- 广告拦截模块安装完成，重启后生效"
ui_print "- 首次安装需联网拉一次规则：开机后自动更新，或进 WebUI「云端规则」点立即更新；拉取前不拦截"
if [ "$BP_STATE" = "present" ]; then
  ui_print "- 已检测到 BoxProxy：代理核心(uid 0)/应用 uid/代理 mark 豁免已启用"
else
  ui_print "- 未检测到 BoxProxy：代理豁免未启用（日后装上会自动生效，无需重刷）"
fi
