#!/system/bin/sh
# 广告拦截（自研 NFQUEUE）安装脚本
# 只带 arm64 二进制；配置与名单只在缺失时播种，已有文件一律不覆盖。
# 安装界面只留注意事项与检测：播种、补行静默进行，不逐条打印。

# §12：ARCH 为空时不再放行——先从 ro.product.cpu.abi 补，再严格匹配；
# 另校验二进制本身：ELF 头偏移 18 的 e_machine（2 字节小端）183 才是
# AArch64。注意：head -c 64 | grep 'AArch64' 在真机上永远匹配不到
# （头里只有二进制字段，没有这串 ASCII），不能用那写法。
[ -z "$ARCH" ] && ARCH=$(getprop ro.product.cpu.abi 2>/dev/null)
# 1.4.0：双架构。arm64 与 x86_64 各带一个二进制，按设备 ABI 选。
# e_machine（ELF 头偏移 18，2 字节小端）183=AArch64，62=x86-64。
case "$ARCH" in
  arm64*|aarch64) _TAG=arm64; _MACH=183 ;;
  x86_64|amd64|x64) _TAG=amd64; _MACH=62 ;;
  *) abort "不支持的架构（当前: $ARCH；只带 arm64 与 x86_64）" ;;
esac

# P0 安装权限：1.3.5 包内脚本存的是 0660、无执行位，二进制 0770；
# 解压器在真机上是否保留模式是未知数。旧脚本第 33 行在 chmod（旧第
# 248 行）之前直接执行二进制，必然 Permission denied。必须在任何
# exec/dd 前补 755，并 restorecon 一次。
_SRC="$MODPATH/bin/nora-adblockd-$_TAG"
[ -f "$_SRC" ] || abort "缺少 $_TAG 二进制（包损坏：bin/nora-adblockd-$_TAG）"
_BIN="$MODPATH/nora-adblockd"
cp -f "$_SRC" "$_BIN" || abort "复制 $_TAG 二进制失败"
rm -rf "$MODPATH/bin" 2>/dev/null
chmod 755 "$_BIN" "$MODPATH/adblock.sh" "$MODPATH/service.sh" \
  "$MODPATH/uninstall.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" 2>/dev/null
if [ ! -x "$_BIN" ]; then
  # 注意：-x 测试在 noexec 挂载上也会失败（access(X_OK) 被挂载拒绝），
  # 此时 ls 的 mode 仍是 rwx，chmod 并没有失败。只看 mode 位：有 x
  # 就继续走 exec，执行失败再由下面的权限类重试/静态兜底接手；只有
  # mode 里真的没有 x，才说明 chmod 755 失败。
  _m=$(ls -l "$_BIN" 2>/dev/null | head -1)
  case "$_m" in
    -*x*) ;;
    *)
      _ls=$(ls -lZ "$_BIN" 2>/dev/null | head -1)
      abort "解压后 nora-adblockd 仍无执行位（chmod 755 失败）：$_ls"
      ;;
  esac
fi
if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF "$MODPATH" >/dev/null 2>&1
fi

# 架构静态校验：ELF e_machine 在偏移 18，183=AArch64；同时要求 ELF64。
_mach=$(dd if="$_BIN" bs=1 skip=18 count=2 2>/dev/null | od -An -tu2 2>/dev/null | tr -d ' ')
case "$_mach" in
  "$_MACH") ;;
  *) abort "二进制架构与设备不符（e_machine=$_mach，期望 $_MACH / $_TAG，包损坏？）" ;;
esac
_cls=$(dd if="$_BIN" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 2>/dev/null | tr -d ' ')
[ "$_cls" = "2" ] || abort "二进制不是 ELF64（EI_CLASS=$_cls，包损坏？）"
_sz=$(wc -c < "$_BIN" 2>/dev/null | tr -d ' ')
case "$_sz" in ''|*[!0-9]*) abort "读不到二进制大小（包损坏？）" ;; esac
[ "$_sz" -ge 1000000 ] || abort "二进制只有 $_sz 字节，明显截断（包损坏）"

# 1.3.5：存在、ELF64/aarch64、parse-rules、版本与 module.prop 一致。
# 先 chmod 再执行；执行失败不再一律降级——只有“权限/SELinux/noexec”
# 才允许静态兜底，真崩/段错误/无版本输出一律 abort。
grep -q "parse-rules" "$_BIN" 2>/dev/null || abort "二进制不含 parse-rules（包损坏？）"
_MV=$(grep -m1 '^version=' "$MODPATH/module.prop" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
[ -n "$_MV" ] || abort "module.prop 缺少 version（包损坏？）"
_bv_dir=${TMPDIR:-/data/local/tmp}
mkdir -p "$_bv_dir" 2>/dev/null || _bv_dir="$MODPATH"
_bv_err="$_bv_dir/nora-adblock-bv.err"
_bv_out="$_bv_dir/nora-adblock-bv.out"
"$_BIN" --version >"$_bv_out" 2>"$_bv_err"
_rc=$?
_BV=$(head -1 "$_bv_out" 2>/dev/null | tr -d ' \r\n')
case "$_BV" in
  [0-9]*.[0-9]*.[0-9]*)
    [ "$_BV" = "$_MV" ] || abort "二进制版本 $_BV 与 module.prop $_MV 不一致（半装包）"
    ;;
  *)
    _why=$(head -1 "$_bv_err" 2>/dev/null)
    [ -n "$_why" ] || _why="无输出"
    case "$_rc:$_why" in
      *:[Pp]ermission*|*denied*|*permitted*)
        # 有执行位但内核/挂载还是拒绝：可能是 SELinux context 或 noexec。
        # 再 restorecon + 755 重试一次；仍失败才静态兜底，并明确告知。
        if command -v restorecon >/dev/null 2>&1; then restorecon -RF "$MODPATH" >/dev/null 2>&1; fi
        chmod 755 "$_BIN" 2>/dev/null
        "$_BIN" --version >"$_bv_out" 2>"$_bv_err"
        _rc=$?
        _BV=$(head -1 "$_bv_out" 2>/dev/null | tr -d ' \r\n')
        case "$_BV" in
          [0-9]*.[0-9]*.[0-9]*) [ "$_BV" = "$_MV" ] || abort "二进制版本 $_BV 与 module.prop $_MV 不一致（半装包）" ;;
          *)
            _why=$(head -1 "$_bv_err" 2>/dev/null); [ -n "$_why" ] || _why="无输出"
            _ls=$(ls -lZ "$_BIN" 2>/dev/null | head -1)
            ui_print "! 安装器仍拒绝执行 --version（rc=$_rc；$_why；$_ls）"
            ui_print "! 已确认是权限/挂载/SELinux 层；做静态校验：ELF64/aarch64 + parse-rules + 内嵌版本 $_MV"
            grep -a -q -F "$_MV" "$_BIN" 2>/dev/null || abort "静态校验失败：二进制内找不到版本号 $_MV（半装包/包损坏）"
            ui_print "! 静态校验通过；首次启动仍由 Go 版本门禁复核，若启动失败请修 SELinux/noexec 后重启"
            ;;
        esac
        ;;
      *)
        abort "二进制无法执行 --version（rc=$_rc；$_why）；不是权限问题，拒绝安装"
        ;;
    esac
    ;;
esac
rm -f "$_bv_err" "$_bv_out" 2>/dev/null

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
# v1.3.2 新增 6 键：老用户 config 缺哪行补哪行，不动其它配置。
if [ -f "$DATA/config" ]; then
  for _kv in "DOT_FILTER=0" "DOH_FILTER=0" "DOH_WATCH=1" "SNI_REASM=1" "QUIC_EXEMPT_PACKAGES="; do
    _k=${_kv%%=*}
    grep -q "^$_k=" "$DATA/config" 2>/dev/null || echo "$_kv" >> "$DATA/config"
  done
  # QUIC_MODE 不能硬写 1：1.3.1 用户可能显式设过 QUIC_FILTER=0。缺
  # QUIC_MODE 时按旧键推导，才能保留"显式关闭"；只有旧键也不存在时
  # （从未关过）才用默认 1。
  if ! grep -q '^QUIC_MODE=' "$DATA/config" 2>/dev/null; then
    _qf=$(grep '^QUIC_FILTER=' "$DATA/config" 2>/dev/null | head -1 | cut -d= -f2)
    case "$_qf" in
      0) echo "QUIC_MODE=0" >> "$DATA/config" ;;
      *) echo "QUIC_MODE=1" >> "$DATA/config" ;;
    esac
  fi
fi
# 1.3.4 新增 8 键：老用户 config 缺哪行补哪行，不动其它配置。
if [ -f "$DATA/config" ]; then
  for _kv in "BLOCK_OBSERVE=1" "BLOCK_OBSERVE_KEEP=7" "BLOCK_OBSERVE_UID=1" "TEMP_ALLOW_MIN=10" "APPEAL_ENABLE=1" "CONN_LOG=0" "CONN_LOG_KEEP=3600" "CONN_LOG_MAX=200"; do
    _k=${_kv%%=*}
    grep -q "^$_k=" "$DATA/config" 2>/dev/null || echo "$_kv" >> "$DATA/config"
  done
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
seed doh_hosts.txt
seed doh_nets.txt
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

# v1.2.12: 安装时检测 BoxProxy 核心是否在运行, 结果写运行状态 boxproxy.state
# (不是用户配置; 守护进程每次启动还会复查, 开/关 BoxProxy 自动跟随)。
# 只装着不算数, 信号有两路, 任一路命中就算在跑:
#  1) 模块版: Box 自己写的 PID 文件 /data/adb/box/run/box.pid (核心启动时
#     写、停止时删); 再验一把 PID 是不是活着、跑的是不是 /data/adb/box/bin
#     下的核心进程, 防陈旧 PID 文件。
#  2) 软件版: 没有 PID 文件和模块目录, 只认进程——扫 /proc, 有进程的命令
#     行里带 com.boxproxy.box/files/box/ (核心 mihomo 的 -d/-f 参数) 才
#     算在跑; 光 App 进程在 (界面开着、代理没开) 不算数。
# 豁免按需启用: Box 没在跑就不下发它的 mark/应用 uid 豁免规则。
BP_PID_FILE=/data/adb/box/run/box.pid
BP_STATE=absent
if [ -f "$BP_PID_FILE" ]; then
  BP_PID=$(tr -d ' \t\r\n' < "$BP_PID_FILE" 2>/dev/null)
  if [ -n "$BP_PID" ] && [ -d "/proc/$BP_PID" ]; then
    BP_CMD=$(tr '\0' ' ' < "/proc/$BP_PID/cmdline" 2>/dev/null)
    case "$BP_CMD" in
      /data/adb/box/bin/*) BP_STATE=present ;;
      "") BP_STATE=present ;; # cmdline 读不到但进程活着, 认作在跑
    esac
  fi
fi
if [ "$BP_STATE" = "absent" ]; then
  if grep -q 'com.boxproxy.box/files/box/' /proc/[0-9]*/cmdline 2>/dev/null; then
    BP_STATE=present
  fi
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
  if pm list packages 2>/dev/null | grep -qF "$WEBUI_PKG"; then
    WEBUI_OK=1
  elif [ -f "$MODPATH/webui.apk" ]; then
    ui_print "- Magisk 没有自带面板入口，正在安装 KSU WebUI…"
    APK_TMP="${TMPDIR:-/data/local/tmp}/webui.apk"
    cp "$MODPATH/webui.apk" "$APK_TMP" 2>/dev/null
    pm install "$APK_TMP" >/dev/null 2>&1 || ui_print "- KSU WebUI 安装失败（pm install 返回错误），请手动安装：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
    rm -f "$APK_TMP"
    if pm list packages 2>/dev/null | grep -qF "$WEBUI_PKG"; then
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

# §12：升级时停掉旧守护——刷包只换文件不换进程，旧二进制会继续跑，
# 脚本/面板已是新版（“脚本以为新版、行为是旧版”）。停掉后重启才由新版
# 接管；刷完不重启就没有拦截，下面的提示会写明。
# 1.3.4：force-stop 不再要求 pidfile 存在——pidfile 丢了/指死 pid 时
# 旧进程照样要停（1.3.3 黄条的根因）；二进制已在上面校验过。
if [ -x "$MODPATH/nora-adblockd" ]; then
  # 只发 TERM + 等 5 秒不够；走 stop_daemon 的 TERM→等→KILL→清链→校验。
  if sh "$MODPATH/adblock.sh" force-stop >/dev/null 2>&1; then
    ui_print "- 已停止旧守护进程；重启后由新版本接管（未重启前不拦截）"
  else
    ui_print "! 旧守护未能停止；请重启手机，开机后 service.sh 会强制替换"
  fi
fi

chmod 644 "$DATA/config" "$DATA/blocklist.txt" "$DATA/whitelist.txt" "$DATA/block_wildcard.txt" "$DATA/allow_wildcard.txt" "$DATA/safety_whitelist.txt" "$DATA/rule_sources.txt" "$DATA/user_blocklist.txt" "$DATA/user_whitelist.txt" "$DATA/doh_hosts.txt" "$DATA/doh_nets.txt" 2>/dev/null

ui_print "- 广告拦截模块安装完成，重启后生效"
ui_print "- 首次安装需联网拉一次规则：开机后自动更新，或进 WebUI「云端规则」点立即更新；拉取前不拦截"
if [ "$BP_STATE" = "present" ]; then
  ui_print "- BoxProxy 正在运行：代理核心(uid 0)/应用 uid/代理 mark 豁免已启用"
else
  ui_print "- BoxProxy 未运行：代理豁免未启用（开 Box 后自动生效，无需重刷）"
fi

