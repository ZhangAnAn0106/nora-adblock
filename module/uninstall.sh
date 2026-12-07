#!/system/bin/sh
# 卸载时停守护进程、清干净自家 iptables 链（NORA_ADBLOCK），
# 再把数据目录整个删掉（v1.2.8：卸载就干净，不留残留）。
# 顺序不能乱：先停守护（它要读 pid 文件、清链），最后再删目录。
MODDIR=${0%/*}
BIN="$MODDIR/nora-adblockd"
# 直接 exec 前补执行位；没有 x 时 --stop 会 EACCES，后面的手删链仍会跑。
[ -f "$BIN" ] && [ ! -x "$BIN" ] && chmod 755 "$BIN" 2>/dev/null
[ -x "$BIN" ] && "$BIN" --stop >/dev/null 2>&1
# 兜底：万一二进制不在，手动删链。跳转可能被插过多次（-I OUTPUT 1，
# check 失败就再插一次），-D 一次只删一条，循环 8 次删干净再 -F/-X，
# 否则 -X 会因「chain still referenced」失败、留下空跳转（§13）。
for bin in iptables ip6tables; do
  command -v "$bin" >/dev/null 2>&1 || continue
  i=0
  while [ "$i" -lt 8 ]; do
    "$bin" -w -t mangle -D OUTPUT -j NORA_ADBLOCK 2>/dev/null || break
    i=$((i + 1))
  done
  "$bin" -w -t mangle -F NORA_ADBLOCK 2>/dev/null
  "$bin" -w -t mangle -X NORA_ADBLOCK 2>/dev/null
  # 1.3.2：REJECT 链在 filter 表（xt_REJECT 只注册 filter），卸载/重装
  # 都必须把它一起拆掉，否则残留空链 + OUTPUT 跳转。
  i=0
  while [ "$i" -lt 8 ]; do
    "$bin" -w -t filter -D OUTPUT -j NORA_ADBLOCK_REJ 2>/dev/null || break
    i=$((i + 1))
  done
  "$bin" -w -t filter -F NORA_ADBLOCK_REJ 2>/dev/null
  "$bin" -w -t filter -X NORA_ADBLOCK_REJ 2>/dev/null
done
# §13：删数据目录前先备份用户名单与配置（卸载脚本跑在用户看不到
# 输出的时机，README 里那句「提前拷出来」等于没说）。备份放
# /data/local/tmp（shell 可写，重启不清）；重装后可拷回。
BK="/data/local/tmp/nora_adblock_backup_$(date +%Y%m%d-%H%M 2>/dev/null)"
mkdir -p "$BK" 2>/dev/null
cp -f /data/adb/nora_adblock/user_blocklist.txt /data/adb/nora_adblock/user_whitelist.txt \
      /data/adb/nora_adblock/config "$BK"/ 2>/dev/null
[ -f "$BK/user_blocklist.txt" ] && echo "名单已备份到 $BK（重装后可拷回）"
# 数据目录全清：配置、云端规则、我的名单（放行/拦截）、日志、计数、
# BoxProxy 检测状态一次删完。重装就是全新安装；想留名单的卸载前
# 先把 user_whitelist.txt / user_blocklist.txt 拷出来。
rm -rf /data/adb/nora_adblock
