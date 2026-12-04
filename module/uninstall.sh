#!/system/bin/sh
# 卸载时停守护进程、清干净自家 iptables 链（NORA_ADBLOCK），
# 再把数据目录整个删掉（v1.2.8：卸载就干净，不留残留）。
# 顺序不能乱：先停守护（它要读 pid 文件、清链），最后再删目录。
MODDIR=${0%/*}
"$MODDIR/nora-adblockd" --stop >/dev/null 2>&1
# 兜底：万一二进制不在，手动删链
for bin in iptables ip6tables; do
  command -v "$bin" >/dev/null 2>&1 || continue
  "$bin" -w -t mangle -D OUTPUT -j NORA_ADBLOCK 2>/dev/null
  "$bin" -w -t mangle -F NORA_ADBLOCK 2>/dev/null
  "$bin" -w -t mangle -X NORA_ADBLOCK 2>/dev/null
done
# 数据目录全清：配置、云端规则、我的名单（放行/拦截）、日志、计数、
# BoxProxy 检测状态一次删完。重装就是全新安装；想留名单的卸载前
# 先把 user_whitelist.txt / user_blocklist.txt 拷出来。
rm -rf /data/adb/nora_adblock
