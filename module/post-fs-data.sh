#!/system/bin/sh
# 开机早期装链（v1.2.13）：service.sh 要等 boot_completed + 5s，之前
# 开机自启 App 的 DNS/SNI 全裸奔，广告 SDK 在启动阶段就把素材拉完了。
# post-fs-data 阶段 /data 已挂载、netfilter 可用，守护自己开队列并装链。
# 失败不阻塞开机：service.sh 仍会在 boot_completed 后拉起并自愈
# （1.3.0 的 chainHooked 自愈兜底早期 iptables 未就绪的情况）。
# 已在跑就别再拉一个（service.sh 稍后也会先查 --status 再拉）。
MODDIR=${0%/*}
DATA=/data/adb/nora_adblock
[ -f "$DATA/config" ] || exit 0
grep -q '^ENABLED=1' "$DATA/config" 2>/dev/null || exit 0
# 不只看 pid 活不活，还要看它是不是当前二进制；旧 1.2.11 会被换掉。
sh "$MODDIR/adblock.sh" ensure >/dev/null 2>&1 &
