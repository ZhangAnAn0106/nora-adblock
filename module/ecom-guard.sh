#!/system/bin/sh
# 1.4.2-fix24：抖音（含商城 / 订单 / 支付 / 登录 / 静态 CDN）误拦保险丝。
#
# 背景（1.4.2-fix24 及更早的严重 bug）：BASES 用 awk -v 传多行字符串，
# /system/bin/awk（toybox）直接报 "newline in string"，awk 输出 0 行；
# 脚本只判「行数变少就替换」，于是把 117,316 行黑名单整份覆盖成 0 字节
# （日志 ecom-guard: pruned=117316）。现在：
#   1) 基础域 / 保留域改用临时文件 + awk getline 读，绝不传多行 -v；
#   2) 只有 awk 退出码为 0 且 0 < 结果行数 <= 原行数 才替换；
#   3) 任何异常都 SKIP 并保留原文件（日志写清楚 rc/before/after）。
#
# 本脚本做三件事，全部幂等，可反复跑，不需要重刷整包：
#   1) 收窄：把抖音整域与电商/支付/CDN 基础域从 blocklist、block_wildcard
#      里剔除（整域 *.douyin.com 会连商城、订单、直播一起打掉）；
#   2) 保留广告与追踪子域（KEEP_BLOCK），不让收窄变成全放行；
#      fix54r2: KEEP 按「去 *. 后的域本身或其子域」保留——旧逻辑只认整行
#      精确等于 "*.ad.douyin.com"，裸的 "ad.douyin.com" 和 "x.ad.douyin.com"
#      会被当作 douyin.com 子域误删（广告域被放行）；现在两者都保留拦截，
#      而 mall.douyin.com 这类非 KEEP 子域照常剔除；
#   3) 放行：把这些基础域下的商城/订单/支付/登录主机写进 whitelist.txt。
# 优先级：我的放行 > 安全白名单 > 我的拦截 > 云端放行 > 云端拦截。
# fix54r2: 运行时 DATA 统一 /data/adb/nora_adblock（调用方传参优先），
# 不再默认模块目录；目录不存在是非零退出，不再 exit 0 假装没事。
DATA=${1:-/data/adb/modules/nora_adblock/data}
LOCKDIR=${2:-$DATA}
if [ ! -d "$DATA" ]; then
  printf '%s ecom-guard: FAIL 数据目录不存在 %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$DATA"
  exit 1
fi

# fix54r2: mkdir 锁防并发（云端更新与面板手动触发可能撞车），owner 写 pid+token，
# 解锁只删自己那把；锁主已死或锁龄 >600s 视为 stale 可回收。
_lock="$LOCKDIR/.ecom-guard.lock"
_token="$$-$(date +%s 2>/dev/null)"
_lock_try() {
  mkdir "$_lock" 2>/dev/null || return 1
  printf '%s\n' "$_token" > "$_lock/owner" 2>/dev/null
  return 0
}
if ! _lock_try; then
  _owner=$(cat "$_lock/owner" 2>/dev/null); _opid=${_owner%%-*}
  _age=$(( $(date +%s 2>/dev/null || echo 0) - $(stat -c %Y "$_lock" 2>/dev/null || echo 0) ))
  case "$_opid" in ''|*[!0-9]*) _opid=0 ;; esac
  if [ "$_age" -gt 600 ] || ! kill -0 "$_opid" 2>/dev/null; then
    rm -rf "$_lock" 2>/dev/null
    _lock_try || { printf '%s ecom-guard: SKIP 另一实例在跑\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"; exit 0; }
  else
    printf '%s ecom-guard: SKIP 另一实例在跑 (pid=%s)\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$_opid"
    exit 0
  fi
fi
_unlock() {
  [ "$(cat "$_lock/owner" 2>/dev/null)" = "$_token" ] && rm -rf "$_lock" 2>/dev/null
  return 0
}
trap '_unlock' EXIT
trap '_unlock; exit 130' INT
trap '_unlock; exit 143' TERM

# fix54r2: 临时文件名带 $$，并发/残留不互相踩
BASEF="$DATA/.guard_bases.$$.txt"
KEEPF="$DATA/.guard_keep.$$.txt"
ALLOWF="$DATA/.guard_allow.$$.txt"

cat > "$BASEF" <<'LIST'
douyin.com
douyinec.com
ecombdapi.com
ecombdimg.com
ecombdstatic.com
douyinstatic.com
douyincdn.com
jinritemai.com
douyinpay.com
bytedancepay.com
bytedance.com
snssdk.com
LIST

cat > "$KEEPF" <<'LIST'
*.ad.douyin.com
*.ad.ecombdimg.com
*.pangolin-sdk-toutiao.com
*.pangolin-sdk-toutiao1.com
*.pangolin-sdk-toutiao-b.com
*.pglstatp-toutiao.com
*.gromore.pangolin-sdk-toutiao.com
*.log.zijieapi.com
*.mssdk.volces.com
*.mssdk-bu.bytedance.com
*.apmplus.volces.com
LIST

cat > "$ALLOWF" <<'LIST'
ecomuser.snssdk.com
ecom-normal-m.ecombdapi.com
ecom3-normal-m-hj.ecombdapi.com
ecom3-normal-hl.ecombdapi.com
ecom5-normal-m-hj.ecombdapi.com
ecset5-core-m-hj.ecombdapi.com
growth5-normal-m-hj.ecombdapi.com
p26-item.ecombdimg.com
p3-cm-sign.ecombdimg.com
mall.douyin.com
ec.douyin.com
life.douyin.com
order.douyin.com
pay.douyin.com
douyinpay.com
sso.douyin.com
login.douyin.com
sso.bytedance.com
passport.bytedance.com
pay.bytedance.com
ecom5-normal-lq.ecombdapi.com
ecom5-normal-xh.ecombdapi.com
ecom5-normal-lf.ecombdapi.com
stark-gate.zijieapi.com
verify-hj.zijieapi.com
scc.bytedance.com
pitaya.bytedance.com
frontier.snssdk.com
LIST

_lines() { awk 'END { print NR + 0 }' "$1" 2>/dev/null; }

# r37: 全表扫优化——输入 hash 未变直接跳过。guard 每轮启动/云更新
# 都跑，旧版每次全扫 14.8 万行 + 备份轮换 + mv 刷 mtime（连带触发
# 守护热重载/IP 到期判定）。stamp 存上轮成功后的三文件 cksum +
# 规则表版本（bases/keep/allow 改了就改版本号强制重跑）；hash
# 一致说明上轮结果还在原地，剔除/放行都已生效，整轮跳过。
_GUARD_VER=r37
_stamp="$LOCKDIR/.ecom-guard.stamp"
_guard_hash() {
  { printf '%s\n' "$_GUARD_VER"
    cksum "$DATA/blocklist.txt" "$DATA/block_wildcard.txt" "$DATA/whitelist.txt" 2>/dev/null
  } | cksum 2>/dev/null | awk '{print $1"-"$2}'
}
if [ -f "$DATA/blocklist.txt" ] && [ -f "$_stamp" ]; then
  _cur_hash=$(_guard_hash)
  _old_hash=$(cat "$_stamp" 2>/dev/null)
  if [ -n "$_cur_hash" ] && [ "$_cur_hash" = "$_old_hash" ]; then
    rm -f "$BASEF" "$KEEPF" "$ALLOWF" 2>/dev/null
    printf '%s ecom-guard: pruned=0 allowed_added=0 fail=0 skipped=hash (输入未变，跳过全表扫)\n' \
      "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
    exit 0
  fi
fi

# 过滤：用 getline 读 bases / keep 两个文件（不用多行 -v）。
# fix54r2: 先归一化（去空白、去 *. 与前导 .）再判定；KEEP 命中 = 等于 keep 域
# 或为其子域，优先于 bases 剔除，ad.douyin.com 类不再误删。
_guard_filter() { # $1=源 $2=输出
  awk -v bf="$BASEF" -v kf="$KEEPF" '
    BEGIN {
      while ((getline l < bf) > 0) { gsub(/\r/, "", l); if (l != "") bases[tolower(l)] = 1 }
      close(bf)
      while ((getline k < kf) > 0) {
        gsub(/\r/, "", k); k = tolower(k); sub(/^\*\./, "", k); sub(/^\./, "", k)
        if (k != "") keep[k] = 1
      }
      close(kf)
    }
    {
      raw = $0
      h = tolower($0)
      sub(/^[ \t]+/, "", h)
      sub(/[ \t]+$/, "", h)
      if (substr(h, 1, 1) == "#") { print raw; next }
      sub(/^\*\./, "", h)
      sub(/^\./, "", h)
      if (h == "") { print raw; next }
      # r37: 后缀逐级查 hash（O(标签数)），不再每行遍历 keep+bases 全表
      s = h
      while (1) {
        if (s in keep) { print raw; next }
        dot = index(s, ".")
        if (dot == 0) break
        s = substr(s, dot + 1)
      }
      if (index(h, "*") > 0) {
        # fix54r36: *ecombdapi* 子串通配整族误杀商城，含基础域的子串通配剔除
        core = h; gsub(/\*/, "", core)
        if (length(core) >= 6) {
          for (b in bases) if (index(core, b) > 0 || index(b, core) > 0) next
        }
      }
      s = h
      while (1) {
        if (s in bases) next
        dot = index(s, ".")
        if (dot == 0) break
        s = substr(s, dot + 1)
      }
      print raw
    }' "$1" > "$2"
}

# fix54r2: .guard.bak 每轮刷新为「本轮剔除前」的快照并留带时间戳的轮换份（留 3 份）。
# 旧逻辑只在首次创建 .guard.bak，lists-ensure 从它恢复等于回滚到远古名单。
_guard_backup() { # $1=文件路径
  # r37: 备份只留 1 份 .guard.bak（lists-ensure 回填用），
  # 时间戳份全清——旧版每轮多留一份 2MB+ 名单副本。
  cp -f "$1" "$1.guard.bak" 2>/dev/null
  rm -f "$1".guard.bak.[0-9]* 2>/dev/null
  return 0
}

# fix54r2: 把条目文件里缺失的行并入目标文件，原子 tmp+mv（单目录化后 mv 覆盖
# 软链的问题已消失，但原子替换保持，守护读到的永远是完整文件）。
# 输出新增条数；失败返回非零。
_append_unique() { # $1=目标 $2=条目文件
  _tgt="$1"; _ent="$2"; _tmp="$_tgt.guard.tmp.$$"
  [ -f "$_tgt" ] || : > "$_tgt" 2>/dev/null
  _before_n=$(_lines "$_tgt"); case "$_before_n" in ''|*[!0-9]*) _before_n=0 ;; esac
  awk '
    FNR == NR { print; seen[$0] = 1; next }
    { if ($0 != "" && !($0 in seen)) { print; seen[$0] = 1 } }
  ' "$_tgt" "$_ent" > "$_tmp" 2>/dev/null
  _rc=$?
  _after_n=$(_lines "$_tmp"); case "$_after_n" in ''|*[!0-9]*) _after_n=0 ;; esac
  _added=$((_after_n - _before_n)); [ "$_added" -lt 0 ] && _added=0
  if [ "$_rc" -ne 0 ]; then rm -f "$_tmp" 2>/dev/null; return 1; fi
  if [ "$_added" -gt 0 ]; then
    mv -f "$_tmp" "$_tgt" 2>/dev/null || { rm -f "$_tmp" 2>/dev/null; return 1; }
  else
    rm -f "$_tmp" 2>/dev/null
  fi
  printf '%s\n' "$_added"
  return 0
}

_rm=0
_add=0
_fail=0
for _f in blocklist.txt block_wildcard.txt; do
  if [ ! -f "$DATA/$_f" ]; then
    # fix54r2: blocklist 缺失是异常（exit 反映失败）；wildcard 缺失可接受
    [ "$_f" = "blocklist.txt" ] && _fail=1
    continue
  fi
  _before=$(_lines "$DATA/$_f")
  case "$_before" in ''|*[!0-9]*) _before=0 ;; esac
  if [ "$_before" -le 0 ]; then
    printf '%s ecom-guard: SKIP %s (empty source)\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$_f"
    [ "$_f" = "blocklist.txt" ] && _fail=1
    continue
  fi
  _tmp="$DATA/$_f.guard.tmp.$$"
  _guard_filter "$DATA/$_f" "$_tmp"
  _rc=$?
  _after=$(_lines "$_tmp")
  case "$_after" in ''|*[!0-9]*) _after=0 ;; esac
  # 1.4.2-fix24：awk 失败、结果为空、结果变多，都不许覆盖原文件。
  if [ "$_rc" -ne 0 ] || [ "$_after" -le 0 ] || [ "$_after" -gt "$_before" ]; then
    printf '%s ecom-guard: SKIP %s (rc=%s before=%s after=%s) 保留原文件\n' \
      "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$_f" "$_rc" "$_before" "$_after"
    rm -f "$_tmp" 2>/dev/null
    _fail=1
    continue
  fi
  if cmp -s "$_tmp" "$DATA/$_f" 2>/dev/null; then
    # r37: 内容没变不 mv、不备份——不刷 mtime 触发守护/IP 重判
    rm -f "$_tmp" 2>/dev/null
  elif _guard_backup "$DATA/$_f" && mv -f "$_tmp" "$DATA/$_f" 2>/dev/null; then
    _rm=$((_rm + _before - _after))
  else
    rm -f "$_tmp" 2>/dev/null
    _fail=1
  fi
done

touch "$DATA/block_wildcard.txt" "$DATA/whitelist.txt" 2>/dev/null
_n=$(_append_unique "$DATA/block_wildcard.txt" "$KEEPF") || _fail=1
_n=$(_append_unique "$DATA/whitelist.txt" "$ALLOWF") || _fail=1
case "$_n" in ''|*[!0-9]*) _n=0 ;; esac
_add=$_n

rm -f "$BASEF" "$KEEPF" "$ALLOWF" 2>/dev/null
# r37: 成功才落 hash stamp，下轮输入未变整轮跳过；失败不落，下轮重试
if [ "$_fail" = "0" ]; then
  _guard_hash > "$_stamp.tmp.$$" 2>/dev/null && mv -f "$_stamp.tmp.$$" "$_stamp" 2>/dev/null
  rm -f "$_stamp.tmp.$$" 2>/dev/null
fi
printf '%s ecom-guard: pruned=%s allowed_added=%s fail=%s (抖音商城/订单/支付)\n' \
  "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$_rm" "$_add" "$_fail"
# fix54r2: exit 反映失败，不再无条件 exit 0
exit "$_fail"
