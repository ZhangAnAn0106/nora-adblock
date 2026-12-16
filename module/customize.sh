#!/system/bin/sh
# r76: 立刻关 stdin。管理器 libsu 持久 shell 把完成标记写进
# 同一条 stdin 管道，安装期任一子进程读 stdin 就会吃掉标记，
# ksud 已退出、界面却永远等不到完成、停在「刷写中」
# (vivo 越狱实测: 无 adblock/getevent 进程、安装器已消失)。
# customize 不需要 stdin，安装器后续步骤也不读。
# r79: customize 是被安装器 shell source 的，裸 exec </dev/null
# 会把安装器 shell 的 stdin 永久关死，libsu 完成标记再也读不到、
# 界面停刷写中。保存原 stdin 到 fd9，脚本结束前恢复。
exec 9<&0 </dev/null
# nora-adblockd 安装脚本
# 配置与名单只在缺失时播种，已有文件一律不覆盖。
# 安装界面只留注意事项与检测：播种、补行静默进行，不逐条打印。
# fix54r2: MODPATH 兜底——安装器没给就无法定位包内文件，直接 abort
# 说明白；相对路径解析成绝对路径，避免 cwd 变化后拼错。
if [ -z "$MODPATH" ]; then
  abort "MODPATH 为空（安装器未提供模块目录），无法安装"
fi
case "$MODPATH" in
  /*) ;;
  *) MODPATH=$(cd "$MODPATH" 2>/dev/null && pwd) || abort "MODPATH 无法解析为绝对路径：$MODPATH" ;;
esac

# r62: 关掉全部继承 fd（不只 3-20）。安装器/管理器进程常带
# 21 以上的管道/socket fd，r61 只关 3-20，长驻子进程仍占着
# 安装管道写端，customize 已结束界面却读不到 EOF、停在
# 「刷写中」。只在子 shell 里调用（关掉脚本 fd 不影响父 shell
# 继续读脚本）；/proc/self/fd 枚举，glob 目录 fd 已关的跳过。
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
# r62: 后台任务 detach——0/1/2 全重定向、关全部继承 fd、
# setsid 脱离进程组（无 setsid 退 nohup，再退普通后台）。
nora_detach() { # $@=外部命令
  # r68: mksh 关不掉 fd>=10，shell 版 detach 漏管理器管道；
  # 走守护二进制 --detach（setsid+关全部 fd>2+exec）。
  # r69: 候选补包内 bin/ 源二进制（customize 早期 MODPATH 下
  # 还没有 nora-adblockd 副本时也能走 --detach，不退 shell 版）。
  for _nd_b in "${MODPATH:-}/nora-adblockd" "${MODPATH:-}/bin/nora-adblockd-arm64" "${MODDIR:-}/nora-adblockd" "${BIN:-}" "${SELFDIR:-}/nora-adblockd" "${DEST:-}/nora-adblockd" /data/adb/modules/nora_adblock/nora-adblockd; do
    if [ -n "$_nd_b" ] && [ -x "$_nd_b" ]; then
      "$_nd_b" --detach -- "$@" </dev/null >/dev/null 2>&1 9<&- &
      return 0
    fi
  done
  ( exec </dev/null >/dev/null 2>&1 9<&-; nora_close_fds
    if command -v setsid >/dev/null 2>&1; then setsid "$@" &
    elif command -v nohup >/dev/null 2>&1; then nohup "$@" &
    else "$@" & fi
  )
}
# r69: 有界运行。$1=秒数 $2=日志文件（输出落这里，/dev/null 丢弃）
# 其余=命令；返回命令 rc，超时杀进程组返回 124。安装期一切
# 外部命令（--version/root-mode/restorecon/force-stop/status）
# 都走这里：旧版多处同步裸跑，任一卡住（xtables 锁/守护忙）
# 安装界面就无限停在刷写中，且占着安装管道。
nora_bounded_log() {
  _nb_secs=$1; _nb_log=$2; shift 2
  [ "$_nb_log" != "/dev/null" ] && : > "$_nb_log" 2>/dev/null
  _nb_bin=""
  for _nb_b in "${MODPATH:-}/nora-adblockd" "${MODPATH:-}/bin/nora-adblockd-arm64" /data/adb/modules/nora_adblock/nora-adblockd; do
    [ -x "$_nb_b" ] && { _nb_bin=$_nb_b; break; }
  done
  # r75: 前台有界运行，不在安装 shell 留后台 job；子进程独立会话、
  # 继承 fd 全 CLOEXEC，管理器管道不进子进程。旧二进制无 --bounded
  # 会误入守护模式，先验字符串再用。
  if [ -n "$_nb_bin" ] && grep -q -- '--bounded' "$_nb_bin" 2>/dev/null; then
    "$_nb_bin" --bounded "$_nb_secs" --log "$_nb_log" -- "$@" </dev/null >/dev/null 2>&1
    return $?
  fi
  # 无可用 helper 时前台直跑（不后台、不占管道），靠命令自身有界。
  "$@" </dev/null >"$_nb_log" 2>&1
  return $?
}


# r61: 先校验、后动 data/标记。旧顺序先删 remove/disable 标记、
# 清 DATA 种子文件、截断 install.log，之后才验架构/二进制——
# 坏包/错架构 abort 时旧模块标记已被清、DATA 已被动过，半装
# 状态还把已标记卸载的模块复活。这里把全部包校验前置：架构、
# 二进制存在/ELF/大小/parse-rules/可执行版本、module.prop、
# 种子文件齐全；任一失败 abort 时 data 与标记原样未动。
[ -z "$ARCH" ] && ARCH=$(getprop ro.product.cpu.abi 2>/dev/null)
case "$ARCH" in
  arm64*|aarch64) _TAG=arm64; _MACH=183 ;;
  *) abort "不支持的架构（当前: $ARCH；本包只带 arm64）" ;;
esac
_SRC="$MODPATH/bin/nora-adblockd-$_TAG"
[ -f "$_SRC" ] || abort "缺少 $_TAG 二进制（包损坏：bin/nora-adblockd-$_TAG）"
_mach=$(dd if="$_SRC" bs=1 skip=18 count=2 2>/dev/null | od -An -tu2 2>/dev/null | tr -d ' ')
[ "$_mach" = "$_MACH" ] || abort "二进制架构与设备不符（e_machine=$_mach，期望 $_MACH / $_TAG，包损坏？）"
_cls=$(dd if="$_SRC" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 2>/dev/null | tr -d ' ')
[ "$_cls" = "2" ] || abort "二进制不是 ELF64（EI_CLASS=$_cls，包损坏？）"
_sz=$(wc -c < "$_SRC" 2>/dev/null | tr -d ' ')
case "$_sz" in ''|*[!0-9]*) abort "读不到二进制大小（包损坏？）" ;; esac
[ "$_sz" -ge 1000000 ] || abort "二进制只有 $_sz 字节，明显截断（包损坏）"
grep -q "parse-rules" "$_SRC" 2>/dev/null || abort "二进制不含 parse-rules（包损坏？）"
_MV=$(grep -m1 '^version=' "$MODPATH/module.prop" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
[ -n "$_MV" ] || abort "module.prop 缺少 version（包损坏？）"
for _vf in config blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt safety_whitelist.txt rule_sources.txt doh_hosts.txt doh_nets.txt user_blocklist.txt user_whitelist.txt; do
  [ -f "$MODPATH/data/$_vf" ] || abort "包内缺少 data/$_vf（包损坏）"
done
for _vf in adblock.sh service.sh uninstall.sh post-fs-data.sh action.sh ipblk.sh migrate.sh daemon-run.sh panel.sh temproot.sh emulated-soft-reboot.sh ecom-guard.sh; do
  [ -f "$MODPATH/$_vf" ] || abort "包内缺少 $_vf（包损坏）"
done
# 可执行性预检（只动包内源文件执行位，不动 data/标记）：
# 权限/SELinux/noexec 类失败留给后面静态兜底，真崩直接 abort。
chmod 755 "$_SRC" 2>/dev/null
_bv_pre_log="${TMPDIR:-/data/local/tmp}/nora_bv_pre.$$"
rm -f "$_bv_pre_log" 2>/dev/null
nora_bounded_log 5 "$_bv_pre_log" "$_SRC" --version
_bv_pre_rc=$?
_bv_pre=$(head -1 "$_bv_pre_log" 2>/dev/null | tr -d ' \r\n')
case "$_bv_pre" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *)
    _bv_err=$(head -1 "$_bv_pre_log" 2>/dev/null)
    [ "$_bv_pre_rc" = "124" ] && _bv_err="--version 5 秒超时" 
    case "$_bv_err" in
      *[Pp]ermission*|*denied*|*permitted*|"") : ;; # 静态兜底在后面
      *) rm -f "$_bv_pre_log" 2>/dev/null; abort "二进制无法执行 --version（$_bv_err）；不是权限问题，拒绝安装" ;;
    esac
    ;;
esac
rm -f "$_bv_pre_log" 2>/dev/null

# r29: 全部数据存模块目录 data/。staging 时 MODPATH 是 modules_update，
# 重启后管理器整体换到 modules/，data/ 随模块走；旧 /data/adb/nora_adblock
# 安装时全部迁入并删除（见 migrate.sh，force-stop 后再同步一轮）。
DATA=${NORA_DATA_DIR:-$MODPATH/data}
export NORA_DATA_DIR="$DATA" NORA_ADBLOCK_DIR="$DATA" NORA_LIST_DIR="$DATA"
mkdir -p "$DATA" 2>/dev/null || abort "无法创建数据目录 $DATA"
# r38: 安装界面只留关键行（开始/名单保留合并/完成 + ! 警告），
# 其余细节进 $DATA/install.log，不刷屏。
ilog() { printf '%s\n' "$*" >> "$DATA/install.log" 2>/dev/null; }
: > "$DATA/install.log" 2>/dev/null
ui_print "- nora-adblockd 安装中…"
ilog "install start versionCode=$(grep -m1 '^versionCode=' "$MODPATH/module.prop" 2>/dev/null | cut -d= -f2 | tr -d ' \r')"
# r61: 一次性迁移标记随升级保留。staging 的新 DATA 只有种子，
# 旧标记在已装模块 data/ 里；不带过来 r27/r13/fix55 一次性
# 迁移会在升级后重跑（用户关掉的 DNS_CAPTURE_ROOT 被强开、
# 改回旧默认的值被再改）。空标记文件 cp 保留，只补缺失。
for _mk in .r27_dns_capture_migrated .r13_ip_defaults_migrated .fix55_defaults_migrated .datadir_migrated root_mode.user; do
  [ -e "$DATA/$_mk" ] && continue
  for _mk_src in "/data/adb/modules/nora_adblock/data/$_mk" "/data/adb/nora_adblock/$_mk"; do
    if [ -f "$_mk_src" ] && [ "$_mk_src" != "$DATA/$_mk" ]; then
      cp -f "$_mk_src" "$DATA/$_mk" 2>/dev/null && ilog "keep migration marker $_mk"
      break
    fi
  done
done
# 1.5.1: staging（modules_update）期不拉守护/不后台更新名单——进程 exe 与
# 名单写入 staging 目录会干扰管理器重启换目录，实测更新名单重启后模块掉。
# dirty 标记照写，重启后 service 自动同步。原地安装（modules/）不受影响。
case "$MODPATH" in */modules_update/*) _STAGING=1 ;; *) _STAGING=0 ;; esac
# r69: 原地安装先落维护标志，看护在安装期间不 ensure/guard
# 与数据迁移/force-stop 竞争（旧版只有 stop_daemon 自己落标志，
# 标志落下前看护每 5 秒可能把守护/链拉回来）。staging 不落：
# 旧轨守护要保持拦截等软重启。标志 180 秒自过期，abort 不残留；
# 装完 start 前清除（start_daemon 本身也会清）。
if [ "$_STAGING" = "0" ]; then
  printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > "$DATA/.maintain-stop" 2>/dev/null
  if [ -f /data/adb/modules/nora_adblock/module.prop ]; then
    mkdir -p /data/adb/modules/nora_adblock/data 2>/dev/null
    printf '%s %s\n' "$(date '+%s' 2>/dev/null)" "$$" > /data/adb/modules/nora_adblock/data/.maintain-stop 2>/dev/null
  fi
fi
# 1.5.1: 安装即启用——清 staging 与旧模块目录残留 remove/disable 标记，
# 防重启被管理器当卸载/禁用把模块删掉。
rm -f "$MODPATH/remove" "$MODPATH/disable" \
  /data/adb/modules/nora_adblock/remove /data/adb/modules/nora_adblock/disable 2>/dev/null
# 包内种子先快照再清掉占位，迁移才能把用户旧文件迁进来（目标已有不覆盖）；
# 没迁到的种子文件随后由 seed()/config 合并从快照恢复。
_SEED="${TMPDIR:-/data/local/tmp}/nora_seed.$$"
mkdir -p "$_SEED" 2>/dev/null
# r37: 升级保留旧云名单到新下载成功。旧版安装即删旧名单、只剩
# 种子占位（blocklist 4 行），云端下载失败/没网时整段无规则。
# 现在：种子清理前先把旧模块目录（及原地重装时 DATA 本身——
# 种子清理会删它，必须先抢救）的够量云名单存进 $_SEED/keep，
# 清理后再放回新 DATA 作当前名单 + 同份 .bak（回填用）；
# seed() 见非空不覆盖，后台 update-rules 成功才整份替换（其事务
# 备份也会刷新 .bak），失败则旧名单继续生效。只留 1 份 .bak。
_old_list_dir=/data/adb/modules/nora_adblock/data
mkdir -p "$_SEED/keep" 2>/dev/null
_keep_failed=""
for _lf in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
  case "$_lf" in
    blocklist.txt) _lf_min=1000 ;;
    whitelist.txt) _lf_min=20 ;;
    *) _lf_min=5 ;;
  esac
  _lf_best=""; _lf_best_n=0
  for _lf_src in "$_old_list_dir/$_lf" "$DATA/$_lf"; do
    [ -f "$_lf_src" ] || continue
    _lf_n=$(wc -l < "$_lf_src" 2>/dev/null | tr -d ' ')
    case "$_lf_n" in ''|*[!0-9]*) _lf_n=0 ;; esac
    if [ "$_lf_n" -gt "$_lf_best_n" ]; then _lf_best=$_lf_src; _lf_best_n=$_lf_n; fi
  done
  if [ -n "$_lf_best" ] && [ "$_lf_best_n" -ge "$_lf_min" ]; then
    # r47: 抢救副本校验行数才算保留成功（旧版 cp 失败也报保留，
    # 随后种子清理把 DATA 原文件删掉，旧名单就此丢失）。
    if cp -f "$_lf_best" "$_SEED/keep/$_lf" 2>/dev/null \
       && [ "$(wc -l < "$_SEED/keep/$_lf" 2>/dev/null | tr -d ' ')" = "$_lf_best_n" ]; then
      _keep_msg="${_keep_msg:+$_keep_msg · }$_lf $_lf_best_n 行"
      ilog "keep $_lf $_lf_best_n"
    else
      rm -f "$_SEED/keep/$_lf" 2>/dev/null
      ui_print "! 旧名单 $_lf 抢救复制失败（空间/权限），将保留原文件不清理"
      ilog "keep $_lf FAILED src=$_lf_best"
      [ "$_lf_best" = "$DATA/$_lf" ] && _keep_failed="$_keep_failed $_lf"
    fi
  fi
done
[ -n "$_keep_msg" ] && ui_print "- 保留旧名单：$_keep_msg"
for _sf in config blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt safety_whitelist.txt rule_sources.txt doh_hosts.txt doh_nets.txt user_blocklist.txt user_whitelist.txt; do
  [ -f "$MODPATH/data/$_sf" ] && cp -f "$MODPATH/data/$_sf" "$_SEED/$_sf" 2>/dev/null
  # r47: 抢救失败的名单原文件不删（删了就真没了，种子占位顶上）。
  case " $_keep_failed " in *" $_sf "*) continue ;; esac
  [ "$DATA" = "$MODPATH/data" ] && rm -f "$DATA/$_sf" 2>/dev/null
done

# r37: 种子清理后放回保留的旧云名单 + .bak（只留 1 份）。
for _lf in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
  if [ -f "$_SEED/keep/$_lf" ]; then
    _lf_kn=$(wc -l < "$_SEED/keep/$_lf" 2>/dev/null | tr -d ' ')
    if cp -f "$_SEED/keep/$_lf" "$DATA/$_lf" 2>/dev/null \
       && [ "$(wc -l < "$DATA/$_lf" 2>/dev/null | tr -d ' ')" = "$_lf_kn" ]; then
      cp -f "$_SEED/keep/$_lf" "$DATA/$_lf.bak" 2>/dev/null
    else
      ui_print "! 旧名单 $_lf 放回失败，云端下载成功前可能只有种子占位"
      ilog "restore keep $_lf FAILED"
    fi
    rm -f "$DATA/$_lf.guard.bak".[0-9]* 2>/dev/null
  fi
done

# §12：ARCH 为空时不再放行--先从 ro.product.cpu.abi 补，再严格匹配；
# 另校验二进制本身：ELF 头偏移 18 的 e_machine（2 字节小端）183 才是
# AArch64。注意：head -c 64 | grep 'AArch64' 在真机上永远匹配不到
# （头里只有二进制字段，没有这串 ASCII），不能用那写法。
[ -z "$ARCH" ] && ARCH=$(getprop ro.product.cpu.abi 2>/dev/null)
# 1.5.1-r4：只带 arm64（砍 x86_64 模拟器二进制减体积）。
# e_machine（ELF 头偏移 18，2 字节小端）183=AArch64。
case "$ARCH" in
  arm64*|aarch64) _TAG=arm64; _MACH=183 ;;
  *) abort "不支持的架构（当前: $ARCH；本包只带 arm64）" ;;
esac

# P0 安装权限：1.3.5 包内脚本存的是 0660、无执行位，二进制 0770；
# 解压器在真机上是否保留模式是未知数。旧脚本第 33 行在 chmod（旧第
# 248 行）之前直接执行二进制，必然 Permission denied。必须在任何
# exec/dd 前补 755，并 restorecon 一次。
_SRC="$MODPATH/bin/nora-adblockd-$_TAG"
[ -f "$_SRC" ] || abort "缺少 $_TAG 二进制（包损坏：bin/nora-adblockd-$_TAG）"
_BIN="$MODPATH/nora-adblockd"
# 1.4.2-fix26：IP 层建表器（可选）。缺失时 ipblk.sh 会自动降级，不影响 DNS/SNI 主功能。
# fix54r2: cp 失败不删源、不静默——旧版 cp 失败照样 rm 源文件，
# IP 层从此静默缺失。复制后校验 ELF e_machine 与设备架构一致，
# 校验不过删掉坏副本、保留源并明确提示（DNS/SNI 主功能不受影响）。
_IPB_SRC="$MODPATH/bin/nora-ipblock-$_TAG"
_IPB_OK=0
if [ -f "$_IPB_SRC" ]; then
  if cp -f "$_IPB_SRC" "$MODPATH/nora-ipblock" 2>/dev/null; then
    chmod 755 "$MODPATH/nora-ipblock" 2>/dev/null
    _ipb_mach=$(dd if="$MODPATH/nora-ipblock" bs=1 skip=18 count=2 2>/dev/null | od -An -tu2 2>/dev/null | tr -d ' ')
    _ipb_cls=$(dd if="$MODPATH/nora-ipblock" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 2>/dev/null | tr -d ' ')
    if [ "$_ipb_mach" = "$_MACH" ] && [ "$_ipb_cls" = "2" ]; then
      _IPB_OK=1
      rm -f "$_IPB_SRC" 2>/dev/null
    else
      ui_print "! nora-ipblock 校验失败（e_machine=$_ipb_mach 期望 $_MACH，ELF class=$_ipb_cls）：IP 拦截层不可用，DNS/SNI 主功能不受影响"
      rm -f "$MODPATH/nora-ipblock" 2>/dev/null
    fi
  else
    ui_print "! nora-ipblock 复制失败（源文件保留在 bin/）：IP 拦截层不可用，DNS/SNI 主功能不受影响"
  fi
else
  # fix54r3: 包内双架构 ipblock 都有（amd64 为反推重写版）；此分支只在包损坏/缺文件时走
  # 必须明确警告，不静默降级——用户选 IPBLK_MODE=2 时会以为在拦其实没有。
  ui_print "! 警告：本包不含 $_TAG 的 nora-ipblock，IP 拦截层（IPBLK_MODE=2）不可用；档位 1 拒绝 UDP 443 与 DNS/SNI 拦截不受影响"
fi
# fix54r25: 内置静态 ipset（官方 7.24 静态编译）——系统无 ipset 命令也能
# 走 ipset 集合后端，与 BoxProxy eBPF 不冲突。复制为 $MODPATH/ipset 并校验
# ELF 架构；失败不中断安装，运行时探测会如实降级 nft/iptables。
_IPSET_SRC="$MODPATH/bin/ipset-$_TAG"
_IPSET_OK=0
if [ -f "$_IPSET_SRC" ]; then
  if cp -f "$_IPSET_SRC" "$MODPATH/ipset" 2>/dev/null; then
    chmod 755 "$MODPATH/ipset" 2>/dev/null
    _ips_mach=$(dd if="$MODPATH/ipset" bs=1 skip=18 count=2 2>/dev/null | od -An -tu2 2>/dev/null | tr -d ' ')
    _ips_cls=$(dd if="$MODPATH/ipset" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 2>/dev/null | tr -d ' ')
    if [ "$_ips_mach" = "$_MACH" ] && [ "$_ips_cls" = "2" ]; then
      _IPSET_OK=1
      rm -f "$_IPSET_SRC" 2>/dev/null
    else
      ui_print "! 内置 ipset 校验失败（e_machine=$_ips_mach 期望 $_MACH）：IP 层降级 nft/iptables，不影响其它功能"
      rm -f "$MODPATH/ipset" 2>/dev/null
    fi
  else
    ui_print "! 内置 ipset 复制失败：IP 层降级 nft/iptables，不影响其它功能"
  fi
else
  ui_print "! 本包不含 $_TAG 内置 ipset：IP 层降级 nft/iptables，不影响其它功能"
fi
cp -f "$_SRC" "$_BIN" || abort "复制 $_TAG 二进制失败"
# fix54r2: ipblock 复制/校验失败时 bin/ 里还留着源文件，不整目录删；
# 成功时 bin/ 只剩另一架构二进制，照常清掉。
if { [ "$_IPB_OK" = "1" ] || [ ! -f "$_IPB_SRC" ]; } && { [ "$_IPSET_OK" = "1" ] || [ ! -f "$_IPSET_SRC" ]; }; then
  rm -rf "$MODPATH/bin" 2>/dev/null
fi
# fix54r2: chmod 名单补 ipblk.sh/ecom-guard.sh/migrate.sh/daemon-run.sh
# （旧名单漏了这四个，包内 0666 时靠 sh 调用才没暴露）。
chmod 755 "$_BIN" "$MODPATH/adblock.sh" "$MODPATH/service.sh" \
  "$MODPATH/uninstall.sh" "$MODPATH/post-fs-data.sh" "$MODPATH/action.sh" \
  "$MODPATH/ipblk.sh" "$MODPATH/ecom-guard.sh" "$MODPATH/migrate.sh" \
  "$MODPATH/daemon-run.sh" "$MODPATH/panel.sh" "$MODPATH/temproot.sh" \
  "$MODPATH/emulated-soft-reboot.sh" 2>/dev/null
[ -f "$MODPATH/nora-ipblock" ] && chmod 755 "$MODPATH/nora-ipblock" 2>/dev/null
[ -f "$MODPATH/ipset" ] && chmod 755 "$MODPATH/ipset" 2>/dev/null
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
  ilog "- 修复文件标签…"
  nora_bounded_log 10 /dev/null restorecon "$MODPATH/nora-adblockd" "$MODPATH/nora-ipblock" "$MODPATH/ipset" "$MODPATH"/*.sh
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
# 先 chmod 再执行；执行失败不再一律降级--只有“权限/SELinux/noexec”
# 才允许静态兜底，真崩/段错误/无版本输出一律 abort。
grep -q "parse-rules" "$_BIN" 2>/dev/null || abort "二进制不含 parse-rules（包损坏？）"
# 维护提醒：module.prop 的 version 必须与 bin/nora-adblockd-* 的 --version 输出一致。
# 换二进制（go build -ldflags "-X main.version=x.y.z"）时同步改 module.prop，
# 只改一处会让守护自己拒绝启动（error: version mismatch ... refusing to start）。
_MV=$(grep -m1 '^version=' "$MODPATH/module.prop" 2>/dev/null | cut -d= -f2- | tr -d ' \r')
[ -n "$_MV" ] || abort "module.prop 缺少 version（包损坏？）"
_bv_dir=${TMPDIR:-/data/local/tmp}
mkdir -p "$_bv_dir" 2>/dev/null || _bv_dir="$MODPATH"
# fix54r2: 临时文件随机名（mktemp），不用固定名防别的进程预置/串读。
_bv_err=$(mktemp "$_bv_dir/nora-adblock-bv-err.XXXXXX" 2>/dev/null) || _bv_err="$_bv_dir/nora-adblock-bv.$$.err"
_bv_out=$(mktemp "$_bv_dir/nora-adblock-bv-out.XXXXXX" 2>/dev/null) || _bv_out="$_bv_dir/nora-adblock-bv.$$.out"
# r69: 有界 5 秒（stdout+stderr 合并落 _bv_out，版本行取首行；
# 权限错误文本也在同一文件，_bv_err 指向它供下面判读）
nora_bounded_log 5 "$_bv_out" "$_BIN" --version
_rc=$?
cp -f "$_bv_out" "$_bv_err" 2>/dev/null
_BV=$(head -1 "$_bv_out" 2>/dev/null | tr -d ' \r\n')
case "$_BV" in
  [0-9]*.[0-9]*.[0-9]*)
    # 1.4.2-fix11：版本号文本不一致只提示，绝不 abort -- 之前这行把
    # module.prop 1.4.2 / 二进制 1.4.1 的正常包判成「半装包」直接刷失败。
    # 二进制是否可信由上面的 ELF/架构/parse-rules/大小检查负责。
    [ "$_BV" = "$_MV" ] || ui_print "! 提示：二进制版本 $_BV 与 module.prop $_MV 不同（不影响安装）"
    ;;
  *)
    _why=$(head -1 "$_bv_err" 2>/dev/null)
    [ -n "$_why" ] || _why="无输出"
    case "$_rc:$_why" in
      *:[Pp]ermission*|*denied*|*permitted*)
        # 有执行位但内核/挂载还是拒绝：可能是 SELinux context 或 noexec。
        # 再 restorecon + 755 重试一次；仍失败才静态兜底，并明确告知。
        if command -v restorecon >/dev/null 2>&1; then nora_bounded_log 10 /dev/null restorecon -RF "$MODPATH"; fi
        chmod 755 "$_BIN" 2>/dev/null
        nora_bounded_log 5 "$_bv_out" "$_BIN" --version
        _rc=$?
        cp -f "$_bv_out" "$_bv_err" 2>/dev/null
        _BV=$(head -1 "$_bv_out" 2>/dev/null | tr -d ' \r\n')
        case "$_BV" in
          [0-9]*.[0-9]*.[0-9]*) [ "$_BV" = "$_MV" ] || ui_print "! 提示：二进制版本 $_BV 与 module.prop $_MV 不同（不影响安装）" ;;
          *)
            _why=$(head -1 "$_bv_err" 2>/dev/null); [ -n "$_why" ] || _why="无输出"
            _ls=$(ls -lZ "$_BIN" 2>/dev/null | head -1)
            ui_print "! 安装器仍拒绝执行 --version（rc=$_rc；$_why；$_ls）"
            ui_print "! 已确认是权限/挂载/SELinux 层；做静态校验：ELF64/aarch64 + parse-rules + 内嵌版本 $_MV"
            # 1.4.2-fix11：静态兜底也不许因为版本号文本不同就 abort（二进制是
            # 1.4.1、module.prop 是 1.4.2 时这里必然找不到）。找到就记一行，
            # 找不到只提示；能不能跑由下一行的 --version 尝试决定。
            grep -a -q -F "$_MV" "$_BIN" 2>/dev/null || ui_print "! 提示：二进制内未找到 $_MV 字样（版本号文本不同，继续安装）"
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

# fix54r2: 先迁移再播种——旧版运行时文件在模块目录
# /data/adb/modules/nora_adblock，migrate 把它们搬到 DATA
# （只复制不删源、DATA 已有且更新的不覆盖）。返回值要看：
# 失败明确提示但不中断安装（DATA 已有数据照常可用，下次开机重试）。
mkdir -p "$DATA" 2>/dev/null || abort "无法创建数据目录 $DATA"
ilog "- 处理旧数据（只保留小配置，旧名单弃用）…"
if [ -f "$MODPATH/migrate.sh" ]; then
  # r69: 迁移有界 20 秒（旧版同步跑，卡住拖死安装界面）
  nora_bounded_log 20 /dev/null sh -c '. "$1/migrate.sh"; nora_migrate_data' _ "$MODPATH" \
    || ui_print "! 旧数据处理跳过/超时，用种子全新装（下次开机重试迁移）"
# r32: 安装时清旧缓存（用户令）：旧模块目录与新 DATA 里的 probe/tmp/
# 旧名单缓存/更新锁/进度与计数缓存全清，防旧镜像名单与死锁带进新版；
# 不清 config、user_blocklist/user_whitelist、safety_whitelist。
ilog "- 清理旧缓存（保留 config 与用户名单）…"
for _cc_dir in "$DATA" /data/adb/modules/nora_adblock/data; do
  [ -d "$_cc_dir" ] || continue
  rm -rf "$_cc_dir/.cloud_update.lock" "$_cc_dir/.status_slow.lock" \
    "$_cc_dir/config.lock" "$_cc_dir/.panel_core.cache" \
    "$_cc_dir/.panel_core.cache.ts" "$_cc_dir/.panel_tools.cache" \
    "$_cc_dir/.panel_tools.cache.ts" "$_cc_dir/.panel_core.lock" \
    "$_cc_dir/.panel_tools.lock" "$_cc_dir/.panel_core.last" \
    "$_cc_dir/.panel_core.last.ts" "$_cc_dir/.panel_tools.last" \
    "$_cc_dir/.panel_tools.last.ts" "$_cc_dir/.status_slow.env" \
    "$_cc_dir/.ipblk_status.cache" "$_cc_dir/.ipblk_status.cache.ts" \
    "$_cc_dir/.status_slow.lock" "$_cc_dir/.ipblk_status.lock" 2>/dev/null
  rm -f "$_cc_dir"/probe_*.txt "$_cc_dir"/probe_r_*.txt \
    "$_cc_dir"/src_probe.* "$_cc_dir"/cloud_progress.txt \
    "$_cc_dir"/cloud_progress.txt.tmp.* "$_cc_dir"/*.tmp.* \
    "$_cc_dir"/.sources_view.* "$_cc_dir"/dl_block_* "$_cc_dir"/dl_allow_* \
    "$_cc_dir"/parsed_block* "$_cc_dir"/parsed_allow* \
    "$_cc_dir"/ordered_*.txt "$_cc_dir"/cands_*.txt \
    "$_cc_dir"/block_all.txt "$_cc_dir"/allow_all.txt \
    "$_cc_dir"/block_merged.txt "$_cc_dir"/allow_merged.txt \
    "$_cc_dir"/block_wild_merged.txt "$_cc_dir"/allow_wild_merged.txt \
    "$_cc_dir"/src_status*.txt 2>/dev/null
done
# r37: 旧云名单已在上面复制进新 DATA + .bak，这里不再删旧模块
# 那份——新下载成功前它仍是回填来源；管理器换目录时旧目录整体
# 被替换，不需要手动清。dirty=1 仍强制开机/后台重下取新。
fi
# 升级清后端探测缓存 + eBPF 实验残留（迁入后清，防旧缓存让新版不重探）
rm -f "$DATA/ipblk.backend" "$DATA/.ipblk.counts.4" "$DATA/.ipblk.counts.6" "$DATA/.ipblk.domain_base" "$DATA/ebpf-experiment.log" "$DATA/ipblk.ebpf.state" 2>/dev/null
if [ -f "$DATA/config" ]; then
  grep -v '^EBPF_BOX_EXPERIMENT=' "$DATA/config" > "$DATA/.config.r25.$$" 2>/dev/null \
    && mv -f "$DATA/.config.r25.$$" "$DATA/config" 2>/dev/null || rm -f "$DATA/.config.r25.$$" 2>/dev/null
fi
ilog "- 数据存模块目录 data/；黑白名单自动云端下载取新，失败保留旧名单（无旧名单才用种子）"

# fix54r2: seed 修恒假判断 + cp 错误检查。旧版外层 [ ! -f ] 进来后
# 内层又判 [ -f ] 恒假，等于无条件 cp 且不查结果，cp 失败也报成功。
# 现在：目标存在且非空=用户数据，一律不覆盖；缺失或 0 字节占位才播种；
# 源缺失/cp 失败/落盘为空都明确 ui_print 并返回非零。
seed() {
  if [ -s "$DATA/$1" ]; then
    return 0
  fi
  if [ ! -f "$_SEED/$1" ]; then
    ui_print "! 播种失败：包内缺少 data/$1（包损坏？），$DATA/$1 未生成"
    return 1
  fi
  if ! cp -f "$_SEED/$1" "$DATA/$1" 2>/dev/null; then
    ui_print "! 播种失败：无法写入 $DATA/$1（空间/权限？）"
    return 1
  fi
  if [ ! -s "$DATA/$1" ]; then
    ui_print "! 播种失败：$DATA/$1 落盘后为空"
    return 1
  fi
  return 0
}

# fix54r7: safety_whitelist 升级合并。seed 只在文件缺失时播种，老用户
# 的 $DATA/safety_whitelist.txt 永远拿不到新版包内新增行（fix54r7 的
# 快手核心就是这样会漏）。这里逐行比对：包内名单的非注释行，现有
# 文件里没有的追加到末尾；用户已有行（含自己加的、注释）一律保留
# 原样，不删不改。比对时剥 CR 与首尾空白，通配行（含 *）按字面比对。
# 无缺失行就不动文件；有缺失才写随机名临时文件 + mv 原子落盘，
# 失败保留原文件并明确提示（与 config 合并同口径）。
merge_safety_whitelist() {
  _msw_src="$_SEED/safety_whitelist.txt"
  _msw_dst="$DATA/safety_whitelist.txt"
  [ -f "$_msw_src" ] || { ui_print "! 安全白名单合并跳过：包内缺少 data/safety_whitelist.txt"; return 1; }
  [ -f "$_msw_dst" ] || return 0
  _msw_missing=$(awk '
    function norm(s) { sub(/\r$/, "", s); gsub(/^[ \t]+|[ \t]+$/, "", s); s = tolower(s); sub(/\.$/, "", s); return s }
    FILENAME == ARGV[1] { have[norm($0)] = 1; next }
    {
      line = norm($0)
      if (line == "" || substr(line, 1, 1) == "#") next
      if (have[line] || seen[line]) next
      seen[line] = 1
      print line
    }' "$_msw_dst" "$_msw_src" 2>/dev/null)
  [ -n "$_msw_missing" ] || return 0
  _msw_n=$(printf '%s\n' "$_msw_missing" | wc -l | tr -d ' ')
  _msw_tmp=$(mktemp "$DATA/.safety_whitelist.merge.XXXXXX" 2>/dev/null) || _msw_tmp="$DATA/.safety_whitelist.merge.$$"
  if ! cp -f "$_msw_dst" "$_msw_tmp" 2>/dev/null; then
    rm -f "$_msw_tmp" 2>/dev/null
    ui_print "! 安全白名单合并失败：无法写临时文件，保留原 $_msw_dst 不动"
    return 1
  fi
  # 保证末尾换行再追加，不粘行。
  [ -s "$_msw_tmp" ] && [ -n "$(tail -c 1 "$_msw_tmp" 2>/dev/null)" ] && printf '\n' >> "$_msw_tmp"
  {
    printf '# fix54r7: 升级合并补齐（包内新增、原文件缺失的行；用户行保留）\n'
    printf '%s\n' "$_msw_missing"
  } >> "$_msw_tmp"
  if mv -f "$_msw_tmp" "$_msw_dst" 2>/dev/null; then
    ilog "- 安全白名单合并：补齐 $_msw_n 行（已有行保留不动）"
    return 0
  fi
  rm -f "$_msw_tmp" 2>/dev/null
  ui_print "! 安全白名单合并落盘失败，保留原 $_msw_dst 不动"
  return 1
}


# fix54r40: doh_hosts 升级合并（同 safety 口径）：seed 只播种缺失文件，
# 老用户拿不到包内新增端点；逐行比对补齐缺失行，用户行保留不删。
merge_doh_hosts() {
  _mdh_src="$_SEED/doh_hosts.txt"
  _mdh_dst="$DATA/doh_hosts.txt"
  [ -f "$_mdh_src" ] || return 0
  [ -f "$_mdh_dst" ] || return 0
  _mdh_missing=$(awk '
    function norm(s) { sub(/\r$/, "", s); gsub(/^[ \t]+|[ \t]+$/, "", s); s = tolower(s); sub(/\.$/, "", s); return s }
    FILENAME == ARGV[1] { have[norm($0)] = 1; next }
    { line = norm($0)
      if (line == "" || substr(line, 1, 1) == "#") next
      if (have[line] || seen[line]) next
      seen[line] = 1; print line }' "$_mdh_dst" "$_mdh_src" 2>/dev/null)
  [ -n "$_mdh_missing" ] || return 0
  _mdh_n=$(printf '%s\n' "$_mdh_missing" | wc -l | tr -d ' ')
  _mdh_tmp=$(mktemp "$DATA/.doh_hosts.merge.XXXXXX" 2>/dev/null) || _mdh_tmp="$DATA/.doh_hosts.merge.$$"
  cp -f "$_mdh_dst" "$_mdh_tmp" 2>/dev/null || { rm -f "$_mdh_tmp" 2>/dev/null; return 1; }
  [ -s "$_mdh_tmp" ] && [ -n "$(tail -c 1 "$_mdh_tmp" 2>/dev/null)" ] && printf '\n' >> "$_mdh_tmp"
  { printf '# fix54r40: 升级合并补齐端点（用户行保留）\n'; printf '%s\n' "$_mdh_missing"; } >> "$_mdh_tmp"
  if mv -f "$_mdh_tmp" "$_mdh_dst" 2>/dev/null; then
    ilog "- DoH 端点表合并：补齐 $_mdh_n 行（已有行保留不动）"; return 0
  fi
  rm -f "$_mdh_tmp" 2>/dev/null; return 1
}

# r47: doh_nets 升级合并（同 doh_hosts 口径）：旧版只 seed 不合并，
# 包内新增 DoH IP 网段老用户永远拿不到，DoH IP 兜底覆盖缺口。
merge_doh_nets() {
  _mdn_src="$_SEED/doh_nets.txt"
  _mdn_dst="$DATA/doh_nets.txt"
  [ -f "$_mdn_src" ] || return 0
  [ -f "$_mdn_dst" ] || return 0
  _mdn_missing=$(awk '
    function norm(s) { sub(/\r$/, "", s); gsub(/^[ \t]+|[ \t]+$/, "", s); s = tolower(s); sub(/\.$/, "", s); return s }
    FILENAME == ARGV[1] { have[norm($0)] = 1; next }
    { line = norm($0)
      if (line == "" || substr(line, 1, 1) == "#") next
      if (have[line] || seen[line]) next
      seen[line] = 1; print line }' "$_mdn_dst" "$_mdn_src" 2>/dev/null)
  [ -n "$_mdn_missing" ] || return 0
  _mdn_n=$(printf '%s\n' "$_mdn_missing" | wc -l | tr -d ' ')
  _mdn_tmp=$(mktemp "$DATA/.doh_nets.merge.XXXXXX" 2>/dev/null) || _mdn_tmp="$DATA/.doh_nets.merge.$$"
  cp -f "$_mdn_dst" "$_mdn_tmp" 2>/dev/null || { rm -f "$_mdn_tmp" 2>/dev/null; return 1; }
  [ -s "$_mdn_tmp" ] && [ -n "$(tail -c 1 "$_mdn_tmp" 2>/dev/null)" ] && printf '\n' >> "$_mdn_tmp"
  { printf '# r47: 升级合并补齐网段（用户行保留）\n'; printf '%s\n' "$_mdn_missing"; } >> "$_mdn_tmp"
  if mv -f "$_mdn_tmp" "$_mdn_dst" 2>/dev/null; then
    ilog "- DoH 网段表合并：补齐 $_mdn_n 行（已有行保留不动）"; return 0
  fi
  rm -f "$_mdn_tmp" 2>/dev/null; return 1
}

# fix54r2: 精确读 config 键（取末行、剥 CR/空白），与 service/post 同口径。
nora_cfg() {
  [ -f "$DATA/config" ] || return 0
  awk -F= -v k="$1" '$1==k{v=substr($0,length(k)+2)} END{gsub(/[ \t\r]/,"",v); print v}' \
    "$DATA/config" 2>/dev/null
}
# r37: ENABLED 统一精确判定：缺键/空=默认开，只有恰好 "1" 才开。
nora_enabled() { _ne_v=$(nora_cfg ENABLED); [ -z "$_ne_v" ] || [ "$_ne_v" = "1" ]; }
# r37: config.merge.log 大小门 256KB 轮转（与 adblock/service 同阈值）
merge_log_gate() {
  _mg_sz=$(stat -c %s "$DATA/config.merge.log" 2>/dev/null)
  case "$_mg_sz" in ''|*[!0-9]*) return 0 ;; esac
  [ "$_mg_sz" -lt 262144 ] && return 0
  [ -f "$DATA/config.merge.log.2" ] && mv -f "$DATA/config.merge.log.2" "$DATA/config.merge.log.3" 2>/dev/null
  [ -f "$DATA/config.merge.log.1" ] && mv -f "$DATA/config.merge.log.1" "$DATA/config.merge.log.2" 2>/dev/null
  mv -f "$DATA/config.merge.log" "$DATA/config.merge.log.1" 2>/dev/null
  return 0
}
merge_log_gate

# seed config（合并而非覆盖）
# fix54r2: 合并前先规范化现有 config——剥 CRLF、补末尾换行、
# 重复键只留末行（与读取口径一致，旧版重复键时 grep 认首行、
# 守护认末行，两边看到的开关不一样）、删已废弃的 CAPTURE 键；
# 再逐键比对：包内默认表有、现有 config 没有的键追加到末尾，
# 已有的键原值一律不动。新增了哪几个键写进 $DATA/config.merge.log。
# 全程写随机名临时文件 + mv 原子落盘，失败保留原 config 不动。
if [ ! -f "$DATA/config" ]; then
  if cp -f "$_SEED/config" "$DATA/config" 2>/dev/null && [ -s "$DATA/config" ]; then
    ilog "- 配置首次播种（$DATA/config）"
  else
    abort "配置播种失败：无法写入 $DATA/config"
  fi
else
  # r50: 合并前先记旧档位键。旧 config 可能只有 QUIC_MODE/QUIC_FILTER
  # 没有 IPBLK_MODE，下面的默认表合并会先补 IPBLK_MODE=1，把档位 2
  # 静默降成 1、档位 0 静默开成拒绝；派生必须以旧键为准（同 adblock
  # cfg_merge 口径）。
  _pre_mode=$(nora_cfg IPBLK_MODE); _pre_quic=$(nora_cfg QUIC_MODE); _pre_qf=$(nora_cfg QUIC_FILTER)
  _cfg_tmp=$(mktemp "$DATA/.config.merge.XXXXXX" 2>/dev/null) || _cfg_tmp="$DATA/.config.merge.$$"
  # fix54r2: awk 两遍：第一遍记每个键的末行号，第二遍只输出未被
  # 后行覆盖的行（注释/空行原样保留），顺带剥行尾 CR。
  awk '
    { sub(/\r$/, ""); lines[NR] = $0
      if ($0 ~ /^[A-Za-z0-9_]+=/ && $0 !~ /^CAPTURE=/) {
        k = $0; sub(/=.*/, "", k); last[k] = NR
      } else if ($0 ~ /^CAPTURE=/) { drop[NR] = 1 }
    }
    END {
      for (i = 1; i <= NR; i++) {
        if (drop[i]) continue
        if (lines[i] ~ /^[A-Za-z0-9_]+=/ && last[substr(lines[i], 1, index(lines[i], "=") - 1)] != i) continue
        print lines[i]
      }
    }' "$DATA/config" > "$_cfg_tmp" 2>/dev/null
  if [ ! -s "$_cfg_tmp" ]; then
    rm -f "$_cfg_tmp" 2>/dev/null
    ui_print "! 配置规范化失败，保留原 $DATA/config 不动"
  else
    _added=""
    _n=0
    while IFS= read -r _line || [ -n "$_line" ]; do
      _line=$(printf '%s' "$_line" | tr -d '\r')
      case "$_line" in ''|'#'*) continue ;; esac
      case "$_line" in *=*) ;; *) continue ;; esac
      _k=${_line%%=*}
      case "$_k" in ''|*[!A-Za-z0-9_]*) continue ;; esac
      if ! grep -q "^${_k}=" "$_cfg_tmp" 2>/dev/null; then
        # fix54r27: DOT/DOH 新装默认开，但老用户缺失键只补 0 不静默开启
        case "$_k" in
          DOT_FILTER|DOH_FILTER) printf '%s=0\n' "$_k" >> "$_cfg_tmp" ;;
          *) printf '%s\n' "$_line" >> "$_cfg_tmp" ;;
        esac
        _added="$_added $_k"
        _n=$((_n + 1))
      fi
    done < "$_SEED/config"
    # fix54r2: 档位单一来源 IPBLK_MODE（0 关/1 拒绝，默认/2 解析
    # Initial+IP 拦截），QUIC_MODE 是派生值（0/1/2 对应）。
    # 种子里若缺 IPBLK_MODE 就补默认 1；QUIC_MODE 缺失时按档位派生补齐；
    # 两者都在但不一致时不擅自改用户值，只记 merge.log（面板切换档位
    # 时会重新派生对齐）。
    if ! grep -q '^IPBLK_MODE=' "$_cfg_tmp" 2>/dev/null; then
      printf 'IPBLK_MODE=1\n' >> "$_cfg_tmp"
      _added="$_added IPBLK_MODE"; _n=$((_n + 1))
    fi
    if ! grep -q '^QUIC_MODE=' "$_cfg_tmp" 2>/dev/null; then
      _im=$(awk -F= '$1=="IPBLK_MODE"{v=$2} END{gsub(/[ \t\r]/,"",v); print v}' "$_cfg_tmp" 2>/dev/null)
      case "$_im" in 0|1|2) ;; *) _im=1 ;; esac
      printf 'QUIC_MODE=%s\n' "$_im" >> "$_cfg_tmp"
      _added="$_added QUIC_MODE"; _n=$((_n + 1))
    fi
    # r47: 派生键按 IPBLK_MODE 对齐（旧版不一致只记日志不修，
    # QUIC_FILTER/IPBLOCK_ENABLE 缺失时还被默认表补成档位1的值；
    # 守护读派生键，装完后台启动与 cfg_merge 之间有覆盖盲区）。
    # IPBLK_MODE 是单一来源，派生键不是用户选择，改它不算改配置。
    _im=$(awk -F= '$1=="IPBLK_MODE"{v=$2} END{gsub(/[ \t\r]/,"",v); print v}' "$_cfg_tmp" 2>/dev/null)
    # r50: 旧 config 无 IPBLK_MODE 时以旧 QUIC_MODE（其次 QUIC_FILTER）
    # 为准，不认默认表刚补的 1。
    if [ -z "$_pre_mode" ]; then
      case "$_pre_quic" in 0|1|2) _im=$_pre_quic ;;
        *) case "$_pre_qf" in 0|1) _im=$_pre_qf ;; esac ;;
      esac
    fi
    case "$_im" in 0) _iqf=0; _iie=0 ;; 2) _iqf=1; _iie=1 ;; *) _im=1; _iqf=1; _iie=0 ;; esac
    _cfg_tmp2="$_cfg_tmp.derived"
    awk -v qm="$_im" -v qf="$_iqf" -v ie="$_iie" '
      /^IPBLK_MODE=/ { if (!sm) print "IPBLK_MODE=" qm; sm=1; next }
      /^QUIC_MODE=/ { if (!sq) print "QUIC_MODE=" qm; sq=1; next }
      /^QUIC_FILTER=/ { if (!sf) print "QUIC_FILTER=" qf; sf=1; next }
      /^IPBLOCK_ENABLE=/ { if (!si) print "IPBLOCK_ENABLE=" ie; si=1; next }
      { print }
      END {
        if (!sm) print "IPBLK_MODE=" qm
        if (!sq) print "QUIC_MODE=" qm
        if (!sf) print "QUIC_FILTER=" qf
        if (!si) print "IPBLOCK_ENABLE=" ie
      }' "$_cfg_tmp" > "$_cfg_tmp2" 2>/dev/null
    if [ -s "$_cfg_tmp2" ]; then
      cmp -s "$_cfg_tmp2" "$_cfg_tmp" 2>/dev/null || ilog "- 派生键已按 IPBLK_MODE=$_im 对齐（QUIC_MODE=$_im QUIC_FILTER=$_iqf IPBLOCK_ENABLE=$_iie）"
      mv -f "$_cfg_tmp2" "$_cfg_tmp" 2>/dev/null || rm -f "$_cfg_tmp2" 2>/dev/null
    else
      rm -f "$_cfg_tmp2" 2>/dev/null
    fi
    if mv -f "$_cfg_tmp" "$DATA/config" 2>/dev/null; then
      if [ "$_n" -gt 0 ]; then
        printf '%s merge: +%s keys:%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$_n" "$_added" >> "$DATA/config.merge.log" 2>/dev/null
        ilog "- 配置合并：新增 $_n 个键（已有键原值不动）"
        ilog "  新增：$_added"
      else
        printf '%s merge: no new keys\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$DATA/config.merge.log" 2>/dev/null
        ilog "- 配置合并：无新增键"
      fi
    else
      rm -f "$_cfg_tmp" 2>/dev/null
      ui_print "! 配置合并落盘失败，保留原 $DATA/config 不动"
    fi
  fi
  # fix54r27: DoT/DoH 老用户不静默开启，只提示去面板开（DoT 过 precheck）。
  _off=""
  [ "$(nora_cfg DOT_FILTER)" = "1" ] || _off="$_off DoT"
  [ "$(nora_cfg DOH_FILTER)" = "1" ] || _off="$_off DoH"
  if [ -n "$_off" ]; then
    printf '%s note: r27 DOT/DOH default-on for new installs; existing config keeps%s off, enable in panel\n' \
      "$(date '+%Y-%m-%d %H:%M:%S')" "$_off" >> "$DATA/config.merge.log" 2>/dev/null
    ilog "- 提示：$_off 拦截未开（老配置保留原值）。新装默认开；想提高拦截率去面板开（DoT 开前会自动检查私人 DNS）"
  fi
fi
# fix54r27: DNS 捕获默认开一次性迁移。老配置 DNS_CAPTURE_ROOT=0 多为旧
# 默认播种而非用户选择，升级时置 1 一次（netd 代发 DNS 全量判定、Box
# 标记流量豁免不回环）；标记文件防重复强改，之后面板关掉不再被改回。
if [ ! -f "$DATA/.r27_dns_capture_migrated" ]; then
  if [ "$(nora_cfg DNS_CAPTURE_ROOT)" != "1" ]; then
    _r27_tmp=$(mktemp "$DATA/.config.r27.XXXXXX" 2>/dev/null) || _r27_tmp="$DATA/.config.r27.$$"
    if grep -q '^DNS_CAPTURE_ROOT=' "$DATA/config" 2>/dev/null; then
      awk '{ if ($0 ~ /^DNS_CAPTURE_ROOT=/) print "DNS_CAPTURE_ROOT=1"; else print }' \
        "$DATA/config" > "$_r27_tmp" 2>/dev/null
    else
      cp -f "$DATA/config" "$_r27_tmp" 2>/dev/null && printf 'DNS_CAPTURE_ROOT=1\n' >> "$_r27_tmp"
    fi
    if [ -s "$_r27_tmp" ] && mv -f "$_r27_tmp" "$DATA/config" 2>/dev/null; then
      ilog "- DNS 捕获已默认开（应用 DNS 全量判定，Box 标记流量豁免）；面板可关"
      printf '%s r27 migrate: DNS_CAPTURE_ROOT=1 (one-time)\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$DATA/config.merge.log" 2>/dev/null
    else
      rm -f "$_r27_tmp" 2>/dev/null
      ui_print "! DNS 捕获迁移落盘失败，保留原配置；可在面板手动开"
    fi
  fi
  : > "$DATA/.r27_dns_capture_migrated" 2>/dev/null
fi

# 1.6.0-r13: IP 层新默认吃存量 (一次性)。只改旧默认值本身:
# IPBLOCK_INTERVAL_H=6 (fix54 旧默认) -> 2, IPBLOCK_CONCURRENCY=96
# (旧默认) -> 64; 其它值视为用户手改, 不动。标记防重复强改,
# 之后面板/手改不再被改回。
if [ ! -f "$DATA/.r13_ip_defaults_migrated" ]; then
  _r13_tmp=$(mktemp "$DATA/.config.r13.XXXXXX" 2>/dev/null) || _r13_tmp="$DATA/.config.r13.$$"
  awk '
    /^IPBLOCK_INTERVAL_H=6[ \t\r]*$/ { print "IPBLOCK_INTERVAL_H=2"; next }
    /^IPBLOCK_CONCURRENCY=96[ \t\r]*$/ { print "IPBLOCK_CONCURRENCY=64"; next }
    { print }' "$DATA/config" > "$_r13_tmp" 2>/dev/null
  if [ -s "$_r13_tmp" ] && mv -f "$_r13_tmp" "$DATA/config" 2>/dev/null; then
    ilog "- IP 层默认已更新（刷新间隔 2 小时、解析并发 64；手改过的值不动）"
    printf '%s r13 migrate: IPBLOCK_INTERVAL_H 6->2 / CONCURRENCY 96->64 (old defaults only)\n' \
      "$(date '+%Y-%m-%d %H:%M:%S')" >> "$DATA/config.merge.log" 2>/dev/null
  else
    rm -f "$_r13_tmp" 2>/dev/null
  fi
  : > "$DATA/.r13_ip_defaults_migrated" 2>/dev/null
fi

# fix55: 存量新默认一次性迁移。只改旧默认值本身:
# IPBLOCK_TTL_MIN=3600 -> 900（过期 CDN IP 不再留一小时）、
# IPBLOCK_ALLOW_MAX=3000 -> 6000（放行侧 veto 基数翻倍）、
# CLOUD_INTERVAL_HOURS=24 -> 12（云端规则半天一查，内容未变有
# 指纹早退不解析不重启）；其它值视为用户手改, 不动。标记防
# 重复强改, 之后面板/手改不再被改回。新装播种的旧默认同样
# 在这里被迁到新值（包内默认表已是新值，缺键补齐也是新值）。
if [ ! -f "$DATA/.fix55_defaults_migrated" ]; then
  _f55_tmp=$(mktemp "$DATA/.config.fix55.XXXXXX" 2>/dev/null) || _f55_tmp="$DATA/.config.fix55.$$"
  awk '
    /^IPBLOCK_TTL_MIN=3600[ \t\r]*$/ { print "IPBLOCK_TTL_MIN=900"; next }
    /^IPBLOCK_ALLOW_MAX=3000[ \t\r]*$/ { print "IPBLOCK_ALLOW_MAX=6000"; next }
    /^CLOUD_INTERVAL_HOURS=24[ \t\r]*$/ { print "CLOUD_INTERVAL_HOURS=12"; next }
    { print }' "$DATA/config" > "$_f55_tmp" 2>/dev/null
  if [ -s "$_f55_tmp" ] && mv -f "$_f55_tmp" "$DATA/config" 2>/dev/null; then
    ilog "- 默认已更新（IP 缓存 TTL 900 秒、放行基数 6000、云端规则 12 小时一查；手改过的值不动）"
    printf '%s fix55 migrate: TTL_MIN 3600->900 / ALLOW_MAX 3000->6000 / CLOUD_INTERVAL_HOURS 24->12 (old defaults only)\n' \
      "$(date '+%Y-%m-%d %H:%M:%S')" >> "$DATA/config.merge.log" 2>/dev/null
  else
    rm -f "$_f55_tmp" 2>/dev/null
  fi
  : > "$DATA/.fix55_defaults_migrated" 2>/dev/null
fi

# r58: 自愈已去掉。升级时清掉旧自愈备份、恢复脚本与仪器化残留。
rm -rf /data/adb/.nora_adblock_restore 2>/dev/null
rm -f /data/adb/post-fs-data.d/nora-adblock-restore.sh \
  /data/adb/service.d/nora-adblock-restore-service.sh 2>/dev/null

seed safety_whitelist.txt
# fix54r7: 老用户已有 safety 文件时 seed 不覆盖，靠合并把包内新增行
# （如快手核心）补进去；首次播种时无缺失行，合并自动无操作。
merge_safety_whitelist
seed rule_sources.txt
# r47: 规则仓库改名 ad-dns-AnAn，旧名 ad-dns-rules 的 jsDelivr 缓存停在
# 旧名单（诊断实证 149347 vs 规范化 154072）。升级自动迁移已知旧默认源：
# 仓库名替换、workers.dev relayw 行删除（relay 已是 rules.1006.ccwu.cc；
# 无 relay 行时把 relayw 改成 relay）。用户手改的其它源行原样保留。
if [ -f "$DATA/rule_sources.txt" ] && grep -qE 'ZhangAnAn0106/ad-dns-rules|nora-adblock-update\.wazjy041006\.workers\.dev' "$DATA/rule_sources.txt" 2>/dev/null; then
  _rs_tmp=$(mktemp "$DATA/.rule_sources.XXXXXX" 2>/dev/null) || _rs_tmp="$DATA/.rule_sources.$$"
  if awk '
    /rules\.1006\.ccwu\.cc\/rules\// { has_relay=1 }
    { lines[++n]=$0 }
    END {
      for (i=1;i<=n;i++) {
        l=lines[i]
        gsub(/ZhangAnAn0106\/ad-dns-rules/, "ZhangAnAn0106/ad-dns-AnAn", l)
        if (l ~ /nora-adblock-update\.wazjy041006\.workers\.dev\/rules\//) {
          if (has_relay) continue
          sub(/https:\/\/nora-adblock-update\.wazjy041006\.workers\.dev/, "https://rules.1006.ccwu.cc", l)
          sub(/ relayw$/, " relay", l)
        }
        print l
      }
    }' "$DATA/rule_sources.txt" > "$_rs_tmp" 2>/dev/null && [ -s "$_rs_tmp" ]; then
    mv -f "$_rs_tmp" "$DATA/rule_sources.txt" 2>/dev/null \
      && ilog "- 已把订阅源旧仓库名迁移为 ad-dns-AnAn，relay 切 rules.1006.ccwu.cc"
  else
    rm -f "$_rs_tmp" 2>/dev/null
    ui_print "! 订阅源改名迁移失败，保留原 rule_sources.txt"
  fi
fi
seed doh_hosts.txt
merge_doh_hosts
seed doh_nets.txt
merge_doh_nets
# v1.0.9: 已有订阅源主源是 raw 地址时 (1.0.6 旧版) 升级自动迁到 jsDelivr。
# fix54r2: 只改主源行（block/allow 开头），不改 mirror 行——旧版全局
# sed 把 mirror raw 行也改成 jsDelivr，与主源重复、raw 兜底线路没了。
# 临时文件随机名，落盘失败保留原文件。
if [ -f "$DATA/rule_sources.txt" ] && grep -qE '^(block|allow)[[:space:]]+https://raw\.githubusercontent\.com/ZhangAnAn0106/ad-dns-rules' "$DATA/rule_sources.txt" 2>/dev/null; then
  _rs_tmp=$(mktemp "$DATA/.rule_sources.XXXXXX" 2>/dev/null) || _rs_tmp="$DATA/.rule_sources.$$"
  # fix54r2: sed 分隔符用 #（| 会和 (block|allow) 的交替符冲突）。
  if sed -E 's#^(block|allow)([[:space:]]+)https://raw\.githubusercontent\.com/ZhangAnAn0106/ad-dns-rules/main/#\1\2https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/#' "$DATA/rule_sources.txt" > "$_rs_tmp" 2>/dev/null && [ -s "$_rs_tmp" ]; then
    mv -f "$_rs_tmp" "$DATA/rule_sources.txt" 2>/dev/null \
      && ilog "- 已把订阅源主源 raw 地址迁移为 jsDelivr（mirror raw 兜底保留）"
  else
    rm -f "$_rs_tmp" 2>/dev/null
    ui_print "! 订阅源迁移失败，保留原 rule_sources.txt"
  fi
fi
# v1.0.11: 拦截规则只留自建，升级时把已有订阅源里的 anti-AD 行删掉。
if [ -f "$DATA/rule_sources.txt" ] && grep -q 'anti-ad.net' "$DATA/rule_sources.txt" 2>/dev/null; then
  _rs_tmp=$(mktemp "$DATA/.rule_sources.XXXXXX" 2>/dev/null) || _rs_tmp="$DATA/.rule_sources.$$"
  if grep -v 'anti-ad.net' "$DATA/rule_sources.txt" > "$_rs_tmp" 2>/dev/null && [ -s "$_rs_tmp" ]; then
    mv -f "$_rs_tmp" "$DATA/rule_sources.txt" 2>/dev/null \
      && ilog "- 已从订阅源移除 anti-AD（只留自建规则）"
  else
    rm -f "$_rs_tmp" 2>/dev/null
  fi
fi
seed user_blocklist.txt
seed user_whitelist.txt
# r30: 云端名单种子兜底（下载成功后覆盖）
seed blocklist.txt
seed whitelist.txt
seed block_wildcard.txt
seed allow_wildcard.txt

# 1.4.1-rulesync: 覆盖安装/升级后，云端名单必须重新拉一次。
# 旧版只有「距上次成功满 CLOUD_INTERVAL_HOURS 小时」或「blocklist 为空」
# 才自动更新，刷包后本地规则会一直停在旧内容（云端已经减量也对不上）。
# fix54r2: dirty 标记写 DATA/rules_sync.state（不在模块目录，升级不丢）。
# 这里只落一个 dirty 标记，真正的拉取交给开机后的 service.sh（那时网络、
# DNS 就绪）；拉到新名单后 update-rules 会把 dirty 清 0。
for _kv in "RULE_DROP_GUARD=1" "RULE_DROP_GUARD_PCT=30" "RULE_DROP_GUARD_MIN=1000"; do
  _k=${_kv%%=*}
  grep -q "^$_k=" "$DATA/config" 2>/dev/null || echo "$_kv" >> "$DATA/config"
done
{
  echo "dirty=1"
  echo "reason=module_update"
  echo "module_version=$(grep '^version=' "$MODPATH/module.prop" 2>/dev/null | cut -d= -f2)"
  echo "module_versionCode=$(grep '^versionCode=' "$MODPATH/module.prop" 2>/dev/null | cut -d= -f2)"
  echo "at=$(date '+%s' 2>/dev/null)"
} > "$DATA/.rules_sync.state.$$" && mv -f "$DATA/.rules_sync.state.$$" "$DATA/rules_sync.state"
ilog "- 已标记：开机后重新同步云端规则（dirty=1）"
# r69: 云端下载推迟到装完守护启动之后再后台拉（见脚本尾）。
# 旧版在这里就 spawn update-rules-bg，它与后面的 force-stop/
# start 并发：更新成功触发的 restart 能把刚停掉的旧守护拉回、
# 与 start 抢 pidfile。dirty=1 已标记，推迟几十秒无影响。
if [ "$_STAGING" = "1" ]; then
  ilog "- staging 安装：名单重启后由 service 同步（dirty=1 已标记）"
elif [ -f "$DATA/.cloud_cleared" ]; then
  # r61: 用户清过云端名单，升级不自动拉回（手动更新才恢复）
  ilog "- 已清云端名单（.cloud_cleared）：不自动下载，手动更新恢复"
fi

# v1.2.12: 安装时检测 BoxProxy 核心是否在运行, 结果写运行状态 boxproxy.state
# (不是用户配置; 守护进程每次启动还会复查, 开/关 BoxProxy 自动跟随)。
# 只装着不算数, 信号有两路, 任一路命中就算在跑:
#  1) 模块版: Box 自己写的 PID 文件 /data/adb/box/run/box.pid (核心启动时
#     写、停止时删); 再验一把 PID 是不是活着、跑的是不是 /data/adb/box/bin
#     下的核心进程, 防陈旧 PID 文件。
#  2) 软件版: 没有 PID 文件和模块目录, 只认进程--扫 /proc, 有进程的命令
#     行里带 com.boxproxy.box/files/box/ (核心 mihomo 的 -d/-f 参数) 才
#     算在跑; 光 App 进程在 (界面开着、代理没开) 不算数。
# 豁免按需启用: Box 没在跑就不下发它的 mark/应用 uid 豁免规则。
BP_PID_FILE=/data/adb/box/run/box.pid
BP_STATE=absent
if [ -f "$BP_PID_FILE" ]; then
  BP_PID=$(tr -d ' \t\r\n' < "$BP_PID_FILE" 2>/dev/null)
  # fix54r2: BP_PID 先验纯数字再拼 /proc 路径（pid 文件内容不可信，
  # 含 ../ 之类时旧版会去读别的路径）。
  case "$BP_PID" in ''|*[!0-9]*) BP_PID="" ;; esac
  if [ -n "$BP_PID" ] && [ -d "/proc/$BP_PID" ]; then
    BP_CMD=$(tr '\0' ' ' < "/proc/$BP_PID/cmdline" 2>/dev/null)
    case "$BP_CMD" in
      /data/adb/box/bin/*) BP_STATE=present ;;
      "") BP_STATE=present ;; # cmdline 读不到但进程活着, 认作在跑
    esac
  fi
fi
if [ "$BP_STATE" = "absent" ]; then
  # r69: /proc 全扫有界 5 秒（个别进程 cmdline 读阻塞不拖安装）
  if nora_bounded_log 5 /dev/null sh -c "grep -q 'com.boxproxy.box/files/box/' /proc/[0-9]*/cmdline 2>/dev/null"; then
    BP_STATE=present
  fi
fi
if [ "$BP_STATE" = "present" ]; then BP_EXEMPT=on; else BP_EXEMPT=off; fi
# fix54r2: boxproxy.state 写 DATA（随机名临时文件 + mv 原子落盘）。
_bp_tmp=$(mktemp "$DATA/.boxproxy.state.XXXXXX" 2>/dev/null) || _bp_tmp="$DATA/.boxproxy.state.$$"
{
  echo "boxproxy=$BP_STATE"
  echo "exemptions=$BP_EXEMPT"
  echo "checked=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
} > "$_bp_tmp" && mv -f "$_bp_tmp" "$DATA/boxproxy.state" 2>/dev/null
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
# r52: root 模式识别落 install 日志 (越狱/LKM/GKI), 越狱模式提示软重启
# r75: 不再音量键询问。已有选择存 $DATA/root_mode.user 沿用,
# 无选择按自动识别 (官方 KSU_RUNTIME_MODE 信号)。
if [ -f "$MODPATH/adblock.sh" ]; then
  rm -f "$DATA/root_mode.state" 2>/dev/null
  _rm_log="${TMPDIR:-/data/local/tmp}/nora_rootmode.$$"
  nora_bounded_log 10 "$_rm_log" env NORA_DATA_DIR="$DATA" sh "$MODPATH/adblock.sh" root-mode
  _rm=$(sed -n 's/^root_mode=//p' "$_rm_log" 2>/dev/null | head -n 1)
  rm -f "$_rm_log" 2>/dev/null
  ilog "- root 模式自动识别: ${_rm:-unknown}"
  _choice=""
  # r69: 已有有效用户选择就不再每次升级都等 10 秒音量键
  # （选择升级保留是 r64 设计；要改选择删 root_mode.user 重装）。
  _prev_choice=""
  [ -f "$DATA/root_mode.user" ] && IFS= read -r _prev_choice < "$DATA/root_mode.user" 2>/dev/null
  case "$_prev_choice" in
    permanent|temporary) ilog "- root 模式沿用上次选择: $_prev_choice（不按键询问）" ;;
    *) _prev_choice="" ;;
  esac
  # r75: 去掉音量键选择。getevent 后台进程是安装期唯一长驻 spawn，
  # vivo 越狱下安装界面停刷写中与之相关；自动识别已用官方信号，
  # 已有选择沿用，无选择按自动识别。
  if [ -n "$_choice" ]; then
    printf '%s\n' "$_choice" > "$DATA/root_mode.user" 2>/dev/null
    rm -f "$DATA/root_mode.state" 2>/dev/null
    _rm_log="${TMPDIR:-/data/local/tmp}/nora_rootmode.$$"
    nora_bounded_log 10 "$_rm_log" env NORA_DATA_DIR="$DATA" sh "$MODPATH/adblock.sh" root-mode
    _rm=$(sed -n 's/^root_mode=//p' "$_rm_log" 2>/dev/null | head -n 1)
    rm -f "$_rm_log" 2>/dev/null
    ui_print "- 已选择：$([ "$_choice" = permanent ] && echo 永久 root || echo 临时 root)"
    ilog "- root 模式用户选择: $_choice -> ${_rm:-unknown}"
  elif [ -n "$_prev_choice" ]; then
    ilog "- root 模式按上次选择: $_prev_choice -> ${_rm:-unknown}"
  else
    ilog "- root 模式未按键, 按自动识别: ${_rm:-unknown}"
  fi
  if [ "$_rm" = "jailbreak" ]; then
    # r76: 越狱走官方 hot install 立即生效，不等软重启；
    # 管理器无需重启按钮，装完直接完成。旧 ksud 不支持时
    # 仍走 staging+软重启老路。
    if [ "${KSU_HAS_HOT_INSTALL:-}" = "true" ]; then
      export MODULE_HOT_INSTALL_REQUEST=true
      export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
      ui_print "- 越狱模式（临时 root）：装完立即生效，不要完整重启（临时 root 会失效）"
    else
      ui_print "- 越狱模式（临时 root）：装完选软重启生效，不要完整重启（临时 root 会失效）"
    fi
  fi
fi
# r70: 安装提示按 root 类型分开——永久 root 只说重启，
# 临时 root（越狱）才说软重启，免得永久 root 被误导去选软重启。
if [ "${_rm:-}" = "jailbreak" ]; then _RESTART_WORD="软重启"; else _RESTART_WORD="重启"; fi
chmod 644 "$DATA/root_manager" 2>/dev/null

WEBUI_PKG=io.github.a13e300.ksuwebui
WEBUI_OK=0
if [ "$ROOT_MGR" = "magisk" ]; then
  _pm_log="${TMPDIR:-/data/local/tmp}/nora_pm.$$"
  nora_bounded_log 10 "$_pm_log" pm list packages
  if grep -qF "$WEBUI_PKG" "$_pm_log" 2>/dev/null; then
    WEBUI_OK=1
  elif [ -f "$MODPATH/webui.apk" ]; then
    # fix54r2: 本包不含 webui.apk，此分支只在将来随包附带时才走；
    # 没带时走下面的如实提示，不假装装过。
    ilog "- Magisk 没有自带面板入口，正在安装随包附带的 KSU WebUI…"
    APK_TMP="${TMPDIR:-/data/local/tmp}/webui.$$.apk"
    cp "$MODPATH/webui.apk" "$APK_TMP" 2>/dev/null
    nora_bounded_log 90 /dev/null pm install "$APK_TMP" || ilog "- KSU WebUI 安装失败/超时，请手动安装：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
    rm -f "$APK_TMP"
    nora_bounded_log 10 "$_pm_log" pm list packages
    if grep -qF "$WEBUI_PKG" "$_pm_log" 2>/dev/null; then
      WEBUI_OK=1
    fi
  fi
  if [ "$WEBUI_OK" = "1" ]; then
    ilog "- 面板可用：打开 KSU WebUI，点本模块即可打开面板；或在 Magisk 里点模块的 Action 按钮"
  else
    ilog "- 本包不含 KSU WebUI（webui.apk），Magisk 下没有面板入口；模块本身不受影响"
    ilog "  请手动安装 KSU WebUI 再打开面板：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
  fi
  rm -f "${_pm_log:-}" 2>/dev/null
elif [ "$ROOT_MGR" = "kernelsu" ] || [ "$ROOT_MGR" = "apatch" ]; then
  ilog "- 检测到 $ROOT_MGR：面板在管理器模块页直接打开"
else
  ilog "- 未识别 root 方案：面板请在 KernelSU / APatch 管理器里打开，Magisk 需另装 KSU WebUI"
fi

# fix54r14: 取消安装时能力探测与镜像补二进制（用户令：不支持就不支持，
# 安装日志不再刷屏）。后端降级链保留：运行时静默选可用后端
# （ipset 内置 > nft > iptables 分桶），原因面板诊断可见。

# r63: 双轨互斥——先 temproot 独立轨后改 KSU 装包时，停掉 temproot
# 看护与守护，防两轨抢 NFQUEUE/链；其数据保留在原目录不删。
if [ -d /data/adb/nora_adblock_temproot ] && [ "$MODPATH" != "/data/adb/nora_adblock_temproot" ]; then
  ilog "- 检测到 temproot 独立轨，停止其看护与守护（数据保留）"
  for _tp_lock in /data/adb/nora_adblock_temproot/data/.service.lock/owner; do
    [ -f "$_tp_lock" ] || continue
    _tp_pid=$(cut -d' ' -f1 < "$_tp_lock" 2>/dev/null)
    case "$_tp_pid" in ''|*[!0-9]*) continue ;; esac
    _tp_cmd=$(tr '\0' ' ' < "/proc/$_tp_pid/cmdline" 2>/dev/null)
    case "$_tp_cmd" in *nora_adblock_temproot/service.sh*) kill "$_tp_pid" 2>/dev/null ;; esac
  done
  if [ -f /data/adb/nora_adblock_temproot/adblock.sh ]; then
    # 界限 40 秒盖过 clear_chain_shell 的 25 秒总时限+stop 阶梯：
    # 旧 15 秒会在清链中途整组杀掉 force-stop，temproot 守护
    # 可能残留，与新轨守护互 flush/删链（vivo REJ 117/364）。
    nora_bounded_log 40 /dev/null env NORA_DATA_DIR=/data/adb/nora_adblock_temproot/data NORA_ADBLOCK_DIR=/data/adb/nora_adblock_temproot/data NORA_LIST_DIR=/data/adb/nora_adblock_temproot/data sh /data/adb/nora_adblock_temproot/adblock.sh force-stop
    _tp_rc=$?
    [ "$_tp_rc" != "0" ] && ilog "- temproot 旧守护停止未确认 rc=$_tp_rc（继续安装）"
  fi
fi

# §12：升级时停掉旧守护--刷包只换文件不换进程，旧二进制会继续跑，
# 脚本/面板已是新版（“脚本以为新版、行为是旧版”）。停掉后重启才由新版
# 接管；刷完不重启就没有拦截，下面的提示会写明。
# 1.3.4：force-stop 不再要求 pidfile 存在--pidfile 丢了/指死 pid 时
# 旧进程照样要停（1.3.3 黄条的根因）；二进制已在上面校验过。
if [ "$_STAGING" = "1" ]; then
  # r68: staging 新版待软重启/重启才生效，旧守护保持拦截；
  # 不再同步 force-stop 清链再 ensure 重建（rc=124 + 裸奔窗口）。
  ilog "- staging 安装：旧守护保持拦截，${_RESTART_WORD}时替换"
elif [ -x "$MODPATH/nora-adblockd" ]; then
  ilog "- 停止旧守护（最多等 25 秒）…"
  _fs_log="${TMPDIR:-/data/local/tmp}/nora_fs.$$"
  nora_bounded_log 25 "$_fs_log" sh "$MODPATH/adblock.sh" force-stop
  _fs_rc=$?
  _fs_out=$(head -c 300 "$_fs_log" 2>/dev/null); rm -f "$_fs_log" 2>/dev/null
  if [ "$_fs_rc" = "0" ]; then
    ilog "- 已停止旧守护进程；重启后由新版本接管（未重启前不拦截）"
  else
    ui_print "! 旧守护未能停止（rc=$_fs_rc）：$_fs_out"
    if [ "${_rm:-}" = "jailbreak" ]; then
      ui_print "! 请选软重启（不要完整重启），软重启后 service.sh 会强制替换"
    else
      ui_print "! 请重启手机，开机后 service.sh 会强制替换"
    fi
  fi
fi

# 1.4.2-fix7：装完直接把守护拉起来（不必等重启），失败不中断安装。
# r29: 旧守护停掉后再同步一轮（安装期间旧守护可能又写了旧目录），
# 校验通过删旧目录全部；失败保留旧目录、开机 post-fs-data 重试。
# r30: 不再二次迁移旧数据（旧目录已移除，名单云端下载）
rm -rf "$_SEED" 2>/dev/null
# fix54r2: 只在 ENABLED 精确 =1 时拉（旧版无条件 start，用户关着
# 总开关刷个包就被重新打开）；判定读 $DATA/config 末行。
# fix54r2: MODPATH 可能是 modules_update（升级待重启替换的目录）——
# 守护数据/pidfile/状态都在 DATA，不依赖模块目录，所以现在就能起；
# 进程 exe 在 modules_update 下，重启后管理器把目录换到 modules/，
# service.sh 会用新路径重新拉起，不受影响。
_started_ok=0
if [ "$_STAGING" = "1" ]; then
  ilog "- staging 安装：新版待${_RESTART_WORD}生效（不在 modules_update 起进程）"
  # r63: staging 期清维护标志并恢复旧版守护拦截（旧 modules 代码+数据），
  # 不让用户在等软重启期间裸奔；新版仍待软重启换入，面板横幅会提示。
  rm -f "$DATA/.maintain-stop" /data/adb/modules/nora_adblock/data/.maintain-stop 2>/dev/null
  if [ -f /data/adb/modules/nora_adblock/adblock.sh ] && nora_enabled; then
    # r74: staging 安装期绝不拉任何后台/长驻进程。旧版 ensure/
    # panel-data 在安装期 spawn（哪怕经 --detach），vivo 越狱下
    # 其子进程链仍占安装器管道，Done 后界面停「刷写中」。
    # 旧守护本就在跑保持拦截；没在跑等软重启 service 拉起。
    # r69: 有界确认旧守护真在跑（旧版 spawn 完就报已恢复，
    # ensure 挂住/失败时用户等软重启期间一直裸奔还不知道）。
    _sw=0
    while [ "$_sw" -lt 40 ]; do
      _old_pid=""
      [ -f /data/adb/modules/nora_adblock/data/daemon.pid ] && read -r _old_pid _old_d < /data/adb/modules/nora_adblock/data/daemon.pid 2>/dev/null
      case "$_old_pid" in ''|*[!0-9]*) _old_pid="" ;; esac
      if [ -n "$_old_pid" ] && kill -0 "$_old_pid" 2>/dev/null; then
        _old_cmd=""; IFS= read -r _old_cmd < "/proc/$_old_pid/cmdline" 2>/dev/null
        case "$_old_cmd" in *nora-adblockd*) _started_ok=1; break ;; esac
      fi
      sleep 0.2; _sw=$((_sw + 1))
    done
    if [ "$_started_ok" = "1" ]; then
      ilog "- staging 期旧版守护拦截中 (pid=$_old_pid)，新版待${_RESTART_WORD}生效"
    else
      if [ "${_rm:-}" = "jailbreak" ]; then
        ui_print "! 旧版守护未确认运行：等软重启期间可能不拦截，请尽快软重启让新版生效"
      else
        ui_print "! 旧版守护未确认运行：重启前可能不拦截，请尽快重启让新版生效"
      fi
      ilog "- staging 期旧版守护未确认运行（软重启后 service 拉起）"
    fi
  elif nora_enabled; then
    ilog "- staging 首次安装：无旧版守护，${_RESTART_WORD}后新版生效"
  else
    ilog "- 总开关为关（ENABLED!=1）：不恢复旧守护"
  fi
elif [ -x "$MODPATH/nora-adblockd" ]; then
  # r69: 清安装期维护标志再启动（start_daemon 也会清，双保险；
  # ENABLED 关时也要清，免得看护被压 180 秒）。
  rm -f "$DATA/.maintain-stop" /data/adb/modules/nora_adblock/data/.maintain-stop 2>/dev/null
  if nora_enabled; then
    nora_detach sh "$MODPATH/adblock.sh" start
    # fix54r10: force-stop 已把 IP 层拆掉（apply 写 off 墓碑），
    # 装完后台 ensure 从现有清单重灌并复查：仍 off 再补一轮，
    # 与 service tick 并发由 sync 单飞锁串行，不打架。
    nora_detach sh -c 'sleep 3; sh "$1" iprev-ensure >/dev/null 2>&1; sleep 10; grep -q "^state_class=off" "$2/ipblk.apply" 2>/dev/null && sh "$1" iprev-ensure >/dev/null 2>&1' _ "$MODPATH/adblock.sh" "$DATA"
    # r69: 有界真验证。旧版等 pidfile 2 秒后同步跑 status，
    # status rc 恒 0 就报已启动（running=0 也报成功），且
    # status 本身能挂住安装界面。现在轮询 pidfile 判活最多
    # 15 秒，活了才算启动；没活明确报错+下一步。
    _sw=0
    while [ "$_sw" -lt 75 ]; do
      _new_pid=""
      [ -f "$DATA/daemon.pid" ] && read -r _new_pid _new_d < "$DATA/daemon.pid" 2>/dev/null
      case "$_new_pid" in ''|*[!0-9]*) _new_pid="" ;; esac
      if [ -n "$_new_pid" ] && kill -0 "$_new_pid" 2>/dev/null; then
        _new_cmd=""; IFS= read -r _new_cmd < "/proc/$_new_pid/cmdline" 2>/dev/null
        case "$_new_cmd" in *nora-adblockd*) _started_ok=1; break ;; esac
      fi
      sleep 0.2; _sw=$((_sw + 1))
    done
    if [ "$_started_ok" = "1" ]; then
      ilog "- 守护进程已启动 (pid=$_new_pid)"
    else
      ilog "- 守护 15 秒内未确认启动（看护后台重试中）"
      if [ "${_rm:-}" = "jailbreak" ]; then
        ui_print "! 守护未起来：选软重启（不要完整重启），或执行 sh $MODPATH/adblock.sh start；原因看 $DATA/daemon.log 末尾"
      else
        ui_print "! 守护未起来：重启手机，或执行 sh $MODPATH/adblock.sh start；原因看 $DATA/daemon.log 末尾"
      fi
    fi
  else
    ilog "- 总开关为关（ENABLED!=1）：不启动守护，重启后也不会自动拉起"
  fi
fi

chmod 644 "$DATA/config" "$MODPATH/data/blocklist.txt" "$MODPATH/data/whitelist.txt" "$MODPATH/data/block_wildcard.txt" "$MODPATH/data/allow_wildcard.txt" "$DATA/safety_whitelist.txt" "$DATA/rule_sources.txt" "$DATA/user_blocklist.txt" "$DATA/user_whitelist.txt" "$DATA/doh_hosts.txt" "$DATA/doh_nets.txt" 2>/dev/null

# r58: 不再写自愈备份/恢复脚本。只清重装时残留的 remove/disable 标记。
rm -f "$MODPATH/remove" "$MODPATH/disable" \
  /data/adb/modules/nora_adblock/remove /data/adb/modules/nora_adblock/disable \
  /data/adb/modules_update/nora_adblock/remove /data/adb/modules_update/nora_adblock/disable 2>/dev/null
rm -rf /data/adb/.nora_adblock_restore 2>/dev/null
rm -f /data/adb/post-fs-data.d/nora-adblock-restore.sh 2>/dev/null

# r69: 装完后台预热面板缓存（安装清了旧缓存，首开面板不等
# 同步重算）+ 推迟的云端名单下载（守护已启动/ staging 已确认
# 后才拉，不与 force-stop/start 并发）。全部 detach 不占管道。
if [ "$_STAGING" = "1" ]; then
  : # r74: staging 不预热面板（不 spawn 后台进程占安装管道）
else
  nora_detach sh "$MODPATH/adblock.sh" panel-data core
  nora_detach sh "$MODPATH/adblock.sh" panel-data tools
  if [ ! -f "$DATA/.cloud_cleared" ]; then
    nora_detach sh "$MODPATH/adblock.sh" update-rules-bg
    ilog "- 云端名单后台下载中（不卡安装，成功才替换旧名单，失败旧名单继续生效）"
  fi
fi
if [ "${_rm:-}" = "jailbreak" ]; then
  if [ "$_STAGING" = "1" ] && [ "${MODULE_HOT_INSTALL_REQUEST:-}" = "true" ]; then
    ui_print "- 安装完成：新版立即生效（不要完整重启，临时 root 会失效）"
  elif [ "$_STAGING" = "1" ]; then
    ui_print "- 安装完成：新版待软重启生效，请选软重启（不要完整重启，临时 root 会失效）"
  elif [ "$_started_ok" = "1" ]; then
    ui_print "- 安装完成，守护已启动（越狱模式：完整重启后需重跑临时 root 再软重启）"
  else
    ui_print "- 安装完成，但守护未确认启动（见上；越狱模式完整重启后需重跑临时 root 再软重启）"
  fi
elif [ "$_STAGING" = "1" ]; then
  ui_print "- 安装完成，重启后生效"
elif [ "$_started_ok" = "1" ]; then
  ui_print "- 安装完成，守护已启动"
elif nora_enabled; then
  ui_print "- 安装完成，但守护未确认启动（见上，看护后台重试中）"
else
  ui_print "- 安装完成（总开关关着，守护未启动）"
fi
ilog "- 首次安装需联网拉一次规则：开机后自动更新，或进 WebUI「云端规则」点立即更新；拉取前不拦截"
if [ "$BP_STATE" = "present" ]; then
  ilog "- BoxProxy 正在运行：代理核心(uid 0)/应用 uid/代理 mark 豁免已启用"
else
  ilog "- BoxProxy 未运行：代理豁免未启用（开 Box 后自动生效，无需重刷）"
fi


# r79: 恢复安装器 shell stdin，libsu 完成标记靠它读。
exec <&9 9<&-
