# 1.4.2-fix54r8 安装停守护修复

- 根因：清链匹配裸跳转 `-A OUTPUT -j 链` 时模式要求两个空格，
  NORA_ADBLOCK / NORA_ADBLOCK_REJ 的裸跳转永远删不掉，链被引用
  删不掉，stop_daemon 验链失败（真机「旧守护未能停止」、
  restart「chain still hooked after cleanup」）。
- 自家链枚举改按内核实况动态扫：静态清单 + `iptables/ip6tables -S`
  （filter/mangle/nat）里全部 `NORA_*` 链，含分桶子链
  （小写 hex 后缀）、双代链、443 guard；clear/chain_gone/off/
  uninstall 共用同一枚举，子链先于入口删、多轮清到干净。
- 维护标志 `.maintain-stop`（带时间戳，180 秒过期）：stop/
  force-stop/restart/customize 停守护期间 service 看护不拉守护、
  不重挂链，ensure/iprev-guard/lists-ensure/iprev-tick 见标志
  直接返回；显式 start 清标志。
- customize 刷包透传 force-stop 具体失败原因（进程没死/残留哪条链），
  restart 的 stop failed 带原始错误，不再只一句未能停止。
- 验证：假 iptables 构造分桶子链+双代+guard+裸跳转全量残留，
  force-stop 后 v4/v6 全清 rc=0，ensure 见维护标志返回 ok maintain；
  bash/dash -n 过。
- 真机待验：刷包显示「已停止旧守护进程」、restart ok。
