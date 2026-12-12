# 1.4.2-fix54r53

修旧守护停不掉（真机安装 chain still hooked ip6tables mangle/filter NORA_ADBLOCK/REJ、daemon did not stop）。不推 GitHub。

- 根因：升级刷包 customize 在 modules_update 下跑 force-stop，维护标志只写新 DATA，旧 service 看护读旧 modules/.../data 的标志不到，每 5 秒把守护/链拉回来与清链竞争；旧守护 exe 在 modules/、新脚本 BIN 在 modules_update/，daemon_pid_owned 只认 $BIN 把旧守护看成不存在，TERM/KILL 阶梯打不到它；clear_chain_shell 每轮对 16+ 链名 × 2 bin × 3 表盲打约 200 次 iptables，xtables 锁竞争下吃满 customize 15 秒预算。
- 维护标志双写 modules 与 modules_update 两份 data，清除双清。
- daemon_pid_owned 与 daemon_pids /proc 扫描认两处 exe 路径。
- clear_chain_shell 只 flush/删内核实际存在的自家链（按残留清单逐 bin/table）；跳转行号删除兜底改任意列匹配链名。
- stop_daemon 清链后仍有残留再杀守护再清，最多三轮；customize force-stop 等待 15→25 秒。
- versionCode 106，updateJson ?v=106，BUILD fix54r53，version 保持 1.4.2-fix54。
