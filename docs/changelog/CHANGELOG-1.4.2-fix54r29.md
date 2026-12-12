# 1.4.2-fix54r29

修云端更新卡 cat（真机 route=direct 后 sh 子进程 cat 长时间挂起、
整轮 180s 封顶没杀掉、名单未更新）：

- 根因：_upd_expired 从未被调用，180s 只是下载预算检查；子进程
  挂住时主 shell 在 wait 里 sigsuspend，检查永远跑不到。
- 整轮看门狗：后台盯 deadline，到点按 /proc ppid 链杀主进程全部
  后代（排除看门狗自己）再杀主进程，TERM 后 2s 不退补 KILL；
  写 daemon.log + cloud_progress fail，旧名单保留，锁由 trap 释放。
- adblock.sh 全部 62 处 cat 加 </dev/null，文件缺失/变量为空时
  不再读 stdin 挂起；_filter_wild 文件缺失直接返回 0。
- INT/TERM trap 改清理后退出，不再只解锁继续跑。

验证：模拟 cat 挂起看门狗到点杀净无残留、文件缺失 cat 不挂、
bash/dash -n 全过、JS node --check 过。
真机待验：立即更新 3 分钟内出结果、名单更新到新版。

补充（用户令）：全部数据存模块目录。
- config/日志/状态/名单统一 /data/adb/modules/nora_adblock/data/，
  守护默认目录同步改、双架构重编；脚本/面板路径全统一。
- 安装时旧 /data/adb/nora_adblock 全部递归迁入模块 data/
  （目标已有不覆盖、复制校验大小+cksum），校验通过删旧目录全部；
  force-stop 后再同步一轮，失败保留旧目录开机重试。
- 卸载随模块删，旧目录残留一并删。
验证：迁移模拟（嵌套目录/目标保留/旧目录删除）、go vet/test、
bash/dash -n、JS check 全过。
