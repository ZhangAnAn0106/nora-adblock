# 1.4.2-fix54r15

- IP 层开机闭环：ensure 灌装前写 applying、灌完核对 applied、失败写 error 带原因并记 ipblk.log，不再停 off 装死；后台 iprev-ensure 结果记 daemon.log。
- tick 锁锁主已死立刻回收（旧逻辑等满 180 秒，开机 tick 被杀后几分钟没人灌装）。
- 面板 core 缓存改落盘时间戳判龄（toybox stat -c 不可靠导致缓存永不命中）。
- adblock.sh cap 残留清零（r14 已删能力矩阵分组，全文 grep/dash -n 核对）。
