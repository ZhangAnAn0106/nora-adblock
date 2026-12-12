# 1.4.2-fix54r31

修云端更新仍卡 cat（真机 pid20843 子进程 cat R 状态、名单种子 4 行未下载）。

- 根因：测速探针聚合 `cat "$tmpdir"/probe_*.txt > "$tmpdir/probe_ms.txt"`，
  glob 包含输出文件 probe_ms.txt 本身。GNU cat 会报 input file is
  output file 自我保护，toybox cat 不做同文件检测，读多少写多少
  无限自追加，R 状态烧 CPU，更新永远走不到下载。
- 修：探针结果文件改 probe_r_<线路>.txt 前缀，与汇总文件不重叠；
  汇总 `cat probe_r_*.txt | head -c 65536` 限量走 tmp+mv。
- 更新链路其余 cat 全部限量：parsed/merged/cloud_exact 头 16MB、
  src_status 头 64KB/256KB、guard drop 头 64B、看门狗 /proc stat
  头 4KB；appeals.log 改 tail -n 500。禁止整文件 cat 大日志/大名单。
- 看门狗加固：启动落 daemon.log 一行 watchdog armed（诊断可确认
  是否启动）；子 shell 清继承 trap；杀进程树期间主进程 trap 不反杀
  看门狗，TERM 后补 KILL 不被打断。
- 验证：探针聚合模拟（预置旧 probe_ms）正常出两行；看门狗模拟
  主进程挂无限 cat，3 秒到点杀净进程树、无残留；50MB 大文件
  head -c 限量 0.02 秒；全部 .sh bash/dash -n 过、面板 JS check 过。
- versionCode 84，BUILD fix54r31，version 保持 1.4.2-fix54。
