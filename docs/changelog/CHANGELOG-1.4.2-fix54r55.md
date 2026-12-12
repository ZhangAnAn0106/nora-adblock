# 1.4.2-fix54r55

拦截名单显示应用名而非包名。不推 GitHub。

- 守护新增纯子命令 `app-label <apk路径>`：解析二进制 AndroidManifest.xml 的 application android:label，资源引用时解析 resources.arsc（中文配置优先、其次默认），不依赖 aapt/dumpsys（dumpsys 只给 labelRes id）。双架构重编，version 保持 1.4.2-fix54。
- 脚本：sec_recent 自动读取应用列表（packages.list uid→包名、cmd package list packages -f 包名→APK 路径），缺应用名时同步解析（最多 8 个包、单包 3 秒超时）并缓存到 data/app_labels.tsv（负缓存 1 天、正缓存 7 天重解析覆盖应用更新改名）；输出改 tab 分隔「域名 次数 时间 uid 包名 应用名」。
- 面板：最近拦截优先显示 APK 真实应用名，未知回退常用中文名/包名；uid 缺失（旧记录）时按域名特征推断软件并标注「（推断）」（如 heytapmobi→OPPO系统、ecombdapi→抖音/字节、kuaishou→快手）。
- versionCode 108，updateJson ?v=108，BUILD fix54r55。
