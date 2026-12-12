# 1.4.2-fix54r45

- DNS 洪水根因：ipblock 建表器以 root 向 upstream 查约 14.8 万个黑名单域名，DNS 全量捕获（DNS_CAPTURE_ROOT）把 53 队列排在 uid 豁免之前，自家查询全被守护判定并 NXDOMAIN（真机 layer_dns_judged=639105、blocked=636633，IP 清单被饿到 34 条）。1053/loopback 豁免没生效是因为建表器包是普通 root UDP、源端口随机、目的上游 53，不带任何豁免特征。
- 修复：建表器 UDP/TCP DNS socket 打 SO_MARK 自家标记 0x4E520020（SelfMark）；守护 mangle 链 mark 豁免改为无条件（SelfMark + Box proxy marks，不再受 Box 探测抖动门控），排在 DNS 队列前 RETURN；守护判定层 isMarkExempt 同步无条件。SO_MARK 失败不杀查询（root 下应成功）。
- 预期：DNS 判定量回千级/天，IP 清单恢复千级解析，拦截率回真实水平。
- versionCode 98，updateJson ?v=98，BUILD fix54r45，version 保持 1.4.2-fix54。
