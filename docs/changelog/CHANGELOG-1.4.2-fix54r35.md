# 1.4.2-fix54r35

## 面板空状态
- 无拦截记录只显示「暂无拦截记录」，不挂「立即更新规则」按钮和误杀提示；规则真为空（云端 0 条）才显示更新按钮。

## IP 解析速度与清单为空根因
- 根因：neg_seed 在解析前把所有未见域名种成负缓存，refresh 全部命中跳过（queried=0）。云端扩源 +2.2 万新域名、缓存被清后全军覆没，清单为空、内核生效 4 条、note=no_cache。
- neg_seed 移到解析完成后，只给刚跑完的真轮次（queried>0、非 budget_exhausted、缓存有正条目）收尾。
- 清单为空或 note=no_cache 立即到期并后台拉起解析（worker 锁防双起），不等 2 小时间隔，面板/tick 不卡。
- A/AAAA 并行查询（旧串行 2 RTT、超时域名 4s），语义不变。
- 解析并发下限 64、种子 96（存量 config=32 自动抬），上限 128。

## 逐层拦截速度与准确度审计
- 沙箱基准（amd64）：DNS 名单判定 459ns/op（14.8 万规则）、DNS 解析 230ns、SNI 解析 92ns、QUIC Initial 解密+SNI 8.0µs（每流一次，flow 缓存后内核 connmark/集合判定）；IP 层 ipset hash:net 内核查表。
- Blocked() 归一化一次（旧 8 张表各归一一次）。
- 首页分层行新增判定均时 DNS/SNI/QUIC µs（守护实测落 blocked_stats layer_*_us_total，跨重启保留）。
- 准确度：DNS 拦截 0（judged 92）为午夜小样本、判定在跑，无代码漏判证据；QUIC 0 为窗口内无 UDP443 新流进队列（r34 队列已移到 Box mark 豁免前、解析失败也计 judged），均时/判定数上首页后可直接看哪层没流量。
- 误杀护栏不变：safety/白名单优先、裸整域保护、ECH 兜底名单复核。

## 验证
- daemon go vet/test 全过、race（R35/R33/TaskA/快手/safety）过；ipblock vet/test/race 过（A/AAAA 并行新测试）。
- 全部 .sh bash/dash -n、面板 JS node --check。
