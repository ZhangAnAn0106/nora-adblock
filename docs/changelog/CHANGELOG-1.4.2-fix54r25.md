# 1.4.2-fix54r25

## 内置静态 ipset

- 新增 `bin/ipset-arm64` / `bin/ipset-amd64`：官方 ipset 7.24 + libmnl 1.0.5
  静态编译（glibc static，strip 后 arm64 约 0.98MB / amd64 约 1.20MB），
  qemu-aarch64 与本机 `--version` 均为 `ipset v7.24, protocol version: 7`。
- customize 按架构复制为模块目录 `ipset` 并校验 ELF（e_machine/ELF64），
  失败不中断安装、如实提示降级。
- `ipblk.sh` 新增 `ipblk_ipset_bin()` 解析顺序：模块内置 > 系统命令；
  裸 `ipset` 调用统一走内置优先。系统没 ipset 命令的手机也能走
  ipset hash:net 集合后端，与 BoxProxy 的 eBPF 不冲突（不占 tc/cgroup 钩子）。
- 探测不变：真建临时集合 + 真挂 `-m set` 规则试内核；内核不支持
  ipset 或 iptables 是 nf_tables 后端拒 `-m set` 时如实失败，
  自动降级 nft / iptables 分桶，原因面板诊断可见。
- 面板当前后端显示「ipset 集合（hash:net，内置）」。

## 删除 eBPF 与共存实验

- 后端链改为：ipset（内置）> nft > iptables 分桶 > 守护 QUIC 解析兜底。
- 删除 eBPF 探测/灌装/标签/计数路径、Box 共存降级判定、
  面板「eBPF 共存实验」开关、`EBPF_BOX_EXPERIMENT` 配置键与实验日志。
  守护二进制里的 eBPF 代码保留但脚本不再调用（后端缓存永不写 ebpf，
  守护的 backend=ebpf 门控不会触发）。
- 升级清理：customize 删 `ebpf-experiment.log` / `ipblk.ebpf.state`、
  从现有 config 删 `EBPF_BOX_EXPERIMENT` 旧键；关档位/卸载仍调用
  守护 `--ebpf-detach` 并摘旧 mark 规则，清 r24 以前可能挂着的
  tc/cgroup 程序残留，防继续与 BoxProxy 冲突。
- 后端探测缓存格式升 cache_ver=3（去掉 probe_ebpf/why_ebpf/
  experiment/box_running 字段），旧缓存自动作废重探。

## 版本

- version 保持 1.4.2-fix54，versionCode 77 → 78，updateJson ?v=78，
  面板 BUILD fix54r25。未推 GitHub、未发 Release。

## 验证

- ipset 双架构静态链接（file 确认 statically linked）、SHA-256 记录在案、
  qemu-aarch64 `--version` 正常输出。
- 后端选择模拟四场景全过：内置 ipset 可用 → ipset；ipset 建集合被拒
  + nft 可用 → nft；`-m set` 被拒 + nft 失败 → iptables 分桶；
  全失败但 iptables 能建链 → iptables。
- 全部 .sh bash/dash -n 过，面板 JS node --check 过，
  webroot/adblock/data/config 无 eBPF/实验残留引用。

真机待验：刷入重启档位 2，面板当前后端显示 ipset（内置）+ 条数非 0、
BoxProxy eBPF 模式代理正常、快手流畅；若内核拒 ipset/-m set，
面板诊断 probe_ipset 给出具体原因并降级 iptables。
