# 1.4.2-fix54r12 安装时能力探测 + 缺件镜像补齐

用户需求：安装模块时检测内核支持哪种、缺什么拉镜像补上。

- 新增 capability.sh，customize 安装阶段运行（不依赖重启，
  失败不中断安装）：探测内核版本、CONFIG_BPF_SYSCALL /
  CONFIG_CGROUP_BPF（/proc/config.gz）、/sys/fs/bpf、eBPF 两钩子
  （守护 --ebpf-probe 真加载真挂）、ipset/nft（真建临时集合/表
  试内核）、iptables 建链、connmark/iprange/u32/hashlimit/
  NFQUEUE 模块（真挂临时规则试）。结果写 $DATA/capability.env，
  安装日志一行人话结论：将用哪个后端、缺什么。
- 缺命令补齐：ipset/nft 缺失时按 data/tools-manifest.txt 从
  规则镜像同域拉静态二进制（jsDelivr cdn/quantil/fastly + raw，
  路径约定 tools/<file>，arm64/amd64 分开）。只 https、sha256
  强校验、8MB 上限、ELF 架构校验，不符丢弃换下一镜像；装到
  $DATA/bin，adblock/ipblk 运行时 PATH 优先补齐版。补完仍真试
  内核，内核不支持（无 ip_set/nf_tables）照样降级。
- 缺内核模块补不了：日志与 capability.env 如实写明原因，
  自动按 eBPF > ipset > nft > iptables 分桶选可用后端，
  无后端档位2降级守护 QUIC 解析兜底，不假装补齐。
- 面板诊断页新增「内核能力矩阵（安装时探测）」分组，
  展示后端选择原因与缺件/补齐状态（iprev-diag 带 cap_* 键）。
- 待仓库配合：静态 ipset/nft 二进制本体尚未托管到
  nora-adblock 仓库 tools/ 目录，manifest 里 sha256=PENDING，
  当前缺命令时跳过拉取、如实日志并降级；托管后填回真实
  sha256 与大小即可启用，无需改代码。拉取域名已在 safety
  白名单（jsdelivr/raw），不会被自家规则拦。
- 验证（沙箱假环境）：无 ipset → 镜像拉取 sha256 通过装上 →
  探测 ok 选 ipset 后端；sha 不符四镜像全丢弃降级；PENDING
  跳过拉取降级 iptables；bash/dash -n、JS node --check 过。
