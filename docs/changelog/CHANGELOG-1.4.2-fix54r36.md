# 1.4.2-fix54r36

## 抖音商城搜索修复
- 真机最近拦截实证：ecom5-normal-lq/xh.ecombdapi.com、stark-gate/verify-hj.zijieapi.com、scc/pitaya.bytedance.com、frontier.snssdk.com 被拦，商城搜索不出来。
- 根因之一：云端黑名单含 `*ecombdapi*` 子串通配，整族误杀商城接口；ecom-guard 旧逻辑只剔基础域子域，子串通配归一化后不命中、漏网。
- safety 名单新增精准形态（不整域放行）：`ecom*-normal-*.ecombdapi.com`、`ecom*-normal.ecombdapi.com`、`ec*-core-*.ecombdapi.com`、`growth*-normal-*.ecombdapi.com`、`stark-gate.zijieapi.com`、`verify-*.zijieapi.com`、`scc.bytedance.com`、`pitaya.bytedance.com`、`*-pitaya.bytetos.com`、`frontier.snssdk.com`。customize 升级合并 safety，老用户自动拿到新增行。
- ecom-guard 同步：含基础域的子串通配（如 `*ecombdapi*`）剔除；放行表补实证主机。`ads*-normal-*.zijieapi.com`、`ad.douyin.com`、`mix.ecombdapi.com` 等广告主机不在放行列、继续拦。
- 云端黑名单对应条评估见本地报告（未推，等点头）：建议删 `*ecombdapi*`、scc/pitaya/frontier/stark/verify 精确条，保留 ads* 条。

## 验证
- daemon 新增 r36 safety 全路径测试（真实 safety 文件 + `*ecombdapi*` 通配在场，商城域 Blocked/BlockedDoH 双路径放行、广告域仍拦）；go vet/test 全过。
- ecom-guard 模拟：`*ecombdapi*` 被剔、`*ads*` 保留、ads 精确条保留。
- 全部 .sh bash/dash -n、面板 JS node --check。
