# 1.3.8 更新日志

> 实测（本沙箱，2026-12-07）：`go vet` 过；`go test ./...` 116 通过 / 0 失败 / 0 跳过；`go test -race` 全绿；`-tags nocloud` 下 TestNoCloudRemnants 仍按预期失败（守卫在）；arm64 重编（2,490,520 B），amd64 `--version` 输出 1.3.8；全部脚本 `sh -n` 过；面板脚本 `node --check` 过。**说明**：修复包作者已验 Chromium/CDP（四宽度×明暗）与 Go（115 通过 / 1 跳过——作者沙箱缺规则库文件的环境性跳过，不是失败）；本轮在本沙箱复核并补跑，上面是本轮实测数（本沙箱 116/0/0）。面板布局本沙箱无 Chromium 未跑浏览器像素对比，见下方“布局验证”；NFQUEUE/853/connmark 与 WebView 真机项仍列在真机验收里，未冒充实测。

## QUIC 弹层修复（根因：层叠上下文，不是 overflow 裁切）

QUIC 菜单被后一张卡片盖住下半段，是 `.card{isolation:isolate}` 把 `z-index:30` 的菜单锁在当前卡片内；后绘制的“最近拦截”卡片是兄弟层叠上下文，直接盖住菜单。叠加菜单原背景 `--lg-pop` 半透明 + `backdrop-filter`，下层文字透出，看着像选中项在下面重复了一次。

- 修法：body 级 fixed portal——打开时把 `#quicMenu` 移到 `document.body`，按触发元素 `getBoundingClientRect()` 定位；底部不足向上翻转，最大高度动态计算并内部滚动；弹层改实底 `var(--card)`，`backdrop-filter:none`。
- 层级：菜单 110 < 确认框 120 < toast 130，高于 dock 98 与卡片，低于模态。
- 交互补齐：外部点击、页面滚动、Esc、Android 返回键（`history.pushState({quicMenu:true})` 哨兵，带 try/catch 降级）、resize/横竖屏/visualViewport 变化、`aria-expanded` 同步、选中高亮同步。
- 状态刷新误关已修：`syncQuicSelect()` 打开时不再无条件 `menu.hidden=true` / `aria-expanded=false`，只更新选中态；控件被禁用时才关菜单。
- 其他浮层统一实底：`.overlay-card` 改 `var(--card)`、去 blur；`#toast` 仍为 0.92 实底。

## 两项安全修复

- 名单分块命令注入：`list-chunk` 原先只用单引号包 base64 块，未转义；改成 `shq(part)`（`'` → `'\''`，与 allow/temp-allow/appeal 共用同一转义）；shell 端仍用字符集 `A-Za-z0-9+/=` 二次限制。
- 同名 kind 名单上传竞态：`list-begin` 改目录锁 `$UP/$kind.lock`（原子 `mkdir` 抢锁），`list-chunk`/`list-commit` 必须有锁；`list-commit` 用 trap 释放。锁带时间戳，10 分钟后或 `ts` 缺失时可接管，避免崩溃后永久锁死。WebUI 另加 `saveBusy[kind]` 与保存按钮禁用，阻止同一页双击并发。
- 沙箱实测（临时 DATA 目录）：正常一次上传成功、commit 后锁释放；同一 kind 并发第二次 `list-begin` 失败 `list busy`；无会话的 `list-chunk`/`list-commit` 失败 `no upload session`；锁 ts 超过 600 秒或缺失时下一次 begin 能接管，新鲜锁不被接管。

## 核对（只换面板 + 脚本，Go/接口未动）

- 交付文件 SHA 与修复包一致：index.html `e4886b8d…`（126,679 B，2136 行）、adblock.sh `0b38891a…`（93,509 B，1990 行）。
- index.html 改动只在修复范围（QUIC 菜单 CSS/HTML/定位/portal/sync JS、名单 shq、toast/overlay z-index）；adblock.sh 改动只在名单上传锁（约 1048-1088）；其余文件无变化。
- 原 DOM id 90/90 无缺失无新增；`api()` 命令集合新旧完全一致；无外部 http/https 资源；`btnHeadForce` 引用 0；dock CSS 逐行一致，未动。
- 1.3.6 液态玻璃面板原样保留；1.3.5 六项修复全部在（安装前 chmod、ELF 校验、temp_allow 同秒重读、root 硬豁免、check_cloud 空 error、rules_ok 缺 iptables）。

## 布局验证（本沙箱静态 + 算术，未跑浏览器）

本沙箱无 Chromium，未做像素对比；改用静态检查 + 宽度算术验算：QUIC 菜单宽 = min(max(220, trigger 宽), 视口宽-16)，left 钳制在 8px 边距内——320/360/393/412 下菜单宽分别为 264/304/333/352px，左右边距内全部放得下；长列表最大高度由 JS 动态计算（最低 96px），内部滚动、`overscroll-behavior:contain`；菜单按钮 min-height 42px、文案可换行。作者 Chromium/CDP 实测：四宽度×明暗菜单三选项完整可点、背景实底、backdrop-filter none、无根横向溢出；底部翻转与 11 项长列表内部滚动已验证。

## 版本

- 1.3.8 / versionCode 43；module.prop、daemonVersion、本地 update.json 三处对齐（zipUrl 指向 nora-adblock-1.3.8.zip）。
- Go 只改了版本号字符串，仍重编 arm64 二进制。
