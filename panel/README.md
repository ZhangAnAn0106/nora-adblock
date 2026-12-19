# nora-adblockd 面板（Rust）
纯 Rust wasm32 零依赖，Miuix/HyperOS 风格，布局：首页/拦截/规则/设置。
JS 只做 ksu 桥（exec 串行队列/事件/localStorage/选图）。
构建：python3 build.py（生成 webroot/index.html 离线单文件，wasm base64 内嵌）
旧 React 面板留档：../nora-adblock-panel-archive/index-r147-react.html，源码 ../nora-adblock-panel-react/
r149：主题设置多样化（浅/深/纯黑预览卡、跟随系统、Monet、6 主题色、模糊、界面缩放、列表条数、导航角标/标签）；底栏默认/悬浮/液态玻璃可选，液态玻璃透镜位置与拉伸由 Rust 算、JS 只转发 pointer 比例。
r151：tab 栏改 Jetpack Compose LiquidBottomTabs 复刻（非 Rust，liquid-tab.css/js 注入 r148 面板，wasm 不变）：胶囊玻璃 vibrancy+blur8+lens24、透镜 SDF 折射、弹簧拖动/速度拉伸/按压升起/停留切页。其余全 Rust。注意 lib.rs 仍是 r149 源码，build.py 会再生 r149 面板；r151 包是 r148 html + tab 注入。
r152：卡片不透明度滑杆（card-opacity.css/js 注入，设置页背景滑杆后，10–100%，localStorage nora_card_opacity，.card/seg 选中底色 color-mix 透明）；应用列表 Rust 修应用名（ABX 路径缓存回退、种子名、同步解析 64/800ms）、系统 uid AID 命名不再未知应用。
防倒退（2026-12-17）：已交付面板基线存 index-r154-baseline.html（r152 基线 + bg-blur 注入，与工作树 webroot/index.html 逐字节一致，SHA fd5c6207…）；assemble_baseline.py --check 校验、无参数还原到工作树。build.py 已加护栏，无 --allow-r149-rebuild 直接拒绝，防止误跑把 r149 主題面板再生回來、丢掉液態 tab 與卡片透明度。改面板 Rust 前先把 lib.rs 回退到 r148 並把两处注入并入源码，再撤护栏。
r154：背景模糊修复。根因不在 Rust：r148 wasm 一直有发 --bg-blur（.app 内联 + 滑杆 V 帧，%/5 px）、保存走 localStorage nora_bg_blur + config PANEL_BG_BLUR（Node 直驱 wasm 实证），只是 CSS 从没消费该变量。补 bg-blur.css 注入（.bg-layer{filter:blur(var(--bg-blur,0px))}，inset:-40px 防露边），index.template.html 同步补 filter 供将来重建；基线改名 index-r154-baseline.html（321838B，SHA fd5c6207…），assemble_baseline.py 已更新。未回退 lib.rs：逻辑本就在 Rust，缺的只是 CSS 消费端，回退重写风险远大于收益。
