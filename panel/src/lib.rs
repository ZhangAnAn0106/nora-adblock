// nora-adblockd 面板：纯 Rust（wasm32，零依赖）。
// 布局分类 r148 重做：首页 / 拦截 / 规则 / 设置，Miuix(HyperOS)
// 设计语言（参考 github.com/compose-miuix-ui/miuix：大标题、
// 分组偏好卡、#3482FF 主色、平直无玻璃）。JS 只做桥：ksu.exec
// 串行队列、事件转发、localStorage、文件选图；状态/渲染/命令
// 全部在这里。离线单文件：wasm base64 内嵌 index.html。
// r199: 全部面板注入并回 Rust（卡片透明度/两行按钮/开关乐观/
// 最近分组/自定义源/小时图/自检全行/耗电），只剩液态 tab 按
// Nora 定的例外留 JS/CSS；r149 主题多样化已回滚到 r148 口径。
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

type KV = HashMap<String, String>;
type Sections = HashMap<String, String>;

#[derive(Clone)]
struct Cb { kind: String, a: String, b: String }
impl Cb {
    fn new(kind: &str) -> Self { Cb { kind: kind.into(), a: String::new(), b: String::new() } }
    fn ab(kind: &str, a: &str, b: &str) -> Self { Cb { kind: kind.into(), a: a.into(), b: b.into() } }
}

struct State {
    now: i64, bridge: bool, page: String,
    core: Option<Sections>, tools: Option<Sections>,
    daemon: Option<KV>, selfkv: Option<KV>,
    load_err: String, toast: String, toast_until: i64,
    sr_arm: bool, force_open: bool, daemon_open: bool,
    busy: HashSet<String>, ls: HashMap<String, String>,
    core_at: i64, tools_at: i64, boot_at: i64,
    recent_app: bool, recent_limit: usize,
    app_cat: String, app_query: String, app_limit: usize,
    updating: bool, update_next: i64, update_tries: u32,
    list_tab: String, lists: HashMap<String, String>, lists_dirty: bool,
    anim: bool, slider_op: Option<f64>, slider_bl: Option<f64>,
    self_loading: bool, ip_next: i64, ip_tries: u32, ip_before: String,
    cbs: HashMap<u32, Cb>, next_id: u32, refetched: bool,
    slider_card: Option<f64>,
    recent_expanded: HashSet<String>,
    custom_list: Option<Vec<(String, String)>>, custom_loading: bool,
    custom_msg: String, custom_url: String, custom_kind: String,
}
impl State {
    fn new() -> Self {
        State {
            now: 0, bridge: false, page: "home".into(), core: None, tools: None,
            daemon: None, selfkv: None, load_err: String::new(), toast: String::new(),
            toast_until: 0, sr_arm: false, force_open: false, daemon_open: false,
            busy: HashSet::new(), ls: HashMap::new(), core_at: 0, tools_at: 0, boot_at: 0,
            recent_app: true, recent_limit: 5, app_cat: "user".into(), app_query: String::new(),
            app_limit: 5, updating: false,
            update_next: 0, update_tries: 0,
            list_tab: "white".into(), lists: HashMap::new(), lists_dirty: false,
            anim: true, slider_op: None, slider_bl: None, self_loading: false,
            ip_next: 0, ip_tries: 0, ip_before: String::new(),
            cbs: HashMap::new(), next_id: 1, refetched: false,
            slider_card: None, recent_expanded: HashSet::new(),
            custom_list: None, custom_loading: false,
            custom_msg: String::new(), custom_url: String::new(),
            custom_kind: "block".into(),
        }
    }
    fn st(&self) -> KV { parse_kv(self.core.as_ref().and_then(|c| c.get("status")).map(|s| s.as_str())) }
    fn cloud(&self) -> KV { parse_kv(self.tools.as_ref().and_then(|c| c.get("cloud")).map(|s| s.as_str())) }
    fn tools_ready(&self) -> bool { self.tools.as_ref().map(|t| t.contains_key("cloud")).unwrap_or(false) }
}
static STATE: Mutex<Option<State>> = Mutex::new(None);
fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut g = STATE.lock().unwrap();
    if g.is_none() { *g = Some(State::new()); }
    f(g.as_mut().unwrap())
}

// ---------- actions 协议：[type u8][len u32le][payload] ----------
struct Actions(Vec<u8>);
impl Actions {
    fn new() -> Self { Actions(Vec::new()) }
    fn frame(&mut self, t: u8, payload: &str) {
        self.0.push(t);
        self.0.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        self.0.extend_from_slice(payload.as_bytes());
    }
    fn html(&mut self, s: &State) { let h = render(s); self.frame(b'H', &h); }
    fn toast(&mut self, s: &mut State, msg: &str) {
        s.toast = msg.into(); s.toast_until = s.now + 3200;
        self.frame(b'T', msg);
    }
    fn ls(&mut self, s: &mut State, k: &str, v: &str) {
        s.ls.insert(k.into(), v.into());
        self.frame(b'L', &format!("{k}\t{}", esc(v)));
    }
    fn exec(&mut self, s: &mut State, args: &str, timeout_ms: u32, cb: Cb) {
        let id = s.next_id; s.next_id += 1;
        s.cbs.insert(id, cb);
        let script = "nora-adblockd"; let _ = panel_sh(args);
        self.frame(b'E', &format!("{id}\t{timeout_ms}\t{script}\t{args}"));
    }
}
fn panel_sh(args: &str) -> bool {
    let cmd = args.split_whitespace().next().unwrap_or("");
    matches!(cmd, "panel-data"|"config-set"|"set"|"allow"|"temp-allow"|"list-begin"|"list-chunk"
        |"list-commit"|"update-rules-bg"|"update-rules-state"
        |"iprev-refresh"|"start"|"restart"|"force-restart"|"self-check"|"diag-export"|"config-export"
        |"config-import"|"clear-cloud"|"clear-dns-cache"|"learnai-clear"|"clear-private-dns"|"soft-reboot"
        |"custom-sources-list"|"custom-sources-add"|"custom-sources-del")
}
fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t").replace('\r', "\\r") }
fn unesc(s: &str) -> String {
    let mut out = String::new(); let mut ch = s.chars();
    while let Some(c) = ch.next() {
        if c == '\\' { match ch.next() { Some('n') => out.push('\n'), Some('t') => out.push('\t'),
            Some('r') => out.push('\r'), Some(x) => out.push(x), None => {} } }
        else { out.push(c) }
    }
    out
}
fn shq(s: &str) -> String { format!("'{}'", s.replace('\'', "'\\''")) }
fn b64(s: &str) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes(); let mut out = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18) as usize & 63] as char); out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}
fn he(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
fn num(v: Option<&String>) -> f64 { v.and_then(|s| s.parse::<f64>().ok()).filter(|n| n.is_finite()).unwrap_or(0.0) }
fn fmt_n(n: f64) -> String {
    let v = n as i64; let neg = v < 0; let s = v.abs().to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 { out.push(','); }
        out.push(c);
    }
    if neg { format!("-{out}") } else { out }
}
// 本地时间：JS 传 tz offset 分钟（getTimezoneOffset 取负）
static TZ_MIN: Mutex<i64> = Mutex::new(480);
// 开关乐观状态（原 switch-smooth 注入）：点击先记目标状态，
// core 数据回来前渲染不打回旧位置；过期恢复真状态。
static PENDING_SW: Mutex<Option<HashMap<String, (bool, i64)>>> = Mutex::new(None);
static NOW_MS: Mutex<i64> = Mutex::new(0);
fn pending_set(key: &str, on: bool, hold_ms: i64) {
    let now = *NOW_MS.lock().unwrap();
    let mut g = PENDING_SW.lock().unwrap();
    g.get_or_insert_with(HashMap::new).insert(key.into(), (on, now + hold_ms));
}
fn pending_get(key: &str) -> Option<bool> {
    let now = *NOW_MS.lock().unwrap();
    let mut g = PENDING_SW.lock().unwrap();
    let m = g.as_mut()?;
    match m.get(key) {
        Some(&(on, until)) if now < until => Some(on),
        Some(_) => { m.remove(key); None }
        None => None,
    }
}
fn fmt_time(epoch: Option<&String>) -> String {
    let t = num(epoch) as i64; if t == 0 { return "—".into(); }
    let sec = if t < 1_000_000_000_000 { t } else { t / 1000 };
    let local = sec + *TZ_MIN.lock().unwrap() * 60;
    let days = local.div_euclid(86400); let tod = local.rem_euclid(86400);
    let (y, m, d) = civil(days);
    let _ = y;
    format!("{}/{} {:02}:{:02}", m, d, tod / 3600, (tod % 3600) / 60)
}
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn fmt_uptime(v: Option<&String>) -> String {
    let mut t = num(v) as i64; if t == 0 { return "—".into(); }
    let d = t / 86400; t %= 86400;
    let h = t / 3600; let m = (t % 3600) / 60;
    format!("{}{}{}分", if d > 0 { format!("{d}天 ") } else { String::new() },
        if h > 0 { format!("{h}小时 ") } else { String::new() }, m)
}
fn parse_kv(text: Option<&str>) -> KV {
    let mut kv = KV::new();
    for line in text.unwrap_or("").lines() {
        if let Some(i) = line.find('=') {
            if i > 0 { kv.insert(line[..i].trim().into(), line[i + 1..].trim().into()); }
        }
    }
    kv
}
fn split_sections(out: &str) -> Sections {
    let mut secs = Sections::new();
    let mut cur: Option<String> = None; let mut buf: Vec<&str> = Vec::new();
    for raw in out.lines() {
        let line = raw.trim_end_matches('\r');
        let m = line.strip_prefix("@@sec:").or_else(|| line.strip_prefix("@@item:"));
        if let Some(name) = m {
            if name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') && !name.is_empty() {
                if let Some(c) = cur.take() { secs.insert(c, buf.join("\n")); }
                cur = Some(name.into()); buf = Vec::new(); continue;
            }
        }
        if cur.is_some() { buf.push(line); }
    }
    if let Some(c) = cur { secs.insert(c, buf.join("\n")); }
    secs
}
fn secs_valid(which: &str, secs: &Sections) -> bool {
    if secs.is_empty() { return false; }
    match which {
        "core" => secs.get("status").map(|s| s.contains("running=") || s.contains("enabled=")).unwrap_or(false),
        "daemon" => secs.get("daemon").map(|s| s.contains("running=") || s.contains("pid=") || s.contains("binary_version=")).unwrap_or(false),
        _ => true,
    }
}
fn cmd_ok(errno: i32, stdout: &str) -> bool {
    if errno != 0 { return false; }
    let head: String = stdout.chars().take(200).collect::<String>().to_lowercase();
    !head.lines().any(|l| l.starts_with("error") || l.starts_with("fail"))
}
fn cmd_err(errno: i32, stdout: &str, stderr: &str) -> String {
    let line = stderr.lines().chain(stdout.lines()).find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    if line.is_empty() { format!("errno={errno}") } else { line.into() }
}

// ---------- 取数 ----------
fn load_core(a: &mut Actions, s: &mut State, force: bool) {
    if !s.bridge { return; }
    if !force && s.now - s.core_at < 1500 && s.core.is_some() { return; }
    s.core_at = s.now;
    a.exec(s, "panel-data core", 8000, Cb::new("core"));
}
fn load_tools(a: &mut Actions, s: &mut State, force: bool) {
    if !s.bridge { return; }
    if !force && s.tools_at > 0 && s.now - s.tools_at < 60000 { return; }
    s.tools_at = s.now;
    a.exec(s, "panel-data tools", 12000, Cb::new("tools"));
}
fn set_key(a: &mut Actions, s: &mut State, key: &str, val: &str, msg: &str) {
    a.exec(s, &format!("set {key} {}", shq(val)), 8000, Cb::ab("setkey", key, msg));
}
fn act(a: &mut Actions, s: &mut State, cmd: &str, msg: &str, timeout: u32) {
    s.busy.insert(cmd.into());
    a.exec(s, cmd, timeout, Cb::ab("act", cmd, msg));
}

fn load_custom(a: &mut Actions, s: &mut State) {
    if !s.bridge || s.custom_loading || s.custom_list.is_some() { return; }
    s.custom_loading = true;
    a.exec(s, "custom-sources-list", 15000, Cb::new("customlist"));
}

// ---------- 事件 ----------
fn on_event(s: &mut State, kind: &str, act_name: &str, arg: &str, value: &str) -> Actions {
    let mut a = Actions::new();
    let mut render_it = true;
    match act_name {
        "page" => {
            s.page = arg.into();
            if arg == "rules" { load_tools(&mut a, s, false); load_custom(&mut a, s); }
            if arg == "settings" && s.selfkv.is_none() && !s.self_loading {
                s.self_loading = true;
                a.exec(s, "self-check", 30000, Cb::new("self"));
            }
        }
        "vis" => { if s.bridge && s.now - s.core_at > 5000 { load_core(&mut a, s, false); } }
        "retry-core" => load_core(&mut a, s, true),
        "refresh-core" => load_core(&mut a, s, true),
        "refresh-tools" => load_tools(&mut a, s, true),
        "soft-reboot" => {
            if !s.sr_arm { s.sr_arm = true; a.toast(s, "再点一次确认软重启"); }
            else { s.sr_arm = false; a.exec(s, "soft-reboot", 8000, Cb::new("softreboot")); }
        }
        "toggle" => {
            // arg = KEY 或 KEY|preCmd；value = 0/1
            let mut it = arg.splitn(2, '|');
            let key = it.next().unwrap_or("").to_string();
            let pre = it.next().unwrap_or("").to_string();
            let on = value == "1";
            pending_set(&key, on, if key == "ENABLED" { 20000 } else { 6000 });
            render_it = false; // DOM 已是目标状态，整页重渲染只会打断动画
            if on && !pre.is_empty() {
                a.exec(s, &pre, 15000, Cb::ab("togglepre", &key, if on { "1" } else { "0" }));
            } else {
                set_key(&mut a, s, &key, if on { "1" } else { "0" }, "已保存，约 2 秒生效");
            }
        }
        "anim" => { s.anim = value == "1"; pending_set("anim", s.anim, 6000);
            a.ls(s, "nora_anim", value); render_it = false; }
        "mode" => {
            let cur = s.st().get("ipblk_mode").cloned()
                .or_else(|| s.ls.get("nora_ipblk_mode").cloned()).unwrap_or_else(|| "1".into());
            if arg != cur {
                a.ls(s, "nora_ipblk_mode", arg);
                a.exec(s, &format!("config-set IPBLK_MODE {arg}"), 8000, Cb::new("mode"));
            }
        }
        "start" => act(&mut a, s, "start", "守护已启动", 60000),
        "restart" => act(&mut a, s, "restart", "守护已重启", 60000),
        "force-open" => s.force_open = true,
        "force-cancel" => s.force_open = false,
        "force-confirm" => { s.force_open = false; act(&mut a, s, "force-restart", "守护已强制重启", 90000); }
        "daemon-toggle" => {
            s.daemon_open = !s.daemon_open;
            if s.daemon_open && s.daemon.is_none() {
                a.exec(s, "panel-data daemon", 8000, Cb::new("daemon"));
            }
        }
        "ip-refresh" => {
            let st = s.st();
            s.ip_before = st.get("ipblk_build_last_done").or_else(|| st.get("ipblk_build_last_run")).cloned().unwrap_or_default();
            s.busy.insert("iprev-refresh".into());
            a.exec(s, "iprev-refresh", 30000, Cb::new("iprefresh"));
        }
        "ip-diag" => { s.busy.insert("ipdiag".into()); a.exec(s, "iprev-diag", 60000, Cb::new("ipdiag")); }
        "netcheck" => act(&mut a, s, "netcheck", "现场自检完成", 90000),
        "night-start" => set_key(&mut a, s, "NIGHT_START", value, "已保存"),
        "night-end" => set_key(&mut a, s, "NIGHT_END", value, "已保存"),
        "recent-toggle" => {
            s.recent_app = !s.recent_app;
            a.ls(s, "nora_recent_app", if s.recent_app { "1" } else { "0" });
        }
        "recent-expand" => {
            let n = recent_rows(s).len();
            s.recent_limit = if s.recent_limit > 5 { 5 } else { n };
        }
        "allow" => a.exec(s, &format!("allow {}", shq(arg)), 8000, Cb::ab("allow", "已放行，约 2 秒生效", "")),
        "temp-allow" => a.exec(s, &format!("temp-allow {} 10", shq(arg)), 8000, Cb::ab("allow", "已临时放行 10 分钟", "")),
        "cloud-update" => {
            s.updating = true;
            a.exec(s, "update-rules-bg", 8000, Cb::new("updatestart"));
        }
        "app-cat" => { s.app_cat = arg.into(); s.app_limit = 5; }
        "app-query" => { s.app_query = value.into(); s.app_limit = 5; }
        "app-expand" => {
            let n = apps_shown(s).len();
            s.app_limit = if s.app_limit >= n { 5 } else { (s.app_limit + 30).min(n) };
        }
        "app-rule" => {
            // arg = pkg|uid|v
            let f: Vec<&str> = arg.split('|').collect();
            if f.len() == 3 {
                a.exec(s, &format!("app-rule {} {} {}", shq(f[0]), f[2], shq(f[1])), 30000, Cb::new("apprule"));
            }
        }
        "list-tab" => s.list_tab = arg.into(),
        "list-text" => {
            s.lists.insert(s.list_tab.clone(), value.into());
            s.lists_dirty = true;
            render_it = false;
        }
        "list-save" => {
            let kind = s.list_tab.clone();
            s.busy.insert(format!("list{kind}"));
            a.exec(s, &format!("list-begin {kind}"), 8000, Cb::ab("listbegin", &kind, "0"));
        }
        "theme" => { a.ls(s, "nora_theme_mode", arg); set_key(&mut a, s, "THEME_MODE", arg, ""); }
        "bg" => { a.ls(s, "nora_panel_bg", arg); set_key(&mut a, s, "PANEL_BG", arg, ""); }
        "bgfile" => {
            a.ls(s, "nora_bg_custom", value);
            a.ls(s, "nora_panel_bg", "custom");
            set_key(&mut a, s, "PANEL_BG", "custom", "自定义背景已启用");
        }
        "slider" => {
            // arg=opacity|blur value=0..100；不整页重渲染，只回 CSS 变量
            let v: f64 = value.parse().unwrap_or(0.0);
            if arg == "opacity" { s.slider_op = Some(v); a.frame(b'V', &format!("--bg-opacity\t{}", v / 100.0)); }
            else if arg == "card" { s.slider_card = Some(v); a.frame(b'V', &format!("--card-opacity\t{}", v / 100.0)); }
            else { s.slider_bl = Some(v); a.frame(b'V', &format!("--bg-blur\t{}px", v / 5.0)); }
            a.frame(b'V', &format!("label:{arg}\t{}%", v.round() as i64));
            render_it = false;
        }
        "slider-save" => {
            let st = s.st();
            if arg == "opacity" {
                let v = s.slider_op.unwrap_or_else(|| num(st.get("panel_bg_opacity")));
                a.ls(s, "nora_bg_opacity", &format!("{}", v.round() as i64));
                set_key(&mut a, s, "PANEL_BG_OPACITY", &format!("{}", v.round() as i64), "已保存");
            } else if arg == "card" {
                let v = s.slider_card.unwrap_or(100.0);
                a.ls(s, "nora_card_opacity", &format!("{}", v.round() as i64));
                a.toast(s, "已保存");
            } else {
                let v = s.slider_bl.unwrap_or_else(|| num(st.get("panel_bg_blur")));
                a.ls(s, "nora_bg_blur", &format!("{}", v.round() as i64));
                set_key(&mut a, s, "PANEL_BG_BLUR", &format!("{}", v.round() as i64), "已保存");
            }
        }
        "recent-group" => {
            if !s.recent_expanded.remove(arg) { s.recent_expanded.insert(arg.into()); }
            let keys: Vec<&String> = s.recent_expanded.iter().take(100).collect();
            let json = format!("[{}]", keys.iter().map(|k| format!("\"{}\"", k.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect::<Vec<_>>().join(","));
            a.ls(s, "nora_recent_expanded", &json);
        }
        "custom-url" => { s.custom_url = value.into(); a.ls(s, "nora_custom_src_url", value); render_it = false; }
        "custom-kind" => { s.custom_kind = value.into(); a.ls(s, "nora_custom_src_kind", value); render_it = false; }
        "custom-add" => {
            let url = s.custom_url.trim().to_string();
            if !url.starts_with("https://") { s.custom_msg = "只允许 https 订阅链接".into(); }
            else {
                s.custom_msg = "添加中…".into();
                let kind = if s.custom_kind == "allow" { "allow" } else { "block" };
                a.exec(s, &format!("custom-sources-add {kind} {}", b64(&url)), 15000, Cb::new("customadd"));
            }
        }
        "custom-del" => {
            s.custom_msg = "删除中…".into();
            a.exec(s, &format!("custom-sources-del {}", b64(arg)), 15000, Cb::new("customdel"));
        }
        "backup" => act(&mut a, s, "config-export", "", 60000),
        "restore" => act(&mut a, s, "config-import", "", 120000),
        "clear-private" => act(&mut a, s, "clear-private-dns", "已清私人 DNS 主机名", 60000),
        "diag-export" => act(&mut a, s, "diag-export", "", 120000),
        "clear-dns" => act(&mut a, s, "clear-dns-cache", "DNS 缓存已清理", 60000),
        "learnai-clear" => act(&mut a, s, "learnai-clear", "自学习已清空", 30000),
        "clear-cloud" => act(&mut a, s, "clear-cloud", "云端规则已清空", 60000),
        "self-recheck" => {
            if !s.self_loading { s.self_loading = true; a.exec(s, "self-check", 30000, Cb::new("self")); }
        }
        _ => { let _ = kind; }
    }
    if render_it { a.html(s); }
    a
}

// ---------- exec 回调 ----------
fn on_exec(s: &mut State, id: u32, errno: i32, stdout: &str, stderr: &str) -> Actions {
    let mut a = Actions::new();
    let cb = match s.cbs.remove(&id) { Some(c) => c, None => return a };
    let ok = cmd_ok(errno, stdout);
    match cb.kind.as_str() {
        "core" => {
            let secs = split_sections(stdout);
            if secs_valid("core", &secs) {
                s.load_err.clear();
                let st = parse_kv(secs.get("status").map(|x| x.as_str()));
                if let Some(rm) = st.get("root_mode") {
                    let v = if rm == "jailbreak" { "1" } else { "0" };
                    if s.ls.get("nora_jailbreak").map(|x| x.as_str()) != Some(v) { a.ls(s, "nora_jailbreak", v); }
                }
                if let Some(m) = st.get("ipblk_mode") {
                    if s.ls.get("nora_ipblk_mode") != Some(m) { let m = m.clone(); a.ls(s, "nora_ipblk_mode", &m); }
                }
                if let Some(status) = secs.get("status") {
                    if status.len() < 24576 { a.ls(s, "nora_core_snap", status); }
                }
                s.core = Some(secs);
                // IP 刷新轮询判定
                if s.ip_next > 0 {
                    let st = s.st();
                    let done = st.get("ipblk_build_last_done").or_else(|| st.get("ipblk_build_last_run")).cloned().unwrap_or_default();
                    let refreshing = st.get("ipblk_refreshing").cloned().unwrap_or_default();
                    if (!done.is_empty() && done != s.ip_before) || refreshing == "0" {
                        s.ip_next = 0; s.busy.remove("iprev-refresh");
                        a.toast(s, "IP 层已刷新");
                    }
                }
            } else if errno == 127 {
                s.load_err = "没有 ksu.exec 通道，请在 KernelSU 管理器里打开本模块".into();
            } else {
                s.load_err = if errno == 124 { "读取超时（守护可能没响应）".into() }
                    else { format!("panel-data 失败 errno={errno}") };
            }
        }
        "tools" => {
            let secs = split_sections(stdout);
            if secs_valid("tools", &secs) {
                if let Some(obs) = secs.get("observe") {
                    if obs.len() < 16384 { let o = obs.clone(); a.ls(s, "nora_observe_snap", &o); }
                }
                if !s.lists_dirty {
                    s.lists.insert("white".into(), secs.get("userwhite").cloned().unwrap_or_default());
                    s.lists.insert("block".into(), secs.get("userblock").cloned().unwrap_or_default());
                    s.lists.insert("doh".into(), secs.get("doh").cloned().unwrap_or_default());
                }
                // 应用名大面积缺失时 5 秒后补拉一次
                if !s.refetched {
                    let apps = parse_apps(secs.get("apps").map(|x| x.as_str()));
                    let missing = apps.iter().filter(|x| x.label.is_empty()).count();
                    if apps.len() > 10 && missing * 2 > apps.len() {
                        s.refetched = true;
                        s.tools_at = s.now - 55000; // tick 5 秒后重拉
                    }
                }
                s.tools = Some(secs);
            } else {
                a.toast(s, &cmd_err(errno, stdout, stderr));
            }
        }
        "daemon" => {
            let secs = split_sections(stdout);
            if secs_valid("daemon", &secs) { s.daemon = Some(parse_kv(secs.get("daemon").map(|x| x.as_str()))); }
            else { a.toast(s, &cmd_err(errno, stdout, stderr)); }
        }
        "self" => { s.self_loading = false; s.selfkv = Some(parse_kv(Some(stdout))); }
        "setkey" => {
            if ok {
                if !cb.b.is_empty() { let m = cb.b.clone(); a.toast(s, &m); }
                load_core(&mut a, s, true);
                if cb.a == "CLOUD_SOURCE" { load_tools(&mut a, s, true); }
            } else {
                a.toast(s, &format!("保存失败：{}", cmd_err(errno, stdout, stderr)));
                load_core(&mut a, s, true);
            }
        }
        "togglepre" => {
            if ok { set_key(&mut a, s, &cb.a.clone(), &cb.b.clone(), "已保存，约 2 秒生效"); }
            else { a.toast(s, &cmd_err(errno, stdout, stderr)); load_core(&mut a, s, true); }
        }
        "mode" => {
            a.toast(s, if ok { "已保存，约 2 秒生效" } else { "保存失败" });
            load_core(&mut a, s, true);
        }
        "act" => {
            s.busy.remove(&cb.a);
            let msg = if !cb.b.is_empty() { cb.b.clone() }
                else if cb.a == "config-export" { format!("已备份到 {}", stdout.trim().trim_start_matches("ok").trim_start_matches(':')) }
                else if cb.a == "config-import" { "已从 Downloads 恢复".into() }
                else if cb.a == "diag-export" { format!("已打包 {}", stdout.trim().trim_start_matches("ok").trim_start_matches(':')) }
                else { "完成".into() };
            if ok || stdout.starts_with("ok") { a.toast(s, &msg); }
            else { a.toast(s, &format!("失败：{}", cmd_err(errno, stdout, stderr))); }
            load_core(&mut a, s, true);
        }
        "allow" => {
            let m = if ok { cb.a.clone() } else { "失败".into() }; a.toast(s, &m);
            if !ok { a.toast(s, &format!("失败：{}", cmd_err(errno, stdout, stderr))); }
            load_core(&mut a, s, true);
        }
        "softreboot" => a.toast(s, if ok { "正在软重启…" } else { "软重启失败" }),
        "iprefresh" => {
            if !ok && !stdout.starts_with("ok") {
                s.busy.remove("iprev-refresh");
                a.toast(s, &format!("刷新失败：{}", cmd_err(errno, stdout, stderr)));
                load_core(&mut a, s, true);
            } else {
                a.toast(s, if stdout.contains("refresh_running=1") { "IP 层刷新已在进行…" } else { "IP 层刷新中…" });
                s.ip_tries = 0; s.ip_next = s.now + 3000;
                load_core(&mut a, s, true);
            }
        }
        "ipdiag" => {
            s.busy.remove("ipdiag");
            let t: Vec<&str> = stdout.lines().chain(stderr.lines()).filter(|l| !l.trim().is_empty()).take(2).collect();
            let m = if t.is_empty() { "诊断完成".into() } else { t.join(" ") }; a.toast(s, &m);
        }
        "updatestart" => {
            if ok { s.update_tries = 0; s.update_next = s.now + 2500; }
            else { s.updating = false; a.toast(s, &format!("更新失败：{}", cmd_err(errno, stdout, stderr))); }
        }
        "updatestate" => {
            if stdout.lines().any(|l| l.trim() == "done=1") {
                s.updating = false; s.update_next = 0;
                a.toast(s, if stdout.contains("result=ok") || stdout.contains("result=partial")
                    || stdout.contains("status=ok") || stdout.contains("status=partial") {
                    "云端规则已更新" } else { "更新结束，请看更新状态" });
                load_core(&mut a, s, true); load_tools(&mut a, s, true);
            } else if s.update_tries >= 120 {
                s.updating = false; s.update_next = 0;
            } else { s.update_next = s.now + 2500; }
        }
        "listbegin" | "listchunk" => {
            if !ok {
                s.busy.remove(&format!("list{}", cb.a));
                a.toast(s, &format!("保存失败：{}", cmd_err(errno, stdout, stderr)));
            } else {
                let kind = cb.a.clone();
                let idx: usize = cb.b.parse().unwrap_or(0);
                let enc = b64(s.lists.get(&kind).map(|x| x.as_str()).unwrap_or(""));
                if idx < enc.len() {
                    let end = (idx + 6000).min(enc.len());
                    let chunk = &enc[idx..end];
                    a.exec(s, &format!("list-chunk {kind} {}", shq(chunk)), 8000,
                        Cb::ab("listchunk", &kind, &end.to_string()));
                } else {
                    a.exec(s, &format!("list-commit {kind}"), 60000, Cb::ab("listcommit", &kind, ""));
                }
            }
        }
        "listcommit" => {
            s.busy.remove(&format!("list{}", cb.a));
            if ok {
                s.lists_dirty = false;
                a.toast(s, "已保存，约 2 秒生效");
                load_core(&mut a, s, true); load_tools(&mut a, s, true);
            } else { a.toast(s, &format!("保存失败：{}", cmd_err(errno, stdout, stderr))); }
        }
        "customlist" => {
            s.custom_loading = false;
            s.custom_list = Some(stdout.lines().filter(|l| l.contains('\t')).map(|l| {
                let (k, u) = l.split_once('\t').unwrap();
                (k.trim().into(), u.trim().into())
            }).collect());
        }
        "customadd" | "customdel" => {
            if ok {
                s.custom_msg = if cb.kind == "customadd" { "已添加，正在更新名单…".into() }
                    else { "已删除，正在更新名单…".into() };
                if cb.kind == "customadd" {
                    s.custom_url.clear();
                    a.ls(s, "nora_custom_src_url", "");
                }
                s.custom_list = None;
                load_custom(&mut a, s);
                s.updating = true;
                a.exec(s, "update-rules-bg", 8000, Cb::new("updatestart"));
            } else {
                s.custom_msg = format!("{}失败：{}", if cb.kind == "customadd" { "添加" } else { "删除" },
                    cmd_err(errno, stdout, stderr));
            }
        }
        "apprule" => {
            a.toast(s, if ok { "已保存，约 2 秒生效" } else { "失败" });
            if !ok { a.toast(s, &format!("失败：{}", cmd_err(errno, stdout, stderr))); }
            load_tools(&mut a, s, true); load_core(&mut a, s, true);
        }
        _ => {}
    }
    a.html(s);
    a
}

fn tick(s: &mut State) -> Actions {
    let mut a = Actions::new();
    let mut dirty = false;
    if !s.toast.is_empty() && s.now >= s.toast_until { s.toast.clear(); dirty = true; }
    if s.bridge && s.tools_at == 0 && s.now - s.boot_at > 8000 { load_tools(&mut a, s, false); }
    if s.bridge && s.refetched && s.tools_at > 0 && s.now - s.tools_at >= 60000 && s.page == "rules" {
        load_tools(&mut a, s, false);
    }
    if s.update_next > 0 && s.now >= s.update_next {
        s.update_next = 0; s.update_tries += 1;
        a.exec(s, "update-rules-state", 8000, Cb::new("updatestate"));
    }
    if s.ip_next > 0 && s.now >= s.ip_next {
        s.ip_tries += 1;
        if s.ip_tries > 30 {
            s.ip_next = 0; s.busy.remove("iprev-refresh");
            a.toast(s, "IP 层仍在刷新，稍后看条数"); dirty = true;
        } else {
            s.ip_next = s.now + if s.ip_tries < 5 { 3000 } else { 6000 };
            load_core(&mut a, s, true);
        }
    }
    if dirty { a.html(s); }
    a
}

// ---------- 数据解析 ----------
struct Recent { domain: String, count: f64, ts: f64, uid: String, pkg: String, label: String }
fn recent_rows(s: &State) -> Vec<Recent> {
    let apps = parse_apps(s.tools.as_ref().and_then(|t| t.get("apps")).map(|x| x.as_str()));
    let by_pkg: HashMap<&str, &str> = apps.iter().filter(|a| !a.label.is_empty()).map(|a| (a.pkg.as_str(), a.label.as_str())).collect();
    let by_uid: HashMap<&str, &str> = apps.iter().filter(|a| !a.label.is_empty()).map(|a| (a.uid.as_str(), a.label.as_str())).collect();
    let mut rows: Vec<Recent> = s.core.as_ref().and_then(|c| c.get("recent")).map(|t| t.as_str()).unwrap_or("")
        .lines().filter(|l| !l.is_empty()).map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let g = |i: usize| f.get(i).copied().unwrap_or("").to_string();
            let (uid, pkg, mut label) = (g(3), g(4), g(5));
            if label.is_empty() {
                label = by_pkg.get(pkg.as_str()).copied()
                    .or_else(|| by_uid.get(uid.as_str()).copied())
                    .or_else(|| by_uid.get((uid.parse::<i64>().unwrap_or(0) % 100000).to_string().as_str()).copied())
                    .unwrap_or("").into();
            }
            Recent { domain: g(0), count: g(1).parse().unwrap_or(0.0), ts: g(2).parse().unwrap_or(0.0), uid, pkg, label }
        }).filter(|r| !r.domain.is_empty()).collect();
    rows.sort_by(|x, y| y.ts.partial_cmp(&x.ts).unwrap().then(y.count.partial_cmp(&x.count).unwrap()));
    rows
}
struct AppRow { pkg: String, uid: String, label: String, rule: String, cat: String, syncn: f64, sharen: f64 }
fn parse_apps(text: Option<&str>) -> Vec<AppRow> {
    text.unwrap_or("").lines().filter(|l| !l.is_empty()).map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        let g = |i: usize| f.get(i).copied().unwrap_or("").to_string();
        AppRow { pkg: g(0), uid: g(1), label: g(2), rule: g(3),
            cat: if g(4).is_empty() { "user".into() } else { g(4) },
            syncn: g(6).parse().unwrap_or(0.0), sharen: g(7).parse().unwrap_or(0.0) }
    }).filter(|a| !a.pkg.is_empty()).collect()
}
fn eff_cat(a: &AppRow) -> &str {
    if a.uid.parse::<i64>().unwrap_or(0) % 100000 < 10000 { "system" } else { &a.cat }
}
fn apps_shown(s: &State) -> Vec<AppRow> {
    let q = s.app_query.to_lowercase();
    let mut v: Vec<AppRow> = parse_apps(s.tools.as_ref().and_then(|t| t.get("apps")).map(|x| x.as_str()))
        .into_iter().filter(|a| eff_cat(a) == s.app_cat
            && (q.is_empty() || format!("{}{}", a.label, a.pkg).to_lowercase().contains(&q))).collect();
    let rank = |a: &AppRow| -> (u8, u8, u8) {
        (if eff_cat(a) == "user" { 0 } else { 1 },
         if a.rule.is_empty() { 1 } else { 0 },
         if a.label.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) { 0 }
         else if !a.label.is_empty() { 1 }
         else if a.pkg.starts_with("android") || ["com.android.", "com.coloros.", "com.heytap.", "com.oplus.", "com.google.android."]
            .iter().any(|p| a.pkg.starts_with(p)) { 3 } else { 2 })
    };
    v.sort_by(|x, y| rank(x).cmp(&rank(y))
        .then_with(|| (if x.label.is_empty() { &x.pkg } else { &x.label })
            .cmp(if y.label.is_empty() { &y.pkg } else { &y.label })));
    v
}
struct Chart { hours: Vec<(String, f64, f64)>, days: Vec<(String, f64, f64)>, top: Vec<(String, String, String, f64)> }
fn parse_observe(s: &State) -> Chart {
    let text = s.tools.as_ref().and_then(|t| t.get("observe")).map(|x| x.as_str()).unwrap_or("");
    let apps = parse_apps(s.tools.as_ref().and_then(|t| t.get("apps")).map(|x| x.as_str()));
    let by_pkg: HashMap<&str, &str> = apps.iter().filter(|a| !a.label.is_empty()).map(|a| (a.pkg.as_str(), a.label.as_str())).collect();
    let by_uid: HashMap<&str, &str> = apps.iter().filter(|a| !a.label.is_empty()).map(|a| (a.uid.as_str(), a.label.as_str())).collect();
    let mut by_hour: HashMap<i64, (f64, f64)> = HashMap::new();
    let mut top: HashMap<String, (f64, String, String, f64)> = HashMap::new();
    for line in text.lines() {
        let mut kv = KV::new();
        for part in line.split(';') {
            if let Some(i) = part.find('=') { if i > 0 { kv.insert(part[..i].into(), part[i + 1..].into()); } }
        }
        if kv.contains_key("h") && kv.contains_key("j") {
            let h: i64 = kv["h"].parse().unwrap_or(0);
            let e = by_hour.entry(h).or_insert((0.0, 0.0));
            e.0 += num(kv.get("j")); e.1 += num(kv.get("b"));
        } else if kv.contains_key("d") || kv.contains_key("domain") {
            let domain = kv.get("d").or_else(|| kv.get("domain")).cloned().unwrap_or_default();
            let c = num(kv.get("c").or_else(|| kv.get("count")));
            let pkg = kv.get("p").or_else(|| kv.get("pkg")).cloned().unwrap_or_default();
            let uid = kv.get("u").or_else(|| kv.get("uid")).cloned().unwrap_or_default();
            let label = kv.get("l").or_else(|| kv.get("label")).cloned()
                .or_else(|| by_pkg.get(pkg.as_str()).map(|x| x.to_string()))
                .or_else(|| by_uid.get(uid.as_str()).map(|x| x.to_string()))
                .or_else(|| by_uid.get((uid.parse::<i64>().unwrap_or(0) % 100000).to_string().as_str()).map(|x| x.to_string()))
                .unwrap_or_default();
            let e = top.entry(domain).or_insert((0.0, String::new(), String::new(), -1.0));
            e.0 += c;
            if !label.is_empty() && c >= e.3 { e.1 = label; e.2 = pkg; e.3 = c; }
            else if e.2.is_empty() { e.2 = pkg; }
        }
    }
    // 本地今天
    let local = s.now / 1000 + *TZ_MIN.lock().unwrap() * 60;
    let today = local.div_euclid(86400);
    let cur_hour = (local.rem_euclid(86400) / 3600) as i64;
    let hour_epoch = |day: i64, h: i64| -> i64 {
        // 本地 day+h 换算回 epoch 小时桶（与后端 h 口径一致：epoch/3600）
        (day * 86400 + h * 3600 - *TZ_MIN.lock().unwrap() * 60).div_euclid(3600)
    };
    // r197: 近 24 小时滚动窗口（原今日 0:00..当前小时，凌晨
    // 只有一个点，图上只剩数字）。与 hour-chart.js 注入同口径。
    let mut hours = Vec::new();
    for back in (0..24).rev() {
        let eh = hour_epoch(today, cur_hour) - back;
        let v = by_hour.get(&eh).copied().unwrap_or((0.0, 0.0));
        let lh = (eh * 3600 + *TZ_MIN.lock().unwrap() * 60).rem_euclid(86400) / 3600;
        hours.push((format!("{lh}:00"), v.0, v.1));
    }
    let mut days = Vec::new();
    for d in (0..7).rev() {
        let day = today - d;
        let (_, m, dd) = civil(day);
        let (mut j, mut b) = (0.0, 0.0);
        for i in 0..24 {
            if let Some(v) = by_hour.get(&hour_epoch(day, i)) { j += v.0; b += v.1; }
        }
        days.push((format!("{m}/{dd}"), j, b));
    }
    let has = by_hour.values().any(|v| v.0 > 0.0 || v.1 > 0.0);
    let mut topv: Vec<(String, String, String, f64)> = top.into_iter()
        .map(|(d, v)| (d, v.1, v.2, v.0)).collect();
    topv.sort_by(|x, y| y.3.partial_cmp(&x.3).unwrap());
    Chart { hours: if has { hours } else { Vec::new() }, days: if has { days } else { Vec::new() }, top: topv }
}
fn line_chart(points: &[(String, f64, f64)], color: &str, height: u32) -> String {
    let rate = |p: &(String, f64, f64)| if p.1 > 0.0 { p.2 / p.1 } else { 0.0 };
    let max_rate = points.iter().map(rate).fold(0.01f64, f64::max);
    let (w, h, pad_t, pad_b) = (700.0f64, 200.0f64, 36.0f64, 12.0f64);
    let x = |i: usize| if points.len() <= 1 { w / 2.0 } else { i as f64 / (points.len() - 1) as f64 * (w - 56.0) + 28.0 };
    let y = |r: f64| pad_t + (1.0 - r / max_rate) * (h - pad_t - pad_b);
    let line: Vec<String> = points.iter().enumerate().map(|(i, p)| format!("{:.1},{:.1}", x(i), y(rate(p)))).collect();
    let mut dots = String::new();
    for (i, p) in points.iter().enumerate() {
        dots += &format!(r#"<circle cx="{:.1}" cy="{:.1}" r="5" fill="{color}"><title>{} 拦截 {} / 判定 {}（{:.1}%）</title></circle>"#,
            x(i), y(rate(p)), he(&p.0), fmt_n(p.2), fmt_n(p.1), rate(p) * 100.0);
        let max_i = points.iter().enumerate()
            .max_by(|a, b| rate(a.1).partial_cmp(&rate(b.1)).unwrap()).map(|x| x.0).unwrap_or(0);
        if points.len() <= 7 || (p.1 > 0.0 && (i == max_i || i == points.len() - 1 || i % 6 == 0)) {
            dots += &format!(r#"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="{}" font-weight="600" fill="var(--muted)">{:.1}%</text>"#,
                x(i), (y(rate(p)) - 12.0).max(20.0), if points.len() <= 7 { 21 } else { 17 }, rate(p) * 100.0);
        }
    }
    format!(r#"<svg viewBox="0 0 {w} {h}" preserveAspectRatio="none" role="img" style="width:100%;height:{height}px" aria-label="拦截率折线图"><line x1="0" y1="{}" x2="{w}" y2="{}" stroke="var(--line)" stroke-width="1.5"/><polyline points="{}" fill="none" stroke="{color}" stroke-width="3.5" stroke-linejoin="round" stroke-linecap="round"/>{dots}</svg>"#,
        h - pad_b, h - pad_b, line.join(" "))
}

// ---------- 渲染（Miuix 风格） ----------
const I_POWER: &str = "M18.36 6.64a9 9 0 1 1-12.73 0M12 2v10";
const I_GLOBE: &str = "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM2 12h20M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20z";
const I_SHIELD: &str = "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z";
const I_LOCK: &str = "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4";
const I_CLOUD: &str = "M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z";
const I_REFRESH: &str = "M23 4v6h-6M1 20v-6h6M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15";
const I_MOON: &str = "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z";
const I_PLAY: &str = "M5 3l14 9-14 9V3z";
const I_FILE: &str = "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6";
const I_WIFI: &str = "M5 12.55a11 11 0 0 1 14.08 0M1.42 9a16 16 0 0 1 21.16 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01";
const I_HOME: &str = "M3 10.5 12 3l9 7.5M5 9.5V21h14V9.5M9.5 21v-6h5v6";
const I_SHIELD2: &str = "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4";
const I_RULES: &str = "M4 6h16M4 12h16M4 18h10";
const I_SLIDERS: &str = "M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6";

fn icon(d: &str, color: &str) -> String {
    format!(r#"<span class="ic" style="background:{color}" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="{d}"/></svg></span>"#)
}
fn switch_row(icon_d: &str, color: &str, title: &str, desc: &str, checked: bool, act_arg: &str) -> String {
    let checked = pending_get(act_arg.split('|').next().unwrap_or(act_arg)).unwrap_or(checked);
    format!(r#"<div class="row">{icon}<div class="row-main"><div class="row-title">{title}</div>{desc}</div>
<label class="sw"><input type="checkbox" data-act="toggle" data-arg="{act_arg}"{checked}><span></span></label></div>"#,
        icon = icon(icon_d, color), title = he(title),
        desc = if desc.is_empty() { String::new() } else { format!(r#"<div class="row-desc">{}</div>"#, he(desc)) },
        checked = if checked { " checked" } else { "" })
}
fn btn(act_name: &str, arg: &str, label: &str, cls: &str, disabled: bool) -> String {
    format!(r#"<button class="btn {cls}" data-act="{act_name}" data-arg="{}"{}>{}</button>"#,
        he(arg), if disabled { " disabled" } else { "" }, he(label))
}
fn seg(act_name: &str, value: &str, opts: &[(&str, &str)]) -> String {
    let mut h = String::from(r#"<div class="seg" role="tablist">"#);
    for (v, l) in opts {
        h += &format!(r#"<button class="seg-btn{}" data-act="{act_name}" data-arg="{v}" aria-selected="{}">{}</button>"#,
            if *v == value { " on" } else { "" }, *v == value, he(l));
    }
    h + "</div>"
}
fn sect(t: &str) -> String { format!(r#"<div class="sect">{}</div>"#, he(t)) }
fn skeleton(rows: usize) -> String {
    let mut h = String::from(r#"<div aria-busy="true" class="skels">"#);
    for i in 0..rows { h += &format!(r#"<div class="skel" style="width:{}%"></div>"#, 92 - i * 14); }
    h + "</div>"
}
fn kv(items: &[(String, String, bool)]) -> String {
    let mut h = String::from(r#"<div class="kv">"#);
    for (k, v, wide) in items {
        h += &format!(r#"<div{}><span>{}</span><b>{}</b></div>"#,
            if *wide { r#" style="grid-column:1/-1""# } else { "" }, he(k), he(v));
    }
    h + "</div>"
}

fn render(s: &State) -> String {
    let st = s.st();
    let theme_mode = st.get("theme_mode").cloned()
        .or_else(|| s.ls.get("nora_theme_mode").cloned()).unwrap_or_else(|| "auto".into());
    let panel_bg = st.get("panel_bg").cloned()
        .or_else(|| s.ls.get("nora_panel_bg").cloned()).unwrap_or_else(|| "none".into());
    let bg_op = s.slider_op.unwrap_or_else(|| st.get("panel_bg_opacity").map(|_| num(st.get("panel_bg_opacity")))
        .unwrap_or_else(|| s.ls.get("nora_bg_opacity").and_then(|v| v.parse().ok()).unwrap_or(100.0)));
    let bg_bl = s.slider_bl.unwrap_or_else(|| st.get("panel_bg_blur").map(|_| num(st.get("panel_bg_blur")))
        .unwrap_or_else(|| s.ls.get("nora_bg_blur").and_then(|v| v.parse().ok()).unwrap_or(0.0)));
    let custom_img = if panel_bg == "custom" { s.ls.get("nora_bg_custom").cloned().unwrap_or_default() } else { String::new() };
    let mut h = String::new();
    let card_op = s.slider_card.unwrap_or_else(||
        s.ls.get("nora_card_opacity").and_then(|v| v.parse::<f64>().ok())
            .filter(|v| (10.0..=100.0).contains(v)).unwrap_or(100.0));
    h += &format!(r#"<div class="app" data-theme-mode="{}" data-bg="{}" data-anim="{}" style="--bg-opacity:{};--bg-blur:{}px;--card-opacity:{}">"#,
        he(&theme_mode), he(&panel_bg), if s.anim { 1 } else { 0 },
        bg_op / 100.0, bg_bl / 5.0, card_op / 100.0);
    if !custom_img.is_empty() {
        h += &format!(r#"<div class="bg-layer" style="background-image:url({})" aria-hidden="true"></div>"#, he(&custom_img));
    } else {
        h += r#"<div class="bg-layer" aria-hidden="true"></div>"#;
    }
    h += r#"<div class="wrap"><header class="topbar"><h1>nora-adblockd</h1><p>DNS + SNI 双层拦截 · 与 BoxProxy 共存"#;
    h += &format!("<span>模块 {}{}</span></p></header>",
        he(st.get("module_version").map(|x| x.as_str()).unwrap_or("—")),
        st.get("daemon_bin_version").map(|v| format!(" · 二进制 {}", he(v))).unwrap_or_default());
    if !s.bridge {
        h += r#"<div class="warn">不在 WebUI 里打开（没有 ksu 桥），只能看界面，按钮不可用。请在 KernelSU / APatch 管理器里打开本模块的 WebUI。</div>"#;
    }
    if !s.load_err.is_empty() {
        h += &format!(r#"<div class="warn">读取配置失败：{} <button class="link" data-act="retry-core">重试</button></div>"#, he(&s.load_err));
    }
    if st.get("update_pending").map(|x| x.as_str()) == Some("1") {
        h += &format!(r#"<div class="warn">新版待生效{}。临时 root 不要完整重启。 <button class="link" data-act="soft-reboot">{}</button></div>"#,
            st.get("pending_version_code").map(|v| format!("（vc {}）", he(v))).unwrap_or_default(),
            if s.sr_arm { "确认软重启" } else { "软重启生效" });
    }
    match s.page.as_str() {
        "block" => h += &render_block(s, &st),
        "rules" => h += &render_rules(s, &st),
        "settings" => h += &render_settings(s, &st, &theme_mode, &panel_bg, bg_op, bg_bl),
        _ => h += &render_home(s, &st),
    }
    h += "</div>";
    // 底部导航（液态胶囊由 liquid-tab JS/CSS 例外注入）
    h += r#"<nav class="navbar" aria-label="主导航">"#;
    for (v, l, d) in [("home", "首页", I_HOME), ("block", "拦截", I_SHIELD2), ("rules", "规则", I_RULES), ("settings", "设置", I_SLIDERS)] {
        h += &format!(r#"<button class="nav-btn{}" data-act="page" data-arg="{v}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="{d}"/></svg><span>{l}</span></button>"#,
            if s.page == v { " on" } else { "" });
    }
    h += "</nav>";
    if !s.toast.is_empty() {
        h += &format!(r#"<div class="toast" role="status">{}</div>"#, he(&s.toast));
    }
    if s.force_open {
        h += r#"<div class="mask" role="alertdialog" aria-label="强制重启守护"><section class="card dialog">
<h3>强制重启守护</h3><p class="hint">先给旧进程发 TERM，等 3 秒；还在就 KILL，再等 2 秒。清旧 pidfile 与死锁、清规则链，再启动新进程。当前连接会中断几秒。</p>
<div class="btns">"#;
        h += &btn("force-confirm", "", "确认重启", "primary", false);
        h += &btn("force-cancel", "", "取消", "", false);
        h += "</div></section></div>";
    }
    h += "</div>";
    h
}

fn render_home(s: &State, st: &KV) -> String {
    let mut h = sect("运行状态");
    h += r#"<section class="card">"#;
    if s.core.is_none() { h += &skeleton(4); }
    else {
        let running = st.get("running").map(|x| x.as_str()) == Some("1");
        let enabled = st.get("enabled").map(|x| x.as_str()) == Some("1");
        let layers: Vec<String> = ["dns", "sni", "quic", "doh", "cname", "svcb", "ech"].iter()
            .map(|k| format!("{} {}", k.to_uppercase(), fmt_n(num(st.get(&format!("layer_{k}_blocked")))))).collect();
        h += &format!(r#"<div class="status-head"><div><div class="status-title">{}</div>
<div class="row-desc">今日拦截 <b>{}</b> 次{}</div></div>
<span class="status-dot {}" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="{}"/></svg></span></div>
<div class="rate"><span>拦截率</span><b>{}</b><span>判定 {}</span></div>
<div class="row-desc">{}</div>
<div class="stats3"><div><b>{}</b><span>拦截规则</span></div><div><b>{}</b><span>放行规则</span></div><div><b>{}</b><span>通配符</span></div></div>"#,
            if !enabled { "已关闭" } else if running { "运行中" } else { "未运行" },
            fmt_n(num(st.get("today_total"))),
            st.get("today_unique").map(|v| format!(" · {} 个域名", fmt_n(num(Some(v))))).unwrap_or_default(),
            if running && enabled { "ok" } else { "warn-dot" },
            if running && enabled { "M4 12.5 9.5 18 20 6.5" } else { "M12 7v6M12 16.5h.01" },
            st.get("today_rate").map(|v| format!("{:.1}%", num(Some(v)))).unwrap_or_else(|| "—".into()),
            fmt_n(num(st.get("today_judged"))), he(&layers.join(" · ")),
            fmt_n(num(st.get("rules"))), fmt_n(num(st.get("whitelist"))),
            fmt_n(num(st.get("cloud_block_wild")) + num(st.get("cloud_allow_wild"))));
        let mode = st.get("ipblk_mode").cloned().or_else(|| s.ls.get("nora_ipblk_mode").cloned()).unwrap_or_else(|| "1".into());
        h += &kv(&[
            ("我的名单".into(), format!("{} 拦 · {} 放", fmt_n(num(st.get("user_rules"))), fmt_n(num(st.get("user_whitelist")))), false),
            ("上次更新".into(), fmt_time(st.get("cloud_updated")), false),
            ("BoxProxy 豁免".into(), if st.get("exemptions").map(|x| x.as_str()) == Some("on")
                || st.get("boxproxy").map(|x| x.as_str()) == Some("present") { "开".into() } else { "关".into() }, false),
            ("QUIC 拦截".into(), format!("档位 {}{}", st.get("quic_mode_effective").unwrap_or(&mode),
                st.get("quic_mode_note").map(|n| format!("（{n}）")).unwrap_or_default()), false),
            ("DoT 拦截".into(), if st.get("dot_filter").map(|x| x.as_str()) == Some("1") { "开".into() } else { "关".into() }, false),
            ("root 模式".into(), st.get("root_mode").cloned().unwrap_or_else(|| "—".into()), false),
        ]);
        h += r#"<p class="hint">检测到 BoxProxy 时自动豁免其流量。拦截率 = 今日拦截 ÷ 今日判定，只算守护实际判过的连接；自家探测发出的判定也计入，刚跑完自检时数字会偏高。各层为同一连接的不同判定面，层间重叠、不能相加。</p>"#;
        if st.get("daemon_down").map(|x| x.as_str()) == Some("1") {
            h += &format!(r#"<div class="warn">守护未运行{}</div>"#,
                st.get("daemon_down_reason").map(|r| format!("：{}", he(r))).unwrap_or_default());
        }
        if st.get("rules_ok").map(|x| x.as_str()) == Some("0") {
            let reason = st.get("rules_reason").map(|x| x.as_str()).unwrap_or("");
            h += &format!(r#"<div class="warn">{}</div>"#, if reason.contains("install_failed") {
                "有几条链规则没装上（install_failed），拦截仍在工作；重启守护试试，还报就发诊断包。"
            } else if reason.contains("applying") || reason.contains("rules_env_missing") {
                "规则正在装载（刚开机/刚重启时正常），稍等几十秒再看。"
            } else { "规则未就绪，去规则页更新云端规则。" });
        }
        h += r#"<div class="btns nora-two-rows">"#;
        if !running && enabled { h += &btn("start", "", "启动守护", "primary", !s.busy.is_empty()); }
        h += &btn("restart", "", "重启守护", "", !s.busy.is_empty());
        h += &btn("force-open", "", "强制重启", "", !s.busy.is_empty());
        h += "</div>";
        if let Some(e) = st.get("restart_error") {
            if !e.is_empty() { h += &format!(r#"<p class="hint">上次重启：{}</p>"#, he(e)); }
        }
    }
    h += "</section>";
    // 守护详情
    h += r#"<section class="card"><button class="card-head" data-act="daemon-toggle" aria-expanded=""#;
    h += if s.daemon_open { "true" } else { "false" };
    h += r#""><b>守护详情</b><span>"#;
    h += if s.daemon_open { "▾" } else { "▸" };
    h += "</span></button>";
    if s.daemon_open {
        if let Some(d) = &s.daemon {
            h += &kv(&[
                ("状态".into(), if d.get("running").map(|x| x.as_str()) == Some("1") { "运行中".into() } else { "未运行".into() }, false),
                ("PID".into(), d.get("pid").cloned().unwrap_or_else(|| "—".into()), false),
                ("二进制版本".into(), d.get("binary_version").cloned().unwrap_or_else(|| "—".into()), false),
                ("运行时长".into(), fmt_uptime(d.get("uptime")), false),
                ("root 模式".into(), d.get("root_mode").cloned().unwrap_or_else(|| "—".into()), false),
                ("管理器".into(), d.get("root_manager").cloned().unwrap_or_else(|| "—".into()), false),
            ]);
        } else { h += &skeleton(3); }
    }
    h += "</section>";
    // 统计
    h += &sect("拦截统计");
    h += r#"<section class="card">"#;
    let chart = parse_observe(s);
    if !chart.hours.is_empty() {
        h += "<b>近24小时每小时拦截率</b>";
        h += &line_chart(&chart.hours, "#3482ff", 104);
        h += r#"<div class="chart-axis">"#;
        for i in [0usize, 6, 12, 18, 23] {
            h += &format!("<span>{}</span>", he(&chart.hours[i].0));
        }
        h += "</div>";
        h += "<b class=\"mt\">近 7 天拦截率趋势</b>";
        h += &line_chart(&chart.days, "#7c3aed", 84);
        h += r#"<div class="chart-axis">"#;
        for d in &chart.days { h += &format!("<span>{}</span>", he(&d.0)); }
        h += "</div>";
        for t in chart.top.iter().take(5) {
            h += &format!(r#"<div class="top-row"><span class="top-main"><span class="top-label">{}</span><span class="top-domain">{}</span></span><b>{}</b></div>"#,
                he(if !t.1.is_empty() { &t.1 } else if !t.2.is_empty() { &t.2 } else { "未知应用" }),
                he(&t.0), fmt_n(t.3));
        }
    } else {
        h += &format!(r#"<div class="empty">{}</div>"#, if s.tools.is_some() { "暂无统计数据" } else { "读取中…" });
    }
    h += "</section>";
    // 最近拦截
    h += &sect("最近拦截");
    let recent = recent_rows(s);
    // 按软件分组（只域名模式按主域名），域名默认收起，点组头展开；
    // 未知/系统归「其他」。原 recent-group 注入，现 Rust 直渲。
    struct Grp { key: String, label: String, items: Vec<usize>, total: f64 }
    let shown: Vec<usize> = (0..recent.len().min(s.recent_limit)).collect();
    let mut groups: Vec<Grp> = Vec::new();
    let mut other: Vec<usize> = Vec::new();
    let mut other_total = 0.0f64;
    for &i in &shown {
        let r = &recent[i];
        let label = if s.recent_app {
            if !r.label.is_empty() { r.label.clone() }
            else if r.pkg != "-" && !r.pkg.is_empty() { r.pkg.clone() }
            else { "未知应用".into() }
        } else { root_domain(&r.domain) };
        if label.contains("未知") || label.contains("系统应用") || label == "其他" {
            other.push(i); other_total += r.count; continue;
        }
        let key = format!("{}:{label}", if s.recent_app { "app" } else { "dom" });
        match groups.iter_mut().find(|g| g.key == key) {
            Some(g) => { g.items.push(i); g.total += r.count; }
            None => groups.push(Grp { key, label, items: vec![i], total: r.count }),
        }
    }
    for g in &mut groups {
        g.items.sort_by(|a, b| recent[*b].count.partial_cmp(&recent[*a].count).unwrap());
    }
    groups.sort_by(|a, b| b.total.partial_cmp(&a.total).unwrap());
    other.sort_by(|a, b| recent[*b].count.partial_cmp(&recent[*a].count).unwrap());
    let ngroups = groups.len() + if other.is_empty() { 0 } else { 1 };
    h += r#"<section class="card"><div class="card-head"><b>"#;
    h += &if s.core.is_some() && !recent.is_empty() { format!("被拦域名 · {ngroups} 组") }
         else { "被拦域名".into() };
    h += r#"</b><span class="btns-inline">"#;
    h += &btn("recent-toggle", "", if s.recent_app { "软件+域名" } else { "只域名" }, "sm", false);
    h += &btn("refresh-core", "", "刷新", "sm", false);
    h += "</span></div>";
    if s.core.is_none() { h += &skeleton(3); }
    else if recent.is_empty() { h += r#"<div class="empty">暂无拦截记录</div>"#; }
    else {
        let row_html = |r: &Recent, in_group: bool| -> String {
            let title = if in_group && s.recent_app { r.domain.clone() }
                else if s.recent_app {
                    if !r.label.is_empty() { r.label.clone() }
                    else if r.pkg != "-" && !r.pkg.is_empty() { r.pkg.clone() }
                    else { "未知应用".into() }
                } else { r.domain.clone() };
            format!(r#"<div class="recent-row"><div class="row-main"><div class="row-title ellipsis">{}</div>
<div class="row-desc ellipsis">{}{} · {} 次</div></div>{}{}</div>"#,
                he(&title),
                if s.recent_app && !in_group { format!("{} · ", he(&r.domain)) } else { String::new() },
                fmt_time(Some(&format!("{}", r.ts as i64))), fmt_n(r.count),
                btn("allow", &r.domain, "放行", "sm", false),
                btn("temp-allow", &r.domain, "临时", "sm", false))
        };
        h += r#"<div class="rows">"#;
        let mut render_group = |h: &mut String, key: &str, label: &str, items: &[usize], total: f64, is_other: bool| {
            let collapsed = !s.recent_expanded.contains(key);
            *h += &format!(r#"<div class="nora-recent-group{}"><button type="button" class="nora-recent-head" data-act="recent-group" data-arg="{}"><span class="nora-recent-name">{}</span><span class="nora-recent-meta">{} 域名 · {} 次</span><span class="nora-recent-chev"></span></button><div class="nora-recent-body">"#,
                if collapsed { " collapsed" } else { "" }, he(key), he(label),
                items.len(), fmt_n(total));
            for &i in items { *h += &row_html(&recent[i], !is_other); }
            *h += "</div></div>";
        };
        for g in &groups { render_group(&mut h, &g.key.clone(), &g.label.clone(), &g.items.clone(), g.total, false); }
        if !other.is_empty() { render_group(&mut h, "other", "其他", &other.clone(), other_total, true); }
        h += "</div>";
        if recent.len() > 5 {
            h += &btn("recent-expand", "",
                &if s.recent_limit > 5 { "收起".into() } else { format!("展开全部（{}）", recent.len()) },
                "wide", false);
        }
        h += r#"<p class="hint">误杀点「放行」；临时放行仅 10 分钟。</p>"#;
    }
    h += "</section>";
    h
}

fn root_domain(d: &str) -> String {
    let p: Vec<&str> = d.split('.').filter(|x| !x.is_empty()).collect();
    if p.len() <= 2 { return d.into(); }
    let two = p[p.len() - 2..].join(".");
    let sld = p[p.len() - 2];
    if ["com", "net", "org", "gov", "edu", "ac", "co", "or", "ne", "go"].contains(&sld)
        && p[p.len() - 1].len() == 2 {
        return p[p.len() - 3..].join(".");
    }
    let _ = two;
    p[p.len() - 2..].join(".")
}

fn render_block(s: &State, st: &KV) -> String {
    let on = |k: &str| st.get(k).map(|x| x.as_str()) == Some("1");
    let mode = st.get("ipblk_mode").cloned().or_else(|| s.ls.get("nora_ipblk_mode").cloned()).unwrap_or_else(|| "1".into());
    let mut h = sect("拦截开关");
    h += r#"<section class="card rows">"#;
    h += &switch_row(I_POWER, "#3482ff", "总开关", "", on("enabled"), "ENABLED");
    h += &switch_row(I_GLOBE, "#0e7490", "DNS 拦截", "53 / 5353 端口", on("dns_filter"), "DNS_FILTER");
    h += &switch_row(I_GLOBE, "#0f766e", "DNS 全量捕获", "", on("dns_capture_root"), "DNS_CAPTURE_ROOT");
    h += &switch_row(I_SHIELD, "#7c3aed", "SNI 拦截", "HTTPS / HTTP 连接（443 / 8443 / 80 / 8080 / 8888 / 9443 等）", on("sni_filter"), "SNI_FILTER");
    h += &switch_row(I_LOCK, "#4f46e5", "DoT 拦截（853）", "开启前检查系统私人 DNS，避免断网", on("dot_filter"), "DOT_FILTER|dot-precheck");
    h += &switch_row(I_GLOBE, "#0284c7", "DoH 拦截", "", on("doh_filter"), "DOH_FILTER|doh-check");
    h += "</section>";
    h += &sect("QUIC（UDP 443 / 8443 / 2053 等）");
    h += r#"<section class="card">"#;
    h += &seg("mode", &mode, &[("0", "关闭"), ("1", "拒绝"), ("2", "解析+IP")]);
    h += r#"<p class="hint">关闭：UDP 443 不处理。拒绝：默认，回退最快。解析 Initial + IP 拦截：按 SNI 判定。</p></section>"#;
    h += &sect("IP 拦截（档位 2 时生效）");
    h += r#"<section class="card">"#;
    let refreshing = on("ipblk_refreshing");
    h += &kv(&[
        ("当前后端".into(), if mode == "2" {
            st.get("ipblk_backend_label").or_else(|| st.get("ipblk_backend")).cloned().unwrap_or_else(|| "读取中…".into())
        } else { "档位非 2，未启用".into() }, true),
        ("链里条数".into(), if mode == "2" { format!("{} 条生效", fmt_n(num(st.get("applied_total")))) } else { "—".into() }, false),
        ("最近刷新".into(), if refreshing {
            format!("刷新中{}", st.get("ipblk_refresh_age_s").map(|v| format!("（已 {v} 秒）")).unwrap_or_default())
        } else { fmt_time(st.get("ipblk_build_last_done").or_else(|| st.get("ipblk_build_last_run"))) }, false),
        ("本轮失败域名".into(), fmt_n(num(st.get("ipblk_build_query_fail"))), false),
        ("连坐放过".into(), fmt_n(num(st.get("ipblk_build_vetoed"))), false),
        ("IP 层丢弃".into(), format!("{} 包", fmt_n(num(st.get("ipblk_pkt4")) + num(st.get("ipblk_pkt6")))), true),
    ]);
    if let Some(t) = st.get("ipblk_state_text") {
        if !t.is_empty() { h += &format!(r#"<p class="hint">{}</p>"#, he(t)); }
    }
    h += r#"<div class="rows">"#;
    h += &switch_row(I_MOON, "#334155", "夜间关 IP 层",
        "时段内档位 2 自动切 1 省电，时段外恢复；手动改档位当晚优先", on("night_ip_off"), "NIGHT_IP_OFF");
    h += "</div>";
    h += &format!(r#"<div class="time-row"><label>开始<input type="time" data-act="night-start" value="{}"></label><span>→</span>
<label>结束<input type="time" data-act="night-end" value="{}"></label></div>"#,
        he(st.get("night_start").map(|x| x.as_str()).unwrap_or("23:00")),
        he(st.get("night_end").map(|x| x.as_str()).unwrap_or("07:00")));
    h += r#"<div class="btns">"#;
    h += &btn("ip-refresh", "", if s.busy.contains("iprev-refresh") || refreshing { "刷新中…" } else { "立即刷新" },
        "", !s.busy.is_empty() || refreshing);
    h += &btn("ip-diag", "", "诊断", "", !s.busy.is_empty());
    h += &btn("netcheck", "", "现场自检", "", !s.busy.is_empty());
    h += "</div></section>";
    h
}

fn render_rules(s: &State, st: &KV) -> String {
    let cloud = s.cloud();
    let on = |k: &str| st.get(k).map(|x| x.as_str()) == Some("1");
    let mut h = sect("云端规则");
    h += r#"<section class="card rows">"#;
    h += &switch_row(I_CLOUD, "#0284c7", "云端更新", "", on("cloud_enabled"), "CLOUD_RULES");
    h += &switch_row(I_REFRESH, "#059669", "自动更新", "", on("cloud_auto"), "CLOUD_AUTO");
    h += "</section>";
    // 云端卡精简 + 自定义规则源（原 custom-sources 注入，现 Rust 直渲；
    // 测速/手动选择已取消，固定自动三线路 primary→quantil→relay）
    h += r#"<section class="card"><div class="card-head"><b>规则更新</b>"#;
    h += &btn("refresh-tools", "", "刷新", "sm", false);
    h += "</div>";
    if !s.tools_ready() { h += &skeleton(3); }
    else {
        let status = match cloud.get("status").map(|x| x.as_str()) {
            Some("ok") => "成功", Some("partial") => "部分成功", Some("fail") => "失败",
            Some("running") => "更新中", Some("busy") => "忙", Some("never") => "从未更新",
            Some(x) => x, None => "—",
        };
        let mut items = vec![
            ("状态".into(), status.into(), false),
            ("上次成功".into(), fmt_time(cloud.get("last_success")), false),
            ("拦截规则".into(), format!("{} 条", fmt_n(num(cloud.get("disk_block")) + num(cloud.get("disk_block_wild")))), false),
        ];
        if let Some(v) = cloud.get("error") { if !v.is_empty() { items.push(("错误".into(), v.clone(), true)); } }
        h += &kv(&items);
    }
    h += &btn("cloud-update", "", if s.updating { "更新中…" } else { "立即更新" }, "primary wide", s.updating);
    h += r#"<div id="nora-custom-sources"><div class="ncs-title">自定义规则源</div>
<div class="ncs-hint">任意 https 订阅，谁家都可以，最多 20 条。</div>
<div class="ncs-row">"#;
    h += &format!(r#"<input type="url" data-act="custom-url" placeholder="https://… 订阅链接" aria-label="自定义规则源链接" value="{}">"#,
        he(&s.custom_url));
    h += &format!(r#"<select data-act="custom-kind" aria-label="规则类型">
<option value="block"{}>拦截</option><option value="allow"{}>放行</option></select>"#,
        if s.custom_kind != "allow" { " selected" } else { "" },
        if s.custom_kind == "allow" { " selected" } else { "" });
    h += &btn("custom-add", "", "添加", "primary", false);
    h += r#"</div><div class="ncs-list">"#;
    if let Some(list) = &s.custom_list {
        for (kind, url) in list {
            h += &format!(r#"<div class="ncs-item"><span class="ncs-kind">{}</span><span class="ncs-url" title="{}">{}</span>{}</div>"#,
                if kind == "allow" { "放行" } else { "拦截" }, he(url), he(url),
                btn("custom-del", url, "删除", "", false));
        }
    }
    h += "</div>";
    if !s.custom_msg.is_empty() {
        h += &format!(r#"<div class="ncs-msg">{}</div>"#, he(&s.custom_msg));
    }
    h += "</div></section>";
    // 我的名单
    h += &sect("我的名单");
    h += r#"<section class="card">"#;
    h += &seg("list-tab", &s.list_tab, &[("white", "放行名单"), ("block", "拦截名单"), ("doh", "DoH 端点表")]);
    let list_val = s.lists.get(&s.list_tab).cloned().unwrap_or_default();
    h += &format!(r#"<textarea data-act="list-text" spellcheck="false" placeholder="{}">{}</textarea>"#,
        if s.list_tab == "doh" { "一行一个端点域名，如 doh.pub" } else { "一行一个域名，如 example.com（含全部子域）" },
        he(&list_val));
    if s.list_tab == "doh" { h += r#"<p class="hint">一行一个；保存后校验并热重载。</p>"#; }
    let save_label = match s.list_tab.as_str() {
        "block" => "保存拦截名单", "doh" => "保存 DoH 端点表", _ => "保存放行名单",
    };
    h += &btn("list-save", "", if s.busy.contains(&format!("list{}", s.list_tab)) { "保存中…" } else { save_label },
        "primary", !s.busy.is_empty());
    h += "</section>";
    // 按应用拦截
    h += &sect("按应用拦截");
    h += r#"<section class="card"><div class="card-head"><b>应用规则</b>"#;
    h += &btn("refresh-tools", "", "刷新", "sm", false);
    h += "</div>";
    h += &seg("app-cat", &s.app_cat, &[("user", "用户应用"), ("system", "系统应用")]);
    h += &format!(r#"<input type="search" data-act="app-query" placeholder="搜索应用名或包名" value="{}">"#,
        he(&s.app_query));
    let apps = apps_shown(s);
    if !s.tools_ready() { h += &skeleton(5); }
    else if apps.is_empty() { h += r#"<div class="empty">没有匹配的应用</div>"#; }
    else {
        h += r#"<div class="rows">"#;
        for a in apps.iter().take(s.app_limit) {
            let rule = if a.rule.is_empty() { "default" } else { a.rule.as_str() };
            h += &format!(r#"<div class="app-row"><div class="row-title ellipsis">{}</div>
<div class="row-desc ellipsis">{}{}{}</div>"#,
                he(if a.label.is_empty() { &a.pkg } else { &a.label }), he(&a.pkg),
                if a.syncn > 0.0 { format!(" · 已同步域名 {} 个", fmt_n(a.syncn)) } else { String::new() },
                if a.sharen > 1.0 { format!(" · 共享 uid {} 个", fmt_n(a.sharen)) } else { String::new() });
            h += r#"<div class="seg" role="tablist">"#;
            for (v, l) in [("default", "默认"), ("allow", "放行"), ("block", "拦截")] {
                h += &format!(r#"<button class="seg-btn{}" data-act="app-rule" data-arg="{}|{}|{v}">{l}</button>"#,
                    if rule == v { " on" } else { "" }, he(&a.pkg), he(&a.uid));
            }
            h += "</div></div>";
        }
        h += "</div>";
        if apps.len() > 5 {
            h += &btn("app-expand", "",
                &if s.app_limit >= apps.len() { "收起".into() }
                 else { format!("展开更多（{}/{}）", (s.app_limit + 30).min(apps.len()), apps.len()) },
                "wide", false);
        }
    }
    h += r#"<p class="hint">整体放行：该应用流量不拦截。整体拦截：该应用连接全拦（含直连 IP）。硬限制：系统代发 DNS（netd）认不出是哪个应用，放行靠已学习域名同步兜底；连接/IP 层按 uid 认准。共享 uid 同档；双开独立 uid 分开设。约 2 秒生效。</p></section>"#;
    h
}

fn render_settings(s: &State, st: &KV, theme_mode: &str, panel_bg: &str, bg_op: f64, bg_bl: f64) -> String {
    let on = |k: &str| st.get(k).map(|x| x.as_str()) == Some("1");
    let mut h = sect("外观");
    h += r#"<section class="card"><b>主题模式</b>"#;
    h += &seg("theme", theme_mode, &[("auto", "跟随系统"), ("light", "浅色"), ("dark", "深色"), ("oled", "纯黑")]);
    h += r#"<b class="mt">背景</b><div class="bg-grid">"#;
    for (name, label, grad) in [
        ("none", "无", "var(--field)"), ("aurora", "极光", "linear-gradient(140deg,#a8d8ff,#c9f2e4,#e3d7ff)"),
        ("sunset", "晚霞", "linear-gradient(140deg,#ffd9a0,#ffb3c1,#c3b2ff)"),
        ("ocean", "深海", "linear-gradient(140deg,#7fd4f7,#4a90d9,#274b8f)"),
        ("forest", "森系", "linear-gradient(140deg,#cdeac0,#7fb069,#2d5a3d)"),
        ("graphite", "石墨", "linear-gradient(140deg,#cfd6df,#8a94a6,#454e5e)"),
    ] {
        h += &format!(r#"<button class="bg-opt{}" data-act="bg" data-arg="{name}" aria-pressed="{}">
<span style="background:{grad}"></span>{label}</button>"#,
            if panel_bg == name { " on" } else { "" }, panel_bg == name);
    }
    let custom = s.ls.get("nora_bg_custom").cloned().unwrap_or_default();
    h += &format!(r#"<button class="bg-opt{}" data-act="bg-custom" aria-pressed="{}"><span{}></span>自定义</button>"#,
        if panel_bg == "custom" { " on" } else { "" }, panel_bg == "custom",
        if custom.is_empty() { " style=\"background:var(--field)\"".into() }
        else { format!(" style=\"background:url({}) center/cover\"", he(&custom)) });
    h += "</div>";
    h += &format!(r#"<div class="slider-row"><label>背景不透明度 <output id="label-opacity">{}%</output></label>
<input type="range" min="0" max="100" step="1" value="{}" data-act="slider" data-arg="opacity">{}</div>"#,
        bg_op.round() as i64, bg_op.round() as i64, btn("slider-save", "opacity", "保存不透明度", "wide", false));
    h += &format!(r#"<div class="slider-row"><label>背景模糊 <output id="label-blur">{}%</output></label>
<input type="range" min="0" max="100" step="1" value="{}" data-act="slider" data-arg="blur">{}</div>"#,
        bg_bl.round() as i64, bg_bl.round() as i64, btn("slider-save", "blur", "保存模糊", "wide", false));
    let card_op = s.slider_card.unwrap_or_else(||
        s.ls.get("nora_card_opacity").and_then(|v| v.parse::<f64>().ok())
            .filter(|v| (10.0..=100.0).contains(v)).unwrap_or(100.0));
    h += &format!(r#"<div class="slider-row"><label>卡片不透明度 <output id="label-card">{}%</output></label>
<input type="range" min="10" max="100" step="1" value="{}" data-act="slider" data-arg="card" aria-label="卡片不透明度">{}</div>"#,
        card_op.round() as i64, card_op.round() as i64, btn("slider-save", "card", "保存卡片不透明度", "wide", false));
    h += r#"<p class="hint">点「自定义」从相册选图，只存本机面板。</p>"#;
    h += &format!(r#"<div class="rows"><div class="row">{icon}<div class="row-main"><div class="row-title">界面动画</div></div>
<label class="sw"><input type="checkbox" data-act="anim"{}><span></span></label></div></div></section>"#,
        if pending_get("anim").unwrap_or(s.anim) { " checked" } else { "" },
        icon = icon(I_PLAY, "#e11d48"));
    h += &sect("日志");
    h += r#"<section class="card rows">"#;
    h += &switch_row(I_FILE, "#d97706", "运行日志", "", on("logging"), "LOGGING");
    h += &switch_row(I_FILE, "#475569", "连接明细", "", on("conn_log"), "CONN_LOG");
    h += r#"</section><p class="hint pad">日志不在面板显示，排查问题用「诊断导出」打包。</p>"#;
    h += &sect("备份与恢复");
    h += r#"<section class="card"><div class="btns nora-two-rows">"#;
    h += &btn("backup", "", "备份到 Downloads", "", !s.busy.is_empty());
    h += &btn("restore", "", "从 Downloads 恢复", "", !s.busy.is_empty());
    h += "</div></section>";
    h += &sect("网络修复");
    h += r#"<section class="card"><div class="rows">"#;
    h += &switch_row(I_GLOBE, "#0e7490", "私人 DNS 自动切换到自动",
        "开机和每分钟检查，不是自动就切回并清主机名", on("private_dns_auto"), "PRIVATE_DNS_AUTO");
    h += "</div>";
    h += &btn("clear-private", "", "清私人 DNS 主机名", "wide", !s.busy.is_empty());
    h += r#"<div class="rows">"#;
    h += &switch_row(I_WIFI, "#3482ff", "WiFi 无互联网修复",
        "探测地址改国内直达，防概率误报无法访问互联网", on("wifi_captive_fix"), "WIFI_CAPTIVE_FIX");
    h += "</div></section>";
        h += &sect("AI 自学习");
    h += r#"<section class="card"><div class="rows">"#;
    h += &switch_row(I_GLOBE, "#7c3aed", "AI 自学习打分拦截",
        "名单没收录的新广告域按打分拦，业务域不拦，越用越准", on("learn_ai"), "LEARN_AI");
    h += "</div>";
    {
        let g = |k: &str| st.get(k).cloned().unwrap_or_default();
        let (samples, blocks, entries) = (g("learnai_samples"), g("learnai_blocks"), g("learnai_entries"));
        h += &format!(r#"<p class="hint pad">已学样本 {} · AI 拦截 {} · 记住域名 {}</p>"#,
            if samples.is_empty() { "0".into() } else { samples },
            if blocks.is_empty() { "0".into() } else { blocks },
            if entries.is_empty() { "0".into() } else { entries });
        for i in 1..=5 {
            let t = g(&format!("learnai_top{i}"));
            if !t.is_empty() {
                h += &format!(r#"<p class="hint pad">{}</p>"#, he(&t));
            }
        }
    }
    h += &btn("learnai-clear", "", "清空自学习", "wide", !s.busy.is_empty());
    h += "</section>";
    h += &sect("诊断自检");
    h += r#"<section class="card"><div class="card-head"><b>诊断导出</b>"#;
    h += &btn("diag-export", "", "打包现场", "sm", !s.busy.is_empty());
    h += "</div>";
    h += &btn("clear-dns", "", "清理 DNS 缓存", "wide", !s.busy.is_empty());
    h += "</section>";
    h += r#"<section class="card"><div class="card-head"><b>规则与状态自检</b>"#;
    h += &btn("self-recheck", "", "重新检查", "sm", false);
    h += "</div>";
    if let Some(selfkv) = &s.selfkv {
        for (k, label) in [("version", "版本"), ("rules", "规则"), ("queues", "队列"), ("blocklist", "黑名单"),
            ("doh", "DoH"), ("dot", "DoT"), ("config", "配置"), ("cloud", "云端"),
            ("daemon", "守护"), ("chains", "链"), ("bypass", "旁路"), ("ipblk", "IP层"),
            ("captive", "探测"), ("box", "Box"), ("power", "耗电"), ("learnai", "自学习")] {
            let v = selfkv.get(&format!("check_{k}")).map(|x| x.as_str());
            let (cls, txt) = match v { Some("ok") => ("ok", "正常"), Some("fail") => ("fail", "异常"),
                Some("warn") => ("warn-c", "警告"), _ => ("skip-c", "跳过") };
            let reason = selfkv.get(&format!("reason_{k}")).map(|x| x.as_str())
                .filter(|x| !x.is_empty())
                .unwrap_or(if v.is_none() { "旧守护无此项" } else { "" });
            h += &format!(r#"<div class="self-row"><span class="dot {cls}"></span><span class="self-label">{label}</span>
<span class="{cls}">{txt}</span><span class="self-reason" title="{}">{}</span></div>"#,
                he(reason), he(reason));
        }
    } else { h += &skeleton(4); }
    h += "</section>";
    h += &sect("危险操作");
    h += r#"<section class="card">"#;
    h += &btn("clear-cloud", "", "清空云端规则", "danger", !s.busy.is_empty());
    h += r#"<p class="hint">清空后必须重新「立即更新」才会恢复规则。</p></section>"#;
    h
}

// ---------- wasm 导出 ----------
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}
#[no_mangle]
pub extern "C" fn dealloc(p: *mut u8, len: usize) {
    if !p.is_null() && len > 0 { unsafe { drop(Vec::from_raw_parts(p, 0, len)); } }
}
fn read_str(p: *const u8, len: usize) -> String {
    if p.is_null() || len == 0 { return String::new(); }
    String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(p, len) }).into_owned()
}
fn ret_actions(a: Actions) -> u64 {
    let v = a.0;
    let len = v.len();
    let p = v.as_ptr() as u64;
    std::mem::forget(v);
    (p << 32) | (len as u64)
}
#[no_mangle]
pub extern "C" fn panel_init(p: *const u8, len: usize) -> u64 {
    // payload: now\tbridge\ttzmin\nkey\tescaped-value...
    let text = read_str(p, len);
    let a = with_state(|s| {
        let mut lines = text.lines();
        if let Some(first) = lines.next() {
            let f: Vec<&str> = first.split('\t').collect();
            s.now = f.first().and_then(|v| v.parse().ok()).unwrap_or(0);
            *NOW_MS.lock().unwrap() = s.now;
            s.bridge = f.get(1).map(|v| *v == "1").unwrap_or(false);
            if let Some(tz) = f.get(2).and_then(|v| v.parse::<i64>().ok()) {
                *TZ_MIN.lock().unwrap() = tz;
            }
        }
        s.boot_at = s.now;
        for line in lines {
            if let Some(i) = line.find('\t') {
                s.ls.insert(line[..i].into(), unesc(&line[i + 1..]));
            }
        }
        s.recent_app = s.ls.get("nora_recent_app").map(|v| v != "0").unwrap_or(true);
        s.anim = s.ls.get("nora_anim").map(|v| v != "0").unwrap_or(true);
        if let Some(v) = s.ls.get("nora_recent_expanded").cloned() {
            // JSON 字符串数组，简单解析（键无特殊字符时精确）
            let mut cur = String::new(); let mut in_str = false; let mut esc = false;
            for c in v.chars() {
                if esc { cur.push(c); esc = false; }
                else if c == '\\' && in_str { esc = true; }
                else if c == '"' {
                    if in_str { s.recent_expanded.insert(cur.clone()); cur.clear(); }
                    in_str = !in_str;
                } else if in_str { cur.push(c); }
            }
        }
        s.custom_url = s.ls.get("nora_custom_src_url").cloned().unwrap_or_default();
        s.custom_kind = s.ls.get("nora_custom_src_kind").cloned().unwrap_or_else(|| "block".into());
        if let Some(snap) = s.ls.get("nora_core_snap").cloned() {
            if snap.contains("running=") || snap.contains("enabled=") {
                let mut secs = Sections::new();
                secs.insert("status".into(), snap);
                s.core = Some(secs);
            }
        }
        if let Some(obs) = s.ls.get("nora_observe_snap").cloned() {
            if !obs.is_empty() {
                let mut secs = Sections::new();
                secs.insert("observe".into(), obs);
                s.tools = Some(secs);
            }
        }
        let mut a = Actions::new();
        if s.bridge { load_core(&mut a, s, true); }
        a.html(s);
        a
    });
    ret_actions(a)
}
#[no_mangle]
pub extern "C" fn panel_event(p: *const u8, len: usize) -> u64 {
    // kind\tact\targ\tvalue(escaped) ; 首行 now
    let text = read_str(p, len);
    let a = with_state(|s| {
        let mut lines = text.splitn(2, '\n');
        s.now = lines.next().and_then(|v| v.parse().ok()).unwrap_or(s.now);
        *NOW_MS.lock().unwrap() = s.now;
        let body = lines.next().unwrap_or("");
        let f: Vec<&str> = body.splitn(4, '\t').collect();
        on_event(s, f.first().copied().unwrap_or(""), f.get(1).copied().unwrap_or(""),
            f.get(2).copied().unwrap_or(""), &unesc(f.get(3).copied().unwrap_or("")))
    });
    ret_actions(a)
}
#[no_mangle]
pub extern "C" fn panel_exec_result(p: *const u8, len: usize) -> u64 {
    // now\nid\terrno\nstdout\n@@stderr@@\nstderr  (stdout/stderr 原样)
    let text = read_str(p, len);
    let a = with_state(|s| {
        let mut parts = text.splitn(3, '\n');
        s.now = parts.next().and_then(|v| v.parse().ok()).unwrap_or(s.now);
        *NOW_MS.lock().unwrap() = s.now;
        let meta = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let mf: Vec<&str> = meta.split('\t').collect();
        let id: u32 = mf.first().and_then(|v| v.parse().ok()).unwrap_or(0);
        let errno: i32 = mf.get(1).and_then(|v| v.parse().ok()).unwrap_or(1);
        let (stdout, stderr) = match rest.split_once("\n@@stderr@@\n") {
            Some((o, e)) => (o, e), None => (rest, ""),
        };
        on_exec(s, id, errno, stdout, stderr)
    });
    ret_actions(a)
}
#[no_mangle]
pub extern "C" fn panel_tick(now: i64) -> u64 {
    let a = with_state(|s| { s.now = now; *NOW_MS.lock().unwrap() = now; tick(s) });
    ret_actions(a)
}
