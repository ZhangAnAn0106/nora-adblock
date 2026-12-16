//! BoxProxy core detection, port of Go boxproxy.go.
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const BOX_PROXY_STATE_FILE: &str = "boxproxy.state";
const BOX_PID_FILE: &str = "/data/adb/box/run/box.pid";
const BOX_BIN_PREFIX: &str = "/data/adb/box/bin/";
const PROC_ROOT: &str = "/proc";
const BOX_APP_CORE_MARKER: &str = "com.boxproxy.box/files/box/";

fn pid_file_running() -> bool {
    let Ok(b) = std::fs::read(BOX_PID_FILE) else { return false };
    let Ok(pid) = String::from_utf8_lossy(&b).trim().parse::<i32>() else { return false };
    if pid <= 0 {
        return false;
    }
    let Ok(cmdline) = std::fs::read(format!("{PROC_ROOT}/{pid}/cmdline")) else { return false };
    let argv0 = cmdline.split(|c| *c == 0).next().unwrap_or(&[]);
    String::from_utf8_lossy(argv0).starts_with(BOX_BIN_PREFIX)
}

fn is_shell_name(name: &str) -> bool {
    matches!(name, "grep" | "sh" | "bash" | "mksh" | "toybox" | "busybox")
}

fn proc_exe_base(proc_dir: &Path) -> String {
    match std::fs::read_link(proc_dir.join("exe")) {
        Ok(t) => {
            let s = t.to_string_lossy().to_string();
            let s = s.strip_suffix(" (deleted)").unwrap_or(&s).to_string();
            crate::util::basename(&s).to_string()
        }
        Err(_) => String::new(),
    }
}

fn box_app_core_process_ok(proc_dir: &Path) -> bool {
    let Ok(b) = std::fs::read(proc_dir.join("status")) else { return false };
    let mut root = false;
    for line in String::from_utf8_lossy(&b).lines() {
        if !line.starts_with("Uid:") {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        root = f.len() >= 3 && f[1] == "0" && f[2] == "0";
        break;
    }
    if !root {
        return false;
    }
    !is_shell_name(&proc_exe_base(proc_dir))
}

fn proc_starttime(proc_dir: &Path) -> String {
    let Ok(b) = std::fs::read(proc_dir.join("stat")) else { return String::new() };
    let s = String::from_utf8_lossy(&b);
    let Some(i) = s.rfind(')') else { return String::new() };
    let f: Vec<&str> = s[i + 1..].split_whitespace().collect();
    if f.len() <= 19 {
        return String::new();
    }
    f[19].to_string()
}

fn box_app_core_pid_ok(proc_dir: &Path) -> bool {
    let Ok(b) = std::fs::read(proc_dir.join("cmdline")) else { return false };
    let argv0 = b.split(|c| *c == 0).next().unwrap_or(&[]);
    if is_shell_name(crate::util::basename(&String::from_utf8_lossy(argv0))) {
        return false;
    }
    b.windows(BOX_APP_CORE_MARKER.len()).any(|w| w == BOX_APP_CORE_MARKER.as_bytes())
        && box_app_core_process_ok(proc_dir)
}

static BOX_CORE_CACHE: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));

fn box_app_core_running() -> bool {
    let (cached_pid, cached_start) = BOX_CORE_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !cached_pid.is_empty() {
        let proc_dir = PathBuf::from(format!("{PROC_ROOT}/{cached_pid}"));
        if box_app_core_pid_ok(&proc_dir)
            && (cached_start.is_empty() || proc_starttime(&proc_dir) == cached_start)
        {
            return true;
        }
    }
    let Ok(entries) = std::fs::read_dir(PROC_ROOT) else { return false };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.is_empty() || !name.as_bytes()[0].is_ascii_digit() {
            continue;
        }
        let proc_dir = PathBuf::from(format!("{PROC_ROOT}/{name}"));
        if box_app_core_pid_ok(&proc_dir) {
            let start = proc_starttime(&proc_dir);
            *BOX_CORE_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = (name, start);
            return true;
        }
    }
    *BOX_CORE_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = (String::new(), String::new());
    false
}

pub fn detect_box_proxy_detail() -> (bool, &'static str) {
    if pid_file_running() {
        return (true, "box.pid");
    }
    if box_app_core_running() {
        return (true, "app-core");
    }
    if Path::new(BOX_PID_FILE).exists() {
        return (false, "box.pid-stale");
    }
    if Path::new("/data/adb/box").exists() {
        return (false, "core-stopped");
    }
    (false, "no-core")
}

pub fn box_proxy_word(present: bool) -> &'static str {
    if present { "present" } else { "absent" }
}
pub fn exemptions_word(present: bool) -> &'static str {
    if present { "on" } else { "off" }
}

pub fn write_box_proxy_state(dir: &Path, present: bool) {
    let content = format!(
        "boxproxy={}\nexemptions={}\nchecked={}\n",
        box_proxy_word(present),
        exemptions_word(present),
        crate::tz::format_local(crate::sys::now_unix())
    );
    let _ = std::fs::write(dir.join(BOX_PROXY_STATE_FILE), content);
}

pub fn read_box_proxy_state(dir: &Path) -> (bool, bool) {
    let Ok(b) = std::fs::read(dir.join(BOX_PROXY_STATE_FILE)) else {
        return (false, false);
    };
    for line in String::from_utf8_lossy(&b).lines() {
        if let Some(v) = line.strip_prefix("boxproxy=") {
            return (v.trim() == "present", true);
        }
    }
    (false, false)
}
