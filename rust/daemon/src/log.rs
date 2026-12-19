//! logf port: LOGGING gate (both sinks), 60s identical-message
//! suppression (256-key cap), daemon.log append + 512KiB rotation,
//! clock-not-ready stamp before 2024. Log line texts are an interface
//! (shell greps anchors) — callers pass the exact Go format strings.
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

pub static LOGGING_ON: AtomicBool = AtomicBool::new(true);
pub const MAX_LOG_BYTES: u64 = 512 << 10;
const SUPPRESS_WINDOW_SECS: i64 = 60;
const SUPPRESS_MAX_KEYS: usize = 256;

static PROC_START_MONO: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
static LOG_MU: Mutex<()> = Mutex::new(());
static SUPPRESS: Mutex<Option<HashMap<String, (i64, u64)>>> = Mutex::new(None);

pub fn set_logging(on: bool) {
    LOGGING_ON.store(on, Ordering::Relaxed);
}
pub fn logging_on() -> bool {
    LOGGING_ON.load(Ordering::Relaxed)
}

fn proc_start_mono() -> u64 {
    *PROC_START_MONO.get_or_init(crate::sys::mono_secs)
}

pub fn rotate_if_large(path: &Path, max: u64) {
    if let Ok(m) = std::fs::metadata(path) {
        if m.len() > max {
            let mut bak = path.as_os_str().to_owned();
            bak.push(".1");
            let _ = std::fs::rename(path, std::path::PathBuf::from(bak));
        }
    }
}

fn format_log_timestamp(epoch: i64) -> String {
    let (y, ..) = crate::tz::local_parts(epoch);
    if y < 2024 {
        let up = crate::sys::mono_secs().saturating_sub(proc_start_mono());
        return format!("clock-not-ready(+{up}s)");
    }
    crate::tz::format_local(epoch)
}

/// Returns Some(msg to emit) or None when suppressed.
fn should_emit(msg: &str, now: i64) -> Option<String> {
    let mut guard = SUPPRESS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some(e) = map.get_mut(msg) {
        if now - e.0 < SUPPRESS_WINDOW_SECS {
            e.1 += 1;
            return None;
        }
        let summary = if e.1 > 0 {
            format!("(suppressed {} repeats of: {}) ", e.1, msg)
        } else {
            String::new()
        };
        e.0 = now;
        e.1 = 0;
        return Some(format!("{summary}{msg}"));
    }
    if map.len() >= SUPPRESS_MAX_KEYS {
        map.retain(|_, v| now - v.0 < SUPPRESS_WINDOW_SECS);
        if map.len() >= SUPPRESS_MAX_KEYS {
            map.clear();
        }
    }
    map.insert(msg.to_string(), (now, 0));
    Some(msg.to_string())
}

pub fn log_msg(msg: String) {
    if !logging_on() {
        return;
    }
    let now = crate::sys::now_unix();
    let Some(msg) = should_emit(&msg, now) else {
        return;
    };
    let _ = writeln!(std::io::stderr(), "nora-adblockd: {msg}");
    let _guard = LOG_MU.lock().unwrap_or_else(|e| e.into_inner());
    let path = crate::paths::data_dir().join("log/daemon.log");
    crate::paths::ensure_parent(&path);
    rotate_if_large(&path, MAX_LOG_BYTES);
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(&path) {
        let _ = writeln!(f, "{} {}", format_log_timestamp(crate::sys::now_unix()), msg);
    }
}

#[macro_export]
macro_rules! logf {
    ($($arg:tt)*) => {
        $crate::log::log_msg(format!($($arg)*))
    };
}
