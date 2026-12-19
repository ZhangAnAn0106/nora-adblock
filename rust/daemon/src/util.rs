//! Shared helpers: file signatures, atomic writes, Go-format rendering
//! for log lines, /proc identity checks.
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct FileSig {
    pub exists: bool,
    pub mtime_ns: i128,
    pub size: u64,
}

impl FileSig {
    pub fn equal(&self, o: &FileSig) -> bool {
        self == o
    }
}

pub fn stat_sig(path: &Path) -> FileSig {
    match std::fs::metadata(path) {
        Ok(m) => FileSig {
            exists: true,
            mtime_ns: m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
            size: m.len(),
        },
        Err(_) => FileSig::default(),
    }
}

/// Atomic write, mode 0644. r201: 与 mode 版同走唯一 tmp 名
/// (旧 pid 后缀同进程多线程并发写同文件会撕裂) + fsync。
pub fn write_file_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    write_file_atomic_mode(path, body, 0o644)
}

/// Unique-tmp atomic write with mode (app_domains 0600 path): O_EXCL
/// random-ish suffix so a pre-planted symlink cannot redirect it.
pub fn write_file_atomic_mode(path: &Path, body: &[u8], mode: u32) -> std::io::Result<()> {
    // r222: 子目录布局, 写前确保父目录存在 (lists/run/log)。
    crate::paths::ensure_parent(path);
    let dir = path.parent().unwrap_or(Path::new("."));
    let base = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    for attempt in 0..16u32 {
        let suffix = (crate::sys::now_unix_ms() as u64)
            .wrapping_mul(2654435761)
            .wrapping_add(attempt as u64 * 97 + crate::sys::getpid_safe() as u64);
        let tmp = dir.join(format!("{base}.tmp-{suffix:08x}"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        match opts.open(&tmp) {
            Ok(mut f) => {
                let r = f.write_all(body).and_then(|_| {
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
                    // r201: fsync 文件+目录, 强杀/断电后状态文件不变零长。
                    let _ = f.sync_all();
                    drop(f);
                    std::fs::rename(&tmp, path)?;
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                    Ok(())
                });
                if r.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                return r;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::from_raw_os_error(crate::sys::EEXIST))
}

/// Read file only if its signature is stable across the read (Go
/// readFileStable): returns (bytes, sig) or None after retries.
pub fn read_file_stable(path: &Path, retries: usize) -> Option<(Vec<u8>, FileSig)> {
    for _ in 0..retries.max(1) {
        let before = stat_sig(path);
        if !before.exists {
            return None;
        }
        let body = std::fs::read(path).ok()?;
        let after = stat_sig(path);
        if before.equal(&after) {
            return Some((body, after));
        }
    }
    None
}

pub fn read_text_lossy(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Go %q for a string (double-quoted, escapes). Approximation good for
/// the ASCII paths/values the daemon logs.
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go %v for []int / []uint32: "[0 10381]".
pub fn go_list_int<T: std::fmt::Display>(v: &[T]) -> String {
    let parts: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", parts.join(" "))
}

/// Go %v for []string: "[a b]".
pub fn go_list_str(v: &[String]) -> String {
    format!("[{}]", v.join(" "))
}

pub fn bool_str(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

pub fn bool_int(b: bool) -> i32 {
    if b { 1 } else { 0 }
}

/// /proc/<pid>/stat starttime (field 22). comm may contain spaces/parens:
/// fields after the last ')' start at field 3 (state).
pub fn proc_starttime(pid: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest = &text[close + 2..];
    // rest fields: state(3) ppid(4) ... starttime is field 22 => index 19.
    rest.split_whitespace().nth(19)?.parse().ok()
}

pub fn proc_cmdline(pid: i32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let mut parts: Vec<String> = raw
        .split(|b| *b == 0)
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    while parts.last().map(|s| s.is_empty()).unwrap_or(false) {
        parts.pop();
    }
    Some(parts)
}

pub fn basename(p: &str) -> &str {
    match p.rfind('/') {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// Look up an executable: path with slash used directly; else PATH, then
/// Android fallbacks (Go detach lookPath / iptables lookup share this).
pub fn look_path(name: &str) -> Option<PathBuf> {
    let is_exec = |p: &Path| -> bool {
        std::fs::metadata(p)
            .map(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if name.contains('/') {
        let p = PathBuf::from(name);
        return is_exec(&p).then_some(p);
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if dir.is_empty() {
                continue;
            }
            let p = Path::new(dir).join(name);
            if is_exec(&p) {
                return Some(p);
            }
        }
    }
    for dir in ["/system/bin", "/system/xbin", "/bin", "/usr/bin"] {
        let p = Path::new(dir).join(name);
        if is_exec(&p) {
            return Some(p);
        }
    }
    None
}

/// Trim ASCII whitespace like Go strings.TrimSpace for the values we
/// parse (config lines, file fields). Unicode spaces are not expected.
pub fn trim_space(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii_whitespace())
}

/// 自身可执行路径：安装替换二进制后，运行中进程 /proc/self/exe
/// 带 " (deleted)" 后缀，直接 exec 必 ENOENT（r152 诊断守护拉不起）。
/// 去后缀后存在则用它（新二进制同路径），否则退 fallback。
pub fn self_exe_path(fallback: &Path) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.to_string_lossy();
        let clean = s.strip_suffix(" (deleted)").unwrap_or(&s);
        let p = PathBuf::from(clean);
        if p.is_file() {
            return p;
        }
    }
    fallback.to_path_buf()
}
pub fn self_exe_string(fallback: &Path) -> String {
    self_exe_path(fallback).to_string_lossy().into_owned()
}
