//! --detach / --bounded, port of Go detach.go (r68/r70/r75 semantics:
//! close every non-CLOEXEC inherited fd incl. manager pipe fd>=10).
use crate::sys;
use std::ffi::CString;

fn exec_cmd(path: &std::path::Path, args: &[String]) -> i32 {
    let cpath = match CString::new(path.as_os_str().as_encoded_bytes()) {
        Ok(c) => c,
        Err(_) => return 127,
    };
    let cargs: Vec<CString> = args
        .iter()
        .filter_map(|a| CString::new(a.as_bytes()).ok())
        .collect();
    if cargs.len() != args.len() {
        return 127;
    }
    let mut argv: Vec<*const u8> = cargs.iter().map(|c| c.as_ptr() as *const u8).collect();
    argv.push(std::ptr::null());
    let env: Vec<CString> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let mut s = k.as_encoded_bytes().to_vec();
            s.push(b'=');
            s.extend_from_slice(v.as_encoded_bytes());
            CString::new(s).ok()
        })
        .collect();
    let mut envp: Vec<*const u8> = env.iter().map(|c| c.as_ptr() as *const u8).collect();
    envp.push(std::ptr::null());
    unsafe {
        sys::execve(cpath.as_ptr() as *const u8, argv.as_ptr(), envp.as_ptr());
    }
    127
}

fn open_fd(path: &str, flags: i32) -> i32 {
    let Ok(c) = CString::new(path) else { return -1 };
    unsafe { sys::open(c.as_ptr() as *const u8, flags, 0o644i32) }
}

fn dup2_to(fd: i32, target: i32) {
    if fd >= 0 {
        unsafe { sys::dup2(fd, target) };
    }
}

pub fn detach_should_close(flags: u32, flags_ok: bool, target: &str) -> bool {
    if flags_ok {
        flags & 0o2000000 == 0
    } else {
        target.starts_with("pipe:") || target.starts_with("socket:")
    }
}

fn close_inherited_for_exec() {
    let mut fds = Vec::new();
    for fd in sys::list_fds() {
        if fd <= 2 {
            continue;
        }
        match sys::fdinfo_flags(fd) {
            Some(flags) => {
                if detach_should_close(flags, true, "") {
                    fds.push(fd);
                }
            }
            None => {
                let target = sys::fd_link(fd);
                if detach_should_close(0, false, &target) {
                    fds.push(fd);
                }
            }
        }
    }
    for fd in fds {
        unsafe { sys::close(fd) };
    }
}

/// closeInheritedFDs for daemon run(): pipe:/socket: fd>2 close;
/// fd 0/1/2 若是管理器管道也改指 /dev/null（r133）。diag
/// 2026-12-17 15:34 install-watch 证 ksud/安装 shell 已退出、
/// 无占位进程、killed=0，标题仍停——剩下管理器 root shell 作业
/// 收尾被占。长驻进程从面板/service 拉起时 fd0/1/2 可能就是
/// 管理器 shell 管道，旧版只关 fd>2 把它们留一辈子；stdin 管道
/// 还可能被子进程读走 libsu 的 END_CMD 标记。日志文件 fd 不动。
pub fn close_inherited_fds() {
    let mut fds = Vec::new();
    for fd in sys::list_fds() {
        if fd <= 2 {
            continue;
        }
        let target = sys::fd_link(fd);
        if target.starts_with("pipe:") || target.starts_with("socket:") {
            fds.push(fd);
        }
    }
    for fd in fds {
        unsafe { sys::close(fd) };
    }
    for fd in 0..=2 {
        let target = sys::fd_link(fd);
        if target.starts_with("pipe:") || target.starts_with("socket:") {
            let devnull = open_fd("/dev/null", sys::O_RDWR);
            if devnull >= 0 {
                dup2_to(devnull, fd);
                if devnull > 2 {
                    unsafe { sys::close(devnull) };
                }
            }
        }
    }
}

pub fn detach_cmd(args: &[String]) -> i32 {
    let mut log_path = String::new();
    let mut rest: &[String] = args;
    while !rest.is_empty() {
        if rest[0] == "--log" && rest.len() > 1 {
            log_path = rest[1].clone();
            rest = &rest[2..];
            continue;
        }
        if rest[0] == "--" {
            rest = &rest[1..];
        }
        break;
    }
    if rest.is_empty() {
        return 2;
    }
    let Some(path) = crate::util::look_path(&rest[0]) else {
        return 127;
    };
    unsafe { sys::setsid() };
    let devnull = open_fd("/dev/null", sys::O_RDWR);
    if devnull >= 0 {
        dup2_to(devnull, 0);
        if log_path.is_empty() {
            dup2_to(devnull, 1);
            dup2_to(devnull, 2);
        }
    }
    if !log_path.is_empty() {
        let lf = open_fd(&log_path, sys::O_CREAT | sys::O_WRONLY | sys::O_APPEND);
        if lf >= 0 {
            dup2_to(lf, 1);
            dup2_to(lf, 2);
        }
    }
    close_inherited_for_exec();
    exec_cmd(&path, rest)
}

pub fn bounded_cmd(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let Ok(secs) = args[0].parse::<i64>() else { return 2 };
    if secs <= 0 {
        return 2;
    }
    let mut rest: &[String] = &args[1..];
    let mut log_path = String::new();
    while !rest.is_empty() {
        if rest[0] == "--log" && rest.len() > 1 {
            log_path = rest[1].clone();
            rest = &rest[2..];
            continue;
        }
        if rest[0] == "--" {
            rest = &rest[1..];
        }
        break;
    }
    if rest.is_empty() {
        return 2;
    }
    let Some(path) = crate::util::look_path(&rest[0]) else {
        return 127;
    };
    for fd in sys::list_fds() {
        if fd > 2 {
            sys::set_cloexec(fd, true);
        }
    }
    let pid = unsafe { sys::fork() };
    if pid < 0 {
        return 127;
    }
    if pid == 0 {
        unsafe { sys::setsid() };
        let devnull = open_fd("/dev/null", sys::O_RDWR);
        dup2_to(devnull, 0);
        let mut out = devnull;
        if !log_path.is_empty() && log_path != "/dev/null" {
            let lf = open_fd(&log_path, sys::O_CREAT | sys::O_WRONLY | sys::O_TRUNC);
            if lf >= 0 {
                out = lf;
            }
        }
        dup2_to(out, 1);
        dup2_to(out, 2);
        let rc = exec_cmd(&path, rest);
        unsafe { sys::_exit(rc) };
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs as u64);
    loop {
        let mut status: i32 = 0;
        let r = unsafe { sys::waitpid(pid, &mut status, sys::WNOHANG) };
        if r == pid {
            if status & 0x7f == 0 {
                return (status >> 8) & 0xff;
            }
            return -1; // Go ExitCode() for signal-killed
        }
        if std::time::Instant::now() >= deadline {
            unsafe { sys::kill(-pid, sys::SIGTERM) };
            let kill_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
            loop {
                let mut st: i32 = 0;
                let r = unsafe { sys::waitpid(pid, &mut st, sys::WNOHANG) };
                if r == pid {
                    return 124;
                }
                if std::time::Instant::now() >= kill_deadline {
                    unsafe { sys::kill(-pid, sys::SIGKILL) };
                    let mut st: i32 = 0;
                    unsafe { sys::waitpid(pid, &mut st, 0) };
                    return 124;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

// r132: 安装标题停「刷写中」判别+清占位。日志 Done/成功齐全、
// 旧守护/链/残留/包结构全排除后, 剩下两类: (1) 非模块路径进程
// (curl/sleep/sh -c 等 cmdline 不带模块路径) 占管理器管道 fd;
// (2) ksud 成功打印后 regenerate_preinit 等后段挂住。customize
// late-load 时经 --detach 拉起本 watcher: 按管道 inode 精确找占位
// 进程(排除祖先链/ksud/管理器/非 root), TERM->KILL; 同时周期
// 快照 ksud/管理器进程状态落 .install-watch.log 供诊断定性。
fn proc_cmdline(pid: i32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|c| *c == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default()
}

fn proc_uid_state_ppid(pid: i32) -> (i64, String, i32) {
    let mut uid = -1i64;
    let mut state = String::new();
    let mut ppid = 0i32;
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in s.lines() {
            if let Some(v) = line.strip_prefix("Uid:") {
                uid = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(-1);
            } else if let Some(v) = line.strip_prefix("State:") {
                state = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("PPid:") {
                ppid = v.trim().parse().unwrap_or(0);
            }
        }
    }
    (uid, state, ppid)
}

fn pipe_holders(targets: &[String]) -> Vec<(i32, Vec<i32>)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        let mut hit = Vec::new();
        for f in fds.flatten() {
            if let Ok(link) = std::fs::read_link(f.path()) {
                if targets.iter().any(|t| link.to_string_lossy() == *t) {
                    if let Some(n) = f.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                        hit.push(n);
                    }
                }
            }
        }
        if !hit.is_empty() {
            out.push((pid, hit));
        }
    }
    out.sort();
    out
}

fn snapshot_ksu(tag: &str) {
    let Ok(rd) = std::fs::read_dir("/proc") else { return };
    let mut rows = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let cmd = proc_cmdline(pid);
        if cmd.contains("ksud") || cmd.contains("kernelsu") || cmd.contains("install-watch") {
            let (uid, state, ppid) = proc_uid_state_ppid(pid);
            rows.push(format!("pid={pid} ppid={ppid} uid={uid} state={state} cmd={cmd}"));
        }
    }
    rows.sort();
    println!("snapshot {tag} ksu_procs={}", rows.len());
    for r in rows {
        println!("  {r}");
    }
}

pub fn install_watch_cmd(args: &[String]) -> i32 {
    let mut targets: Vec<String> = Vec::new();
    let mut exclude: Vec<i32> = vec![std::process::id() as i32];
    let mut secs: u64 = 90;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--secs" && i + 1 < args.len() {
            secs = args[i + 1].parse().unwrap_or(90).clamp(5, 600);
            i += 2;
        } else if a.starts_with("pipe:") {
            if !targets.contains(a) {
                targets.push(a.clone());
            }
            i += 1;
        } else if let Ok(p) = a.parse::<i32>() {
            exclude.push(p);
            i += 1;
        } else {
            i += 1;
        }
    }
    if targets.is_empty() {
        println!("install-watch: no pipe target, exit");
        return 2;
    }
    println!(
        "install-watch start targets={:?} exclude={:?} secs={secs}",
        targets, exclude
    );
    snapshot_ksu("t0");
    let start = std::time::Instant::now();
    let mut term_at: std::collections::HashMap<i32, std::time::Instant> = Default::default();
    let mut last_snap = 0u64;
    loop {
        let elapsed = start.elapsed().as_secs();
        if elapsed >= secs {
            break;
        }
        if elapsed >= last_snap + 15 {
            last_snap = elapsed;
            snapshot_ksu(&format!("t{elapsed}"));
        }
        for (pid, fds) in pipe_holders(&targets) {
            if exclude.contains(&pid) {
                continue;
            }
            let cmd = proc_cmdline(pid);
            let (uid, state, ppid) = proc_uid_state_ppid(pid);
            if uid != 0
                || cmd.contains("ksud")
                || cmd.contains("kernelsu")
                || cmd.contains("install-watch")
            {
                continue;
            }
            match term_at.get(&pid) {
                None => {
                    println!(
                        "holder pid={pid} ppid={ppid} uid={uid} state={state} fds={fds:?} cmd={cmd} -> TERM"
                    );
                    unsafe { sys::kill(pid, sys::SIGTERM) };
                    term_at.insert(pid, std::time::Instant::now());
                }
                Some(t) if t.elapsed().as_secs() >= 2 => {
                    println!("holder pid={pid} cmd={cmd} -> KILL");
                    unsafe { sys::kill(pid, sys::SIGKILL) };
                    term_at.insert(pid, std::time::Instant::now());
                }
                _ => {}
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    snapshot_ksu("end");
    println!("install-watch done killed={}", term_at.len());
    0
}
