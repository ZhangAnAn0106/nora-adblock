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

/// closeInheritedFDs for daemon run(): only pipe:/socket: fd>2.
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
