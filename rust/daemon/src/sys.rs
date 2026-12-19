//! Minimal libc surface via extern "C" (musl static link provides it;
//! no libc crate dependency). Only what the daemon needs: flock, signals,
//! sockets/netlink, process control, fd flags.
#![allow(non_camel_case_types, dead_code)]

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;

pub type c_int = i32;
pub type c_uint = u32;
pub type c_long = i64;
pub type c_ulong = u64;
pub type pid_t = i32;
pub type socklen_t = u32;

pub const AF_UNSPEC: c_int = 0;
pub const AF_UNIX: c_int = 1;
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const AF_NETLINK: c_int = 16;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_CLOEXEC: c_int = 0o2000000;
pub const SOCK_NONBLOCK: c_int = 0o4000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_REUSEADDR: c_int = 2;
pub const SO_ERROR: c_int = 4;
pub const SO_RCVBUF: c_int = 8;
pub const SO_SNDBUF: c_int = 7;
pub const SO_MARK: c_int = 36;
pub const SO_BINDTODEVICE: c_int = 25;
pub const SO_RCVTIMEO: c_int = 20;
pub const SO_SNDTIMEO: c_int = 21;

pub const IPPROTO_TCP: c_int = 6;
pub const IPPROTO_UDP: c_int = 17;
pub const TCP_NODELAY: c_int = 1;

pub const NETLINK_ROUTE: c_int = 0;
pub const NETLINK_NETFILTER: c_int = 12;
pub const SOL_NETLINK: c_int = 270;
pub const NETLINK_EXT_ACK: c_int = 11;
pub const NETLINK_NO_ENOBUFS: c_int = 5;

pub const F_GETFD: c_int = 1;
pub const F_SETFD: c_int = 2;
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const FD_CLOEXEC: c_int = 1;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_TRUNC: c_int = 0o1000;
pub const O_APPEND: c_int = 0o2000;
pub const O_DIRECTORY: c_int = 0o200000;

pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const LOCK_UN: c_int = 8;

pub const SIGINT: c_int = 2;
pub const SIGKILL: c_int = 9;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;
pub const SIGCHLD: c_int = 17;

pub const POLLIN: i16 = 0x1;
pub const POLLOUT: i16 = 0x4;
pub const POLLERR: i16 = 0x8;
pub const POLLHUP: i16 = 0x10;

pub const WNOHANG: c_int = 1;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const EOPNOTSUPP: i32 = 95;
pub const ENOBUFS: i32 = 105;
pub const EISCONN: i32 = 106;
pub const ENOTCONN: i32 = 107;
pub const ETIMEDOUT: i32 = 110;
pub const ECONNREFUSED: i32 = 111;
pub const EINPROGRESS: i32 = 115;

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timeval {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
pub struct SigAction {
    pub sa_handler: usize,
    pub sa_mask: [u64; 16],
    pub sa_flags: c_int,
    pub sa_restorer: usize,
}

extern "C" {
    fn __errno_location() -> *mut c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn flock(fd: c_int, op: c_int) -> c_int;
    pub fn kill(pid: pid_t, sig: c_int) -> c_int;
    pub fn getpid() -> pid_t;
    pub fn getuid() -> u32;
    pub fn setsid() -> pid_t;
    pub fn fork() -> pid_t;
    pub fn execve(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> c_int;
    pub fn waitpid(pid: pid_t, status: *mut c_int, options: c_int) -> pid_t;
    pub fn _exit(status: c_int) -> !;
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const u8, len: socklen_t) -> c_int;
    pub fn connect(fd: c_int, addr: *const u8, len: socklen_t) -> c_int;
    pub fn send(fd: c_int, buf: *const u8, len: usize, flags: c_int) -> isize;
    pub fn sendto(fd: c_int, buf: *const u8, len: usize, flags: c_int, addr: *const u8, alen: socklen_t) -> isize;
    pub fn recv(fd: c_int, buf: *mut u8, len: usize, flags: c_int) -> isize;
    pub fn recvfrom(fd: c_int, buf: *mut u8, len: usize, flags: c_int, addr: *mut u8, alen: *mut socklen_t) -> isize;
    pub fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const u8, len: socklen_t) -> c_int;
    pub fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut u8, len: *mut socklen_t) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn sigaction(signum: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    pub fn signal(signum: c_int, handler: usize) -> usize;
    pub fn syscall(num: c_long, ...) -> c_long;
    pub fn clock_gettime(clk: c_int, ts: *mut Timespec) -> c_int;
    pub fn open(path: *const u8, flags: c_int, ...) -> c_int;
    pub fn read(fd: c_int, buf: *mut u8, len: usize) -> isize;
    pub fn write(fd: c_int, buf: *const u8, len: usize) -> isize;
    pub fn chdir(path: *const u8) -> c_int;
    pub fn umask(mask: u32) -> u32;
    pub fn prctl(option: c_int, ...) -> c_int;
    pub fn getrandom(buf: *mut u8, len: usize, flags: c_uint) -> isize;
}

/// r154: 后台重活降优先级（nice 10 + IO idle），子进程继承。
/// refresh worker 拉起 builder 前调用，防建表扫描抢前台 CPU/IO。
/// ioprio_set 号按架构：arm64=30 x86_64=251 arm=314；未知架构只 nice。
pub fn lower_priority() {
    extern "C" {
        fn setpriority(which: c_int, who: c_int, prio: c_int) -> c_int;
    }
    unsafe {
        setpriority(0, 0, 10); // PRIO_PROCESS
        #[cfg(target_arch = "aarch64")]
        let nr: c_long = 30;
        #[cfg(target_arch = "x86_64")]
        let nr: c_long = 251;
        #[cfg(target_arch = "arm")]
        let nr: c_long = 314;
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm"))]
        {
            // IOPRIO_WHO_PROCESS=1, class idle=3 <<13
            syscall(nr, 1 as c_long, 0 as c_long, (3 << 13) as c_long);
        }
    }
}

pub fn errno() -> i32 {
    unsafe { *__errno_location() }
}

pub fn last_err() -> io::Error {
    io::Error::from_raw_os_error(errno())
}

/// Go-style errno string for log lines ("operation not permitted" etc.).
/// Rust io::Error Display appends " (os error N)"; strip that suffix so
/// log anchors read like Go's %v of syscall.Errno.
pub fn err_str(e: &io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

pub fn cstring_path(p: &std::path::Path) -> Option<CString> {
    CString::new(p.as_os_str().as_bytes()).ok()
}

pub fn set_cloexec(fd: c_int, on: bool) {
    unsafe {
        let cur = fcntl(fd, F_GETFD);
        if cur >= 0 {
            let want = if on { cur | FD_CLOEXEC } else { cur & !FD_CLOEXEC };
            if want != cur {
                fcntl(fd, F_SETFD, want);
            }
        }
    }
}

pub fn is_cloexec(fd: c_int) -> Option<bool> {
    let cur = unsafe { fcntl(fd, F_GETFD) };
    if cur < 0 {
        None
    } else {
        Some(cur & FD_CLOEXEC != 0)
    }
}

pub fn set_nonblocking(fd: c_int, on: bool) {
    unsafe {
        let cur = fcntl(fd, F_GETFL);
        if cur >= 0 {
            let want = if on { cur | O_NONBLOCK } else { cur & !O_NONBLOCK };
            if want != cur {
                fcntl(fd, F_SETFL, want);
            }
        }
    }
}

pub fn setsockopt_int(fd: c_int, level: c_int, name: c_int, val: c_int) -> io::Result<()> {
    let r = unsafe {
        setsockopt(
            fd,
            level,
            name,
            &val as *const c_int as *const u8,
            std::mem::size_of::<c_int>() as socklen_t,
        )
    };
    if r < 0 {
        Err(last_err())
    } else {
        Ok(())
    }
}

pub fn setsockopt_timeval(fd: c_int, name: c_int, secs: i64, usec: i64) {
    let tv = Timeval { tv_sec: secs, tv_usec: usec };
    unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            name,
            &tv as *const Timeval as *const u8,
            std::mem::size_of::<Timeval>() as socklen_t,
        );
    }
}

/// List open fds > 2 via /proc/self/fd (Go closeInheritedFDs/detach walk
/// the same directory). Returns sorted fd numbers.
pub fn list_fds() -> Vec<c_int> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        for e in rd.flatten() {
            if let Ok(n) = e.file_name().to_string_lossy().parse::<c_int>() {
                if n > 2 {
                    out.push(n);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

pub fn fd_link(fd: c_int) -> String {
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// /proc/self/fdinfo/<fd> flags field (octal), for O_CLOEXEC detection
/// in --detach (Go reads the same file).
pub fn fdinfo_flags(fd: c_int) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("flags:") {
            return u32::from_str_radix(v.trim(), 8).ok();
        }
    }
    None
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Monotonic seconds (CLOCK_MONOTONIC = 1) for TTL bookkeeping.
pub fn mono_secs() -> u64 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { clock_gettime(1, &mut ts) };
    ts.tv_sec.max(0) as u64
}

pub fn mono_ms() -> u64 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { clock_gettime(1, &mut ts) };
    (ts.tv_sec.max(0) as u64) * 1000 + (ts.tv_nsec.max(0) as u64) / 1_000_000
}

/// /proc/uptime seconds (log clock-not-ready stamp).
pub fn uptime_secs() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(|v| v.to_string()))
        .and_then(|v| v.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0)
}

pub fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    let r = unsafe { getrandom(b.as_mut_ptr(), 2, 0) };
    if r == 2 {
        u16::from_be_bytes(b)
    } else {
        // Fallback: time+pid mix (DNS id only).
        ((now_unix_ms() as u64) ^ ((getpid_safe() as u64) << 7)) as u16
    }
}

pub fn getpid_safe() -> i32 {
    unsafe { getpid() }
}
