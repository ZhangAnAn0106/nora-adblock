//! eBPF backend: Rust rewrite does not load/attach the program (scripts
//! never select backend=ebpf; ipblk falls back ipset>nft>iptables).
//! --ebpf-probe honestly fails; --ebpf-detach really detaches stale
//! nora_ebpf programs (cgroup hooks + TC clsact), port of Go ebpf.go /
//! ebpf_tc.go detach paths. Manager state file format unchanged.
use crate::sys;
use std::path::Path;

const CGROUP_PATH: &str = "/sys/fs/cgroup";
const PROG_NAME: &str = "nora_ebpf";
const HOOKS: [u32; 3] = [1, 14, 15]; // egress, udp4 sendmsg, udp6 sendmsg
const BPF_F_ALLOW_MULTI: u32 = 2;
const CMD_PROG_DETACH: i64 = 9;
const CMD_PROG_GET_FD_BY_ID: i64 = 13;
const CMD_OBJ_GET_INFO_BY_FD: i64 = 15;
const CMD_PROG_QUERY: i64 = 16;

#[cfg(target_arch = "aarch64")]
const SYS_BPF: i64 = 280;
#[cfg(target_arch = "x86_64")]
const SYS_BPF: i64 = 321;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const SYS_BPF: i64 = 280;

pub fn sanitize(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if matches!(c, ' ' | '\t' | '\n' | '\r' | '=') { '_' } else { c })
        .collect();
    if out.len() > max {
        out.truncate(max);
        while !out.is_char_boundary(out.len()) {
            out.pop();
        }
    }
    out
}

struct BpfAttr([u8; 144]);
impl BpfAttr {
    fn new() -> Self {
        BpfAttr([0; 144])
    }
    fn u32(&mut self, off: usize, v: u32) {
        self.0[off..off + 4].copy_from_slice(&v.to_ne_bytes());
    }
    fn ptr(&mut self, off: usize, p: *const u8) {
        self.0[off..off + 8].copy_from_slice(&(p as usize as u64).to_ne_bytes());
    }
    fn get_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes(self.0[off..off + 4].try_into().unwrap_or([0; 4]))
    }
}

fn bpf_syscall(cmd: i64, at: &mut BpfAttr) -> Result<i64, std::io::Error> {
    let r = unsafe {
        sys::syscall(
            SYS_BPF,
            cmd,
            at.0.as_mut_ptr() as i64,
            at.0.len() as i64,
        )
    };
    if r < 0 {
        Err(sys::last_err())
    } else {
        Ok(r)
    }
}

fn prog_info_name(id: u32) -> Option<String> {
    let mut at = BpfAttr::new();
    at.u32(0, id);
    let fd = bpf_syscall(CMD_PROG_GET_FD_BY_ID, &mut at).ok()? as i32;
    let mut info = vec![0u8; 256];
    let mut at2 = BpfAttr::new();
    at2.u32(0, fd as u32);
    at2.u32(4, info.len() as u32);
    at2.ptr(8, info.as_mut_ptr());
    let r = bpf_syscall(CMD_OBJ_GET_INFO_BY_FD, &mut at2);
    unsafe { sys::close(fd) };
    r.ok()?;
    let name = &info[64..80];
    let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
    Some(String::from_utf8_lossy(&name[..end]).to_string())
}

fn detach_one(cg_fd: i32, prog_fd: i32, attach_type: u32) -> Result<(), std::io::Error> {
    let mut at = BpfAttr::new();
    at.u32(0, cg_fd as u32);
    at.u32(4, prog_fd as u32);
    at.u32(8, attach_type);
    match bpf_syscall(CMD_PROG_DETACH, &mut at) {
        Ok(_) => Ok(()),
        Err(_) => {
            at.u32(12, BPF_F_ALLOW_MULTI);
            bpf_syscall(CMD_PROG_DETACH, &mut at).map(|_| ())
        }
    }
}

fn detach_stale_hooks(cg_fd: i32) -> (usize, Option<String>) {
    let mut detached = 0usize;
    let mut detach_err: Option<String> = None;
    let mut query_err: Option<String> = None;
    for attach_type in HOOKS {
        let mut ids = [0u32; 64];
        let mut at = BpfAttr::new();
        at.u32(0, cg_fd as u32);
        at.u32(4, attach_type);
        at.ptr(16, ids.as_mut_ptr() as *mut u8);
        at.u32(24, ids.len() as u32);
        if let Err(e) = bpf_syscall(CMD_PROG_QUERY, &mut at) {
            if query_err.is_none() {
                query_err = Some(format!("hook={attach_type}:{}", sys::err_str(&e)));
            }
            continue;
        }
        let n = (at.get_u32(24) as usize).min(ids.len());
        for id in &ids[..n] {
            if prog_info_name(*id).as_deref() != Some(PROG_NAME) {
                continue; // foreign/unknown: never touch
            }
            let mut at = BpfAttr::new();
            at.u32(0, *id);
            let fd = match bpf_syscall(CMD_PROG_GET_FD_BY_ID, &mut at) {
                Ok(fd) => fd as i32,
                Err(e) => {
                    if detach_err.is_none() {
                        detach_err = Some(format!(
                            "hook={attach_type} prog={id} get_fd:{}",
                            sys::err_str(&e)
                        ));
                    }
                    continue;
                }
            };
            let r = detach_one(cg_fd, fd, attach_type);
            unsafe { sys::close(fd) };
            match r {
                Ok(()) => detached += 1,
                Err(e) => {
                    if detach_err.is_none() {
                        detach_err = Some(format!("hook={attach_type} prog={id}:{}", sys::err_str(&e)));
                    }
                }
            }
        }
    }
    (detached, detach_err.or(query_err))
}

// ---- TC clsact detach (rtnetlink) ----

fn tc_iface_wanted(name: &str) -> bool {
    ["wlan", "rmnet", "ccmni", "eth"].iter().any(|p| name.starts_with(p))
}

fn tc_interfaces() -> Vec<(i32, String)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else { return out };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !tc_iface_wanted(&name) {
            continue;
        }
        let flags = std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .ok()
            .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        if flags & 0x1 == 0 || flags & 0x8 != 0 {
            continue; // up, non-loopback
        }
        if let Ok(idx) = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")) {
            if let Ok(idx) = idx.trim().parse::<i32>() {
                out.push((idx, name));
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

struct NlMsg {
    buf: Vec<u8>,
}
impl NlMsg {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        NlMsg { buf }
    }
    fn put(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
        while self.buf.len() % 4 != 0 {
            self.buf.push(0);
        }
    }
    fn tcmsg(&mut self, ifindex: i32, handle: u32, parent: u32, info: u32) {
        let mut b = [0u8; 20];
        b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        b[8..12].copy_from_slice(&handle.to_ne_bytes());
        b[12..16].copy_from_slice(&parent.to_ne_bytes());
        b[16..20].copy_from_slice(&info.to_ne_bytes());
        self.put(&b);
    }
    fn attr(&mut self, attr_type: u16, payload: &[u8]) {
        let mut b = Vec::with_capacity(4 + payload.len());
        b.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        b.extend_from_slice(&attr_type.to_ne_bytes());
        b.extend_from_slice(payload);
        self.put(&b);
    }
    fn attr_str(&mut self, attr_type: u16, s: &str) {
        let mut p = s.as_bytes().to_vec();
        p.push(0);
        self.attr(attr_type, &p);
    }
    fn attr_u32(&mut self, attr_type: u16, v: u32) {
        self.attr(attr_type, &v.to_ne_bytes());
    }
    fn attr_nest_start(&mut self, attr_type: u16) -> usize {
        let off = self.buf.len();
        let mut b = [0u8; 4];
        b[2..4].copy_from_slice(&(attr_type | 0x8000).to_ne_bytes());
        self.put(&b);
        off
    }
    fn attr_nest_end(&mut self, off: usize) {
        let len = (self.buf.len() - off) as u16;
        self.buf[off..off + 2].copy_from_slice(&len.to_ne_bytes());
    }
    fn bytes(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn build_tc_filter_del_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    // RTM_DELTFILTER=45, NLM_F_REQUEST|NLM_F_ACK
    let mut m = NlMsg::new(45, 0x0001 | 0x0004, seq);
    let info = (40000u32 << 16) | 0x0300;
    m.tcmsg(ifindex, 0x4e520001, 0xFFFFFFF3, info);
    m.attr_str(1, "bpf"); // TCA_KIND
    let nest = m.attr_nest_start(2); // TCA_OPTIONS
    m.attr_u32(6, 0); // TCA_BPF_FD
    m.attr_str(7, PROG_NAME); // TCA_BPF_NAME
    m.attr_u32(8, 1); // TCA_BPF_FLAGS direct-action
    m.attr_nest_end(nest);
    m.bytes()
}

fn tc_netlink_send(msg: &[u8]) -> Result<(), std::io::Error> {
    let fd = unsafe { sys::socket(sys::AF_NETLINK, 3, sys::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(sys::last_err());
    }
    let _ = sys::setsockopt_int(fd, sys::SOL_NETLINK, sys::NETLINK_EXT_ACK, 1);
    sys::setsockopt_timeval(fd, sys::SO_RCVTIMEO, 3, 0);
    let mut addr = sys::SockaddrNl {
        nl_family: sys::AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let r = unsafe {
        sys::sendto(
            fd,
            msg.as_ptr(),
            msg.len(),
            0,
            &mut addr as *mut sys::SockaddrNl as *const u8,
            std::mem::size_of::<sys::SockaddrNl>() as u32,
        )
    };
    if r < 0 {
        let e = sys::last_err();
        unsafe { sys::close(fd) };
        return Err(e);
    }
    let mut buf = vec![0u8; 4096];
    loop {
        let n = unsafe { sys::recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
        if n < 0 {
            let e = sys::last_err();
            unsafe { sys::close(fd) };
            return Err(e);
        }
        let n = n as usize;
        if n < 16 {
            continue;
        }
        let typ = u16::from_ne_bytes([buf[4], buf[5]]);
        if typ == 2 {
            // NLMSG_ERROR
            let code = if n >= 20 {
                i32::from_ne_bytes(buf[16..20].try_into().unwrap_or([0; 4]))
            } else {
                0
            };
            unsafe { sys::close(fd) };
            if code == 0 {
                return Ok(());
            }
            return Err(std::io::Error::from_raw_os_error(-code));
        }
        if typ == 3 {
            unsafe { sys::close(fd) };
            return Ok(());
        }
    }
}

fn detach_stale_tc() -> usize {
    let mut seq: u32 = 0x4e520000;
    let mut n = 0usize;
    for (ifindex, _) in tc_interfaces() {
        seq += 1;
        match tc_netlink_send(&build_tc_filter_del_msg(ifindex, seq)) {
            Ok(()) => n += 1,
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(0);
                if code == sys::ENOENT || code == sys::EINVAL {
                    n += 1;
                }
            }
        }
    }
    n
}

pub fn ebpf_probe_cmd() -> i32 {
    crate::log::set_logging(false);
    println!(
        "fail:{}",
        sanitize("rust_daemon_ebpf_backend_not_implemented_use_ipset_nft_iptables", 2000)
    );
    1
}

pub fn ebpf_detach_cmd() -> i32 {
    let Ok(cpath) = std::ffi::CString::new(CGROUP_PATH) else {
        println!("fail:open_cgroup:invalid_path");
        return 1;
    };
    let cg = unsafe { sys::open(cpath.as_ptr() as *const u8, sys::O_RDONLY | sys::O_DIRECTORY) };
    if cg < 0 {
        println!("fail:open_cgroup:{}", sanitize(&sys::err_str(&sys::last_err()), 900));
        return 1;
    }
    let (mut n, err) = detach_stale_hooks(cg);
    unsafe { sys::close(cg) };
    n += detach_stale_tc();
    if let Some(e) = err {
        println!("fail:query:{}", sanitize(&e, 900));
        return 1;
    }
    println!("ok detached={n}");
    0
}

// ---- manager (state file only; never attaches) ----

pub fn read_ebpf_backend(dir: &Path) -> String {
    let Ok(b) = std::fs::read(dir.join("ipblk.backend")) else { return String::new() };
    for line in String::from_utf8_lossy(&b).lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("backend=") {
            return v.trim().to_string();
        }
    }
    String::new()
}

pub struct EbpfManager {
    last_state: String,
    last_dir: String,
    last_err: String,
}

impl EbpfManager {
    pub fn new() -> Self {
        EbpfManager { last_state: String::new(), last_dir: String::new(), last_err: String::new() }
    }

    pub fn sync(&mut self, dir: &Path, ipblk_mode: i32) {
        let backend = read_ebpf_backend(dir);
        let want_on = backend == "ebpf" && ipblk_mode == 2;
        let err_str = if want_on {
            "load:rust_daemon_ebpf_backend_not_implemented".to_string()
        } else {
            String::new()
        };
        if err_str != self.last_err {
            if !err_str.is_empty() {
                crate::logf!("ebpf: {}", err_str);
            }
            self.last_err = err_str.clone();
        }
        self.write_state(dir, &err_str);
    }

    pub fn shutdown(&mut self, dir: &Path) {
        self.write_state(dir, "");
    }

    fn write_state(&mut self, dir: &Path, err_str: &str) {
        let body = format!(
            "applied4=0\napplied6=0\napplied_total=0\ndrop4=0\ndrop6=0\nattached=0\nhook=none\ntruncated=0\nerror={}\n",
            sanitize(err_str, 600)
        );
        let dir_s = dir.to_string_lossy().to_string();
        if body == self.last_state && dir_s == self.last_dir {
            return;
        }
        let full = format!("{body}updated={}\n", sys::now_unix());
        if crate::util::write_file_atomic(&dir.join("ipblk.ebpf.state"), full.as_bytes()).is_ok() {
            self.last_state = body;
            self.last_dir = dir_s;
        }
    }
}
