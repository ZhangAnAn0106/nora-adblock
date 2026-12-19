//! r155 旧 eBPF 程序残留清理（仅摘除，永不 load/attach）。
//!
//! eBPF IP 拦截后端已按用户令取消（IP 层回 ipset>nft>iptables），
//! ebpf.rs 全删。只留这一小块的原因：r154 若已把 nora_ebpf 程序
//! 挂上 cgroup，软重启不清内核、程序会带着旧清单继续 drop，与新
//! ipset 层双层叠加；靠完整重启清要等用户重启。所以保留最小
//! detach：只摘 prog name=nora_ebpf 的自家程序（cgroup 三 hook +
//! 历史 tc clsact 残留），绝不碰 Box/系统程序。apply/off/flush/
//! uninstall 与 --ebpf-detach 兼容命令走这里。
use crate::sys;

const PROG_NAME: &str = "nora_ebpf";
const HOOKS: [u32; 3] = [1, 14, 15]; // egress, udp4 sendmsg, udp6 sendmsg（残留清理）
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
    fn bytes(&mut self, off: usize, b: &[u8]) {
        self.0[off..off + b.len()].copy_from_slice(b);
    }
}

fn bpf_syscall(cmd: i64, at: &mut BpfAttr) -> Result<i64, std::io::Error> {
    let r = unsafe { sys::syscall(SYS_BPF, cmd, at.0.as_mut_ptr() as i64, at.0.len() as i64) };
    if r < 0 {
        Err(sys::last_err())
    } else {
        Ok(r)
    }
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        unsafe { sys::close(fd) };
    }
}

fn obj_info(fd: i32, info: &mut [u8]) -> Result<(), String> {
    let mut at = BpfAttr::new();
    at.u32(0, fd as u32);
    at.u32(4, info.len() as u32);
    at.ptr(8, info.as_mut_ptr());
    bpf_syscall(CMD_OBJ_GET_INFO_BY_FD, &mut at)
        .map(|_| ())
        .map_err(|e| format!("obj_info:{}", sys::err_str(&e)))
}

fn prog_info_name(id: u32) -> Option<String> {
    let mut at = BpfAttr::new();
    at.u32(0, id);
    let fd = bpf_syscall(CMD_PROG_GET_FD_BY_ID, &mut at).ok()? as i32;
    let mut info = vec![0u8; 256];
    let r = obj_info(fd, &mut info);
    close_fd(fd);
    r.ok()?;
    let name = &info[64..80];
    let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
    Some(String::from_utf8_lossy(&name[..end]).to_string())
}

fn cgroup_candidates() -> Vec<&'static str> {
    // Android cgroup v2 根通常 /sys/fs/cgroup；个别 ROM unified 子目录
    vec!["/sys/fs/cgroup", "/sys/fs/cgroup/unified"]
}

fn open_cgroup(path: &str) -> Option<i32> {
    let cpath = std::ffi::CString::new(path).ok()?;
    let fd = unsafe { sys::open(cpath.as_ptr() as *const u8, sys::O_RDONLY | sys::O_DIRECTORY) };
    if fd < 0 {
        None
    } else {
        Some(fd)
    }
}

fn detach_prog_id(cg_fd: i32, prog_id: u32, attach_type: u32) -> bool {
    let mut at = BpfAttr::new();
    at.u32(0, prog_id);
    let Ok(fd) = bpf_syscall(CMD_PROG_GET_FD_BY_ID, &mut at) else {
        return false;
    };
    let fd = fd as i32;
    let mut at = BpfAttr::new();
    at.u32(0, cg_fd as u32);
    at.u32(4, fd as u32);
    at.u32(8, attach_type);
    let mut ok = bpf_syscall(CMD_PROG_DETACH, &mut at).is_ok();
    if !ok {
        at.u32(12, BPF_F_ALLOW_MULTI);
        ok = bpf_syscall(CMD_PROG_DETACH, &mut at).is_ok();
    }
    close_fd(fd);
    ok
}

// ---- TC clsact 历史残留清理（只摘不挂，r154 起永不 attach tc）----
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
            Err(_) => {
                // ENOENT/EINVAL = 残留本就不存在，不计数（日志如实）
            }
        }
    }
    n
}

/// 摘自家旧程序（cgroup 三 hook + 历史 tc 残留），返回摘除数。
/// 无程序/无权限都返回 Ok(0) 语义由调用方日志，不报错阻断主流程。
pub fn detach_ours() -> usize {
    let mut n = 0usize;
    for path in cgroup_candidates() {
        let Some(cg) = open_cgroup(path) else { continue };
        for hook in HOOKS {
            let mut ids = [0u32; 64];
            let mut at = BpfAttr::new();
            at.u32(0, cg as u32);
            at.u32(4, hook);
            at.ptr(16, ids.as_mut_ptr() as *mut u8);
            at.u32(24, ids.len() as u32);
            if bpf_syscall(CMD_PROG_QUERY, &mut at).is_err() {
                continue;
            }
            let cnt = (at.get_u32(24) as usize).min(ids.len());
            for id in &ids[..cnt] {
                if prog_info_name(*id).as_deref() == Some(PROG_NAME)
                    && detach_prog_id(cg, *id, hook)
                {
                    n += 1;
                }
            }
        }
        close_fd(cg);
    }
    n += detach_stale_tc();
    n
}

/// --ebpf-detach 兼容命令（uninstall/off 旧调用口径不变）。
pub fn detach_cmd() -> i32 {
    println!("ok detached={}", detach_ours());
    0
}
